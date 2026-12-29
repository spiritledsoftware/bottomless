//! Process-wide persistent bounded codec thread pool (`OPT-19`, `CS-08`).
//!
//! Replaces per-call `std::thread::scope` spawns across `.bpack` Zstd/AEAD encoding & decoding,
//! `Packer` keyed BLAKE3 verification, `LocalCache` chunk staging, and future `.bsnap` frame
//! encoding (`T19`). Keeping worker threads alive for the lifetime of the process preserves
//! `thread_local!` Zstd compressor/decompressor contexts (`ZSTD_CTX`) across operations while
//! bounding OS thread count to `<= min(available_parallelism, 8)`.
//!
//! # Deadlock Invariant
//! - Nested calls from inside a codec pool worker automatically execute inline on the current
//!   worker thread (`IN_CODEC_POOL`), so recursive pool dispatch can never deadlock.
//! - Tasks submitted to [`codec_pool`] MUST be leaf CPU or local-disk operations and MUST NOT
//!   synchronously block waiting on external async tasks (such as Tokio `Hydrator` work) that
//!   themselves dispatch onto [`codec_pool`].

use std::any::Any;
use std::cell::Cell;
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};

use parking_lot::{Condvar, Mutex};

/// Hard upper bound on persistent codec pool worker threads.
pub const MAX_CODEC_POOL_WORKERS: usize = 8;

thread_local! {
    /// Marks persistent `CodecPool` worker threads so nested calls execute inline without
    /// re-enqueuing onto the pool.
    static IN_CODEC_POOL: Cell<bool> = const { Cell::new(false) };
}

/// Returns `true` if the current thread is a worker thread owned by a [`CodecPool`].
#[inline]
pub fn is_codec_pool_worker() -> bool {
    IN_CODEC_POOL.with(Cell::get)
}

/// Compute the default bounded codec worker count (`1..=8`, capped by host `available_parallelism`).
pub fn default_codec_worker_count() -> usize {
    thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_CODEC_POOL_WORKERS)
}

/// Return the process-wide persistent bounded [`CodecPool`].
pub fn codec_pool() -> &'static CodecPool {
    static POOL: OnceLock<CodecPool> = OnceLock::new();
    POOL.get_or_init(|| CodecPool::with_workers(default_codec_worker_count()))
}

struct BatchState {
    completed_items: usize,
    in_flight_workers: usize,
    closed: bool,
    panic: Option<Box<dyn Any + Send + 'static>>,
}

struct BatchSync {
    len: usize,
    next_idx: AtomicUsize,
    panicked: AtomicBool,
    state: Mutex<BatchState>,
    cv: Condvar,
}

struct WorkToken {
    sync: Arc<BatchSync>,
    /// Pointer to a stack-allocated `Sync` runner valid strictly while `sync.state.closed == false`
    /// and `sync.state.in_flight_workers > 0`.
    ctx: *const (),
    run: unsafe fn(*const (), usize),
}

// SAFETY: `WorkToken` only crosses threads while `ctx` points to a `Sync` closure whose stack
// frame cannot return or unwind until `sync.state.closed == true && sync.state.in_flight_workers == 0`.
unsafe impl Send for WorkToken {}

struct QueueInner {
    tokens: VecDeque<WorkToken>,
    shutdown: bool,
}

struct PoolShared {
    queue: Mutex<QueueInner>,
    queue_cv: Condvar,
}

/// Persistent bounded thread pool for CPU-bound codec and local-disk batch operations.
pub struct CodecPool {
    worker_count: usize,
    shared: Arc<PoolShared>,
    workers: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for CodecPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodecPool")
            .field("worker_count", &self.worker_count)
            .finish_non_exhaustive()
    }
}

impl CodecPool {
    /// Create a [`CodecPool`] with `worker_count` clamped to `1..=MAX_CODEC_POOL_WORKERS`.
    ///
    /// When `worker_count == 1`, tasks execute inline on the calling thread with zero extra
    /// worker threads spawned.
    pub fn with_workers(worker_count: usize) -> Self {
        let worker_count = worker_count.clamp(1, MAX_CODEC_POOL_WORKERS);
        let shared = Arc::new(PoolShared {
            queue: Mutex::new(QueueInner {
                tokens: VecDeque::new(),
                shutdown: false,
            }),
            queue_cv: Condvar::new(),
        });

        let mut workers = Vec::new();
        if worker_count >= 2 {
            workers.reserve(worker_count);
            for id in 0..worker_count {
                let shared_clone = Arc::clone(&shared);
                match thread::Builder::new()
                    .name(format!("bottomless-codec-{id}"))
                    .spawn(move || worker_loop(shared_clone))
                {
                    Ok(handle) => workers.push(handle),
                    Err(_) => break,
                }
            }
        }

        let effective_workers = if worker_count >= 2 {
            workers.len().max(1)
        } else {
            1
        };

        Self {
            worker_count: effective_workers,
            shared,
            workers,
        }
    }

    /// Number of persistent workers available in this pool (`1..=8`).
    #[inline]
    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    /// Execute `f(idx)` for every `idx` in `0..len` in parallel across the persistent workers.
    ///
    /// Executes inline when `len <= 1`, `worker_count <= 1`, or invoked recursively from inside a
    /// codec pool worker thread.
    pub fn par_for_each_index<F>(&self, len: usize, f: F)
    where
        F: Fn(usize) + Sync,
    {
        self.dispatch_indices(len, &f);
    }

    /// Execute `f(item)` for every element of `items` in parallel.
    pub fn par_for_each<T, F>(&self, items: &[T], f: F)
    where
        T: Sync,
        F: Fn(&T) + Sync,
    {
        self.dispatch_indices(items.len(), &|idx| f(&items[idx]));
    }

    /// Fallibly execute `f(item)` for every element of `items` in parallel.
    ///
    /// Short-circuits unclaimed items once any item returns `Err`, returning the lowest-index
    /// error deterministically.
    pub fn par_try_for_each<T, E, F>(&self, items: &[T], f: F) -> Result<(), E>
    where
        T: Sync,
        E: Send,
        F: Fn(&T) -> Result<(), E> + Sync,
    {
        if items.is_empty() {
            return Ok(());
        }
        if items.len() == 1 || self.worker_count <= 1 || is_codec_pool_worker() {
            for item in items {
                f(item)?;
            }
            return Ok(());
        }

        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<(usize, E)>> = Mutex::new(None);
        self.dispatch_indices(items.len(), &|idx| {
            if failed.load(Ordering::Acquire) {
                return;
            }
            if let Err(err) = f(&items[idx]) {
                failed.store(true, Ordering::Release);
                record_first_error(&first_err, idx, err);
            }
        });

        match first_err.into_inner() {
            Some((_, err)) => Err(err),
            None => Ok(()),
        }
    }

    /// Map `f(item)` over `items` in parallel, preserving input order.
    pub fn par_map<T, U, F>(&self, items: &[T], f: F) -> Vec<U>
    where
        T: Sync,
        U: Send,
        F: Fn(&T) -> U + Sync,
    {
        if items.is_empty() {
            return Vec::new();
        }
        if items.len() == 1 || self.worker_count <= 1 || is_codec_pool_worker() {
            return items.iter().map(f).collect();
        }

        let slots: Vec<Mutex<Option<U>>> = (0..items.len()).map(|_| Mutex::new(None)).collect();
        self.dispatch_indices(items.len(), &|idx| {
            let value = f(&items[idx]);
            *slots[idx].lock() = Some(value);
        });

        slots
            .into_iter()
            .map(|slot| {
                slot.into_inner()
                    .expect("every par_map slot populated before return")
            })
            .collect()
    }

    /// Fallibly map `f(item)` over `items` in parallel, preserving input order.
    ///
    /// Short-circuits unclaimed items once any item returns `Err`, returning the lowest-index
    /// error deterministically.
    pub fn par_try_map<T, U, E, F>(&self, items: &[T], f: F) -> Result<Vec<U>, E>
    where
        T: Sync,
        U: Send,
        E: Send,
        F: Fn(&T) -> Result<U, E> + Sync,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.len() == 1 || self.worker_count <= 1 || is_codec_pool_worker() {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(f(item)?);
            }
            return Ok(out);
        }

        let slots: Vec<Mutex<Option<U>>> = (0..items.len()).map(|_| Mutex::new(None)).collect();
        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<(usize, E)>> = Mutex::new(None);
        self.dispatch_indices(items.len(), &|idx| {
            if failed.load(Ordering::Acquire) {
                return;
            }
            match f(&items[idx]) {
                Ok(value) => {
                    *slots[idx].lock() = Some(value);
                }
                Err(err) => {
                    failed.store(true, Ordering::Release);
                    record_first_error(&first_err, idx, err);
                }
            }
        });

        if let Some((_, err)) = first_err.into_inner() {
            return Err(err);
        }
        Ok(slots
            .into_iter()
            .map(|slot| {
                slot.into_inner()
                    .expect("every par_try_map slot populated on Ok")
            })
            .collect())
    }

    /// Fallibly consume each owned `T` in `items` in parallel (ideal for disjoint `&mut [u8]` work
    /// groups such as in-place `.bpack` AEAD encryption).
    pub fn par_try_for_each_owned<T, E, F>(&self, items: Vec<T>, f: F) -> Result<(), E>
    where
        T: Send,
        E: Send,
        F: Fn(T) -> Result<(), E> + Sync,
    {
        if items.is_empty() {
            return Ok(());
        }
        if items.len() == 1 || self.worker_count <= 1 || is_codec_pool_worker() {
            for item in items {
                f(item)?;
            }
            return Ok(());
        }

        let len = items.len();
        let slots: Vec<Mutex<Option<T>>> = items.into_iter().map(|v| Mutex::new(Some(v))).collect();
        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<(usize, E)>> = Mutex::new(None);
        self.dispatch_indices(len, &|idx| {
            if failed.load(Ordering::Acquire) {
                return;
            }
            let item = slots[idx]
                .lock()
                .take()
                .expect("each index claimed by at most one worker");
            if let Err(err) = f(item) {
                failed.store(true, Ordering::Release);
                record_first_error(&first_err, idx, err);
            }
        });

        match first_err.into_inner() {
            Some((_, err)) => Err(err),
            None => Ok(()),
        }
    }

    /// Fallibly map owned `T` items in parallel, preserving input order (useful for owned buffer
    /// transforms such as parallel `.bsnap` frame encoding).
    pub fn par_try_map_owned<T, U, E, F>(&self, items: Vec<T>, f: F) -> Result<Vec<U>, E>
    where
        T: Send,
        U: Send,
        E: Send,
        F: Fn(T) -> Result<U, E> + Sync,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.len() == 1 || self.worker_count <= 1 || is_codec_pool_worker() {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(f(item)?);
            }
            return Ok(out);
        }

        let len = items.len();
        let inputs: Vec<Mutex<Option<T>>> =
            items.into_iter().map(|v| Mutex::new(Some(v))).collect();
        let outputs: Vec<Mutex<Option<U>>> = (0..len).map(|_| Mutex::new(None)).collect();
        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<(usize, E)>> = Mutex::new(None);
        self.dispatch_indices(len, &|idx| {
            if failed.load(Ordering::Acquire) {
                return;
            }
            let item = inputs[idx]
                .lock()
                .take()
                .expect("each index claimed by at most one worker");
            match f(item) {
                Ok(value) => {
                    *outputs[idx].lock() = Some(value);
                }
                Err(err) => {
                    failed.store(true, Ordering::Release);
                    record_first_error(&first_err, idx, err);
                }
            }
        });

        if let Some((_, err)) = first_err.into_inner() {
            return Err(err);
        }
        Ok(outputs
            .into_iter()
            .map(|slot| {
                slot.into_inner()
                    .expect("every par_try_map_owned slot populated on Ok")
            })
            .collect())
    }

    fn dispatch_indices<F>(&self, len: usize, f: &F)
    where
        F: Fn(usize) + Sync,
    {
        if len == 0 {
            return;
        }
        if len == 1 || self.worker_count <= 1 || is_codec_pool_worker() {
            for idx in 0..len {
                f(idx);
            }
            return;
        }

        let sync = Arc::new(BatchSync {
            len,
            next_idx: AtomicUsize::new(0),
            panicked: AtomicBool::new(false),
            state: Mutex::new(BatchState {
                completed_items: 0,
                in_flight_workers: 0,
                closed: false,
                panic: None,
            }),
            cv: Condvar::new(),
        });

        // Ensures the caller's stack frame (holding `f`) CANNOT exit or unwind while any worker is
        // actively dereferencing `ctx`.
        struct BatchDropGuard<'a> {
            sync: &'a BatchSync,
        }
        impl Drop for BatchDropGuard<'_> {
            fn drop(&mut self) {
                let mut st = self.sync.state.lock();
                st.closed = true;
                while st.in_flight_workers > 0 {
                    self.sync.cv.wait(&mut st);
                }
            }
        }

        let drop_guard = BatchDropGuard { sync: &sync };

        let token_count = len.min(self.worker_count);
        let ctx = (f as *const F).cast::<()>();
        {
            let mut queue = self.shared.queue.lock();
            if queue.shutdown {
                drop(queue);
                drop(drop_guard);
                for idx in 0..len {
                    f(idx);
                }
                return;
            }
            for _ in 0..token_count {
                queue.tokens.push_back(WorkToken {
                    sync: Arc::clone(&sync),
                    ctx,
                    run: trampoline::<F>,
                });
            }
        }
        if token_count == 1 {
            self.shared.queue_cv.notify_one();
        } else {
            self.shared.queue_cv.notify_all();
        }

        let panic_payload = {
            let mut st = sync.state.lock();
            while st.completed_items < len || st.in_flight_workers > 0 {
                sync.cv.wait(&mut st);
            }
            st.closed = true;
            st.panic.take()
        };

        drop(drop_guard);

        if let Some(payload) = panic_payload {
            resume_unwind(payload);
        }
    }
}

impl Drop for CodecPool {
    fn drop(&mut self) {
        {
            let mut queue = self.shared.queue.lock();
            queue.shutdown = true;
        }
        self.shared.queue_cv.notify_all();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

fn record_first_error<E>(slot: &Mutex<Option<(usize, E)>>, idx: usize, err: E) {
    let mut guard = slot.lock();
    match guard.as_ref() {
        Some((existing_idx, _)) if *existing_idx <= idx => {}
        _ => *guard = Some((idx, err)),
    }
}

unsafe fn trampoline<F: Fn(usize) + Sync>(ctx: *const (), idx: usize) {
    // SAFETY: `ctx` points to a live `F: Sync` on the caller's stack frame, guaranteed valid while
    // `sync.state.in_flight_workers > 0` and `sync.state.closed == false`.
    let f = unsafe { &*ctx.cast::<F>() };
    f(idx);
}

fn worker_loop(shared: Arc<PoolShared>) {
    IN_CODEC_POOL.with(|flag| flag.set(true));
    loop {
        let token = {
            let mut queue = shared.queue.lock();
            loop {
                if let Some(tok) = queue.tokens.pop_front() {
                    break tok;
                }
                if queue.shutdown {
                    return;
                }
                shared.queue_cv.wait(&mut queue);
            }
        };
        execute_token(token);
    }
}

fn execute_token(token: WorkToken) {
    let sync = token.sync;
    {
        let mut st = sync.state.lock();
        if st.closed || sync.next_idx.load(Ordering::Acquire) >= sync.len {
            return;
        }
        st.in_flight_workers += 1;
    }

    struct WorkerFinishGuard<'a> {
        sync: &'a BatchSync,
        done_count: usize,
        panic_payload: Option<Box<dyn Any + Send + 'static>>,
    }

    impl Drop for WorkerFinishGuard<'_> {
        fn drop(&mut self) {
            let mut st = self.sync.state.lock();
            st.completed_items += self.done_count;
            st.in_flight_workers -= 1;
            if self.panic_payload.is_some() && st.panic.is_none() {
                st.panic = self.panic_payload.take();
            }
            if st.in_flight_workers == 0 && (st.completed_items >= self.sync.len || st.closed) {
                self.sync.cv.notify_one();
            }
        }
    }

    let mut guard = WorkerFinishGuard {
        sync: &sync,
        done_count: 0,
        panic_payload: None,
    };

    loop {
        let idx = sync.next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= sync.len {
            break;
        }
        if !sync.panicked.load(Ordering::Acquire) {
            // SAFETY: `in_flight_workers` was incremented while `st.closed == false`, so the
            // caller's stack frame and `token.ctx` remain alive until `guard` drops.
            let res = catch_unwind(AssertUnwindSafe(|| unsafe { (token.run)(token.ctx, idx) }));
            if let Err(payload) = res {
                sync.panicked.store(true, Ordering::Release);
                if guard.panic_payload.is_none() {
                    guard.panic_payload = Some(payload);
                }
            }
        }
        guard.done_count += 1;
    }
}

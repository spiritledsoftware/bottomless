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

#[inline]
fn is_codec_pool_worker() -> bool {
    IN_CODEC_POOL.with(Cell::get)
}

fn default_codec_worker_count() -> usize {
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
    /// Pointer to a stack-allocated `F: Sync` closure on the caller's stack frame.
    ///
    /// Workers may dereference `ctx` strictly while holding an `in_flight_workers > 0` count
    /// incremented under `sync.state` before `closed == true`; the caller's `BatchDropGuard`
    /// sets `closed = true` and waits for `in_flight_workers == 0` before returning or unwinding.
    ctx: *const (),
    run: unsafe fn(*const (), usize),
}

// SAFETY: `WorkToken` transfers `ctx` (a shared pointer to a `Sync` closure) to worker threads.
// Workers only dereference `ctx` after observing `closed == false` and incrementing
// `in_flight_workers > 0`, and `BatchDropGuard` prevents the caller's stack frame from exiting or
// unwinding until `closed == true && in_flight_workers == 0`.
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
    fn with_workers(worker_count: usize) -> Self {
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
    /// Short-circuits unclaimed higher-index items once any item returns `Err`, returning the
    /// lowest-index error deterministically.
    pub fn par_try_for_each<T, E, F>(&self, items: &[T], f: F) -> Result<(), E>
    where
        T: Sync,
        E: Send,
        F: Fn(&T) -> Result<(), E> + Sync,
    {
        self.dispatch_try_indices(items.len(), |idx| f(&items[idx]))
    }

    /// Fallibly map `f(item)` over `items` in parallel, preserving input order.
    ///
    /// Short-circuits unclaimed higher-index items once any item returns `Err`, returning the
    /// lowest-index error deterministically.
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
        self.dispatch_try_indices(items.len(), |idx| {
            let value = f(&items[idx])?;
            *slots[idx].lock() = Some(value);
            Ok(())
        })?;

        Ok(slots
            .into_iter()
            .map(|slot| {
                slot.into_inner()
                    .expect("every par_try_map slot populated on Ok")
            })
            .collect())
    }

    /// Fallibly consume each owned `T` in `items` and map it to `U` in parallel, preserving input
    /// order.
    ///
    /// Taking ownership lets callers release large input buffers (such as plaintext Chunk
    /// payloads) as soon as each item finishes processing rather than retaining all inputs until
    /// the entire batch completes. Short-circuits unclaimed higher-index items once any item
    /// returns `Err`, returning the lowest-index error deterministically.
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
        let in_slots: Vec<Mutex<Option<T>>> =
            items.into_iter().map(|v| Mutex::new(Some(v))).collect();
        let out_slots: Vec<Mutex<Option<U>>> = (0..len).map(|_| Mutex::new(None)).collect();
        self.dispatch_try_indices(len, |idx| {
            let item = in_slots[idx]
                .lock()
                .take()
                .expect("each index claimed by at most one worker");
            let value = f(item)?;
            *out_slots[idx].lock() = Some(value);
            Ok(())
        })?;

        Ok(out_slots
            .into_iter()
            .map(|slot| {
                slot.into_inner()
                    .expect("every par_try_map_owned slot populated on Ok")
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
        self.dispatch_try_indices(len, |idx| {
            let item = slots[idx]
                .lock()
                .take()
                .expect("each index claimed by at most one worker");
            f(item)
        })
    }

    fn dispatch_try_indices<E, F>(&self, len: usize, f: F) -> Result<(), E>
    where
        E: Send,
        F: Fn(usize) -> Result<(), E> + Sync,
    {
        if len == 0 {
            return Ok(());
        }
        if len == 1 || self.worker_count <= 1 || is_codec_pool_worker() {
            for idx in 0..len {
                f(idx)?;
            }
            return Ok(());
        }

        let first_err_idx = AtomicUsize::new(usize::MAX);
        let first_err: Mutex<Option<(usize, E)>> = Mutex::new(None);
        self.dispatch_indices(len, &|idx| {
            if idx >= first_err_idx.load(Ordering::Acquire) {
                return;
            }
            if let Err(err) = f(idx) {
                first_err_idx.fetch_min(idx, Ordering::AcqRel);
                record_first_error(&first_err, idx, err);
            }
        });

        match first_err.into_inner() {
            Some((_, err)) => Err(err),
            None => Ok(()),
        }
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
        self.shared.queue_cv.notify_all();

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
    // SAFETY: Caller verified `closed == false` and incremented `in_flight_workers > 0` before
    // invoking `trampoline`; `BatchDropGuard` keeps `ctx` valid until `in_flight_workers == 0`.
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
            let discarded_panic = {
                let mut st = self.sync.state.lock();
                st.completed_items += self.done_count;
                st.in_flight_workers -= 1;
                let discarded = if self.panic_payload.is_some() {
                    if st.panic.is_none() {
                        st.panic = self.panic_payload.take();
                        None
                    } else {
                        self.panic_payload.take()
                    }
                } else {
                    None
                };
                if st.in_flight_workers == 0 && (st.completed_items >= self.sync.len || st.closed) {
                    self.sync.cv.notify_one();
                }
                discarded
            };
            if let Some(payload) = discarded_panic {
                let _ = catch_unwind(AssertUnwindSafe(move || drop(payload)));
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
            // SAFETY: `in_flight_workers > 0` was incremented while `st.closed == false`, so the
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

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::time::Duration;

    use super::*;

    #[test]
    fn isolated_pool_returns_lowest_index_error_even_when_higher_index_fails_first() {
        let pool = CodecPool::with_workers(4);
        let higher_failed = AtomicBool::new(false);

        // Index 3 fails immediately, while index 1 waits until index 3 has already failed before
        // returning its own error; `par_try_map` must still return `Err(1)` deterministically.
        let res = pool.par_try_map(&[0usize, 1, 2, 3, 4, 5, 6, 7], |&v| {
            if v == 3 {
                higher_failed.store(true, Ordering::Release);
                Err(3usize)
            } else if v == 1 {
                let deadline = std::time::Instant::now() + Duration::from_millis(200);
                while !higher_failed.load(Ordering::Acquire) && std::time::Instant::now() < deadline
                {
                    std::thread::yield_now();
                }
                Err(1usize)
            } else {
                Ok(v * 3)
            }
        });
        assert_eq!(res, Err(1));
    }

    #[test]
    fn isolated_pool_propagates_panics_and_remains_healthy() {
        struct PanicOnDrop;
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                if !std::thread::panicking() {
                    panic!("secondary panic payload drop");
                }
            }
        }

        let pool = CodecPool::with_workers(4);
        let barrier = Barrier::new(2);

        // Two workers panic simultaneously (exercising discarded secondary panic cleanup).
        let panic_res = catch_unwind(AssertUnwindSafe(|| {
            pool.par_for_each(&[0usize, 1], |_| {
                barrier.wait();
                std::panic::panic_any(PanicOnDrop);
            });
        }));
        assert!(panic_res.is_err());
        let _ = catch_unwind(AssertUnwindSafe(move || drop(panic_res)));

        // Pool stays fully operational immediately after worker panics.
        let recovered = pool
            .par_try_map(&[10usize, 20, 30, 40], |&v| Ok::<_, ()>(v + 1))
            .unwrap();
        assert_eq!(recovered, vec![11, 21, 31, 41]);
    }
}

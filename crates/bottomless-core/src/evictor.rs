//! Dual-guard LRU `Evictor` for `Local Cache` (DESIGN.md §6).
//!
//! Supports:
//! - Background async eviction woken by [`SpaceManager`] at `90%` / `floor + 512 MiB` down to
//!   `80%` / `floor + 1 GiB`.
//! - Synchronous reclaim (`reclaim_to_budget`) invoked at `98%` / `floor` before returning
//!   `VfsError::NoSpace` (`ENOSPC`).
//! - Explicit manual eviction (`evict_chunk`, `evict_inode`, `evict_to_target`).
//!
//! Always flushes coalesced read-path `last_access_ns` touches before LRU selection, skips
//! `Dirty Chunks`, `Pinned` Chunks, and `ChunkIds` held in active `open_chunk_refs`, and
//! delegates deletion to [`LocalCache::evict_clean_chunk`] (which calls `fd_cache.evict`
//! strictly BEFORE `fs::remove_file`).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::clock::Clock;
use crate::crypto::ChunkId;
use crate::local_cache::{ACCESS_FLUSH_INTERVAL_NS, LocalCache};
use crate::meta_store::MetaStore;
use crate::space_manager::SpaceManager;
use crate::vfs::{InodeId, VfsError};

/// Batch size queried per SQLite LRU scan pass.
const EVICT_BATCH_LIMIT: usize = 256;

/// Summary returned by an [`Evictor`] pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvictSummary {
    pub chunks_evicted: usize,
    pub bytes_freed: u64,
    pub chunks_skipped: usize,
}

/// Handle to a running background [`Evictor`] Tokio task.
pub struct EvictorHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl EvictorHandle {
    /// Signal the background evictor task to stop and await its clean exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// LRU `Evictor` coordinating `LocalCache`, `MetaStore`, and `SpaceManager`.
pub struct Evictor {
    local_cache: Arc<LocalCache>,
    meta: Arc<MetaStore>,
    space_manager: Arc<SpaceManager>,
    clock: Arc<dyn Clock>,
    /// Serializes LRU reclaim passes so concurrent callers do not duplicate-scan the same head.
    reclaim_lock: Mutex<()>,
    /// Pauses automatic LRU eviction while `delta > 0` pin propagations are draining so newly
    /// pinned chunks are never evicted before their `local_chunks.is_pinned` flag is synced.
    paused_for_pin_propagation: AtomicBool,
}

impl std::fmt::Debug for Evictor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Evictor")
            .field("space_manager", &self.space_manager)
            .finish_non_exhaustive()
    }
}

impl Evictor {
    pub fn new(
        local_cache: Arc<LocalCache>,
        meta: Arc<MetaStore>,
        space_manager: Arc<SpaceManager>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            local_cache,
            meta,
            space_manager,
            clock,
            reclaim_lock: Mutex::new(()),
            paused_for_pin_propagation: AtomicBool::new(false),
        }
    }

    /// Pause or resume LRU eviction while `delta > 0` pin propagations drain (DESIGN.md §3.1).
    ///
    /// When unpausing (`paused == false`), wakes the background evictor if cache usage is
    /// currently above the async eviction watermark.
    pub fn set_paused_for_pin_propagation(&self, paused: bool) {
        let prev = self
            .paused_for_pin_propagation
            .swap(paused, Ordering::AcqRel);
        if prev && !paused {
            self.space_manager.maybe_notify_evictor();
        }
    }

    /// Returns `true` if LRU eviction is currently paused for `delta > 0` pin propagation.
    pub fn is_paused_for_pin_propagation(&self) -> bool {
        self.paused_for_pin_propagation.load(Ordering::Acquire)
    }

    /// Returns `true` if eviction is currently blocked because either positive pin propagation
    /// is in flight or `local.db` is marked desynced after a post-commit hook failure.
    fn is_eviction_blocked(&self) -> bool {
        self.is_paused_for_pin_propagation() || self.local_cache.is_desynced()
    }

    /// If `local.db` was marked desynced after a post-commit hook failure, reconcile
    /// `local_chunks` and `SpaceManager` against authoritative `meta.db` state.
    ///
    /// Returns `Ok(true)` if a reconciliation ran and succeeded (clearing the desynced flag),
    /// `Ok(false)` if `local.db` was already in sync, or `Err` if reconciliation failed
    /// (leaving the desynced flag set so eviction stays blocked).
    pub fn try_reconcile_if_desynced(&self) -> Result<bool, VfsError> {
        if !self.local_cache.is_desynced() {
            return Ok(false);
        }
        let _guard = self.reclaim_lock.lock();
        if !self.local_cache.is_desynced() {
            return Ok(false);
        }
        let meta_states = self.meta.chunk_pack_states()?;
        let _ = self
            .local_cache
            .reconcile_with_meta(&meta_states, self.clock.now_ns())?;
        Ok(true)
    }

    pub fn space_manager(&self) -> &Arc<SpaceManager> {
        &self.space_manager
    }

    /// Manually evict a single Clean, unpinned `Chunk` if not actively open for read.
    ///
    /// Returns `Ok(Some(freed_bytes))` if evicted, or `Ok(None)` if skipped (paused for positive
    /// pin propagation, Dirty, Pinned, actively open in `open_chunk_refs`, or absent).
    pub fn evict_chunk(&self, chunk_id: ChunkId) -> Result<Option<u64>, VfsError> {
        if self.is_eviction_blocked() {
            return Ok(None);
        }
        self.local_cache.evict_clean_chunk(&chunk_id)
    }

    /// Manually evict all Clean, unpinned, non-open `Chunks` belonging to `inode`.
    pub fn evict_inode(&self, inode: InodeId) -> Result<EvictSummary, VfsError> {
        if self.is_eviction_blocked() {
            return Ok(EvictSummary::default());
        }
        let extents = self.meta.read_extents(inode)?;
        let mut seen = HashSet::new();
        let mut summary = EvictSummary::default();

        for ext in extents {
            if self.is_eviction_blocked() {
                break;
            }
            let Some(cid) = ext.chunk_id else {
                continue;
            };
            if !seen.insert(cid) {
                continue;
            }
            match self.evict_chunk(cid)? {
                Some(bytes) => {
                    summary.chunks_evicted += 1;
                    summary.bytes_freed = summary.bytes_freed.saturating_add(bytes);
                }
                None => {
                    summary.chunks_skipped += 1;
                }
            }
        }
        Ok(summary)
    }

    /// Evict Clean, unpinned `Chunks` in LRU order until `space_manager.total_cache_bytes() <=
    /// target_bytes` or no evictable candidates remain.
    pub fn evict_to_target(&self, target_bytes: u64) -> Result<EvictSummary, VfsError> {
        let never = AtomicBool::new(false);
        self.evict_to_target_cancellable(target_bytes, &never, |_, _| {})
    }

    /// Cancellable variant of [`Self::evict_to_target`] with progress callback `(chunks_evicted, bytes_freed)`.
    pub fn evict_to_target_cancellable<F>(
        &self,
        target_bytes: u64,
        cancelled: &AtomicBool,
        on_progress: F,
    ) -> Result<EvictSummary, VfsError>
    where
        F: FnMut(u64, u64),
    {
        let total = self.space_manager.total_cache_bytes();
        let needed = total.saturating_sub(target_bytes);
        if needed == 0 {
            return Ok(EvictSummary::default());
        }
        self.reclaim_to_budget_cancellable(needed, cancelled, on_progress)
    }

    /// Synchronously reclaim at least `needed_bytes` of Clean, unpinned `Chunks` in LRU order.
    ///
    /// Flushes coalesced `last_access_ns` touches before scanning `local_chunks`, and skips
    /// `Dirty`, `Pinned`, and actively open `ChunkIds`.
    pub fn reclaim_to_budget(&self, needed_bytes: u64) -> Result<EvictSummary, VfsError> {
        let never = AtomicBool::new(false);
        self.reclaim_to_budget_cancellable(needed_bytes, &never, |_, _| {})
    }

    fn reclaim_to_budget_cancellable<F>(
        &self,
        needed_bytes: u64,
        cancelled: &AtomicBool,
        mut on_progress: F,
    ) -> Result<EvictSummary, VfsError>
    where
        F: FnMut(u64, u64),
    {
        if needed_bytes == 0 || self.is_paused_for_pin_propagation() {
            return Ok(EvictSummary::default());
        }
        if self.local_cache.is_desynced() {
            self.try_reconcile_if_desynced()?;
            if self.is_eviction_blocked() {
                return Ok(EvictSummary::default());
            }
        }

        let _guard = self.reclaim_lock.lock();
        let now_ns = self.clock.now_ns();
        let _ = self.local_cache.flush_access_times(now_ns)?;

        let mut summary = EvictSummary::default();
        let mut skipped_in_pass: HashSet<ChunkId> = HashSet::new();

        while summary.bytes_freed < needed_bytes {
            if cancelled.load(Ordering::Acquire) {
                return Err(VfsError::WouldBlock);
            }
            if self.is_eviction_blocked() {
                break;
            }
            // Request enough rows to look past any chunks skipped because they are open for read.
            let prev_skipped = skipped_in_pass.len();
            let limit = EVICT_BATCH_LIMIT.saturating_add(prev_skipped);
            let candidates = self.local_cache.list_eviction_candidates(limit)?;
            if candidates.is_empty() {
                break;
            }
            let fetched_len = candidates.len();

            let mut progressed = false;
            for (cid, _disk_bytes) in candidates {
                if cancelled.load(Ordering::Acquire) {
                    return Err(VfsError::WouldBlock);
                }
                if self.is_eviction_blocked() {
                    break;
                }
                if skipped_in_pass.contains(&cid) {
                    continue;
                }
                if summary.bytes_freed >= needed_bytes {
                    break;
                }
                match self.local_cache.evict_clean_chunk(&cid)? {
                    Some(freed) => {
                        summary.chunks_evicted += 1;
                        summary.bytes_freed = summary.bytes_freed.saturating_add(freed);
                        progressed = true;
                        if summary.chunks_evicted.is_multiple_of(32) {
                            on_progress(summary.chunks_evicted as u64, summary.bytes_freed);
                        }
                    }
                    None => {
                        summary.chunks_skipped += 1;
                        skipped_in_pass.insert(cid);
                    }
                }
            }

            if !progressed && (fetched_len < limit || skipped_in_pass.len() == prev_skipped) {
                break;
            }
        }

        if summary.bytes_freed > 0 && self.space_manager.is_under_host_floor_pressure() {
            self.space_manager.force_refresh_host_free();
        }
        on_progress(summary.chunks_evicted as u64, summary.bytes_freed);

        Ok(summary)
    }

    /// Execute one async eviction pass if the `90%` / `floor + 512 MiB` watermark is crossed,
    /// evicting down to `80%` / `floor + 1 GiB`.
    pub fn run_async_pass(&self) -> Result<EvictSummary, VfsError> {
        if self.is_paused_for_pin_propagation() {
            return Ok(EvictSummary::default());
        }
        if self.local_cache.is_desynced() {
            self.try_reconcile_if_desynced()?;
            if self.is_eviction_blocked() {
                return Ok(EvictSummary::default());
            }
        }
        if !self.space_manager.needs_async_eviction() {
            return Ok(EvictSummary::default());
        }
        let needed = self.space_manager.async_evict_bytes_needed();
        if needed == 0 {
            return Ok(EvictSummary::default());
        }
        self.reclaim_to_budget(needed)
    }

    /// Spawn the background Tokio task woken by [`SpaceManager::evict_notify`] to perform
    /// async `90% -> 80%` / `floor + 512 MiB -> floor + 1 GiB` eviction and periodic `5s`
    /// coalesced `last_access_ns` flushing off the hot read path.
    pub fn spawn_background(self: Arc<Self>) -> EvictorHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let notify = self.space_manager.evict_notify().clone();
        let flush_interval = Duration::from_nanos(ACCESS_FLUSH_INTERVAL_NS as u64);

        let join_handle = tokio::spawn(async move {
            let mut access_tick = tokio::time::interval(flush_interval);
            access_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume immediate first tick.
            access_tick.tick().await;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = notify.notified() => {
                        let evictor = self.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let now_ns = evictor.clock.now_ns();
                            if evictor.local_cache.should_flush_access_times(now_ns) {
                                let _ = evictor.local_cache.flush_access_times(now_ns);
                            }
                            evictor.run_async_pass()
                        })
                        .await;
                    }
                    _ = access_tick.tick() => {
                        let evictor = self.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let now_ns = evictor.clock.now_ns();
                            if evictor.local_cache.should_flush_access_times(now_ns) {
                                let _ = evictor.local_cache.flush_access_times(now_ns);
                            }
                        })
                        .await;
                    }
                }
            }
        });

        EvictorHandle {
            shutdown_tx,
            join_handle,
        }
    }
}

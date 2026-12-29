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
//! `Dirty Chunks`, `Pinned` Chunks, and `ChunkIds` held in active `open_chunk_refs`, advances
//! across skipped entries via `(last_access_ns, chunk_id)` keyset pagination, and delegates
//! batched deletion to [`LocalCache::evict_clean_chunks_batch`] (which calls `data_cache.evict`
//! and `fd_cache.evict` strictly BEFORE `fs::remove_file`, `ADR-0008`).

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
    ///
    /// While `local_cache.is_desynced()` is set, `Evictor` stays strictly fail-closed across
    /// all eviction entrypoints until remount runs mount-time `reconcile_with_meta`.
    fn is_eviction_blocked(&self) -> bool {
        self.is_paused_for_pin_propagation() || self.local_cache.is_desynced()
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
        let mut chunk_ids = Vec::new();
        for ext in extents {
            if let Some(cid) = ext.chunk_id
                && seen.insert(cid)
            {
                chunk_ids.push(cid);
            }
        }
        if chunk_ids.is_empty() {
            return Ok(EvictSummary::default());
        }

        let mut summary = EvictSummary::default();
        for chunk_slice in chunk_ids.chunks(EVICT_BATCH_LIMIT) {
            if self.is_eviction_blocked() {
                break;
            }
            let batch = self
                .local_cache
                .evict_clean_chunks_batch(chunk_slice, None, || self.is_eviction_blocked())?;
            summary.chunks_evicted += batch.chunks_evicted;
            summary.bytes_freed = summary.bytes_freed.saturating_add(batch.bytes_freed);
            summary.chunks_skipped += batch.chunks_skipped;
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
        if needed_bytes == 0 || self.is_eviction_blocked() {
            return Ok(EvictSummary::default());
        }

        let _guard = self.reclaim_lock.lock();
        let now_ns = self.clock.now_ns();
        let _ = self.local_cache.flush_access_times(now_ns)?;

        let mut summary = EvictSummary::default();
        let mut cursor: Option<(i64, ChunkId)> = None;

        while summary.bytes_freed < needed_bytes {
            if cancelled.load(Ordering::Acquire) {
                return Err(VfsError::WouldBlock);
            }
            if self.is_eviction_blocked() {
                break;
            }

            let candidates = self
                .local_cache
                .list_eviction_candidates_after(cursor, EVICT_BATCH_LIMIT)?;
            if candidates.is_empty() {
                break;
            }
            let fetched_len = candidates.len();
            if let Some(last) = candidates.last() {
                cursor = Some((last.last_access_ns, last.chunk_id));
            }

            let remaining_needed = needed_bytes.saturating_sub(summary.bytes_freed);
            let candidate_ids: Vec<ChunkId> = candidates.iter().map(|c| c.chunk_id).collect();
            let batch = self.local_cache.evict_clean_chunks_batch(
                &candidate_ids,
                Some(remaining_needed),
                || cancelled.load(Ordering::Acquire) || self.is_eviction_blocked(),
            )?;

            summary.chunks_evicted += batch.chunks_evicted;
            summary.bytes_freed = summary.bytes_freed.saturating_add(batch.bytes_freed);
            summary.chunks_skipped += batch.chunks_skipped;

            if batch.chunks_evicted > 0 {
                on_progress(summary.chunks_evicted as u64, summary.bytes_freed);
            }
            if cancelled.load(Ordering::Acquire) {
                return Err(VfsError::WouldBlock);
            }
            if self.is_eviction_blocked() || fetched_len < EVICT_BATCH_LIMIT {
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
        self.space_manager.clear_evictor_wakeup_pending();
        if self.is_eviction_blocked() || !self.space_manager.needs_async_eviction() {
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
                        // Clear coalescing flag BEFORE scanning/evicting so any wakeup triggered
                        // while this pass executes re-arms `notify_one()` with zero lost wakeups.
                        self.space_manager.clear_evictor_wakeup_pending();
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

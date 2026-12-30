//! Inode-anchored `Pin` budget admission and async `2,000`-inode subtree propagation
//! (DESIGN.md §3.1).
//!
//! - Enforces dual-guard budget admission (`cache_max_bytes` and `host_free_floor_bytes`) before
//!   accepting a `Pin`, rejecting with [`VfsError::NoSpace`] (`ENOSPC`) if pinning would breach
//!   the budget.
//! - Drains `pending_pin_propagations` in deterministic `2,000`-inode batches using durable
//!   `(last_cookie, max_cookie)` cursors persisted in `meta.db`.
//! - Coordinates with `MetaStore`'s writer-thread post-commit hooks so [`Evictor`] pause/unpause
//!   is race-free and background [`Hydrator`] hydration of newly pinned evicted `Chunks` is
//!   deferred until positive pin propagations have drained and [`Evictor`] is unpaused.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::clock::Clock;
use crate::crypto::ChunkId;
use crate::hydrate::Hydrator;
use crate::local_cache::LocalCache;
use crate::meta_store::{MetaStore, PIN_PROPAGATION_BATCH_SIZE};
use crate::space_manager::SpaceManager;
use crate::vfs::{InodeId, VfsError};

/// Idle poll interval for [`PinPropagator::spawn_background`] to catch crash-recovered or
/// out-of-band `pending_pin_propagations` rows.
const PIN_PROPAGATOR_IDLE_POLL: Duration = Duration::from_secs(2);

/// Estimated unpinned byte footprint of a target subtree used for `Pin` budget admission.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PinBudgetEstimate {
    pub files_scanned: usize,
    pub unpinned_chunks: usize,
    pub cached_clean_unpinned_bytes: u64,
    pub evicted_unpinned_bytes: u64,
    pub dirty_unpinned_bytes: u64,
}

impl PinBudgetEstimate {
    /// Total clean+evicted unpinned bytes in the target subtree that would become non-evictable.
    pub const fn clean_and_evicted_unpinned_bytes(&self) -> u64 {
        self.cached_clean_unpinned_bytes
            .saturating_add(self.evicted_unpinned_bytes)
    }
}

/// Estimate the unpinned Clean, Evicted, and Dirty `Chunk` bytes under `target`.
pub fn estimate_pin_budget(
    meta: &MetaStore,
    local_cache: &LocalCache,
    target: InodeId,
) -> Result<PinBudgetEstimate, VfsError> {
    let (file_inodes, chunks) = meta.list_subtree_inodes_and_chunks(target)?;
    let mut est = PinBudgetEstimate {
        files_scanned: file_inodes.len(),
        ..PinBudgetEstimate::default()
    };

    let packed_unpinned_ids: Vec<ChunkId> = chunks
        .iter()
        .filter(|c| !c.is_pinned && c.is_packed)
        .map(|c| c.chunk_id)
        .collect();
    let evicted_ids: HashSet<ChunkId> = local_cache
        .filter_uncached_chunks_db(&packed_unpinned_ids)?
        .into_iter()
        .collect();

    for chunk in chunks {
        if chunk.is_pinned {
            continue;
        }
        est.unpinned_chunks += 1;
        if !chunk.is_packed {
            est.dirty_unpinned_bytes = est.dirty_unpinned_bytes.saturating_add(chunk.raw_len);
        } else if evicted_ids.contains(&chunk.chunk_id) {
            est.evicted_unpinned_bytes = est.evicted_unpinned_bytes.saturating_add(chunk.raw_len);
        } else {
            est.cached_clean_unpinned_bytes = est
                .cached_clean_unpinned_bytes
                .saturating_add(chunk.raw_len);
        }
    }

    Ok(est)
}

/// Check whether pinning `estimate` fits within [`SpaceManager`]'s dual-guard budget
/// (`cache_max_bytes` and `host_free_floor_bytes`), returning [`VfsError::NoSpace`] (`ENOSPC`)
/// if pinning would breach either guard.
pub fn check_pin_budget_admission(
    space_manager: &SpaceManager,
    estimate: &PinBudgetEstimate,
) -> Result<(), VfsError> {
    space_manager.force_refresh_host_free();
    let snap = space_manager.snapshot();
    let cfg = space_manager.config();

    // Guard 1: non-evictable bytes (existing pinned + dirty + newly pinned clean + newly pinned
    // evicted) must not exceed `cache_max_bytes`. Enforced even for dirty-only targets so
    // pinning cannot be accepted when existing pinned+dirty already breaches the cap.
    let non_evictable_after = u128::from(snap.clean_pinned_bytes)
        + u128::from(snap.dirty_bytes)
        + u128::from(estimate.cached_clean_unpinned_bytes)
        + u128::from(estimate.evicted_unpinned_bytes);
    if non_evictable_after > u128::from(cfg.cache_max_bytes) {
        return Err(VfsError::NoSpace);
    }

    // Guard 2: even if all *other* unpinned clean bytes are evicted, hydrating newly pinned
    // evicted chunks (and pinning newly pinned clean chunks) must leave at least
    // `host_free_floor_bytes` available on the host filesystem.
    let evictable_other = snap
        .clean_unpinned_bytes
        .saturating_sub(estimate.cached_clean_unpinned_bytes);
    let available_host_free = u128::from(snap.host_free_bytes) + u128::from(evictable_other);
    let required_host_free =
        u128::from(cfg.host_free_floor_bytes) + u128::from(estimate.evicted_unpinned_bytes);
    if available_host_free < required_host_free {
        return Err(VfsError::NoSpace);
    }

    Ok(())
}

/// Summary returned by [`PinPropagator::pin_inode`] / [`PinPropagator::pin_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinResult {
    pub inode: InodeId,
    pub already_pinned: bool,
    pub propagated_inline: bool,
    pub pending_propagation: bool,
    pub chunks_newly_pinned: usize,
    pub chunks_queued_hydrate: usize,
}

/// Summary returned by [`PinPropagator::unpin_inode`] / [`PinPropagator::unpin_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpinResult {
    pub inode: InodeId,
    pub was_pinned: bool,
    pub propagated_inline: bool,
    pub pending_propagation: bool,
    pub chunks_unpinned: usize,
}

/// Summary returned by [`PinPropagator::drain_batch`] and [`PinPropagator::drain_all`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PinDrainSummary {
    pub batches_executed: usize,
    pub inodes_updated: usize,
    pub chunks_newly_pinned: usize,
    pub chunks_newly_unpinned: usize,
    pub chunks_queued_hydrate: usize,
    pub has_more_pending: bool,
}

/// Handle to a running background [`PinPropagator`] Tokio task.
pub struct PinPropagatorHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl PinPropagatorHandle {
    /// Signal the background pin propagator to stop and await its clean exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Coordinates inode-anchored `Pin`/`Unpin` operations, serialized dual-guard budget admission,
/// `2,000`-inode durable `pending_pin_propagations` draining, and deferred background `Hydrate`
/// of newly pinned evicted `Chunks`.
pub struct PinPropagator {
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    space_manager: Option<Arc<SpaceManager>>,
    hydrator: Option<Arc<Hydrator>>,
    clock: Arc<dyn Clock>,
    wake_notify: Arc<Notify>,
    deferred_hydrates: Arc<Mutex<Vec<ChunkId>>>,
    /// Serializes `pin_inode` budget admission checks + commits so concurrent `pin` requests
    /// cannot race past `cache_max_bytes` or `host_free_floor_bytes`.
    pin_admission_lock: Mutex<()>,
    batch_size: usize,
}

impl std::fmt::Debug for PinPropagator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinPropagator")
            .field("batch_size", &self.batch_size)
            .finish_non_exhaustive()
    }
}

impl PinPropagator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        meta: Arc<MetaStore>,
        local_cache: Arc<LocalCache>,
        space_manager: Option<Arc<SpaceManager>>,
        hydrator: Option<Arc<Hydrator>>,
        clock: Arc<dyn Clock>,
        wake_notify: Arc<Notify>,
        deferred_hydrates: Arc<Mutex<Vec<ChunkId>>>,
    ) -> Self {
        Self {
            meta,
            local_cache,
            space_manager,
            hydrator,
            clock,
            wake_notify,
            deferred_hydrates,
            pin_admission_lock: Mutex::new(()),
            batch_size: PIN_PROPAGATION_BATCH_SIZE,
        }
    }

    /// Override the per-batch inode limit (defaults to `2,000`).
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.max(1);
        self
    }

    pub fn wake_notify(&self) -> &Arc<Notify> {
        &self.wake_notify
    }

    pub fn notify(&self) {
        self.wake_notify.notify_one();
    }

    /// Pin `inode` after checking serialized dual-guard budget admission against [`SpaceManager`].
    pub fn pin_inode(
        &self,
        inode: InodeId,
        original_path: impl Into<String>,
    ) -> Result<PinResult, VfsError> {
        let original_path = original_path.into();

        // Drain any in-flight pending propagations OUTSIDE `pin_admission_lock` so large tree
        // propagations do not stall concurrent `pin_inode` callers waiting on admission.
        let outcome = loop {
            if self.space_manager.is_some()
                && !self.meta.is_directly_pinned(inode)?
                && self.meta.count_pending_pin_propagations()? > 0
            {
                let _ = self.drain_all()?;
            }

            let _admission_guard = self.pin_admission_lock.lock();
            let already_pinned = self.meta.is_directly_pinned(inode)?;
            if !already_pinned && let Some(ref sm) = self.space_manager {
                if self.meta.count_pending_pin_propagations()? > 0 {
                    // Another caller enqueued a propagation while we waited for the lock:
                    // drop `pin_admission_lock` before draining so we never hold it across drain.
                    drop(_admission_guard);
                    let _ = self.drain_all()?;
                    continue;
                }
                let estimate = estimate_pin_budget(&self.meta, &self.local_cache, inode)?;
                check_pin_budget_admission(sm, &estimate)?;
            }

            break self
                .meta
                .pin_inode(inode, original_path, self.clock.now_ns())?;
        };

        let chunks_queued_hydrate = self
            .local_cache
            .filter_uncached_chunks_db(&outcome.newly_pinned_chunks)?
            .len();

        if !outcome.pending_propagation {
            let _ = self.flush_deferred_hydrates();
        }

        Ok(PinResult {
            inode,
            already_pinned: !outcome.changed,
            propagated_inline: outcome.propagated_inline,
            pending_propagation: outcome.pending_propagation,
            chunks_newly_pinned: outcome.newly_pinned_chunks.len(),
            chunks_queued_hydrate,
        })
    }

    /// Resolve `path` and Pin its target inode.
    pub fn pin_path(&self, path: &str) -> Result<PinResult, VfsError> {
        let (inode, _) = self.meta.resolve_path(path)?;
        self.pin_inode(inode, path.to_owned())
    }

    /// Remove the direct Pin anchored on `inode`.
    pub fn unpin_inode(&self, inode: InodeId) -> Result<UnpinResult, VfsError> {
        let outcome = self.meta.unpin_inode(inode)?;
        Ok(UnpinResult {
            inode,
            was_pinned: outcome.changed,
            propagated_inline: outcome.propagated_inline,
            pending_propagation: outcome.pending_propagation,
            chunks_unpinned: outcome.newly_unpinned_chunks.len(),
        })
    }

    /// Resolve `path` and Unpin its target inode.
    pub fn unpin_path(&self, path: &str) -> Result<UnpinResult, VfsError> {
        let (inode, _) = self.meta.resolve_path(path)?;
        self.unpin_inode(inode)
    }

    /// Drain a single `batch_size` (`2,000`-inode) batch from `pending_pin_propagations` using
    /// its durable `(last_cookie, max_cookie)` cursor in `meta.db`.
    ///
    /// `Evictor` pause/unpause is driven strictly by `MetaStore`'s post-commit writer-thread
    /// hook; deferred background `Hydrate` is flushed once `has_positive_pending == false`.
    pub fn drain_batch(&self) -> Result<PinDrainSummary, VfsError> {
        let outcome = self.meta.drain_pin_propagation_batch(self.batch_size)?;

        let chunks_queued_hydrate = if !outcome.has_positive_pending {
            self.flush_deferred_hydrates()
        } else {
            0
        };

        Ok(PinDrainSummary {
            batches_executed: usize::from(
                outcome.inodes_updated > 0 || outcome.row_completed || outcome.has_more_pending,
            ),
            inodes_updated: outcome.inodes_updated,
            chunks_newly_pinned: outcome.newly_pinned_chunks.len(),
            chunks_newly_unpinned: outcome.newly_unpinned_chunks.len(),
            chunks_queued_hydrate,
            has_more_pending: outcome.has_more_pending,
        })
    }

    /// Deterministically drain all queued `pending_pin_propagations` in `batch_size` (`2,000`)
    /// batches until none remain.
    pub fn drain_all(&self) -> Result<PinDrainSummary, VfsError> {
        let mut total = PinDrainSummary::default();
        loop {
            let batch = self.drain_batch()?;
            total.batches_executed += batch.batches_executed;
            total.inodes_updated += batch.inodes_updated;
            total.chunks_newly_pinned += batch.chunks_newly_pinned;
            total.chunks_newly_unpinned += batch.chunks_newly_unpinned;
            total.chunks_queued_hydrate += batch.chunks_queued_hydrate;
            total.has_more_pending = batch.has_more_pending;
            if !batch.has_more_pending {
                break;
            }
        }
        Ok(total)
    }

    /// Flush queued newly-pinned evicted `Chunks` to background [`Hydrator`] once no `delta > 0`
    /// pin propagations remain pending (so [`Evictor`] is unpaused).
    pub fn flush_deferred_hydrates(&self) -> usize {
        if self
            .meta
            .has_positive_pending_pin_propagations()
            .unwrap_or(true)
        {
            return 0;
        }
        let Some(ref hydrator) = self.hydrator else {
            return 0;
        };
        if hydrator.runtime_handle().is_none() && tokio::runtime::Handle::try_current().is_err() {
            return 0;
        }
        let queued: Vec<ChunkId> = {
            let mut q = self.deferred_hydrates.lock();
            if q.is_empty() {
                return 0;
            }
            std::mem::take(&mut *q)
        };
        spawn_background_pin_hydrate(hydrator, &self.local_cache, queued)
    }

    /// Spawn the background Tokio task that drains `pending_pin_propagations` in `2,000`-inode
    /// batches whenever notified or on mount recovery.
    pub fn spawn_background(self: Arc<Self>) -> PinPropagatorHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let notify = self.wake_notify.clone();

        let join_handle = tokio::spawn(async move {
            // Immediately resume any pending rows left over from a prior crash/unmount.
            let initial = self.clone();
            let _ = tokio::task::spawn_blocking(move || initial.drain_all()).await;

            let mut poll_tick = tokio::time::interval(PIN_PROPAGATOR_IDLE_POLL);
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            poll_tick.tick().await;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = notify.notified() => {
                        let prop = self.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = prop.drain_all();
                            let _ = prop.flush_deferred_hydrates();
                        })
                        .await;
                    }
                    _ = poll_tick.tick() => {
                        let prop = self.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if prop.meta.count_pending_pin_propagations().unwrap_or(0) > 0 {
                                let _ = prop.drain_all();
                            }
                            let _ = prop.flush_deferred_hydrates();
                        })
                        .await;
                    }
                }
            }
        });

        PinPropagatorHandle {
            shutdown_tx,
            join_handle,
        }
    }
}

/// Non-blocking helper that spawns background [`Hydrator::hydrate_chunks`] for deduplicated,
/// currently-uncached `ChunkId`s checked via `local.db` (zero `stat(2)` syscalls).
fn spawn_background_pin_hydrate(
    hydrator: &Arc<Hydrator>,
    local_cache: &LocalCache,
    chunk_ids: Vec<ChunkId>,
) -> usize {
    if chunk_ids.is_empty() {
        return 0;
    }
    let evicted = local_cache
        .filter_uncached_chunks_db(&chunk_ids)
        .unwrap_or(chunk_ids);
    spawn_background_pin_hydrate_uncached(hydrator, evicted)
}

/// Non-blocking helper that spawns background [`Hydrator::hydrate_chunks`] for `ChunkId`s already
/// identified as uncached by `LocalCache::sync_chunk_pin_states` (zero `stat(2)` and zero extra
/// `local.db` queries on the `MetaStore` writer thread).
pub(crate) fn spawn_background_pin_hydrate_uncached(
    hydrator: &Arc<Hydrator>,
    chunk_ids: Vec<ChunkId>,
) -> usize {
    if chunk_ids.is_empty() {
        return 0;
    }
    let mut seen = HashSet::with_capacity(chunk_ids.len());
    let evicted: Vec<ChunkId> = chunk_ids
        .into_iter()
        .filter(|cid| seen.insert(*cid))
        .collect();
    if evicted.is_empty() {
        return 0;
    }
    let count = evicted.len();
    let hyd = hydrator.clone();
    if let Some(handle) = hyd
        .runtime_handle()
        .or_else(|| tokio::runtime::Handle::try_current().ok())
    {
        handle.spawn(async move {
            // Use Forward Assembly Area (FAA) Pack-ordered assembly so all evicted Chunks
            // belonging to the same Pack across a pinned subtree hydrate in a single forward pass.
            let _ = hyd.hydrate_chunks_faa(&evicted).await;
        });
        count
    } else {
        0
    }
}

//! 6-step crash-safe `Pack` GC/compaction and epoch-safe orphan sweep (DESIGN.md §3.1, §7, §8).
//!
//! State machine (`packs.state`: `0=Active`, `1=Compacting`, `2=DrainingGrace`):
//! 1. Uncached `verify_lease_uncached()` (`LeaseFenced` -> abort).
//! 2. In-memory repack of live `Chunks` from `P_old` into `P_new` (zero `Local Cache` LRU pollution).
//! 3. Atomic `meta.db` cutover (`chunks` -> `P_new`, `P_old` -> `DrainingGrace` with `cutover_commit_ns`, `grace_until_ns = NULL`).
//! 4. Force remote WAL replication (`Replicator::flush()`).
//! 5. Stamp `grace_until_ns = remote_wal_ack_time + 24h`.
//! 6. Once `now >= grace_until_ns` AND all retained snapshots post-date `cutover_commit_ns` (or do
//!    not reference `P_old`), run uncached `verify_lease_uncached()` immediately before remote
//!    `DELETE` and then remove `P_old` rows from `meta.db`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use parking_lot::{Mutex, RwLock};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::bpack::{
    BpackError, PackId, decode_chunk_records_parallel, encode_pack, pack_remote_path,
    parse_pack_remote_path,
};
use crate::circuit_breaker::{BreakerState, CircuitBreaker};
use crate::crypto::{ChunkId, VolumeId, VolumeKeys};
use crate::hydrate::plan_coalesced_runs;
use crate::lease::{LeaseError, LeaseManager, list_verified_leases};
use crate::local_cache::{CachedSnapshotPackEntry, ChunkLocalityHint, LocalCache};
use crate::local_vfs::LocalVfs;
use crate::meta_store::{
    ChunkLocation, GcCutoverRequest, GcNewPackMeta, HarPackAnalysis, PACK_STATE_ACTIVE,
    PACK_STATE_DRAINING_GRACE, PackFragmentationMetrics, PackRow,
    collect_referenced_pack_ids_from_conn,
};
use crate::remote::{RemoteError, RemoteLane, RemoteStore, with_remote_lane};
use crate::replicator::{
    Replicator, ReplicatorError, SnapshotManifest, bwal_dir_prefix, bwal_remote_path, decode_bsnap,
    decode_bwal, decode_bwal_header, parse_bwal_seq, parse_snapshot_data_gen,
    parse_snapshot_manifest_gen, snapshot_data_path, snapshot_manifest_path, snapshots_prefix,
};
use crate::vfs::VfsError;

/// Default background `Pack` GC cadence (`6h` online & idle per DESIGN.md §8).
pub const DEFAULT_GC_INTERVAL_NS: i64 = 6 * 3600 * 1_000_000_000;

/// Default background epoch-safe orphan sweep cadence (`7d` per DESIGN.md §8).
pub const DEFAULT_ORPHAN_SWEEP_INTERVAL_NS: i64 = 7 * 86_400 * 1_000_000_000;

/// Minimum `Pack` age before sparse or small-Pack compaction (`24h` per DESIGN.md §8).
pub const DEFAULT_GC_MIN_PACK_AGE_NS: i64 = 24 * 3600 * 1_000_000_000;

/// Grace period after remote WAL ACK before a `DrainingGrace` `Pack` may be deleted (`24h`).
pub const DEFAULT_GC_GRACE_NS: i64 = 24 * 3600 * 1_000_000_000;

/// Minimum age for an unreferenced remote `.bpack` before orphan sweep may delete it (`24h`).
pub const DEFAULT_ORPHAN_MIN_AGE_NS: i64 = 24 * 3600 * 1_000_000_000;

/// Live byte ratio threshold (`< 50%`) triggering compaction for `Pack`s aged `>= 24h`.
pub const DEFAULT_GC_LIVE_RATIO_THRESHOLD: f64 = 0.50;

/// History-Aware Rewriting (HAR) fragmentation score threshold (`>= 0.50`) triggering compaction
/// for fragmented `Pack`s aged `>= 24h` even when `live_raw_bytes / payload_raw_bytes >= 50%`.
pub const DEFAULT_GC_FRAGMENTATION_THRESHOLD: f64 = 0.50;

/// Small-Pack payload ratio threshold (`< 25%` of `pack_target`).
pub const DEFAULT_GC_SMALL_PACK_RATIO: f64 = 0.25;

/// Minimum number of small `Pack`s (`>= 4`) aged `>= 24h` required to trigger coalesced repacking.
pub const DEFAULT_GC_MIN_SMALL_PACKS: usize = 4;

/// Default idle window (`60s`) without write/hydrate traffic before background GC runs.
pub const DEFAULT_GC_IDLE_THRESHOLD_NS: i64 = 60 * 1_000_000_000;

/// Default poll interval for the background `PackGc` task.
pub const DEFAULT_GC_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Default maximum retry attempts for uploading repacked `P_new` immutable buffers.
pub const DEFAULT_GC_MAX_UPLOAD_RETRIES: usize = 3;

/// Default base retry backoff for uploading repacked `P_new` immutable buffers.
pub const DEFAULT_GC_RETRY_BACKOFF: Duration = Duration::from_millis(100);

const BG_ERROR_BACKOFF_MIN: Duration = Duration::from_secs(5);
const BG_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Maximum concurrent coalesced Range-GET runs during `Pack` GC in-memory repacking.
const GC_REPACK_MAX_CONCURRENT_RUNS: usize = 4;

/// Batch size for RAM-cache-bypassing local reads during `Pack` GC repacking so `cancel_flag`
/// remains responsive without incurring one `spawn_blocking` hop per `Chunk`.
const GC_LOCAL_READ_BATCH_SIZE: usize = 32;

/// Deterministic fault-injection transition points in the 6-step `Pack` GC state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcStepPoint {
    /// Immediately after `P_new` is uploaded (or empty `P_old`s selected) and before Step 3 SQLite cutover.
    BeforeCutover,
    /// Immediately after Step 3 SQLite cutover commits and before Step 4 `Replicator::flush()`.
    AfterCutoverBeforeWalFlush,
    /// Immediately after Step 4 `Replicator::flush()` succeeds and before Step 5 `grace_until_ns` stamp.
    AfterWalFlushBeforeGraceStamp,
    /// Immediately after Step 5 `grace_until_ns` is stamped and before Step 6 deletion check.
    AfterGraceStampBeforeDelete,
    /// Immediately after Step 6 snapshot barrier passes and before uncached `verify_lease()` + remote `DELETE`.
    BeforeRemoteDelete,
}

/// Optional callback invoked at each [`GcStepPoint`] for deterministic crash/fault-injection tests.
pub type GcStepHook = Arc<dyn Fn(GcStepPoint) -> Result<(), GcError> + Send + Sync>;

/// Errors returned by [`PackGc`] operations.
#[derive(Debug, Error)]
pub enum GcError {
    #[error("vfs/metadata error: {0}")]
    Vfs(#[from] VfsError),
    #[error("bpack codec error: {0}")]
    Bpack(#[from] BpackError),
    #[error("remote store error: {0}")]
    Remote(#[from] RemoteError),
    #[error("lease error: {0}")]
    Lease(#[from] LeaseError),
    #[error("volume lease is fenced; Pack GC and remote deletes are halted")]
    LeaseFenced,
    #[error("metadata replication error: {0}")]
    Replicator(#[from] ReplicatorError),
    #[error("sqlite error inspecting retained snapshot: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("retained snapshot verification failed (aborting deletion conservatively): {0}")]
    RetainedSnapshotError(String),
    #[error("gc cancelled")]
    Cancelled,
    #[error("injected GC fault at {0:?}")]
    InjectedFault(GcStepPoint),
}

/// Configuration for [`PackGc`].
#[derive(Debug, Clone)]
pub struct GcConfig {
    pub gc_interval_ns: i64,
    pub orphan_sweep_interval_ns: i64,
    pub min_pack_age_ns: i64,
    pub grace_period_ns: i64,
    pub orphan_min_age_ns: i64,
    pub live_ratio_threshold: f64,
    pub fragmentation_score_threshold: f64,
    pub small_pack_ratio: f64,
    pub min_small_packs: usize,
    pub max_repack_batches: Option<usize>,
    pub idle_threshold_ns: i64,
    pub poll_interval: Duration,
    pub max_upload_retries: usize,
    pub retry_base_backoff: Duration,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            gc_interval_ns: DEFAULT_GC_INTERVAL_NS,
            orphan_sweep_interval_ns: DEFAULT_ORPHAN_SWEEP_INTERVAL_NS,
            min_pack_age_ns: DEFAULT_GC_MIN_PACK_AGE_NS,
            grace_period_ns: DEFAULT_GC_GRACE_NS,
            orphan_min_age_ns: DEFAULT_ORPHAN_MIN_AGE_NS,
            live_ratio_threshold: DEFAULT_GC_LIVE_RATIO_THRESHOLD,
            fragmentation_score_threshold: DEFAULT_GC_FRAGMENTATION_THRESHOLD,
            small_pack_ratio: DEFAULT_GC_SMALL_PACK_RATIO,
            min_small_packs: DEFAULT_GC_MIN_SMALL_PACKS,
            max_repack_batches: None,
            idle_threshold_ns: DEFAULT_GC_IDLE_THRESHOLD_NS,
            poll_interval: DEFAULT_GC_POLL_INTERVAL,
            max_upload_retries: DEFAULT_GC_MAX_UPLOAD_RETRIES,
            retry_base_backoff: DEFAULT_GC_RETRY_BACKOFF,
        }
    }
}

/// Compute the deterministic History-Aware Rewriting (HAR) fragmentation score in `[0.0, 1.0]`
/// for an `Active` `Pack` by combining dead-byte ratio (`0.45`), intra-Pack hole/discontiguity
/// fragmentation (`0.25`), and cross-Pack file scatter (`0.30`).
///
/// Higher scores indicate worse fragmentation and higher compaction priority. Healthy contiguous
/// Packs (including full Packs of large sequential files) score `0.0`.
pub fn har_fragmentation_score(
    pack: &PackRow,
    metrics: &PackFragmentationMetrics,
    _pack_target: u64,
) -> f64 {
    if pack.live_chunks == 0 {
        return 1.0;
    }
    let dead_ratio = if pack.payload_raw_bytes > 0 {
        1.0 - (pack.live_raw_bytes as f64 / pack.payload_raw_bytes as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let hole_ratio = metrics.hole_ratio.clamp(0.0, 1.0);
    let run_frag = metrics.run_fragmentation.clamp(0.0, 1.0);
    let file_scatter = metrics.file_scatter_ratio.clamp(0.0, 1.0);
    let intra_pack_frag = hole_ratio.max(run_frag);

    (0.45 * dead_ratio + 0.25 * intra_pack_frag + 0.30 * file_scatter)
        .max(dead_ratio)
        .clamp(0.0, 1.0)
}

/// Structured summary returned by [`PackGc::run`] and `bottomless gc`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub packs_compacted: usize,
    pub packs_empty_drained: usize,
    pub new_packs_created: usize,
    pub chunks_migrated: usize,
    pub bytes_migrated: u64,
    pub packs_grace_stamped: usize,
    pub packs_deleted: usize,
    pub packs_deferred_by_snapshot_barrier: usize,
    pub orphans_swept: usize,
    pub orphans_skipped_newer_epoch: usize,
    pub orphans_skipped_too_young: usize,
    pub orphans_skipped_referenced: usize,
}

/// Handle to a running background [`PackGc`] Tokio task.
pub struct PackGcHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl PackGcHandle {
    /// Signal the background GC task to stop and await its clean exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

#[derive(Debug, Clone)]
struct RetainedSnapshot {
    epoch: u64,
    holder_id: Uuid,
    snap_gen: u64,
    manifest: SnapshotManifest,
}

/// 6-step crash-safe `Pack` GC/compaction and epoch-safe orphan sweep coordinator.
pub struct PackGc {
    vfs: Arc<LocalVfs>,
    remote: Arc<dyn RemoteStore>,
    lease_manager: Arc<LeaseManager>,
    replicator: Arc<Replicator>,
    circuit_breaker: Option<Arc<CircuitBreaker>>,
    auth_error: Option<Arc<RwLock<Option<String>>>>,
    config: GcConfig,
    step_hook: Option<GcStepHook>,
    run_lock: AsyncMutex<()>,
    last_gc_ns: Mutex<Option<i64>>,
    last_orphan_sweep_ns: Mutex<Option<i64>>,
}

impl std::fmt::Debug for PackGc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackGc")
            .field("config", &self.config)
            .field("has_step_hook", &self.step_hook.is_some())
            .finish_non_exhaustive()
    }
}

impl PackGc {
    pub fn new(
        vfs: Arc<LocalVfs>,
        remote: Arc<dyn RemoteStore>,
        lease_manager: Arc<LeaseManager>,
        replicator: Arc<Replicator>,
        config: GcConfig,
    ) -> Self {
        lease_manager.attach_local_cache(vfs.local_cache());
        let now_ns = vfs.clock().now_ns();
        Self {
            vfs,
            remote,
            lease_manager,
            replicator,
            circuit_breaker: None,
            auth_error: None,
            config,
            step_hook: None,
            run_lock: AsyncMutex::new(()),
            last_gc_ns: Mutex::new(None),
            // Seed with startup timestamp so mount startup does not immediately run a 7-day sweep.
            last_orphan_sweep_ns: Mutex::new(Some(now_ns)),
        }
    }

    /// Attach a [`CircuitBreaker`] so background GC skips work while offline.
    pub fn with_circuit_breaker(mut self, circuit_breaker: Arc<CircuitBreaker>) -> Self {
        self.circuit_breaker = Some(circuit_breaker);
        self
    }

    /// Attach the shared daemon `auth_error` slot so `InvalidGrant` surfaces in `bottomless status`.
    pub fn with_auth_error(mut self, auth_error: Arc<RwLock<Option<String>>>) -> Self {
        self.auth_error = Some(auth_error);
        self
    }

    /// Attach a deterministic [`GcStepHook`] for crash/fault-injection testing.
    pub fn with_step_hook(mut self, hook: GcStepHook) -> Self {
        self.step_hook = Some(hook);
        self
    }

    pub fn config(&self) -> &GcConfig {
        &self.config
    }

    /// Execute an on-demand 6-step `Pack` GC pass (and optional epoch-safe orphan sweep).
    pub async fn run(&self, sweep_orphans: bool) -> Result<GcReport, GcError> {
        let cancel = AtomicBool::new(false);
        self.run_cancellable(sweep_orphans, &cancel, |_, _, _, _| {})
            .await
    }

    /// Execute a cancellable 6-step `Pack` GC pass with streaming progress callbacks.
    pub async fn run_cancellable<F>(
        &self,
        sweep_orphans: bool,
        cancel_flag: &AtomicBool,
        mut on_progress: F,
    ) -> Result<GcReport, GcError>
    where
        F: FnMut(&str, u64, u64, &str),
    {
        let _guard = self.run_lock.lock().await;
        self.run_locked(sweep_orphans, cancel_flag, &mut on_progress)
            .await
    }

    /// Execute one background scheduling tick:
    /// skips work while offline (`CircuitBreaker` Open), while `Lease`-fenced, or while foreground
    /// write/hydrate traffic is not idle. Runs GC every `gc_interval_ns` (`6h`) and orphan sweep
    /// every `orphan_sweep_interval_ns` (`7d`).
    pub async fn tick_background(&self) -> Result<Option<GcReport>, GcError> {
        if self.lease_manager.is_fenced() {
            return Ok(None);
        }
        if let Some(ref cb) = self.circuit_breaker
            && matches!(cb.state(), BreakerState::Open { .. })
        {
            return Ok(None);
        }

        let now_ns = self.vfs.clock().now_ns();
        let last_activity = self.vfs.last_activity_ns();
        if last_activity > 0 && now_ns.saturating_sub(last_activity) < self.config.idle_threshold_ns
        {
            return Ok(None);
        }

        let gc_due = {
            let last = *self.last_gc_ns.lock();
            last.is_none_or(|t| now_ns.saturating_sub(t) >= self.config.gc_interval_ns)
        };
        let sweep_due = {
            let last = *self.last_orphan_sweep_ns.lock();
            last.is_none_or(|t| now_ns.saturating_sub(t) >= self.config.orphan_sweep_interval_ns)
        };

        if !gc_due && !sweep_due {
            return Ok(None);
        }

        let cancel = AtomicBool::new(false);
        let _guard = self.run_lock.lock().await;
        let report = self
            .run_locked(sweep_due, &cancel, &mut |_, _, _, _| {})
            .await?;

        let done_ns = self.vfs.clock().now_ns();
        *self.last_gc_ns.lock() = Some(done_ns);
        if sweep_due {
            *self.last_orphan_sweep_ns.lock() = Some(done_ns);
        }
        Ok(Some(report))
    }

    /// Spawn the background `PackGc` Tokio task (`6h` idle GC + `7d` orphan sweep).
    pub fn spawn_background(self: Arc<Self>) -> PackGcHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let poll_interval = self.config.poll_interval.max(Duration::from_millis(50));

        let join_handle = tokio::spawn(async move {
            let mut err_backoff = BG_ERROR_BACKOFF_MIN;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let sleep_for = match self.tick_background().await {
                    Ok(_) => {
                        err_backoff = BG_ERROR_BACKOFF_MIN;
                        poll_interval
                    }
                    Err(GcError::LeaseFenced) => {
                        err_backoff = BG_ERROR_BACKOFF_MAX;
                        BG_ERROR_BACKOFF_MAX
                    }
                    Err(_) => {
                        let d = err_backoff;
                        err_backoff = (err_backoff * 2).min(BG_ERROR_BACKOFF_MAX);
                        d
                    }
                };

                tokio::select! {
                    _ = tokio::time::sleep(sleep_for) => {}
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        PackGcHandle {
            shutdown_tx,
            join_handle,
        }
    }

    async fn run_locked<F>(
        &self,
        sweep_orphans: bool,
        cancel_flag: &AtomicBool,
        on_progress: &mut F,
    ) -> Result<GcReport, GcError>
    where
        F: FnMut(&str, u64, u64, &str),
    {
        if cancel_flag.load(Ordering::Acquire) {
            return Err(GcError::Cancelled);
        }

        let mut report = GcReport::default();

        // Step 1: Uncached Lease verification BEFORE mutating `meta.db` (including Step 0 recovery)
        // or performing any Pack GC / remote delete work.
        on_progress("gc", 0, 6, "verifying remote Lease (uncached)");
        self.verify_lease_uncached().await?;

        // Step 0: Crash recovery — roll back any interrupted `Compacting` (state = 1,
        // `cutover_commit_ns IS NULL`) Packs back to `Active` (`state = 0`).
        let meta = self.vfs.meta_store().clone();
        tokio::task::spawn_blocking(move || meta.reset_compacting_packs(None))
            .await
            .map_err(|e| GcError::Vfs(VfsError::Io(format!("gc recovery join error: {e}"))))??;

        // Crash recovery for Step 3 -> Step 5: resume any `DrainingGrace` Packs whose
        // `cutover_commit_ns IS NOT NULL` and `grace_until_ns IS NULL` at Step 4 (WAL flush)
        // followed by Step 5 (grace deadline stamp).
        let ungraced_ids = self.list_ungraced_draining_packs().await?;
        if !ungraced_ids.is_empty() {
            on_progress(
                "gc",
                3,
                6,
                "resuming Step 4/5 for draining Packs missing grace deadline",
            );
            self.flush_wal_and_stamp_grace(&ungraced_ids, &mut report)
                .await?;
        }

        if cancel_flag.load(Ordering::Acquire) {
            return Err(GcError::Cancelled);
        }

        // Candidate selection from `Active` (`state = 0`) Packs with History-Aware Rewriting
        // (HAR) fragmentation scoring so fragmented Packs are prioritized for compaction.
        let now_ns = self.vfs.clock().now_ns();
        let pack_target = self.remote.profile().pack_target_bytes;
        let active_packs = self.list_packs_by_state(PACK_STATE_ACTIVE).await?;
        let aged_non_empty_ids: Vec<PackId> = active_packs
            .iter()
            .filter(|p| {
                p.live_chunks > 0
                    && now_ns.saturating_sub(p.created_at_ns) >= self.config.min_pack_age_ns
            })
            .map(|p| p.pack_id)
            .collect();
        let har_analysis = if aged_non_empty_ids.is_empty() {
            HarPackAnalysis::default()
        } else {
            let meta = self.vfs.meta_store().clone();
            tokio::task::spawn_blocking(move || {
                meta.compute_har_pack_analysis(&aged_non_empty_ids, pack_target)
            })
            .await
            .map_err(|e| {
                GcError::Vfs(VfsError::Io(format!(
                    "compute_har_pack_analysis join error: {e}"
                )))
            })??
        };
        let (empty_packs, repack_batches) =
            self.select_candidates(&active_packs, &har_analysis.metrics, now_ns, pack_target);

        let mut newly_draining: Vec<PackId> = Vec::new();

        // Drain `live_chunks == 0` Packs directly via Step 3 (no repack needed).
        if !empty_packs.is_empty() {
            self.fire_hook(GcStepPoint::BeforeCutover)?;
            let empty_ids: Vec<PackId> = empty_packs.iter().map(|p| p.pack_id).collect();
            let meta = self.vfs.meta_store().clone();
            let outcome = tokio::task::spawn_blocking(move || {
                meta.cutover_gc_pack(GcCutoverRequest {
                    old_pack_ids: empty_ids,
                    new_pack: None,
                })
            })
            .await
            .map_err(|e| GcError::Vfs(VfsError::Io(format!("gc cutover join error: {e}"))))??;

            report.packs_empty_drained += outcome.draining_pack_ids.len();
            newly_draining.extend(outcome.draining_pack_ids);
            self.fire_hook(GcStepPoint::AfterCutoverBeforeWalFlush)?;
        }

        // Step 2 + Step 3: In-memory repack (zero Local Cache LRU pollution) + atomic cutover.
        let total_batches = repack_batches.len() as u64;
        for (idx, batch) in repack_batches.into_iter().enumerate() {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(GcError::Cancelled);
            }
            on_progress(
                "gc",
                idx as u64,
                total_batches.max(1),
                "repacking fragmented/small Packs in memory",
            );

            let batch_ids: Vec<PackId> = batch.iter().map(|p| p.pack_id).collect();
            let meta = self.vfs.meta_store().clone();
            let mark_ids = batch_ids.clone();
            tokio::task::spawn_blocking(move || meta.mark_packs_compacting(mark_ids))
                .await
                .map_err(|e| {
                    GcError::Vfs(VfsError::Io(format!("gc mark compacting join error: {e}")))
                })??;

            let step2_res = self
                .repack_batch_in_memory(&batch_ids, &har_analysis.chunk_locality, cancel_flag)
                .await;
            let new_pack_meta = match step2_res {
                Ok(meta_opt) => meta_opt,
                Err(err) => {
                    // A fenced host must perform zero further local `meta.db` writes.
                    if !matches!(err, GcError::LeaseFenced) {
                        let meta = self.vfs.meta_store().clone();
                        let rollback_ids = batch_ids.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            meta.reset_compacting_packs(Some(rollback_ids))
                        })
                        .await;
                    }
                    return Err(err);
                }
            };

            if let Err(err) = self.fire_hook(GcStepPoint::BeforeCutover) {
                let meta = self.vfs.meta_store().clone();
                let rollback_ids = batch_ids.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    meta.reset_compacting_packs(Some(rollback_ids))
                })
                .await;
                return Err(err);
            }

            let meta = self.vfs.meta_store().clone();
            let cutover_old_ids = batch_ids.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                meta.cutover_gc_pack(GcCutoverRequest {
                    old_pack_ids: cutover_old_ids,
                    new_pack: new_pack_meta,
                })
            })
            .await
            .map_err(|e| GcError::Vfs(VfsError::Io(format!("gc cutover join error: {e}"))))??;

            if outcome.new_pack_id.is_some() {
                report.new_packs_created += 1;
            }
            report.packs_compacted += outcome.draining_pack_ids.len();
            report.chunks_migrated += outcome.migrated_chunks as usize;
            report.bytes_migrated = report
                .bytes_migrated
                .saturating_add(outcome.migrated_raw_bytes);
            newly_draining.extend(outcome.draining_pack_ids);

            self.fire_hook(GcStepPoint::AfterCutoverBeforeWalFlush)?;
        }

        // Step 4 + Step 5: Force remote WAL replication and stamp `grace_until_ns = ack_time + 24h`.
        if !newly_draining.is_empty() {
            on_progress(
                "gc",
                4,
                6,
                "flushing metadata WAL and stamping Pack grace deadline",
            );
            self.flush_wal_and_stamp_grace(&newly_draining, &mut report)
                .await?;
        }

        if cancel_flag.load(Ordering::Acquire) {
            return Err(GcError::Cancelled);
        }

        // Step 6: Safe deletion barrier + uncached `verify_lease()` immediately before `DELETE`.
        on_progress(
            "gc",
            5,
            6,
            "evaluating grace-expired Packs for safe deletion",
        );
        self.delete_grace_expired_packs(&mut report).await?;

        // Optional epoch-safe orphan sweep.
        if sweep_orphans {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(GcError::Cancelled);
            }
            on_progress("gc", 6, 6, "running epoch-safe orphan Pack sweep");
            self.sweep_orphans(&mut report).await?;
        }

        Ok(report)
    }

    fn fire_hook(&self, point: GcStepPoint) -> Result<(), GcError> {
        if let Some(ref hook) = self.step_hook {
            hook(point)?;
        }
        Ok(())
    }

    async fn verify_lease_uncached(&self) -> Result<(), GcError> {
        match self.lease_manager.verify_lease_uncached().await {
            Ok(_) => {
                if let Some(ref slot) = self.auth_error {
                    *slot.write() = None;
                }
                if let Some(ref cb) = self.circuit_breaker {
                    cb.record_external_success();
                }
                Ok(())
            }
            Err(LeaseError::Fenced { .. }) => Err(GcError::LeaseFenced),
            Err(LeaseError::Remote(rerr)) => {
                if let RemoteError::InvalidGrant(ref msg) = rerr
                    && let Some(ref slot) = self.auth_error
                {
                    *slot.write() = Some(format!("invalid_grant: {msg}"));
                }
                if let Some(ref cb) = self.circuit_breaker {
                    cb.record_external_remote_error(&rerr);
                }
                Err(GcError::Lease(LeaseError::Remote(rerr)))
            }
            Err(e) => Err(GcError::Lease(e)),
        }
    }

    async fn verify_lease_for_upload(&self) -> Result<(), GcError> {
        match self.lease_manager.verify_lease_for_upload().await {
            Ok(()) => {
                if let Some(ref slot) = self.auth_error {
                    *slot.write() = None;
                }
                if let Some(ref cb) = self.circuit_breaker {
                    cb.record_external_success();
                }
                Ok(())
            }
            Err(LeaseError::Fenced { .. }) => Err(GcError::LeaseFenced),
            Err(LeaseError::Remote(rerr)) => {
                if let RemoteError::InvalidGrant(ref msg) = rerr
                    && let Some(ref slot) = self.auth_error
                {
                    *slot.write() = Some(format!("invalid_grant: {msg}"));
                }
                if let Some(ref cb) = self.circuit_breaker {
                    cb.record_external_remote_error(&rerr);
                }
                Err(GcError::Lease(LeaseError::Remote(rerr)))
            }
            Err(e) => Err(GcError::Lease(e)),
        }
    }

    async fn delete_batch_checked(&self, paths: &[&str]) -> Result<usize, GcError> {
        match self.lease_manager.delete_batch_checked(paths).await {
            Ok(n) => {
                if let Some(ref slot) = self.auth_error {
                    *slot.write() = None;
                }
                if let Some(ref cb) = self.circuit_breaker {
                    cb.record_external_success();
                }
                Ok(n)
            }
            Err(LeaseError::Fenced { .. }) => Err(GcError::LeaseFenced),
            Err(LeaseError::Remote(rerr)) => {
                if let RemoteError::InvalidGrant(ref msg) = rerr
                    && let Some(ref slot) = self.auth_error
                {
                    *slot.write() = Some(format!("invalid_grant: {msg}"));
                }
                if let Some(ref cb) = self.circuit_breaker {
                    cb.record_external_remote_error(&rerr);
                }
                Err(GcError::Lease(LeaseError::Remote(rerr)))
            }
            Err(e) => Err(GcError::Lease(e)),
        }
    }

    async fn list_packs_by_state(&self, state: i64) -> Result<Vec<PackRow>, GcError> {
        let meta = self.vfs.meta_store().clone();
        tokio::task::spawn_blocking(move || meta.list_packs_by_state(state))
            .await
            .map_err(|e| {
                GcError::Vfs(VfsError::Io(format!("list_packs_by_state join error: {e}")))
            })?
            .map_err(GcError::Vfs)
    }

    async fn list_ungraced_draining_packs(&self) -> Result<Vec<PackId>, GcError> {
        let draining = self.list_packs_by_state(PACK_STATE_DRAINING_GRACE).await?;
        Ok(draining
            .into_iter()
            .filter(|p| p.cutover_commit_ns.is_some() && p.grace_until_ns.is_none())
            .map(|p| p.pack_id)
            .collect())
    }

    fn select_candidates(
        &self,
        active_packs: &[PackRow],
        har_metrics: &HashMap<PackId, PackFragmentationMetrics>,
        now_ns: i64,
        pack_target: u64,
    ) -> (Vec<PackRow>, Vec<Vec<PackRow>>) {
        let mut empty_packs = Vec::new();
        let mut priority_packs: Vec<(PackRow, f64)> = Vec::new();
        let mut small_candidates: Vec<(PackRow, f64)> = Vec::new();
        let mut total_small_count = 0usize;

        let small_threshold = ((pack_target as f64) * self.config.small_pack_ratio) as u64;

        for &p in active_packs {
            if p.live_chunks == 0 {
                empty_packs.push(p);
                continue;
            }

            let age_ns = now_ns.saturating_sub(p.created_at_ns);
            if age_ns < self.config.min_pack_age_ns {
                continue;
            }

            let metrics = har_metrics.get(&p.pack_id).copied().unwrap_or_default();
            let har_score = har_fragmentation_score(&p, &metrics, pack_target);

            let is_sparse = p.payload_raw_bytes > 0
                && (p.live_raw_bytes as f64) / (p.payload_raw_bytes as f64)
                    < self.config.live_ratio_threshold;
            let is_fragmented = har_score >= self.config.fragmentation_score_threshold;
            let is_small = p.payload_raw_bytes < small_threshold;

            if is_small {
                total_small_count += 1;
            }

            if is_sparse || is_fragmented {
                priority_packs.push((p, har_score));
                continue;
            }

            if is_small {
                small_candidates.push((p, har_score));
            }
        }

        let mut to_repack = priority_packs;
        if total_small_count >= self.config.min_small_packs {
            to_repack.extend(small_candidates);
        }

        if to_repack.is_empty() {
            return (empty_packs, Vec::new());
        }

        // Prioritize the most fragmented Packs first (descending HAR fragmentation score),
        // breaking ties deterministically by `(created_at_ns ASC, pack_id ASC)`.
        to_repack.sort_by(|(pa, sa), (pb, sb)| {
            sb.total_cmp(sa)
                .then_with(|| pa.created_at_ns.cmp(&pb.created_at_ns))
                .then_with(|| pa.pack_id.cmp(&pb.pack_id))
        });

        // Group repacking candidates into `pack_target`-sized batches so fragmented and small
        // Packs coalesce into well-sized `P_new` Packs.
        let mut batches: Vec<Vec<(PackRow, f64)>> = Vec::new();
        let mut cur_batch: Vec<(PackRow, f64)> = Vec::new();
        let mut cur_live_bytes: u64 = 0;

        for (p, score) in to_repack {
            if !cur_batch.is_empty()
                && cur_live_bytes.saturating_add(p.live_raw_bytes) > pack_target
            {
                batches.push(std::mem::take(&mut cur_batch));
                cur_live_bytes = 0;
            }
            cur_live_bytes = cur_live_bytes.saturating_add(p.live_raw_bytes);
            cur_batch.push((p, score));
        }
        if !cur_batch.is_empty() {
            batches.push(cur_batch);
        }

        // Drop any trailing 1-Pack batch unless that single Pack is itself sparse or meets the
        // HAR fragmentation threshold.
        if let Some(last) = batches.last()
            && last.len() == 1
        {
            let (p, score) = last[0];
            let is_sparse = p.payload_raw_bytes > 0
                && (p.live_raw_bytes as f64) / (p.payload_raw_bytes as f64)
                    < self.config.live_ratio_threshold;
            let is_fragmented = score >= self.config.fragmentation_score_threshold;
            if !is_sparse && !is_fragmented {
                batches.pop();
            }
        }

        if let Some(limit) = self.config.max_repack_batches {
            batches.truncate(limit);
        }

        let pack_batches: Vec<Vec<PackRow>> = batches
            .into_iter()
            .map(|b| b.into_iter().map(|(p, _)| p).collect())
            .collect();

        (empty_packs, pack_batches)
    }

    /// Step 2: Read live Chunks of `batch_pack_ids` directly into memory WITHOUT touching
    /// `Local Cache` LRU (`last_access_ns`), hot RAM `Chunk` cache insertion, `local_chunks`, or
    /// `SpaceManager`; coalesce remote Range-GETs per `(epoch, pack_id)` with bounded background
    /// concurrency and batch-decode via `CodecPool`; order repacked live Chunks by
    /// `(parent_inode, inode, logical_offset)` to restore contiguous file/directory locality in
    /// `P_new`, encode `P_new`, and upload `P_new` with an immutable retry buffer on
    /// `RemoteLane::Background`.
    async fn repack_batch_in_memory(
        &self,
        batch_pack_ids: &[PackId],
        chunk_locality: &HashMap<ChunkId, ChunkLocalityHint>,
        cancel_flag: &AtomicBool,
    ) -> Result<Option<GcNewPackMeta>, GcError> {
        let meta = self.vfs.meta_store().clone();
        let ids_owned = batch_pack_ids.to_vec();
        let mut live_locs: Vec<ChunkLocation> =
            tokio::task::spawn_blocking(move || meta.list_live_chunks_in_packs(&ids_owned))
                .await
                .map_err(|e| {
                    GcError::Vfs(VfsError::Io(format!("list_live_chunks join error: {e}")))
                })??;

        if live_locs.is_empty() {
            return Ok(None);
        }

        // Order live Chunks for `P_new` by `(parent_inode, inode, logical_offset)` (falling back
        // to `(pack_id, pack_offset)` for any unmapped Chunk) so repacking fragmented Packs
        // restores contiguous directory/file locality inside `P_new`.
        live_locs.sort_by_key(|loc| {
            let hint = chunk_locality.get(&loc.chunk_id).copied();
            match hint {
                Some(h) if h.inode != 0 => (
                    0u8,
                    h.parent_inode,
                    h.inode,
                    h.logical_offset,
                    loc.pack_id,
                    loc.pack_offset,
                ),
                _ => (1u8, 0, 0, 0, loc.pack_id, loc.pack_offset),
            }
        });

        for loc in &live_locs {
            loc.pack_offset
                .checked_add(u64::from(loc.pack_enc_len))
                .ok_or_else(|| {
                    GcError::Bpack(BpackError::InvalidChunkRecord(
                        "chunk range overflow".into(),
                    ))
                })?;
        }

        let keys = self.vfs.keys().clone();
        let local_cache = self.vfs.local_cache().clone();
        let loc_index: HashMap<ChunkId, usize> = live_locs
            .iter()
            .enumerate()
            .map(|(idx, loc)| (loc.chunk_id, idx))
            .collect();
        let mut ordered_payloads: Vec<Option<(ChunkId, Vec<u8>)>> = vec![None; live_locs.len()];
        let mut remote_locs: Vec<ChunkLocation> = Vec::new();

        // Pass 1: Read already-cached local copies via the RAM-cache-bypassing path (single
        // striped read guard per Chunk, zero RAM-cache insertion/eviction, zero `last_access_ns`
        // or `ChunkFdCache` pollution).
        type LocalReadSplit = (Vec<(ChunkId, Vec<u8>)>, Vec<ChunkLocation>);
        for batch in live_locs.chunks(GC_LOCAL_READ_BATCH_SIZE) {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(GcError::Cancelled);
            }
            let batch_owned = batch.to_vec();
            let lc = local_cache.clone();
            let k_local = keys.clone();
            let (local_hits, local_misses) =
                tokio::task::spawn_blocking(move || -> Result<LocalReadSplit, VfsError> {
                    let mut hits = Vec::new();
                    let mut misses = Vec::new();
                    for loc in batch_owned {
                        match lc.read_chunk_all_bypass_ram_cache(&loc.chunk_id)? {
                            Some(bytes) if k_local.chunk_id(&bytes) == loc.chunk_id => {
                                hits.push((loc.chunk_id, bytes));
                            }
                            _ => misses.push(loc),
                        }
                    }
                    Ok((hits, misses))
                })
                .await
                .map_err(|e| {
                    GcError::Vfs(VfsError::Io(format!(
                        "read_chunk_all_bypass_ram_cache join error: {e}"
                    )))
                })??;
            for (cid, bytes) in local_hits {
                if let Some(&idx) = loc_index.get(&cid) {
                    ordered_payloads[idx] = Some((cid, bytes));
                }
            }
            remote_locs.extend(local_misses);
        }

        // Pass 2: Coalesce missing live Chunks per `(epoch, pack_id)`, download directly into
        // memory on `RemoteLane::Background` with bounded concurrency, and batch-decode via the
        // persistent `CodecPool` (preserving ADR-0002 AEAD/AAD + keyed BLAKE3 verification).
        if !remote_locs.is_empty() {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(GcError::Cancelled);
            }
            let max_gap = self.remote.profile().max_coalesce_gap_bytes;
            let mut runs = plan_coalesced_runs(&remote_locs, max_gap);
            runs.sort_by_key(|r| (r.created_epoch, r.pack_id, r.range_start));

            let max_concurrent =
                (self.remote.profile().max_hydrates / 4).clamp(2, GC_REPACK_MAX_CONCURRENT_RUNS);
            let remote = self.remote.clone();
            let auth_error = self.auth_error.clone();
            let circuit_breaker = self.circuit_breaker.clone();

            let run_futs = runs.into_iter().map(|run| {
                let remote = remote.clone();
                let keys = keys.clone();
                let auth_error = auth_error.clone();
                let circuit_breaker = circuit_breaker.clone();
                async move {
                    if cancel_flag.load(Ordering::Acquire) {
                        return Err(GcError::Cancelled);
                    }
                    let remote_path = pack_remote_path(run.created_epoch, run.pack_id);
                    let buf = match with_remote_lane(
                        RemoteLane::Background,
                        remote.get_range(&remote_path, run.range_start..run.range_end),
                    )
                    .await
                    {
                        Ok(b) => {
                            if let Some(ref slot) = auth_error {
                                *slot.write() = None;
                            }
                            if let Some(ref cb) = circuit_breaker {
                                cb.record_external_success();
                            }
                            b
                        }
                        Err(err) => {
                            if let RemoteError::InvalidGrant(ref msg) = err
                                && let Some(ref slot) = auth_error
                            {
                                *slot.write() = Some(format!("invalid_grant: {msg}"));
                            }
                            if let Some(ref cb) = circuit_breaker {
                                cb.record_external_remote_error(&err);
                            }
                            return Err(GcError::Remote(err));
                        }
                    };

                    if cancel_flag.load(Ordering::Acquire) {
                        return Err(GcError::Cancelled);
                    }

                    let pack_id = run.pack_id;
                    let run_start = run.range_start;
                    let run_chunks = run.chunks;
                    tokio::task::spawn_blocking(
                        move || -> Result<Vec<(ChunkId, Vec<u8>)>, GcError> {
                            let mut records: Vec<(ChunkId, u64, &[u8])> =
                                Vec::with_capacity(run_chunks.len());
                            for loc in &run_chunks {
                                let rel_start = loc
                                    .pack_offset
                                    .checked_sub(run_start)
                                    .and_then(|v| usize::try_from(v).ok())
                                    .ok_or_else(|| {
                                        GcError::Bpack(BpackError::InvalidChunkRecord(
                                            "chunk offset precedes coalesced run start".into(),
                                        ))
                                    })?;
                                let rel_end = rel_start
                                    .checked_add(loc.pack_enc_len as usize)
                                    .ok_or_else(|| {
                                        GcError::Bpack(BpackError::InvalidChunkRecord(
                                            "chunk range overflow in coalesced run".into(),
                                        ))
                                    })?;
                                if rel_end > buf.len() {
                                    return Err(GcError::Bpack(BpackError::InvalidChunkRecord(
                                        format!(
                                            "coalesced Range-GET response truncated (need {rel_end}, got {})",
                                            buf.len()
                                        ),
                                    )));
                                }
                                records.push((
                                    loc.chunk_id,
                                    loc.pack_offset,
                                    &buf[rel_start..rel_end],
                                ));
                            }
                            decode_chunk_records_parallel(&keys, pack_id, &records)
                                .map_err(GcError::Bpack)
                        },
                    )
                    .await
                    .map_err(|e| {
                        GcError::Vfs(VfsError::Io(format!(
                            "decode_chunk_records_parallel join error: {e}"
                        )))
                    })?
                }
            });

            let mut stream = futures::stream::iter(run_futs).buffer_unordered(max_concurrent);
            while let Some(res) = stream.next().await {
                for (cid, bytes) in res? {
                    if let Some(&idx) = loc_index.get(&cid) {
                        ordered_payloads[idx] = Some((cid, bytes));
                    }
                }
                if cancel_flag.load(Ordering::Acquire) {
                    return Err(GcError::Cancelled);
                }
            }
        }

        // Preserve `live_locs`'s deterministic `(parent_inode, inode, logical_offset)` locality
        // order so `P_new` restores contiguous directory/file locality regardless of local/remote
        // split or async completion order.
        let chunk_payloads: Vec<(ChunkId, Vec<u8>)> = ordered_payloads
            .into_iter()
            .map(|slot| {
                slot.ok_or_else(|| {
                    GcError::Vfs(VfsError::Io(
                        "missing decoded Chunk payload during Pack GC repack".into(),
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        if cancel_flag.load(Ordering::Acquire) {
            return Err(GcError::Cancelled);
        }

        // Verify Lease (burst-cached) before each `P_new` upload in multi-batch Step 2.
        self.verify_lease_for_upload().await?;

        let new_pack_id = PackId::new_v7_at_ns(self.vfs.clock().now_ns());
        let local_epoch = self.lease_manager.local_epoch();
        let k_enc = keys.clone();
        let encoded = tokio::task::spawn_blocking(move || {
            let slices: Vec<(ChunkId, &[u8])> = chunk_payloads
                .iter()
                .map(|(cid, bytes)| (*cid, bytes.as_slice()))
                .collect();
            encode_pack(&k_enc, new_pack_id, &slices)
        })
        .await
        .map_err(|e| GcError::Vfs(VfsError::Io(format!("encode_pack join error: {e}"))))??;

        let remote_path = pack_remote_path(local_epoch, encoded.pack_id);
        let total_bytes = encoded.bytes.len() as u64;
        self.upload_background_immutable(&remote_path, Bytes::from(encoded.bytes), cancel_flag)
            .await?;

        Ok(Some(GcNewPackMeta {
            pack_id: encoded.pack_id,
            created_epoch: local_epoch,
            total_bytes,
            payload_raw_bytes: encoded.payload_raw_bytes,
            entries: encoded.entries,
        }))
    }

    async fn upload_background_immutable(
        &self,
        remote_path: &str,
        immutable_bytes: Bytes,
        cancel_flag: &AtomicBool,
    ) -> Result<(), GcError> {
        let mut attempt = 0usize;
        loop {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(GcError::Cancelled);
            }
            // `Bytes::clone()` is an O(1) refcount bump: retries reuse exact immutable bytes.
            let res = with_remote_lane(
                RemoteLane::Background,
                self.remote.put_bytes(remote_path, immutable_bytes.clone()),
            )
            .await;
            match res {
                Ok(()) => {
                    if let Some(ref cb) = self.circuit_breaker {
                        cb.record_external_success();
                    }
                    if let Some(ref slot) = self.auth_error {
                        *slot.write() = None;
                    }
                    return Ok(());
                }
                Err(err) => {
                    if let RemoteError::InvalidGrant(ref msg) = err
                        && let Some(ref slot) = self.auth_error
                    {
                        *slot.write() = Some(format!("invalid_grant: {msg}"));
                    }
                    if let Some(ref cb) = self.circuit_breaker {
                        cb.record_external_remote_error(&err);
                    }
                    if attempt >= self.config.max_upload_retries
                        || !err.is_transport_or_availability()
                    {
                        return Err(GcError::Remote(err));
                    }
                    let shift = attempt.min(6) as u32;
                    let delay = self.config.retry_base_backoff.saturating_mul(1u32 << shift);
                    attempt += 1;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if cancel_flag.load(Ordering::Acquire) {
                        return Err(GcError::Cancelled);
                    }
                    self.lease_manager.invalidate_verify_cache();
                    self.verify_lease_uncached().await?;
                }
            }
        }
    }

    /// Step 4 (force remote WAL flush) + Step 5 (stamp `grace_until_ns = remote_wal_ack_time + 24h`).
    async fn flush_wal_and_stamp_grace(
        &self,
        draining_ids: &[PackId],
        report: &mut GcReport,
    ) -> Result<(), GcError> {
        if draining_ids.is_empty() {
            return Ok(());
        }

        // Step 4: Force remote WAL replication so `DrainingGrace` + `P_new` are remotely durable.
        match self.replicator.flush().await {
            Ok(_) => {}
            Err(ReplicatorError::LeaseFenced)
            | Err(ReplicatorError::Lease(LeaseError::Fenced { .. })) => {
                return Err(GcError::LeaseFenced);
            }
            Err(e) => return Err(GcError::Replicator(e)),
        }
        self.fire_hook(GcStepPoint::AfterWalFlushBeforeGraceStamp)?;

        // Step 5: Capture remote WAL ACK time AFTER `Replicator::flush()` succeeds and stamp grace.
        let remote_wal_ack_time = self.vfs.clock().now_ns();
        let grace_until_ns = remote_wal_ack_time.saturating_add(self.config.grace_period_ns);
        let meta = self.vfs.meta_store().clone();
        let ids = draining_ids.to_vec();
        let stamped =
            tokio::task::spawn_blocking(move || meta.stamp_packs_grace(ids, grace_until_ns))
                .await
                .map_err(|e| {
                    GcError::Vfs(VfsError::Io(format!("stamp_packs_grace join error: {e}")))
                })??;

        report.packs_grace_stamped += stamped;
        self.fire_hook(GcStepPoint::AfterGraceStampBeforeDelete)?;
        Ok(())
    }

    /// Step 6: Evaluate grace-expired `DrainingGrace` Packs against the retained-snapshot barrier,
    /// run an uncached `verify_lease()` immediately before remote `DELETE`, and remove rows from `meta.db`.
    async fn delete_grace_expired_packs(&self, report: &mut GcReport) -> Result<(), GcError> {
        let now_ns = self.vfs.clock().now_ns();
        let draining = self.list_packs_by_state(PACK_STATE_DRAINING_GRACE).await?;
        let grace_expired: Vec<PackRow> = draining
            .into_iter()
            .filter(|p| {
                p.cutover_commit_ns.is_some() && p.grace_until_ns.is_some_and(|g| now_ns >= g)
            })
            .collect();

        if grace_expired.is_empty() {
            return Ok(());
        }

        let local_epoch = self.lease_manager.local_epoch();
        let local_holder = self.lease_manager.local_holder_id();
        let volume_id = self.vfs.meta_store().volume_id();
        let keys = self.vfs.keys().clone();

        let local_cache = self.vfs.local_cache().clone();
        let scratch_root = local_cache.data_dir().join("tmp");
        let retained =
            list_retained_snapshots(self.remote.as_ref(), volume_id, &keys, local_epoch).await?;
        prune_obsolete_snapshot_pack_cache(&local_cache, &retained).await;

        let current_epoch_snaps: Vec<&RetainedSnapshot> = retained
            .iter()
            .filter(|s| s.epoch == local_epoch && s.holder_id == local_holder)
            .collect();

        // Cache of resolved referenced `PackId`s for every older-epoch / other-holder retained
        // snapshot so each is inspected at most once (without trusting cross-host wall clocks).
        let mut older_snap_packs_cache: HashMap<(u64, Uuid, u64), HashSet<PackId>> = HashMap::new();

        let mut eligible: Vec<PackRow> = Vec::new();
        for p in grace_expired {
            let cutover_ns = p.cutover_commit_ns.expect("filtered above");

            // Require at least one retained snapshot in the CURRENT epoch/holder AND require
            // EVERY retained snapshot in the current epoch/holder to strictly post-date
            // `cutover_commit_ns` (both timestamps are strictly totally ordered on MetaStore's
            // single writer thread).
            if current_epoch_snaps.is_empty()
                || !current_epoch_snaps
                    .iter()
                    .all(|s| s.manifest.created_at_ns > cutover_ns)
            {
                report.packs_deferred_by_snapshot_barrier += 1;
                continue;
            }

            // For ANY retained snapshot from an older epoch or other holder (`<= local_epoch`),
            // ALWAYS inspect it for `p.pack_id` without trusting cross-host wall clocks.
            let mut blocked_by_older_snap = false;
            for snap in retained
                .iter()
                .filter(|s| !(s.epoch == local_epoch && s.holder_id == local_holder))
            {
                let key = (snap.epoch, snap.holder_id, snap.snap_gen);
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    older_snap_packs_cache.entry(key)
                {
                    let pack_ids = collect_snapshot_referenced_packs(
                        self.remote.as_ref(),
                        &local_cache,
                        volume_id,
                        &keys,
                        snap,
                        &scratch_root,
                    )
                    .await?;
                    entry.insert(pack_ids);
                }
                if older_snap_packs_cache
                    .get(&key)
                    .is_some_and(|set| set.contains(&p.pack_id))
                {
                    blocked_by_older_snap = true;
                    break;
                }
            }

            if blocked_by_older_snap {
                report.packs_deferred_by_snapshot_barrier += 1;
                continue;
            }

            eligible.push(p);
        }

        if eligible.is_empty() {
            return Ok(());
        }

        self.fire_hook(GcStepPoint::BeforeRemoteDelete)?;

        let remote_paths: Vec<String> = eligible
            .iter()
            .map(|p| pack_remote_path(p.created_epoch, p.pack_id))
            .collect();
        let path_refs: Vec<&str> = remote_paths.iter().map(String::as_str).collect();

        // Mandatory uncached `verify_lease()` immediately before remote `DELETE`.
        let _ = self.delete_batch_checked(&path_refs).await?;

        let deleted_ids: Vec<PackId> = eligible.iter().map(|p| p.pack_id).collect();
        let meta = self.vfs.meta_store().clone();
        let removed = tokio::task::spawn_blocking(move || meta.delete_drained_packs(deleted_ids))
            .await
            .map_err(|e| {
                GcError::Vfs(VfsError::Io(format!(
                    "delete_drained_packs join error: {e}"
                )))
            })??;
        report.packs_deleted += removed;

        Ok(())
    }

    /// Epoch-safe orphan sweep:
    /// 1. Runs uncached `verify_lease_uncached()` FIRST.
    /// 2. Lists `packs/` and strictly ignores any `created_epoch > local.lease_epoch` or unparseable names.
    /// 3. Requires age strictly `> 24h` (via deterministic UUIDv7 `PackId::timestamp_ns()`).
    /// 4. Collects all referenced `PackId`s from local `meta.db` AND every retained snapshot
    ///    (plus `.bwal`s) of epochs `<= local.lease_epoch` (aborting conservatively on any snapshot error).
    /// 5. Deletes ONLY unreferenced orphans via `LeaseManager::delete_batch_checked` (uncached
    ///    `verify_lease()` immediately before remote `DELETE`).
    async fn sweep_orphans(&self, report: &mut GcReport) -> Result<(), GcError> {
        // Uncached Lease verification FIRST.
        self.verify_lease_uncached().await?;

        let local_epoch = self.lease_manager.local_epoch();
        let now_ns = self.vfs.clock().now_ns();
        let volume_id = self.vfs.meta_store().volume_id();
        let keys = self.vfs.keys().clone();

        let pack_paths =
            with_remote_lane(RemoteLane::Background, self.remote.list("packs/")).await?;

        let mut aged_candidates: Vec<(String, PackId)> = Vec::new();
        for raw_path in pack_paths {
            let canonical = raw_path.trim_start_matches('/');
            let Some((epoch, pack_id)) = parse_pack_remote_path(canonical) else {
                continue;
            };
            if epoch > local_epoch {
                report.orphans_skipped_newer_epoch += 1;
                continue;
            }
            let Some(created_ns) = pack_id.timestamp_ns() else {
                report.orphans_skipped_too_young += 1;
                continue;
            };
            if now_ns.saturating_sub(created_ns) <= self.config.orphan_min_age_ns {
                report.orphans_skipped_too_young += 1;
                continue;
            }
            aged_candidates.push((canonical.to_string(), pack_id));
        }

        if aged_candidates.is_empty() {
            return Ok(());
        }

        // Check local `meta.db` references FIRST so we short-circuit before listing/downloading
        // retained snapshots when all aged `<= local_epoch` remote Packs are already referenced locally.
        let meta = self.vfs.meta_store().clone();
        let local_referenced: HashSet<PackId> =
            tokio::task::spawn_blocking(move || meta.list_all_referenced_pack_ids())
                .await
                .map_err(|e| {
                    GcError::Vfs(VfsError::Io(format!(
                        "list_all_referenced_pack_ids join error: {e}"
                    )))
                })??;

        let mut unreferenced_locally: Vec<(String, PackId)> = Vec::new();
        for (path, pack_id) in aged_candidates {
            if local_referenced.contains(&pack_id) {
                report.orphans_skipped_referenced += 1;
            } else {
                unreferenced_locally.push((path, pack_id));
            }
        }

        if unreferenced_locally.is_empty() {
            return Ok(());
        }

        let local_cache = self.vfs.local_cache().clone();
        let scratch_root = local_cache.data_dir().join("tmp");
        let mut snap_referenced: HashSet<PackId> = HashSet::new();
        let retained =
            list_retained_snapshots(self.remote.as_ref(), volume_id, &keys, local_epoch).await?;
        prune_obsolete_snapshot_pack_cache(&local_cache, &retained).await;
        for snap in &retained {
            let snap_packs = collect_snapshot_referenced_packs(
                self.remote.as_ref(),
                &local_cache,
                volume_id,
                &keys,
                snap,
                &scratch_root,
            )
            .await?;
            snap_referenced.extend(snap_packs);
        }

        let mut to_delete: Vec<String> = Vec::new();
        for (path, pack_id) in unreferenced_locally {
            if snap_referenced.contains(&pack_id) {
                report.orphans_skipped_referenced += 1;
            } else {
                to_delete.push(path);
            }
        }

        if to_delete.is_empty() {
            return Ok(());
        }

        let path_refs: Vec<&str> = to_delete.iter().map(String::as_str).collect();
        let deleted = self.delete_batch_checked(&path_refs).await?;
        report.orphans_swept += deleted;

        Ok(())
    }
}

/// Discover and AEAD-verify all retained complete snapshots across verified Lease epochs
/// `<= max_epoch` on `RemoteLane::Background`.
async fn list_retained_snapshots(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
    max_epoch: u64,
) -> Result<Vec<RetainedSnapshot>, GcError> {
    with_remote_lane(RemoteLane::Background, async {
        let mut leases = list_verified_leases(remote, volume_id, keys).await?;
        leases.retain(|l| l.epoch <= max_epoch);

        let mut out = Vec::new();
        for lease in leases {
            let prefix = snapshots_prefix(lease.epoch, lease.holder_id);
            let paths = match remote.list(&prefix).await {
                Ok(p) => p,
                Err(RemoteError::NotFound(_)) => continue,
                Err(e) => return Err(GcError::Remote(e)),
            };

            let mut manifest_gens: BTreeSet<u64> = BTreeSet::new();
            let mut data_gens: BTreeSet<u64> = BTreeSet::new();
            for p in &paths {
                if let Some(g) = parse_snapshot_manifest_gen(lease.epoch, lease.holder_id, p) {
                    manifest_gens.insert(g);
                } else if let Some(g) = parse_snapshot_data_gen(lease.epoch, lease.holder_id, p) {
                    data_gens.insert(g);
                }
            }

            for snap_gen in manifest_gens {
                if !data_gens.contains(&snap_gen) {
                    continue;
                }
                let manifest_path = snapshot_manifest_path(lease.epoch, lease.holder_id, snap_gen);
                let raw = match remote.get(&manifest_path).await {
                    Ok(b) => b,
                    Err(RemoteError::NotFound(_)) => continue,
                    Err(e) => return Err(GcError::Remote(e)),
                };
                let manifest =
                    SnapshotManifest::decrypt(&manifest_path, &raw, keys).map_err(|e| {
                        GcError::RetainedSnapshotError(format!(
                            "failed to decrypt snapshot manifest '{manifest_path}': {e}"
                        ))
                    })?;
                if manifest.volume_id != volume_id
                    || manifest.epoch != lease.epoch
                    || manifest.holder_id != lease.holder_id
                    || manifest.snap_gen != snap_gen
                {
                    return Err(GcError::RetainedSnapshotError(format!(
                        "snapshot manifest '{manifest_path}' metadata mismatch"
                    )));
                }
                out.push(RetainedSnapshot {
                    epoch: lease.epoch,
                    holder_id: lease.holder_id,
                    snap_gen,
                    manifest,
                });
            }
        }

        Ok(out)
    })
    .await
}

async fn prune_obsolete_snapshot_pack_cache(
    local_cache: &Arc<LocalCache>,
    retained: &[RetainedSnapshot],
) {
    let live_keys: Vec<(u64, Uuid, u64, String)> = retained
        .iter()
        .map(|s| {
            (
                s.epoch,
                s.holder_id,
                s.snap_gen,
                s.manifest.bsnap_blake3_hex.clone(),
            )
        })
        .collect();
    let lc = Arc::clone(local_cache);
    let _ = tokio::task::spawn_blocking(move || lc.prune_retained_snapshot_packs(&live_keys)).await;
}

/// Collect all `PackId`s referenced by a retained snapshot and its contiguous `.bwal` chain.
///
/// Fast path (`OPT-17`): consults immutable cached entries in `local.db` keyed by
/// `(epoch, holder_id, snap_gen, bwal_seq)` (bound to the authenticated `bsnap_blake3_hex`),
/// reads AEAD-authenticated `SnapshotManifest::referenced_pack_ids` without downloading `.bsnap`,
/// and decodes only uncached `.bwal` v2 objects via `decode_bwal_header` (verifying AEAD +
/// sequence/frame/salt continuity) before persisting immutable results into `local.db`.
///
/// Legacy fallback: if the manifest lacks `referenced_pack_ids` (and `bwal_seq == 0` is uncached)
/// OR any uncached `.bwal` is legacy v1 (`referenced_pack_ids == None`), conservatively downloads
/// and replays `.bsnap` + contiguous `.bwal`s in a `0700` scratch directory under `<data_dir>/tmp/`
/// and caches the resulting immutable per-object `PackId`s in `local.db`. Any corruption,
/// authentication failure, sequence gap, or continuity mismatch aborts conservatively.
async fn collect_snapshot_referenced_packs(
    remote: &dyn RemoteStore,
    local_cache: &Arc<LocalCache>,
    volume_id: VolumeId,
    keys: &VolumeKeys,
    snap: &RetainedSnapshot,
    scratch_root: &Path,
) -> Result<HashSet<PackId>, GcError> {
    // 1. List and verify strict `.bwal` sequence contiguity (`1..=N`) up front.
    let wal_prefix = bwal_dir_prefix(snap.epoch, snap.holder_id, snap.snap_gen);
    let wal_paths = match with_remote_lane(RemoteLane::Background, remote.list(&wal_prefix)).await {
        Ok(p) => p,
        Err(RemoteError::NotFound(_)) => Vec::new(),
        Err(e) => return Err(GcError::Remote(e)),
    };

    let mut seq_to_path: BTreeMap<u64, String> = BTreeMap::new();
    for p in wal_paths {
        if let Some(seq) = parse_bwal_seq(snap.epoch, snap.holder_id, snap.snap_gen, &p) {
            seq_to_path.insert(
                seq,
                bwal_remote_path(snap.epoch, snap.holder_id, snap.snap_gen, seq),
            );
        }
    }

    let mut contiguous_bwals: Vec<(u64, String)> = Vec::with_capacity(seq_to_path.len());
    for (expected_seq, (seq, path)) in (1u64..).zip(seq_to_path) {
        if seq != expected_seq {
            return Err(GcError::RetainedSnapshotError(format!(
                "retained .bwal sequence gap for snapshot gen {}: expected seq {expected_seq}, found {seq}",
                snap.snap_gen
            )));
        }
        contiguous_bwals.push((seq, path));
    }

    // 2. Load any previously verified immutable entries from `local.db`.
    let lc = Arc::clone(local_cache);
    let epoch = snap.epoch;
    let holder_id = snap.holder_id;
    let snap_gen = snap.snap_gen;
    let bsnap_digest = snap.manifest.bsnap_blake3_hex.clone();
    let cached = tokio::task::spawn_blocking(move || {
        lc.load_retained_snapshot_packs(epoch, holder_id, snap_gen, &bsnap_digest)
    })
    .await
    .map_err(|e| {
        GcError::Vfs(VfsError::Io(format!(
            "load_retained_snapshot_packs join error: {e}"
        )))
    })??;

    // 3. Try the zero-replay authenticated fast path before touching `.bsnap`.
    let mut newly_cached: Vec<CachedSnapshotPackEntry> = Vec::new();
    let mut fast_pack_ids: HashSet<PackId> = HashSet::new();
    let mut needs_full_replay = false;
    let mut initial_page_size: Option<u32> = None;

    if let Some(base_entry) = cached.get(&0)
        && is_valid_sqlite_page_size(base_entry.page_size)
    {
        initial_page_size = Some(base_entry.page_size);
    }

    if let Some(ref manifest_pack_ids) = snap.manifest.referenced_pack_ids {
        fast_pack_ids.extend(manifest_pack_ids.iter().copied());
        if !cached.contains_key(&0) {
            newly_cached.push(CachedSnapshotPackEntry {
                bwal_seq: 0,
                page_size: 0,
                first_frame: 0,
                last_frame: 0,
                wal_salt1: 0,
                wal_salt2: 0,
                pack_ids: manifest_pack_ids.clone(),
            });
        }
    } else if let Some(base_entry) = cached.get(&0) {
        fast_pack_ids.extend(base_entry.pack_ids.iter().copied());
    } else {
        needs_full_replay = true;
    }

    if !needs_full_replay {
        let mut continuity = BwalContinuityValidator::new(initial_page_size);
        let mut cache_hit_prefix = true;

        for (seq, path) in &contiguous_bwals {
            if cache_hit_prefix && let Some(hit) = cached.get(seq) {
                if continuity
                    .validate_and_advance(
                        *seq,
                        hit.page_size,
                        None,
                        hit.first_frame,
                        hit.last_frame,
                        hit.wal_salt1,
                        hit.wal_salt2,
                    )
                    .is_err()
                {
                    needs_full_replay = true;
                    break;
                }
                fast_pack_ids.extend(hit.pack_ids.iter().copied());
                continue;
            }
            // Once any sequence misses `local.db`, stop trusting higher cached sequences so the
            // remaining suffix is freshly authenticated and continuity-checked.
            cache_hit_prefix = false;

            let ciphertext = with_remote_lane(RemoteLane::Background, remote.get(path))
                .await
                .map_err(|e| {
                    GcError::RetainedSnapshotError(format!(
                        "failed to download retained .bwal '{path}': {e}"
                    ))
                })?;

            let k_wal = keys.clone();
            let seq_val = *seq;
            let hdr = tokio::task::spawn_blocking(move || {
                decode_bwal_header(
                    &k_wal,
                    &volume_id,
                    epoch,
                    &holder_id,
                    snap_gen,
                    seq_val,
                    &ciphertext,
                )
                .map_err(|e| {
                    GcError::RetainedSnapshotError(format!(
                        "failed to decode retained .bwal {seq_val}: {e}"
                    ))
                })
            })
            .await
            .map_err(|e| GcError::Vfs(VfsError::Io(format!("bwal decode join error: {e}"))))??;

            continuity.validate_and_advance(
                *seq,
                hdr.page_size,
                Some(hdr.db_size_after_commit),
                hdr.first_frame,
                hdr.last_frame,
                hdr.wal_salt1,
                hdr.wal_salt2,
            )?;

            match hdr.referenced_pack_ids {
                Some(bwal_pack_ids) => {
                    fast_pack_ids.extend(bwal_pack_ids.iter().copied());
                    newly_cached.push(CachedSnapshotPackEntry {
                        bwal_seq: *seq,
                        page_size: hdr.page_size,
                        first_frame: hdr.first_frame,
                        last_frame: hdr.last_frame,
                        wal_salt1: hdr.wal_salt1,
                        wal_salt2: hdr.wal_salt2,
                        pack_ids: bwal_pack_ids,
                    });
                }
                None => {
                    // Legacy `.bwal` v1 lacking authenticated `referenced_pack_ids`: fall back
                    // conservatively to full `.bsnap` + `.bwal` replay.
                    needs_full_replay = true;
                    break;
                }
            }
        }
    }

    let (result_pack_ids, entries_to_store) = if !needs_full_replay {
        (fast_pack_ids, newly_cached)
    } else {
        let scratch_dir = scratch_root.join(format!("gc-snap-{}", Uuid::new_v4()));
        let replay_res = collect_snapshot_referenced_packs_full_replay(
            remote,
            volume_id,
            keys,
            snap,
            &contiguous_bwals,
            &scratch_dir,
        )
        .await;

        let cleanup_dir = scratch_dir;
        let _ = tokio::task::spawn_blocking(move || {
            let _ = fs::remove_dir_all(&cleanup_dir);
        })
        .await;

        replay_res?
    };

    if !entries_to_store.is_empty() {
        let lc = Arc::clone(local_cache);
        let digest = snap.manifest.bsnap_blake3_hex.clone();
        tokio::task::spawn_blocking(move || {
            lc.store_retained_snapshot_packs(epoch, holder_id, snap_gen, &digest, &entries_to_store)
        })
        .await
        .map_err(|e| {
            GcError::Vfs(VfsError::Io(format!(
                "store_retained_snapshot_packs join error: {e}"
            )))
        })??;
    }

    Ok(result_pack_ids)
}

async fn collect_snapshot_referenced_packs_full_replay(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
    snap: &RetainedSnapshot,
    contiguous_bwals: &[(u64, String)],
    scratch_dir: &Path,
) -> Result<(HashSet<PackId>, Vec<CachedSnapshotPackEntry>), GcError> {
    let data_path = snapshot_data_path(snap.epoch, snap.holder_id, snap.snap_gen);
    let bsnap_bytes = with_remote_lane(RemoteLane::Background, remote.get(&data_path))
        .await
        .map_err(|e| {
            GcError::RetainedSnapshotError(format!(
                "failed to download retained snapshot '{data_path}': {e}"
            ))
        })?;

    let db_path = scratch_dir.join("meta.db");

    let k_dec = keys.clone();
    let manifest_clone = snap.manifest.clone();
    let scratch_dir_clone = scratch_dir.to_path_buf();
    let db_path_clone = db_path.clone();
    let (base_pack_ids, page_size) =
        tokio::task::spawn_blocking(move || -> Result<(HashSet<PackId>, u32), GcError> {
            create_private_scratch_dir(&scratch_dir_clone)?;
            let db_bytes = decode_bsnap(&bsnap_bytes, &manifest_clone, &k_dec).map_err(|e| {
                GcError::RetainedSnapshotError(format!("failed to decode retained .bsnap: {e}"))
            })?;
            write_private_file(&db_path_clone, &db_bytes)?;
            let page_size = read_sqlite_page_size(&db_path_clone)?;
            let ids = read_pack_ids_from_sqlite(&db_path_clone)?;
            Ok((ids, page_size))
        })
        .await
        .map_err(|e| GcError::Vfs(VfsError::Io(format!("snapshot decode join error: {e}"))))??;

    let mut pack_ids = base_pack_ids.clone();
    let mut entries_to_store = vec![CachedSnapshotPackEntry {
        bwal_seq: 0,
        page_size,
        first_frame: 0,
        last_frame: 0,
        wal_salt1: 0,
        wal_salt2: 0,
        pack_ids: base_pack_ids.into_iter().collect(),
    }];

    let mut continuity = BwalContinuityValidator::new(Some(page_size));

    for (seq, path) in contiguous_bwals {
        let ciphertext = with_remote_lane(RemoteLane::Background, remote.get(path))
            .await
            .map_err(|e| {
                GcError::RetainedSnapshotError(format!(
                    "failed to download retained .bwal '{path}': {e}"
                ))
            })?;
        let k_wal = keys.clone();
        let db_p = db_path.clone();
        let snap_epoch = snap.epoch;
        let snap_holder = snap.holder_id;
        let snap_gen = snap.snap_gen;
        let seq_val = *seq;
        let mut step_continuity = continuity;

        struct ReplayedBwalStep {
            first_frame: u32,
            last_frame: u32,
            salts: (u32, u32),
            pack_ids: HashSet<PackId>,
            continuity: BwalContinuityValidator,
        }

        let step = tokio::task::spawn_blocking(move || -> Result<ReplayedBwalStep, GcError> {
            let decoded = decode_bwal(
                &k_wal,
                &volume_id,
                snap_epoch,
                &snap_holder,
                snap_gen,
                seq_val,
                &ciphertext,
            )
            .map_err(|e| {
                GcError::RetainedSnapshotError(format!(
                    "failed to decode retained .bwal {seq_val}: {e}"
                ))
            })?;
            step_continuity.validate_and_advance(
                seq_val,
                decoded.page_size,
                Some(decoded.db_size_after_commit),
                decoded.first_frame,
                decoded.last_frame,
                decoded.wal_salt1,
                decoded.wal_salt2,
            )?;
            apply_pages_to_sqlite_file(
                &db_p,
                page_size,
                decoded.db_size_after_commit,
                &decoded.pages,
            )?;
            let ids = read_pack_ids_from_sqlite(&db_p)?;
            Ok(ReplayedBwalStep {
                first_frame: decoded.first_frame,
                last_frame: decoded.last_frame,
                salts: (decoded.wal_salt1, decoded.wal_salt2),
                pack_ids: ids,
                continuity: step_continuity,
            })
        })
        .await
        .map_err(|e| GcError::Vfs(VfsError::Io(format!("bwal replay join error: {e}"))))??;

        pack_ids.extend(step.pack_ids.iter().copied());
        entries_to_store.push(CachedSnapshotPackEntry {
            bwal_seq: seq_val,
            page_size,
            first_frame: step.first_frame,
            last_frame: step.last_frame,
            wal_salt1: step.salts.0,
            wal_salt2: step.salts.1,
            pack_ids: step.pack_ids.into_iter().collect(),
        });

        continuity = step.continuity;
    }

    Ok((pack_ids, entries_to_store))
}

#[inline]
fn is_valid_sqlite_page_size(page_size: u32) -> bool {
    page_size.is_power_of_two() && (512..=65536).contains(&page_size)
}

/// Shared `.bwal` chain continuity validator used identically across `local.db` cache hits,
/// uncached `.bwal` v2 header decoding, and full `.bsnap` + `.bwal` replay.
#[derive(Debug, Clone, Copy)]
struct BwalContinuityValidator {
    prev_last_frame: u32,
    expected_salts: Option<(u32, u32)>,
    expected_page_size: Option<u32>,
}

impl BwalContinuityValidator {
    fn new(expected_page_size: Option<u32>) -> Self {
        Self {
            prev_last_frame: 0,
            expected_salts: None,
            expected_page_size,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_and_advance(
        &mut self,
        seq: u64,
        page_size: u32,
        db_size_after_commit: Option<u32>,
        first_frame: u32,
        last_frame: u32,
        wal_salt1: u32,
        wal_salt2: u32,
    ) -> Result<(), GcError> {
        if !is_valid_sqlite_page_size(page_size) {
            return Err(GcError::RetainedSnapshotError(format!(
                "retained .bwal {seq} has invalid page_size {page_size}"
            )));
        }
        if let Some(db_size) = db_size_after_commit
            && db_size == 0
        {
            return Err(GcError::RetainedSnapshotError(format!(
                "retained .bwal {seq} has db_size_after_commit == 0"
            )));
        }
        if let Some(ps) = self.expected_page_size
            && page_size != ps
        {
            return Err(GcError::RetainedSnapshotError(format!(
                "retained .bwal {seq} page_size {page_size} != expected {ps}"
            )));
        }
        if last_frame < first_frame {
            return Err(GcError::RetainedSnapshotError(format!(
                "retained .bwal seq {seq} has last_frame {last_frame} < first_frame {first_frame}"
            )));
        }
        let expected_first = if seq == 1 {
            1
        } else {
            self.prev_last_frame.checked_add(1).ok_or_else(|| {
                GcError::RetainedSnapshotError(format!(
                    "retained .bwal seq {seq} frame counter overflow"
                ))
            })?
        };
        if first_frame != expected_first {
            return Err(GcError::RetainedSnapshotError(format!(
                "retained .bwal seq {seq} expected first_frame {expected_first}, got {first_frame}"
            )));
        }
        let salts = (wal_salt1, wal_salt2);
        if let Some(prev_salts) = self.expected_salts
            && salts != prev_salts
        {
            return Err(GcError::RetainedSnapshotError(format!(
                "retained .bwal seq {seq} WAL salt mismatch: expected {prev_salts:?}, got {salts:?}"
            )));
        }

        self.prev_last_frame = last_frame;
        self.expected_salts = Some(salts);
        self.expected_page_size = Some(page_size);
        Ok(())
    }
}

fn read_pack_ids_from_sqlite(path: &Path) -> Result<HashSet<PackId>, GcError> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let ids = collect_referenced_pack_ids_from_conn(&conn).map_err(|e| match e {
        rusqlite::Error::FromSqlConversionFailure(_, _, _) => {
            GcError::RetainedSnapshotError("invalid pack_id length in retained snapshot".into())
        }
        other => GcError::Sqlite(other),
    })?;
    Ok(ids.into_iter().collect())
}

fn create_private_scratch_dir(dir: &Path) -> Result<(), io::Error> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir)?;
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

fn read_sqlite_page_size(path: &Path) -> Result<u32, GcError> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 100];
    file.read_exact(&mut header)?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err(GcError::RetainedSnapshotError(
            "invalid SQLite header in retained snapshot".into(),
        ));
    }
    let raw = u16::from_be_bytes([header[16], header[17]]);
    Ok(if raw == 1 { 65_536 } else { u32::from(raw) })
}

fn apply_pages_to_sqlite_file(
    path: &Path,
    page_size: u32,
    db_size_pages: u32,
    pages: &[(u32, Vec<u8>)],
) -> Result<(), GcError> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let ps = u64::from(page_size);
    for (pgno, data) in pages {
        if *pgno == 0 || data.len() != page_size as usize {
            return Err(GcError::RetainedSnapshotError(format!(
                "invalid page ({pgno}, len={}) in retained .bwal",
                data.len()
            )));
        }
        let offset = u64::from(*pgno - 1).saturating_mul(ps);
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
    }
    file.set_len(u64::from(db_size_pages).saturating_mul(ps))?;
    Ok(())
}

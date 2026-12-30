//! Coalescing background Packer and encrypted `.bpack` uploader (DESIGN.md §5).

use std::collections::HashSet;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::RwLock;
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::bpack::{
    BpackError, ChunkPayload, PACK_ENCODE_WAVE_MAX_BYTES, PackEncoder, PackId,
    pack_encode_wave_max_chunks, pack_remote_path,
};
use crate::circuit_breaker::CircuitBreaker;
use crate::crypto::ChunkId;
use crate::lease::{LeaseError, LeaseManager, LeaseVerificationToken};
use crate::local_vfs::LocalVfs;
use crate::meta_store::CommitPackRequest;
use crate::remote::{RemoteError, RemoteStore, with_retry_exhaustion_tracker};
use crate::vfs::VfsError;

/// Default quiet window before a `Dirty Chunk` is eligible for normal coalesced packing (`10s`).
pub const DEFAULT_QUIET_WINDOW_NS: i64 = 10_000_000_000;

/// Default maximum age of the oldest `Dirty Chunk` before forcing a Pack upload (`60s`).
pub const DEFAULT_MAX_DIRTY_AGE_NS: i64 = 60_000_000_000;

/// Default Local Cache byte budget cap (`50 GiB`, DESIGN.md §6).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 50 * 1024 * 1024 * 1024;

/// Default host free-space floor minimum (`5 GiB`, DESIGN.md §6).
pub const DEFAULT_HOST_FREE_FLOOR_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Maximum extra host free-space margin above `SpaceManager`'s `ENOSPC` floor that triggers
/// `Packer` host backpressure (`20 GiB`).
pub const MAX_PACKER_HOST_BACKPRESSURE_MARGIN_BYTES: u64 = 20 * 1024 * 1024 * 1024;

/// Compute the Packer's capped host backpressure margin above `SpaceManager`'s `ENOSPC` floor:
/// `(total_bytes / 50).clamp(5 GiB, 20 GiB)`.
pub const fn packer_host_backpressure_margin_bytes(total_bytes: u64) -> u64 {
    let two_pct = total_bytes / 50;
    if two_pct < DEFAULT_HOST_FREE_FLOOR_BYTES {
        DEFAULT_HOST_FREE_FLOOR_BYTES
    } else if two_pct > MAX_PACKER_HOST_BACKPRESSURE_MARGIN_BYTES {
        MAX_PACKER_HOST_BACKPRESSURE_MARGIN_BYTES
    } else {
        two_pct
    }
}

/// Compute the host free-space threshold below which `Packer` triggers host backpressure:
/// `max(5 GiB, total_bytes / 20) + (total_bytes / 50).clamp(5 GiB, 20 GiB)`.
///
/// This always sits `5–20 GiB` strictly above `SpaceManagerConfig::for_data_dir`'s hard `ENOSPC`
/// floor (`max(5 GiB, total_bytes / 20)`) so `Packer` drains `Dirty Chunks` before writes fail
/// with `ENOSPC`, while capping the extra margin at `20 GiB` on multi-TB disks so `< 10%` free
/// does not defeat the `2–5s` seal debounce and `10s` quiet window.
pub const fn packer_host_backpressure_threshold_bytes(total_bytes: u64) -> u64 {
    let five_pct = total_bytes / 20;
    let floor = if five_pct > DEFAULT_HOST_FREE_FLOOR_BYTES {
        five_pct
    } else {
        DEFAULT_HOST_FREE_FLOOR_BYTES
    };
    floor.saturating_add(packer_host_backpressure_margin_bytes(total_bytes))
}

/// Default maximum retry attempts after an initial upload failure.
pub const DEFAULT_MAX_UPLOAD_RETRIES: usize = 3;

/// Default base backoff between upload retry attempts.
pub const DEFAULT_RETRY_BASE_BACKOFF: Duration = Duration::from_millis(100);

/// Default poll interval for the background packer task.
pub const DEFAULT_PACKER_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Default maximum concurrent `.bpack` Pack encode operations (`OPT-20`).
///
/// Bounding Pack encoding separately from concurrent remote uploads caps peak heap memory while
/// keeping all remote upload slots saturated.
pub const DEFAULT_MAX_CONCURRENT_ENCODES: usize = 2;

/// Initial exponential backoff on consecutive background `tick()` failures (`500ms`).
const BG_ERROR_BACKOFF_MIN: Duration = Duration::from_millis(500);

/// Maximum exponential backoff on consecutive background `tick()` failures (`30s`).
const BG_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Callback overriding host free-space detection for deterministic tests.
pub type HostFreeSpaceFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Errors returned by [`Packer`] operations.
#[derive(Debug, Error)]
pub enum PackerError {
    #[error("vfs/metadata error: {0}")]
    Vfs(#[from] VfsError),
    #[error("bpack codec error: {0}")]
    Bpack(#[from] BpackError),
    #[error("remote store error: {0}")]
    Remote(#[from] RemoteError),
    #[error("volume lease is fenced; remote uploads are halted")]
    LeaseFenced,
    #[error("local cache chunk {0} failed keyed BLAKE3 digest verification")]
    ChunkDigestMismatch(ChunkId),
    #[error("{0} dirty chunks remain in meta.db but their local cache files are missing")]
    MissingLocalChunks(usize),
    #[error("flush cancelled")]
    Cancelled,
}

/// Configuration for [`Packer`] coalescing thresholds, backpressure guards, and retry behavior.
#[derive(Clone)]
pub struct PackerConfig {
    pub quiet_window_ns: i64,
    pub max_dirty_age_ns: i64,
    pub cache_max_bytes: u64,
    pub host_free_floor_bytes: u64,
    /// Optional explicit margin above `host_free_floor_bytes` that triggers `backpressure_host`.
    /// When `None`, defaults to `host_free_floor_bytes` (so threshold = `2 * host_free_floor_bytes`).
    pub host_free_backpressure_margin_bytes: Option<u64>,
    pub max_upload_retries: usize,
    pub retry_base_backoff: Duration,
    /// Legacy poll interval kept for configuration compatibility; the background loop now wakes
    /// via metadata/explicit notifications and computed deadlines (no fixed polling).
    pub poll_interval: Duration,
    pub max_concurrent_encodes: usize,
    pub host_free_bytes_override: Option<HostFreeSpaceFn>,
}

impl std::fmt::Debug for PackerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackerConfig")
            .field("quiet_window_ns", &self.quiet_window_ns)
            .field("max_dirty_age_ns", &self.max_dirty_age_ns)
            .field("cache_max_bytes", &self.cache_max_bytes)
            .field("host_free_floor_bytes", &self.host_free_floor_bytes)
            .field(
                "host_free_backpressure_margin_bytes",
                &self.host_free_backpressure_margin_bytes,
            )
            .field("max_upload_retries", &self.max_upload_retries)
            .field("retry_base_backoff", &self.retry_base_backoff)
            .field("poll_interval", &self.poll_interval)
            .field("max_concurrent_encodes", &self.max_concurrent_encodes)
            .finish_non_exhaustive()
    }
}

impl Default for PackerConfig {
    fn default() -> Self {
        Self {
            quiet_window_ns: DEFAULT_QUIET_WINDOW_NS,
            max_dirty_age_ns: DEFAULT_MAX_DIRTY_AGE_NS,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            host_free_floor_bytes: DEFAULT_HOST_FREE_FLOOR_BYTES,
            host_free_backpressure_margin_bytes: None,
            max_upload_retries: DEFAULT_MAX_UPLOAD_RETRIES,
            retry_base_backoff: DEFAULT_RETRY_BASE_BACKOFF,
            poll_interval: DEFAULT_PACKER_POLL_INTERVAL,
            max_concurrent_encodes: DEFAULT_MAX_CONCURRENT_ENCODES,
            host_free_bytes_override: None,
        }
    }
}

impl PackerConfig {
    /// Compute the defaults for a host filesystem of `total_bytes`:
    /// - `cache_max_bytes = min(50 GiB, 25% of host fs)`
    /// - `host_free_floor_bytes = max(5 GiB, 5% of host fs)` (matching `SpaceManagerConfig`)
    /// - `host_free_backpressure_margin_bytes = Some((total_bytes / 50).clamp(5 GiB, 20 GiB))`
    ///
    /// Keeping the backpressure threshold at `floor + margin` guarantees `Packer` triggers host
    /// backpressure `5–20 GiB` *above* `SpaceManager`'s hard `ENOSPC` floor while preventing
    /// multi-TB disks with `< 10%` free from defeating the seal debounce / `10s` quiet window.
    pub fn for_host_fs_total_bytes(total_bytes: u64) -> Self {
        let mut cfg = Self::default();
        if total_bytes > 0 {
            cfg.cache_max_bytes = DEFAULT_CACHE_MAX_BYTES.min(total_bytes / 4).max(1);
            cfg.host_free_floor_bytes = DEFAULT_HOST_FREE_FLOOR_BYTES.max(total_bytes / 20);
            cfg.host_free_backpressure_margin_bytes =
                Some(packer_host_backpressure_margin_bytes(total_bytes));
        }
        cfg
    }

    /// Compute the defaults for the filesystem hosting `data_dir`.
    pub fn for_data_dir(data_dir: &Path) -> Self {
        if let Some((total_bytes, _avail)) = query_fs_space_bytes(data_dir)
            && total_bytes > 0
        {
            return Self::for_host_fs_total_bytes(total_bytes);
        }
        Self::default()
    }

    /// Host free-space threshold below which `backpressure_host` triggers.
    pub const fn host_backpressure_threshold_bytes(&self) -> u64 {
        match self.host_free_backpressure_margin_bytes {
            Some(margin) => self.host_free_floor_bytes.saturating_add(margin),
            None => self.host_free_floor_bytes.saturating_mul(2),
        }
    }
}

/// Summary returned by [`Packer::tick`] and [`Packer::flush`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackerRunSummary {
    pub sealed_inodes: usize,
    pub packs_uploaded: usize,
    pub chunks_packed: usize,
    pub bytes_uploaded: u64,
    pub promoted_inodes: usize,
    pub pack_ids: Vec<PackId>,
}

/// Handle to a running background [`Packer`] Tokio task.
pub struct PackerHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl PackerHandle {
    /// Signal the background packer task to stop and await its clean exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Age-bucket boundaries for directory/inode-clustered `Packer` locality (`0–5s`, `5–15s`,
/// `15–60s`, `>= 60s`). Older age buckets sort ahead of younger buckets so `60s` max-age
/// `Dirty Chunks` are never starved by continuous directory bursts.
const PACKER_AGE_BUCKET_YOUNG_NS: i64 = 5_000_000_000;
const PACKER_AGE_BUCKET_MID_NS: i64 = 15_000_000_000;
const PACKER_AGE_BUCKET_OLD_NS: i64 = 60_000_000_000;

#[inline]
fn packer_age_bucket_priority(age_ns: i64, max_dirty_age_ns: i64) -> u8 {
    if age_ns >= max_dirty_age_ns || age_ns >= PACKER_AGE_BUCKET_OLD_NS {
        0
    } else if age_ns >= PACKER_AGE_BUCKET_MID_NS {
        1
    } else if age_ns >= PACKER_AGE_BUCKET_YOUNG_NS {
        2
    } else {
        3
    }
}

#[derive(Debug, Clone, Copy)]
struct DirtyCandidate {
    chunk_id: ChunkId,
    raw_len: u64,
    dirty_since_ns: i64,
    parent_inode: u64,
    inode: u64,
    logical_offset: u64,
}

/// Coalescing background Packer and `.bpack` uploader.
pub struct Packer {
    vfs: Arc<LocalVfs>,
    remote: Arc<dyn RemoteStore>,
    config: PackerConfig,
    lease_manager: Option<Arc<LeaseManager>>,
    circuit_breaker: Option<Arc<CircuitBreaker>>,
    auth_error: Option<Arc<RwLock<Option<String>>>>,
    pack_commit_notify: Option<Arc<Notify>>,
    /// Wakes the background loop immediately to re-evaluate deadlines/state (explicit flush,
    /// tests, or external callers). Idle loops never wake without a notification or timer.
    wake_notify: Arc<Notify>,
    /// Bounds simultaneous `.bpack` Pack encode passes independently of remote upload concurrency.
    encode_semaphore: Arc<Semaphore>,
    /// Serializes `tick()` / `flush()` passes so concurrent callers do not duplicate-pack
    /// the same Dirty Chunks. Never blocks `LocalVfs` reads, writes, or unlinks.
    run_lock: AsyncMutex<()>,
}

impl std::fmt::Debug for Packer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packer")
            .field("config", &self.config)
            .field("has_lease_manager", &self.lease_manager.is_some())
            .finish_non_exhaustive()
    }
}

impl Packer {
    pub fn new(vfs: Arc<LocalVfs>, remote: Arc<dyn RemoteStore>, config: PackerConfig) -> Self {
        let encode_permits = config.max_concurrent_encodes.max(1);
        Self {
            vfs,
            remote,
            config,
            lease_manager: None,
            circuit_breaker: None,
            auth_error: None,
            pack_commit_notify: None,
            wake_notify: Arc::new(Notify::new()),
            encode_semaphore: Arc::new(Semaphore::new(encode_permits)),
            run_lock: AsyncMutex::new(()),
        }
    }

    /// Attach a [`LeaseManager`] so `tick()` verifies the Lease before uploading Packs and
    /// `flush()` runs an uncached Lease verification before any remote writes.
    pub fn with_lease_manager(mut self, lease_manager: Arc<LeaseManager>) -> Self {
        lease_manager.attach_local_cache(self.vfs.local_cache());
        self.lease_manager = Some(lease_manager);
        self
    }

    /// Attach a [`CircuitBreaker`] so remote upload transport failures/successes keep online/offline
    /// status synchronized across `Hydrator`, `Packer`, and `bottomless status`.
    pub fn with_circuit_breaker(mut self, circuit_breaker: Arc<CircuitBreaker>) -> Self {
        self.circuit_breaker = Some(circuit_breaker);
        self
    }

    /// Attach a shared surfaced authentication error slot (set on `InvalidGrant`, cleared on
    /// successful remote operations).
    pub fn with_auth_error(mut self, auth_error: Arc<RwLock<Option<String>>>) -> Self {
        self.auth_error = Some(auth_error);
        self
    }

    /// Attach a [`Notify`] signaled immediately after each committed Pack so the metadata
    /// [`crate::replicator::Replicator`] ships an incremental `.bwal` batch right away.
    pub fn with_pack_commit_notify(mut self, notify: Arc<Notify>) -> Self {
        self.pack_commit_notify = Some(notify);
        self
    }

    /// Return the notifier that wakes the background packer immediately to re-evaluate state.
    pub fn wake_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.wake_notify)
    }

    /// Wake the background packer immediately (used by explicit flushes and deterministic tests).
    pub fn notify_wake(&self) {
        self.wake_notify.notify_waiters();
    }

    pub fn config(&self) -> &PackerConfig {
        &self.config
    }

    /// Execute one deterministic coalescing evaluation and upload pass using the Volume's `Clock`.
    ///
    /// Triggers Pack build & upload when:
    /// 1. Quiet `Dirty Chunks` (`dirty_since_ns + quiet_window_ns <= now_ns`) reach
    ///    `remote.profile().pack_target_bytes` (uploading only full batches `>= pack_target` and
    ///    leaving smaller remainders for future coalescing), OR
    /// 2. Oldest `Dirty Chunk` reaches `max_dirty_age_ns` (`60s`), OR
    /// 3. Backpressure bypass (`dirty_bytes >= 50%` of `cache_max_bytes` OR host free space
    ///    `< config.host_backpressure_threshold_bytes()`, including staged working-file bytes and
    ///    sealing closed staged files immediately).
    pub async fn tick(&self) -> Result<PackerRunSummary, PackerError> {
        let _guard = self.run_lock.lock().await;
        self.ensure_not_fenced().await?;

        let now_ns = self.vfs.clock().now_ns();
        let (mut candidates, staged_bytes) = self.snapshot_dirty_state(now_ns).await?;

        let mut summary = PackerRunSummary::default();
        let dirty_chunk_bytes: u64 = candidates.iter().map(|c| c.raw_len).sum();
        let total_dirty_bytes = dirty_chunk_bytes.saturating_add(staged_bytes);
        let pack_target = self.remote.profile().pack_target_bytes.max(1);
        let host_free = self.host_free_bytes();

        let backpressure_cache = self.config.cache_max_bytes > 0
            && total_dirty_bytes.saturating_mul(2) >= self.config.cache_max_bytes;
        let backpressure_host = host_free < self.config.host_backpressure_threshold_bytes();
        let backpressure = backpressure_cache || backpressure_host;

        // Under backpressure, bypass the `2–5s` seal debounce and seal closed staged files now.
        if backpressure && staged_bytes > 0 {
            let vfs = self.vfs.clone();
            let sealed = spawn_blocking_vfs(move || vfs.seal_closed_staged_now()).await?;
            summary.sealed_inodes += sealed;
            if sealed > 0 {
                candidates = self.collect_dirty_candidates_async(now_ns).await?;
            }
        }

        if !candidates.is_empty() {
            let oldest_dirty_ns = candidates
                .iter()
                .map(|c| c.dirty_since_ns)
                .min()
                .unwrap_or(0);
            let max_age_hit =
                now_ns.saturating_sub(oldest_dirty_ns) >= self.config.max_dirty_age_ns;

            let quiet_candidates: Vec<DirtyCandidate> = candidates
                .iter()
                .copied()
                .filter(|c| c.dirty_since_ns.saturating_add(self.config.quiet_window_ns) <= now_ns)
                .collect();
            let quiet_bytes: u64 = quiet_candidates.iter().map(|c| c.raw_len).sum();
            let quiet_target_hit = quiet_bytes >= pack_target;

            if backpressure || max_age_hit || quiet_target_hit {
                let selected: Vec<DirtyCandidate> = if backpressure {
                    candidates
                } else if !quiet_candidates.is_empty() {
                    quiet_candidates
                } else {
                    // Defensive fallback when `quiet_window_ns > max_dirty_age_ns`: pack aged chunks.
                    candidates
                        .into_iter()
                        .filter(|c| {
                            now_ns.saturating_sub(c.dirty_since_ns) >= self.config.max_dirty_age_ns
                        })
                        .collect()
                };

                // When triggered ONLY on `quiet_target_hit`, only upload full batches
                // (`>= pack_target`) and leave any smaller tail for future coalescing.
                let allow_partial_tail = backpressure || max_age_hit;
                self.pack_and_upload_batches(
                    &selected,
                    pack_target,
                    allow_partial_tail,
                    &mut summary,
                )
                .await?;
            }
        }

        // Always promote any pure-sparse or 100%-deduplicated `has_pending = 1` inodes.
        let vfs = self.vfs.clone();
        let extra_promoted =
            spawn_blocking_vfs(move || vfs.meta_store().promote_ready_pending()).await?;
        summary.promoted_inodes += extra_promoted.len();

        Ok(summary)
    }

    /// Explicitly seal all active working files, bypass the quiet window, pack/upload all
    /// `Dirty Chunks` until none remain, promote all eligible `pending_file_extents`, and
    /// `fdatasync(meta.db-wal)`.
    pub async fn flush(&self) -> Result<PackerRunSummary, PackerError> {
        self.flush_with_lease_token()
            .await
            .map(|(summary, _)| summary)
    }

    /// Variant of [`Self::flush`] that also returns the [`LeaseVerificationToken`] from its
    /// leading live uncached `Lease` verification so an immediately following
    /// [`crate::replicator::Replicator::flush_with_lease_token`] can coalesce duplicate
    /// `meta/leases/` listings while preserving `ADR-0001`/`0007` fencing safety.
    pub async fn flush_with_lease_token(
        &self,
    ) -> Result<(PackerRunSummary, Option<LeaseVerificationToken>), PackerError> {
        let never = AtomicBool::new(false);
        self.flush_cancellable_with_lease_token(&never, |_, _| {})
            .await
    }

    /// Cancellable variant of [`Self::flush`] reporting `(packs_uploaded, bytes_uploaded)` after
    /// each Pack commit and aborting between Pack uploads if `cancelled` becomes `true`.
    pub async fn flush_cancellable<F>(
        &self,
        cancelled: &AtomicBool,
        on_progress: F,
    ) -> Result<PackerRunSummary, PackerError>
    where
        F: FnMut(u64, u64),
    {
        self.flush_cancellable_with_lease_token(cancelled, on_progress)
            .await
            .map(|(summary, _)| summary)
    }

    /// Cancellable variant of [`Self::flush`] that also returns the [`LeaseVerificationToken`]
    /// produced by its leading live uncached `Lease` verification, allowing an immediately
    /// following [`crate::replicator::Replicator::flush_with_lease_token`] inside a single
    /// `flush` operation to coalesce duplicate `meta/leases/` listings while preserving
    /// `ADR-0001`/`0007` fencing safety.
    pub async fn flush_cancellable_with_lease_token<F>(
        &self,
        cancelled: &AtomicBool,
        mut on_progress: F,
    ) -> Result<(PackerRunSummary, Option<LeaseVerificationToken>), PackerError>
    where
        F: FnMut(u64, u64),
    {
        if cancelled.load(Ordering::Acquire) {
            return Err(PackerError::Cancelled);
        }
        let _guard = self.run_lock.lock().await;
        if cancelled.load(Ordering::Acquire) {
            return Err(PackerError::Cancelled);
        }
        self.ensure_not_fenced().await?;
        let lease_token = self.verify_lease_uncached_token().await?;

        let vfs = self.vfs.clone();
        let sealed_inodes = spawn_blocking_vfs(move || vfs.flush_all_staged()).await?;
        let mut summary = PackerRunSummary {
            sealed_inodes,
            ..PackerRunSummary::default()
        };

        let pack_target = self.remote.profile().pack_target_bytes.max(1);

        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(PackerError::Cancelled);
            }
            let now_ns = self.vfs.clock().now_ns();
            let candidates = self.collect_dirty_candidates_async(now_ns).await?;
            if candidates.is_empty() {
                break;
            }
            let packs_before = summary.packs_uploaded;
            self.pack_and_upload_batches(&candidates, pack_target, true, &mut summary)
                .await?;
            on_progress(summary.packs_uploaded as u64, summary.bytes_uploaded);
            if summary.packs_uploaded == packs_before {
                let vfs = self.vfs.clone();
                let remaining =
                    spawn_blocking_vfs(move || vfs.meta_store().list_dirty_chunks()).await?;
                if remaining.is_empty() {
                    break;
                }
                let attempted: HashSet<ChunkId> = candidates.iter().map(|c| c.chunk_id).collect();
                let missing_attempted = remaining
                    .iter()
                    .filter(|(cid, _)| attempted.contains(cid))
                    .count();
                if missing_attempted > 0 {
                    return Err(PackerError::MissingLocalChunks(missing_attempted));
                }
            }
        }

        // Promote any remaining `has_pending = 1` inodes whose chunks are all already packed
        // (e.g., pure-sparse-hole files or deduplicated chunks packed earlier).
        let vfs = self.vfs.clone();
        let extra_promoted =
            spawn_blocking_vfs(move || vfs.meta_store().promote_ready_pending()).await?;
        summary.promoted_inodes += extra_promoted.len();

        // Ensure CommitPack + promotion are durable in `meta.db-wal` (DESIGN.md §6).
        let vfs = self.vfs.clone();
        spawn_blocking_vfs(move || vfs.meta_store().fsync_wal()).await?;

        // Re-arm the background loop against the post-flush empty state so it does not retain a
        // stale quiet-window/max-age deadline for Chunks just flushed by this call.
        self.notify_wake();
        Ok((summary, lease_token))
    }

    /// Spawn a background Tokio task running [`Packer::tick`] on demand until shutdown.
    ///
    /// Wakes immediately on metadata commits (new `Dirty Chunks`, pending inodes), explicit
    /// [`Self::notify_wake`] / `flush`, `ManualClock` jumps, or the next computed deadline
    /// (`quiet_window_ns` / `max_dirty_age_ns`). An idle `Volume` (`dirty_bytes == 0`, no dirty
    /// chunks and no pending deadline) sleeps indefinitely with zero periodic polling wakeups.
    /// Applies exponential backoff (`500ms..30s`) on consecutive failures, and executes one
    /// mandatory mount-recovery [`Packer::tick`] immediately on startup.
    pub fn spawn_background(self: Arc<Self>) -> PackerHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let meta_notify = self.vfs.meta_store().commit_notifier();
        let wake_notify = self.wake_notifier();
        let clock_notify = self.vfs.clock().change_notifier();
        let join_handle = tokio::spawn(async move {
            let mut pending_pass = true;
            let mut stop = false;
            let mut consecutive_errors: u32 = 0;
            let mut last_observed_commits: Option<u64> = None;
            let mut retry_at: Option<tokio::time::Instant> = None;
            let mut next_timer: Option<tokio::time::Instant> = None;

            loop {
                // Enable all notification waiters BEFORE inspecting state or running a pass so
                // any notification arriving during `tick()` or immediately after the check is
                // observed by the `select!` below with zero missed wakeups.
                let meta_notified = meta_notify.notified();
                tokio::pin!(meta_notified);
                meta_notified.as_mut().enable();
                let wake_notified = wake_notify.notified();
                tokio::pin!(wake_notified);
                wake_notified.as_mut().enable();
                let mut clock_notified = clock_notify.as_ref().map(|n| Box::pin(n.notified()));
                if let Some(fut) = clock_notified.as_mut() {
                    fut.as_mut().enable();
                }

                if self.lease_manager.as_ref().is_some_and(|lm| lm.is_fenced()) {
                    break;
                }

                loop {
                    let now_inst = tokio::time::Instant::now();
                    let retry_waiting = retry_at.is_some_and(|t| now_inst < t);
                    if retry_waiting {
                        break;
                    }
                    let commits_now = self.vfs.meta_store().commit_batches();
                    let commit_changed =
                        last_observed_commits.is_some_and(|baseline| commits_now != baseline);
                    let timer_due = next_timer.is_some_and(|t| now_inst >= t);
                    if !(pending_pass || timer_due || commit_changed) {
                        break;
                    }

                    // Capture `dirty_bytes` then `pre_tick_commits` BEFORE calling `tick()`
                    // and persist `pre_tick_commits` as the baseline only after `tick()`
                    // succeeds, so any commit arriving during `tick()` mismatches on the
                    // next iteration and triggers an immediate follow-up pass.
                    let dirty_bytes = self.vfs.space_manager().map(|sm| sm.dirty_bytes());
                    let skip_idle = last_observed_commits == Some(commits_now)
                        && dirty_bytes == Some(0)
                        && !timer_due
                        && retry_at.is_none()
                        && last_observed_commits.is_some();
                    pending_pass = false;
                    if skip_idle {
                        match self.next_scheduled_wake_ns().await {
                            Ok(Some(deadline_ns)) => {
                                let now_ns = self.vfs.clock().now_ns();
                                next_timer = Some(volume_deadline_to_instant(now_ns, deadline_ns));
                            }
                            Ok(None) => next_timer = None,
                            Err(_) => {
                                let shift = consecutive_errors.min(10);
                                let backoff = BG_ERROR_BACKOFF_MIN
                                    .saturating_mul(1u32 << shift)
                                    .min(BG_ERROR_BACKOFF_MAX);
                                consecutive_errors = consecutive_errors.saturating_add(1);
                                retry_at = Some(tokio::time::Instant::now() + backoff);
                            }
                        }
                        if retry_at.is_some() {
                            break;
                        }
                        continue;
                    }

                    match self.tick().await {
                        Ok(_) => {
                            consecutive_errors = 0;
                            retry_at = None;
                            last_observed_commits = Some(commits_now);
                            match self.next_scheduled_wake_ns().await {
                                Ok(Some(deadline_ns)) => {
                                    let now_ns = self.vfs.clock().now_ns();
                                    next_timer =
                                        Some(volume_deadline_to_instant(now_ns, deadline_ns));
                                }
                                Ok(None) => next_timer = None,
                                Err(_) => {
                                    let shift = consecutive_errors.min(10);
                                    let backoff = BG_ERROR_BACKOFF_MIN
                                        .saturating_mul(1u32 << shift)
                                        .min(BG_ERROR_BACKOFF_MAX);
                                    consecutive_errors = consecutive_errors.saturating_add(1);
                                    retry_at = Some(tokio::time::Instant::now() + backoff);
                                    next_timer = None;
                                    pending_pass = true;
                                    break;
                                }
                            }
                        }
                        Err(PackerError::LeaseFenced) => {
                            // Lease is durably fenced; halt background uploads permanently.
                            stop = true;
                            break;
                        }
                        Err(_) => {
                            if let Some(lm) = &self.lease_manager {
                                lm.invalidate_verify_cache();
                            }
                            let shift = consecutive_errors.min(10);
                            let backoff = BG_ERROR_BACKOFF_MIN
                                .saturating_mul(1u32 << shift)
                                .min(BG_ERROR_BACKOFF_MAX);
                            consecutive_errors = consecutive_errors.saturating_add(1);
                            retry_at = Some(tokio::time::Instant::now() + backoff);
                            next_timer = None;
                            pending_pass = true;
                            break;
                        }
                    }
                }

                if stop {
                    break;
                }

                let wait_deadline = match (retry_at, next_timer) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };

                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = &mut meta_notified => {
                        pending_pass = true;
                    }
                    _ = &mut wake_notified => {
                        pending_pass = true;
                    }
                    _ = async {
                        match clock_notified.as_mut() {
                            Some(f) => f.as_mut().await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        pending_pass = true;
                    }
                    _ = tokio::time::sleep_until(wait_deadline.unwrap_or_else(tokio::time::Instant::now)),
                        if wait_deadline.is_some() =>
                    {
                        pending_pass = true;
                    }
                }
            }
        });
        PackerHandle {
            shutdown_tx,
            join_handle,
        }
    }

    /// Compute the next Volume-clock deadline (ns) at which a coalescing threshold
    /// (`quiet_window_ns` cumulative `pack_target` or oldest `max_dirty_age_ns`) becomes due,
    /// or `None` when there are no `Dirty Chunks` to wait on.
    async fn next_scheduled_wake_ns(&self) -> Result<Option<i64>, PackerError> {
        let vfs = self.vfs.clone();
        let quiet_window_ns = self.config.quiet_window_ns;
        let max_dirty_age_ns = self.config.max_dirty_age_ns;
        let pack_target = self.remote.profile().pack_target_bytes.max(1);
        spawn_blocking_packer(move || {
            let meta_dirty = vfs.meta_store().list_dirty_chunks()?;
            if meta_dirty.is_empty() {
                return Ok(None);
            }
            let chunk_ids: Vec<ChunkId> = meta_dirty.iter().map(|(cid, _)| *cid).collect();
            let dirty_meta = vfs.local_cache().dirty_meta_for_chunks(&chunk_ids)?;

            let mut max_age_deadline: Option<i64> = None;
            let mut quiet_ready: Vec<(i64, u64)> = Vec::with_capacity(meta_dirty.len());
            for ((_, raw_len), dm) in meta_dirty.into_iter().zip(dirty_meta) {
                let age_deadline = dm.dirty_since_ns.saturating_add(max_dirty_age_ns);
                max_age_deadline = Some(match max_age_deadline {
                    Some(cur) => cur.min(age_deadline),
                    None => age_deadline,
                });
                let ready_at = dm.dirty_since_ns.saturating_add(quiet_window_ns);
                quiet_ready.push((ready_at, raw_len));
            }

            // Earliest instant cumulative quiet `raw_len` reaches `pack_target`.
            quiet_ready.sort_by_key(|(ready_at, _)| *ready_at);
            let mut quiet_bytes: u64 = 0;
            let mut quiet_deadline: Option<i64> = None;
            for (ready_at, raw_len) in quiet_ready {
                quiet_bytes = quiet_bytes.saturating_add(raw_len);
                if quiet_bytes >= pack_target {
                    quiet_deadline = Some(ready_at);
                    break;
                }
            }

            let deadline = match (max_age_deadline, quiet_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let Some(deadline) = deadline else {
                return Ok(None);
            };
            let now_ns = vfs.clock().now_ns();
            // Defensive guard against a zero-delay hot loop if a threshold was just missed.
            let deadline = if deadline <= now_ns {
                now_ns.saturating_add(1_000_000)
            } else {
                deadline
            };
            Ok(Some(deadline))
        })
        .await
    }

    async fn ensure_not_fenced(&self) -> Result<(), PackerError> {
        if let Some(lm) = &self.lease_manager
            && lm.is_fenced()
        {
            return Err(PackerError::LeaseFenced);
        }
        let vfs = self.vfs.clone();
        let fenced = spawn_blocking_vfs(move || vfs.local_cache().is_lease_fenced()).await?;
        if fenced {
            return Err(PackerError::LeaseFenced);
        }
        Ok(())
    }

    async fn verify_lease_for_upload(&self) -> Result<(), PackerError> {
        if let Some(lm) = &self.lease_manager {
            match lm.verify_lease_for_upload().await {
                Ok(()) => {
                    if let Some(ref slot) = self.auth_error {
                        *slot.write() = None;
                    }
                    if let Some(ref cb) = self.circuit_breaker {
                        cb.record_external_success();
                    }
                }
                Err(err) => {
                    if let LeaseError::Remote(ref rerr) = err {
                        if let RemoteError::InvalidGrant(msg) = rerr
                            && let Some(ref slot) = self.auth_error
                        {
                            *slot.write() = Some(format!("invalid_grant: {msg}"));
                        }
                        if let Some(ref cb) = self.circuit_breaker {
                            cb.record_external_remote_error(rerr);
                        }
                    }
                    return Err(map_lease_error(err));
                }
            }
        }
        Ok(())
    }

    async fn verify_lease_uncached_token(
        &self,
    ) -> Result<Option<LeaseVerificationToken>, PackerError> {
        if let Some(lm) = &self.lease_manager {
            match lm.verify_lease_uncached_token().await {
                Ok((_, token)) => {
                    if let Some(ref slot) = self.auth_error {
                        *slot.write() = None;
                    }
                    if let Some(ref cb) = self.circuit_breaker {
                        cb.record_external_success();
                    }
                    return Ok(Some(token));
                }
                Err(err) => {
                    if let LeaseError::Remote(ref rerr) = err {
                        if let RemoteError::InvalidGrant(msg) = rerr
                            && let Some(ref slot) = self.auth_error
                        {
                            *slot.write() = Some(format!("invalid_grant: {msg}"));
                        }
                        if let Some(ref cb) = self.circuit_breaker {
                            cb.record_external_remote_error(rerr);
                        }
                    }
                    return Err(map_lease_error(err));
                }
            }
        }
        Ok(None)
    }

    fn host_free_bytes(&self) -> u64 {
        if let Some(ref override_fn) = self.config.host_free_bytes_override {
            return override_fn();
        }
        if let Some(sm) = self.vfs.local_cache().space_manager() {
            return sm.refresh_host_free_if_due(0);
        }
        query_fs_space_bytes(self.vfs.local_cache().data_dir())
            .map(|(_, avail)| avail)
            .unwrap_or(u64::MAX)
    }

    async fn snapshot_dirty_state(
        &self,
        now_ns: i64,
    ) -> Result<(Vec<DirtyCandidate>, u64), PackerError> {
        let vfs = self.vfs.clone();
        let max_dirty_age_ns = self.config.max_dirty_age_ns;
        spawn_blocking_packer(move || {
            let candidates = collect_dirty_candidates_sync(&vfs, now_ns, max_dirty_age_ns)?;
            let staged_bytes = vfs.total_staged_bytes();
            Ok((candidates, staged_bytes))
        })
        .await
    }

    async fn collect_dirty_candidates_async(
        &self,
        now_ns: i64,
    ) -> Result<Vec<DirtyCandidate>, PackerError> {
        let vfs = self.vfs.clone();
        let max_dirty_age_ns = self.config.max_dirty_age_ns;
        spawn_blocking_packer(move || collect_dirty_candidates_sync(&vfs, now_ns, max_dirty_age_ns))
            .await
    }

    async fn pack_and_upload_batches(
        &self,
        candidates: &[DirtyCandidate],
        pack_target: u64,
        allow_partial_tail: bool,
        summary: &mut PackerRunSummary,
    ) -> Result<(), PackerError> {
        let mut batches: Vec<Vec<DirtyCandidate>> = Vec::new();
        let mut idx = 0usize;
        while idx < candidates.len() {
            let mut batch: Vec<DirtyCandidate> = Vec::new();
            let mut batch_raw_bytes: u64 = 0;

            while idx < candidates.len() {
                let c = candidates[idx];
                if !batch.is_empty() && batch_raw_bytes.saturating_add(c.raw_len) > pack_target {
                    break;
                }
                batch.push(c);
                batch_raw_bytes = batch_raw_bytes.saturating_add(c.raw_len);
                idx += 1;
            }

            if !allow_partial_tail && idx == candidates.len() && batch_raw_bytes < pack_target {
                break;
            }
            batches.push(batch);
        }

        if batches.is_empty() {
            return Ok(());
        }

        let max_uploads = self.remote.profile().max_uploads.clamp(1, 16);
        if batches.len() == 1 || max_uploads == 1 {
            for batch in batches {
                self.encode_upload_and_commit_one(batch, summary).await?;
            }
            return Ok(());
        }

        let mut join_set: JoinSet<Result<Option<PreparedUploadedPack>, PackerError>> =
            JoinSet::new();
        let mut batch_iter = batches.into_iter();
        let mut first_err: Option<PackerError> = None;

        loop {
            // Refill up to `max_uploads` concurrent Pack builds/uploads, verifying the lease
            // before every batch so long bursts respect the verification TTL and stop immediately
            // if fenced or on any upload/commit error.
            while first_err.is_none() && join_set.len() < max_uploads {
                let Some(batch) = batch_iter.next() else {
                    break;
                };
                if let Err(err) = self.ensure_not_fenced().await {
                    first_err = Some(err);
                    join_set.abort_all();
                    break;
                }
                if let Err(err) = self.verify_lease_for_upload().await {
                    first_err = Some(err);
                    join_set.abort_all();
                    break;
                }

                let vfs = self.vfs.clone();
                let remote = self.remote.clone();
                let config = self.config.clone();
                let lease_manager = self.lease_manager.clone();
                let circuit_breaker = self.circuit_breaker.clone();
                let auth_error = self.auth_error.clone();
                let encode_semaphore = Arc::clone(&self.encode_semaphore);

                join_set.spawn(async move {
                    let encode_permit = encode_semaphore
                        .acquire_owned()
                        .await
                        .map_err(|_| PackerError::Cancelled)?;
                    if let Some(lm) = lease_manager.as_ref()
                        && lm.is_fenced()
                    {
                        return Err(PackerError::LeaseFenced);
                    }
                    // Move the encode permit into the blocking closure so it is held strictly
                    // until Pack encoding finishes (even if the async task is aborted) and is
                    // released immediately before remote upload starts.
                    let prepared = spawn_blocking_packer(move || {
                        let _encode_permit = encode_permit;
                        prepare_encoded_pack(&vfs, &batch)
                    })
                    .await?;
                    let Some((epoch, encoded)) = prepared else {
                        return Ok(None);
                    };
                    if let Some(lm) = lease_manager.as_ref()
                        && lm.is_fenced()
                    {
                        return Err(PackerError::LeaseFenced);
                    }

                    let pack_id = encoded.pack_id;
                    let total_bytes = encoded.bytes.len() as u64;
                    let payload_raw_bytes = encoded.payload_raw_bytes;
                    let entries = encoded.entries;
                    let remote_path = pack_remote_path(epoch, pack_id);

                    upload_bytes_with_retries(
                        &remote,
                        &config,
                        lease_manager.as_ref(),
                        circuit_breaker.as_ref(),
                        auth_error.as_ref(),
                        &remote_path,
                        Bytes::from(encoded.bytes),
                    )
                    .await?;

                    Ok(Some(PreparedUploadedPack {
                        pack_id,
                        epoch,
                        total_bytes,
                        payload_raw_bytes,
                        entries,
                    }))
                });
            }

            let Some(joined) = join_set.join_next().await else {
                break;
            };

            match joined {
                Ok(Ok(Some(uploaded))) => {
                    if let Err(err) = self.ensure_not_fenced().await {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        join_set.abort_all();
                        continue;
                    }
                    let vfs = self.vfs.clone();
                    let pack_id = uploaded.pack_id;
                    let total_bytes = uploaded.total_bytes;
                    match spawn_blocking_vfs(move || {
                        let now_ns = vfs.clock().now_ns();
                        vfs.meta_store().commit_pack(CommitPackRequest {
                            pack_id: uploaded.pack_id,
                            created_epoch: uploaded.epoch,
                            total_bytes: uploaded.total_bytes,
                            payload_raw_bytes: uploaded.payload_raw_bytes,
                            created_at_ns: now_ns,
                            entries: uploaded.entries,
                        })
                    })
                    .await
                    {
                        Ok(commit_outcome) => {
                            summary.packs_uploaded += 1;
                            summary.chunks_packed += commit_outcome.packed_chunk_ids.len();
                            summary.bytes_uploaded =
                                summary.bytes_uploaded.saturating_add(total_bytes);
                            summary.promoted_inodes += commit_outcome.promoted_inodes.len();
                            summary.pack_ids.push(pack_id);
                            if let Some(notify) = &self.pack_commit_notify {
                                notify.notify_one();
                            }
                        }
                        Err(err) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                            join_set.abort_all();
                        }
                    }
                }
                Ok(Ok(None)) => {}
                Ok(Err(err)) => {
                    let should_abort = matches!(
                        err,
                        PackerError::LeaseFenced
                            | PackerError::ChunkDigestMismatch(_)
                            | PackerError::Remote(
                                RemoteError::InvalidGrant(_)
                                    | RemoteError::Unsupported(_)
                                    | RemoteError::PermissionDenied(_)
                                    | RemoteError::NotFound(_)
                                    | RemoteError::Permanent(_)
                            )
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    if should_abort {
                        join_set.abort_all();
                    }
                }
                Err(join_err) => {
                    if !join_err.is_cancelled() && first_err.is_none() {
                        first_err = Some(PackerError::Vfs(VfsError::Io(format!(
                            "pack upload task panicked: {join_err}"
                        ))));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    async fn encode_upload_and_commit_one(
        &self,
        batch: Vec<DirtyCandidate>,
        summary: &mut PackerRunSummary,
    ) -> Result<(), PackerError> {
        let encode_permit = Arc::clone(&self.encode_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| PackerError::Cancelled)?;
        let vfs = self.vfs.clone();
        let prepared = spawn_blocking_packer(move || {
            let _encode_permit = encode_permit;
            prepare_encoded_pack(&vfs, &batch)
        })
        .await?;
        let Some((epoch, encoded)) = prepared else {
            return Ok(());
        };

        self.ensure_not_fenced().await?;
        self.verify_lease_for_upload().await?;

        let pack_id = encoded.pack_id;
        let total_bytes = encoded.bytes.len() as u64;
        let payload_raw_bytes = encoded.payload_raw_bytes;
        let entries = encoded.entries;
        let remote_path = pack_remote_path(epoch, pack_id);

        upload_bytes_with_retries(
            &self.remote,
            &self.config,
            self.lease_manager.as_ref(),
            self.circuit_breaker.as_ref(),
            self.auth_error.as_ref(),
            &remote_path,
            Bytes::from(encoded.bytes),
        )
        .await?;

        self.ensure_not_fenced().await?;

        let vfs = self.vfs.clone();
        let commit_outcome = spawn_blocking_vfs(move || {
            let now_ns = vfs.clock().now_ns();
            vfs.meta_store().commit_pack(CommitPackRequest {
                pack_id,
                created_epoch: epoch,
                total_bytes,
                payload_raw_bytes,
                created_at_ns: now_ns,
                entries,
            })
        })
        .await?;

        summary.packs_uploaded += 1;
        summary.chunks_packed += commit_outcome.packed_chunk_ids.len();
        summary.bytes_uploaded = summary.bytes_uploaded.saturating_add(total_bytes);
        summary.promoted_inodes += commit_outcome.promoted_inodes.len();
        summary.pack_ids.push(pack_id);
        if let Some(notify) = &self.pack_commit_notify {
            notify.notify_one();
        }
        Ok(())
    }
}

struct PreparedUploadedPack {
    pack_id: PackId,
    epoch: u64,
    total_bytes: u64,
    payload_raw_bytes: u64,
    entries: Vec<crate::bpack::PackChunkEntry>,
}

fn prepare_encoded_pack(
    vfs: &LocalVfs,
    batch: &[DirtyCandidate],
) -> Result<Option<(u64, crate::bpack::EncodedPack)>, PackerError> {
    if batch.is_empty() {
        return Ok(None);
    }

    let estimated_raw_bytes: u64 = batch.iter().map(|c| c.raw_len).sum();
    let wave_max_chunks = pack_encode_wave_max_chunks();
    let keys = vfs.keys();
    let mut encoder: Option<PackEncoder<'_>> = None;
    let mut idx = 0usize;

    while idx < batch.len() {
        let mut wave: Vec<(ChunkId, ChunkPayload)> = Vec::with_capacity(wave_max_chunks);
        let mut wave_bytes = 0usize;
        while idx < batch.len() {
            let c = batch[idx];
            idx += 1;
            let payload =
                if let Some(cached) = vfs.local_cache().get_cached_chunk_bytes(&c.chunk_id) {
                    ChunkPayload::Shared(cached)
                } else if let Some(bytes) = vfs.local_cache().read_chunk_all(&c.chunk_id)? {
                    ChunkPayload::Owned(bytes)
                } else {
                    continue;
                };
            wave_bytes = wave_bytes.saturating_add(payload.len());
            wave.push((c.chunk_id, payload));
            if wave.len() >= wave_max_chunks || wave_bytes >= PACK_ENCODE_WAVE_MAX_BYTES {
                break;
            }
        }

        if wave.is_empty() {
            continue;
        }

        let enc = encoder.get_or_insert_with(|| {
            let pack_id = PackId::new_v7_at_ns(vfs.clock().now_ns());
            PackEncoder::new(keys, pack_id, batch.len(), estimated_raw_bytes)
        });
        enc.push_chunks_verified(wave).map_err(|err| match err {
            BpackError::ChunkDigestMismatch { expected } => {
                PackerError::ChunkDigestMismatch(expected)
            }
            other => PackerError::Bpack(other),
        })?;
    }

    let Some(enc) = encoder else {
        return Ok(None);
    };
    let encoded = enc.finish()?;
    let epoch = vfs.local_cache().lease_epoch()?;
    Ok(Some((epoch, encoded)))
}

async fn upload_bytes_with_retries(
    remote: &Arc<dyn RemoteStore>,
    config: &PackerConfig,
    lease_manager: Option<&Arc<LeaseManager>>,
    circuit_breaker: Option<&Arc<CircuitBreaker>>,
    auth_error: Option<&Arc<RwLock<Option<String>>>>,
    remote_path: &str,
    immutable_pack_bytes: Bytes,
) -> Result<(), PackerError> {
    let mut attempt = 0usize;
    let max_retries = config.max_upload_retries;

    loop {
        // Re-verify the lease on retries (after `invalidate_verify_cache`) so transient upload
        // failures immediately detect fencing or `invalid_grant` before re-uploading.
        if attempt > 0
            && let Some(lm) = lease_manager
        {
            if lm.is_fenced() {
                return Err(PackerError::LeaseFenced);
            }
            lm.verify_lease_for_upload().await.map_err(|err| {
                if let LeaseError::Remote(RemoteError::InvalidGrant(ref msg)) = err
                    && let Some(slot) = auth_error
                {
                    *slot.write() = Some(format!("invalid_grant: {msg}"));
                }
                map_lease_error(err)
            })?;
        }

        // `Bytes::clone()` is an O(1) atomic refcount bump (zero data copy across retries).
        let payload = immutable_pack_bytes.clone();

        let (put_res, transport_exhausted) =
            with_retry_exhaustion_tracker(remote.put_bytes(remote_path, payload)).await;

        match put_res {
            Ok(()) => {
                if let Some(cb) = circuit_breaker {
                    cb.record_external_success();
                }
                if let Some(slot) = auth_error {
                    *slot.write() = None;
                }
                return Ok(());
            }
            Err(RemoteError::InvalidGrant(msg)) => {
                if let Some(slot) = auth_error {
                    *slot.write() = Some(format!("invalid_grant: {msg}"));
                }
                return Err(PackerError::Remote(RemoteError::InvalidGrant(msg)));
            }
            Err(err) => {
                if !err.is_transport_or_availability() {
                    return Err(PackerError::Remote(err));
                }
                if let Some(cb) = circuit_breaker {
                    cb.record_external_remote_error(&err);
                }
                if let Some(lm) = lease_manager {
                    lm.invalidate_verify_cache();
                    if lm.is_fenced() {
                        return Err(PackerError::LeaseFenced);
                    }
                }
                if transport_exhausted || attempt >= max_retries {
                    return Err(PackerError::Remote(err));
                }
                let shift = attempt.min(10) as u32;
                let delay = config.retry_base_backoff.saturating_mul(1u32 << shift);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                attempt += 1;
            }
        }
    }
}

fn map_lease_error(err: LeaseError) -> PackerError {
    match err {
        LeaseError::Fenced { .. } => PackerError::LeaseFenced,
        LeaseError::Remote(e) => PackerError::Remote(e),
        other => PackerError::Vfs(VfsError::Io(other.to_string())),
    }
}

fn collect_dirty_candidates_sync(
    vfs: &LocalVfs,
    now_ns: i64,
    max_dirty_age_ns: i64,
) -> Result<Vec<DirtyCandidate>, PackerError> {
    let meta_dirty = vfs.meta_store().list_dirty_chunks()?;
    if meta_dirty.is_empty() {
        return Ok(Vec::new());
    }
    let chunk_ids: Vec<ChunkId> = meta_dirty.iter().map(|(chunk_id, _)| *chunk_id).collect();
    let dirty_meta = vfs.local_cache().dirty_meta_for_chunks(&chunk_ids)?;

    // Never default a missing `dirty_since_ns` to `now_ns` (use `0` so it falls in the oldest
    // `>= 60s` age bucket and cannot starve). Within each age bucket (`>=60s`, `15–60s`, `5–15s`,
    // `0–5s`), cluster by `(parent_inode, inode, logical_offset)` so directory siblings pack
    // contiguously without starving aged `Dirty Chunks`.
    let mut candidates: Vec<DirtyCandidate> = meta_dirty
        .into_iter()
        .zip(dirty_meta)
        .map(|((chunk_id, raw_len), dm)| DirtyCandidate {
            chunk_id,
            raw_len,
            dirty_since_ns: dm.dirty_since_ns,
            parent_inode: dm.locality.parent_inode,
            inode: dm.locality.inode,
            logical_offset: dm.locality.logical_offset,
        })
        .collect();
    candidates.sort_by_key(|c| {
        let age_ns = now_ns.saturating_sub(c.dirty_since_ns);
        (
            packer_age_bucket_priority(age_ns, max_dirty_age_ns),
            c.parent_inode,
            c.inode,
            c.logical_offset,
            c.dirty_since_ns,
            c.chunk_id,
        )
    });
    Ok(candidates)
}

async fn spawn_blocking_vfs<T, F>(f: F) -> Result<T, PackerError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, VfsError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| PackerError::Vfs(VfsError::Io(format!("blocking task failed: {e}"))))?
        .map_err(PackerError::Vfs)
}

async fn spawn_blocking_packer<T, F>(f: F) -> Result<T, PackerError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, PackerError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| PackerError::Vfs(VfsError::Io(format!("blocking task failed: {e}"))))?
}

fn volume_deadline_to_instant(now_ns: i64, deadline_ns: i64) -> tokio::time::Instant {
    let remaining_ns = deadline_ns.saturating_sub(now_ns).max(1) as u64;
    tokio::time::Instant::now() + Duration::from_nanos(remaining_ns)
}

/// Query `(total_bytes, available_bytes)` for the filesystem containing `path`.
fn query_fs_space_bytes(path: &Path) -> Option<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is a valid writable `statvfs`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &raw mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let total = (stat.f_blocks as u64).saturating_mul(block_size);
    #[allow(clippy::unnecessary_cast)]
    let avail = (stat.f_bavail as u64).saturating_mul(block_size);
    Some((total, avail))
}

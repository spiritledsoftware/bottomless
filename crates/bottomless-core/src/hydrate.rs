//! Detached `singleflight` Range-GET `Hydrate` and coalesced sequential prefetch (DESIGN.md §6).

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::{Mutex, RwLock};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::bpack::{
    BpackError, PackId, decode_chunk_record, decode_chunk_records_parallel, pack_remote_path,
};
use crate::circuit_breaker::{BreakerPermit, BreakerState, CircuitBreaker};
use crate::clock::Clock;
use crate::crypto::{ChunkId, VolumeKeys};
use crate::evictor::Evictor;
use crate::local_cache::LocalCache;
use crate::meta_store::{ChunkLocation, MetaStore};
use crate::remote::{
    BackendProfile, RemoteError, RemoteLane, RemoteStore, compute_jittered_backoff,
    with_remote_lane, with_retry_exhaustion_tracker,
};
use crate::space_manager::SpaceManager;
use crate::vfs::{FileExtent, InodeId, VfsError};

/// Maximum inter-chunk gap coalesced into a single Range-GET on S3 / local remotes (`256 KiB`).
pub const S3_COALESCE_MAX_GAP_BYTES: u64 = BackendProfile::S3.max_coalesce_gap_bytes;

/// Maximum inter-chunk gap coalesced into a single Range-GET on Google Drive (`512 KiB`).
pub const GDRIVE_COALESCE_MAX_GAP_BYTES: u64 = BackendProfile::GDRIVE.max_coalesce_gap_bytes;

/// Maximum total byte span of a single coalesced Range-GET (`24 MiB`, matching Google Drive's
/// `pack_target_bytes`).
pub const MAX_COALESCED_RANGE_BYTES: u64 = BackendProfile::GDRIVE.pack_target_bytes;

/// Extra byte headroom added to `profile.pack_target_bytes` when coalescing a full Pack so
/// `.bpack` per-Chunk AEAD record headers/tags (`48 B` each) never split a `pack_target`-sized
/// Pack into two Range-GETs.
const PACK_RECORD_FRAMING_HEADROOM_BYTES: u64 = 64 * 1024;

/// Adaptive byte-span escalation ladder for Pack-locality read-around and sequential prefetch:
/// `256 KiB -> 1 MiB -> 4 MiB -> remaining live Pack span` (up to `profile.pack_target_bytes`).
const ADAPTIVE_SPAN_TIER_0_BYTES: u64 = 256 * 1024;
const ADAPTIVE_SPAN_TIER_1_BYTES: u64 = 1024 * 1024;
const ADAPTIVE_SPAN_TIER_2_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of neighboring Chunks folded into a Pack-locality read-around Range-GET.
const PACK_READ_AROUND_MAX_CHUNKS: usize = 512;

/// Maximum number of same-`(parent_inode, pack_id)` sibling Chunks scanned on a cold data read
/// miss for background sibling prefetch.
const SIBLING_PREFETCH_MAX_CHUNKS: usize = 1024;

/// Maximum number of coalesced runs dispatched per Forward Assembly Area (FAA) Pack-ordered
/// window in multi-Chunk `hydrate_chunks` / `Pin` hydration so `in_flight` remains bounded while
/// each Pack is assembled completely in forward Pack order.
const FAA_MIN_WINDOW_RUNS: usize = 4;

/// Target raw byte ceiling for the first streaming-decode batch of a coalesced run (`2 MiB`) so
/// foreground waiters on the leading Chunk wake promptly while remaining Chunks stream in.
const STREAM_DECODE_FIRST_BATCH_BYTES: u64 = 2 * 1024 * 1024;

/// Target raw byte ceiling for subsequent streaming-decode batches of a coalesced run (`4 MiB`),
/// bounding peak decoded plaintext memory while keeping `codec_pool` workers saturated.
const STREAM_DECODE_BATCH_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of concurrent background prefetch decode pipelines, bounding raw in-memory Pack
/// buffers while allowing remote fetch `N+1` to pipeline ahead of streaming decode `N`.
const MAX_CONCURRENT_BG_DECODES: usize = 2;

/// Configurable hydration tuning knobs (defaults match built-in behavior).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HydrateSettings {
    /// Enable adaptive same-`Pack` read-around and read-ahead span escalation.
    pub adaptive_read_around: bool,
    /// Enable speculative sequential sibling prefetch in the background.
    pub sibling_prefetch: bool,
    /// Upper bound on a single adaptive read-around span in bytes.
    pub read_around_max_span_bytes: u64,
}

impl Default for HydrateSettings {
    fn default() -> Self {
        Self {
            adaptive_read_around: true,
            sibling_prefetch: true,
            read_around_max_span_bytes: MAX_COALESCED_RANGE_BYTES,
        }
    }
}

impl From<crate::config::HydrationConfig> for HydrateSettings {
    fn from(cfg: crate::config::HydrationConfig) -> Self {
        Self {
            adaptive_read_around: cfg.adaptive_read_around,
            sibling_prefetch: cfg.sibling_prefetch,
            read_around_max_span_bytes: cfg.read_around_max_span_bytes.max(1),
        }
    }
}

/// Maximum sequential prefetch window in Chunks on S3 / local remotes (`1 -> 2 -> 4`).
pub const S3_MAX_PREFETCH_WINDOW: usize = BackendProfile::S3.max_prefetch_window;

/// Maximum sequential prefetch window in Chunks on Google Drive (`1 -> 2 -> 4 -> 8`).
pub const GDRIVE_MAX_PREFETCH_WINDOW: usize = BackendProfile::GDRIVE.max_prefetch_window;

/// Tolerance for slightly out-of-order async kernel readahead windows (`2 MiB`).
const SEQUENTIAL_REORDER_TOLERANCE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum coalesced Range-GET span for `profile` (`pack_target_bytes` plus `.bpack` record
/// framing headroom).
pub const fn max_coalesced_range_bytes(profile: BackendProfile) -> u64 {
    profile
        .pack_target_bytes
        .saturating_add(PACK_RECORD_FRAMING_HEADROOM_BYTES)
}

#[inline]
fn adaptive_span_for_tier(tier: u8, pack_target_bytes: u64) -> u64 {
    let cap = pack_target_bytes.max(ADAPTIVE_SPAN_TIER_0_BYTES);
    match tier {
        0 => ADAPTIVE_SPAN_TIER_0_BYTES.min(cap),
        1 => ADAPTIVE_SPAN_TIER_1_BYTES.min(cap),
        2 => ADAPTIVE_SPAN_TIER_2_BYTES.min(cap),
        _ => cap,
    }
}

/// Cache-budget admission policy for [`Hydrator`] writes into `Local Cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydrateBudgetMode {
    /// Standard dual-guard admission: enforce both `cache_max_bytes` and `host_free_floor_bytes`.
    Standard,
    /// Seal-time base-`Chunk` hydration: still attempt synchronous eviction of Clean unpinned
    /// `Chunk`s and strictly enforce `host_free_floor_bytes` (ADR-0007), while allowing temporary
    /// overrun of `cache_max_bytes` so dirty staged files can seal and pack to free space.
    BypassCacheMaxHonorHostFloor,
}

/// Errors returned by [`Hydrator`] operations.
#[derive(Debug, Error)]
pub enum HydrateError {
    #[error("remote storage is offline (circuit breaker open)")]
    Offline,
    #[error("chunk {0} has no remote pack location")]
    NoRemoteLocation(ChunkId),
    #[error("remote store error: {0}")]
    Remote(#[from] RemoteError),
    #[error("bpack integrity/decode error: {0}")]
    Integrity(#[from] BpackError),
    #[error("local cache / metadata error: {0}")]
    Vfs(#[from] VfsError),
    #[error("{0}")]
    Shared(String),
}

impl HydrateError {
    /// Convert a [`HydrateError`] into a platform-neutral [`VfsError`] (`ENOSPC` preserved,
    /// `EIO` for offline/remote/integrity).
    pub fn into_vfs_error(self) -> VfsError {
        match self {
            Self::Vfs(err) => err,
            other => VfsError::Io(other.to_string()),
        }
    }
}

/// Maximum bounded transient `Hydrate` Range-GET retries for `5xx` / mid-stream transport faults
/// (when not already exhausted by an inner `PriorityHttpTransport`).
const HYDRATE_TRANSIENT_MAX_RETRIES: usize = 2;

/// Base backoff for transient `Hydrate` retries (full jitter applied).
const HYDRATE_RETRY_BASE_BACKOFF: Duration = Duration::from_millis(50);

/// Maximum backoff for transient `Hydrate` retries.
const HYDRATE_RETRY_MAX_BACKOFF: Duration = Duration::from_millis(500);

/// Cloneable singleflight outcome broadcast over a Tokio `watch` channel to all concurrent waiters,
/// preserving `Offline`, typed `VfsError` variants (`NoSpace`, `PermissionDenied`, `ReadOnly`,
/// etc.), `NoRemoteLocation`, `Integrity`, and exact `RemoteError` kinds.
#[derive(Debug, Clone)]
enum SharedOutcome {
    Ok,
    Offline,
    NoRemoteLocation(ChunkId),
    Integrity(String),
    Remote(RemoteError),
    Vfs(VfsError),
}

impl SharedOutcome {
    fn from_vfs_error(err: VfsError) -> Self {
        Self::Vfs(err)
    }

    fn vfs_io(msg: impl Into<String>) -> Self {
        Self::Vfs(VfsError::Io(msg.into()))
    }

    fn from_remote_error(err: &RemoteError) -> Self {
        Self::Remote(err.clone())
    }

    fn into_result(self) -> Result<(), HydrateError> {
        match self {
            Self::Ok => Ok(()),
            Self::Offline => Err(HydrateError::Offline),
            Self::NoRemoteLocation(cid) => Err(HydrateError::NoRemoteLocation(cid)),
            Self::Integrity(msg) => {
                Err(HydrateError::Integrity(BpackError::InvalidChunkRecord(msg)))
            }
            Self::Remote(err) => Err(HydrateError::Remote(err)),
            Self::Vfs(err) => Err(HydrateError::Vfs(err)),
        }
    }
}

enum HydrateRangeError {
    Offline,
    Remote(RemoteError),
}

/// Execute a remote Range-GET for `Hydrate` with bounded full-jitter retries on transient
/// `5xx` / mid-stream transport failures (`RemoteError::Backend`), while failing fast on
/// `InvalidGrant`, `NotFound`, `PermissionDenied`, `Permanent` (`dailyLimitExceeded`,
/// `storageQuotaExceeded`), `Unsupported`, `AlreadyExists`, and exhausted transport retries.
async fn get_range_with_transient_retry(
    remote: &dyn RemoteStore,
    path: &str,
    range: Range<u64>,
    circuit_breaker: &CircuitBreaker,
    is_probe: bool,
) -> Result<Vec<u8>, HydrateRangeError> {
    let max_retries = if is_probe {
        0
    } else {
        HYDRATE_TRANSIENT_MAX_RETRIES
    };
    let mut attempt = 0usize;

    loop {
        if attempt > 0 && !is_probe && circuit_breaker.is_open_now() {
            return Err(HydrateRangeError::Offline);
        }

        let (res, transport_exhausted) =
            with_retry_exhaustion_tracker(remote.get_range(path, range.clone())).await;
        match res {
            Ok(bytes) => return Ok(bytes),
            Err(err) => {
                let retryable = matches!(err, RemoteError::Backend(_)) && !transport_exhausted;
                if retryable && attempt < max_retries {
                    let delay = compute_jittered_backoff(
                        HYDRATE_RETRY_BASE_BACKOFF,
                        HYDRATE_RETRY_MAX_BACKOFF,
                        None,
                        attempt,
                    );
                    attempt += 1;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
                return Err(HydrateRangeError::Remote(err));
            }
        }
    }
}

type OutcomeSender = watch::Sender<Option<SharedOutcome>>;
type InFlightMap = HashMap<ChunkId, watch::Receiver<Option<SharedOutcome>>>;

/// RAII guard constructed BEFORE `tokio::spawn` and moved into the detached task so an
/// unpolled, cancelled, or panicked task can NEVER leave stale entries in `in_flight`.
struct InFlightCleanup {
    in_flight: Arc<Mutex<InFlightMap>>,
    chunk_ids: Vec<ChunkId>,
    disarmed: bool,
}

impl InFlightCleanup {
    fn new(in_flight: Arc<Mutex<InFlightMap>>, chunk_ids: Vec<ChunkId>) -> Self {
        Self {
            in_flight,
            chunk_ids,
            disarmed: false,
        }
    }

    /// Remove `chunk_ids` from `in_flight` explicitly BEFORE `tx.send(...)` and disarm Drop so
    /// any woken waiter retrying immediately cannot clone a stale terminal `watch::Receiver`.
    fn remove_now(&mut self) {
        if !self.disarmed {
            let mut map = self.in_flight.lock();
            for cid in &self.chunk_ids {
                map.remove(cid);
            }
            self.chunk_ids.clear();
            self.disarmed = true;
        }
    }

    /// Remove a completed streaming-decode subset of `ids` from `in_flight` BEFORE waking their
    /// `watch::Sender`s, keeping all remaining IDs guarded by Drop on panic/cancellation.
    fn remove_subset(&mut self, ids: &[ChunkId]) {
        if self.disarmed || ids.is_empty() {
            return;
        }
        {
            let mut map = self.in_flight.lock();
            for cid in ids {
                map.remove(cid);
            }
        }
        let removed: HashSet<ChunkId> = ids.iter().copied().collect();
        self.chunk_ids.retain(|cid| !removed.contains(cid));
        if self.chunk_ids.is_empty() {
            self.disarmed = true;
        }
    }

    /// Extend this guard to cover additional `ChunkId`s claimed into `in_flight` after creation.
    fn extend(&mut self, extra_ids: impl IntoIterator<Item = ChunkId>) {
        self.chunk_ids.extend(extra_ids);
        if !self.chunk_ids.is_empty() {
            self.disarmed = false;
        }
    }
}

impl Drop for InFlightCleanup {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Maximum prefetch window (`4` for S3/local, `8` for Google Drive).
pub const fn max_prefetch_window(profile: BackendProfile) -> usize {
    profile.max_prefetch_window
}

/// Maximum inter-chunk gap coalesced into a single Range-GET (`256 KiB` S3/local, `512 KiB` Drive).
pub const fn max_coalesce_gap_bytes(profile: BackendProfile) -> u64 {
    profile.max_coalesce_gap_bytes
}

#[derive(Debug, Clone, Copy)]
struct InodeReadAheadState {
    last_end: u64,
    window_chunks: usize,
    /// Adaptive byte-span tier (`0`: 256 KiB, `1`: 1 MiB, `2`: 4 MiB, `3`: `pack_target_bytes`).
    span_tier: u8,
    /// Per-inode `active_prefetch` cursor: exclusive file offset already covered by an active or
    /// recently submitted sequential prefetch window.
    active_prefetch_end: u64,
    /// File byte offset at which the next pipelined prefetch window should fire.
    active_prefetch_trigger: u64,
    /// Monotonic generation bumped on seek/reset so completing tasks from a prior seek never
    /// clobber a newer cursor.
    prefetch_gen: u64,
    /// Number of spawned prefetch tasks currently running for this inode's active cursor.
    active_prefetch_tasks: u32,
}

#[derive(Debug, Clone, Copy)]
enum PrefetchPlan {
    /// Non-sequential or initial read: do not prefetch.
    None,
    /// Current read is still behind `active_prefetch_trigger`; skip unless the prefetched chunk
    /// was evicted after all active tasks finished (`active_prefetch_tasks == 0`).
    CoveredByCursor {
        prefetch_gen: u64,
        active_tasks: u32,
        active_prefetch_end: u64,
        next_window_chunks: usize,
        next_tier: u8,
        target_span_bytes: u64,
    },
    /// Sequential read crossed the cursor trigger (or has no active cursor): scan and prefetch.
    Trigger {
        prefetch_gen: u64,
        window_chunks: usize,
        next_tier: u8,
        target_span_bytes: u64,
        active_tasks: u32,
    },
}

/// Per-inode sequential read-ahead tracker escalating chunk windows (`1 -> 2 -> 4 [-> 8]`) and
/// adaptive byte-spans (`256 KiB -> 1 MiB -> 4 MiB -> pack_target_bytes`) with one
/// `active_prefetch` cursor per inode/stream, resetting immediately on random seeks or mutations.
#[derive(Debug)]
pub struct ReadAheadTracker {
    max_window: usize,
    pack_target_bytes: u64,
    inodes: Mutex<HashMap<InodeId, InodeReadAheadState>>,
}

impl ReadAheadTracker {
    pub fn new(profile: BackendProfile) -> Self {
        Self {
            max_window: profile.max_prefetch_window,
            pack_target_bytes: profile.pack_target_bytes,
            inodes: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    fn is_sequential_advance(last_end: u64, offset: u64, end: u64) -> bool {
        offset == last_end
            || (end > last_end
                && offset > 0
                && offset.abs_diff(last_end) <= SEQUENTIAL_REORDER_TOLERANCE_BYTES)
    }

    /// Record a read of `[offset, offset + len)` on `inode` and return the number of upcoming
    /// Chunks to prefetch (`0` on initial or non-sequential reads, escalating `1 -> 2 -> 4 [-> 8]`).
    pub fn record_read(&self, inode: InodeId, offset: u64, len: u64) -> usize {
        if len == 0 {
            return 0;
        }
        let end = offset.saturating_add(len);
        let mut map = self.inodes.lock();
        if let Some(state) = map.get_mut(&inode) {
            if Self::is_sequential_advance(state.last_end, offset, end) {
                let next_window = if state.window_chunks == 0 {
                    1
                } else {
                    state.window_chunks.saturating_mul(2).min(self.max_window)
                };
                state.last_end = state.last_end.max(end);
                state.window_chunks = next_window;
                return next_window;
            }
            state.last_end = end;
            state.window_chunks = 0;
            state.span_tier = 0;
            state.active_prefetch_end = 0;
            state.active_prefetch_trigger = 0;
            state.prefetch_gen = state.prefetch_gen.wrapping_add(1);
            state.active_prefetch_tasks = 0;
            0
        } else {
            // Keep tracker memory bounded if many inodes are read transiently.
            if map.len() >= 16_384 {
                map.clear();
            }
            map.insert(
                inode,
                InodeReadAheadState {
                    last_end: end,
                    window_chunks: 0,
                    span_tier: 0,
                    active_prefetch_end: 0,
                    active_prefetch_trigger: 0,
                    prefetch_gen: 0,
                    active_prefetch_tasks: 0,
                },
            );
            0
        }
    }

    /// Record a read on `inode` and decide whether the per-stream `active_prefetch` cursor is
    /// already covering upcoming bytes or whether a new escalated prefetch window should fire.
    fn plan_prefetch_after_read(&self, inode: InodeId, offset: u64, len: u64) -> PrefetchPlan {
        if len == 0 {
            return PrefetchPlan::None;
        }
        let end = offset.saturating_add(len);
        let mut map = self.inodes.lock();
        if let Some(state) = map.get_mut(&inode) {
            if Self::is_sequential_advance(state.last_end, offset, end) {
                state.last_end = state.last_end.max(end);
                let next_window = if state.window_chunks == 0 {
                    1
                } else {
                    state.window_chunks.saturating_mul(2).min(self.max_window)
                };
                let next_tier = state.span_tier.saturating_add(1).min(3);
                let target_span_bytes = adaptive_span_for_tier(next_tier, self.pack_target_bytes);

                if state.active_prefetch_end > end && end < state.active_prefetch_trigger {
                    return PrefetchPlan::CoveredByCursor {
                        prefetch_gen: state.prefetch_gen,
                        active_tasks: state.active_prefetch_tasks,
                        active_prefetch_end: state.active_prefetch_end,
                        next_window_chunks: next_window,
                        next_tier,
                        target_span_bytes,
                    };
                }

                return PrefetchPlan::Trigger {
                    prefetch_gen: state.prefetch_gen,
                    window_chunks: next_window,
                    next_tier,
                    target_span_bytes,
                    active_tasks: state.active_prefetch_tasks,
                };
            }

            // Random/backward seek: reset sequential streak and invalidate any prior cursor.
            state.last_end = end;
            state.window_chunks = 0;
            state.span_tier = 0;
            state.active_prefetch_end = 0;
            state.active_prefetch_trigger = 0;
            state.prefetch_gen = state.prefetch_gen.wrapping_add(1);
            state.active_prefetch_tasks = 0;
            PrefetchPlan::None
        } else {
            if map.len() >= 16_384 {
                map.clear();
            }
            map.insert(
                inode,
                InodeReadAheadState {
                    last_end: end,
                    window_chunks: 0,
                    span_tier: 0,
                    active_prefetch_end: 0,
                    active_prefetch_trigger: 0,
                    prefetch_gen: 0,
                    active_prefetch_tasks: 0,
                },
            );
            PrefetchPlan::None
        }
    }

    /// Clear a stale cursor when previously prefetched chunks have been evicted before the reader
    /// reached them.
    fn clear_stale_cursor(&self, inode: InodeId, expected_gen: u64) {
        let mut map = self.inodes.lock();
        if let Some(state) = map.get_mut(&inode)
            && state.prefetch_gen == expected_gen
            && state.active_prefetch_tasks == 0
        {
            state.active_prefetch_end = 0;
            state.active_prefetch_trigger = 0;
        }
    }

    /// Commit an advanced `active_prefetch` cursor atomically before spawning the background task.
    /// Returns `true` if `expected_gen` still matched and the cursor was committed.
    #[allow(clippy::too_many_arguments)]
    fn commit_prefetch_cursor(
        &self,
        inode: InodeId,
        expected_gen: u64,
        window_chunks: usize,
        span_tier: u8,
        active_prefetch_end: u64,
        active_prefetch_trigger: u64,
        spawn_task: bool,
    ) -> bool {
        let mut map = self.inodes.lock();
        let Some(state) = map.get_mut(&inode) else {
            return false;
        };
        if state.prefetch_gen != expected_gen {
            return false;
        }
        // If another concurrent active prefetch task already advanced the cursor to or beyond
        // this window, skip spawning a duplicate prefetch. Gate strictly on
        // `state.active_prefetch_tasks > 0` so a completed task's stale cursor never suppresses
        // re-prefetching after eviction.
        if spawn_task
            && state.active_prefetch_tasks > 0
            && state.active_prefetch_end >= active_prefetch_end
        {
            return false;
        }
        state.window_chunks = state.window_chunks.max(window_chunks);
        state.span_tier = state.span_tier.max(span_tier);
        if state.active_prefetch_tasks > 0 {
            state.active_prefetch_end = state.active_prefetch_end.max(active_prefetch_end);
            state.active_prefetch_trigger =
                state.active_prefetch_trigger.max(active_prefetch_trigger);
        } else {
            state.active_prefetch_end = active_prefetch_end;
            state.active_prefetch_trigger = active_prefetch_trigger;
        }
        if spawn_task {
            state.active_prefetch_tasks = state.active_prefetch_tasks.saturating_add(1);
        }
        true
    }

    fn finish_prefetch_task(&self, inode: InodeId, expected_gen: u64, claimed_any: bool) {
        let mut map = self.inodes.lock();
        if let Some(state) = map.get_mut(&inode)
            && state.prefetch_gen == expected_gen
        {
            state.active_prefetch_tasks = state.active_prefetch_tasks.saturating_sub(1);
            if !claimed_any && state.active_prefetch_tasks == 0 {
                state.active_prefetch_end = 0;
                state.active_prefetch_trigger = 0;
            }
        }
    }

    /// Reset sequential tracking for `inode` (on write, truncate, unlink, or forget).
    pub fn reset(&self, inode: InodeId) {
        self.inodes.lock().remove(&inode);
    }
}

/// RAII guard tracking a spawned per-inode prefetch task against [`ReadAheadTracker`].
struct PrefetchCursorGuard {
    read_ahead: Arc<ReadAheadTracker>,
    inode: InodeId,
    prefetch_gen: u64,
    claimed_any: bool,
}

impl PrefetchCursorGuard {
    fn mark_claimed(&mut self) {
        self.claimed_any = true;
    }
}

impl Drop for PrefetchCursorGuard {
    fn drop(&mut self) {
        self.read_ahead
            .finish_prefetch_task(self.inode, self.prefetch_gen, self.claimed_any);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAroundDirection {
    /// Initial miss or mid-Pack read: expand symmetrically around `loc.pack_offset`, spilling
    /// unused budget to the other side if one end of the Pack or a `> max_gap` hole is hit.
    Bidirectional,
    /// Forward-contiguous sequential miss: expand forward from `loc.pack_offset`.
    Forward,
    /// Reverse-contiguous sequential miss: expand backward before `loc.pack_offset`.
    Backward,
}

#[derive(Debug, Clone, Copy)]
struct PackReadAroundState {
    last_start: u64,
    last_end: u64,
    /// Adaptive byte-span tier (`0`: 256 KiB, `1`: 1 MiB, `2`: 4 MiB, `3`: `pack_target_bytes`).
    tier: u8,
    /// Suppresses speculative read-around after a sparse random seek until contiguous access
    /// resumes.
    suppressed: bool,
}

/// Per-Pack adaptive bidirectional read-around tracker replacing the fixed `256 KiB` Chunk-size cap.
///
/// Escalates read-around byte-spans `256 KiB -> 1 MiB -> 4 MiB -> remaining live Pack span`
/// (up to `profile.pack_target_bytes`) on forward- or reverse-contiguous misses within a Pack,
/// centers initial misses bidirectionally around `loc.pack_offset`, and suppresses read-around
/// on sparse random seeks so random reads never trigger whole-Pack amplification.
#[derive(Debug, Default)]
struct PackReadAroundTracker {
    packs: Mutex<HashMap<(PackId, u64), PackReadAroundState>>,
}

impl PackReadAroundTracker {
    /// Plan an adaptive read-around `(tier, span_bytes, direction)` for a single-Chunk cold miss
    /// at `[chunk_start, chunk_end)` inside `(pack_id, created_epoch)`.
    ///
    /// Returns `None` when a sparse random seek is detected (read-around suppressed).
    fn plan_span(
        &self,
        pack_id: PackId,
        created_epoch: u64,
        chunk_start: u64,
        chunk_end: u64,
        max_gap_bytes: u64,
        pack_target_bytes: u64,
    ) -> Option<(u8, u64, ReadAroundDirection)> {
        let key = (pack_id, created_epoch);
        let mut map = self.packs.lock();
        if let Some(state) = map.get_mut(&key) {
            let is_forward_contiguous = chunk_start >= state.last_end
                && chunk_start.saturating_sub(state.last_end) <= max_gap_bytes;
            let is_backward_contiguous = chunk_end <= state.last_start
                && state.last_start.saturating_sub(chunk_end) <= max_gap_bytes;
            let is_overlapping = chunk_start < state.last_end && chunk_end > state.last_start;

            if is_forward_contiguous || is_backward_contiguous {
                let next_tier = if state.suppressed {
                    1
                } else {
                    state.tier.saturating_add(1).min(3)
                };
                state.suppressed = false;
                state.tier = next_tier;
                state.last_start = chunk_start;
                state.last_end = chunk_end;
                let dir = if is_forward_contiguous {
                    ReadAroundDirection::Forward
                } else {
                    ReadAroundDirection::Backward
                };
                return Some((
                    next_tier,
                    adaptive_span_for_tier(next_tier, pack_target_bytes),
                    dir,
                ));
            }
            if is_overlapping {
                state.suppressed = false;
                let tier = state.tier;
                state.last_start = chunk_start;
                state.last_end = chunk_end;
                return Some((
                    tier,
                    adaptive_span_for_tier(tier, pack_target_bytes),
                    ReadAroundDirection::Bidirectional,
                ));
            }

            // Non-contiguous jump (`> max_gap` forward or backward): suppress read-around.
            state.suppressed = true;
            state.tier = 0;
            state.last_start = chunk_start;
            state.last_end = chunk_end;
            None
        } else {
            if map.len() >= 4_096 {
                map.clear();
            }
            map.insert(
                key,
                PackReadAroundState {
                    last_start: chunk_start,
                    last_end: chunk_end,
                    tier: 0,
                    suppressed: false,
                },
            );
            Some((
                0,
                adaptive_span_for_tier(0, pack_target_bytes),
                ReadAroundDirection::Bidirectional,
            ))
        }
    }

    /// Record the actual `[fetched_start, fetched_end)` byte span fetched by a read-around
    /// Range-GET so subsequent forward- or reverse-contiguous misses advance from the fetched
    /// boundaries.
    fn record_fetched_span(
        &self,
        pack_id: PackId,
        created_epoch: u64,
        expected_chunk_start: u64,
        expected_chunk_end: u64,
        fetched_start: u64,
        fetched_end: u64,
    ) {
        let mut map = self.packs.lock();
        if let Some(state) = map.get_mut(&(pack_id, created_epoch))
            && state.last_start == expected_chunk_start
            && state.last_end == expected_chunk_end
        {
            state.last_start = state.last_start.min(fetched_start);
            state.last_end = state.last_end.max(fetched_end);
        }
    }

    /// Keep per-Pack cursor in sync when a coalesced run hydrates a contiguous span from the same
    /// Pack.
    fn observe_coalesced_run(
        &self,
        pack_id: PackId,
        created_epoch: u64,
        range_start: u64,
        range_end: u64,
        max_gap_bytes: u64,
    ) {
        let key = (pack_id, created_epoch);
        let mut map = self.packs.lock();
        if let Some(state) = map.get_mut(&key) {
            if range_start >= state.last_end
                && range_start.saturating_sub(state.last_end) <= max_gap_bytes
            {
                state.suppressed = false;
                state.tier = state.tier.saturating_add(1).min(3);
                state.last_end = state.last_end.max(range_end);
            } else if range_end <= state.last_start
                && state.last_start.saturating_sub(range_end) <= max_gap_bytes
            {
                state.suppressed = false;
                state.tier = state.tier.saturating_add(1).min(3);
                state.last_start = state.last_start.min(range_start);
            } else if range_start < state.last_end && range_end > state.last_start {
                state.last_start = state.last_start.min(range_start);
                state.last_end = state.last_end.max(range_end);
            }
        }
    }
}

/// A group of Chunks residing in the same remote `.bpack` whose encrypted byte ranges are
/// close enough (`<= max_gap`, total span `<= max_span_bytes`) to coalesce into a single HTTP
/// Range-GET.
#[derive(Debug, Clone)]
pub struct CoalescedRun {
    pub pack_id: PackId,
    pub created_epoch: u64,
    pub range_start: u64,
    pub range_end: u64,
    pub chunks: Vec<ChunkLocation>,
}

/// Partition `locations` by `(pack_id, created_epoch)`, sort by `pack_offset`, and coalesce
/// nearby records within `max_gap_bytes` and [`MAX_COALESCED_RANGE_BYTES`] into [`CoalescedRun`]s.
pub fn plan_coalesced_runs(locations: &[ChunkLocation], max_gap_bytes: u64) -> Vec<CoalescedRun> {
    plan_coalesced_runs_with_max_span(
        locations,
        max_gap_bytes,
        MAX_COALESCED_RANGE_BYTES.saturating_add(PACK_RECORD_FRAMING_HEADROOM_BYTES),
    )
}

/// Like [`plan_coalesced_runs`], with an explicit per-run maximum byte span (`max_span_bytes`).
pub fn plan_coalesced_runs_with_max_span(
    locations: &[ChunkLocation],
    max_gap_bytes: u64,
    max_span_bytes: u64,
) -> Vec<CoalescedRun> {
    if locations.is_empty() {
        return Vec::new();
    }

    let mut pack_order: Vec<(PackId, u64)> = Vec::new();
    let mut by_pack: HashMap<(PackId, u64), Vec<ChunkLocation>> = HashMap::new();
    for &loc in locations {
        let key = (loc.pack_id, loc.created_epoch);
        by_pack
            .entry(key)
            .or_insert_with(|| {
                pack_order.push(key);
                Vec::new()
            })
            .push(loc);
    }

    let mut runs = Vec::new();
    for key in pack_order {
        let (pack_id, created_epoch) = key;
        let Some(mut items) = by_pack.remove(&key) else {
            continue;
        };
        items.sort_by_key(|l| l.pack_offset);
        let mut iter = items.into_iter();
        let Some(first) = iter.next() else {
            continue;
        };
        let mut current = CoalescedRun {
            pack_id,
            created_epoch,
            range_start: first.pack_offset,
            range_end: first
                .pack_offset
                .saturating_add(u64::from(first.pack_enc_len)),
            chunks: vec![first],
        };

        for loc in iter {
            let loc_start = loc.pack_offset;
            let loc_end = loc.pack_offset.saturating_add(u64::from(loc.pack_enc_len));
            let gap = loc_start.saturating_sub(current.range_end);
            let new_end = current.range_end.max(loc_end);
            let new_span = new_end.saturating_sub(current.range_start);

            if gap <= max_gap_bytes && new_span <= max_span_bytes {
                current.range_end = new_end;
                current.chunks.push(loc);
            } else {
                runs.push(current);
                current = CoalescedRun {
                    pack_id,
                    created_epoch,
                    range_start: loc_start,
                    range_end: loc_end,
                    chunks: vec![loc],
                };
            }
        }
        runs.push(current);
    }

    runs
}

/// Forward Assembly Area (FAA) Pack-ordered coalesced run planner.
///
/// Groups all `locations` by `(created_epoch, pack_id)`, orders Packs deterministically in
/// forward `(created_epoch ASC, pack_id ASC)` order, and sorts Chunks by `pack_offset ASC` within
/// each Pack so multi-Chunk `hydrate_chunks` and `Pin` hydration visit each `Pack` once in
/// forward Pack-offset order rather than thrashing across interleaved Packs.
pub fn plan_faa_coalesced_runs(
    locations: &[ChunkLocation],
    max_gap_bytes: u64,
    max_span_bytes: u64,
) -> Vec<CoalescedRun> {
    let mut runs = plan_coalesced_runs_with_max_span(locations, max_gap_bytes, max_span_bytes);
    runs.sort_by_key(|r| (r.created_epoch, r.pack_id, r.range_start));
    runs
}

/// Detached `singleflight` Range-GET `Hydrator` with concurrency semaphore, dual-guard eviction
/// enforcement, transport-only [`CircuitBreaker`], and sequential coalesced prefetch.
pub struct Hydrator {
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    remote: Arc<dyn RemoteStore>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    space_manager: Arc<SpaceManager>,
    evictor: Arc<Evictor>,
    circuit_breaker: Arc<CircuitBreaker>,
    hydrate_sem: Arc<Semaphore>,
    /// Dedicated concurrency cap (`max(2, max_hydrates / 4)`) acquired ONLY by speculative
    /// background prefetch tasks so read-ahead never starves foreground demand `Hydrate`s.
    prefetch_sem: Arc<Semaphore>,
    /// Bounds concurrent background prefetch streaming-decode pipelines so remote fetch `N+1`
    /// pipelines ahead of decode `N` while capping peak in-memory raw Pack buffers.
    bg_decode_sem: Arc<Semaphore>,
    in_flight: Arc<Mutex<InFlightMap>>,
    read_ahead: Arc<ReadAheadTracker>,
    pack_read_around: Arc<PackReadAroundTracker>,
    /// Deduplicates concurrent background same-`(parent_inode, pack_id)` sibling prefetch scans.
    active_sibling_prefetches: Arc<Mutex<HashSet<(InodeId, PackId)>>>,
    /// Persistent Tokio runtime handle (e.g. `BottomlessFs::remote_handle().clone()`)
    /// so inline OS-thread reads can still dispatch background prefetch onto `remote_rt`.
    runtime_handle: RwLock<Option<tokio::runtime::Handle>>,
    /// Shared surfaced auth error slot (e.g. Google Drive `invalid_grant`), set on `InvalidGrant`
    /// and cleared on successful remote operations so `bottomless status` reports it.
    auth_error: Arc<RwLock<Option<String>>>,
    /// Effective configurable hydration tuning settings.
    settings: HydrateSettings,
}

impl std::fmt::Debug for Hydrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hydrator")
            .field("profile", &self.remote.profile())
            .field("circuit_breaker", &self.circuit_breaker)
            .finish_non_exhaustive()
    }
}

impl Hydrator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        meta: Arc<MetaStore>,
        local_cache: Arc<LocalCache>,
        remote: Arc<dyn RemoteStore>,
        keys: Arc<VolumeKeys>,
        clock: Arc<dyn Clock>,
        space_manager: Arc<SpaceManager>,
        evictor: Arc<Evictor>,
        circuit_breaker: Arc<CircuitBreaker>,
    ) -> Self {
        Self::new_with_settings(
            meta,
            local_cache,
            remote,
            keys,
            clock,
            space_manager,
            evictor,
            circuit_breaker,
            HydrateSettings::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_settings(
        meta: Arc<MetaStore>,
        local_cache: Arc<LocalCache>,
        remote: Arc<dyn RemoteStore>,
        keys: Arc<VolumeKeys>,
        clock: Arc<dyn Clock>,
        space_manager: Arc<SpaceManager>,
        evictor: Arc<Evictor>,
        circuit_breaker: Arc<CircuitBreaker>,
        settings: HydrateSettings,
    ) -> Self {
        let profile = remote.profile();
        let max_hydrates = profile.max_hydrates.max(1);
        let max_prefetches = (max_hydrates / 4)
            .max(2)
            .min(max_hydrates.saturating_sub(1).max(1));
        Self {
            meta,
            local_cache,
            remote,
            keys,
            clock,
            space_manager,
            evictor,
            circuit_breaker,
            hydrate_sem: Arc::new(Semaphore::new(max_hydrates)),
            prefetch_sem: Arc::new(Semaphore::new(max_prefetches)),
            bg_decode_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_BG_DECODES)),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            read_ahead: Arc::new(ReadAheadTracker::new(profile)),
            pack_read_around: Arc::new(PackReadAroundTracker::default()),
            active_sibling_prefetches: Arc::new(Mutex::new(HashSet::new())),
            runtime_handle: RwLock::new(None),
            auth_error: Arc::new(RwLock::new(None)),
            settings,
        }
    }

    /// Return the effective configurable hydration tuning settings.
    pub fn settings(&self) -> HydrateSettings {
        self.settings
    }

    /// Return the shared surfaced authentication error slot (set on `InvalidGrant`, cleared on
    /// successful remote ops) so `Packer` and `VolumeIpcHandler` can share it.
    pub fn auth_error_slot(&self) -> Arc<RwLock<Option<String>>> {
        self.auth_error.clone()
    }

    /// Attach a persistent Tokio runtime handle (e.g. `remote_rt`) used to spawn detached
    /// singleflight and background prefetch tasks even when called from non-Tokio FUSE threads.
    pub fn set_runtime_handle(&self, handle: tokio::runtime::Handle) {
        *self.runtime_handle.write() = Some(handle);
    }

    /// Return the explicit persistent runtime handle if configured.
    pub fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime_handle.read().clone()
    }

    fn resolve_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        if let Some(h) = self.runtime_handle.read().clone() {
            return Some(h);
        }
        tokio::runtime::Handle::try_current().ok()
    }

    pub fn circuit_breaker(&self) -> &Arc<CircuitBreaker> {
        &self.circuit_breaker
    }

    pub fn space_manager(&self) -> &Arc<SpaceManager> {
        &self.space_manager
    }

    pub fn evictor(&self) -> &Arc<Evictor> {
        &self.evictor
    }

    pub fn read_ahead(&self) -> &ReadAheadTracker {
        &self.read_ahead
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.lock().len()
    }

    /// Hydrate a single remote `Chunk` into `Local Cache` using detached `singleflight`.
    ///
    /// If `N` concurrent callers request the same evicted `ChunkId`, **exactly 1** remote
    /// Range-GET executes; all callers await its `watch::Receiver`. If any caller cancels or
    /// drops its future, the detached Tokio task still completes cleanly for remaining waiters.
    pub async fn hydrate_chunk(&self, chunk_id: ChunkId) -> Result<(), HydrateError> {
        self.hydrate_chunk_with_budget(chunk_id, HydrateBudgetMode::Standard)
            .await
    }

    /// Like [`Hydrator::hydrate_chunk`], with an explicit [`HydrateBudgetMode`] (used by sealing
    /// to temporarily bypass `cache_max_bytes` while still enforcing `host_free_floor_bytes`).
    pub async fn hydrate_chunk_with_budget(
        &self,
        chunk_id: ChunkId,
        budget_mode: HydrateBudgetMode,
    ) -> Result<(), HydrateError> {
        self.hydrate_chunk_with_budget_and_inode(chunk_id, budget_mode, None)
            .await
    }

    async fn hydrate_chunk_with_budget_and_inode(
        &self,
        chunk_id: ChunkId,
        budget_mode: HydrateBudgetMode,
        cold_read_inode: Option<InodeId>,
    ) -> Result<(), HydrateError> {
        for attempt in 0..2 {
            // Fast path 1: hot RAM cache hit (zero locks on `in_flight`/`local_db`, zero `stat`).
            if self.local_cache.has_chunk_in_ram(&chunk_id) {
                return Ok(());
            }

            // Fast path 2: join an already-in-flight singleflight without touching `local.db` or disk.
            let existing_rx = { self.in_flight.lock().get(&chunk_id).cloned() };
            let (mut rx, joined_existing) = if let Some(rx) = existing_rx {
                (rx, true)
            } else {
                // Fast path 3: check `local.db` presence before probing disk.
                // - Absent from `local_chunks` -> definitely uncached (zero `stat(2)`).
                // - Present in `local_chunks` -> verify on disk for stale-DB fallback (if the
                //   disk file was removed externally / `ENOENT`, fall through to hydrate cleanly).
                if self.local_cache.is_chunk_cached_db(&chunk_id)?
                    && self.local_cache.is_chunk_cached(&chunk_id)
                {
                    return Ok(());
                }

                // Resolve the Tokio runtime handle BEFORE acquiring `self.in_flight.lock()` so we
                // never hold `in_flight` across runtime handle resolution or `spawn`.
                let spawn_handle = self.resolve_runtime_handle().ok_or_else(|| {
                    HydrateError::Vfs(VfsError::Io(
                        "no Tokio runtime handle available for Hydrate".into(),
                    ))
                })?;

                // Re-check `in_flight` and register a new singleflight atomically.
                let mut map = self.in_flight.lock();
                if let Some(existing_rx) = map.get(&chunk_id) {
                    (existing_rx.clone(), true)
                } else {
                    // Check circuit breaker BEFORE spawning: when Open (< next_probe_at_ns), fail
                    // immediately in < 1 ms with 0 remote calls!
                    let permit = self
                        .circuit_breaker
                        .acquire()
                        .map_err(|_| HydrateError::Offline)?;

                    let (tx, rx) = watch::channel(None);
                    map.insert(chunk_id, rx.clone());

                    // Construct cleanup guard BEFORE releasing `map` and spawning so an
                    // unpolled/cancelled task can NEVER wedge `in_flight` permanently.
                    let cleanup = InFlightCleanup::new(self.in_flight.clone(), vec![chunk_id]);
                    drop(map);

                    let meta = self.meta.clone();
                    let local_cache = self.local_cache.clone();
                    let remote = self.remote.clone();
                    let keys = self.keys.clone();
                    let clock = self.clock.clone();
                    let space_manager = self.space_manager.clone();
                    let evictor = self.evictor.clone();
                    let circuit_breaker = self.circuit_breaker.clone();
                    let sem = self.hydrate_sem.clone();
                    let auth_error = self.auth_error.clone();
                    let in_flight = self.in_flight.clone();
                    let pack_read_around = self.pack_read_around.clone();
                    let sibling_ctx = cold_read_inode
                        .filter(|_| self.settings.sibling_prefetch)
                        .map(|inode| SiblingPrefetchContext {
                            inode,
                            spawn_handle: spawn_handle.clone(),
                            prefetch_sem: self.prefetch_sem.clone(),
                            bg_decode_sem: self.bg_decode_sem.clone(),
                            in_flight: self.in_flight.clone(),
                            active_sibling_prefetches: self.active_sibling_prefetches.clone(),
                            pack_read_around: self.pack_read_around.clone(),
                            meta: self.meta.clone(),
                            local_cache: self.local_cache.clone(),
                            remote: self.remote.clone(),
                            keys: self.keys.clone(),
                            clock: self.clock.clone(),
                            space_manager: self.space_manager.clone(),
                            evictor: self.evictor.clone(),
                            circuit_breaker: self.circuit_breaker.clone(),
                            hydrate_sem: self.hydrate_sem.clone(),
                            auth_error: self.auth_error.clone(),
                            settings: self.settings,
                        });
                    let settings = self.settings;

                    spawn_handle.spawn(with_remote_lane(RemoteLane::Foreground, async move {
                        execute_single_hydrate(
                            chunk_id,
                            tx,
                            cleanup,
                            in_flight,
                            pack_read_around,
                            sibling_ctx,
                            meta,
                            local_cache,
                            remote,
                            keys,
                            clock,
                            space_manager,
                            evictor,
                            circuit_breaker,
                            sem,
                            permit,
                            auth_error,
                            budget_mode,
                            settings,
                        )
                        .await;
                    }));

                    (rx, false)
                }
            };

            // Wait for the detached task to broadcast a terminal outcome.
            let res = loop {
                if let Some(outcome) = rx.borrow().clone() {
                    break outcome.into_result();
                }
                if rx.changed().await.is_err() {
                    // Sender dropped unexpectedly (e.g. task panicked); check if file landed anyway.
                    if self.local_cache.is_chunk_cached(&chunk_id) {
                        return Ok(());
                    }
                    break Err(HydrateError::Shared(
                        "detached hydrate task terminated unexpectedly".into(),
                    ));
                }
            };

            // If a seal-hydration caller joined an existing `Standard` singleflight that failed
            // with `NoSpace` due to `cache_max_bytes`, retry once with its own bypass task.
            if attempt == 0
                && joined_existing
                && budget_mode == HydrateBudgetMode::BypassCacheMaxHonorHostFloor
                && matches!(res, Err(HydrateError::Vfs(VfsError::NoSpace)))
            {
                continue;
            }
            return res;
        }
        Err(HydrateError::Vfs(VfsError::NoSpace))
    }

    /// Hydrate a batch of missing `ChunkIds` using Forward Assembly Area (FAA) Pack-ordered
    /// Range-GET coalescing and `singleflight` deduplication so bulk reads, `Pin` hydration, and
    /// `bottomless hydrate` collapse dozens of adjacent Chunks into 1–2 Range-GETs per Pack in
    /// forward Pack order.
    pub async fn hydrate_chunks(&self, chunk_ids: &[ChunkId]) -> Result<(), HydrateError> {
        self.hydrate_chunks_with_budget_and_inode(chunk_ids, HydrateBudgetMode::Standard, None)
            .await
    }

    /// Explicit Forward Assembly Area (FAA) Pack-ordered multi-Chunk hydration (used by `Pin`
    /// subtree hydration and bulk multi-Pack hydrations).
    pub async fn hydrate_chunks_faa(&self, chunk_ids: &[ChunkId]) -> Result<(), HydrateError> {
        self.hydrate_chunks_with_budget_and_inode(chunk_ids, HydrateBudgetMode::Standard, None)
            .await
    }

    /// Hydrate missing `ChunkIds` on a cold data read miss for `inode`.
    ///
    /// Identical to [`Self::hydrate_chunks`], except that when the cold read succeeds and
    /// `BreakerState::Closed` + `SpaceManager::should_allow_prefetch()` hold, it also dispatches
    /// a non-blocking `RemoteLane::Background` prefetch of same-`(parent_inode, pack_id)` sibling
    /// regular-file `Chunks` (never triggered on `readdir`, `stat`, or warm cache hits).
    pub async fn hydrate_chunks_for_cold_read(
        &self,
        inode: InodeId,
        chunk_ids: &[ChunkId],
    ) -> Result<(), HydrateError> {
        self.hydrate_chunks_with_budget_and_inode(
            chunk_ids,
            HydrateBudgetMode::Standard,
            Some(inode),
        )
        .await
    }

    /// Like [`Hydrator::hydrate_chunks`], with an explicit [`HydrateBudgetMode`].
    pub async fn hydrate_chunks_with_budget(
        &self,
        chunk_ids: &[ChunkId],
        budget_mode: HydrateBudgetMode,
    ) -> Result<(), HydrateError> {
        self.hydrate_chunks_with_budget_and_inode(chunk_ids, budget_mode, None)
            .await
    }

    async fn hydrate_chunks_with_budget_and_inode(
        &self,
        chunk_ids: &[ChunkId],
        budget_mode: HydrateBudgetMode,
        cold_read_inode: Option<InodeId>,
    ) -> Result<(), HydrateError> {
        let mut current_ids: Vec<ChunkId> = chunk_ids.to_vec();
        for attempt in 0..2 {
            if current_ids.is_empty() {
                return Ok(());
            }
            if current_ids.len() == 1 {
                return self
                    .hydrate_chunk_with_budget_and_inode(
                        current_ids[0],
                        budget_mode,
                        cold_read_inode,
                    )
                    .await;
            }

            // Deduplicate and skip hot RAM-cache hits first (zero `stat(2)`, zero DB).
            let mut candidates = Vec::with_capacity(current_ids.len());
            let mut seen = HashSet::with_capacity(current_ids.len());
            for &cid in &current_ids {
                if seen.insert(cid) && !self.local_cache.has_chunk_in_ram(&cid) {
                    candidates.push(cid);
                }
            }
            if candidates.is_empty() {
                return Ok(());
            }

            // Split already-in-flight chunks (join existing singleflight) from candidates needing
            // DB/disk presence checks.
            let mut receivers: Vec<(ChunkId, watch::Receiver<Option<SharedOutcome>>)> =
                Vec::with_capacity(candidates.len());
            let mut joined_existing: HashSet<ChunkId> = HashSet::new();
            let mut not_in_flight: Vec<ChunkId> = Vec::with_capacity(candidates.len());
            {
                let map = self.in_flight.lock();
                for cid in candidates {
                    if let Some(existing) = map.get(&cid) {
                        joined_existing.insert(cid);
                        receivers.push((cid, existing.clone()));
                    } else {
                        not_in_flight.push(cid);
                    }
                }
            }

            // Batch-check `local.db` presence before probing disk:
            // - Absent from `local_chunks` -> definitely uncached (zero `stat(2)`).
            // - Present in `local_chunks` -> probe disk only for stale-DB fallback (`ENOENT`).
            let mut to_lookup: Vec<ChunkId> = Vec::new();
            if !not_in_flight.is_empty() {
                let uncached_db: HashSet<ChunkId> = self
                    .local_cache
                    .filter_uncached_chunks_db(&not_in_flight)?
                    .into_iter()
                    .collect();
                to_lookup.reserve(not_in_flight.len());
                for cid in not_in_flight {
                    if uncached_db.contains(&cid) || !self.local_cache.is_chunk_cached(&cid) {
                        to_lookup.push(cid);
                    }
                }
            }

            if receivers.is_empty() && to_lookup.is_empty() {
                return Ok(());
            }
            if receivers.is_empty() && to_lookup.len() == 1 {
                return self
                    .hydrate_chunk_with_budget_and_inode(to_lookup[0], budget_mode, cold_read_inode)
                    .await;
            }

            let spawn_handle = self.resolve_runtime_handle().ok_or_else(|| {
                HydrateError::Vfs(VfsError::Io(
                    "no Tokio runtime handle available for Hydrate".into(),
                ))
            })?;

            let mut first_err: Option<HydrateError> = None;
            let mut retry_ids: Vec<ChunkId> = Vec::new();

            if !to_lookup.is_empty() {
                // Capture `pin_sync_gen` strictly BEFORE querying `meta.db` so `ChunkLocation::is_pinned`
                // can be passed straight through to cache commit without a redundant `meta.db` query
                // (OPT-45), falling back to a fresh re-query only if `Pin`/`Unpin` bumps `pin_sync_gen`.
                let meta = self.meta.clone();
                let local_cache = self.local_cache.clone();
                let lookup_ids = to_lookup.clone();
                let (initial_pin_sync_gen, loc_map) = tokio::task::spawn_blocking(move || {
                    let pin_sync_gen = local_cache.pin_sync_gen()?;
                    let locs = meta.get_chunk_locations_batch(&lookup_ids)?;
                    Ok::<_, VfsError>((pin_sync_gen, locs))
                })
                .await
                .map_err(|e| {
                    HydrateError::Vfs(VfsError::Io(format!(
                        "spawn_blocking get_chunk_locations_batch failed: {e}"
                    )))
                })?
                .map_err(HydrateError::Vfs)?;

                let mut locs = Vec::with_capacity(to_lookup.len());
                for &cid in &to_lookup {
                    match loc_map.get(&cid) {
                        Some(&loc) => locs.push(loc),
                        None => {
                            if !self.local_cache.is_chunk_cached(&cid) {
                                return Err(HydrateError::NoRemoteLocation(cid));
                            }
                        }
                    }
                }

                // Forward Assembly Area (FAA) Pack-ordered assembly: group all Chunks by
                // `(created_epoch, pack_id)`, sort by `pack_offset ASC`, and execute in bounded
                // Pack-ordered FAA windows so every Pack is assembled in one forward pass.
                let profile = self.remote.profile();
                let runs = plan_faa_coalesced_runs(
                    &locs,
                    profile.max_coalesce_gap_bytes,
                    max_coalesced_range_bytes(profile),
                );
                let faa_window_runs = profile
                    .max_hydrates
                    .saturating_mul(2)
                    .max(FAA_MIN_WINDOW_RUNS);
                let mut triggered_sibling_packs: HashSet<PackId> = HashSet::new();

                for window in runs.chunks(faa_window_runs) {
                    let mut window_receivers: Vec<(
                        ChunkId,
                        watch::Receiver<Option<SharedOutcome>>,
                    )> = Vec::new();
                    if !receivers.is_empty() {
                        window_receivers.append(&mut receivers);
                    }

                    for run in window {
                        let mut claimed_locs = Vec::with_capacity(run.chunks.len());
                        let mut senders = Vec::with_capacity(run.chunks.len());
                        let (permit, cleanup) = {
                            let mut map = self.in_flight.lock();
                            for &loc in &run.chunks {
                                if let Some(existing) = map.get(&loc.chunk_id) {
                                    joined_existing.insert(loc.chunk_id);
                                    window_receivers.push((loc.chunk_id, existing.clone()));
                                } else {
                                    claimed_locs.push(loc);
                                }
                            }
                            if claimed_locs.is_empty() {
                                continue;
                            }
                            let permit = match self.circuit_breaker.acquire() {
                                Ok(p) => p,
                                Err(_) => return Err(HydrateError::Offline),
                            };
                            let mut claimed_ids = Vec::with_capacity(claimed_locs.len());
                            for loc in &claimed_locs {
                                let (tx, rx) = watch::channel(None);
                                map.insert(loc.chunk_id, rx.clone());
                                window_receivers.push((loc.chunk_id, rx));
                                senders.push((loc.chunk_id, tx));
                                claimed_ids.push(loc.chunk_id);
                            }
                            let cleanup = InFlightCleanup::new(self.in_flight.clone(), claimed_ids);
                            (permit, cleanup)
                        };

                        let run_start = claimed_locs
                            .iter()
                            .map(|l| l.pack_offset)
                            .min()
                            .unwrap_or(run.range_start);
                        let run_end = claimed_locs
                            .iter()
                            .map(|l| l.pack_offset.saturating_add(u64::from(l.pack_enc_len)))
                            .max()
                            .unwrap_or(run.range_end);

                        let sibling_ctx = cold_read_inode
                            .filter(|_| {
                                self.settings.sibling_prefetch
                                    && triggered_sibling_packs.insert(run.pack_id)
                            })
                            .map(|inode| SiblingPrefetchContext {
                                inode,
                                spawn_handle: spawn_handle.clone(),
                                prefetch_sem: self.prefetch_sem.clone(),
                                bg_decode_sem: self.bg_decode_sem.clone(),
                                in_flight: self.in_flight.clone(),
                                active_sibling_prefetches: self.active_sibling_prefetches.clone(),
                                pack_read_around: self.pack_read_around.clone(),
                                meta: self.meta.clone(),
                                local_cache: self.local_cache.clone(),
                                remote: self.remote.clone(),
                                keys: self.keys.clone(),
                                clock: self.clock.clone(),
                                space_manager: self.space_manager.clone(),
                                evictor: self.evictor.clone(),
                                circuit_breaker: self.circuit_breaker.clone(),
                                hydrate_sem: self.hydrate_sem.clone(),
                                auth_error: self.auth_error.clone(),
                                settings: self.settings,
                            });

                        let meta = self.meta.clone();
                        let local_cache = self.local_cache.clone();
                        let remote = self.remote.clone();
                        let keys = self.keys.clone();
                        let clock = self.clock.clone();
                        let space_manager = self.space_manager.clone();
                        let evictor = self.evictor.clone();
                        let circuit_breaker = self.circuit_breaker.clone();
                        let sem = self.hydrate_sem.clone();
                        let auth_error = self.auth_error.clone();
                        let pack_read_around = self.pack_read_around.clone();
                        let pack_id = run.pack_id;
                        let created_epoch = run.created_epoch;
                        let is_probe = permit.is_probe();

                        let run_task = spawn_handle.spawn(with_remote_lane(
                            RemoteLane::Foreground,
                            async move {
                                execute_coalesced_run(
                                    pack_id,
                                    created_epoch,
                                    run_start,
                                    run_end,
                                    claimed_locs,
                                    senders,
                                    cleanup,
                                    initial_pin_sync_gen,
                                    None,
                                    None,
                                    sibling_ctx,
                                    pack_read_around,
                                    meta,
                                    local_cache,
                                    remote,
                                    keys,
                                    clock,
                                    space_manager,
                                    evictor,
                                    circuit_breaker,
                                    sem,
                                    permit,
                                    auth_error,
                                    budget_mode,
                                )
                                .await;
                            },
                        ));

                        // In `HalfOpen`, only 1 probe permit exists concurrently: await the probe
                        // run so a successful probe transitions the breaker back to `Closed`
                        // before acquiring permits for subsequent runs.
                        if is_probe {
                            let _ = run_task.await;
                        }
                    }

                    // Await all singleflight receivers in this FAA window concurrently via
                    // `FuturesUnordered` (OPT-45) before advancing to the next Pack window.
                    await_hydrate_receivers(
                        &self.local_cache,
                        window_receivers,
                        attempt,
                        budget_mode,
                        &joined_existing,
                        &mut first_err,
                        &mut retry_ids,
                    )
                    .await;
                    if first_err.is_some() {
                        break;
                    }
                }
            }

            if first_err.is_none() && !receivers.is_empty() {
                await_hydrate_receivers(
                    &self.local_cache,
                    receivers,
                    attempt,
                    budget_mode,
                    &joined_existing,
                    &mut first_err,
                    &mut retry_ids,
                )
                .await;
            }

            if let Some(err) = first_err {
                return Err(err);
            }
            if retry_ids.is_empty() {
                return Ok(());
            }
            current_ids = retry_ids;
        }
        Err(HydrateError::Vfs(VfsError::NoSpace))
    }

    /// Record a read on `inode` and, if sequential read-ahead triggers, asynchronously prefetch
    /// upcoming uncached `Chunks` in the background using same-`Pack` Range-GET coalescing.
    ///
    /// Tracks one `active_prefetch` cursor per inode/stream, escalates prefetch spans adaptively
    /// (`256 KiB -> 1 MiB -> 4 MiB -> pack_target_bytes`), and counts `in_flight` `Chunks` inside
    /// the window rather than skipping past them so sequential prefetch never fractures.
    ///
    /// Non-blocking: returns immediately after spawning onto `remote_rt` (or current Tokio
    /// runtime). Returns the number of candidate chunks submitted for background prefetch.
    pub fn maybe_prefetch_after_read(
        self: &Arc<Self>,
        inode: InodeId,
        extents: &[FileExtent],
        read_offset: u64,
        read_len: u64,
    ) -> usize {
        if !self.settings.sibling_prefetch {
            return 0;
        }
        let plan = self
            .read_ahead
            .plan_prefetch_after_read(inode, read_offset, read_len);
        let read_end = read_offset.saturating_add(read_len);
        let start_idx = extents.partition_point(|e| e.end() <= read_end);

        let (prefetch_gen, window_chunks, next_tier, target_span_bytes, active_tasks) = match plan {
            PrefetchPlan::None => return 0,
            PrefetchPlan::CoveredByCursor {
                prefetch_gen,
                active_tasks,
                active_prefetch_end,
                next_window_chunks,
                next_tier,
                target_span_bytes,
            } => {
                if active_tasks > 0 {
                    return 0;
                }
                // Verify the prefetched Chunk covering `[read_end .. active_prefetch_end)` wasn't
                // evicted after the previous prefetch handed off to `in_flight`. Fast path checks
                // lock-free RAM cache first.
                let next_cid = extents[start_idx..]
                    .iter()
                    .take_while(|e| e.logical_offset < active_prefetch_end)
                    .find_map(|e| e.chunk_id);
                let Some(cid) = next_cid else {
                    return 0;
                };
                if self.local_cache.has_chunk_in_ram(&cid)
                    || self.in_flight.lock().contains_key(&cid)
                    || self.local_cache.is_chunk_cached_db(&cid).unwrap_or(false)
                {
                    return 0;
                }
                // Prefetched data was evicted before the reader reached it: reset cursor and
                // fall through to re-prefetch.
                self.read_ahead.clear_stale_cursor(inode, prefetch_gen);
                (
                    prefetch_gen,
                    next_window_chunks,
                    next_tier,
                    target_span_bytes,
                    0,
                )
            }
            PrefetchPlan::Trigger {
                prefetch_gen,
                window_chunks,
                next_tier,
                target_span_bytes,
                active_tasks,
            } => (
                prefetch_gen,
                window_chunks,
                next_tier,
                target_span_bytes,
                active_tasks,
            ),
        };

        // Gate prefetch strictly on `BreakerState::Closed` and cache `< 80%` / above floor margin.
        if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return 0;
        }

        let max_window_chunks =
            (target_span_bytes / (64 * 1024)).clamp(window_chunks as u64, 512) as usize;
        let scan_limit = max_window_chunks.saturating_mul(2).clamp(64, 1024);

        let mut raw_candidates: Vec<(ChunkId, u64, u64)> =
            Vec::with_capacity(max_window_chunks.min(64));
        let mut seen = HashSet::with_capacity(max_window_chunks.min(64));
        for ext in &extents[start_idx..] {
            let Some(cid) = ext.chunk_id else {
                continue;
            };
            if !seen.insert(cid) {
                continue;
            }
            if self.local_cache.has_chunk_in_ram(&cid) {
                continue;
            }
            raw_candidates.push((cid, ext.logical_offset, ext.end()));
            if raw_candidates.len() >= scan_limit {
                break;
            }
        }
        if raw_candidates.is_empty() {
            return 0;
        }

        let raw_ids: Vec<ChunkId> = raw_candidates.iter().map(|(cid, _, _)| *cid).collect();
        let uncached_db: HashSet<ChunkId> = self
            .local_cache
            .filter_uncached_chunks_db(&raw_ids)
            .unwrap_or(raw_ids)
            .into_iter()
            .collect();
        if uncached_db.is_empty() {
            return 0;
        }

        // Build the prefetch window from uncached Chunks (counting `in_flight` Chunks *inside*
        // the window budget rather than filtering them out beforehand so sequential prefetch
        // never skips past in-flight Chunks and fractures into tiny Range-GETs).
        let mut window_items: Vec<(ChunkId, u64, u64)> = Vec::new();
        let mut window_bytes: u64 = 0;
        for (cid, ext_start, ext_end) in raw_candidates {
            if !uncached_db.contains(&cid) {
                continue;
            }
            let ext_len = ext_end.saturating_sub(ext_start);
            window_items.push((cid, ext_start, ext_end));
            window_bytes = window_bytes.saturating_add(ext_len);
            if window_items.len() >= max_window_chunks
                || (window_bytes >= target_span_bytes && window_items.len() >= window_chunks)
            {
                break;
            }
        }
        if window_items.is_empty() {
            return 0;
        }

        let window_start_off = window_items.first().map(|(_, s, _)| *s).unwrap_or(read_end);
        let window_end_off = window_items.last().map(|(_, _, e)| *e).unwrap_or(read_end);

        // Now filter out Chunks already `in_flight` from the bounded window.
        let mut upcoming: Vec<ChunkId> = Vec::with_capacity(window_items.len());
        let mut upcoming_bytes: u64 = 0;
        let mut upcoming_start_off: Option<u64> = None;
        let mut upcoming_end_off: u64 = read_end;
        {
            let map = self.in_flight.lock();
            for (cid, ext_start, ext_end) in &window_items {
                if !map.contains_key(cid) {
                    upcoming.push(*cid);
                    upcoming_bytes =
                        upcoming_bytes.saturating_add(ext_end.saturating_sub(*ext_start));
                    if upcoming_start_off.is_none() {
                        upcoming_start_off = Some(*ext_start);
                    }
                    upcoming_end_off = upcoming_end_off.max(*ext_end);
                }
            }
        }

        if upcoming.is_empty() {
            // Entire window is already `in_flight`: anchor cursor to the in-flight window without
            // advancing `span_tier` or spawning any fractured Range-GET.
            let trigger = window_start_off
                .saturating_add(window_end_off.saturating_sub(window_start_off) / 2);
            let _ = self.read_ahead.commit_prefetch_cursor(
                inode,
                prefetch_gen,
                window_chunks,
                next_tier.saturating_sub(1),
                window_end_off,
                trigger,
                false,
            );
            return 0;
        }

        // If `in_flight` already covers more than half of the target window (and we haven't
        // reached EOF), let the in-flight fetch advance rather than fragmenting into a tiny
        // trailing Range-GET.
        let hits_eof = extents.last().is_some_and(|e| e.end() <= window_end_off);
        if !hits_eof
            && upcoming.len() < window_items.len()
            && upcoming_bytes < target_span_bytes / 2
        {
            return 0;
        }
        let _ = active_tasks;

        let Some(handle) = self.resolve_runtime_handle() else {
            return 0;
        };

        let span_start = upcoming_start_off.unwrap_or(window_start_off);
        let trigger = span_start.saturating_add(upcoming_end_off.saturating_sub(span_start) / 2);
        if !self.read_ahead.commit_prefetch_cursor(
            inode,
            prefetch_gen,
            window_chunks,
            next_tier,
            upcoming_end_off,
            trigger,
            true,
        ) {
            return 0;
        }

        let cursor_guard = PrefetchCursorGuard {
            read_ahead: self.read_ahead.clone(),
            inode,
            prefetch_gen,
            claimed_any: false,
        };
        let expand_whole_pack = next_tier >= 3 && self.settings.adaptive_read_around;
        self.spawn_coalesced_prefetch_with_guard(
            upcoming,
            handle,
            Some(cursor_guard),
            expand_whole_pack,
        )
    }

    /// Explicitly schedule coalesced same-`Pack` background prefetch for `chunk_ids`, checking
    /// RAM cache, `in_flight`, and `local.db` presence without per-chunk `stat(2)` syscalls.
    pub fn spawn_coalesced_prefetch(self: &Arc<Self>, chunk_ids: Vec<ChunkId>) -> usize {
        if chunk_ids.is_empty()
            || !self.settings.sibling_prefetch
            || !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return 0;
        }

        // Skip RAM-cached chunks before locking `in_flight` or `local.db`.
        let non_ram: Vec<ChunkId> = chunk_ids
            .into_iter()
            .filter(|cid| !self.local_cache.has_chunk_in_ram(cid))
            .collect();
        if non_ram.is_empty() {
            return 0;
        }

        let not_in_flight: Vec<ChunkId> = {
            let map = self.in_flight.lock();
            non_ram
                .into_iter()
                .filter(|cid| !map.contains_key(cid))
                .collect()
        };
        if not_in_flight.is_empty() {
            return 0;
        }

        let candidates = self
            .local_cache
            .filter_uncached_chunks_db(&not_in_flight)
            .unwrap_or(not_in_flight);
        if candidates.is_empty() {
            return 0;
        }

        let Some(handle) = self.resolve_runtime_handle() else {
            return 0;
        };
        self.spawn_coalesced_prefetch_with_guard(candidates, handle, None, false)
    }

    fn spawn_coalesced_prefetch_with_guard(
        self: &Arc<Self>,
        candidates: Vec<ChunkId>,
        handle: tokio::runtime::Handle,
        cursor_guard: Option<PrefetchCursorGuard>,
        expand_whole_pack: bool,
    ) -> usize {
        let count = candidates.len();
        let this = self.clone();
        let spawn_handle = handle.clone();
        handle.spawn(async move {
            this.run_coalesced_prefetch_async(
                candidates,
                spawn_handle,
                cursor_guard,
                expand_whole_pack,
            )
            .await;
        });
        count
    }

    async fn run_coalesced_prefetch_async(
        self: Arc<Self>,
        candidates: Vec<ChunkId>,
        handle: tokio::runtime::Handle,
        mut cursor_guard: Option<PrefetchCursorGuard>,
        expand_whole_pack: bool,
    ) {
        if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return;
        }

        let profile = self.remote.profile();
        let max_pack_span =
            max_coalesced_range_bytes(profile).min(self.settings.read_around_max_span_bytes.max(1));
        let meta = self.meta.clone();
        let local_cache = self.local_cache.clone();
        let cands_for_db = candidates.clone();
        let Ok(Ok((initial_pin_sync_gen, locs))) = tokio::task::spawn_blocking(move || {
            let pin_sync_gen = local_cache.pin_sync_gen()?;
            let loc_map = meta.get_chunk_locations_batch(&cands_for_db)?;
            let mut locs: Vec<ChunkLocation> = cands_for_db
                .iter()
                .filter_map(|cid| loc_map.get(cid).copied())
                .collect();

            // At Tier 3 (whole-Pack sequential escalation), expand each touched Pack from its
            // minimum `pack_offset` in `locs` to its remaining live Chunks (up to `max_pack_span`)
            // so a Pack crossed mid-window is hydrated in a single contiguous Range-GET without
            // rescanning already-read leading Chunks at offset `0`.
            if expand_whole_pack && !locs.is_empty() {
                let mut pack_min_offsets: HashMap<(PackId, u64), u64> = HashMap::new();
                let mut initial_packs: Vec<(PackId, u64)> = Vec::new();
                let mut seen_cids: HashSet<ChunkId> = locs.iter().map(|l| l.chunk_id).collect();
                for l in &locs {
                    let key = (l.pack_id, l.created_epoch);
                    pack_min_offsets
                        .entry(key)
                        .and_modify(|min_off| *min_off = (*min_off).min(l.pack_offset))
                        .or_insert_with(|| {
                            initial_packs.push(key);
                            l.pack_offset
                        });
                }
                for (pack_id, created_epoch) in initial_packs {
                    let min_offset = pack_min_offsets
                        .get(&(pack_id, created_epoch))
                        .copied()
                        .unwrap_or(0);
                    let pack_chunks = meta.list_pack_chunks_from_offset(
                        pack_id,
                        created_epoch,
                        min_offset,
                        min_offset.saturating_add(max_pack_span),
                        PACK_READ_AROUND_MAX_CHUNKS,
                    )?;
                    for ploc in pack_chunks {
                        if seen_cids.insert(ploc.chunk_id) {
                            locs.push(ploc);
                        }
                    }
                }
            }

            Ok::<_, VfsError>((pin_sync_gen, locs))
        })
        .await
        else {
            return;
        };
        if locs.is_empty() {
            return;
        }

        let runs =
            plan_coalesced_runs_with_max_span(&locs, profile.max_coalesce_gap_bytes, max_pack_span);

        for run in runs {
            // Acquire the dedicated prefetch sub-semaphore permit BEFORE claiming `in_flight` so
            // queued speculative prefetches never block foreground demand `Hydrate`s from running
            // immediately on `RemoteLane::Foreground` (while active prefetches remain deduplicated
            // through the unified `in_flight` map).
            let Ok(prefetch_permit) = self.prefetch_sem.clone().acquire_owned().await else {
                break;
            };

            if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
                || !self.space_manager.should_allow_prefetch()
            {
                drop(prefetch_permit);
                break;
            }

            // Re-check RAM + `local.db` presence outside `in_flight.lock()` (zero `stat(2)`).
            let uncached_set = filter_uncached_non_ram_db(
                &self.local_cache,
                run.chunks.iter().map(|l| l.chunk_id),
            );
            let uncached_locs: Vec<ChunkLocation> = run
                .chunks
                .into_iter()
                .filter(|l| uncached_set.contains(&l.chunk_id))
                .collect();
            if uncached_locs.is_empty() {
                drop(prefetch_permit);
                continue;
            }

            // Acquire `Closed`-only breaker permit BEFORE claiming `in_flight` so prefetch never
            // steals a `HalfOpen` probe or inserts entries while offline.
            let Ok(permit) = self.circuit_breaker.acquire_closed_only() else {
                drop(prefetch_permit);
                break;
            };

            let (claimed_locs, senders): (Vec<ChunkLocation>, Vec<(ChunkId, OutcomeSender)>) = {
                let mut map = self.in_flight.lock();
                let mut locs_out = Vec::with_capacity(uncached_locs.len());
                let mut txs_out = Vec::with_capacity(uncached_locs.len());
                for loc in uncached_locs {
                    if map.contains_key(&loc.chunk_id) {
                        continue;
                    }
                    let (tx, rx) = watch::channel(None);
                    map.insert(loc.chunk_id, rx);
                    locs_out.push(loc);
                    txs_out.push((loc.chunk_id, tx));
                }
                (locs_out, txs_out)
            };

            if claimed_locs.is_empty() {
                drop(prefetch_permit);
                continue;
            }

            if let Some(ref mut guard) = cursor_guard {
                guard.mark_claimed();
            }

            let run_start = claimed_locs
                .iter()
                .map(|l| l.pack_offset)
                .min()
                .unwrap_or(run.range_start);
            let run_end = claimed_locs
                .iter()
                .map(|l| l.pack_offset.saturating_add(u64::from(l.pack_enc_len)))
                .max()
                .unwrap_or(run.range_end);

            let claimed_ids: Vec<ChunkId> = claimed_locs.iter().map(|l| l.chunk_id).collect();
            // Construct cleanup guard BEFORE spawn!
            let cleanup = InFlightCleanup::new(self.in_flight.clone(), claimed_ids);

            let meta = self.meta.clone();
            let local_cache = self.local_cache.clone();
            let remote = self.remote.clone();
            let keys = self.keys.clone();
            let clock = self.clock.clone();
            let space_manager = self.space_manager.clone();
            let evictor = self.evictor.clone();
            let circuit_breaker = self.circuit_breaker.clone();
            let sem = self.hydrate_sem.clone();
            let bg_decode_sem = self.bg_decode_sem.clone();
            let auth_error = self.auth_error.clone();
            let pack_read_around = self.pack_read_around.clone();
            let pack_id = run.pack_id;
            let created_epoch = run.created_epoch;

            handle.spawn(with_remote_lane(RemoteLane::Background, async move {
                execute_coalesced_run(
                    pack_id,
                    created_epoch,
                    run_start,
                    run_end,
                    claimed_locs,
                    senders,
                    cleanup,
                    initial_pin_sync_gen,
                    Some(prefetch_permit),
                    Some(bg_decode_sem),
                    None,
                    pack_read_around,
                    meta,
                    local_cache,
                    remote,
                    keys,
                    clock,
                    space_manager,
                    evictor,
                    circuit_breaker,
                    sem,
                    permit,
                    auth_error,
                    HydrateBudgetMode::Standard,
                )
                .await;
            }));
        }
    }
}

/// Filter `chunk_ids` down to those absent from both RAM `ChunkDataCache` and `local.db`'s
/// `local_chunks` table (zero `stat(2)` syscalls).
fn filter_uncached_non_ram_db(
    local_cache: &LocalCache,
    chunk_ids: impl IntoIterator<Item = ChunkId>,
) -> HashSet<ChunkId> {
    let non_ram: Vec<ChunkId> = chunk_ids
        .into_iter()
        .filter(|cid| !local_cache.has_chunk_in_ram(cid))
        .collect();
    if non_ram.is_empty() {
        return HashSet::new();
    }
    local_cache
        .filter_uncached_chunks_db(&non_ram)
        .unwrap_or(non_ram)
        .into_iter()
        .collect()
}

/// Enforce dual-guard budget before writing a hydrated `Chunk` to `Local Cache` (reclaiming
/// synchronously at `98%` / `host_free_floor_bytes`, returning `VfsError::NoSpace` if unable).
///
/// Under [`HydrateBudgetMode::BypassCacheMaxHonorHostFloor`], synchronous eviction is still
/// attempted and `host_free_floor_bytes` (ADR-0007) is strictly enforced against a fresh host
/// free-space probe, while `cache_max_bytes` may be exceeded temporarily so sealing can complete
/// and unblock `Packer` space reclamation.
fn admit_hydrated_bytes(
    space_manager: &SpaceManager,
    evictor: &Evictor,
    raw_len: u64,
    budget_mode: HydrateBudgetMode,
) -> Result<(), VfsError> {
    if raw_len == 0 {
        return Ok(());
    }
    match budget_mode {
        HydrateBudgetMode::Standard => {
            space_manager.refresh_host_free_if_due(0);
        }
        HydrateBudgetMode::BypassCacheMaxHonorHostFloor => {
            // Probe fresh host free space BEFORE checking `needs_sync_reclaim` so a stale-high
            // `cached_host_free_bytes` never skips synchronous eviction when real host free space
            // dropped below `host_free_floor_bytes`.
            space_manager.force_refresh_host_free();
        }
    }

    if space_manager.needs_sync_reclaim(raw_len) {
        let needed = space_manager.sync_reclaim_bytes_needed(raw_len);
        if needed > 0 {
            let _ = evictor.reclaim_to_budget(needed)?;
        }
        space_manager.force_refresh_host_free();
        let admitted = match budget_mode {
            HydrateBudgetMode::Standard => space_manager.can_admit(raw_len),
            HydrateBudgetMode::BypassCacheMaxHonorHostFloor => {
                space_manager.can_admit_host_floor(raw_len)
            }
        };
        if !admitted {
            return Err(VfsError::NoSpace);
        }
    } else if budget_mode == HydrateBudgetMode::BypassCacheMaxHonorHostFloor
        && !space_manager.can_admit_host_floor(raw_len)
    {
        return Err(VfsError::NoSpace);
    }
    Ok(())
}

const PIN_SYNC_GEN_MAX_RETRIES: usize = 16;

/// Write a hydrated `Chunk` to `Local Cache` while closing the `meta.db` -> `local.db`
/// `is_pinned` TOCTOU using `local_state.pin_sync_gen` without any lock inversion.
///
/// When `initial_pin_state` (`(is_pinned, pin_sync_gen)` captured strictly before the initial
/// `meta.db` location query, `OPT-45`) is supplied, attempt 0 skips the redundant `meta.db`
/// re-query and commits directly if `pin_sync_gen` is unchanged; any concurrent `Pin`/`Unpin`
/// triggers a fresh `pin_sync_gen` + `meta.db` lookup reusing the already-staged temp file.
///
/// Stages the temp file ONCE before the `pin_sync_gen` retry loop so concurrent `Pin`/`Unpin`
/// races reuse the staged file without rewriting disk bytes; dropping the batch cleans up any
/// unconsumed temp file on error, panic, or retry exhaustion.
#[allow(clippy::too_many_arguments)]
fn write_hydrated_chunk_pin_safe(
    meta: &MetaStore,
    local_cache: &LocalCache,
    space_manager: &SpaceManager,
    evictor: &Evictor,
    chunk_id: ChunkId,
    plaintext: &[u8],
    initial_pin_state: Option<(bool, u64)>,
    now_ns: i64,
    budget_mode: HydrateBudgetMode,
) -> Result<(), VfsError> {
    admit_hydrated_bytes(space_manager, evictor, plaintext.len() as u64, budget_mode)?;
    let mut staged = local_cache
        .stage_clean_chunks_batch_bytes(&[(chunk_id, Bytes::copy_from_slice(plaintext))])?;
    // Attempt 0 uses `(is_pinned, pin_sync_gen)` from the initial location query (OPT-45).
    // Subsequent attempts re-capture `pin_sync_gen` before querying `meta.db` and reuse the
    // already-staged temp file without rewriting disk bytes.
    for attempt in 0..PIN_SYNC_GEN_MAX_RETRIES {
        let (gen_before, is_pinned) = if attempt == 0
            && let Some((initial_pinned, initial_gen)) = initial_pin_state
        {
            (initial_gen, initial_pinned)
        } else {
            let gen_before = local_cache.pin_sync_gen()?;
            let Some(fresh_loc) = meta.get_chunk_location(&chunk_id)? else {
                return Err(VfsError::NotFound);
            };
            (gen_before, fresh_loc.is_pinned)
        };
        if local_cache
            .commit_staged_clean_chunks_if_pin_gen_matches(
                &mut staged,
                |_| Some(is_pinned),
                Some(gen_before),
                now_ns,
            )?
            .is_some()
        {
            return Ok(());
        }
    }
    Err(VfsError::WouldBlock)
}

/// Write a batch of hydrated `Chunks` to `Local Cache` in one batched transaction while closing
/// the `meta.db` -> `local.db` `is_pinned` TOCTOU via `local_state.pin_sync_gen`.
///
/// When `initial_pin_sync_gen` (captured strictly before the initial `meta.db` query, `OPT-45`)
/// is supplied, attempt 0 uses each Chunk's initial `is_pinned` flag with zero `meta.db`
/// re-queries; any concurrent `Pin`/`Unpin` bumps `pin_sync_gen` and falls back to re-querying
/// `meta.db` while reusing the already-staged temp files.
#[allow(clippy::too_many_arguments)]
fn write_hydrated_chunks_batch_pin_safe(
    meta: &MetaStore,
    local_cache: &LocalCache,
    space_manager: &SpaceManager,
    evictor: &Evictor,
    chunks: Vec<(ChunkId, bool, Vec<u8>)>,
    initial_pin_sync_gen: Option<u64>,
    now_ns: i64,
    budget_mode: HydrateBudgetMode,
) -> Vec<(ChunkId, Result<(), VfsError>)> {
    if chunks.is_empty() {
        return Vec::new();
    }
    if chunks.len() == 1 {
        let (cid, is_pinned, plain) = chunks.into_iter().next().expect("1 item");
        let res = write_hydrated_chunk_pin_safe(
            meta,
            local_cache,
            space_manager,
            evictor,
            cid,
            &plain,
            initial_pin_sync_gen.map(|g| (is_pinned, g)),
            now_ns,
            budget_mode,
        );
        return vec![(cid, res)];
    }

    let total_bytes: u64 = chunks.iter().map(|(_, _, b)| b.len() as u64).sum();
    if let Err(err) = admit_hydrated_bytes(space_manager, evictor, total_bytes, budget_mode) {
        // Fall back to per-chunk admission if the combined batch exceeds remaining headroom.
        return chunks
            .into_iter()
            .map(|(cid, is_pinned, plain)| {
                let res = if matches!(err, VfsError::NoSpace) {
                    write_hydrated_chunk_pin_safe(
                        meta,
                        local_cache,
                        space_manager,
                        evictor,
                        cid,
                        &plain,
                        initial_pin_sync_gen.map(|g| (is_pinned, g)),
                        now_ns,
                        budget_mode,
                    )
                } else {
                    Err(err.clone())
                };
                (cid, res)
            })
            .collect();
    }

    let mut initial_pinned_map: HashMap<ChunkId, bool> = HashMap::with_capacity(chunks.len());
    let mut byte_chunks: Vec<(ChunkId, Bytes)> = Vec::with_capacity(chunks.len());
    for (cid, is_pinned, plain) in chunks {
        initial_pinned_map.insert(cid, is_pinned);
        byte_chunks.push((cid, Bytes::from(plain)));
    }
    let all_ids: Vec<ChunkId> = byte_chunks.iter().map(|(cid, _)| *cid).collect();

    let mut staged = match local_cache.stage_clean_chunks_batch_bytes(&byte_chunks) {
        Ok(s) => s,
        Err(e) => {
            return all_ids
                .into_iter()
                .map(|cid| (cid, Err(e.clone())))
                .collect();
        }
    };

    for attempt in 0..PIN_SYNC_GEN_MAX_RETRIES {
        if attempt == 0
            && let Some(initial_gen) = initial_pin_sync_gen
        {
            match local_cache.commit_staged_clean_chunks_if_pin_gen_matches(
                &mut staged,
                |cid| initial_pinned_map.get(cid).copied(),
                Some(initial_gen),
                now_ns,
            ) {
                Ok(Some(_)) => {
                    return all_ids.into_iter().map(|cid| (cid, Ok(()))).collect();
                }
                Ok(None) => continue,
                Err(e) => {
                    return all_ids
                        .into_iter()
                        .map(|cid| (cid, Err(e.clone())))
                        .collect();
                }
            }
        }

        let gen_before = match local_cache.pin_sync_gen() {
            Ok(g) => g,
            Err(e) => {
                return all_ids
                    .into_iter()
                    .map(|cid| (cid, Err(e.clone())))
                    .collect();
            }
        };
        let loc_map = match meta.get_chunk_locations_batch(&all_ids) {
            Ok(m) => m,
            Err(e) => {
                return all_ids
                    .into_iter()
                    .map(|cid| (cid, Err(e.clone())))
                    .collect();
            }
        };

        match local_cache.commit_staged_clean_chunks_if_pin_gen_matches(
            &mut staged,
            |cid| loc_map.get(cid).map(|loc| loc.is_pinned),
            Some(gen_before),
            now_ns,
        ) {
            Ok(Some(_)) => {
                return all_ids
                    .into_iter()
                    .map(|cid| {
                        if loc_map.contains_key(&cid) {
                            (cid, Ok(()))
                        } else {
                            (cid, Err(VfsError::NotFound))
                        }
                    })
                    .collect();
            }
            Ok(None) => continue,
            Err(e) => {
                return all_ids
                    .into_iter()
                    .map(|cid| (cid, Err(e.clone())))
                    .collect();
            }
        }
    }

    all_ids
        .into_iter()
        .map(|cid| (cid, Err(VfsError::WouldBlock)))
        .collect()
}

/// Partition `locs` into bounded streaming-decode batches (`2 MiB` first batch so leading
/// foreground waiters wake quickly, `4 MiB` subsequent batches to keep `codec_pool` saturated
/// while bounding peak plaintext memory).
fn partition_decode_batches(locs: &[ChunkLocation]) -> Vec<Range<usize>> {
    let mut batches = Vec::new();
    let mut start = 0usize;
    while start < locs.len() {
        let limit = if batches.is_empty() {
            STREAM_DECODE_FIRST_BATCH_BYTES
        } else {
            STREAM_DECODE_BATCH_BYTES
        };
        let mut end = start;
        let mut batch_raw_bytes = 0u64;
        while end < locs.len() {
            let chunk_raw = u64::from(locs[end].raw_len);
            if end > start && batch_raw_bytes.saturating_add(chunk_raw) > limit {
                break;
            }
            batch_raw_bytes = batch_raw_bytes.saturating_add(chunk_raw);
            end += 1;
        }
        batches.push(start..end);
        start = end;
    }
    batches
}

/// Stream-decode a coalesced Range-GET buffer in bounded `2–4 MiB` batches on `codec_pool`,
/// committing each batch pin-safely, removing its `ChunkId`s from `in_flight`, and waking its
/// `watch::Sender`s immediately before decoding the next batch.
#[allow(clippy::too_many_arguments)]
async fn stream_decode_and_wake_batches(
    pack_id: PackId,
    run_start: u64,
    buf: Vec<u8>,
    locs: Vec<ChunkLocation>,
    senders: Vec<(ChunkId, OutcomeSender)>,
    mut cleanup: InFlightCleanup,
    initial_pin_sync_gen: u64,
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    keys: Arc<VolumeKeys>,
    space_manager: Arc<SpaceManager>,
    evictor: Arc<Evictor>,
    permit: BreakerPermit,
    now_ns: i64,
    budget_mode: HydrateBudgetMode,
) {
    let batches = partition_decode_batches(&locs);
    let buf = Arc::new(buf);
    let locs = Arc::new(locs);
    let mut sender_map: HashMap<ChunkId, OutcomeSender> = senders.into_iter().collect();
    let mut permit = Some(permit);
    let mut any_ok = false;
    let mut any_integrity_err = false;

    for batch_range in batches {
        let batch_ids: Vec<ChunkId> = locs[batch_range.clone()]
            .iter()
            .map(|l| l.chunk_id)
            .collect();
        let buf_c = buf.clone();
        let locs_c = locs.clone();
        let keys_c = keys.clone();
        let meta_c = meta.clone();
        let local_cache_c = local_cache.clone();
        let space_manager_c = space_manager.clone();
        let evictor_c = evictor.clone();

        let decode_res = tokio::task::spawn_blocking(move || {
            decode_and_write_coalesced_run(
                pack_id,
                run_start,
                &buf_c,
                &locs_c[batch_range],
                initial_pin_sync_gen,
                &keys_c,
                &meta_c,
                &local_cache_c,
                &space_manager_c,
                &evictor_c,
                now_ns,
                budget_mode,
            )
        })
        .await;

        match decode_res {
            Ok((outcomes, batch_ok, batch_integrity_err)) => {
                if batch_ok {
                    any_ok = true;
                    if let Some(p) = permit.take() {
                        p.record_success();
                    }
                }
                if batch_integrity_err {
                    any_integrity_err = true;
                }
                let mut outcome_map: HashMap<ChunkId, SharedOutcome> =
                    outcomes.into_iter().collect();
                cleanup.remove_subset(&batch_ids);
                for cid in batch_ids {
                    if let Some(tx) = sender_map.remove(&cid) {
                        let res = outcome_map
                            .remove(&cid)
                            .unwrap_or_else(|| SharedOutcome::vfs_io("missing coalesced outcome"));
                        let _ = tx.send(Some(res));
                    }
                }
            }
            Err(e) => {
                let msg = format!("coalesced decode join failed: {e}");
                cleanup.remove_subset(&batch_ids);
                for cid in batch_ids {
                    if let Some(tx) = sender_map.remove(&cid) {
                        let _ = tx.send(Some(SharedOutcome::vfs_io(msg.clone())));
                    }
                }
            }
        }
    }

    if let Some(p) = permit.take() {
        if any_ok {
            p.record_success();
        } else if any_integrity_err {
            p.record_integrity_error();
        } else {
            p.record_success();
        }
    }

    // Defensive final sweep for any unexpected sender not covered by `locs`.
    cleanup.remove_now();
    for (_, tx) in sender_map {
        let _ = tx.send(Some(SharedOutcome::vfs_io("missing coalesced outcome")));
    }
}

struct SiblingPrefetchContext {
    inode: InodeId,
    spawn_handle: tokio::runtime::Handle,
    prefetch_sem: Arc<Semaphore>,
    bg_decode_sem: Arc<Semaphore>,
    in_flight: Arc<Mutex<InFlightMap>>,
    active_sibling_prefetches: Arc<Mutex<HashSet<(InodeId, PackId)>>>,
    pack_read_around: Arc<PackReadAroundTracker>,
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    remote: Arc<dyn RemoteStore>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    space_manager: Arc<SpaceManager>,
    evictor: Arc<Evictor>,
    circuit_breaker: Arc<CircuitBreaker>,
    hydrate_sem: Arc<Semaphore>,
    auth_error: Arc<RwLock<Option<String>>>,
    settings: HydrateSettings,
}

struct ActiveSiblingPrefetchGuard {
    active: Arc<Mutex<HashSet<(InodeId, PackId)>>>,
    key: (InodeId, PackId),
}

impl Drop for ActiveSiblingPrefetchGuard {
    fn drop(&mut self) {
        self.active.lock().remove(&self.key);
    }
}

impl SiblingPrefetchContext {
    /// Dispatch a non-blocking `RemoteLane::Background` prefetch for same-`(parent_inode, pack_id)`
    /// sibling regular-file `Chunks` strictly on cold data read misses when the breaker is
    /// `Closed` and `should_allow_prefetch()` permits.
    fn spawn_for_pack(self, pack_id: PackId, created_epoch: u64) {
        if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return;
        }
        let handle = self.spawn_handle.clone();
        handle.spawn(async move {
            self.run_for_pack(pack_id, created_epoch).await;
        });
    }

    async fn run_for_pack(self, pack_id: PackId, created_epoch: u64) {
        if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return;
        }

        let meta = self.meta.clone();
        let local_cache = self.local_cache.clone();
        let inode = self.inode;
        let Ok(Ok((initial_pin_sync_gen, parent_opt, sibling_locs))) =
            tokio::task::spawn_blocking(move || {
                let pin_sync_gen = local_cache.pin_sync_gen()?;
                let (parent_opt, locs) = meta.list_sibling_pack_chunks(
                    inode,
                    pack_id,
                    created_epoch,
                    SIBLING_PREFETCH_MAX_CHUNKS,
                )?;
                Ok::<_, VfsError>((pin_sync_gen, parent_opt, locs))
            })
            .await
        else {
            return;
        };

        let (Some(parent_inode), false) = (parent_opt, sibling_locs.is_empty()) else {
            return;
        };

        // Deduplicate concurrent sibling prefetch tasks for the same `(parent_inode, pack_id)`.
        let key = (parent_inode, pack_id);
        {
            let mut active = self.active_sibling_prefetches.lock();
            if !active.insert(key) {
                return;
            }
        }
        let active_guard = ActiveSiblingPrefetchGuard {
            active: self.active_sibling_prefetches.clone(),
            key,
        };

        let Some(runs) = self.plan_uncached_sibling_runs(sibling_locs) else {
            return;
        };
        self.run_sibling_runs_async(
            pack_id,
            created_epoch,
            initial_pin_sync_gen,
            runs,
            active_guard,
        )
        .await;
    }

    /// Filter already-cached Chunks BEFORE coalescing so cached islands cannot bridge
    /// `> max_coalesce_gap_bytes` spans and trigger redundant downloads of cached bytes.
    fn plan_uncached_sibling_runs(
        &self,
        sibling_locs: Vec<ChunkLocation>,
    ) -> Option<Vec<CoalescedRun>> {
        let initial_uncached_set =
            filter_uncached_non_ram_db(&self.local_cache, sibling_locs.iter().map(|l| l.chunk_id));
        let uncached_siblings: Vec<ChunkLocation> = sibling_locs
            .into_iter()
            .filter(|l| initial_uncached_set.contains(&l.chunk_id))
            .collect();
        if uncached_siblings.is_empty() {
            return None;
        }
        let profile = self.remote.profile();
        let max_span =
            max_coalesced_range_bytes(profile).min(self.settings.read_around_max_span_bytes.max(1));
        let runs =
            plan_faa_coalesced_runs(&uncached_siblings, profile.max_coalesce_gap_bytes, max_span);
        (!runs.is_empty()).then_some(runs)
    }

    /// Fast-path dispatch using preloaded same-`(parent_inode, pack_id)` siblings already fetched
    /// in `execute_single_hydrate`'s lookup. Claims the leading coalesced run into `in_flight`
    /// synchronously (non-blocking via `try_acquire_owned`) BEFORE the foreground waiter wakes so
    /// immediate sibling reads join the unified singleflight instead of fracturing Range-GETs.
    fn spawn_for_preloaded_siblings(
        self,
        pack_id: PackId,
        created_epoch: u64,
        initial_pin_sync_gen: u64,
        parent_opt: Option<InodeId>,
        sibling_locs: Vec<ChunkLocation>,
    ) {
        if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return;
        }
        let (Some(parent_inode), false) = (parent_opt, sibling_locs.is_empty()) else {
            return;
        };

        let key = (parent_inode, pack_id);
        {
            let mut active = self.active_sibling_prefetches.lock();
            if !active.insert(key) {
                return;
            }
        }
        let active_guard = ActiveSiblingPrefetchGuard {
            active: self.active_sibling_prefetches.clone(),
            key,
        };

        let Some(runs) = self.plan_uncached_sibling_runs(sibling_locs) else {
            return;
        };

        let mut remaining_runs = Vec::new();
        let mut iter = runs.into_iter();
        while let Some(run) = iter.next() {
            let Ok(prefetch_permit) = self.prefetch_sem.clone().try_acquire_owned() else {
                remaining_runs.push(run);
                remaining_runs.extend(iter);
                break;
            };
            if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
                || !self.space_manager.should_allow_prefetch()
            {
                drop(prefetch_permit);
                return;
            }
            let Ok(permit) = self.circuit_breaker.acquire_closed_only() else {
                drop(prefetch_permit);
                return;
            };
            let spawned = self.claim_and_spawn_sibling_run(
                pack_id,
                created_epoch,
                initial_pin_sync_gen,
                run,
                prefetch_permit,
                permit,
            );
            if spawned {
                remaining_runs.extend(iter);
                break;
            }
        }

        if !remaining_runs.is_empty() {
            let handle = self.spawn_handle.clone();
            handle.spawn(async move {
                self.run_sibling_runs_async(
                    pack_id,
                    created_epoch,
                    initial_pin_sync_gen,
                    remaining_runs,
                    active_guard,
                )
                .await;
            });
        }
    }

    /// Claim uncached, non-`in_flight` Chunks of `run` into `self.in_flight` and spawn a
    /// `RemoteLane::Background` coalesced Range-GET. Returns `true` if a task was spawned.
    fn claim_and_spawn_sibling_run(
        &self,
        pack_id: PackId,
        created_epoch: u64,
        initial_pin_sync_gen: u64,
        run: CoalescedRun,
        prefetch_permit: OwnedSemaphorePermit,
        permit: BreakerPermit,
    ) -> bool {
        let (claimed_locs, senders): (Vec<ChunkLocation>, Vec<(ChunkId, OutcomeSender)>) = {
            let mut map = self.in_flight.lock();
            let mut locs_out = Vec::with_capacity(run.chunks.len());
            let mut txs_out = Vec::with_capacity(run.chunks.len());
            for loc in run.chunks {
                if map.contains_key(&loc.chunk_id) {
                    continue;
                }
                let (tx, rx) = watch::channel(None);
                map.insert(loc.chunk_id, rx);
                locs_out.push(loc);
                txs_out.push((loc.chunk_id, tx));
            }
            (locs_out, txs_out)
        };

        if claimed_locs.is_empty() {
            drop(prefetch_permit);
            return false;
        }

        let run_start = claimed_locs
            .iter()
            .map(|l| l.pack_offset)
            .min()
            .unwrap_or(run.range_start);
        let run_end = claimed_locs
            .iter()
            .map(|l| l.pack_offset.saturating_add(u64::from(l.pack_enc_len)))
            .max()
            .unwrap_or(run.range_end);

        let claimed_ids: Vec<ChunkId> = claimed_locs.iter().map(|l| l.chunk_id).collect();
        let cleanup = InFlightCleanup::new(self.in_flight.clone(), claimed_ids);

        let meta = self.meta.clone();
        let local_cache = self.local_cache.clone();
        let remote = self.remote.clone();
        let keys = self.keys.clone();
        let clock = self.clock.clone();
        let space_manager = self.space_manager.clone();
        let evictor = self.evictor.clone();
        let circuit_breaker = self.circuit_breaker.clone();
        let sem = self.hydrate_sem.clone();
        let bg_decode_sem = self.bg_decode_sem.clone();
        let auth_error = self.auth_error.clone();
        let pack_read_around = self.pack_read_around.clone();

        self.spawn_handle
            .spawn(with_remote_lane(RemoteLane::Background, async move {
                execute_coalesced_run(
                    pack_id,
                    created_epoch,
                    run_start,
                    run_end,
                    claimed_locs,
                    senders,
                    cleanup,
                    initial_pin_sync_gen,
                    Some(prefetch_permit),
                    Some(bg_decode_sem),
                    None,
                    pack_read_around,
                    meta,
                    local_cache,
                    remote,
                    keys,
                    clock,
                    space_manager,
                    evictor,
                    circuit_breaker,
                    sem,
                    permit,
                    auth_error,
                    HydrateBudgetMode::Standard,
                )
                .await;
            }));
        true
    }

    async fn run_sibling_runs_async(
        self,
        pack_id: PackId,
        created_epoch: u64,
        initial_pin_sync_gen: u64,
        runs: Vec<CoalescedRun>,
        _active_guard: ActiveSiblingPrefetchGuard,
    ) {
        for run in runs {
            let Ok(prefetch_permit) = self.prefetch_sem.clone().acquire_owned().await else {
                break;
            };
            if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
                || !self.space_manager.should_allow_prefetch()
            {
                drop(prefetch_permit);
                break;
            }

            let uncached_set = filter_uncached_non_ram_db(
                &self.local_cache,
                run.chunks.iter().map(|l| l.chunk_id),
            );
            let uncached_locs: Vec<ChunkLocation> = run
                .chunks
                .into_iter()
                .filter(|l| uncached_set.contains(&l.chunk_id))
                .collect();
            if uncached_locs.is_empty() {
                drop(prefetch_permit);
                continue;
            }

            let Ok(permit) = self.circuit_breaker.acquire_closed_only() else {
                drop(prefetch_permit);
                break;
            };

            let filtered_run = CoalescedRun {
                pack_id: run.pack_id,
                created_epoch: run.created_epoch,
                range_start: run.range_start,
                range_end: run.range_end,
                chunks: uncached_locs,
            };
            let _ = self.claim_and_spawn_sibling_run(
                pack_id,
                created_epoch,
                initial_pin_sync_gen,
                filtered_run,
                prefetch_permit,
                permit,
            );
        }
    }
}

async fn await_hydrate_receivers(
    local_cache: &Arc<LocalCache>,
    receivers: Vec<(ChunkId, watch::Receiver<Option<SharedOutcome>>)>,
    attempt: usize,
    budget_mode: HydrateBudgetMode,
    joined_existing: &HashSet<ChunkId>,
    first_err: &mut Option<HydrateError>,
    retry_ids: &mut Vec<ChunkId>,
) {
    let mut wait_futs: FuturesUnordered<_> = receivers
        .into_iter()
        .map(|(cid, mut rx)| {
            let local_cache = local_cache.clone();
            async move {
                let res = loop {
                    if let Some(outcome) = rx.borrow().clone() {
                        break outcome.into_result();
                    }
                    if rx.changed().await.is_err() {
                        if local_cache.is_chunk_cached(&cid) {
                            break Ok(());
                        }
                        break Err(HydrateError::Shared(
                            "detached hydrate task terminated unexpectedly".into(),
                        ));
                    }
                };
                (cid, res)
            }
        })
        .collect();

    while let Some((cid, res)) = wait_futs.next().await {
        if let Err(err) = res {
            if attempt == 0
                && budget_mode == HydrateBudgetMode::BypassCacheMaxHonorHostFloor
                && joined_existing.contains(&cid)
                && matches!(err, HydrateError::Vfs(VfsError::NoSpace))
            {
                retry_ids.push(cid);
            } else if first_err.is_none() {
                *first_err = Some(err);
            }
        }
    }
}

struct SingleHydrateLookup {
    initial_pin_sync_gen: u64,
    loc: ChunkLocation,
    planned_span: Option<(u8, u64, ReadAroundDirection)>,
    before_neighbors: Vec<ChunkLocation>,
    after_neighbors: Vec<ChunkLocation>,
    sibling_parent: Option<InodeId>,
    sibling_locs: Vec<ChunkLocation>,
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_hydrate(
    chunk_id: ChunkId,
    primary_tx: OutcomeSender,
    mut cleanup: InFlightCleanup,
    in_flight: Arc<Mutex<InFlightMap>>,
    pack_read_around: Arc<PackReadAroundTracker>,
    sibling_ctx: Option<SiblingPrefetchContext>,
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    remote: Arc<dyn RemoteStore>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    space_manager: Arc<SpaceManager>,
    evictor: Arc<Evictor>,
    circuit_breaker: Arc<CircuitBreaker>,
    sem: Arc<Semaphore>,
    permit: BreakerPermit,
    auth_error: Arc<RwLock<Option<String>>>,
    budget_mode: HydrateBudgetMode,
    settings: HydrateSettings,
) {
    let sem_permit = match sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            cleanup.remove_now();
            let _ = primary_tx.send(Some(SharedOutcome::vfs_io("hydrate semaphore closed")));
            return;
        }
    };

    // Re-check circuit breaker after semaphore wait for non-probe permits so queued requests
    // fail fast if the breaker tripped while waiting.
    if !permit.is_probe() && circuit_breaker.is_open_now() {
        cleanup.remove_now();
        let _ = primary_tx.send(Some(SharedOutcome::Offline));
        return;
    }

    let cold_read_prefetch_allowed = budget_mode == HydrateBudgetMode::Standard
        && !permit.is_probe()
        && matches!(circuit_breaker.state(), BreakerState::Closed)
        && space_manager.should_allow_prefetch();
    let allow_read_around = settings.adaptive_read_around && cold_read_prefetch_allowed;
    let allow_sibling_prefetch = settings.sibling_prefetch && cold_read_prefetch_allowed;

    let profile = remote.profile();
    let max_gap = profile.max_coalesce_gap_bytes;
    let read_around_cap = settings.read_around_max_span_bytes.max(1);
    let pack_target_bytes = profile.pack_target_bytes.min(read_around_cap);
    let max_pack_span = max_coalesced_range_bytes(profile).min(read_around_cap);

    let meta_clone = meta.clone();
    let local_cache_for_lookup = local_cache.clone();
    let pack_ra_for_lookup = pack_read_around.clone();
    let sibling_inode_for_lookup = if allow_sibling_prefetch {
        sibling_ctx.as_ref().map(|ctx| ctx.inode)
    } else {
        None
    };
    let lookup_res =
        tokio::task::spawn_blocking(move || -> Result<Option<SingleHydrateLookup>, VfsError> {
            // Capture `pin_sync_gen` strictly BEFORE querying `meta.db` (OPT-45).
            let initial_pin_sync_gen = local_cache_for_lookup.pin_sync_gen()?;
            let Some(loc) = meta_clone.get_chunk_location(&chunk_id)? else {
                return Ok(None);
            };
            let chunk_end = loc.pack_offset.saturating_add(u64::from(loc.pack_enc_len));
            let planned_span = if allow_read_around {
                pack_ra_for_lookup.plan_span(
                    loc.pack_id,
                    loc.created_epoch,
                    loc.pack_offset,
                    chunk_end,
                    max_gap,
                    pack_target_bytes,
                )
            } else {
                None
            };

            let (before_neighbors, after_neighbors) =
                if let Some((tier, span_bytes, direction)) = planned_span {
                    let query_span = if tier >= 3 { max_pack_span } else { span_bytes };
                    let before = if matches!(
                        direction,
                        ReadAroundDirection::Bidirectional | ReadAroundDirection::Backward
                    ) && loc.pack_offset > 0
                    {
                        let min_start = chunk_end.saturating_sub(query_span);
                        if min_start < loc.pack_offset {
                            meta_clone.list_pack_chunks_before_offset(
                                loc.pack_id,
                                loc.created_epoch,
                                min_start,
                                loc.pack_offset,
                                PACK_READ_AROUND_MAX_CHUNKS,
                            )?
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };

                    let after = if matches!(
                        direction,
                        ReadAroundDirection::Bidirectional | ReadAroundDirection::Forward
                    ) {
                        let max_end = loc.pack_offset.saturating_add(query_span);
                        if chunk_end < max_end {
                            meta_clone.list_pack_chunks_from_offset(
                                loc.pack_id,
                                loc.created_epoch,
                                chunk_end,
                                max_end,
                                PACK_READ_AROUND_MAX_CHUNKS,
                            )?
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };
                    (before, after)
                } else {
                    (Vec::new(), Vec::new())
                };

            let (sibling_parent, sibling_locs) = if let Some(ino) = sibling_inode_for_lookup {
                meta_clone
                    .list_sibling_pack_chunks(
                        ino,
                        loc.pack_id,
                        loc.created_epoch,
                        SIBLING_PREFETCH_MAX_CHUNKS,
                    )
                    .unwrap_or((None, Vec::new()))
            } else {
                (None, Vec::new())
            };

            Ok(Some(SingleHydrateLookup {
                initial_pin_sync_gen,
                loc,
                planned_span,
                before_neighbors,
                after_neighbors,
                sibling_parent,
                sibling_locs,
            }))
        })
        .await
        .map_err(|e| VfsError::Io(format!("spawn_blocking get_chunk_location failed: {e}")))
        .and_then(|r| r);

    let SingleHydrateLookup {
        initial_pin_sync_gen,
        loc,
        planned_span,
        before_neighbors,
        after_neighbors,
        sibling_parent,
        sibling_locs,
    } = match lookup_res {
        Ok(Some(found)) => found,
        Ok(None) => {
            cleanup.remove_now();
            let _ = primary_tx.send(Some(SharedOutcome::NoRemoteLocation(chunk_id)));
            return;
        }
        Err(e) => {
            cleanup.remove_now();
            let _ = primary_tx.send(Some(SharedOutcome::from_vfs_error(e)));
            return;
        }
    };

    // Claim uncached, non-in-flight neighboring Chunks from the SAME Pack bidirectionally around
    // `loc.pack_offset` using the adaptive byte-span escalation (`256 KiB -> 1 MiB -> 4 MiB ->
    // remaining live Pack span` up to `profile.pack_target_bytes`).
    let primary_start = loc.pack_offset;
    let primary_end = loc.pack_offset.saturating_add(u64::from(loc.pack_enc_len));
    let mut range_start = primary_start;
    let mut range_end = primary_end;
    let mut extra_locs: Vec<ChunkLocation> = Vec::new();
    let mut extra_senders: Vec<(ChunkId, OutcomeSender)> = Vec::new();

    if let Some((tier, span_bytes, direction)) = planned_span
        && (!before_neighbors.is_empty() || !after_neighbors.is_empty())
    {
        let uncached_neighbors = filter_uncached_non_ram_db(
            &local_cache,
            before_neighbors
                .iter()
                .chain(after_neighbors.iter())
                .filter(|nloc| nloc.chunk_id != chunk_id)
                .map(|nloc| nloc.chunk_id),
        );

        let span_limit = if tier == 0 { span_bytes } else { max_pack_span };
        let before_uncached: Vec<ChunkLocation> = before_neighbors
            .into_iter()
            .filter(|n| n.chunk_id != chunk_id && uncached_neighbors.contains(&n.chunk_id))
            .collect();
        let after_uncached: Vec<ChunkLocation> = after_neighbors
            .into_iter()
            .filter(|n| n.chunk_id != chunk_id && uncached_neighbors.contains(&n.chunk_id))
            .collect();

        let mut eligible_before: Vec<ChunkLocation> = Vec::new();
        let mut eligible_after: Vec<ChunkLocation> = Vec::new();
        let mut cur_start = primary_start;
        let mut cur_end = primary_end;
        let mut b_idx = 0usize;
        let mut a_idx = 0usize;
        let mut b_stopped = matches!(direction, ReadAroundDirection::Forward);
        let mut a_stopped = matches!(direction, ReadAroundDirection::Backward);

        while eligible_before.len() + eligible_after.len() < PACK_READ_AROUND_MAX_CHUNKS {
            let next_before = if !b_stopped {
                before_uncached.get(b_idx).copied().and_then(|nloc| {
                    let n_end = nloc
                        .pack_offset
                        .saturating_add(u64::from(nloc.pack_enc_len));
                    let gap = cur_start.saturating_sub(n_end);
                    let new_start = cur_start.min(nloc.pack_offset);
                    let new_span = cur_end.saturating_sub(new_start);
                    if gap > max_gap || new_span > span_limit {
                        None
                    } else {
                        Some((nloc, primary_start.saturating_sub(nloc.pack_offset)))
                    }
                })
            } else {
                None
            };
            if next_before.is_none() {
                b_stopped = true;
            }

            let next_after = if !a_stopped {
                after_uncached.get(a_idx).copied().and_then(|nloc| {
                    let gap = nloc.pack_offset.saturating_sub(cur_end);
                    let n_end = nloc
                        .pack_offset
                        .saturating_add(u64::from(nloc.pack_enc_len));
                    let new_end = cur_end.max(n_end);
                    let new_span = new_end.saturating_sub(cur_start);
                    if gap > max_gap || new_span > span_limit {
                        None
                    } else {
                        Some((nloc, n_end.saturating_sub(primary_end)))
                    }
                })
            } else {
                None
            };
            if next_after.is_none() {
                a_stopped = true;
            }

            match (next_before, next_after) {
                (None, None) => break,
                (Some((bn, _)), None) => {
                    cur_start = cur_start.min(bn.pack_offset);
                    eligible_before.push(bn);
                    b_idx += 1;
                }
                (None, Some((an, _))) => {
                    let n_end = an.pack_offset.saturating_add(u64::from(an.pack_enc_len));
                    cur_end = cur_end.max(n_end);
                    eligible_after.push(an);
                    a_idx += 1;
                }
                (Some((bn, b_dist)), Some((an, a_dist))) => {
                    if b_dist <= a_dist {
                        cur_start = cur_start.min(bn.pack_offset);
                        eligible_before.push(bn);
                        b_idx += 1;
                    } else {
                        let n_end = an.pack_offset.saturating_add(u64::from(an.pack_enc_len));
                        cur_end = cur_end.max(n_end);
                        eligible_after.push(an);
                        a_idx += 1;
                    }
                }
            }
        }

        if !eligible_before.is_empty() || !eligible_after.is_empty() {
            let mut claimed_ids = Vec::with_capacity(eligible_before.len() + eligible_after.len());
            {
                let mut map = in_flight.lock();
                for nloc in eligible_after {
                    if map.contains_key(&nloc.chunk_id) {
                        continue;
                    }
                    // Preserve `max_gap` even if an earlier neighbor was skipped as already in-flight.
                    if nloc.pack_offset.saturating_sub(range_end) > max_gap {
                        break;
                    }
                    let (tx, rx) = watch::channel(None);
                    map.insert(nloc.chunk_id, rx);
                    let n_end = nloc
                        .pack_offset
                        .saturating_add(u64::from(nloc.pack_enc_len));
                    range_end = range_end.max(n_end);
                    claimed_ids.push(nloc.chunk_id);
                    extra_locs.push(nloc);
                    extra_senders.push((nloc.chunk_id, tx));
                }
                for nloc in eligible_before {
                    if map.contains_key(&nloc.chunk_id) {
                        continue;
                    }
                    let n_end = nloc
                        .pack_offset
                        .saturating_add(u64::from(nloc.pack_enc_len));
                    if range_start.saturating_sub(n_end) > max_gap {
                        break;
                    }
                    let (tx, rx) = watch::channel(None);
                    map.insert(nloc.chunk_id, rx);
                    range_start = range_start.min(nloc.pack_offset);
                    claimed_ids.push(nloc.chunk_id);
                    extra_locs.push(nloc);
                    extra_senders.push((nloc.chunk_id, tx));
                }
            }
            if !claimed_ids.is_empty() {
                cleanup.extend(claimed_ids);
            }
        }
    }

    if range_start < primary_start || range_end > primary_end {
        pack_read_around.record_fetched_span(
            loc.pack_id,
            loc.created_epoch,
            primary_start,
            primary_end,
            range_start,
            range_end,
        );
    }

    let path = pack_remote_path(loc.created_epoch, loc.pack_id);
    let buf = match get_range_with_transient_retry(
        remote.as_ref(),
        &path,
        range_start..range_end,
        circuit_breaker.as_ref(),
        permit.is_probe(),
    )
    .await
    {
        Ok(bytes) => {
            *auth_error.write() = None;
            bytes
        }
        Err(HydrateRangeError::Offline) => {
            cleanup.remove_now();
            let _ = primary_tx.send(Some(SharedOutcome::Offline));
            for (_, tx) in extra_senders {
                let _ = tx.send(Some(SharedOutcome::Offline));
            }
            return;
        }
        Err(HydrateRangeError::Remote(err)) => {
            if matches!(err, RemoteError::InvalidGrant(_)) {
                *auth_error.write() = Some(err.to_string());
            }
            permit.record_remote_error(&err);
            let outcome = SharedOutcome::from_remote_error(&err);
            cleanup.remove_now();
            let _ = primary_tx.send(Some(outcome.clone()));
            for (_, tx) in extra_senders {
                let _ = tx.send(Some(outcome.clone()));
            }
            return;
        }
    };

    // Release the network concurrency permit before CPU decode + cache write so fetch `N+1`
    // can pipeline while this run decodes.
    drop(sem_permit);

    // Strictly on a cold data read miss that succeeded over the network (never on `readdir`,
    // `stat`, warm cache hits, or failed remote requests), claim and spawn background
    // same-`(parent_inode, pack_id)` sibling prefetch while `[loc] ∪ read_around_neighbors` are
    // still in `in_flight` and BEFORE waking `primary_tx` so immediate sibling reads join the
    // unified singleflight rather than fracturing Range-GETs.
    if allow_sibling_prefetch && let Some(ctx) = sibling_ctx {
        ctx.spawn_for_preloaded_siblings(
            loc.pack_id,
            loc.created_epoch,
            initial_pin_sync_gen,
            sibling_parent,
            sibling_locs,
        );
    }

    let now_ns = clock.now_ns();
    if extra_locs.is_empty() {
        // Fast single-chunk path: merge decode + pin-safe cache write into ONE spawn_blocking hop.
        let res = tokio::task::spawn_blocking(move || {
            let plaintext =
                match decode_chunk_record(&keys, loc.pack_id, chunk_id, loc.pack_offset, &buf) {
                    Ok(p) => p,
                    Err(err) => return Err(Err(err)),
                };
            match write_hydrated_chunk_pin_safe(
                &meta,
                &local_cache,
                &space_manager,
                &evictor,
                chunk_id,
                &plaintext,
                Some((loc.is_pinned, initial_pin_sync_gen)),
                now_ns,
                budget_mode,
            ) {
                Ok(()) => Ok(()),
                Err(err) => Err(Ok(err)),
            }
        })
        .await;

        let outcome = match res {
            Ok(Ok(())) => {
                permit.record_success();
                SharedOutcome::Ok
            }
            Ok(Err(Err(bpack_err))) => {
                // AEAD/BLAKE3/.bpack integrity errors NEVER trip the offline circuit breaker!
                permit.record_integrity_error();
                SharedOutcome::Integrity(bpack_err.to_string())
            }
            Ok(Err(Ok(VfsError::NotFound))) => {
                permit.record_success();
                SharedOutcome::NoRemoteLocation(chunk_id)
            }
            Ok(Err(Ok(vfs_err))) => {
                permit.record_success();
                SharedOutcome::from_vfs_error(vfs_err)
            }
            Err(e) => SharedOutcome::vfs_io(format!("hydrate decode/write join failed: {e}")),
        };
        cleanup.remove_now();
        let _ = primary_tx.send(Some(outcome));
        return;
    }

    // Coalesced primary + adaptive Pack-locality read-around neighbors path: stream-decode in
    // bounded `2–4 MiB` batches on `codec_pool` so Batch 0 wakes `primary_tx` immediately.
    let mut all_locs = Vec::with_capacity(1 + extra_locs.len());
    all_locs.push(loc);
    all_locs.extend(extra_locs);
    let mut all_senders = Vec::with_capacity(1 + extra_senders.len());
    all_senders.push((chunk_id, primary_tx));
    all_senders.extend(extra_senders);

    stream_decode_and_wake_batches(
        loc.pack_id,
        range_start,
        buf,
        all_locs,
        all_senders,
        cleanup,
        initial_pin_sync_gen,
        meta,
        local_cache,
        keys,
        space_manager,
        evictor,
        permit,
        now_ns,
        budget_mode,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
fn decode_and_write_coalesced_run(
    pack_id: PackId,
    run_start: u64,
    buf: &[u8],
    locs: &[ChunkLocation],
    initial_pin_sync_gen: u64,
    keys: &VolumeKeys,
    meta: &MetaStore,
    local_cache: &LocalCache,
    space_manager: &SpaceManager,
    evictor: &Evictor,
    now_ns: i64,
    budget_mode: HydrateBudgetMode,
) -> (Vec<(ChunkId, SharedOutcome)>, bool, bool) {
    let mut outcomes: Vec<(ChunkId, SharedOutcome)> = Vec::with_capacity(locs.len());
    let mut valid_records: Vec<(ChunkId, u64, &[u8])> = Vec::with_capacity(locs.len());
    let mut pinned_by_cid: HashMap<ChunkId, bool> = HashMap::with_capacity(locs.len());
    let mut any_integrity_err = false;

    for loc in locs {
        let rel_start = (loc.pack_offset.saturating_sub(run_start)) as usize;
        let rel_end = rel_start.saturating_add(loc.pack_enc_len as usize);
        if rel_end > buf.len() {
            any_integrity_err = true;
            outcomes.push((
                loc.chunk_id,
                SharedOutcome::Integrity(format!(
                    "coalesced Range-GET response truncated (need {rel_end}, got {})",
                    buf.len()
                )),
            ));
            continue;
        }
        pinned_by_cid.insert(loc.chunk_id, loc.is_pinned);
        valid_records.push((loc.chunk_id, loc.pack_offset, &buf[rel_start..rel_end]));
    }

    // Parallel decode fast path; fall back to per-chunk isolation if any chunk fails integrity.
    let decoded_ok: Vec<(ChunkId, bool, Vec<u8>)> =
        match decode_chunk_records_parallel(keys, pack_id, &valid_records) {
            Ok(all) => all
                .into_iter()
                .map(|(cid, plain)| {
                    (
                        cid,
                        pinned_by_cid.get(&cid).copied().unwrap_or(false),
                        plain,
                    )
                })
                .collect(),
            Err(_) => {
                let mut ok_list = Vec::with_capacity(valid_records.len());
                for (cid, offset, slice) in valid_records {
                    match decode_chunk_record(keys, pack_id, cid, offset, slice) {
                        Ok(plain) => ok_list.push((
                            cid,
                            pinned_by_cid.get(&cid).copied().unwrap_or(false),
                            plain,
                        )),
                        Err(err) => {
                            any_integrity_err = true;
                            outcomes.push((cid, SharedOutcome::Integrity(err.to_string())));
                        }
                    }
                }
                ok_list
            }
        };

    let any_ok = !decoded_ok.is_empty();
    let write_results = write_hydrated_chunks_batch_pin_safe(
        meta,
        local_cache,
        space_manager,
        evictor,
        decoded_ok,
        Some(initial_pin_sync_gen),
        now_ns,
        budget_mode,
    );
    for (cid, res) in write_results {
        match res {
            Ok(()) => outcomes.push((cid, SharedOutcome::Ok)),
            Err(VfsError::NotFound) => outcomes.push((cid, SharedOutcome::NoRemoteLocation(cid))),
            Err(e) => outcomes.push((cid, SharedOutcome::from_vfs_error(e))),
        }
    }

    (outcomes, any_ok, any_integrity_err)
}

#[allow(clippy::too_many_arguments)]
async fn execute_coalesced_run(
    pack_id: PackId,
    created_epoch: u64,
    run_start: u64,
    run_end: u64,
    locs: Vec<ChunkLocation>,
    senders: Vec<(ChunkId, OutcomeSender)>,
    mut cleanup: InFlightCleanup,
    initial_pin_sync_gen: u64,
    prefetch_permit: Option<OwnedSemaphorePermit>,
    bg_decode_sem: Option<Arc<Semaphore>>,
    sibling_ctx: Option<SiblingPrefetchContext>,
    pack_read_around: Arc<PackReadAroundTracker>,
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    remote: Arc<dyn RemoteStore>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    space_manager: Arc<SpaceManager>,
    evictor: Arc<Evictor>,
    circuit_breaker: Arc<CircuitBreaker>,
    sem: Arc<Semaphore>,
    permit: BreakerPermit,
    auth_error: Arc<RwLock<Option<String>>>,
    budget_mode: HydrateBudgetMode,
) {
    let sem_permit = match sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            cleanup.remove_now();
            for (_, tx) in senders {
                let _ = tx.send(Some(SharedOutcome::vfs_io("hydrate semaphore closed")));
            }
            return;
        }
    };

    if !permit.is_probe() && circuit_breaker.is_open_now() {
        cleanup.remove_now();
        for (_, tx) in senders {
            let _ = tx.send(Some(SharedOutcome::Offline));
        }
        return;
    }

    let path = pack_remote_path(created_epoch, pack_id);
    let buf = match get_range_with_transient_retry(
        remote.as_ref(),
        &path,
        run_start..run_end,
        circuit_breaker.as_ref(),
        permit.is_probe(),
    )
    .await
    {
        Ok(b) => {
            *auth_error.write() = None;
            b
        }
        Err(HydrateRangeError::Offline) => {
            cleanup.remove_now();
            for (_, tx) in senders {
                let _ = tx.send(Some(SharedOutcome::Offline));
            }
            return;
        }
        Err(HydrateRangeError::Remote(err)) => {
            if matches!(err, RemoteError::InvalidGrant(_)) {
                *auth_error.write() = Some(err.to_string());
            }
            permit.record_remote_error(&err);
            let outcome = SharedOutcome::from_remote_error(&err);
            cleanup.remove_now();
            for (_, tx) in senders {
                let _ = tx.send(Some(outcome.clone()));
            }
            return;
        }
    };

    pack_read_around.observe_coalesced_run(
        pack_id,
        created_epoch,
        run_start,
        run_end,
        remote.profile().max_coalesce_gap_bytes,
    );

    // Release the shared network concurrency permit BEFORE awaiting `bg_decode_sem` so a
    // saturated background decode queue never holds a `hydrate_sem` slot needed by foreground
    // demand `Hydrate`s.
    drop(sem_permit);

    // Strictly on a cold data read miss that succeeded over the network, dispatch background
    // same-`(parent_inode, pack_id)` sibling prefetch while this run's chunks remain `in_flight`.
    if budget_mode == HydrateBudgetMode::Standard
        && !permit.is_probe()
        && let Some(ctx) = sibling_ctx
    {
        ctx.spawn_for_pack(pack_id, created_epoch);
    }

    // Pipeline remote fetch `N+1` while streaming-decoding window `N` on `codec_pool`:
    // For background prefetch runs, acquire a bounded `bg_decode_sem` permit BEFORE releasing
    // `prefetch_permit` so fetch `N+1` starts immediately while capping total in-memory raw Pack
    // buffers to `max_prefetches + MAX_CONCURRENT_BG_DECODES`.
    let _bg_decode_permit = if let Some(decode_sem) = bg_decode_sem {
        match decode_sem.acquire_owned().await {
            Ok(p) => Some(p),
            Err(_) => {
                cleanup.remove_now();
                for (_, tx) in senders {
                    let _ = tx.send(Some(SharedOutcome::vfs_io("decode semaphore closed")));
                }
                return;
            }
        }
    } else {
        None
    };
    drop(prefetch_permit);

    let now_ns = clock.now_ns();
    stream_decode_and_wake_batches(
        pack_id,
        run_start,
        buf,
        locs,
        senders,
        cleanup,
        initial_pin_sync_gen,
        meta,
        local_cache,
        keys,
        space_manager,
        evictor,
        permit,
        now_ns,
        budget_mode,
    )
    .await;
}

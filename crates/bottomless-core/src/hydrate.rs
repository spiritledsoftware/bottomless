//! Detached `singleflight` Range-GET `Hydrate` and coalesced sequential prefetch (DESIGN.md §6).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use thiserror::Error;
use tokio::sync::{Semaphore, watch};

use crate::bpack::{BpackError, PackId, decode_chunk_record, pack_remote_path};
use crate::circuit_breaker::{BreakerPermit, BreakerState, CircuitBreaker};
use crate::clock::Clock;
use crate::crypto::{ChunkId, VolumeKeys};
use crate::evictor::Evictor;
use crate::local_cache::LocalCache;
use crate::meta_store::{ChunkLocation, MetaStore};
use crate::remote::{BackendProfile, RemoteError, RemoteStore};
use crate::space_manager::SpaceManager;
use crate::vfs::{FileExtent, InodeId, VfsError};

/// Maximum inter-chunk gap coalesced into a single Range-GET on S3 / local remotes (`128 KiB`).
pub const S3_COALESCE_MAX_GAP_BYTES: u64 = BackendProfile::S3.max_coalesce_gap_bytes;

/// Maximum inter-chunk gap coalesced into a single Range-GET on Google Drive (`256 KiB`).
pub const GDRIVE_COALESCE_MAX_GAP_BYTES: u64 = BackendProfile::GDRIVE.max_coalesce_gap_bytes;

/// Maximum total byte span of a single coalesced Range-GET (`8 MiB`).
pub const MAX_COALESCED_RANGE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum sequential prefetch window in Chunks on S3 / local remotes (`1 -> 2 -> 4`).
pub const S3_MAX_PREFETCH_WINDOW: usize = BackendProfile::S3.max_prefetch_window;

/// Maximum sequential prefetch window in Chunks on Google Drive (`1 -> 2 -> 4 -> 8`).
pub const GDRIVE_MAX_PREFETCH_WINDOW: usize = BackendProfile::GDRIVE.max_prefetch_window;

/// Tolerance for slightly out-of-order async kernel readahead windows (`2 MiB`).
const SEQUENTIAL_REORDER_TOLERANCE_BYTES: u64 = 2 * 1024 * 1024;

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

/// Cloneable singleflight outcome broadcast over a Tokio `watch` channel to all concurrent waiters,
/// preserving `Offline`, `NoSpace` (`ENOSPC`), `NoRemoteLocation`, `Integrity`, and `Remote` kinds.
#[derive(Debug, Clone)]
enum SharedOutcome {
    Ok,
    Offline,
    NoSpace,
    NoRemoteLocation(ChunkId),
    InvalidGrant(String),
    Integrity(String),
    Remote(String),
    Vfs(String),
}

impl SharedOutcome {
    fn from_vfs_error(err: VfsError) -> Self {
        match err {
            VfsError::NoSpace => Self::NoSpace,
            other => Self::Vfs(other.to_string()),
        }
    }

    fn from_remote_error(err: &RemoteError) -> Self {
        match err {
            RemoteError::InvalidGrant(msg) => Self::InvalidGrant(msg.clone()),
            other => Self::Remote(other.to_string()),
        }
    }

    fn into_result(self) -> Result<(), HydrateError> {
        match self {
            Self::Ok => Ok(()),
            Self::Offline => Err(HydrateError::Offline),
            Self::NoSpace => Err(HydrateError::Vfs(VfsError::NoSpace)),
            Self::NoRemoteLocation(cid) => Err(HydrateError::NoRemoteLocation(cid)),
            Self::InvalidGrant(msg) => Err(HydrateError::Remote(RemoteError::InvalidGrant(msg))),
            Self::Integrity(msg) => {
                Err(HydrateError::Integrity(BpackError::InvalidChunkRecord(msg)))
            }
            Self::Remote(msg) => Err(HydrateError::Remote(RemoteError::Backend(msg))),
            Self::Vfs(msg) => Err(HydrateError::Vfs(VfsError::Io(msg))),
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
            self.disarmed = true;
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

/// Maximum inter-chunk gap coalesced into a single Range-GET (`128 KiB` S3/local, `256 KiB` Drive).
pub const fn max_coalesce_gap_bytes(profile: BackendProfile) -> u64 {
    profile.max_coalesce_gap_bytes
}

#[derive(Debug, Clone, Copy)]
struct InodeReadAheadState {
    last_end: u64,
    window_chunks: usize,
}

/// Per-inode sequential read-ahead tracker escalating `1 -> 2 -> 4` (S3/local) or
/// `1 -> 2 -> 4 -> 8` (Google Drive) on contiguous or slightly reordered kernel readahead reads,
/// and resetting on random seeks or mutations.
#[derive(Debug)]
pub struct ReadAheadTracker {
    max_window: usize,
    inodes: Mutex<HashMap<InodeId, InodeReadAheadState>>,
}

impl ReadAheadTracker {
    pub fn new(profile: BackendProfile) -> Self {
        Self {
            max_window: profile.max_prefetch_window,
            inodes: Mutex::new(HashMap::new()),
        }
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
            // Sequential if exact continuation OR slightly out-of-order async kernel readahead
            // advancing past `last_end` within `SEQUENTIAL_REORDER_TOLERANCE_BYTES`.
            let is_sequential = offset == state.last_end
                || (end > state.last_end
                    && offset > 0
                    && offset.abs_diff(state.last_end) <= SEQUENTIAL_REORDER_TOLERANCE_BYTES);
            if is_sequential {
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
                },
            );
            0
        }
    }

    /// Reset sequential tracking for `inode` (on write, truncate, unlink, or forget).
    pub fn reset(&self, inode: InodeId) {
        self.inodes.lock().remove(&inode);
    }
}

/// A group of Chunks residing in the same remote `.bpack` whose encrypted byte ranges are
/// close enough (`<= max_gap`, total span `<= 8 MiB`) to coalesce into a single HTTP Range-GET.
#[derive(Debug, Clone)]
pub struct CoalescedRun {
    pub pack_id: PackId,
    pub created_epoch: u64,
    pub range_start: u64,
    pub range_end: u64,
    pub chunks: Vec<ChunkLocation>,
}

/// Partition `locations` by `(pack_id, created_epoch)`, sort by `pack_offset`, and coalesce
/// nearby records within `max_gap_bytes` and `MAX_COALESCED_RANGE_BYTES` into [`CoalescedRun`]s.
pub fn plan_coalesced_runs(locations: &[ChunkLocation], max_gap_bytes: u64) -> Vec<CoalescedRun> {
    if locations.is_empty() {
        return Vec::new();
    }

    let mut by_pack: HashMap<(PackId, u64), Vec<ChunkLocation>> = HashMap::new();
    for &loc in locations {
        by_pack
            .entry((loc.pack_id, loc.created_epoch))
            .or_default()
            .push(loc);
    }

    let mut runs = Vec::new();
    for ((pack_id, created_epoch), mut items) in by_pack {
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

            if gap <= max_gap_bytes && new_span <= MAX_COALESCED_RANGE_BYTES {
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
    in_flight: Arc<Mutex<InFlightMap>>,
    read_ahead: ReadAheadTracker,
    /// Persistent Tokio runtime handle (e.g. `BottomlessFs::remote_runtime().handle().clone()`)
    /// so inline OS-thread reads can still dispatch background prefetch onto `remote_rt`.
    runtime_handle: RwLock<Option<tokio::runtime::Handle>>,
    /// Shared surfaced auth error slot (e.g. Google Drive `invalid_grant`), set on `InvalidGrant`
    /// and cleared on successful remote operations so `bottomless status` reports it.
    auth_error: Arc<RwLock<Option<String>>>,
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
        let profile = remote.profile();
        let max_hydrates = profile.max_hydrates.max(1);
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
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            read_ahead: ReadAheadTracker::new(profile),
            runtime_handle: RwLock::new(None),
            auth_error: Arc::new(RwLock::new(None)),
        }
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
        // Check local disk outside `in_flight` lock.
        if self.local_cache.is_chunk_cached(&chunk_id) {
            return Ok(());
        }

        // Resolve the Tokio runtime handle BEFORE acquiring `self.in_flight.lock()` so we never
        // hold `in_flight` across runtime handle resolution or `spawn`.
        let spawn_handle = self.resolve_runtime_handle().ok_or_else(|| {
            HydrateError::Vfs(VfsError::Io(
                "no Tokio runtime handle available for Hydrate".into(),
            ))
        })?;

        // Fast-path: join an already-in-flight singleflight or register a new one atomically.
        let mut rx = {
            let mut map = self.in_flight.lock();
            if let Some(existing_rx) = map.get(&chunk_id) {
                existing_rx.clone()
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
                let mut cleanup = InFlightCleanup::new(self.in_flight.clone(), vec![chunk_id]);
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

                spawn_handle.spawn(async move {
                    let outcome = execute_single_hydrate(
                        chunk_id,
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
                    )
                    .await;
                    // Remove from `in_flight` BEFORE waking waiters so an immediate retry cannot
                    // clone a stale terminal `watch::Receiver`.
                    cleanup.remove_now();
                    let _ = tx.send(Some(outcome));
                });

                rx
            }
        };

        // Wait for the detached task to broadcast a terminal outcome.
        loop {
            if let Some(outcome) = rx.borrow().clone() {
                return outcome.into_result();
            }
            if rx.changed().await.is_err() {
                // Sender dropped unexpectedly (e.g. task panicked); check if file landed anyway.
                if self.local_cache.is_chunk_cached(&chunk_id) {
                    return Ok(());
                }
                return Err(HydrateError::Shared(
                    "detached hydrate task terminated unexpectedly".into(),
                ));
            }
        }
    }

    /// Hydrate a batch of missing `ChunkIds` concurrently (deduplicating via `singleflight`).
    pub async fn hydrate_chunks(&self, chunk_ids: &[ChunkId]) -> Result<(), HydrateError> {
        if chunk_ids.is_empty() {
            return Ok(());
        }
        if chunk_ids.len() == 1 {
            return self.hydrate_chunk(chunk_ids[0]).await;
        }

        let mut futs = Vec::with_capacity(chunk_ids.len());
        let mut seen = HashSet::with_capacity(chunk_ids.len());
        for &cid in chunk_ids {
            if seen.insert(cid) {
                futs.push(self.hydrate_chunk(cid));
            }
        }

        // Poll all chunk hydrations concurrently without requiring an extra crate.
        let mut first_err: Option<HydrateError> = None;
        let results = join_all_futures(futs).await;
        for res in results {
            if let Err(err) = res
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Record a read on `inode` and, if sequential read-ahead triggers, asynchronously prefetch
    /// upcoming uncached `Chunks` in the background using same-`Pack` Range-GET coalescing.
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
        let window = self.read_ahead.record_read(inode, read_offset, read_len);
        if window == 0 {
            return 0;
        }
        // Gate prefetch strictly on `BreakerState::Closed` and cache `< 80%` / above floor margin.
        if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return 0;
        }

        let read_end = read_offset.saturating_add(read_len);
        let start_idx = extents.partition_point(|e| e.end() <= read_end);
        let mut upcoming: Vec<ChunkId> = Vec::with_capacity(window);
        let mut seen = HashSet::with_capacity(window);
        for ext in &extents[start_idx..] {
            let Some(cid) = ext.chunk_id else {
                continue;
            };
            if !seen.insert(cid) {
                continue;
            }
            if self.local_cache.is_chunk_cached(&cid) {
                continue;
            }
            upcoming.push(cid);
            if upcoming.len() >= window {
                break;
            }
        }

        if upcoming.is_empty() {
            return 0;
        }

        self.spawn_coalesced_prefetch(upcoming)
    }

    /// Explicitly schedule coalesced same-`Pack` background prefetch for `chunk_ids`, offloading
    /// SQLite location lookup to `spawn_blocking` and never calling `Path::exists()` under
    /// `in_flight.lock()`.
    pub fn spawn_coalesced_prefetch(self: &Arc<Self>, chunk_ids: Vec<ChunkId>) -> usize {
        if chunk_ids.is_empty()
            || !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return 0;
        }

        let Some(handle) = self.resolve_runtime_handle() else {
            return 0;
        };

        // Filter disk hits BEFORE acquiring `in_flight.lock()` (no FS syscalls under mutex).
        let uncached: Vec<ChunkId> = chunk_ids
            .into_iter()
            .filter(|cid| !self.local_cache.is_chunk_cached(cid))
            .collect();
        if uncached.is_empty() {
            return 0;
        }

        let candidates: Vec<ChunkId> = {
            let map = self.in_flight.lock();
            uncached
                .into_iter()
                .filter(|cid| !map.contains_key(cid))
                .collect()
        };
        if candidates.is_empty() {
            return 0;
        }

        let count = candidates.len();
        let this = self.clone();
        let spawn_handle = handle.clone();
        handle.spawn(async move {
            this.run_coalesced_prefetch_async(candidates, spawn_handle)
                .await;
        });
        count
    }

    async fn run_coalesced_prefetch_async(
        self: Arc<Self>,
        candidates: Vec<ChunkId>,
        handle: tokio::runtime::Handle,
    ) {
        if !matches!(self.circuit_breaker.state(), BreakerState::Closed)
            || !self.space_manager.should_allow_prefetch()
        {
            return;
        }

        let meta = self.meta.clone();
        let cands_for_db = candidates.clone();
        let Ok(Ok(loc_map)) =
            tokio::task::spawn_blocking(move || meta.get_chunk_locations_batch(&cands_for_db))
                .await
        else {
            return;
        };
        if loc_map.is_empty() {
            return;
        }

        let locs: Vec<ChunkLocation> = candidates
            .iter()
            .filter_map(|cid| loc_map.get(cid).copied())
            .collect();
        let max_gap = self.remote.profile().max_coalesce_gap_bytes;
        let runs = plan_coalesced_runs(&locs, max_gap);

        for run in runs {
            // Re-check disk outside `in_flight.lock()`.
            let uncached_locs: Vec<ChunkLocation> = run
                .chunks
                .into_iter()
                .filter(|l| !self.local_cache.is_chunk_cached(&l.chunk_id))
                .collect();
            if uncached_locs.is_empty() {
                continue;
            }

            // Acquire `Closed`-only breaker permit BEFORE claiming `in_flight` so prefetch never
            // steals a `HalfOpen` probe or inserts entries while offline.
            let Ok(permit) = self.circuit_breaker.acquire_closed_only() else {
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
                continue;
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
            let auth_error = self.auth_error.clone();
            let pack_id = run.pack_id;
            let created_epoch = run.created_epoch;

            handle.spawn(async move {
                execute_coalesced_run(
                    pack_id,
                    created_epoch,
                    run_start,
                    run_end,
                    claimed_locs,
                    senders,
                    cleanup,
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
                )
                .await;
            });
        }
    }
}

/// Enforce dual-guard budget before writing a hydrated `Chunk` to `Local Cache` (reclaiming
/// synchronously at `98%` / `host_free_floor_bytes`, returning `VfsError::NoSpace` if unable).
fn admit_hydrated_bytes(
    space_manager: &SpaceManager,
    evictor: &Evictor,
    raw_len: u64,
) -> Result<(), VfsError> {
    if raw_len == 0 {
        return Ok(());
    }
    space_manager.refresh_host_free_if_due(0);
    if space_manager.needs_sync_reclaim(raw_len) {
        let needed = space_manager.sync_reclaim_bytes_needed(raw_len);
        if needed > 0 {
            let _ = evictor.reclaim_to_budget(needed)?;
        }
        space_manager.force_refresh_host_free();
        if !space_manager.can_admit(raw_len) {
            return Err(VfsError::NoSpace);
        }
    }
    Ok(())
}

const PIN_SYNC_GEN_MAX_RETRIES: usize = 16;

/// Write a hydrated `Chunk` to `Local Cache` while closing the `meta.db` -> `local.db`
/// `is_pinned` TOCTOU using `local_state.pin_sync_gen` without any lock inversion.
fn write_hydrated_chunk_pin_safe(
    meta: &MetaStore,
    local_cache: &LocalCache,
    space_manager: &SpaceManager,
    evictor: &Evictor,
    chunk_id: ChunkId,
    plaintext: &[u8],
    now_ns: i64,
) -> Result<(), VfsError> {
    admit_hydrated_bytes(space_manager, evictor, plaintext.len() as u64)?;
    // Capture `pin_sync_gen` before querying `meta.db`, then verify it is unchanged under
    // `local_db.lock()` on insert. Retry up to `PIN_SYNC_GEN_MAX_RETRIES` times without ever
    // falling back to an unguarded insert; retries reuse the already-written chunk file on disk.
    for attempt in 0..PIN_SYNC_GEN_MAX_RETRIES {
        let gen_before = local_cache.pin_sync_gen()?;
        let fresh_loc = match meta.get_chunk_location(&chunk_id)? {
            Some(l) => l,
            None => {
                if attempt > 0 {
                    let _ = local_cache.remove_untracked_orphan_chunk(&chunk_id);
                }
                return Err(VfsError::NotFound);
            }
        };
        if local_cache
            .write_clean_chunk_if_pin_gen_matches(
                chunk_id,
                plaintext,
                fresh_loc.is_pinned,
                gen_before,
                now_ns,
            )?
            .is_some()
        {
            return Ok(());
        }
    }
    let _ = local_cache.remove_untracked_orphan_chunk(&chunk_id);
    Err(VfsError::WouldBlock)
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_hydrate(
    chunk_id: ChunkId,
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
) -> SharedOutcome {
    let _sem_permit = match sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => return SharedOutcome::Vfs("hydrate semaphore closed".into()),
    };

    // Re-check circuit breaker after semaphore wait for non-probe permits so queued requests
    // fail fast if the breaker tripped while waiting.
    if !permit.is_probe() && circuit_breaker.is_open_now() {
        return SharedOutcome::Offline;
    }

    let meta_clone = meta.clone();
    let loc_res = tokio::task::spawn_blocking(move || meta_clone.get_chunk_location(&chunk_id))
        .await
        .map_err(|e| VfsError::Io(format!("spawn_blocking get_chunk_location failed: {e}")))
        .and_then(|r| r);

    let loc = match loc_res {
        Ok(Some(l)) => l,
        Ok(None) => return SharedOutcome::NoRemoteLocation(chunk_id),
        Err(e) => return SharedOutcome::from_vfs_error(e),
    };

    let path = pack_remote_path(loc.created_epoch, loc.pack_id);
    let range = loc.pack_offset..loc.pack_offset.saturating_add(u64::from(loc.pack_enc_len));
    let record_bytes = match remote.get_range(&path, range).await {
        Ok(bytes) => {
            *auth_error.write() = None;
            bytes
        }
        Err(err) => {
            if matches!(err, RemoteError::InvalidGrant(_)) {
                *auth_error.write() = Some(err.to_string());
            }
            permit.record_remote_error(&err);
            return SharedOutcome::from_remote_error(&err);
        }
    };

    let keys_clone = keys.clone();
    let decode_res = tokio::task::spawn_blocking(move || {
        decode_chunk_record(
            &keys_clone,
            loc.pack_id,
            chunk_id,
            loc.pack_offset,
            &record_bytes,
        )
    })
    .await
    .map_err(|e| BpackError::InvalidChunkRecord(format!("decode join failed: {e}")))
    .and_then(|r| r);

    let plaintext = match decode_res {
        Ok(p) => {
            permit.record_success();
            p
        }
        Err(err) => {
            // AEAD/BLAKE3/.bpack integrity errors NEVER trip the offline circuit breaker!
            permit.record_integrity_error();
            return SharedOutcome::Integrity(err.to_string());
        }
    };

    let now_ns = clock.now_ns();
    let write_res = tokio::task::spawn_blocking(move || {
        write_hydrated_chunk_pin_safe(
            &meta,
            &local_cache,
            &space_manager,
            &evictor,
            chunk_id,
            &plaintext,
            now_ns,
        )
    })
    .await
    .map_err(|e| VfsError::Io(format!("spawn_blocking write_clean_chunk failed: {e}")))
    .and_then(|r| r);

    match write_res {
        Ok(()) => SharedOutcome::Ok,
        Err(VfsError::NotFound) => SharedOutcome::NoRemoteLocation(chunk_id),
        Err(e) => SharedOutcome::from_vfs_error(e),
    }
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
) {
    let _sem_permit = match sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            cleanup.remove_now();
            for (_, tx) in senders {
                let _ = tx.send(Some(SharedOutcome::Vfs("hydrate semaphore closed".into())));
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
    let buf = match remote.get_range(&path, run_start..run_end).await {
        Ok(b) => {
            *auth_error.write() = None;
            b
        }
        Err(err) => {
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

    let now_ns = clock.now_ns();
    let results = tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(locs.len());
        let mut any_integrity_err = false;
        let mut any_ok = false;

        for loc in locs {
            let rel_start = (loc.pack_offset.saturating_sub(run_start)) as usize;
            let rel_end = rel_start.saturating_add(loc.pack_enc_len as usize);
            if rel_end > buf.len() {
                any_integrity_err = true;
                out.push((
                    loc.chunk_id,
                    SharedOutcome::Integrity(format!(
                        "coalesced Range-GET response truncated (need {rel_end}, got {})",
                        buf.len()
                    )),
                ));
                continue;
            }
            let slice = &buf[rel_start..rel_end];
            match decode_chunk_record(&keys, pack_id, loc.chunk_id, loc.pack_offset, slice) {
                Ok(plaintext) => {
                    any_ok = true;
                    match write_hydrated_chunk_pin_safe(
                        &meta,
                        &local_cache,
                        &space_manager,
                        &evictor,
                        loc.chunk_id,
                        &plaintext,
                        now_ns,
                    ) {
                        Ok(()) => out.push((loc.chunk_id, SharedOutcome::Ok)),
                        Err(VfsError::NotFound) => {
                            out.push((loc.chunk_id, SharedOutcome::NoRemoteLocation(loc.chunk_id)))
                        }
                        Err(e) => out.push((loc.chunk_id, SharedOutcome::from_vfs_error(e))),
                    }
                }
                Err(err) => {
                    any_integrity_err = true;
                    out.push((loc.chunk_id, SharedOutcome::Integrity(err.to_string())));
                }
            }
        }
        (out, any_ok, any_integrity_err)
    })
    .await;

    match results {
        Ok((outcomes, any_ok, any_integrity_err)) => {
            if any_ok {
                permit.record_success();
            } else if any_integrity_err {
                permit.record_integrity_error();
            } else {
                permit.record_success();
            }
            let mut outcome_map: HashMap<ChunkId, SharedOutcome> = outcomes.into_iter().collect();
            cleanup.remove_now();
            for (cid, tx) in senders {
                let res = outcome_map
                    .remove(&cid)
                    .unwrap_or(SharedOutcome::Vfs("missing coalesced outcome".into()));
                let _ = tx.send(Some(res));
            }
        }
        Err(e) => {
            let msg = format!("coalesced decode join failed: {e}");
            cleanup.remove_now();
            for (_, tx) in senders {
                let _ = tx.send(Some(SharedOutcome::Vfs(msg.clone())));
            }
        }
    }
}

/// Concurrently poll a small vector of futures to completion without an extra `futures` dep.
async fn join_all_futures<F>(futs: Vec<F>) -> Vec<F::Output>
where
    F: std::future::Future,
{
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct JoinAll<F: std::future::Future> {
        futs: Vec<Option<Pin<Box<F>>>>,
        outputs: Vec<Option<F::Output>>,
    }

    impl<F: std::future::Future> Unpin for JoinAll<F> {}

    impl<F: std::future::Future> std::future::Future for JoinAll<F> {
        type Output = Vec<F::Output>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            let mut all_done = true;
            let len = this.futs.len();
            for i in 0..len {
                if let Some(fut) = this.futs[i].as_mut() {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(val) => {
                            this.outputs[i] = Some(val);
                            this.futs[i] = None;
                        }
                        Poll::Pending => {
                            all_done = false;
                        }
                    }
                }
            }
            if all_done {
                let out = this
                    .outputs
                    .iter_mut()
                    .map(|o| o.take().expect("all futures completed"))
                    .collect();
                Poll::Ready(out)
            } else {
                Poll::Pending
            }
        }
    }

    let len = futs.len();
    let boxed: Vec<Option<Pin<Box<F>>>> = futs.into_iter().map(|f| Some(Box::pin(f))).collect();
    let outputs: Vec<Option<F::Output>> = (0..len).map(|_| None).collect();
    JoinAll {
        futs: boxed,
        outputs,
    }
    .await
}

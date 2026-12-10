//! Detached `singleflight` Range-GET `Hydrate` and coalesced sequential prefetch (DESIGN.md §6).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::{Semaphore, watch};

use crate::bpack::{BpackError, PackId, decode_chunk_record, pack_remote_path};
use crate::circuit_breaker::CircuitBreaker;
use crate::clock::Clock;
use crate::crypto::{ChunkId, VolumeKeys};
use crate::local_cache::LocalCache;
use crate::meta_store::{ChunkLocation, MetaStore};
use crate::remote::{BackendProfile, RemoteError, RemoteStore};
use crate::space_manager::SpaceManager;
use crate::vfs::{FileExtent, InodeId, VfsError};

/// Maximum inter-chunk gap coalesced into a single Range-GET on S3 / local remotes (`128 KiB`).
pub const S3_COALESCE_MAX_GAP_BYTES: u64 = 128 * 1024;

/// Maximum inter-chunk gap coalesced into a single Range-GET on Google Drive (`256 KiB`).
pub const GDRIVE_COALESCE_MAX_GAP_BYTES: u64 = 256 * 1024;

/// Maximum total byte span of a single coalesced Range-GET (`8 MiB`).
pub const MAX_COALESCED_RANGE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum sequential prefetch window in Chunks on S3 / local remotes (`1 -> 2 -> 4`).
pub const S3_MAX_PREFETCH_WINDOW: usize = 4;

/// Maximum sequential prefetch window in Chunks on Google Drive (`1 -> 2 -> 4 -> 8`).
pub const GDRIVE_MAX_PREFETCH_WINDOW: usize = 8;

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
    /// Convert a [`HydrateError`] into a platform-neutral [`VfsError`] (`EIO` for offline/remote/integrity).
    pub fn into_vfs_error(self) -> VfsError {
        match self {
            Self::Vfs(err) => err,
            other => VfsError::Io(other.to_string()),
        }
    }
}

/// Cloneable singleflight outcome broadcast over a Tokio `watch` channel to all concurrent waiters.
#[derive(Debug, Clone)]
enum SharedOutcome {
    Ok,
    Offline,
    NoRemoteLocation(ChunkId),
    Integrity(String),
    Remote(String),
    Vfs(String),
}

impl SharedOutcome {
    fn into_result(self) -> Result<(), HydrateError> {
        match self {
            Self::Ok => Ok(()),
            Self::Offline => Err(HydrateError::Offline),
            Self::NoRemoteLocation(cid) => Err(HydrateError::NoRemoteLocation(cid)),
            Self::Integrity(msg) => Err(HydrateError::Shared(format!("integrity error: {msg}"))),
            Self::Remote(msg) => Err(HydrateError::Shared(format!("remote error: {msg}"))),
            Self::Vfs(msg) => Err(HydrateError::Vfs(VfsError::Io(msg))),
        }
    }
}

type OutcomeSender = watch::Sender<Option<SharedOutcome>>;
type InFlightMap = HashMap<ChunkId, watch::Receiver<Option<SharedOutcome>>>;

/// RAII guard removing `chunk_ids` from the `in_flight` singleflight map even if a detached
/// hydration task panics or exits early.
struct InFlightCleanup {
    in_flight: Arc<Mutex<InFlightMap>>,
    chunk_ids: Vec<ChunkId>,
}

impl Drop for InFlightCleanup {
    fn drop(&mut self) {
        let mut map = self.in_flight.lock();
        for cid in &self.chunk_ids {
            map.remove(cid);
        }
    }
}

/// Detect whether `profile` corresponds to Google Drive (larger prefetch window `1->2->4->8`
/// and `256 KiB` coalescing gap per DESIGN.md §6).
pub const fn is_gdrive_profile(profile: BackendProfile) -> bool {
    profile.pack_target_bytes == BackendProfile::GDRIVE.pack_target_bytes
        && profile.max_hydrates <= BackendProfile::GDRIVE.max_hydrates
        && !profile.if_not_exists
}

/// Maximum prefetch window (`4` for S3/local, `8` for Google Drive).
pub const fn max_prefetch_window(profile: BackendProfile) -> usize {
    if is_gdrive_profile(profile) {
        GDRIVE_MAX_PREFETCH_WINDOW
    } else {
        S3_MAX_PREFETCH_WINDOW
    }
}

/// Maximum inter-chunk gap coalesced into a single Range-GET (`128 KiB` S3/local, `256 KiB` Drive).
pub const fn max_coalesce_gap_bytes(profile: BackendProfile) -> u64 {
    if is_gdrive_profile(profile) {
        GDRIVE_COALESCE_MAX_GAP_BYTES
    } else {
        S3_COALESCE_MAX_GAP_BYTES
    }
}

#[derive(Debug, Clone, Copy)]
struct InodeReadAheadState {
    last_end: u64,
    window_chunks: usize,
}

/// Per-inode sequential read-ahead tracker escalating `1 -> 2 -> 4` (S3/local) or
/// `1 -> 2 -> 4 -> 8` (Google Drive) on contiguous reads and resetting on random seeks.
#[derive(Debug)]
pub struct ReadAheadTracker {
    max_window: usize,
    inodes: Mutex<HashMap<InodeId, InodeReadAheadState>>,
}

impl ReadAheadTracker {
    pub fn new(profile: BackendProfile) -> Self {
        Self {
            max_window: max_prefetch_window(profile),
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
            if offset == state.last_end {
                let next_window = if state.window_chunks == 0 {
                    1
                } else {
                    state.window_chunks.saturating_mul(2).min(self.max_window)
                };
                state.last_end = end;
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

    /// Reset sequential tracking for `inode` (e.g. on truncate/write/forget).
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

/// Detached `singleflight` Range-GET `Hydrator` with concurrency semaphore, transport-only
/// [`CircuitBreaker`], and sequential coalesced prefetch.
pub struct Hydrator {
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    remote: Arc<dyn RemoteStore>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    space_manager: Arc<SpaceManager>,
    circuit_breaker: Arc<CircuitBreaker>,
    hydrate_sem: Arc<Semaphore>,
    in_flight: Arc<Mutex<InFlightMap>>,
    read_ahead: ReadAheadTracker,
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
    pub fn new(
        meta: Arc<MetaStore>,
        local_cache: Arc<LocalCache>,
        remote: Arc<dyn RemoteStore>,
        keys: Arc<VolumeKeys>,
        clock: Arc<dyn Clock>,
        space_manager: Arc<SpaceManager>,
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
            circuit_breaker,
            hydrate_sem: Arc::new(Semaphore::new(max_hydrates)),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            read_ahead: ReadAheadTracker::new(profile),
        }
    }

    pub fn circuit_breaker(&self) -> &Arc<CircuitBreaker> {
        &self.circuit_breaker
    }

    pub fn space_manager(&self) -> &Arc<SpaceManager> {
        &self.space_manager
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
        if self.local_cache.is_chunk_cached(&chunk_id) {
            return Ok(());
        }

        // Fast-path: join an already-in-flight singleflight or register a new one atomically.
        let mut rx = {
            let mut map = self.in_flight.lock();
            if let Some(existing_rx) = map.get(&chunk_id) {
                existing_rx.clone()
            } else {
                // Re-check disk under lock in case a prior singleflight just completed.
                if self.local_cache.is_chunk_cached(&chunk_id) {
                    return Ok(());
                }

                // Check circuit breaker BEFORE spawning: when Open (< next_probe_at_ns), fail
                // immediately in < 1 ms with 0 remote calls!
                let permit = self
                    .circuit_breaker
                    .acquire()
                    .map_err(|_| HydrateError::Offline)?;

                let (tx, rx) = watch::channel(None);
                map.insert(chunk_id, rx.clone());

                let in_flight = self.in_flight.clone();
                let meta = self.meta.clone();
                let local_cache = self.local_cache.clone();
                let remote = self.remote.clone();
                let keys = self.keys.clone();
                let clock = self.clock.clone();
                let sem = self.hydrate_sem.clone();

                tokio::spawn(async move {
                    let _cleanup = InFlightCleanup {
                        in_flight,
                        chunk_ids: vec![chunk_id],
                    };
                    let outcome = execute_single_hydrate(
                        chunk_id,
                        meta,
                        local_cache,
                        remote,
                        keys,
                        clock,
                        sem,
                        permit,
                    )
                    .await;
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

    /// Record a read on `inode` and, if sequential read-ahead triggers, asynchronously prefetch
    /// upcoming uncached `Chunks` in the background using same-`Pack` Range-GET coalescing.
    ///
    /// Returns the number of chunks scheduled for background prefetch (non-blocking).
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
        // Stop immediately if offline or Local Cache is above 80% / near host free floor.
        if self.circuit_breaker.is_open_now() || !self.space_manager.should_allow_prefetch() {
            return 0;
        }

        let read_end = read_offset.saturating_add(read_len);
        let mut upcoming: Vec<ChunkId> = Vec::with_capacity(window);
        let mut seen = HashSet::with_capacity(window);
        for ext in extents {
            if ext.end() <= read_end {
                continue;
            }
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

    /// Explicitly schedule coalesced same-`Pack` background prefetch for `chunk_ids`, skipping
    /// any chunks already cached locally or currently in-flight.
    ///
    /// Returns the number of chunks scheduled.
    pub fn spawn_coalesced_prefetch(self: &Arc<Self>, chunk_ids: Vec<ChunkId>) -> usize {
        if chunk_ids.is_empty()
            || self.circuit_breaker.is_open_now()
            || !self.space_manager.should_allow_prefetch()
        {
            return 0;
        }

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return 0;
        };

        // Filter out already cached or already in-flight chunks quickly before querying SQLite.
        let candidates: Vec<ChunkId> = {
            let map = self.in_flight.lock();
            chunk_ids
                .into_iter()
                .filter(|cid| !map.contains_key(cid) && !self.local_cache.is_chunk_cached(cid))
                .collect()
        };
        if candidates.is_empty() {
            return 0;
        }

        let Ok(loc_map) = self.meta.get_chunk_locations_batch(&candidates) else {
            return 0;
        };
        if loc_map.is_empty() {
            return 0;
        }

        let locs: Vec<ChunkLocation> = candidates
            .iter()
            .filter_map(|cid| loc_map.get(cid).copied())
            .collect();
        let max_gap = max_coalesce_gap_bytes(self.remote.profile());
        let runs = plan_coalesced_runs(&locs, max_gap);

        let mut scheduled = 0usize;
        for run in runs {
            // Atomically claim all chunks in this coalesced run that are not yet cached/in-flight.
            let (claimed_locs, senders): (Vec<ChunkLocation>, Vec<(ChunkId, OutcomeSender)>) = {
                let mut map = self.in_flight.lock();
                let mut locs_out = Vec::with_capacity(run.chunks.len());
                let mut txs_out = Vec::with_capacity(run.chunks.len());
                for loc in run.chunks {
                    if map.contains_key(&loc.chunk_id)
                        || self.local_cache.is_chunk_cached(&loc.chunk_id)
                    {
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

            let Ok(permit) = self.circuit_breaker.acquire() else {
                // Breaker is Open/HalfOpen: clean up claimed entries and abort prefetch.
                let mut map = self.in_flight.lock();
                for (cid, tx) in senders {
                    map.remove(&cid);
                    let _ = tx.send(Some(SharedOutcome::Offline));
                }
                break;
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

            scheduled += claimed_locs.len();
            let claimed_ids: Vec<ChunkId> = claimed_locs.iter().map(|l| l.chunk_id).collect();
            let in_flight = self.in_flight.clone();
            let local_cache = self.local_cache.clone();
            let remote = self.remote.clone();
            let keys = self.keys.clone();
            let clock = self.clock.clone();
            let sem = self.hydrate_sem.clone();
            let pack_id = run.pack_id;
            let created_epoch = run.created_epoch;

            handle.spawn(async move {
                let _cleanup = InFlightCleanup {
                    in_flight,
                    chunk_ids: claimed_ids,
                };
                execute_coalesced_run(
                    pack_id,
                    created_epoch,
                    run_start,
                    run_end,
                    claimed_locs,
                    senders,
                    local_cache,
                    remote,
                    keys,
                    clock,
                    sem,
                    permit,
                )
                .await;
            });
        }

        scheduled
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_hydrate(
    chunk_id: ChunkId,
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    remote: Arc<dyn RemoteStore>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    sem: Arc<Semaphore>,
    permit: crate::circuit_breaker::BreakerPermit,
) -> SharedOutcome {
    let _sem_permit = match sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => return SharedOutcome::Vfs("hydrate semaphore closed".into()),
    };

    let meta_clone = meta.clone();
    let loc_res = tokio::task::spawn_blocking(move || meta_clone.get_chunk_location(&chunk_id))
        .await
        .map_err(|e| VfsError::Io(format!("spawn_blocking get_chunk_location failed: {e}")))
        .and_then(|r| r);

    let loc = match loc_res {
        Ok(Some(l)) => l,
        Ok(None) => return SharedOutcome::NoRemoteLocation(chunk_id),
        Err(e) => return SharedOutcome::Vfs(e.to_string()),
    };

    let path = pack_remote_path(loc.created_epoch, loc.pack_id);
    let range = loc.pack_offset..loc.pack_offset.saturating_add(u64::from(loc.pack_enc_len));
    let record_bytes = match remote.get_range(&path, range).await {
        Ok(bytes) => bytes,
        Err(err) => {
            permit.record_remote_error(&err);
            return SharedOutcome::Remote(err.to_string());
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
        local_cache.write_clean_chunk(chunk_id, &plaintext, loc.is_pinned, now_ns)
    })
    .await
    .map_err(|e| VfsError::Io(format!("spawn_blocking write_clean_chunk failed: {e}")))
    .and_then(|r| r);

    match write_res {
        Ok(_) => SharedOutcome::Ok,
        Err(e) => SharedOutcome::Vfs(e.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_coalesced_run(
    pack_id: PackId,
    created_epoch: u64,
    run_start: u64,
    run_end: u64,
    locs: Vec<ChunkLocation>,
    senders: Vec<(ChunkId, watch::Sender<Option<SharedOutcome>>)>,
    local_cache: Arc<LocalCache>,
    remote: Arc<dyn RemoteStore>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    sem: Arc<Semaphore>,
    permit: crate::circuit_breaker::BreakerPermit,
) {
    let _sem_permit = match sem.acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            for (_, tx) in senders {
                let _ = tx.send(Some(SharedOutcome::Vfs("hydrate semaphore closed".into())));
            }
            return;
        }
    };

    let path = pack_remote_path(created_epoch, pack_id);
    let buf = match remote.get_range(&path, run_start..run_end).await {
        Ok(b) => b,
        Err(err) => {
            permit.record_remote_error(&err);
            let msg = err.to_string();
            for (_, tx) in senders {
                let _ = tx.send(Some(SharedOutcome::Remote(msg.clone())));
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
                    match local_cache.write_clean_chunk(
                        loc.chunk_id,
                        &plaintext,
                        loc.is_pinned,
                        now_ns,
                    ) {
                        Ok(_) => out.push((loc.chunk_id, SharedOutcome::Ok)),
                        Err(e) => out.push((loc.chunk_id, SharedOutcome::Vfs(e.to_string()))),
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
            for (cid, tx) in senders {
                let res = outcome_map
                    .remove(&cid)
                    .unwrap_or(SharedOutcome::Vfs("missing coalesced outcome".into()));
                let _ = tx.send(Some(res));
            }
        }
        Err(e) => {
            let msg = format!("coalesced decode join failed: {e}");
            for (_, tx) in senders {
                let _ = tx.send(Some(SharedOutcome::Vfs(msg.clone())));
            }
        }
    }
}

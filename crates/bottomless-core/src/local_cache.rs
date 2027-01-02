//! Content-addressed 256-bucket `Local Cache`, 64-shard read-only `Chunk` FD cache,
//! 8-shard hot RAM `Chunk` cache, and 4,096-stripe `open_chunk_refs` read guards (DESIGN.md §6).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior, params};
use uuid::Uuid;

use crate::bpack::PackId;
use crate::crypto::ChunkId;
use crate::db::{ensure_local_db, open_local_db};
use crate::metrics::VolumeMetrics;
use crate::space_manager::SpaceManager;
use crate::vfs::{InodeId, ReadBuf, VfsError};

/// Number of shards in [`ChunkFdCache`].
pub const FD_CACHE_SHARDS: usize = 64;

/// Hard upper bound on cached read-only `Chunk` file descriptors.
pub const MAX_CHUNK_FD_CACHE: usize = 4096;

/// Target soft `RLIMIT_NOFILE` floor requested at startup.
const TARGET_RLIMIT_NOFILE: u64 = 16_384;

/// `local_chunks.state` value for Clean (remotely packed) Chunks.
pub const LOCAL_CHUNK_STATE_CLEAN: i64 = 0;

/// `local_chunks.state` value for uncommitted `Dirty Chunks`.
pub const LOCAL_CHUNK_STATE_DIRTY: i64 = 1;

const _: () = assert!(LOCAL_CHUNK_STATE_CLEAN == 0);
const _: () = assert!(LOCAL_CHUNK_STATE_DIRTY == 1);

/// SQLite prepared statement cache capacity for `local.db`.
const LOCAL_DB_STMT_CACHE_CAPACITY: usize = 128;

/// Coalesced `last_access_ns` flush interval (`5s`, DESIGN.md §3.3).
pub const ACCESS_FLUSH_INTERVAL_NS: i64 = 5_000_000_000;

/// Coalesced `last_access_ns` touch-count threshold (`4,096` touches, DESIGN.md §3.3).
pub const ACCESS_FLUSH_TOUCH_THRESHOLD: usize = 4_096;

/// Directory/file locality hint recorded in `local.db` on `Chunk` seal for clustered `Pack`
/// assembly (`Packer` and `PackGc` repacking).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChunkLocalityHint {
    pub parent_inode: u64,
    pub inode: u64,
    pub logical_offset: u64,
}

/// Dirty timestamp and locality hint for a `Dirty Chunk` in `local.db`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DirtyChunkMeta {
    pub dirty_since_ns: i64,
    pub locality: ChunkLocalityHint,
}

/// Row from `local.db`'s `local_chunks` table for a Dirty Chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalDirtyChunk {
    pub chunk_id: ChunkId,
    pub disk_bytes: u64,
    pub dirty_since_ns: i64,
}

/// Candidate row returned by keyset-paginated LRU eviction scans (`idx_local_chunks_evict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvictionCandidate {
    pub chunk_id: ChunkId,
    pub disk_bytes: u64,
    pub last_access_ns: i64,
}

/// Result of a batched Clean `Chunk` eviction transaction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BatchEvictOutcome {
    pub chunks_evicted: usize,
    pub bytes_freed: u64,
    pub chunks_skipped: usize,
}

/// Result of [`LocalCache::sync_chunk_pin_states`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinSyncOutcome {
    pub pin_sync_gen: u64,
    /// Deduplicated `ChunkId`s from `newly_pinned` that were absent from `local_chunks`.
    pub newly_pinned_uncached: Vec<ChunkId>,
}

/// Summary of mount-time `LocalCache` reconciliation against `meta.db`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileStats {
    pub marked_clean: usize,
    pub marked_dirty: usize,
    pub orphans_removed: usize,
    pub missing_files_pruned: usize,
    pub pin_states_updated: usize,
}

/// Snapshot of the replication fields persisted in `local.db`'s `local_state` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalReplicationState {
    pub needs_full_snapshot: bool,
    pub active_snap_gen: u64,
    pub last_shipped_bwal_seq: u64,
    pub last_shipped_frame: u32,
    pub last_shipped_wal_salt1: u32,
    pub last_shipped_wal_salt2: u32,
    pub last_checkpoint_ts_ns: i64,
}

/// Immutable cached `PackId` references for a retained snapshot (`bwal_seq == 0`) or
/// incremental `.bwal` batch (`bwal_seq >= 1`) persisted in `local.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CachedSnapshotPackEntry {
    pub bwal_seq: u64,
    pub page_size: u32,
    pub first_frame: u32,
    pub last_frame: u32,
    pub wal_salt1: u32,
    pub wal_salt2: u32,
    pub pack_ids: Vec<PackId>,
}

/// Authoritative `meta.db` state for a `Chunk`, used during mount-time `LocalCache` reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaChunkState {
    pub is_packed: bool,
    pub is_pinned: bool,
}

/// Sync durability mode for batched `Dirty Chunk` writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkSyncMode {
    /// Background non-`fsync` seal: `F_BARRIERFSYNC` on macOS, `sync_data()` on Linux.
    Barrier,
    /// Explicit `fsync` / `flush` / crash recovery: full `sync_data()`.
    Full,
}

/// Raise the process soft `RLIMIT_NOFILE` limit (best-effort) and return the active soft limit.
pub fn raise_rlimit_nofile() -> u64 {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rlim` is a valid writable `libc::rlimit` struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) } != 0 {
        return 1024;
    }

    let current = rlim.rlim_cur;
    let target = if rlim.rlim_max == libc::RLIM_INFINITY {
        TARGET_RLIMIT_NOFILE.max(current)
    } else {
        rlim.rlim_max.min(TARGET_RLIMIT_NOFILE).max(current)
    };

    if target > current {
        let updated = libc::rlimit {
            rlim_cur: target,
            rlim_max: rlim.rlim_max,
        };
        // SAFETY: `updated` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const updated) } == 0 {
            return target;
        }
    }

    current
}

/// Number of shards in [`ChunkDataCache`] (`8` shards = `16 MiB`/shard at the `128 MiB` default
/// budget so max-size `1–2 MiB` `Chunk`s avoid birthday-paradox eviction).
pub const DATA_CACHE_SHARDS: usize = 8;

/// Default total RAM budget for the 8-shard in-memory hot `Chunk` data cache (`128 MiB`).
pub const DEFAULT_CHUNK_DATA_CACHE_BYTES: usize = 128 * 1024 * 1024;

/// Maximum individual `Chunk` size eligible for RAM caching (`2 MiB`).
const MAX_CACHED_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Per-batch byte cap above which [`LocalCache::write_dirty_chunks_batch`] bypasses RAM cache
/// admission so bulk streaming writes do not thrash hot read working sets (`4 MiB`).
pub const DIRTY_BATCH_RAM_CACHE_CAP_BYTES: usize = 4 * 1024 * 1024;

/// Number of cache-line-aligned stripes in `LocalCache::open_chunk_refs`.
const OPEN_CHUNK_REF_STRIPES: usize = 4096;

const _: () = assert!(DATA_CACHE_SHARDS.is_power_of_two());
const _: () = assert!(OPEN_CHUNK_REF_STRIPES.is_power_of_two());

struct DataShardInner {
    cache: LruCache<ChunkId, Bytes>,
    bytes_used: usize,
    evict_gen: u64,
}

/// 8-shard bounded in-memory LRU cache of immutable plaintext `Chunk` payloads (`Bytes`).
///
/// Always evicted strictly BEFORE unlinking the corresponding `Chunk` file on disk so
/// `bottomless evict` and LRU reclamation never serve stale RAM hits.
struct ChunkDataCache {
    shards: Box<[RwLock<DataShardInner>]>,
    per_shard_budget: usize,
    probe_counter: AtomicUsize,
    metrics: Arc<VolumeMetrics>,
}

impl ChunkDataCache {
    fn with_budget(total_bytes: usize, metrics: Arc<VolumeMetrics>) -> Self {
        let per_shard_budget = (total_bytes / DATA_CACHE_SHARDS).max(MAX_CACHED_CHUNK_BYTES);
        let shards = (0..DATA_CACHE_SHARDS)
            .map(|_| {
                RwLock::new(DataShardInner {
                    cache: LruCache::unbounded(),
                    bytes_used: 0,
                    evict_gen: 0,
                })
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            per_shard_budget,
            probe_counter: AtomicUsize::new(0),
            metrics,
        }
    }

    #[inline]
    fn shard_index(chunk_id: &ChunkId) -> usize {
        (chunk_id.as_bytes()[0] as usize) & (DATA_CACHE_SHARDS - 1)
    }

    #[inline]
    fn generation(&self, chunk_id: &ChunkId) -> u64 {
        self.shards[Self::shard_index(chunk_id)].read().evict_gen
    }

    #[inline]
    fn get(&self, chunk_id: &ChunkId) -> Option<Bytes> {
        let shard = &self.shards[Self::shard_index(chunk_id)];
        let tick = self.probe_counter.fetch_add(1, Ordering::Relaxed);
        let hit = if (tick & 15) == 0
            && let Some(mut guard) = shard.try_write()
        {
            guard.cache.get(chunk_id).cloned()
        } else {
            shard.read().cache.peek(chunk_id).cloned()
        };
        if hit.is_some() {
            self.metrics.record_ram_cache_hit();
        } else {
            self.metrics.record_ram_cache_miss();
        }
        hit
    }

    /// Peek an already-cached `Chunk` payload without promoting LRU recency, evicting entries,
    /// or mutating foreground RAM-cache hit/miss metrics (used by background `Pack` GC reads).
    #[inline]
    fn peek_without_promote(&self, chunk_id: &ChunkId) -> Option<Bytes> {
        let shard = &self.shards[Self::shard_index(chunk_id)];
        shard.read().cache.peek(chunk_id).cloned()
    }

    fn put_if_gen(&self, chunk_id: ChunkId, data: Bytes, expected_gen: Option<u64>) {
        self.put_inner(chunk_id, data.len(), expected_gen, true, || data);
    }

    /// Admit `data` only if the target shard has free budget, never evicting existing hot entries
    /// and avoiding `Bytes` allocation when the shard is full or already contains `chunk_id`.
    fn put_without_eviction(&self, chunk_id: ChunkId, data: &[u8]) {
        self.put_inner(chunk_id, data.len(), None, false, || {
            Bytes::copy_from_slice(data)
        });
    }

    fn put_inner(
        &self,
        chunk_id: ChunkId,
        len: usize,
        expected_gen: Option<u64>,
        evict_on_full: bool,
        make_bytes: impl FnOnce() -> Bytes,
    ) {
        if len == 0 || len > MAX_CACHED_CHUNK_BYTES || len > self.per_shard_budget {
            return;
        }
        let shard = &self.shards[Self::shard_index(&chunk_id)];
        let mut guard = shard.write();
        if let Some(exp) = expected_gen
            && guard.evict_gen != exp
        {
            return;
        }
        if guard.cache.contains(&chunk_id) {
            return;
        }
        if !evict_on_full && guard.bytes_used.saturating_add(len) > self.per_shard_budget {
            return;
        }
        while guard.bytes_used.saturating_add(len) > self.per_shard_budget {
            if let Some((_, evicted)) = guard.cache.pop_lru() {
                guard.bytes_used = guard.bytes_used.saturating_sub(evicted.len());
            } else {
                break;
            }
        }
        guard.bytes_used = guard.bytes_used.saturating_add(len);
        guard.cache.put(chunk_id, make_bytes());
    }

    #[inline]
    fn evict(&self, chunk_id: &ChunkId) {
        let shard = &self.shards[Self::shard_index(chunk_id)];
        let mut guard = shard.write();
        guard.evict_gen = guard.evict_gen.wrapping_add(1);
        if let Some(removed) = guard.cache.pop(chunk_id) {
            guard.bytes_used = guard.bytes_used.saturating_sub(removed.len());
        }
    }

    fn trim(&self, aggressive: bool) {
        for shard in &self.shards {
            let mut guard = shard.write();
            if aggressive {
                guard.cache.clear();
                guard.bytes_used = 0;
            } else {
                let to_evict = guard.cache.len() / 2;
                for _ in 0..to_evict {
                    if let Some((_, evicted)) = guard.cache.pop_lru() {
                        guard.bytes_used = guard.bytes_used.saturating_sub(evicted.len());
                    } else {
                        break;
                    }
                }
            }
        }
    }
}

struct FdShardInner {
    cache: LruCache<ChunkId, Arc<File>>,
    /// Monotonic eviction generation incremented on every `evict()` so a concurrent
    /// `get_or_open()` that opened a file before `evict()` + `unlink()` never inserts a
    /// stale unlinked FD back into the cache.
    evict_gen: u64,
}

type FdShard = RwLock<FdShardInner>;

/// 64-shard read-only file descriptor LRU cache for content-addressed `Chunk` files.
pub struct ChunkFdCache {
    shards: Box<[FdShard]>,
    total_capacity: usize,
    probe_counter: AtomicUsize,
}

impl std::fmt::Debug for ChunkFdCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkFdCache")
            .field("shards", &FD_CACHE_SHARDS)
            .field("total_capacity", &self.total_capacity)
            .finish_non_exhaustive()
    }
}

impl ChunkFdCache {
    /// Construct a 64-shard FD cache capped at `total_capacity` (at least 1 slot per shard).
    pub fn with_capacity(total_capacity: usize) -> Self {
        let per_shard = (total_capacity / FD_CACHE_SHARDS).max(1);
        let cap = NonZeroUsize::new(per_shard).expect("per_shard >= 1");
        let shards = (0..FD_CACHE_SHARDS)
            .map(|_| {
                RwLock::new(FdShardInner {
                    cache: LruCache::new(cap),
                    evict_gen: 0,
                })
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            total_capacity: per_shard * FD_CACHE_SHARDS,
            probe_counter: AtomicUsize::new(0),
        }
    }

    pub const fn capacity(&self) -> usize {
        self.total_capacity
    }

    #[inline]
    fn shard_index(chunk_id: &ChunkId) -> usize {
        (chunk_id.as_bytes()[0] as usize) & (FD_CACHE_SHARDS - 1)
    }

    /// Returns `true` if `chunk_id` currently has an open FD cached.
    pub fn contains(&self, chunk_id: &ChunkId) -> bool {
        let shard = &self.shards[Self::shard_index(chunk_id)];
        shard.read().cache.contains(chunk_id)
    }

    /// Return a cached read-only `File` handle for `chunk_id`, invoking `make_path` and opening
    /// the file only on cache miss (zero path allocation on FD cache hit).
    pub fn get_or_open_with<F>(&self, chunk_id: &ChunkId, make_path: F) -> io::Result<Arc<File>>
    where
        F: FnOnce() -> PathBuf,
    {
        let shard = &self.shards[Self::shard_index(chunk_id)];
        let tick = self.probe_counter.fetch_add(1, Ordering::Relaxed);
        let seen_gen = if (tick & 15) == 0
            && let Some(mut guard) = shard.try_write()
        {
            if let Some(file) = guard.cache.get(chunk_id) {
                return Ok(file.clone());
            }
            guard.evict_gen
        } else {
            let guard = shard.read();
            if let Some(file) = guard.cache.peek(chunk_id) {
                return Ok(file.clone());
            }
            guard.evict_gen
        };

        let path = make_path();
        let opened = Arc::new(File::open(&path)?);
        let mut guard = shard.write();
        if let Some(existing) = guard.cache.get(chunk_id) {
            return Ok(existing.clone());
        }
        // Only insert into the FD cache if no eviction occurred on this shard while we were
        // opening the file (prevents re-inserting an unlinked FD after `evict()` + `unlink()`).
        if guard.evict_gen == seen_gen {
            guard.cache.put(*chunk_id, opened.clone());
        }
        Ok(opened)
    }

    /// Return a cached read-only `File` handle for `chunk_id`, opening `path` on cache miss.
    pub fn get_or_open(&self, chunk_id: &ChunkId, path: &Path) -> io::Result<Arc<File>> {
        self.get_or_open_with(chunk_id, || path.to_path_buf())
    }

    /// Clear all idle cached file descriptors across every shard (used under critical memory pressure).
    pub fn clear_idle(&self) {
        for shard in &self.shards {
            let mut guard = shard.write();
            guard.cache.clear();
        }
    }

    /// Perform a positional `pread` on a cached `Chunk` file, computing the path lazily on miss.
    pub fn read_at_with<F>(
        &self,
        chunk_id: &ChunkId,
        make_path: F,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<usize>
    where
        F: FnOnce() -> PathBuf,
    {
        let file = self.get_or_open_with(chunk_id, make_path)?;
        file.read_at(buf, offset)
    }

    /// Perform a positional `pread` on a cached `Chunk` file.
    pub fn read_at(
        &self,
        chunk_id: &ChunkId,
        path: &Path,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        let file = self.get_or_open(chunk_id, path)?;
        file.read_at(buf, offset)
    }

    /// Evict and drop any cached `File` handle for `chunk_id`.
    ///
    /// Callers MUST invoke this **before** unlinking the underlying `Chunk` file so APFS/ext4
    /// frees disk blocks immediately and future Windows `FILE_SHARE_DELETE` stays clean.
    pub fn evict(&self, chunk_id: &ChunkId) {
        let shard = &self.shards[Self::shard_index(chunk_id)];
        let mut guard = shard.write();
        guard.evict_gen = guard.evict_gen.wrapping_add(1);
        let _ = guard.cache.pop(chunk_id);
    }
}

/// Single cache-line-aligned stripe in `LocalCache::open_chunk_refs`.
///
/// Readers take `gate.read()` (shared, never serializing reader-vs-reader) while incrementing
/// `active`, and decrement `active` lock-free on guard drop. Eviction and deletion take
/// `gate.write()` exclusively across `active == 0` checks, `data_cache.evict`, `fd_cache.evict`,
/// and `unlink(2)` (`ADR-0008`).
#[repr(align(64))]
struct ChunkRefStripe {
    gate: RwLock<()>,
    active: AtomicUsize,
}

impl ChunkRefStripe {
    fn new() -> Self {
        Self {
            gate: RwLock::new(()),
            active: AtomicUsize::new(0),
        }
    }
}

/// Narrow RAII guard marking a single `ChunkId`'s stripe as actively being read (`pread` in progress).
///
/// Spans active `pread`/seal read calls (never whole open FUSE `fh`s); active `StagedFile`
/// entries also hold [`OwnedChunkReadGuard`]s on cached base `Chunk`s until sealed, truncated
/// past them, or unlinked. The LRU `Evictor` skips any `ChunkId` whose stripe is currently held in
/// `open_chunk_refs`.
pub struct ChunkReadGuard<'a> {
    stripe: &'a ChunkRefStripe,
}

impl Drop for ChunkReadGuard<'_> {
    fn drop(&mut self) {
        let prev = self.stripe.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "open_chunk_refs stripe underflow");
    }
}

/// Owned RAII guard marking a single `ChunkId`'s stripe as actively referenced in `open_chunk_refs`
/// (e.g., protecting a staged file's base `Chunk`s from routine eviction while staged).
pub struct OwnedChunkReadGuard {
    local_cache: Arc<LocalCache>,
    chunk_id: ChunkId,
}

impl OwnedChunkReadGuard {
    /// Return the guarded [`ChunkId`].
    pub const fn chunk_id(&self) -> ChunkId {
        self.chunk_id
    }
}

impl std::fmt::Debug for OwnedChunkReadGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedChunkReadGuard")
            .field("chunk_id", &self.chunk_id)
            .finish()
    }
}

impl Drop for OwnedChunkReadGuard {
    fn drop(&mut self) {
        let stripe =
            &self.local_cache.open_chunk_refs[LocalCache::ref_stripe_index(&self.chunk_id)];
        let prev = stripe.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "open_chunk_refs stripe underflow");
    }
}

/// RAII guard pinning a batch of [`ChunkId`]s as in-flight during sealing so a concurrent
/// `unlink`/`rename` cleanup cannot delete a deduplicated `Chunk` file between writing it
/// to `Local Cache` and incrementing its refcount in `meta.db`.
pub struct InFlightChunkGuard {
    in_flight: Arc<Mutex<HashMap<ChunkId, usize>>>,
    chunk_ids: Vec<ChunkId>,
    released: bool,
}

impl InFlightChunkGuard {
    fn release_locked(map: &mut HashMap<ChunkId, usize>, chunk_ids: &[ChunkId]) {
        for cid in chunk_ids {
            if let Some(count) = map.get_mut(cid) {
                *count -= 1;
                if *count == 0 {
                    map.remove(cid);
                }
            }
        }
    }
}

impl Drop for InFlightChunkGuard {
    fn drop(&mut self) {
        if !self.released {
            let mut map = self.in_flight.lock();
            Self::release_locked(&mut map, &self.chunk_ids);
            self.released = true;
        }
    }
}

/// Atomically rename `src` to `dst` only if `dst` does not already exist, avoiding a racy
/// pre-rename `stat(2)` syscall.
///
/// Returns `Ok(true)` if `src` was renamed to `dst`, or `Ok(false)` if `dst` already existed
/// (`EEXIST`).
fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<bool> {
    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let dst_c = CString::new(dst.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    #[cfg(target_os = "macos")]
    {
        // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings.
        let rc = unsafe {
            libc::renameatx_np(
                libc::AT_FDCWD,
                src_c.as_ptr(),
                libc::AT_FDCWD,
                dst_c.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => return Ok(false),
            Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) | Some(libc::EINVAL) => {}
            _ => return Err(err),
        }
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings; variadic `syscall`
        // integer arguments are explicitly widened to C ABI widths.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD as libc::c_long,
                src_c.as_ptr(),
                libc::AT_FDCWD as libc::c_long,
                dst_c.as_ptr(),
                libc::RENAME_NOREPLACE as libc::c_ulong,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => return Ok(false),
            Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {}
            _ => return Err(err),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (src_c, dst_c);

    if dst.exists() {
        return Ok(false);
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(true),
        Err(_) if dst.exists() => Ok(false),
        Err(e) => Err(e),
    }
}

/// RAII guard that removes a temp file in `tmp/` on drop unless published via `rename_noreplace()`.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// Atomically publish this temp file to `dst` if `dst` does not already exist.
    ///
    /// Returns `Ok(true)` if this guard renamed the file into place (disarming itself), or
    /// `Ok(false)` if `dst` already existed (unlinking the staged temp file immediately and
    /// keeping the existing immutable `Chunk`).
    fn publish_if_absent(&mut self, dst: &Path) -> Result<bool, VfsError> {
        let Some(tmp_path) = self.path.as_deref() else {
            return Ok(false);
        };
        match rename_noreplace(tmp_path, dst) {
            Ok(true) => {
                self.path = None;
                Ok(true)
            }
            Ok(false) => {
                if let Some(path) = self.path.take() {
                    let _ = fs::remove_file(path);
                }
                Ok(false)
            }
            Err(e) => Err(VfsError::Io(format!("rename clean chunk failed: {e}"))),
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

struct StagedCleanChunk {
    chunk_id: ChunkId,
    data: Bytes,
    dst_path: PathBuf,
    tmp: Option<TempFileGuard>,
}

/// A batch of Clean `Chunk`s staged once into `tmp/` under RAII [`TempFileGuard`]s and
/// [`InFlightChunkGuard`], reusable across `pin_sync_gen` retry attempts without rewriting
/// disk bytes.
///
/// Dropping an uncommitted or partially committed batch automatically unlinks all unconsumed
/// temp files and releases its in-flight write guards.
pub struct StagedCleanBatch {
    items: Vec<StagedCleanChunk>,
    in_flight_guard: Option<InFlightChunkGuard>,
}

impl std::fmt::Debug for StagedCleanBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedCleanBatch")
            .field("len", &self.items.len())
            .finish_non_exhaustive()
    }
}

/// Row from `local.db`'s `active_write_files` table.
#[derive(Debug, Clone)]
pub struct ActiveWriteFile {
    pub inode: InodeId,
    pub rel_path: String,
    pub dirty_since_ns: i64,
    pub stage_meta: Option<String>,
}

/// Bounded local content-addressed `Chunk` store (`chunks/<ab>/<hex>`, `tmp/`, `work/`, `local.db`).
pub struct LocalCache {
    data_dir: PathBuf,
    chunks_dir: PathBuf,
    tmp_dir: PathBuf,
    work_dir: PathBuf,
    fd_cache: ChunkFdCache,
    /// 8-shard bounded in-memory LRU cache of immutable plaintext `Chunk` payloads.
    data_cache: ChunkDataCache,
    /// 256-entry bitmap avoiding repeated `stat()` syscalls for `chunks/<ab>` bucket dirs.
    bucket_created: Box<[AtomicBool; 256]>,
    /// 4,096-stripe active-read refcounts spanning ONLY active `pread`/read calls (DESIGN.md §6).
    open_chunk_refs: Box<[ChunkRefStripe]>,
    /// Hot `PRAGMA synchronous = NORMAL` SQLite connection for rebuildable `local_chunks` and
    /// `active_write_files` tables.
    local_db: Mutex<Connection>,
    /// Dedicated `PRAGMA synchronous = FULL` SQLite connection for crash-durable `local_state`
    /// mutations (replication cursor, `needs_full_snapshot`, `lease_fenced`, `lease_verified_at_ns`),
    /// completely decoupled from `local_db`'s mutex.
    local_state_db: Mutex<Connection>,
    in_flight_writes: Arc<Mutex<HashMap<ChunkId, usize>>>,
    /// 64-shard coalesced read-path `last_access_ns` map flushed asynchronously every `5s` or
    /// `4,096` touches and synchronously before LRU candidate queries (never inline on `pread`).
    access_touches: Box<[Mutex<HashMap<ChunkId, i64>>]>,
    access_touch_count: AtomicUsize,
    last_access_flush_ns: AtomicI64,
    space_manager: RwLock<Option<Arc<SpaceManager>>>,
    tmp_seq: AtomicU64,
    /// Set when a `MetaStore` post-commit `local.db` sync hook fails after retries; while set,
    /// `Evictor` refuses to evict Clean Chunks until `reconcile_with_meta` repairs state.
    desynced: AtomicBool,
}

impl std::fmt::Debug for LocalCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCache")
            .field("data_dir", &self.data_dir)
            .field("fd_cache_capacity", &self.fd_cache.capacity())
            .finish_non_exhaustive()
    }
}

impl LocalCache {
    /// Open or initialize the local cache layout under `data_dir`, raise `RLIMIT_NOFILE`,
    /// sweep abandoned `tmp/` files, and open `local.db`.
    pub fn open(data_dir: &Path, now_ns: i64) -> Result<Self, VfsError> {
        Self::open_with_metrics(data_dir, now_ns, Arc::new(VolumeMetrics::new()))
    }

    /// Open or initialize the local cache layout under `data_dir`, attaching a shared
    /// [`VolumeMetrics`] handle for RAM cache hit/miss accounting.
    pub fn open_with_metrics(
        data_dir: &Path,
        now_ns: i64,
        metrics: Arc<VolumeMetrics>,
    ) -> Result<Self, VfsError> {
        let chunks_dir = data_dir.join("chunks");
        let tmp_dir = data_dir.join("tmp");
        let work_dir = data_dir.join("work");

        for dir in [&chunks_dir, &tmp_dir, &work_dir] {
            fs::create_dir_all(dir)
                .map_err(|e| VfsError::Io(format!("create_dir_all({}): {e}", dir.display())))?;
        }

        // Sweep any incomplete temp files left by a prior crash.
        sweep_dir_entries(&tmp_dir)?;

        let soft_nofile = raise_rlimit_nofile();
        let fd_cap = ((soft_nofile / 4) as usize).clamp(FD_CACHE_SHARDS, MAX_CHUNK_FD_CACHE);
        let fd_cache = ChunkFdCache::with_capacity(fd_cap);

        let local_db_path = data_dir.join("local.db");
        let local_db = ensure_local_db(&local_db_path, now_ns)
            .map_err(|e| VfsError::Io(format!("open local.db failed: {e}")))?;
        local_db.set_prepared_statement_cache_capacity(LOCAL_DB_STMT_CACHE_CAPACITY);
        // Cache index tables (`local_chunks`, `active_write_files`) are reconciled from disk and
        // `meta.db` on mount, so run them under `PRAGMA synchronous = NORMAL` while crash-durable
        // `local_state` mutations commit on the isolated `PRAGMA synchronous = FULL` connection.
        local_db
            .execute_batch("PRAGMA synchronous = NORMAL;")
            .map_err(|e| VfsError::Io(format!("configure local.db sync mode failed: {e}")))?;

        let local_state_db = open_local_db(&local_db_path)
            .map_err(|e| VfsError::Io(format!("open local_state_db failed: {e}")))?;

        let open_chunk_refs = (0..OPEN_CHUNK_REF_STRIPES)
            .map(|_| ChunkRefStripe::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let access_touches = (0..FD_CACHE_SHARDS)
            .map(|_| Mutex::new(HashMap::new()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let bucket_created: Box<[AtomicBool; 256]> = (0..256)
            .map(|_| AtomicBool::new(false))
            .collect::<Vec<_>>()
            .into_boxed_slice()
            .try_into()
            .expect("256 entries");

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            chunks_dir,
            tmp_dir,
            work_dir,
            fd_cache,
            data_cache: ChunkDataCache::with_budget(DEFAULT_CHUNK_DATA_CACHE_BYTES, metrics),
            bucket_created,
            open_chunk_refs,
            local_db: Mutex::new(local_db),
            local_state_db: Mutex::new(local_state_db),
            in_flight_writes: Arc::new(Mutex::new(HashMap::new())),
            access_touches,
            access_touch_count: AtomicUsize::new(0),
            last_access_flush_ns: AtomicI64::new(now_ns),
            space_manager: RwLock::new(None),
            tmp_seq: AtomicU64::new(1),
            desynced: AtomicBool::new(false),
        })
    }

    /// Mark `local.db` as potentially out of sync with `meta.db` after a post-commit hook
    /// failure. While set, `Evictor` refuses to evict Clean Chunks until `reconcile_with_meta`
    /// succeeds and repairs both `local_chunks` and `SpaceManager`.
    pub fn mark_desynced(&self) {
        self.desynced.store(true, Ordering::Release);
    }

    /// Returns `true` if a `MetaStore` post-commit sync hook failed and `reconcile_with_meta`
    /// has not yet repaired `local.db`.
    pub fn is_desynced(&self) -> bool {
        self.desynced.load(Ordering::Acquire)
    }

    /// Attach a [`SpaceManager`] so chunk writes, clean/dirty transitions, pin updates, and
    /// evictions keep lock-free byte counters synchronized automatically.
    pub fn attach_space_manager(&self, space_manager: Arc<SpaceManager>) {
        *self.space_manager.write() = Some(space_manager);
    }

    pub fn space_manager(&self) -> Option<Arc<SpaceManager>> {
        self.space_manager.read().clone()
    }

    #[inline]
    fn ref_stripe_index(chunk_id: &ChunkId) -> usize {
        let bytes = chunk_id.as_bytes();
        (u16::from_le_bytes([bytes[0], bytes[1]]) as usize) & (OPEN_CHUNK_REF_STRIPES - 1)
    }

    #[inline]
    fn access_shard_index(chunk_id: &ChunkId) -> usize {
        (chunk_id.as_bytes()[0] as usize) & (FD_CACHE_SHARDS - 1)
    }

    /// Acquire a narrow active-read guard on `chunk_id` preventing concurrent eviction during `pread`.
    pub fn acquire_chunk_read_guard(&self, chunk_id: ChunkId) -> ChunkReadGuard<'_> {
        let stripe = &self.open_chunk_refs[Self::ref_stripe_index(&chunk_id)];
        {
            let _gate = stripe.gate.read();
            stripe.active.fetch_add(1, Ordering::AcqRel);
        }
        ChunkReadGuard { stripe }
    }

    /// Acquire an owned active-read guard on `chunk_id` preventing routine eviction until dropped.
    pub fn acquire_owned_chunk_read_guard(
        self: &Arc<Self>,
        chunk_id: ChunkId,
    ) -> OwnedChunkReadGuard {
        let stripe = &self.open_chunk_refs[Self::ref_stripe_index(&chunk_id)];
        {
            let _gate = stripe.gate.read();
            stripe.active.fetch_add(1, Ordering::AcqRel);
        }
        OwnedChunkReadGuard {
            local_cache: Arc::clone(self),
            chunk_id,
        }
    }

    /// Returns `true` if `chunk_id`'s stripe currently has an active read guard in `open_chunk_refs`.
    pub fn is_chunk_open_for_read(&self, chunk_id: &ChunkId) -> bool {
        let stripe = &self.open_chunk_refs[Self::ref_stripe_index(chunk_id)];
        stripe.active.load(Ordering::Acquire) > 0
    }

    /// Pin `chunk_ids` as in-flight until the returned [`InFlightChunkGuard`] is dropped.
    pub fn acquire_in_flight_chunks(&self, chunk_ids: &[ChunkId]) -> InFlightChunkGuard {
        let mut unique = Vec::with_capacity(chunk_ids.len());
        let mut seen = HashSet::with_capacity(chunk_ids.len());
        let mut map = self.in_flight_writes.lock();
        for &cid in chunk_ids {
            if seen.insert(cid) {
                *map.entry(cid).or_insert(0) += 1;
                unique.push(cid);
            }
        }
        InFlightChunkGuard {
            in_flight: self.in_flight_writes.clone(),
            chunk_ids: unique,
            released: false,
        }
    }

    /// Atomically release `guard`, filter `candidates` with `filter_unreferenced` for chunks
    /// with no remaining in-flight writers, and delete any unreferenced chunks while holding
    /// `in_flight_writes.lock()`, eliminating any TOCTOU window with concurrent seals.
    pub fn release_guard_and_delete_unreferenced<F>(
        &self,
        mut guard: InFlightChunkGuard,
        candidates: &[ChunkId],
        filter_unreferenced: F,
    ) -> Result<(), VfsError>
    where
        F: FnOnce(&[ChunkId]) -> Result<Vec<ChunkId>, VfsError>,
    {
        let mut in_flight = self.in_flight_writes.lock();
        if !guard.released {
            InFlightChunkGuard::release_locked(&mut in_flight, &guard.chunk_ids);
            guard.released = true;
        }
        let not_in_flight: Vec<ChunkId> = candidates
            .iter()
            .copied()
            .filter(|cid| !in_flight.contains_key(cid))
            .collect();
        if not_in_flight.is_empty() {
            return Ok(());
        }
        let unreferenced = filter_unreferenced(&not_in_flight)?;
        self.delete_chunks_locked(&in_flight, &unreferenced)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    pub fn fd_cache(&self) -> &ChunkFdCache {
        &self.fd_cache
    }

    /// Trim rebuildable RAM caches (`ChunkDataCache` and, when `aggressive`, idle `ChunkFdCache`
    /// descriptors) in response to host memory pressure.
    pub fn trim_memory(&self, aggressive: bool) {
        self.data_cache.trim(aggressive);
        if aggressive {
            self.fd_cache.clear_idle();
        }
    }

    /// Relative path stored in `active_write_files.rel_path` (`work/<inode>.dat`).
    pub fn work_rel_path(inode: InodeId) -> String {
        format!("work/{}.dat", inode.0)
    }

    /// Absolute path to an inode's working file (`<data_dir>/work/<inode>.dat`).
    pub fn work_file_path(&self, inode: InodeId) -> PathBuf {
        self.work_dir.join(format!("{}.dat", inode.0))
    }

    /// Absolute 256-bucket path for a content-addressed `Chunk` (`chunks/<ab>/<chunk_id_hex>`).
    pub fn chunk_path(&self, chunk_id: &ChunkId) -> PathBuf {
        let hex_id = chunk_id.to_hex();
        self.chunks_dir.join(&hex_id[..2]).join(&hex_id)
    }

    #[inline]
    fn ensure_bucket_dir(&self, bucket: u8, bucket_dir: &Path) -> Result<(), VfsError> {
        if self.bucket_created[bucket as usize].load(Ordering::Relaxed) {
            return Ok(());
        }
        fs::create_dir_all(bucket_dir).map_err(|e| {
            VfsError::Io(format!(
                "failed to create chunk bucket {}: {e}",
                bucket_dir.display()
            ))
        })?;
        self.bucket_created[bucket as usize].store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Execute a crash-durable `local_state` mutation on the isolated `PRAGMA synchronous = FULL`
    /// connection (`local_state_db`) using an `IMMEDIATE` transaction with busy-retry, decoupled
    /// from the hot `local_db` mutex (`PRAGMA synchronous = NORMAL`).
    fn with_local_state_write<T>(
        &self,
        context: &str,
        f: impl FnMut(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, VfsError> {
        let mut conn = self.local_state_db.lock();
        run_immediate_tx_with_retry(&mut conn, context, f)
    }

    /// Return a zero-copy cloned [`Bytes`] handle if `chunk_id`'s immutable plaintext is hot in RAM.
    #[inline]
    pub fn get_cached_chunk_bytes(&self, chunk_id: &ChunkId) -> Option<Bytes> {
        self.data_cache.get(chunk_id)
    }

    /// Backwards-compatible alias for [`Self::get_cached_chunk_bytes`].
    #[inline]
    pub fn get_cached_chunk_arc(&self, chunk_id: &ChunkId) -> Option<Bytes> {
        self.get_cached_chunk_bytes(chunk_id)
    }

    /// Returns `true` if `chunk_id`'s immutable plaintext is currently resident in the hot RAM
    /// cache, without promoting LRU recency or mutating foreground RAM-cache metrics.
    #[inline]
    pub(crate) fn has_chunk_in_ram(&self, chunk_id: &ChunkId) -> bool {
        self.data_cache.peek_without_promote(chunk_id).is_some()
    }

    /// Write a batch of `Dirty Chunks` atomically as immutable `0400` files into the 256-bucket
    /// `Local Cache`, skipping chunks that already exist on disk (local deduplication), issuing
    /// batched syncs, and recording rows in `local.db`'s `local_chunks`.
    ///
    /// Returns the number of newly written chunk files.
    pub fn write_dirty_chunks_batch(
        &self,
        chunks: &[(ChunkId, &[u8])],
        sync_mode: ChunkSyncMode,
        now_ns: i64,
    ) -> Result<usize, VfsError> {
        if chunks.is_empty() {
            return Ok(0);
        }
        let with_modes_and_hints: Vec<(ChunkId, &[u8], ChunkSyncMode, ChunkLocalityHint)> = chunks
            .iter()
            .map(|&(cid, data)| (cid, data, sync_mode, ChunkLocalityHint::default()))
            .collect();
        self.write_dirty_chunks_batch_with_modes_and_hints(&with_modes_and_hints, now_ns)
    }

    /// Write a batch of `Dirty Chunks` with per-chunk [`ChunkSyncMode`] durability (upgrading any
    /// deduplicated `ChunkId` to [`ChunkSyncMode::Full`] if any caller in the batch requested it).
    ///
    /// Opens temp files directly with mode `0400` to avoid a separate `fchmod(2)` syscall and only
    /// syncs bucket directories touched by [`ChunkSyncMode::Full`] chunks.
    pub fn write_dirty_chunks_batch_with_modes(
        &self,
        chunks: &[(ChunkId, &[u8], ChunkSyncMode)],
        now_ns: i64,
    ) -> Result<usize, VfsError> {
        if chunks.is_empty() {
            return Ok(0);
        }
        let with_hints: Vec<(ChunkId, &[u8], ChunkSyncMode, ChunkLocalityHint)> = chunks
            .iter()
            .map(|&(cid, data, mode)| (cid, data, mode, ChunkLocalityHint::default()))
            .collect();
        self.write_dirty_chunks_batch_with_modes_and_hints(&with_hints, now_ns)
    }

    /// Like [`Self::write_dirty_chunks_batch`], also recording `(parent_inode, inode,
    /// logical_offset)` locality hints in `local.db` on `Chunk` seal so `Packer` can cluster
    /// directory siblings and file offsets contiguously.
    pub fn write_dirty_chunks_batch_with_hints(
        &self,
        chunks: &[(ChunkId, &[u8], ChunkLocalityHint)],
        sync_mode: ChunkSyncMode,
        now_ns: i64,
    ) -> Result<usize, VfsError> {
        if chunks.is_empty() {
            return Ok(0);
        }
        let with_modes: Vec<(ChunkId, &[u8], ChunkSyncMode, ChunkLocalityHint)> = chunks
            .iter()
            .map(|&(cid, data, hint)| (cid, data, sync_mode, hint))
            .collect();
        self.write_dirty_chunks_batch_with_modes_and_hints(&with_modes, now_ns)
    }

    /// Write a batch of `Dirty Chunks` with both per-chunk [`ChunkSyncMode`] durability and
    /// `(parent_inode, inode, logical_offset)` locality hints in `local.db`.
    pub fn write_dirty_chunks_batch_with_modes_and_hints(
        &self,
        chunks: &[(ChunkId, &[u8], ChunkSyncMode, ChunkLocalityHint)],
        now_ns: i64,
    ) -> Result<usize, VfsError> {
        if chunks.is_empty() {
            return Ok(0);
        }

        let mut idx_by_cid: HashMap<ChunkId, usize> = HashMap::with_capacity(chunks.len());
        let mut unique_chunks: Vec<(ChunkId, &[u8], ChunkSyncMode, ChunkLocalityHint)> =
            Vec::with_capacity(chunks.len());
        for &(chunk_id, data, mode, hint) in chunks {
            if let Some(&idx) = idx_by_cid.get(&chunk_id) {
                if mode == ChunkSyncMode::Full {
                    unique_chunks[idx].2 = ChunkSyncMode::Full;
                }
                if unique_chunks[idx].3.inode == 0 && hint.inode != 0 {
                    unique_chunks[idx].3 = hint;
                }
            } else {
                idx_by_cid.insert(chunk_id, unique_chunks.len());
                unique_chunks.push((chunk_id, data, mode, hint));
            }
        }

        let unique_ids: Vec<ChunkId> = unique_chunks.iter().map(|(cid, _, _, _)| *cid).collect();
        let _in_flight_guard = self.acquire_in_flight_chunks(&unique_ids);

        let pid = std::process::id();
        let write_one = |chunk_id: ChunkId,
                         data: &[u8],
                         chunk_sync_mode: ChunkSyncMode,
                         hint: ChunkLocalityHint|
         -> Result<
            (ChunkId, u64, ChunkLocalityHint, bool, Option<PathBuf>),
            VfsError,
        > {
            let dst_path = self.chunk_path(&chunk_id);
            if dst_path.exists() {
                // Content-addressed local deduplication: immutable file already on disk.
                return Ok((chunk_id, data.len() as u64, hint, false, None));
            }

            let bucket = chunk_id.as_bytes()[0];
            let bucket_dir = dst_path.parent().expect("chunk_path has bucket parent");
            self.ensure_bucket_dir(bucket, bucket_dir)?;

            let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self
                .tmp_dir
                .join(format!("{}-{pid}-{seq}.tmp", chunk_id.to_hex()));

            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&tmp_path)
                .map_err(|e| VfsError::Io(format!("create temp chunk file failed: {e}")))?;

            if let Err(e) = file.write_all(data) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(VfsError::Io(format!("write temp chunk file failed: {e}")));
            }

            if let Err(e) = sync_chunk_file(&file, chunk_sync_mode) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(VfsError::Io(format!("sync chunk file failed: {e}")));
            }
            drop(file);

            match fs::rename(&tmp_path, &dst_path) {
                Ok(()) => {}
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    if !dst_path.exists() {
                        return Err(VfsError::Io(format!("rename chunk file failed: {e}")));
                    }
                }
            }

            let bucket_out = if chunk_sync_mode == ChunkSyncMode::Full {
                Some(bucket_dir.to_path_buf())
            } else {
                None
            };
            Ok((chunk_id, data.len() as u64, hint, true, bucket_out))
        };

        let pool = crate::codec_pool::codec_pool();
        let worker_count = pool.worker_count().min(unique_chunks.len());

        type DirtyWriteOutcome = (ChunkId, u64, ChunkLocalityHint, bool, Option<PathBuf>);
        let outcomes: Vec<DirtyWriteOutcome> = if worker_count >= 2 && unique_chunks.len() >= 8 {
            pool.par_try_map(&unique_chunks, |&(cid, data, mode, hint)| {
                write_one(cid, data, mode, hint)
            })?
        } else {
            let mut flat = Vec::with_capacity(unique_chunks.len());
            for &(cid, data, mode, hint) in &unique_chunks {
                flat.push(write_one(cid, data, mode, hint)?);
            }
            flat
        };

        let mut written = 0usize;
        let mut touched_buckets: HashSet<PathBuf> = HashSet::new();
        let mut db_records: Vec<(ChunkId, u64, ChunkLocalityHint)> =
            Vec::with_capacity(outcomes.len());
        for (cid, len, hint, did_write, bucket_opt) in outcomes {
            if did_write {
                written += 1;
            }
            if let Some(bucket) = bucket_opt {
                touched_buckets.insert(bucket);
            }
            db_records.push((cid, len, hint));
        }

        // Sync touched bucket directories for full-durability chunks (parallelized when many).
        if !touched_buckets.is_empty() {
            let sync_bucket_dir = |bucket: &Path| {
                if let Ok(dir_file) = File::open(bucket) {
                    #[cfg(target_os = "macos")]
                    let _ = dir_file.sync_data();
                    #[cfg(not(target_os = "macos"))]
                    let _ = dir_file.sync_all();
                }
            };
            let buckets: Vec<PathBuf> = touched_buckets.into_iter().collect();
            if buckets.len() >= 4 && pool.worker_count() >= 2 {
                pool.par_for_each(&buckets, |bucket| sync_bucket_dir(bucket));
            } else {
                for bucket in buckets {
                    sync_bucket_dir(&bucket);
                }
            }
        }

        // Record local_chunks rows in a single local.db transaction, updating SpaceManager
        // while still holding `local_db.lock()` so counter mutations strictly match commit order.
        if !db_records.is_empty() {
            let sm = self.space_manager();
            let mut conn = self.local_db.lock();
            let newly_inserted_dirty_bytes =
                run_immediate_tx_with_retry(&mut conn, "write_dirty_chunks_batch", |tx| {
                    let mut inserted_bytes: u64 = 0;
                    let mut stmt = tx.prepare_cached(
                        "INSERT OR IGNORE INTO local_chunks
                         (chunk_id, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns,
                          hint_parent_inode, hint_inode, hint_logical_offset)
                         VALUES (?1, ?2, ?3, 0, ?4, ?4, ?5, ?6, ?7)",
                    )?;
                    let mut backfill_hint = tx.prepare_cached(
                        "UPDATE local_chunks
                         SET hint_parent_inode = ?1, hint_inode = ?2, hint_logical_offset = ?3
                         WHERE chunk_id = ?4 AND hint_inode = 0",
                    )?;
                    for (chunk_id, disk_bytes, hint) in &db_records {
                        let changed = stmt.execute(params![
                            chunk_id.as_bytes().as_slice(),
                            *disk_bytes as i64,
                            LOCAL_CHUNK_STATE_DIRTY,
                            now_ns,
                            hint.parent_inode as i64,
                            hint.inode as i64,
                            hint.logical_offset as i64,
                        ])?;
                        if changed > 0 {
                            inserted_bytes = inserted_bytes.saturating_add(*disk_bytes);
                        } else if hint.inode != 0 {
                            let _ = backfill_hint.execute(params![
                                hint.parent_inode as i64,
                                hint.inode as i64,
                                hint.logical_offset as i64,
                                chunk_id.as_bytes().as_slice(),
                            ])?;
                        }
                    }
                    Ok(inserted_bytes)
                })?;
            if newly_inserted_dirty_bytes > 0
                && let Some(sm) = sm
            {
                sm.add_dirty(newly_inserted_dirty_bytes);
            }
        }

        // Populate the hot RAM cache strictly AFTER `local.db` commits while `_in_flight_guard`
        // prevents concurrent eviction/deletion. Bypass bulk streaming batches and never evict
        // existing hot read entries when admitting small dirty batches.
        let total_batch_bytes: usize = unique_chunks.iter().map(|(_, data, _, _)| data.len()).sum();
        if total_batch_bytes <= DIRTY_BATCH_RAM_CACHE_CAP_BYTES {
            for &(cid, data, _, _) in &unique_chunks {
                self.data_cache.put_without_eviction(cid, data);
            }
        }

        Ok(written)
    }

    /// Write a Clean (remotely backed, hydrated) `Chunk` atomically as an immutable `0400` file
    /// via `tmp/` -> `rename()` **without `fsync`** (DESIGN.md §6), record it in `local.db`
    /// (`state = 0`), and update [`SpaceManager`] counters.
    ///
    /// Returns `Ok(true)` if newly written/recorded, or `Ok(false)` if already present locally.
    pub fn write_clean_chunk(
        &self,
        chunk_id: ChunkId,
        data: &[u8],
        is_pinned: bool,
        now_ns: i64,
    ) -> Result<bool, VfsError> {
        self.write_clean_chunk_inner(chunk_id, data, is_pinned, None, now_ns)
            .map(|opt| opt.unwrap_or(false))
    }

    /// Race-free variant of [`Self::write_clean_chunk`] that verifies
    /// `local_state.pin_sync_gen == expected_pin_sync_gen` under `local_db.lock()` before
    /// inserting `is_pinned`.
    ///
    /// Returns `Ok(None)` if a concurrent Pin/Unpin bumped `pin_sync_gen` after the caller read
    /// `meta.db`, signaling the caller to re-read `is_pinned` and retry (with zero lock inversion).
    pub fn write_clean_chunk_if_pin_gen_matches(
        &self,
        chunk_id: ChunkId,
        data: &[u8],
        is_pinned: bool,
        expected_pin_sync_gen: u64,
        now_ns: i64,
    ) -> Result<Option<bool>, VfsError> {
        self.write_clean_chunk_inner(
            chunk_id,
            data,
            is_pinned,
            Some(expected_pin_sync_gen),
            now_ns,
        )
    }

    /// Unlink an untracked orphan chunk file on disk if it is NOT currently in-flight, NOT
    /// actively open for read (`open_chunk_refs`), and NOT present in `local_chunks`.
    pub fn remove_untracked_orphan_chunk(&self, chunk_id: &ChunkId) -> Result<bool, VfsError> {
        let in_flight = self.in_flight_writes.lock();
        if in_flight.contains_key(chunk_id) {
            return Ok(false);
        }
        // Strict lock order: `in_flight_writes` -> `local_db` -> `open_chunk_refs[stripe].gate`.
        let conn = self.local_db.lock();
        let tracked: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM local_chunks WHERE chunk_id = ?1",
                [chunk_id.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| VfsError::Io(format!("query local_chunks orphan check failed: {e}")))?;
        if tracked.is_some() {
            return Ok(false);
        }
        let ref_stripe = &self.open_chunk_refs[Self::ref_stripe_index(chunk_id)];
        let _refs_guard = ref_stripe.gate.write();
        if ref_stripe.active.load(Ordering::Acquire) > 0 {
            return Ok(false);
        }
        self.data_cache.evict(chunk_id);
        self.fd_cache.evict(chunk_id);
        let path = self.chunk_path(chunk_id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(VfsError::Io(format!(
                "remove untracked orphan chunk {} failed: {e}",
                path.display()
            ))),
        }
    }

    /// Write a Clean `Chunk`'s plaintext into a unique `0400` file in `tmp/` without `fsync`
    /// (DESIGN.md §6), returning an RAII [`TempFileGuard`] that unlinks the temp file on drop
    /// unless disarmed after a successful `rename()` to `chunks/<ab>/<hex>`.
    fn stage_clean_chunk_tmp(
        &self,
        chunk_id: ChunkId,
        dst_path: &Path,
        data: &[u8],
    ) -> Result<TempFileGuard, VfsError> {
        let bucket = chunk_id.as_bytes()[0];
        let bucket_dir = dst_path.parent().expect("chunk_path has bucket parent");
        self.ensure_bucket_dir(bucket, bucket_dir)?;

        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.tmp_dir.join(format!(
            "hyd-{}-{}-{seq}.tmp",
            chunk_id.to_hex(),
            std::process::id()
        ));

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&tmp_path)
            .map_err(|e| VfsError::Io(format!("create temp clean chunk failed: {e}")))?;
        let tmp_guard = TempFileGuard::new(tmp_path);

        file.write_all(data)
            .map_err(|e| VfsError::Io(format!("write temp clean chunk failed: {e}")))?;
        drop(file);

        Ok(tmp_guard)
    }

    /// Stage a batch of Clean (remotely backed, hydrated) `Chunk`s once into `tmp/` as `0400`
    /// temp files without `fsync` (DESIGN.md §6), held under RAII [`TempFileGuard`]s and
    /// [`InFlightChunkGuard`].
    ///
    /// Pass the returned [`StagedCleanBatch`] to
    /// [`Self::commit_staged_clean_chunks_if_pin_gen_matches`]. On `pin_sync_gen` mismatch
    /// (`Ok(None)`), callers retry commit with the same `StagedCleanBatch` without rewriting
    /// disk bytes. Dropping the batch unlinks any unconsumed temp files automatically.
    pub fn stage_clean_chunks_batch(
        &self,
        chunks: &[(ChunkId, Arc<[u8]>)],
    ) -> Result<StagedCleanBatch, VfsError> {
        let chunks: Vec<(ChunkId, Bytes)> = chunks
            .iter()
            .map(|(cid, data)| (*cid, Bytes::from_owner(Arc::clone(data))))
            .collect();
        self.stage_clean_chunks_batch_bytes(&chunks)
    }

    /// Zero-copy [`Bytes`] variant of [`Self::stage_clean_chunks_batch`].
    pub fn stage_clean_chunks_batch_bytes(
        &self,
        chunks: &[(ChunkId, Bytes)],
    ) -> Result<StagedCleanBatch, VfsError> {
        if chunks.is_empty() {
            return Ok(StagedCleanBatch {
                items: Vec::new(),
                in_flight_guard: None,
            });
        }

        let mut unique_ids = Vec::with_capacity(chunks.len());
        let mut seen = HashSet::with_capacity(chunks.len());
        let mut unique_items: Vec<(ChunkId, Bytes)> = Vec::with_capacity(chunks.len());
        for (cid, data) in chunks {
            if seen.insert(*cid) {
                unique_ids.push(*cid);
                unique_items.push((*cid, data.clone()));
            }
        }

        let in_flight_guard = self.acquire_in_flight_chunks(&unique_ids);

        let stage_one =
            |(chunk_id, data): &(ChunkId, Bytes)| -> Result<StagedCleanChunk, VfsError> {
                let dst_path = self.chunk_path(chunk_id);
                let tmp = self.stage_clean_chunk_tmp(*chunk_id, &dst_path, data)?;
                Ok(StagedCleanChunk {
                    chunk_id: *chunk_id,
                    data: data.clone(),
                    dst_path,
                    tmp: Some(tmp),
                })
            };

        let pool = crate::codec_pool::codec_pool();
        let worker_count = pool.worker_count().min(unique_items.len());

        let items: Vec<StagedCleanChunk> = if worker_count >= 2 && unique_items.len() >= 8 {
            pool.par_try_map(&unique_items, stage_one)?
        } else {
            let mut flat = Vec::with_capacity(unique_items.len());
            for item in &unique_items {
                flat.push(stage_one(item)?);
            }
            flat
        };

        Ok(StagedCleanBatch {
            items,
            in_flight_guard: Some(in_flight_guard),
        })
    }

    /// Commit a previously staged [`StagedCleanBatch`] in a single `local.db` transaction
    /// verified against `expected_pin_sync_gen`, publishing each present `Chunk` atomically via
    /// `RENAME_EXCL`/`RENAME_NOREPLACE`, updating [`SpaceManager`], and populating the hot RAM
    /// cache.
    ///
    /// `is_pinned_for` supplies the freshly read `meta.db` `is_pinned` state for each `ChunkId`
    /// (`None` skips a `Chunk` that was removed from `meta.db`; its temp file is unlinked on
    /// commit completion or drop).
    ///
    /// Returns `Ok(None)` if a concurrent Pin/Unpin bumped `pin_sync_gen` before the transaction
    /// committed, preserving all staged temp files in `staged` for immediate retry without
    /// rewriting disk bytes.
    pub fn commit_staged_clean_chunks_if_pin_gen_matches(
        &self,
        staged: &mut StagedCleanBatch,
        is_pinned_for: impl Fn(&ChunkId) -> Option<bool>,
        expected_pin_sync_gen: Option<u64>,
        now_ns: i64,
    ) -> Result<Option<usize>, VfsError> {
        if staged.items.is_empty() {
            staged.in_flight_guard.take();
            return Ok(Some(0));
        }

        let mut active_indices: Vec<(usize, bool)> = Vec::with_capacity(staged.items.len());
        for (idx, item) in staged.items.iter().enumerate() {
            if let Some(is_pinned) = is_pinned_for(&item.chunk_id) {
                active_indices.push((idx, is_pinned));
            }
        }
        if active_indices.is_empty() {
            staged.items.clear();
            staged.in_flight_guard.take();
            return Ok(Some(0));
        }

        let mut added_unpinned: u64 = 0;
        let mut added_pinned: u64 = 0;
        let mut inserted = 0usize;
        let mut already_present: Vec<ChunkId> = Vec::new();
        let mut renamed_cids: Vec<ChunkId> = Vec::new();
        let sm = self.space_manager();

        let db_res: Result<Option<()>, VfsError> = (|| {
            let mut conn = self.local_db.lock();
            let committed = with_immediate_tx_retry(&mut conn, "clean batch", |tx| {
                added_unpinned = 0;
                added_pinned = 0;
                inserted = 0;
                already_present.clear();

                if let Some(expected_gen) = expected_pin_sync_gen {
                    let current_gen: i64 = tx
                        .query_row(
                            "SELECT pin_sync_gen FROM local_state WHERE id = 1",
                            [],
                            |r| r.get(0),
                        )
                        .map_err(|e| VfsError::Io(format!("query pin_sync_gen failed: {e}")))?;
                    if current_gen.max(0) as u64 != expected_gen {
                        return Ok(None);
                    }
                }

                // Execute all `local_chunks` inserts before publishing `tmp/` -> `chunks/<ab>/<hex>`
                // so any SQLite statement error aborts before touching the final Chunk paths.
                {
                    let mut stmt = tx
                        .prepare_cached(
                            "INSERT OR IGNORE INTO local_chunks
                             (chunk_id, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns)
                             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                        )
                        .map_err(|e| {
                            VfsError::Io(format!("local.db prepare clean batch failed: {e}"))
                        })?;
                    for &(idx, is_pinned) in &active_indices {
                        let item = &staged.items[idx];
                        let disk_bytes = item.data.len() as u64;
                        let changed = stmt
                            .execute(params![
                                item.chunk_id.as_bytes().as_slice(),
                                disk_bytes as i64,
                                LOCAL_CHUNK_STATE_CLEAN,
                                i64::from(is_pinned),
                                now_ns,
                            ])
                            .map_err(|e| {
                                VfsError::Io(format!("local.db insert clean batch failed: {e}"))
                            })?;
                        if changed > 0 {
                            inserted += 1;
                            if is_pinned {
                                added_pinned = added_pinned.saturating_add(disk_bytes);
                            } else {
                                added_unpinned = added_unpinned.saturating_add(disk_bytes);
                            }
                        } else {
                            already_present.push(item.chunk_id);
                        }
                    }
                }

                // `pin_sync_gen` matches and inserts succeeded: publish `tmp/` -> `chunks/<ab>/<hex>`
                // via atomic `RENAME_EXCL`/`RENAME_NOREPLACE` right before commit so a stale-gen
                // abort never places an untracked Chunk file on disk.
                for &(idx, _) in &active_indices {
                    let item = &mut staged.items[idx];
                    if let Some(ref mut tmp_guard) = item.tmp
                        && tmp_guard.publish_if_absent(&item.dst_path)?
                    {
                        renamed_cids.push(item.chunk_id);
                    }
                }

                tx.commit().map_err(|e| {
                    VfsError::Io(format!("local.db commit clean batch failed: {e}"))
                })?;
                Ok(Some(()))
            })?;
            if committed.is_none() {
                return Ok(None);
            }
            // Update `SpaceManager` while still holding `local_db.lock()` and `in_flight_guard`
            // so concurrent `evict_clean_chunk` / `sync_chunk_pin_states` cannot observe the
            // committed `local_chunks` rows and subtract before `add_clean` runs.
            if let Some(ref sm) = sm {
                if added_unpinned > 0 {
                    sm.add_clean(added_unpinned, false);
                }
                if added_pinned > 0 {
                    sm.add_clean(added_pinned, true);
                }
            }
            Ok(Some(()))
        })();

        match db_res {
            Ok(Some(())) => {}
            Ok(None) => {
                if !renamed_cids.is_empty() {
                    staged.items.clear();
                    staged.in_flight_guard.take();
                    for cid in &renamed_cids {
                        let _ = self.remove_untracked_orphan_chunk(cid);
                    }
                }
                return Ok(None);
            }
            Err(e) => {
                staged.items.clear();
                staged.in_flight_guard.take();
                for cid in &renamed_cids {
                    let _ = self.remove_untracked_orphan_chunk(cid);
                }
                return Err(e);
            }
        }

        // Populate the hot RAM cache strictly AFTER `pin_sync_gen` verification, `local.db`
        // commit, and `SpaceManager` accounting succeed (still protected by `in_flight_guard`).
        for &(idx, _) in &active_indices {
            let item = &staged.items[idx];
            self.data_cache
                .put_if_gen(item.chunk_id, item.data.clone(), None);
        }
        staged.items.clear();
        staged.in_flight_guard.take();

        for cid in already_present {
            self.record_chunk_access(cid, now_ns);
        }
        Ok(Some(inserted))
    }

    /// Atomically write a batch of Clean (remotely backed, hydrated) `Chunks` as immutable `0400`
    /// files without `fsync` (DESIGN.md §6), populate the hot RAM chunk cache, and record all rows
    /// in a single `local.db` transaction verified against `expected_pin_sync_gen`.
    ///
    /// Returns `Ok(None)` if a concurrent Pin/Unpin bumped `pin_sync_gen` before the transaction
    /// committed (leaving zero untracked Chunk files or temp files on disk), or
    /// `Ok(Some(newly_inserted_count))` on commit.
    pub fn write_clean_chunks_batch_if_pin_gen_matches(
        &self,
        chunks: &[(ChunkId, Arc<[u8]>, bool)],
        expected_pin_sync_gen: Option<u64>,
        now_ns: i64,
    ) -> Result<Option<usize>, VfsError> {
        let chunks: Vec<(ChunkId, Bytes, bool)> = chunks
            .iter()
            .map(|(cid, data, is_pinned)| (*cid, Bytes::from_owner(Arc::clone(data)), *is_pinned))
            .collect();
        self.write_clean_chunks_batch_bytes_if_pin_gen_matches(
            &chunks,
            expected_pin_sync_gen,
            now_ns,
        )
    }

    /// Zero-copy [`Bytes`] variant of [`Self::write_clean_chunks_batch_if_pin_gen_matches`].
    pub fn write_clean_chunks_batch_bytes_if_pin_gen_matches(
        &self,
        chunks: &[(ChunkId, Bytes, bool)],
        expected_pin_sync_gen: Option<u64>,
        now_ns: i64,
    ) -> Result<Option<usize>, VfsError> {
        if chunks.is_empty() {
            return Ok(Some(0));
        }
        let mut pin_map: HashMap<ChunkId, bool> = HashMap::with_capacity(chunks.len());
        let mut stage_input: Vec<(ChunkId, Bytes)> = Vec::with_capacity(chunks.len());
        for (cid, data, is_pinned) in chunks {
            if let std::collections::hash_map::Entry::Vacant(entry) = pin_map.entry(*cid) {
                entry.insert(*is_pinned);
                stage_input.push((*cid, data.clone()));
            }
        }
        let mut staged = self.stage_clean_chunks_batch_bytes(&stage_input)?;
        self.commit_staged_clean_chunks_if_pin_gen_matches(
            &mut staged,
            |cid| pin_map.get(cid).copied(),
            expected_pin_sync_gen,
            now_ns,
        )
    }

    fn write_clean_chunk_inner(
        &self,
        chunk_id: ChunkId,
        data: &[u8],
        is_pinned: bool,
        expected_pin_sync_gen: Option<u64>,
        now_ns: i64,
    ) -> Result<Option<bool>, VfsError> {
        let mut staged =
            self.stage_clean_chunks_batch_bytes(&[(chunk_id, Bytes::copy_from_slice(data))])?;
        self.commit_staged_clean_chunks_if_pin_gen_matches(
            &mut staged,
            |_| Some(is_pinned),
            expected_pin_sync_gen,
            now_ns,
        )
        .map(|opt| opt.map(|inserted| inserted > 0))
    }

    /// Record a read-path access timestamp for `chunk_id` in the 64-shard in-memory map.
    ///
    /// Never runs a synchronous `local.db` (`PRAGMA synchronous = FULL`) transaction inline on
    /// the hot `pread` path; the background `Evictor` flushes touches every `5s` or `4,096`
    /// touches and before LRU candidate selection (DESIGN.md §3.3).
    pub fn record_chunk_access(&self, chunk_id: ChunkId, now_ns: i64) {
        let shard = &self.access_touches[Self::access_shard_index(&chunk_id)];
        {
            let mut touches = shard.lock();
            touches
                .entry(chunk_id)
                .and_modify(|ts| {
                    if now_ns > *ts {
                        *ts = now_ns;
                    }
                })
                .or_insert(now_ns);
        }
        let count = self.access_touch_count.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_multiple_of(ACCESS_FLUSH_TOUCH_THRESHOLD)
            && let Some(sm) = self.space_manager()
        {
            sm.notify_evictor();
        }
    }

    /// Returns `true` if coalesced read-path access touches should be flushed to `local.db`
    /// (`>= 4,096` touches or `>= 5s` since last flush with pending touches).
    pub fn should_flush_access_times(&self, now_ns: i64) -> bool {
        let count = self.access_touch_count.load(Ordering::Relaxed);
        if count == 0 {
            return false;
        }
        let last_flush = self.last_access_flush_ns.load(Ordering::Relaxed);
        count >= ACCESS_FLUSH_TOUCH_THRESHOLD
            || now_ns.saturating_sub(last_flush) >= ACCESS_FLUSH_INTERVAL_NS
    }

    /// Flush all coalesced in-memory `last_access_ns` touches into `local.db`.
    /// Called asynchronously by the background `Evictor` and explicitly before LRU candidate
    /// selection so recency ordering is accurate.
    pub fn flush_access_times(&self, now_ns: i64) -> Result<usize, VfsError> {
        let mut drained: Vec<(ChunkId, i64)> = Vec::new();
        for shard in &self.access_touches {
            let mut touches = shard.lock();
            if !touches.is_empty() {
                drained.extend(touches.drain());
            }
        }
        self.access_touch_count.store(0, Ordering::Relaxed);
        self.last_access_flush_ns.store(now_ns, Ordering::Relaxed);

        if drained.is_empty() {
            return Ok(0);
        }

        let count = drained.len();
        let mut conn = self.local_db.lock();
        run_immediate_tx_with_retry(&mut conn, "flush_access", |tx| {
            let mut stmt = tx.prepare_cached(
                "UPDATE local_chunks
                 SET last_access_ns = MAX(last_access_ns, ?1)
                 WHERE chunk_id = ?2",
            )?;
            for (cid, ts) in &drained {
                stmt.execute(params![*ts, cid.as_bytes().as_slice()])?;
            }
            Ok(())
        })?;
        Ok(count)
    }

    /// Attempt an inline `pread` from a cached `Chunk` while holding a narrow `open_chunk_refs`
    /// read guard.
    ///
    /// - Returns `Ok(true)` if all bytes were read locally (and records coalesced `last_access_ns`).
    /// - Returns `Ok(false)` if the `Chunk` file is missing from `Local Cache` (`NotFound`),
    ///   signaling the caller to `Hydrate` it from remote storage.
    pub fn pread_chunk_with_ref_guard(
        &self,
        chunk_id: &ChunkId,
        offset: u64,
        buf: &mut [u8],
        now_ns: i64,
    ) -> Result<bool, VfsError> {
        let len = buf.len();
        let mut rb = ReadBuf::new(buf);
        self.pread_chunk_with_ref_guard_into(chunk_id, offset, &mut rb, len, now_ns)
    }

    /// Attempt an inline `pread` of `len` bytes from a cached `Chunk` directly into `buf`
    /// without requiring `buf`'s unfilled region to be zero-initialized.
    ///
    /// - Returns `Ok(true)` if all `len` bytes were appended to `buf` locally (and records
    ///   coalesced `last_access_ns`).
    /// - Returns `Ok(false)` if the `Chunk` file is missing from `Local Cache` (`NotFound`),
    ///   signaling the caller to `Hydrate` it from remote storage.
    pub fn pread_chunk_with_ref_guard_into(
        &self,
        chunk_id: &ChunkId,
        offset: u64,
        buf: &mut ReadBuf<'_>,
        len: usize,
        now_ns: i64,
    ) -> Result<bool, VfsError> {
        if len > buf.remaining() {
            return Err(VfsError::InvalidArgument(format!(
                "read length {len} exceeds ReadBuf remaining capacity {}",
                buf.remaining()
            )));
        }
        if len == 0 {
            return Ok(true);
        }

        if let Some(cached) = self.data_cache.get(chunk_id)
            && let Ok(start) = usize::try_from(offset)
        {
            let end = start.saturating_add(len);
            if end <= cached.len() {
                buf.put_slice(&cached[start..end]);
                self.record_chunk_access(*chunk_id, now_ns);
                return Ok(true);
            }
        }

        let _read_guard = self.acquire_chunk_read_guard(*chunk_id);
        let file = match self
            .fd_cache
            .get_or_open_with(chunk_id, || self.chunk_path(chunk_id))
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(VfsError::Io(format!(
                    "open chunk {} failed: {e}",
                    chunk_id.to_hex()
                )));
            }
        };
        if let Err(e) = pread_exact_into_read_buf(&file, offset, buf, len) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                return Err(VfsError::Io(format!(
                    "unexpected EOF reading chunk {} at offset {offset}",
                    chunk_id.to_hex()
                )));
            }
            return Err(VfsError::Io(format!(
                "read chunk {} failed: {e}",
                chunk_id.to_hex()
            )));
        }
        drop(_read_guard);
        self.record_chunk_access(*chunk_id, now_ns);
        Ok(true)
    }

    /// Read exact bytes from a cached `Chunk` starting at `offset` via the 64-shard FD cache,
    /// holding a narrow `open_chunk_refs` guard across the `pread`.
    pub fn read_chunk_exact(
        &self,
        chunk_id: &ChunkId,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), VfsError> {
        if let Some(cached) = self.data_cache.get(chunk_id) {
            let start = offset as usize;
            let end = start.saturating_add(buf.len());
            if end <= cached.len() {
                buf.copy_from_slice(&cached[start..end]);
                return Ok(());
            }
        }

        let _read_guard = self.acquire_chunk_read_guard(*chunk_id);
        let file = self
            .fd_cache
            .get_or_open_with(chunk_id, || self.chunk_path(chunk_id))
            .map_err(|e| VfsError::Io(format!("read chunk {} failed: {e}", chunk_id.to_hex())))?;
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = file
                .read_at(&mut buf[filled..], offset + filled as u64)
                .map_err(|e| {
                    VfsError::Io(format!("read chunk {} failed: {e}", chunk_id.to_hex()))
                })?;
            if n == 0 {
                return Err(VfsError::Io(format!(
                    "unexpected EOF reading chunk {} at offset {}",
                    chunk_id.to_hex(),
                    offset + filled as u64
                )));
            }
            filled += n;
        }
        Ok(())
    }

    /// Read the full contents of a cached `Chunk` (serving from the hot RAM chunk cache when
    /// available, or opening a direct read-only FD without inserting into `ChunkFdCache` or
    /// holding any lock across I/O). Returns `Ok(None)` if the chunk file was unlinked concurrently.
    pub fn read_chunk_all(&self, chunk_id: &ChunkId) -> Result<Option<Vec<u8>>, VfsError> {
        if let Some(cached) = self.data_cache.get(chunk_id) {
            return Ok(Some(cached.as_ref().to_vec()));
        }
        // Acquire a narrow active-read guard (blocking concurrent `evict_clean_chunk`) and capture
        // `seen_gen` + `File::open` under a single `open_chunk_refs[stripe].gate.read()` so
        // `delete_chunks_locked` / `remove_untracked_orphan_chunk` (`gate.write()` across
        // `data_cache.evict` + `remove_file`) cannot race and allow a stale RAM cache
        // re-insertion of an unlinked Chunk.
        let ref_stripe = &self.open_chunk_refs[Self::ref_stripe_index(chunk_id)];
        let (_read_guard, seen_gen, file) = {
            let _gate = ref_stripe.gate.read();
            ref_stripe.active.fetch_add(1, Ordering::AcqRel);
            let guard = ChunkReadGuard { stripe: ref_stripe };
            let seen_gen = self.data_cache.generation(chunk_id);
            let path = self.chunk_path(chunk_id);
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(VfsError::Io(format!(
                        "open chunk {} failed: {e}",
                        chunk_id.to_hex()
                    )));
                }
            };
            (guard, seen_gen, file)
        };
        let buf = read_chunk_file_to_vec(chunk_id, &file)?;
        drop(file);
        self.data_cache
            .put_if_gen(*chunk_id, Bytes::from(buf.clone()), Some(seen_gen));
        Ok(Some(buf))
    }

    /// Read the full contents of a cached `Chunk` for background `Pack` GC repacking WITHOUT
    /// inserting disk reads into the hot RAM `Chunk` cache, WITHOUT promoting RAM-cache LRU
    /// recency, WITHOUT inserting into `ChunkFdCache`, and WITHOUT bumping `last_access_ns`.
    ///
    /// Acquires a single narrow striped `open_chunk_refs` read guard across disk I/O (`ADR-0008`),
    /// returning `Ok(None)` if the `Chunk` file is absent or was unlinked concurrently.
    pub fn read_chunk_all_bypass_ram_cache(
        &self,
        chunk_id: &ChunkId,
    ) -> Result<Option<Vec<u8>>, VfsError> {
        if let Some(cached) = self.data_cache.peek_without_promote(chunk_id) {
            return Ok(Some(cached.as_ref().to_vec()));
        }
        let _read_guard = self.acquire_chunk_read_guard(*chunk_id);
        let path = self.chunk_path(chunk_id);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(VfsError::Io(format!(
                    "open chunk {} failed: {e}",
                    chunk_id.to_hex()
                )));
            }
        };
        let buf = read_chunk_file_to_vec(chunk_id, &file)?;
        Ok(Some(buf))
    }

    /// Read the persisted `Lease` metadata (`lease_epoch`, `lease_holder_id`,
    /// `lease_verified_at_ns`, `lease_fenced`) from `local.db`'s `local_state` via the
    /// already-open `local_state_db` connection.
    pub fn read_local_lease_state(
        &self,
    ) -> Result<crate::lease::LocalLeaseState, crate::lease::LeaseError> {
        let conn = self.local_state_db.lock();
        crate::lease::read_local_lease_state_from_conn(&conn)
    }

    /// Read the current `lease_epoch` from `local.db`'s `local_state` via `local_state_db`.
    pub fn lease_epoch(&self) -> Result<u64, VfsError> {
        let conn = self.local_state_db.lock();
        let epoch: i64 = conn
            .query_row(
                "SELECT lease_epoch FROM local_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| VfsError::Io(format!("query local_state.lease_epoch failed: {e}")))?;
        Ok(epoch.max(1) as u64)
    }

    /// Check whether this host's `Lease` has been fenced (`local_state.lease_fenced != 0`).
    pub fn is_lease_fenced(&self) -> Result<bool, VfsError> {
        let conn = self.local_state_db.lock();
        let fenced: i64 = conn
            .query_row(
                "SELECT lease_fenced FROM local_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| VfsError::Io(format!("query local_state.lease_fenced failed: {e}")))?;
        Ok(fenced != 0)
    }

    /// Read the persisted monotonic checkpoint timestamp floor (`last_checkpoint_ts_ns`)
    /// from `local.db`'s `local_state`.
    pub fn last_checkpoint_ts_ns(&self) -> Result<i64, VfsError> {
        let conn = self.local_state_db.lock();
        conn.query_row(
            "SELECT last_checkpoint_ts_ns FROM local_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| {
            VfsError::Io(format!(
                "query local_state.last_checkpoint_ts_ns failed: {e}"
            ))
        })
    }

    /// Read the persisted WAL/snapshot replication cursor from `local.db`'s `local_state`.
    pub fn replication_state(&self) -> Result<LocalReplicationState, VfsError> {
        let conn = self.local_state_db.lock();
        conn.query_row(
            "SELECT needs_full_snapshot, active_snap_gen, last_shipped_bwal_seq,
                    last_shipped_frame, last_shipped_wal_salt1, last_shipped_wal_salt2,
                    last_checkpoint_ts_ns
             FROM local_state WHERE id = 1",
            [],
            |r| {
                let needs: i64 = r.get(0)?;
                let snap_gen: i64 = r.get(1)?;
                let bwal_seq: i64 = r.get(2)?;
                let frame: i64 = r.get(3)?;
                let salt1: i64 = r.get(4)?;
                let salt2: i64 = r.get(5)?;
                let last_checkpoint_ts_ns: i64 = r.get(6)?;
                Ok(LocalReplicationState {
                    needs_full_snapshot: needs != 0,
                    active_snap_gen: snap_gen.max(0) as u64,
                    last_shipped_bwal_seq: bwal_seq.max(0) as u64,
                    last_shipped_frame: frame.max(0) as u32,
                    last_shipped_wal_salt1: salt1 as u32,
                    last_shipped_wal_salt2: salt2 as u32,
                    last_checkpoint_ts_ns,
                })
            },
        )
        .map_err(|e| VfsError::Io(format!("query local_state replication fields failed: {e}")))
    }

    /// Durably persist `needs_full_snapshot` in `local.db` (`PRAGMA synchronous = FULL`).
    pub fn set_needs_full_snapshot(&self, needs: bool) -> Result<(), VfsError> {
        self.with_local_state_write("update local_state.needs_full_snapshot", |tx| {
            tx.execute(
                "UPDATE local_state SET needs_full_snapshot = ?1 WHERE id = 1",
                params![if needs { 1i64 } else { 0i64 }],
            )?;
            Ok(())
        })
    }

    /// Reset WAL shipping cursor after a local `wal_checkpoint(TRUNCATE)` while keeping
    /// `needs_full_snapshot = 1` durable (`PRAGMA synchronous = FULL`) and advancing the
    /// persisted `last_checkpoint_ts_ns` monotonic floor.
    pub fn reset_wal_progress_keep_needs_snapshot(
        &self,
        checkpoint_ts_ns: i64,
    ) -> Result<(), VfsError> {
        self.with_local_state_write("reset local_state WAL progress", |tx| {
            tx.execute(
                "UPDATE local_state
                 SET needs_full_snapshot = 1,
                     last_shipped_frame = 0,
                     last_shipped_wal_salt1 = 0,
                     last_shipped_wal_salt2 = 0,
                     last_checkpoint_ts_ns = MAX(last_checkpoint_ts_ns, ?1)
                 WHERE id = 1",
                params![checkpoint_ts_ns],
            )?;
            Ok(())
        })
    }

    /// Durably advance the `.bwal` shipping cursor in `local.db` (`PRAGMA synchronous = FULL`)
    /// after a remote `.bwal` PUT succeeds.
    pub fn advance_bwal_progress(
        &self,
        bwal_seq: u64,
        last_frame: u32,
        salt1: u32,
        salt2: u32,
    ) -> Result<(), VfsError> {
        self.with_local_state_write("advance local_state bwal progress", |tx| {
            tx.execute(
                "UPDATE local_state
                 SET last_shipped_bwal_seq = ?1,
                     last_shipped_frame = ?2,
                     last_shipped_wal_salt1 = ?3,
                     last_shipped_wal_salt2 = ?4
                 WHERE id = 1",
                params![
                    bwal_seq as i64,
                    i64::from(last_frame),
                    i64::from(salt1),
                    i64::from(salt2),
                ],
            )?;
            Ok(())
        })
    }

    /// Durably clear `needs_full_snapshot = 0` and advance `active_snap_gen` in `local.db`
    /// (`PRAGMA synchronous = FULL`) ONLY AFTER `.manifest.json.enc` is durable remotely.
    pub fn complete_snapshot(&self, snap_gen: u64) -> Result<(), VfsError> {
        self.with_local_state_write("complete_snapshot local_state update", |tx| {
            tx.execute(
                "UPDATE local_state
                 SET needs_full_snapshot = 0,
                     active_snap_gen = ?1,
                     last_shipped_bwal_seq = 0,
                     last_shipped_frame = 0,
                     last_shipped_wal_salt1 = 0,
                     last_shipped_wal_salt2 = 0
                 WHERE id = 1",
                params![snap_gen as i64],
            )?;
            Ok(())
        })
    }

    /// Durably persist `lease_verified_at_ns` in `local.db` (`PRAGMA synchronous = FULL`)
    /// on the isolated `local_state_db` connection.
    pub fn set_lease_verified_at(&self, now_ns: i64) -> Result<(), VfsError> {
        self.with_local_state_write("update local_state.lease_verified_at_ns", |tx| {
            tx.execute(
                "UPDATE local_state SET lease_verified_at_ns = ?1 WHERE id = 1",
                params![now_ns],
            )?;
            Ok(())
        })
    }

    /// Durably persist `lease_fenced = 1` in `local.db` (`PRAGMA synchronous = FULL`)
    /// on the isolated `local_state_db` connection.
    pub fn set_lease_fenced(&self) -> Result<(), VfsError> {
        self.with_local_state_write("update local_state.lease_fenced", |tx| {
            tx.execute("UPDATE local_state SET lease_fenced = 1 WHERE id = 1", [])?;
            Ok(())
        })
    }

    /// Load cached immutable `PackId` entries for `(epoch, holder_id, snap_gen)` matching
    /// `expected_bsnap_blake3_hex` from `local.db`'s `retained_snapshot_packs` table.
    ///
    /// Fails closed to an empty map if ANY row for this generation has a mismatched
    /// `bsnap_blake3_hex`, corrupt `pack_ids` byte length, or invalid integer column.
    pub(crate) fn load_retained_snapshot_packs(
        &self,
        epoch: u64,
        holder_id: Uuid,
        snap_gen: u64,
        expected_bsnap_blake3_hex: &str,
    ) -> Result<BTreeMap<u64, CachedSnapshotPackEntry>, VfsError> {
        let holder_str = holder_id.to_string();
        let conn = self.local_db.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT bwal_seq, bsnap_blake3_hex, page_size, first_frame, last_frame,
                        wal_salt1, wal_salt2, pack_ids
                 FROM retained_snapshot_packs
                 WHERE epoch = ?1 AND holder_id = ?2 AND snap_gen = ?3
                 ORDER BY bwal_seq ASC",
            )
            .map_err(|e| VfsError::Io(format!("prepare load_retained_snapshot_packs: {e}")))?;

        let rows = stmt
            .query_map(params![epoch as i64, holder_str, snap_gen as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                ))
            })
            .map_err(|e| VfsError::Io(format!("query load_retained_snapshot_packs: {e}")))?;

        let mut out = BTreeMap::new();
        for row in rows {
            let (
                bwal_seq_i64,
                digest,
                page_size_i64,
                first_frame_i64,
                last_frame_i64,
                salt1_i64,
                salt2_i64,
                raw,
            ) = row.map_err(|e| VfsError::Io(format!("row load_retained_snapshot_packs: {e}")))?;
            if digest != expected_bsnap_blake3_hex || raw.len() % 16 != 0 {
                return Ok(BTreeMap::new());
            }
            let (
                Ok(bwal_seq),
                Ok(page_size),
                Ok(first_frame),
                Ok(last_frame),
                Ok(wal_salt1),
                Ok(wal_salt2),
            ) = (
                u64::try_from(bwal_seq_i64),
                u32::try_from(page_size_i64),
                u32::try_from(first_frame_i64),
                u32::try_from(last_frame_i64),
                u32::try_from(salt1_i64),
                u32::try_from(salt2_i64),
            )
            else {
                return Ok(BTreeMap::new());
            };
            let mut pack_ids = Vec::with_capacity(raw.len() / 16);
            let (chunks, _) = raw.as_chunks::<16>();
            for &arr in chunks {
                pack_ids.push(PackId::from_bytes(arr));
            }
            out.insert(
                bwal_seq,
                CachedSnapshotPackEntry {
                    bwal_seq,
                    page_size,
                    first_frame,
                    last_frame,
                    wal_salt1,
                    wal_salt2,
                    pack_ids,
                },
            );
        }
        Ok(out)
    }

    /// Persist immutable verified `PackId` entries for `(epoch, holder_id, snap_gen)` into
    /// `local.db`'s rebuildable `retained_snapshot_packs` table in one transaction.
    pub(crate) fn store_retained_snapshot_packs(
        &self,
        epoch: u64,
        holder_id: Uuid,
        snap_gen: u64,
        bsnap_blake3_hex: &str,
        entries: &[CachedSnapshotPackEntry],
    ) -> Result<(), VfsError> {
        if entries.is_empty() {
            return Ok(());
        }
        let holder_str = holder_id.to_string();
        let mut conn = self.local_db.lock();
        run_immediate_tx_with_retry(&mut conn, "store_retained_snapshot_packs", |tx| {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO retained_snapshot_packs (
                     epoch, holder_id, snap_gen, bwal_seq, bsnap_blake3_hex,
                     page_size, first_frame, last_frame, wal_salt1, wal_salt2, pack_ids
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for entry in entries {
                let unique: BTreeSet<PackId> = entry.pack_ids.iter().copied().collect();
                let mut raw = Vec::with_capacity(unique.len() * 16);
                for pid in unique {
                    raw.extend_from_slice(pid.as_bytes());
                }
                stmt.execute(params![
                    epoch as i64,
                    holder_str.as_str(),
                    snap_gen as i64,
                    entry.bwal_seq as i64,
                    bsnap_blake3_hex,
                    i64::from(entry.page_size),
                    i64::from(entry.first_frame),
                    i64::from(entry.last_frame),
                    i64::from(entry.wal_salt1),
                    i64::from(entry.wal_salt2),
                    raw.as_slice(),
                ])?;
            }
            Ok(())
        })
    }

    /// Remove cached `retained_snapshot_packs` rows for snapshot generations no longer retained
    /// remotely (or whose authenticated `.bsnap` digest no longer matches), keeping the table
    /// bounded.
    pub(crate) fn prune_retained_snapshot_packs(
        &self,
        live_snapshots: &[(u64, Uuid, u64, String)],
    ) -> Result<usize, VfsError> {
        let live_set: HashSet<(i64, String, i64, &str)> = live_snapshots
            .iter()
            .map(|(epoch, holder, snap_gen, digest)| {
                (
                    *epoch as i64,
                    holder.to_string(),
                    *snap_gen as i64,
                    digest.as_str(),
                )
            })
            .collect();

        let mut conn = self.local_db.lock();
        let existing: Vec<(i64, String, i64, String)> = {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT DISTINCT epoch, holder_id, snap_gen, bsnap_blake3_hex
                     FROM retained_snapshot_packs",
                )
                .map_err(|e| VfsError::Io(format!("prepare prune_retained_snapshot_packs: {e}")))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| VfsError::Io(format!("query prune_retained_snapshot_packs: {e}")))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| {
                    VfsError::Io(format!("row prune_retained_snapshot_packs: {e}"))
                })?);
            }
            out
        };

        let stale: Vec<(i64, String, i64, String)> = existing
            .into_iter()
            .filter(|(e, h, g, d)| !live_set.contains(&(*e, h.clone(), *g, d.as_str())))
            .collect();
        if stale.is_empty() {
            return Ok(0);
        }

        run_immediate_tx_with_retry(&mut conn, "prune_retained_snapshot_packs", |tx| {
            let mut del = tx.prepare_cached(
                "DELETE FROM retained_snapshot_packs
                 WHERE epoch = ?1 AND holder_id = ?2 AND snap_gen = ?3 AND bsnap_blake3_hex = ?4",
            )?;
            let mut removed = 0usize;
            for (epoch, holder, snap_gen, digest) in &stale {
                removed += del.execute(params![epoch, holder, snap_gen, digest])?;
            }
            Ok(removed)
        })
    }

    /// Synchronize `local_chunks` Clean/Dirty states in a single `local.db` transaction.
    /// Invoked synchronously on the `MetaStore` writer thread after `SealChunks` / `CommitPack`
    /// commits so Clean/Dirty transitions are serialized with `unlink` + re-seal of the same `ChunkId`.
    pub fn sync_chunk_states(
        &self,
        dirty: &[ChunkId],
        clean: &[ChunkId],
        now_ns: i64,
    ) -> Result<(), VfsError> {
        if dirty.is_empty() && clean.is_empty() {
            return Ok(());
        }
        let sm = self.space_manager();
        {
            let mut conn = self.local_db.lock();
            let (to_dirty_deltas, to_clean_deltas) =
                run_immediate_tx_with_retry(&mut conn, "sync_states", |tx| {
                    let mut to_dirty_deltas: Vec<(u64, bool)> = Vec::new();
                    let mut to_clean_deltas: Vec<(u64, bool)> = Vec::new();

                    if !dirty.is_empty() {
                        let mut stmt = tx.prepare_cached(
                            "UPDATE local_chunks
                             SET state = ?1, dirty_since_ns = COALESCE(dirty_since_ns, ?2)
                             WHERE chunk_id = ?3 AND state != ?1
                             RETURNING disk_bytes, is_pinned",
                        )?;
                        for cid in dirty {
                            if let Some((disk_bytes, is_pinned)) = stmt
                                .query_row(
                                    params![
                                        LOCAL_CHUNK_STATE_DIRTY,
                                        now_ns,
                                        cid.as_bytes().as_slice()
                                    ],
                                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                                )
                                .optional()?
                            {
                                to_dirty_deltas.push((disk_bytes.max(0) as u64, is_pinned != 0));
                            }
                        }
                    }
                    if !clean.is_empty() {
                        let mut stmt = tx.prepare_cached(
                            "UPDATE local_chunks
                             SET state = ?1, dirty_since_ns = NULL
                             WHERE chunk_id = ?2 AND state != ?1
                             RETURNING disk_bytes, is_pinned",
                        )?;
                        for cid in clean {
                            if let Some((disk_bytes, is_pinned)) = stmt
                                .query_row(
                                    params![LOCAL_CHUNK_STATE_CLEAN, cid.as_bytes().as_slice()],
                                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                                )
                                .optional()?
                            {
                                to_clean_deltas.push((disk_bytes.max(0) as u64, is_pinned != 0));
                            }
                        }
                    }
                    Ok((to_dirty_deltas, to_clean_deltas))
                })?;

            if let Some(sm) = sm {
                for (bytes, is_pinned) in to_dirty_deltas {
                    sm.transition_clean_to_dirty(bytes, is_pinned);
                }
                for (bytes, is_pinned) in to_clean_deltas {
                    sm.transition_dirty_to_clean(bytes, is_pinned);
                }
            }
        }
        Ok(())
    }

    /// List all `Dirty Chunks` (`state = 1`) in `local.db`, ordered oldest-first by `dirty_since_ns`.
    pub fn list_dirty_chunks(&self) -> Result<Vec<LocalDirtyChunk>, VfsError> {
        let conn = self.local_db.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT chunk_id, disk_bytes, COALESCE(dirty_since_ns, 0)
                 FROM local_chunks
                 WHERE state = ?1
                 ORDER BY COALESCE(dirty_since_ns, 0) ASC",
            )
            .map_err(|e| VfsError::Io(format!("prepare list_dirty_chunks failed: {e}")))?;
        let mut rows = stmt
            .query([LOCAL_CHUNK_STATE_DIRTY])
            .map_err(|e| VfsError::Io(format!("query list_dirty_chunks failed: {e}")))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| VfsError::Io(format!("row list_dirty_chunks failed: {e}")))?
        {
            let blob: Vec<u8> = r
                .get(0)
                .map_err(|e| VfsError::Io(format!("chunk_id col failed: {e}")))?;
            let arr: [u8; 32] = blob.try_into().map_err(|v: Vec<u8>| {
                VfsError::Io(format!("invalid chunk_id len {} in local_chunks", v.len()))
            })?;
            let disk_bytes = r
                .get::<_, i64>(1)
                .map_err(|e| VfsError::Io(format!("disk_bytes col failed: {e}")))?
                .max(0) as u64;
            let dirty_since_ns: i64 = r
                .get(2)
                .map_err(|e| VfsError::Io(format!("dirty_since_ns col failed: {e}")))?;
            out.push(LocalDirtyChunk {
                chunk_id: ChunkId::from_bytes(arr),
                disk_bytes,
                dirty_since_ns,
            });
        }
        Ok(out)
    }

    /// Look up `COALESCE(dirty_since_ns, 0)` for `chunk_ids` via primary-key lookups
    /// (`WHERE chunk_id = ?1 AND state = 1`) in a single deferred read transaction.
    ///
    /// Returns a `Vec<i64>` aligned 1:1 with `chunk_ids`. Chunks that are missing from
    /// `local_chunks`, have `state != 1`, or have `dirty_since_ns IS NULL` map to `0`.
    pub fn dirty_since_for_chunks(&self, chunk_ids: &[ChunkId]) -> Result<Vec<i64>, VfsError> {
        if chunk_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.local_db.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| VfsError::Io(format!("begin dirty_since_for_chunks tx failed: {e}")))?;
        let mut out = Vec::with_capacity(chunk_ids.len());
        {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT COALESCE(dirty_since_ns, 0)
                     FROM local_chunks
                     WHERE chunk_id = ?1 AND state = 1",
                )
                .map_err(|e| VfsError::Io(format!("prepare dirty_since_for_chunks failed: {e}")))?;
            for cid in chunk_ids {
                let ts = stmt
                    .query_row([cid.as_bytes().as_slice()], |r| r.get::<_, i64>(0))
                    .optional()
                    .map_err(|e| VfsError::Io(format!("query dirty_since_for_chunks failed: {e}")))?
                    .unwrap_or(0);
                out.push(ts);
            }
        }
        tx.commit()
            .map_err(|e| VfsError::Io(format!("commit dirty_since_for_chunks tx failed: {e}")))?;
        Ok(out)
    }

    /// Look up `dirty_since_ns` and `(parent_inode, inode, logical_offset)` locality hints for
    /// `chunk_ids` via primary-key lookups (`WHERE chunk_id = ?1 AND state = 1`) in a single
    /// deferred read transaction.
    ///
    /// Returns a `Vec<DirtyChunkMeta>` aligned 1:1 with `chunk_ids`. Missing, non-dirty, or
    /// unhinted rows default to `dirty_since_ns = 0` and `ChunkLocalityHint::default()`.
    pub fn dirty_meta_for_chunks(
        &self,
        chunk_ids: &[ChunkId],
    ) -> Result<Vec<DirtyChunkMeta>, VfsError> {
        if chunk_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.local_db.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| VfsError::Io(format!("begin dirty_meta_for_chunks tx failed: {e}")))?;
        let mut out = Vec::with_capacity(chunk_ids.len());
        {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT COALESCE(dirty_since_ns, 0),
                            hint_parent_inode,
                            hint_inode,
                            hint_logical_offset
                     FROM local_chunks
                     WHERE chunk_id = ?1 AND state = 1",
                )
                .map_err(|e| VfsError::Io(format!("prepare dirty_meta_for_chunks failed: {e}")))?;
            for cid in chunk_ids {
                let meta = stmt
                    .query_row([cid.as_bytes().as_slice()], |r| {
                        Ok(DirtyChunkMeta {
                            dirty_since_ns: r.get::<_, i64>(0)?,
                            locality: ChunkLocalityHint {
                                parent_inode: r.get::<_, i64>(1)?.max(0) as u64,
                                inode: r.get::<_, i64>(2)?.max(0) as u64,
                                logical_offset: r.get::<_, i64>(3)?.max(0) as u64,
                            },
                        })
                    })
                    .optional()
                    .map_err(|e| VfsError::Io(format!("query dirty_meta_for_chunks failed: {e}")))?
                    .unwrap_or_default();
                out.push(meta);
            }
        }
        tx.commit()
            .map_err(|e| VfsError::Io(format!("commit dirty_meta_for_chunks tx failed: {e}")))?;
        Ok(out)
    }

    /// Mark packed Chunks as Clean (`state = 0, dirty_since_ns = NULL`) in `local.db` after
    /// `meta.db`'s `CommitPack` transaction succeeds.
    pub fn mark_chunks_clean(&self, chunk_ids: &[ChunkId]) -> Result<(), VfsError> {
        self.sync_chunk_states(&[], chunk_ids, 0)
    }

    /// Return `(clean_unpinned_bytes, clean_pinned_bytes, dirty_bytes)` from `local.db`'s
    /// `local_chunks` table for initializing [`SpaceManager`] on mount.
    pub fn local_chunk_byte_totals(&self) -> Result<(u64, u64, u64), VfsError> {
        let conn = self.local_db.lock();
        let mut stmt = conn
            .prepare_cached(
                "SELECT state, is_pinned, COALESCE(SUM(disk_bytes), 0)
                 FROM local_chunks
                 GROUP BY state, is_pinned",
            )
            .map_err(|e| VfsError::Io(format!("prepare byte_totals failed: {e}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| VfsError::Io(format!("query byte_totals failed: {e}")))?;
        let mut clean_unpinned = 0u64;
        let mut clean_pinned = 0u64;
        let mut dirty = 0u64;
        while let Some(r) = rows
            .next()
            .map_err(|e| VfsError::Io(format!("row byte_totals failed: {e}")))?
        {
            let state: i64 = r
                .get(0)
                .map_err(|e| VfsError::Io(format!("byte_totals state failed: {e}")))?;
            let is_pinned: i64 = r
                .get(1)
                .map_err(|e| VfsError::Io(format!("byte_totals is_pinned failed: {e}")))?;
            let bytes = r
                .get::<_, i64>(2)
                .map_err(|e| VfsError::Io(format!("byte_totals sum failed: {e}")))?
                .max(0) as u64;
            if state == LOCAL_CHUNK_STATE_DIRTY {
                dirty = dirty.saturating_add(bytes);
            } else if is_pinned != 0 {
                clean_pinned = clean_pinned.saturating_add(bytes);
            } else {
                clean_unpinned = clean_unpinned.saturating_add(bytes);
            }
        }
        Ok((clean_unpinned, clean_pinned, dirty))
    }

    /// List up to `limit` clean, unpinned `Chunk` candidates ordered least-recently-used first
    /// (`state = 0 AND is_pinned = 0 ORDER BY last_access_ns ASC, chunk_id ASC`), resuming
    /// strictly after `after = (last_access_ns, chunk_id)` in O(log N) via `idx_local_chunks_evict`.
    ///
    /// Uses literal `state = 0 AND is_pinned = 0` so SQLite proves partial-index eligibility at
    /// prepare time and avoids full table scans or temp B-trees.
    pub fn list_eviction_candidates_after(
        &self,
        after: Option<(i64, ChunkId)>,
        limit: usize,
    ) -> Result<Vec<EvictionCandidate>, VfsError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let decode_rows =
            |mut rows: rusqlite::Rows<'_>| -> Result<Vec<EvictionCandidate>, VfsError> {
                let mut out = Vec::with_capacity(limit.min(256));
                while let Some(r) = rows.next().map_err(|e| {
                    VfsError::Io(format!("row list_eviction_candidates_after failed: {e}"))
                })? {
                    let blob: Vec<u8> = r.get(0).map_err(|e| {
                        VfsError::Io(format!("evict candidate chunk_id failed: {e}"))
                    })?;
                    let Ok(arr) = <[u8; 32]>::try_from(blob) else {
                        continue;
                    };
                    let disk_bytes = r
                        .get::<_, i64>(1)
                        .map_err(|e| {
                            VfsError::Io(format!("evict candidate disk_bytes failed: {e}"))
                        })?
                        .max(0) as u64;
                    let last_access_ns: i64 = r.get(2).map_err(|e| {
                        VfsError::Io(format!("evict candidate last_access_ns failed: {e}"))
                    })?;
                    out.push(EvictionCandidate {
                        chunk_id: ChunkId::from_bytes(arr),
                        disk_bytes,
                        last_access_ns,
                    });
                }
                Ok(out)
            };

        let conn = self.local_db.lock();
        match after {
            None => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT chunk_id, disk_bytes, last_access_ns
                         FROM local_chunks
                         WHERE state = 0 AND is_pinned = 0
                         ORDER BY last_access_ns ASC, chunk_id ASC
                         LIMIT ?1",
                    )
                    .map_err(|e| {
                        VfsError::Io(format!(
                            "prepare list_eviction_candidates_after failed: {e}"
                        ))
                    })?;
                let rows = stmt.query(params![limit as i64]).map_err(|e| {
                    VfsError::Io(format!("query list_eviction_candidates_after failed: {e}"))
                })?;
                decode_rows(rows)
            }
            Some((after_ns, after_cid)) => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT chunk_id, disk_bytes, last_access_ns
                         FROM local_chunks
                         WHERE state = 0 AND is_pinned = 0
                           AND (last_access_ns, chunk_id) > (?1, ?2)
                         ORDER BY last_access_ns ASC, chunk_id ASC
                         LIMIT ?3",
                    )
                    .map_err(|e| {
                        VfsError::Io(format!(
                            "prepare list_eviction_candidates_after keyset failed: {e}"
                        ))
                    })?;
                let rows = stmt
                    .query(params![
                        after_ns,
                        after_cid.as_bytes().as_slice(),
                        limit as i64
                    ])
                    .map_err(|e| {
                        VfsError::Io(format!(
                            "query list_eviction_candidates_after keyset failed: {e}"
                        ))
                    })?;
                decode_rows(rows)
            }
        }
    }

    /// List up to `limit` clean, unpinned `Chunk` candidates ordered least-recently-used first
    /// (`state = 0 AND is_pinned = 0 ORDER BY last_access_ns ASC, chunk_id ASC`).
    pub fn list_eviction_candidates(&self, limit: usize) -> Result<Vec<(ChunkId, u64)>, VfsError> {
        Ok(self
            .list_eviction_candidates_after(None, limit)?
            .into_iter()
            .map(|c| (c.chunk_id, c.disk_bytes))
            .collect())
    }

    /// Read the current `pin_sync_gen` from `local.db`'s `local_state`.
    pub fn pin_sync_gen(&self) -> Result<u64, VfsError> {
        let conn = self.local_db.lock();
        let gen_i64: i64 = conn
            .query_row(
                "SELECT pin_sync_gen FROM local_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| VfsError::Io(format!("query local_state.pin_sync_gen failed: {e}")))?;
        Ok(gen_i64.max(0) as u64)
    }

    /// Synchronize `local_chunks.is_pinned` in a single `local.db` transaction for chunks that
    /// transitioned `0 -> >0` (`newly_pinned`) or `>0 -> 0` (`newly_unpinned`), bump
    /// `local_state.pin_sync_gen`, update [`SpaceManager`] Clean pin counters, and return the
    /// deduplicated `newly_pinned` `ChunkId`s that were absent from `local_chunks` (zero `stat(2)`
    /// syscalls).
    pub fn sync_chunk_pin_states(
        &self,
        newly_pinned: &[ChunkId],
        newly_unpinned: &[ChunkId],
    ) -> Result<PinSyncOutcome, VfsError> {
        if newly_pinned.is_empty() && newly_unpinned.is_empty() {
            return Ok(PinSyncOutcome {
                pin_sync_gen: self.pin_sync_gen()?,
                newly_pinned_uncached: Vec::new(),
            });
        }

        let sm = self.space_manager();
        let outcome = {
            let mut conn = self.local_db.lock();
            let (transitions, new_gen, newly_pinned_uncached) =
                run_immediate_tx_with_retry(&mut conn, "sync_pins", |tx| {
                    let mut transitions: Vec<(u64, bool)> = Vec::new();
                    let mut newly_pinned_uncached: Vec<ChunkId> = Vec::new();
                    let mut uncached_seen: HashSet<ChunkId> = HashSet::new();
                    {
                        if !newly_pinned.is_empty() {
                            let mut pin_stmt = tx.prepare_cached(
                                "UPDATE local_chunks
                                 SET is_pinned = 1
                                 WHERE chunk_id = ?1 AND is_pinned = 0
                                 RETURNING disk_bytes, state",
                            )?;
                            let mut exists_stmt = tx
                                .prepare_cached("SELECT 1 FROM local_chunks WHERE chunk_id = ?1")?;
                            for cid in newly_pinned {
                                let cid_bytes = cid.as_bytes().as_slice();
                                if let Some((disk_bytes, state)) = pin_stmt
                                    .query_row([cid_bytes], |r| {
                                        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                                    })
                                    .optional()?
                                {
                                    if state == LOCAL_CHUNK_STATE_CLEAN {
                                        transitions.push((disk_bytes.max(0) as u64, true));
                                    }
                                } else if exists_stmt
                                    .query_row([cid_bytes], |r| r.get::<_, i64>(0))
                                    .optional()?
                                    .is_none()
                                    && uncached_seen.insert(*cid)
                                {
                                    newly_pinned_uncached.push(*cid);
                                }
                            }
                        }

                        if !newly_unpinned.is_empty() {
                            let mut unpin_stmt = tx.prepare_cached(
                                "UPDATE local_chunks
                                 SET is_pinned = 0
                                 WHERE chunk_id = ?1 AND is_pinned != 0
                                 RETURNING disk_bytes, state",
                            )?;
                            for cid in newly_unpinned {
                                if let Some((disk_bytes, state)) = unpin_stmt
                                    .query_row([cid.as_bytes().as_slice()], |r| {
                                        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                                    })
                                    .optional()?
                                    && state == LOCAL_CHUNK_STATE_CLEAN
                                {
                                    transitions.push((disk_bytes.max(0) as u64, false));
                                }
                            }
                        }
                    }
                    let gen_i64: i64 = tx.query_row(
                        "UPDATE local_state
                         SET pin_sync_gen = pin_sync_gen + 1
                         WHERE id = 1
                         RETURNING pin_sync_gen",
                        [],
                        |r| r.get(0),
                    )?;
                    Ok((transitions, gen_i64.max(0) as u64, newly_pinned_uncached))
                })?;

            if let Some(sm) = sm {
                for (bytes, now_pinned) in transitions {
                    sm.transition_clean_pin(bytes, now_pinned);
                }
            }
            PinSyncOutcome {
                pin_sync_gen: new_gen,
                newly_pinned_uncached,
            }
        };
        Ok(outcome)
    }

    /// Filter `chunk_ids` against `local.db`'s `local_chunks` table in a single lock acquisition,
    /// returning deduplicated `ChunkId`s (in input order) that are NOT present in `local_chunks`
    /// (zero `stat(2)` syscalls).
    pub fn filter_uncached_chunks_db(
        &self,
        chunk_ids: &[ChunkId],
    ) -> Result<Vec<ChunkId>, VfsError> {
        if chunk_ids.is_empty() {
            return Ok(Vec::new());
        }
        if chunk_ids.len() == 1 {
            return if self.is_chunk_cached_db(&chunk_ids[0])? {
                Ok(Vec::new())
            } else {
                Ok(vec![chunk_ids[0]])
            };
        }
        let mut conn = self.local_db.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| VfsError::Io(format!("begin filter_uncached_chunks_db tx failed: {e}")))?;
        let mut seen = HashSet::with_capacity(chunk_ids.len());
        let mut uncached = Vec::new();
        {
            let mut stmt = tx
                .prepare_cached("SELECT 1 FROM local_chunks WHERE chunk_id = ?1")
                .map_err(|e| {
                    VfsError::Io(format!("prepare filter_uncached_chunks_db failed: {e}"))
                })?;
            for &cid in chunk_ids {
                if !seen.insert(cid) {
                    continue;
                }
                let present: Option<i64> = stmt
                    .query_row([cid.as_bytes().as_slice()], |r| r.get(0))
                    .optional()
                    .map_err(|e| {
                        VfsError::Io(format!("query filter_uncached_chunks_db failed: {e}"))
                    })?;
                if present.is_none() {
                    uncached.push(cid);
                }
            }
        }
        Ok(uncached)
    }

    /// Returns `true` if `chunk_id` is currently recorded in `local.db`'s `local_chunks` table
    /// (zero `stat(2)` syscalls).
    pub fn is_chunk_cached_db(&self, chunk_id: &ChunkId) -> Result<bool, VfsError> {
        let conn = self.local_db.lock();
        let mut stmt = conn
            .prepare_cached("SELECT 1 FROM local_chunks WHERE chunk_id = ?1")
            .map_err(|e| VfsError::Io(format!("prepare is_chunk_cached_db failed: {e}")))?;
        let present: Option<i64> = stmt
            .query_row([chunk_id.as_bytes().as_slice()], |r| r.get(0))
            .optional()
            .map_err(|e| VfsError::Io(format!("query is_chunk_cached_db failed: {e}")))?;
        Ok(present.is_some())
    }

    /// Update `local_chunks.is_pinned` for `chunk_id` and keep [`SpaceManager`] counters in sync.
    pub fn set_chunk_pinned(&self, chunk_id: &ChunkId, is_pinned: bool) -> Result<bool, VfsError> {
        let sm = self.space_manager();
        let mut conn = self.local_db.lock();
        let (found, transition) =
            run_immediate_tx_with_retry(&mut conn, "set_chunk_pinned", |tx| {
                let target = i64::from(is_pinned);
                let cid_bytes = chunk_id.as_bytes().as_slice();
                if let Some((disk_bytes, state)) = tx
                    .query_row(
                        "UPDATE local_chunks
                         SET is_pinned = ?1
                         WHERE chunk_id = ?2 AND is_pinned != ?1
                         RETURNING disk_bytes, state",
                        params![target, cid_bytes],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                    )
                    .optional()?
                {
                    let transition = if state == LOCAL_CHUNK_STATE_CLEAN {
                        Some((disk_bytes.max(0) as u64, is_pinned))
                    } else {
                        None
                    };
                    return Ok((true, transition));
                }
                let present: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM local_chunks WHERE chunk_id = ?1",
                        [cid_bytes],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok((present.is_some(), None))
            })?;
        if let Some((bytes, now_pinned)) = transition
            && let Some(sm) = sm
        {
            sm.transition_clean_pin(bytes, now_pinned);
        }
        Ok(found)
    }

    /// Returns `true` if `chunk_id`'s file currently exists in `Local Cache` on disk.
    pub fn is_chunk_cached(&self, chunk_id: &ChunkId) -> bool {
        self.chunk_path(chunk_id).exists()
    }

    /// Evict a batch of Clean, unpinned, non-open `Chunk`s in a single `local.db` `IMMEDIATE`
    /// transaction, stopping early once `max_bytes` (if `Some`) have been freed or
    /// `should_stop()` returns `true`.
    ///
    /// Strictly preserves `ADR-0008` per candidate under its `open_chunk_refs` stripe write lock:
    /// `active == 0` -> `data_cache.evict` -> `fd_cache.evict` -> `unlink(2)` -> batched
    /// `DELETE ... RETURNING disk_bytes` in `local.db` -> exact `SpaceManager::sub_clean`.
    /// Lock hierarchy: `in_flight_writes` -> `local_db` -> `open_chunk_refs[stripe].gate`.
    pub fn evict_clean_chunks_batch(
        &self,
        chunk_ids: &[ChunkId],
        max_bytes: Option<u64>,
        should_stop: impl Fn() -> bool,
    ) -> Result<BatchEvictOutcome, VfsError> {
        if chunk_ids.is_empty() || max_bytes == Some(0) || should_stop() {
            return Ok(BatchEvictOutcome::default());
        }

        let unique_ids: Vec<ChunkId> = if chunk_ids.len() == 1 {
            vec![chunk_ids[0]]
        } else {
            let mut seen = HashSet::with_capacity(chunk_ids.len());
            chunk_ids
                .iter()
                .copied()
                .filter(|cid| seen.insert(*cid))
                .collect()
        };

        let in_flight = self.in_flight_writes.lock();
        let sm = self.space_manager();
        let mut outcome = BatchEvictOutcome::default();
        let mut evicted_cids: Vec<ChunkId> = Vec::with_capacity(unique_ids.len());
        let mut unlink_err: Option<VfsError> = None;

        {
            let mut conn = self.local_db.lock();
            with_immediate_tx_retry(&mut conn, "evict_clean_chunks_batch", |tx| {
                {
                    let mut select_stmt = tx
                        .prepare_cached(
                            "SELECT state, is_pinned FROM local_chunks WHERE chunk_id = ?1",
                        )
                        .map_err(|e| {
                            VfsError::Io(format!("prepare evict_clean_chunks_batch select: {e}"))
                        })?;
                    let mut delete_stmt = tx
                        .prepare_cached(
                            "DELETE FROM local_chunks
                             WHERE chunk_id = ?1 AND state = 0 AND is_pinned = 0
                             RETURNING disk_bytes",
                        )
                        .map_err(|e| {
                            VfsError::Io(format!("prepare evict_clean_chunks_batch delete: {e}"))
                        })?;

                    for &cid in &unique_ids {
                        if should_stop() {
                            break;
                        }
                        if max_bytes.is_some_and(|limit| outcome.bytes_freed >= limit) {
                            break;
                        }
                        if in_flight.contains_key(&cid) {
                            outcome.chunks_skipped += 1;
                            continue;
                        }

                        let row: Option<(i64, i64)> = select_stmt
                            .query_row([cid.as_bytes().as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
                            .optional()
                            .map_err(|e| {
                                VfsError::Io(format!("query evict_clean_chunks_batch failed: {e}"))
                            })?;
                        if !matches!(row, Some((LOCAL_CHUNK_STATE_CLEAN, 0))) {
                            outcome.chunks_skipped += 1;
                            continue;
                        }

                        let ref_stripe = &self.open_chunk_refs[Self::ref_stripe_index(&cid)];
                        let refs_guard = ref_stripe.gate.write();
                        if ref_stripe.active.load(Ordering::Acquire) > 0 {
                            outcome.chunks_skipped += 1;
                            continue;
                        }

                        // ADR-0008 / DESIGN.md §6: ALWAYS evict RAM + FD caches strictly BEFORE unlink(2).
                        self.data_cache.evict(&cid);
                        self.fd_cache.evict(&cid);
                        let path = self.chunk_path(&cid);
                        let remove_res = fs::remove_file(&path);
                        drop(refs_guard);

                        match remove_res {
                            Ok(()) => {}
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => {
                                unlink_err = Some(VfsError::Io(format!(
                                    "evict unlink chunk {} failed: {e}",
                                    cid.to_hex()
                                )));
                                break;
                            }
                        }

                        let deleted_bytes: Option<i64> = delete_stmt
                            .query_row([cid.as_bytes().as_slice()], |r| r.get(0))
                            .optional()
                            .map_err(|e| {
                                VfsError::Io(format!("delete evicted local_chunks row failed: {e}"))
                            })?;
                        if let Some(bytes) = deleted_bytes {
                            let freed = bytes.max(0) as u64;
                            outcome.chunks_evicted += 1;
                            outcome.bytes_freed = outcome.bytes_freed.saturating_add(freed);
                            evicted_cids.push(cid);
                        } else {
                            outcome.chunks_skipped += 1;
                        }
                    }
                }

                if !evicted_cids.is_empty() {
                    tx.commit().map_err(|e| {
                        VfsError::Io(format!("commit evict_clean_chunks_batch failed: {e}"))
                    })?;
                }
                Ok(())
            })?;

            // Update `SpaceManager` while still holding `local_db.lock()` and `in_flight_writes`
            // so concurrent `sync_chunk_pin_states` / `write_clean_chunk` cannot reorder deltas.
            if outcome.bytes_freed > 0
                && let Some(sm) = sm
            {
                sm.sub_clean(outcome.bytes_freed, false);
            }
        }

        drop(in_flight);

        // Clear any stale coalesced access timestamps for evicted chunks.
        for cid in &evicted_cids {
            self.access_touches[Self::access_shard_index(cid)]
                .lock()
                .remove(cid);
        }

        if let Some(err) = unlink_err {
            return Err(err);
        }
        Ok(outcome)
    }

    /// Evict a single Clean, unpinned `Chunk` from `Local Cache` if not held in `open_chunk_refs`
    /// or `in_flight_writes`.
    ///
    /// Enforces DESIGN.md §6 ordering: **ALWAYS calls `data_cache.evict(&chunk_id)` and
    /// `fd_cache.evict(&chunk_id)` BEFORE `fs::remove_file(&path)`** while holding the chunk's
    /// `open_chunk_refs` stripe write lock so no concurrent reader can re-insert an unlinked FD
    /// into `ChunkFdCache`.
    ///
    /// Returns `Ok(Some(freed_bytes))` if evicted, or `Ok(None)` if skipped (Dirty, Pinned,
    /// actively open for read, in-flight write, or absent).
    pub fn evict_clean_chunk(&self, chunk_id: &ChunkId) -> Result<Option<u64>, VfsError> {
        let outcome = self.evict_clean_chunks_batch(&[*chunk_id], None, || false)?;
        if outcome.chunks_evicted > 0 {
            Ok(Some(outcome.bytes_freed))
        } else {
            Ok(None)
        }
    }

    /// Reconcile `local_chunks` and on-disk `chunks/<ab>/<hex>` files against `meta.db`'s `chunks`
    /// table on mount startup (DESIGN.md §3.2):
    /// - `pack_id IS NOT NULL` => Clean (`state = 0, dirty_since_ns = NULL`)
    /// - `pack_id IS NULL` => Dirty (`state = 1`)
    /// - `is_pinned` synced from `meta.db`'s `chunks.pinned_refcount > 0`
    /// - `local_chunks` rows whose backing file is missing on disk are pruned
    /// - Chunks missing from `meta.db` => evict from FD cache, unlink file, remove `local_chunks` row.
    pub fn reconcile_with_meta(
        &self,
        meta_chunks: &HashMap<ChunkId, MetaChunkState>,
        now_ns: i64,
    ) -> Result<ReconcileStats, VfsError> {
        self.reconcile_with_meta_streaming(now_ns, |sink| {
            for (&cid, &state) in meta_chunks {
                sink(cid, state)?;
            }
            Ok(())
        })
    }

    /// Streaming variant of [`Self::reconcile_with_meta`] that feeds `meta.db`'s chunk states
    /// through a callback without materializing a full-volume `HashMap<ChunkId, MetaChunkState>`
    /// in RAM. Only host-local `local_chunks` rows and on-disk Local Cache entries are held.
    pub fn reconcile_with_meta_streaming<F>(
        &self,
        now_ns: i64,
        stream_meta: F,
    ) -> Result<ReconcileStats, VfsError>
    where
        F: FnOnce(
            &mut dyn FnMut(ChunkId, MetaChunkState) -> Result<(), VfsError>,
        ) -> Result<(), VfsError>,
    {
        let mut stats = ReconcileStats::default();
        let mut to_mark_clean: Vec<ChunkId> = Vec::new();
        let mut to_mark_dirty: Vec<ChunkId> = Vec::new();
        let mut to_update_pin: Vec<(ChunkId, bool)> = Vec::new();
        let mut orphans_in_db: Vec<ChunkId> = Vec::new();
        let mut missing_files_in_db: Vec<ChunkId> = Vec::new();

        // Snapshot `local_chunks` into memory and release `local_db.lock()` BEFORE walking the
        // filesystem (zero `stat(2)`/`exists()` syscalls under the mutex).
        let mut seen_in_db: HashMap<ChunkId, (i64, bool)> = HashMap::new();
        {
            let conn = self.local_db.lock();
            let mut stmt = conn
                .prepare("SELECT chunk_id, state, is_pinned FROM local_chunks")
                .map_err(|e| VfsError::Io(format!("prepare reconcile query failed: {e}")))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| VfsError::Io(format!("query reconcile failed: {e}")))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| VfsError::Io(format!("row reconcile failed: {e}")))?
            {
                let blob: Vec<u8> = r
                    .get(0)
                    .map_err(|e| VfsError::Io(format!("reconcile chunk_id failed: {e}")))?;
                let Ok(arr) = <[u8; 32]>::try_from(blob) else {
                    continue;
                };
                let cid = ChunkId::from_bytes(arr);
                let state: i64 = r
                    .get(1)
                    .map_err(|e| VfsError::Io(format!("reconcile state failed: {e}")))?;
                let local_pinned: bool = r
                    .get::<_, i64>(2)
                    .map_err(|e| VfsError::Io(format!("reconcile is_pinned failed: {e}")))?
                    != 0;
                seen_in_db.insert(cid, (state, local_pinned));
            }
        }

        // Single-pass `d_type` walk of `chunks/<ab>/<hex>` (via `DirEntry::file_type()`, falling
        // back to `stat(2)` only on `DT_UNKNOWN` or symlinks) to remove structurally invalid files
        // and record valid on-disk Local Cache entries with their byte lengths.
        let is_lower_hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let mut disk_files: HashMap<ChunkId, u64> = HashMap::with_capacity(seen_in_db.len());
        if let Ok(buckets) = fs::read_dir(&self.chunks_dir) {
            for bucket in buckets.flatten() {
                let Ok(bucket_ft) = bucket.file_type() else {
                    continue;
                };
                let bucket_path = bucket.path();
                let is_dir = if bucket_ft.is_dir() {
                    true
                } else if bucket_ft.is_symlink() {
                    fs::metadata(&bucket_path).is_ok_and(|m| m.is_dir())
                } else {
                    false
                };
                if !is_dir {
                    continue;
                }
                let bucket_file_name = bucket.file_name();
                let Some(bucket_name) = bucket_file_name.to_str() else {
                    continue;
                };
                if bucket_name.len() == 2
                    && is_lower_hex(bucket_name)
                    && let Ok(bucket_byte) = u8::from_str_radix(bucket_name, 16)
                {
                    self.bucket_created[bucket_byte as usize].store(true, Ordering::Relaxed);
                }
                let Ok(files) = fs::read_dir(&bucket_path) else {
                    continue;
                };
                for entry in files.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    let mut symlink_meta: Option<fs::Metadata> = None;
                    if ft.is_symlink() {
                        let path = entry.path();
                        match fs::metadata(&path) {
                            Ok(meta) if meta.is_file() => {
                                symlink_meta = Some(meta);
                            }
                            _ => {
                                let _ = fs::remove_file(&path);
                                stats.orphans_removed += 1;
                                continue;
                            }
                        }
                    } else if !ft.is_file() {
                        continue;
                    }
                    let file_name = entry.file_name();
                    let Some(name) = file_name.to_str() else {
                        continue;
                    };
                    if name.len() != 64 || !is_lower_hex(name) || bucket_name != &name[..2] {
                        let _ = fs::remove_file(entry.path());
                        stats.orphans_removed += 1;
                        continue;
                    }
                    let Ok(bytes) = hex::decode(name) else {
                        let _ = fs::remove_file(entry.path());
                        stats.orphans_removed += 1;
                        continue;
                    };
                    let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
                        let _ = fs::remove_file(entry.path());
                        stats.orphans_removed += 1;
                        continue;
                    };
                    let cid = ChunkId::from_bytes(arr);
                    // Preserve the `d_type` fast path: already-indexed chunks never need a
                    // `stat(2)` because `disk_bytes` is only consumed for unindexed backfills.
                    let disk_bytes = if seen_in_db.contains_key(&cid) {
                        0
                    } else {
                        match symlink_meta {
                            Some(meta) => meta.len(),
                            None => entry.metadata().map(|m| m.len()).unwrap_or(0),
                        }
                    };
                    disk_files.insert(cid, disk_bytes);
                }
            }
        }

        // Stream `meta.db` chunk states against host-local rows and disk files: only chunks
        // actually present in the Local Cache touch `seen_in_db` or are retained in memory.
        let mut disk_backfill: Vec<(ChunkId, u64, MetaChunkState)> = Vec::new();
        {
            let mut on_meta = |cid: ChunkId, meta_state: MetaChunkState| -> Result<(), VfsError> {
                if let Some(disk_bytes) = disk_files.remove(&cid) {
                    if let Some((state, local_pinned)) = seen_in_db.remove(&cid) {
                        if meta_state.is_packed {
                            if state != LOCAL_CHUNK_STATE_CLEAN {
                                to_mark_clean.push(cid);
                            }
                        } else if state != LOCAL_CHUNK_STATE_DIRTY {
                            to_mark_dirty.push(cid);
                        }
                        if local_pinned != meta_state.is_pinned {
                            to_update_pin.push((cid, meta_state.is_pinned));
                        }
                    } else {
                        disk_backfill.push((cid, disk_bytes, meta_state));
                    }
                } else if seen_in_db.remove(&cid).is_some() {
                    missing_files_in_db.push(cid);
                }
                Ok(())
            };
            stream_meta(&mut on_meta)?;
        }

        // Any local row left in `seen_in_db` has no `meta.db` chunk row.
        orphans_in_db.extend(seen_in_db.into_keys());
        // Any disk file left in `disk_files` has no `meta.db` chunk row and is an orphan.
        for (cid, _) in disk_files {
            self.data_cache.evict(&cid);
            self.fd_cache.evict(&cid);
            let _ = fs::remove_file(self.chunk_path(&cid));
            stats.orphans_removed += 1;
        }

        if !orphans_in_db.is_empty() {
            // Note: some orphan files may already have been unlinked in the disk scan above;
            // `delete_chunks` ignores `NotFound` and cleans up `local_chunks` rows.
            self.delete_chunks(&orphans_in_db)?;
        }

        if !missing_files_in_db.is_empty() {
            stats.missing_files_pruned = missing_files_in_db.len();
            self.delete_chunks(&missing_files_in_db)?;
        }

        if !to_mark_clean.is_empty()
            || !to_mark_dirty.is_empty()
            || !to_update_pin.is_empty()
            || !disk_backfill.is_empty()
        {
            let mut conn = self.local_db.lock();
            let (marked_clean, marked_dirty, pin_states_updated) =
                run_immediate_tx_with_retry(&mut conn, "reconcile", |tx| {
                    let mut marked_clean = 0usize;
                    let mut marked_dirty = 0usize;
                    let mut pin_states_updated = 0usize;

                    let mut clean_stmt = tx.prepare_cached(
                        "UPDATE local_chunks
                         SET state = ?1, dirty_since_ns = NULL
                         WHERE chunk_id = ?2",
                    )?;
                    for cid in &to_mark_clean {
                        clean_stmt
                            .execute(params![LOCAL_CHUNK_STATE_CLEAN, cid.as_bytes().as_slice()])?;
                        marked_clean += 1;
                    }

                    let mut dirty_stmt = tx.prepare_cached(
                        "UPDATE local_chunks
                         SET state = ?1, dirty_since_ns = COALESCE(dirty_since_ns, ?2)
                         WHERE chunk_id = ?3",
                    )?;
                    for cid in &to_mark_dirty {
                        dirty_stmt.execute(params![
                            LOCAL_CHUNK_STATE_DIRTY,
                            now_ns,
                            cid.as_bytes().as_slice()
                        ])?;
                        marked_dirty += 1;
                    }

                    let mut pin_stmt = tx.prepare_cached(
                        "UPDATE local_chunks SET is_pinned = ?1 WHERE chunk_id = ?2",
                    )?;
                    for &(cid, is_pinned) in &to_update_pin {
                        pin_stmt
                            .execute(params![i64::from(is_pinned), cid.as_bytes().as_slice()])?;
                        pin_states_updated += 1;
                    }
                    if pin_states_updated > 0 {
                        tx.execute(
                            "UPDATE local_state SET pin_sync_gen = pin_sync_gen + 1 WHERE id = 1",
                            [],
                        )?;
                    }

                    let mut insert_stmt = tx.prepare_cached(
                        "INSERT OR IGNORE INTO local_chunks
                         (chunk_id, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )?;
                    for (cid, disk_bytes, meta_state) in &disk_backfill {
                        let (state, dirty_since) = if meta_state.is_packed {
                            (LOCAL_CHUNK_STATE_CLEAN, None)
                        } else {
                            (LOCAL_CHUNK_STATE_DIRTY, Some(now_ns))
                        };
                        insert_stmt.execute(params![
                            cid.as_bytes().as_slice(),
                            *disk_bytes as i64,
                            state,
                            i64::from(meta_state.is_pinned),
                            now_ns,
                            dirty_since,
                        ])?;
                    }
                    Ok((marked_clean, marked_dirty, pin_states_updated))
                })?;
            stats.marked_clean += marked_clean;
            stats.marked_dirty += marked_dirty;
            stats.pin_states_updated += pin_states_updated;
        }

        Ok(stats)
    }

    /// Evict `chunk_id` from the FD cache **before** unlinking its file and removing its
    /// `local_chunks` row. Holds `in_flight_writes.lock()` across check + evict + unlink +
    /// `local_chunks` delete so no concurrent seal can observe `dst_path.exists() == true`
    /// for a chunk being unlinked.
    pub fn delete_chunks(&self, chunk_ids: &[ChunkId]) -> Result<(), VfsError> {
        if chunk_ids.is_empty() {
            return Ok(());
        }
        let in_flight = self.in_flight_writes.lock();
        self.delete_chunks_locked(&in_flight, chunk_ids)
    }

    fn delete_chunks_locked(
        &self,
        in_flight: &HashMap<ChunkId, usize>,
        chunk_ids: &[ChunkId],
    ) -> Result<(), VfsError> {
        if chunk_ids.is_empty() {
            return Ok(());
        }

        let to_delete: Vec<ChunkId> = chunk_ids
            .iter()
            .copied()
            .filter(|cid| !in_flight.contains_key(cid))
            .collect();
        if to_delete.is_empty() {
            return Ok(());
        }

        let mut unlinked: Vec<ChunkId> = Vec::with_capacity(to_delete.len());
        let mut first_err: Option<VfsError> = None;

        for chunk_id in &to_delete {
            // Hold the chunk's `open_chunk_refs` stripe write lock across `data_cache.evict` +
            // `fd_cache.evict` + `fs::remove_file` so a concurrent reader in
            // `ChunkFdCache::get_or_open` or `read_chunk_all` cannot open and re-insert an
            // already-unlinked FD or payload between `evict` and `remove_file` (`ADR-0008`).
            let ref_stripe = &self.open_chunk_refs[Self::ref_stripe_index(chunk_id)];
            let _refs_guard = ref_stripe.gate.write();
            // DESIGN.md §6: ALWAYS evict/close from RAM + FD cache BEFORE unlink()!
            self.data_cache.evict(chunk_id);
            self.fd_cache.evict(chunk_id);
            let path = self.chunk_path(chunk_id);
            match fs::remove_file(&path) {
                Ok(()) => unlinked.push(*chunk_id),
                Err(e) if e.kind() == io::ErrorKind::NotFound => unlinked.push(*chunk_id),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(VfsError::Io(format!(
                            "unlink chunk {} failed: {e}",
                            chunk_id.to_hex()
                        )));
                    }
                }
            }
        }

        if !unlinked.is_empty() {
            let sm = self.space_manager();
            let mut conn = self.local_db.lock();
            let removed_deltas = run_immediate_tx_with_retry(&mut conn, "delete_chunks", |tx| {
                let mut removed_deltas: Vec<(u64, i64, bool)> = Vec::new();
                let mut select_stmt = tx.prepare_cached(
                    "SELECT disk_bytes, state, is_pinned FROM local_chunks WHERE chunk_id = ?1",
                )?;
                let mut stmt = tx.prepare_cached("DELETE FROM local_chunks WHERE chunk_id = ?1")?;
                for chunk_id in &unlinked {
                    if let Some((disk_bytes, state, is_pinned)) = select_stmt
                        .query_row([chunk_id.as_bytes().as_slice()], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, i64>(2)?,
                            ))
                        })
                        .optional()?
                    {
                        removed_deltas.push((disk_bytes.max(0) as u64, state, is_pinned != 0));
                    }
                    stmt.execute([chunk_id.as_bytes().as_slice()])?;
                }
                Ok(removed_deltas)
            })?;

            if let Some(sm) = sm {
                for (bytes, state, is_pinned) in removed_deltas {
                    if state == LOCAL_CHUNK_STATE_DIRTY {
                        sm.sub_dirty(bytes);
                    } else {
                        sm.sub_clean(bytes, is_pinned);
                    }
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Record or update an active working file row (and its serialized staging metadata) in `local.db`.
    pub fn upsert_active_write_file(
        &self,
        inode: InodeId,
        rel_path: &str,
        dirty_since_ns: i64,
        stage_meta_json: Option<&str>,
    ) -> Result<(), VfsError> {
        let mut conn = self.local_db.lock();
        run_immediate_tx_with_retry(&mut conn, "upsert active_write_files", |tx| {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO active_write_files (inode, rel_path, dirty_since_ns, stage_meta)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(inode) DO UPDATE SET
                     rel_path = excluded.rel_path,
                     stage_meta = excluded.stage_meta",
            )?;
            stmt.execute(params![
                inode.0 as i64,
                rel_path,
                dirty_since_ns,
                stage_meta_json
            ])?;
            Ok(())
        })
    }

    /// Remove an inode's row from `active_write_files`.
    pub fn remove_active_write_file(&self, inode: InodeId) -> Result<(), VfsError> {
        let mut conn = self.local_db.lock();
        run_immediate_tx_with_retry(&mut conn, "delete active_write_files", |tx| {
            let mut stmt = tx.prepare_cached("DELETE FROM active_write_files WHERE inode = ?1")?;
            stmt.execute([inode.0 as i64])?;
            Ok(())
        })
    }

    /// Remove multiple inodes' rows from `active_write_files` in a single `local.db` transaction.
    pub fn remove_active_write_files_batch(&self, inodes: &[InodeId]) -> Result<(), VfsError> {
        if inodes.is_empty() {
            return Ok(());
        }
        let mut conn = self.local_db.lock();
        run_immediate_tx_with_retry(&mut conn, "delete active_write_files batch", |tx| {
            let mut stmt = tx.prepare_cached("DELETE FROM active_write_files WHERE inode = ?1")?;
            for inode in inodes {
                stmt.execute([inode.0 as i64])?;
            }
            Ok(())
        })
    }

    /// List all `active_write_files` rows in `local.db`.
    pub fn list_active_write_files(&self) -> Result<Vec<ActiveWriteFile>, VfsError> {
        let conn = self.local_db.lock();
        let mut stmt = conn
            .prepare("SELECT inode, rel_path, dirty_since_ns, stage_meta FROM active_write_files")
            .map_err(|e| VfsError::Io(format!("query active_write_files failed: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ActiveWriteFile {
                    inode: InodeId(r.get::<_, i64>(0)? as u64),
                    rel_path: r.get::<_, String>(1)?,
                    dirty_since_ns: r.get::<_, i64>(2)?,
                    stage_meta: r.get::<_, Option<String>>(3)?,
                })
            })
            .map_err(|e| VfsError::Io(format!("map active_write_files failed: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| VfsError::Io(format!("row active_write_files failed: {e}")))?);
        }
        Ok(out)
    }
}

fn run_immediate_tx_with_retry<T>(
    conn: &mut Connection,
    context: &str,
    mut f: impl FnMut(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
) -> Result<T, VfsError> {
    const MAX_ATTEMPTS: usize = 5;
    let mut backoff_ms = 5u64;
    for attempt in 1..=MAX_ATTEMPTS {
        let res = (|| -> rusqlite::Result<T> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let out = f(&tx)?;
            tx.commit()?;
            Ok(out)
        })();
        match res {
            Ok(val) => return Ok(val),
            Err(e)
                if matches!(
                    e.sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                ) && attempt < MAX_ATTEMPTS =>
            {
                std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(100);
            }
            Err(e) => return Err(VfsError::Io(format!("local.db {context} failed: {e}"))),
        }
    }
    unreachable!("retry loop always returns on MAX_ATTEMPTS")
}

/// Begin an `IMMEDIATE` transaction with busy-retry before executing `f` at most once (safe
/// when `f` performs non-idempotent filesystem side effects like `rename` or `unlink`).
fn with_immediate_tx_retry<T>(
    conn: &mut Connection,
    context: &str,
    f: impl FnOnce(rusqlite::Transaction<'_>) -> Result<T, VfsError>,
) -> Result<T, VfsError> {
    const MAX_ATTEMPTS: usize = 5;
    let mut backoff_ms = 5u64;
    for attempt in 1..=MAX_ATTEMPTS {
        match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => return f(tx),
            Err(e)
                if matches!(
                    e.sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                ) && attempt < MAX_ATTEMPTS =>
            {
                std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(100);
            }
            Err(e) => {
                return Err(VfsError::Io(format!(
                    "local.db begin {context} failed: {e}"
                )));
            }
        }
    }
    unreachable!("retry loop always returns on MAX_ATTEMPTS")
}

fn sync_chunk_file(file: &File, mode: ChunkSyncMode) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if mode == ChunkSyncMode::Barrier {
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor; `F_BARRIERFSYNC` takes no args.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        // Fall back to sync_data if the underlying FS does not support F_BARRIERFSYNC.
        if err.raw_os_error() != Some(libc::ENOTSUP) && err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
    }
    let _ = mode;
    file.sync_data()
}

fn sweep_dir_entries(dir: &Path) -> Result<(), VfsError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(VfsError::Io(format!("read_dir({}): {e}", dir.display()))),
    };
    for entry in entries {
        let entry = entry.map_err(|e| VfsError::Io(format!("read_dir entry: {e}")))?;
        let path = entry.path();
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

/// Read exactly `len` bytes from `file` at `offset` directly into `buf`'s unfilled region
/// using `pread(2)`, without requiring `buf` to be pre-zeroed.
pub(crate) fn pread_exact_into_read_buf(
    file: &File,
    offset: u64,
    buf: &mut ReadBuf<'_>,
    len: usize,
) -> io::Result<()> {
    if len > buf.remaining() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pread length exceeds ReadBuf remaining capacity",
        ));
    }
    let fd = file.as_raw_fd();
    let mut filled = 0usize;
    while filled < len {
        let cur_off = offset
            .checked_add(filled as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pread offset overflow"))?;
        let c_off = libc::off_t::try_from(cur_off)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pread off_t overflow"))?;
        // Clamp each single `pread` to `i32::MAX` (macOS rejects `nbyte > INT_MAX` with `EINVAL`).
        let to_read = (len - filled).min(i32::MAX as usize);
        let rc = {
            // SAFETY: `unfilled_mut()` exposes writable `MaybeUninit<u8>` bytes for `buf`;
            // we only pass initialized bytes written by `libc::pread` and never write uninit
            // back over previously initialized memory. `to_read <= unfilled.len()`.
            let unfilled = unsafe { buf.unfilled_mut() };
            debug_assert!(to_read <= unfilled.len());
            // SAFETY: `fd` is a valid open file descriptor borrowed from `file`, and
            // `unfilled.as_mut_ptr()` is valid for `to_read` writable bytes.
            unsafe {
                libc::pread(
                    fd,
                    unfilled.as_mut_ptr().cast::<libc::c_void>(),
                    to_read,
                    c_off,
                )
            }
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in pread",
            ));
        }
        let n = rc as usize;
        if n > to_read {
            return Err(io::Error::other("pread returned more bytes than requested"));
        }
        // SAFETY: `libc::pread` initialized the first `n` bytes of `buf`'s unfilled region.
        unsafe {
            buf.assume_init(n);
        }
        buf.advance(n);
        filled += n;
    }
    Ok(())
}

/// Read the entire contents of an already-opened `Chunk` file via positional `pread` without
/// mutating file offsets.
fn read_chunk_file_to_vec(chunk_id: &ChunkId, file: &File) -> Result<Vec<u8>, VfsError> {
    let len = file
        .metadata()
        .map_err(|e| VfsError::Io(format!("stat chunk {} failed: {e}", chunk_id.to_hex())))?
        .len() as usize;
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        match file.read_at(&mut buf[filled..], filled as u64) {
            Ok(0) => {
                return Err(VfsError::Io(format!(
                    "unexpected EOF reading chunk {} at offset {filled}",
                    chunk_id.to_hex()
                )));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(VfsError::Io(format!(
                    "pread chunk {} failed: {e}",
                    chunk_id.to_hex()
                )));
            }
        }
    }
    Ok(buf)
}

#[cfg(test)]
mod pread_tests {
    use std::mem::MaybeUninit;

    use super::*;

    #[test]
    fn pread_exact_into_read_buf_populates_uninit_and_handles_eof() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("sample.bin");
        let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &payload).unwrap();
        let file = File::open(&path).unwrap();

        // Fill backing storage with a non-zero sentinel wrapped in MaybeUninit to prove
        // pread writes every requested byte without pre-zeroing and leaves trailing bytes intact.
        let mut backing = vec![MaybeUninit::new(0xDDu8); 4096];
        let mut rb = ReadBuf::uninit(&mut backing);
        pread_exact_into_read_buf(&file, 1234, &mut rb, 3000).unwrap();
        assert_eq!(rb.filled().len(), 3000);
        assert_eq!(rb.filled(), &payload[1234..4234]);

        // Zero-length read succeeds without advancing.
        pread_exact_into_read_buf(&file, 0, &mut rb, 0).unwrap();
        assert_eq!(rb.filled().len(), 3000);
        // Trailing bytes beyond 3000 must still hold the untouched 0xDD sentinel.
        // SAFETY: `backing` was explicitly initialized with `0xDD` above.
        assert_eq!(unsafe { backing[3000].assume_init() }, 0xDD);

        // Requesting past EOF returns UnexpectedEof.
        let mut eof_backing = [MaybeUninit::<u8>::uninit(); 64];
        let mut eof_rb = ReadBuf::uninit(&mut eof_backing);
        let err = pread_exact_into_read_buf(&file, 9990, &mut eof_rb, 32).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Requesting more than remaining capacity returns InvalidInput.
        let mut small = [MaybeUninit::<u8>::uninit(); 8];
        let mut small_rb = ReadBuf::uninit(&mut small);
        let err = pread_exact_into_read_buf(&file, 0, &mut small_rb, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}

#[cfg(test)]
mod dirty_since_tests {
    use std::time::Instant;

    use super::*;

    fn test_chunk_id(seed: u64) -> ChunkId {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&seed.to_le_bytes());
        ChunkId::from_bytes(bytes)
    }

    fn explain_plan(conn: &Connection, sql: &str) -> Vec<String> {
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("prepare EQP");
        stmt.query_map([], |r| r.get::<_, String>(3))
            .expect("query EQP")
            .map(|r| r.expect("EQP row"))
            .collect()
    }

    #[test]
    fn dirty_since_for_chunks_uses_pk_lookup_and_matches_list_dirty_chunks() {
        let dir = tempfile::TempDir::new().unwrap();
        let cache = LocalCache::open(dir.path(), 1_000).unwrap();

        // Empty input short-circuits cleanly.
        assert_eq!(
            cache.dirty_since_for_chunks(&[]).unwrap(),
            Vec::<i64>::new()
        );

        const CLEAN_COUNT: u64 = 10_000;
        let dirty_specs: &[(u64, Option<i64>)] = &[
            (100_000, Some(-50)),
            (100_001, Some(0)),
            (100_002, Some(1_000_000)),
            (100_003, Some(2_000_000)),
            (100_004, Some(3_000_000)),
            (100_005, Some(4_000_000)),
            (100_006, Some(5_000_000)),
            (100_007, Some(6_000_000)),
            (100_008, None),
            (100_009, None),
        ];

        {
            let mut conn = cache.local_db.lock();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            {
                let mut ins = tx
                    .prepare(
                        "INSERT INTO local_chunks
                         (chunk_id, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns)
                         VALUES (?1, 4096, ?2, 0, 1000, ?3)",
                    )
                    .unwrap();
                for i in 0..CLEAN_COUNT {
                    let cid = test_chunk_id(i);
                    ins.execute(params![
                        cid.as_bytes().as_slice(),
                        LOCAL_CHUNK_STATE_CLEAN,
                        Option::<i64>::None
                    ])
                    .unwrap();
                }
                for &(seed, dirty_since) in dirty_specs {
                    let cid = test_chunk_id(seed);
                    ins.execute(params![
                        cid.as_bytes().as_slice(),
                        LOCAL_CHUNK_STATE_DIRTY,
                        dirty_since
                    ])
                    .unwrap();
                }
            }
            tx.commit().unwrap();

            let before_plan = explain_plan(
                &conn,
                "SELECT chunk_id, disk_bytes, COALESCE(dirty_since_ns, 0)
                 FROM local_chunks
                 WHERE state = 1
                 ORDER BY COALESCE(dirty_since_ns, 0) ASC",
            );
            let after_plan = explain_plan(
                &conn,
                "SELECT COALESCE(dirty_since_ns, 0)
                 FROM local_chunks
                 WHERE chunk_id = X'00' AND state = 1",
            );

            eprintln!("BEFORE EQP: {before_plan:?}");
            eprintln!("AFTER  EQP: {after_plan:?}");

            assert!(
                before_plan.iter().any(|l| l.contains("SCAN local_chunks")),
                "expected full scan in BEFORE plan, got: {before_plan:?}"
            );
            assert!(
                before_plan
                    .iter()
                    .any(|l| l.contains("USE TEMP B-TREE FOR ORDER BY")),
                "expected temp B-tree sort in BEFORE plan, got: {before_plan:?}"
            );
            assert!(
                after_plan
                    .iter()
                    .any(|l| l.contains("SEARCH local_chunks USING PRIMARY KEY")),
                "expected PRIMARY KEY search in AFTER plan, got: {after_plan:?}"
            );
            assert!(
                !after_plan.iter().any(|l| l.contains("SCAN")),
                "unexpected SCAN in AFTER plan: {after_plan:?}"
            );
            assert!(
                !after_plan.iter().any(|l| l.contains("TEMP B-TREE")),
                "unexpected TEMP B-TREE in AFTER plan: {after_plan:?}"
            );
        }

        // Query all 10 dirty chunks + 1 clean chunk (desynced state=0) + 1 missing chunk.
        let mut query_ids: Vec<ChunkId> = dirty_specs
            .iter()
            .map(|&(seed, _)| test_chunk_id(seed))
            .collect();
        query_ids.push(test_chunk_id(42)); // clean row (state = 0)
        query_ids.push(test_chunk_id(999_999)); // missing row

        let before_rows = cache.list_dirty_chunks().unwrap();
        let before_map: HashMap<ChunkId, i64> = before_rows
            .into_iter()
            .map(|r| (r.chunk_id, r.dirty_since_ns))
            .collect();
        let expected: Vec<i64> = query_ids
            .iter()
            .map(|cid| before_map.get(cid).copied().unwrap_or(0))
            .collect();

        let actual = cache.dirty_since_for_chunks(&query_ids).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual[0], -50);
        assert_eq!(actual[8], 0); // dirty with NULL dirty_since_ns
        assert_eq!(actual[10], 0); // clean row (state = 0)
        assert_eq!(actual[11], 0); // missing row

        // Microbenchmark measurement over 50 iterations (printed with --nocapture).
        let iters = 50u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            let _ = cache.list_dirty_chunks().unwrap();
        }
        let before_us = t0.elapsed().as_micros();

        let t1 = Instant::now();
        for _ in 0..iters {
            let _ = cache.dirty_since_for_chunks(&query_ids).unwrap();
        }
        let after_us = t1.elapsed().as_micros();
        eprintln!(
            "10k clean + 10 dirty ({iters} iters): BEFORE list_dirty_chunks={before_us}us ({:.1}us/call), AFTER dirty_since_for_chunks={after_us}us ({:.1}us/call)",
            before_us as f64 / f64::from(iters),
            after_us as f64 / f64::from(iters),
        );
    }

    #[test]
    fn dirty_since_for_chunks_handles_over_900_chunk_ids() {
        let dir = tempfile::TempDir::new().unwrap();
        let cache = LocalCache::open(dir.path(), 1_000).unwrap();

        const DIRTY_COUNT: u64 = 1_200;
        const CLEAN_COUNT: u64 = 100;
        {
            let mut conn = cache.local_db.lock();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            {
                let mut ins = tx
                    .prepare(
                        "INSERT INTO local_chunks
                         (chunk_id, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns)
                         VALUES (?1, 4096, ?2, 0, 1000, ?3)",
                    )
                    .unwrap();
                for i in 0..DIRTY_COUNT {
                    let cid = test_chunk_id(i);
                    let ts = if i % 10 == 0 {
                        None
                    } else {
                        Some((i as i64) * 100)
                    };
                    ins.execute(params![
                        cid.as_bytes().as_slice(),
                        LOCAL_CHUNK_STATE_DIRTY,
                        ts
                    ])
                    .unwrap();
                }
                for i in 0..CLEAN_COUNT {
                    let cid = test_chunk_id(10_000 + i);
                    ins.execute(params![
                        cid.as_bytes().as_slice(),
                        LOCAL_CHUNK_STATE_CLEAN,
                        Some(999_999i64)
                    ])
                    .unwrap();
                }
            }
            tx.commit().unwrap();
        }

        let mut query_ids = Vec::with_capacity((DIRTY_COUNT + 100) as usize);
        let mut expected = Vec::with_capacity((DIRTY_COUNT + 100) as usize);
        for i in 0..DIRTY_COUNT {
            query_ids.push(test_chunk_id(i));
            expected.push(if i % 10 == 0 { 0 } else { (i as i64) * 100 });
        }
        for i in 0..50 {
            query_ids.push(test_chunk_id(10_000 + i)); // clean -> 0
            expected.push(0);
        }
        for i in 0..50 {
            query_ids.push(test_chunk_id(50_000 + i)); // missing -> 0
            expected.push(0);
        }

        let actual = cache.dirty_since_for_chunks(&query_ids).unwrap();
        assert_eq!(actual.len(), 1_300);
        assert_eq!(actual, expected);
    }
}

#[cfg(test)]
mod striped_cache_reconcile_tests {
    use std::sync::Barrier;

    use super::*;

    /// Construct a deterministic `ChunkId` pinned to a specific `ChunkDataCache` shard (`0..8`).
    fn chunk_id_in_data_shard(shard: u8, tag: u64) -> ChunkId {
        let mut bytes = [0u8; 32];
        bytes[0] = shard;
        bytes[1..9].copy_from_slice(&tag.to_le_bytes());
        ChunkId::from_bytes(bytes)
    }

    #[test]
    fn striped_open_chunk_refs_blocks_eviction_and_races_safely_with_concurrent_readers() {
        let dir = tempfile::TempDir::new().unwrap();
        let cache = Arc::new(LocalCache::open(dir.path(), 1_000).unwrap());

        let guarded_cid = chunk_id_in_data_shard(0, 1);
        let guarded_data = vec![0xABu8; 16 * 1024];
        assert!(
            cache
                .write_clean_chunk(guarded_cid, &guarded_data, false, 1_000)
                .unwrap()
        );

        // Borrowed guard blocks eviction; dropping releases stripe cleanly.
        {
            let _g1 = cache.acquire_chunk_read_guard(guarded_cid);
            let _g2 = cache.acquire_chunk_read_guard(guarded_cid);
            assert!(cache.is_chunk_open_for_read(&guarded_cid));
            assert_eq!(cache.evict_clean_chunk(&guarded_cid).unwrap(), None);
            assert!(cache.is_chunk_cached(&guarded_cid));
        }
        assert!(!cache.is_chunk_open_for_read(&guarded_cid));

        // Owned guard also blocks eviction until dropped.
        {
            let owned = cache.acquire_owned_chunk_read_guard(guarded_cid);
            assert_eq!(owned.chunk_id(), guarded_cid);
            assert!(cache.is_chunk_open_for_read(&guarded_cid));
            assert_eq!(cache.evict_clean_chunk(&guarded_cid).unwrap(), None);
        }
        assert!(!cache.is_chunk_open_for_read(&guarded_cid));
        // Now eviction succeeds and clears RAM + FD caches before unlink (ADR-0008).
        assert_eq!(
            cache.evict_clean_chunk(&guarded_cid).unwrap(),
            Some(guarded_data.len() as u64)
        );
        assert!(cache.get_cached_chunk_arc(&guarded_cid).is_none());
        assert!(!cache.fd_cache().contains(&guarded_cid));
        assert!(!cache.is_chunk_cached(&guarded_cid));

        // Concurrent readers vs evictor+rehydrator race across multiple chunks.
        let race_chunks: Vec<(ChunkId, Vec<u8>)> = (0u64..8)
            .map(|i| {
                let cid = chunk_id_in_data_shard((i as u8) & 7, 100 + i);
                let data = vec![(0x30 + i) as u8; 8 * 1024];
                cache.write_clean_chunk(cid, &data, false, 2_000).unwrap();
                (cid, data)
            })
            .collect();
        // Trim RAM cache so readers exercise `open_chunk_refs` + disk `pread` / `read_chunk_all`.
        cache.trim_memory(true);

        let barrier = Arc::new(Barrier::new(5));
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();

        for reader_id in 0..4usize {
            let c = Arc::clone(&cache);
            let b = Arc::clone(&barrier);
            let s = Arc::clone(&stop);
            let chunks = race_chunks.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut buf = vec![0u8; 8 * 1024];
                let mut iter = 0usize;
                while !s.load(Ordering::Relaxed) || iter < 64 {
                    let (cid, expected) = &chunks[(iter + reader_id) % chunks.len()];
                    if (iter & 1) == 0 {
                        if c.pread_chunk_with_ref_guard(cid, 0, &mut buf, 3_000)
                            .unwrap()
                        {
                            assert_eq!(buf.as_slice(), expected.as_slice());
                        }
                    } else if let Some(all) = c.read_chunk_all(cid).unwrap() {
                        assert_eq!(all.as_slice(), expected.as_slice());
                    }
                    iter += 1;
                }
            }));
        }

        // Evictor + re-hydrator thread.
        {
            let c = Arc::clone(&cache);
            let b = Arc::clone(&barrier);
            let s = Arc::clone(&stop);
            let chunks = race_chunks.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                for round in 0..120usize {
                    let (cid, data) = &chunks[round % chunks.len()];
                    c.trim_memory(true);
                    let _ = c.evict_clean_chunk(cid).unwrap();
                    let _ = c.write_clean_chunk(*cid, data, false, 4_000).unwrap();
                    c.trim_memory(true);
                }
                s.store(true, Ordering::Relaxed);
            }));
        }

        for h in handles {
            h.join().expect("race worker panicked");
        }
        for (cid, _) in &race_chunks {
            assert!(!cache.is_chunk_open_for_read(cid));
        }
    }

    #[test]
    fn reconcile_with_meta_streaming_matches_map_reconciliation() {
        let dir_a = tempfile::TempDir::new().unwrap();
        let dir_b = tempfile::TempDir::new().unwrap();
        let clean_to_dirty_pin = chunk_id_in_data_shard(0x11, 1);
        let dirty_to_clean = chunk_id_in_data_shard(0x21, 2);
        let orphan_in_db = chunk_id_in_data_shard(0x31, 3);
        let orphan_on_disk = chunk_id_in_data_shard(0x41, 4);
        let backfill = chunk_id_in_data_shard(0x51, 5);

        let seed = |dir: &Path| -> LocalCache {
            let cache = LocalCache::open(dir, 1_000).unwrap();
            cache
                .write_clean_chunk(clean_to_dirty_pin, &[1u8; 2048], false, 1_000)
                .unwrap();
            cache
                .write_dirty_chunks_batch(
                    &[(dirty_to_clean, &[2u8; 1024][..])],
                    ChunkSyncMode::Barrier,
                    1_000,
                )
                .unwrap();
            cache
                .write_clean_chunk(orphan_in_db, &[3u8; 512], false, 1_000)
                .unwrap();
            for (cid, bytes) in [(orphan_on_disk, vec![4u8; 300]), (backfill, vec![5u8; 700])] {
                let path = cache.chunk_path(&cid);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, bytes).unwrap();
            }
            cache
        };

        let cache_a = seed(dir_a.path());
        let cache_b = seed(dir_b.path());
        let mut meta = HashMap::new();
        meta.insert(
            clean_to_dirty_pin,
            MetaChunkState {
                is_packed: false,
                is_pinned: true,
            },
        );
        meta.insert(
            dirty_to_clean,
            MetaChunkState {
                is_packed: true,
                is_pinned: false,
            },
        );
        meta.insert(
            backfill,
            MetaChunkState {
                is_packed: true,
                is_pinned: true,
            },
        );

        let map_stats = cache_a.reconcile_with_meta(&meta, 5_000).unwrap();
        let stream_stats = cache_b
            .reconcile_with_meta_streaming(5_000, |sink| {
                for (&cid, &state) in &meta {
                    sink(cid, state)?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(map_stats, stream_stats);
        assert_eq!(stream_stats.marked_clean, 1);
        assert_eq!(stream_stats.marked_dirty, 1);
        assert_eq!(stream_stats.pin_states_updated, 1);
        assert_eq!(stream_stats.orphans_removed, 2);
        assert_eq!(map_stats.orphans_removed, 2);
        assert!(!cache_b.chunk_path(&orphan_in_db).exists());
        assert!(!cache_b.chunk_path(&orphan_on_disk).exists());
        assert!(cache_b.chunk_path(&backfill).exists());
        assert_eq!(
            cache_a.local_chunk_byte_totals().unwrap(),
            cache_b.local_chunk_byte_totals().unwrap()
        );
        assert_eq!(
            cache_a.list_dirty_chunks().unwrap(),
            cache_b.list_dirty_chunks().unwrap()
        );
    }

    #[test]
    fn reconcile_with_meta_dtype_detects_missing_orphans_backfill_and_state_drift() {
        let dir = tempfile::TempDir::new().unwrap();
        let cache = LocalCache::open(dir.path(), 1_000).unwrap();

        let clean_to_dirty_pin = chunk_id_in_data_shard(0x10, 1);
        let dirty_to_clean = chunk_id_in_data_shard(0x20, 2);
        let missing_on_disk = chunk_id_in_data_shard(0x30, 3);
        let orphan_in_db_and_disk = chunk_id_in_data_shard(0x40, 4);
        let unindexed_orphan_disk = chunk_id_in_data_shard(0x50, 5);
        let backfill_live_disk = chunk_id_in_data_shard(0x60, 6);
        let misplaced_chunk = chunk_id_in_data_shard(0x70, 7);
        let symlink_backfill_chunk = chunk_id_in_data_shard(0x80, 8);
        let uppercase_orphan_chunk = chunk_id_in_data_shard(0x9a, 9);

        // Seed tracked chunks via normal LocalCache paths.
        cache
            .write_clean_chunk(clean_to_dirty_pin, &[1u8; 4096], false, 1_000)
            .unwrap();
        cache
            .write_dirty_chunks_batch(
                &[(dirty_to_clean, &[2u8; 2048][..])],
                ChunkSyncMode::Barrier,
                1_000,
            )
            .unwrap();
        cache
            .write_clean_chunk(missing_on_disk, &[3u8; 1024], false, 1_000)
            .unwrap();
        cache
            .write_clean_chunk(orphan_in_db_and_disk, &[4u8; 512], false, 1_000)
            .unwrap();

        // Open orphan in FD cache so we verify ADR-0008 eviction during reconcile.
        let _ = cache
            .fd_cache()
            .get_or_open(
                &orphan_in_db_and_disk,
                &cache.chunk_path(&orphan_in_db_and_disk),
            )
            .unwrap();
        assert!(cache.fd_cache().contains(&orphan_in_db_and_disk));
        assert!(cache.get_cached_chunk_arc(&orphan_in_db_and_disk).is_some());

        // Delete `missing_on_disk` behind local.db's back.
        fs::remove_file(cache.chunk_path(&missing_on_disk)).unwrap();

        // Place an unindexed orphan chunk file, a non-hex junk file, a live untracked chunk file
        // (for backfill), a misplaced valid-hex chunk in the wrong bucket, an uppercase-hex
        // non-canonical filename, a live symlink to a regular file (backfill target `len()`), and
        // a dangling symlink (orphan).
        for (cid, bytes) in [
            (unindexed_orphan_disk, vec![5u8; 300]),
            (backfill_live_disk, vec![6u8; 777]),
        ] {
            let p = cache.chunk_path(&cid);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, &bytes).unwrap();
        }
        let junk_path = dir.path().join("chunks").join("10").join("not-a-chunk.tmp");
        fs::write(&junk_path, b"junk").unwrap();
        let misplaced_path = dir
            .path()
            .join("chunks")
            .join("10")
            .join(misplaced_chunk.to_hex());
        fs::write(&misplaced_path, b"wrong-bucket").unwrap();

        let upper_bucket = dir.path().join("chunks").join("9a");
        fs::create_dir_all(&upper_bucket).unwrap();
        let upper_path = upper_bucket.join(uppercase_orphan_chunk.to_hex().to_ascii_uppercase());
        fs::write(&upper_path, b"upper-case").unwrap();

        let symlink_target = dir.path().join("symlink_chunk_target.bin");
        fs::write(&symlink_target, vec![8u8; 333]).unwrap();
        let symlink_chunk_path = cache.chunk_path(&symlink_backfill_chunk);
        fs::create_dir_all(symlink_chunk_path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&symlink_target, &symlink_chunk_path).unwrap();

        let dangling_symlink_path = dir
            .path()
            .join("chunks")
            .join("10")
            .join("dangling-symlink");
        std::os::unix::fs::symlink(dir.path().join("does-not-exist"), &dangling_symlink_path)
            .unwrap();

        let mut meta = HashMap::new();
        meta.insert(
            clean_to_dirty_pin,
            MetaChunkState {
                is_packed: false,
                is_pinned: true,
            },
        );
        meta.insert(
            dirty_to_clean,
            MetaChunkState {
                is_packed: true,
                is_pinned: false,
            },
        );
        meta.insert(
            missing_on_disk,
            MetaChunkState {
                is_packed: true,
                is_pinned: false,
            },
        );
        meta.insert(
            backfill_live_disk,
            MetaChunkState {
                is_packed: true,
                is_pinned: true,
            },
        );
        meta.insert(
            symlink_backfill_chunk,
            MetaChunkState {
                is_packed: true,
                is_pinned: false,
            },
        );

        let stats = cache.reconcile_with_meta(&meta, 5_000).unwrap();
        assert_eq!(stats.marked_dirty, 1);
        assert_eq!(stats.marked_clean, 1);
        assert_eq!(stats.missing_files_pruned, 1);
        assert_eq!(stats.pin_states_updated, 1);
        // 6 on-disk orphans: orphan_in_db_and_disk, unindexed_orphan_disk, junk_path,
        // misplaced_path, upper_path, dangling_symlink_path.
        assert_eq!(stats.orphans_removed, 6);

        // Verify disk state & ADR-0008 cache eviction for orphans.
        assert!(!cache.is_chunk_cached(&orphan_in_db_and_disk));
        assert!(!cache.fd_cache().contains(&orphan_in_db_and_disk));
        assert!(cache.get_cached_chunk_arc(&orphan_in_db_and_disk).is_none());
        assert!(!cache.is_chunk_cached(&unindexed_orphan_disk));
        assert!(!junk_path.exists());
        assert!(!misplaced_path.exists());
        assert!(!upper_path.exists());
        assert!(fs::symlink_metadata(&dangling_symlink_path).is_err());
        assert!(symlink_chunk_path.exists());

        // Verify byte totals in local.db:
        // - clean_unpinned: dirty_to_clean (2048) + symlink_backfill_chunk (333)
        // - clean_pinned: backfill_live_disk (777)
        // - dirty: clean_to_dirty_pin (4096)
        let (clean_unpinned, clean_pinned, dirty) = cache.local_chunk_byte_totals().unwrap();
        assert_eq!(clean_unpinned, 2048 + 333);
        assert_eq!(clean_pinned, 777);
        assert_eq!(dirty, 4096);
    }

    #[test]
    fn chunk_data_cache_bytes_preserves_payload_and_zero_copy_clones() {
        let dir = tempfile::TempDir::new().unwrap();
        let cache = LocalCache::open(dir.path(), 1_000).unwrap();

        let clean_cid = chunk_id_in_data_shard(0, 77);
        let clean_payload: Vec<u8> = (0..48 * 1024).map(|i| (i % 251) as u8).collect();
        cache
            .write_clean_chunk(clean_cid, &clean_payload, false, 2_000)
            .unwrap();
        let hit = cache.get_cached_chunk_bytes(&clean_cid).expect("RAM hit");
        assert_eq!(hit.as_ref(), clean_payload.as_slice());
        let hit2 = cache.get_cached_chunk_bytes(&clean_cid).expect("RAM hit");
        assert_eq!(
            hit.as_ptr(),
            hit2.as_ptr(),
            "Bytes clones from ChunkDataCache must share the same buffer (zero-copy)"
        );

        let dirty_cid = chunk_id_in_data_shard(1, 78);
        let dirty_payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 199) as u8).collect();
        cache
            .write_dirty_chunks_batch(
                &[(dirty_cid, dirty_payload.as_slice())],
                ChunkSyncMode::Barrier,
                3_000,
            )
            .unwrap();
        let dirty_hit = cache
            .get_cached_chunk_bytes(&dirty_cid)
            .expect("dirty RAM hit");
        assert_eq!(dirty_hit.as_ref(), dirty_payload.as_slice());

        // ADR-0008: eviction clears RAM/FD caches strictly before unlinking.
        assert!(cache.evict_clean_chunk(&clean_cid).unwrap().is_some());
        assert!(cache.get_cached_chunk_bytes(&clean_cid).is_none());
        assert!(
            cache
                .read_chunk_all_bypass_ram_cache(&clean_cid)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn legacy_evict_index_migrates_idempotently_for_keyset_pagination() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("local.db");

        // Seed a legacy `local.db` whose `idx_local_chunks_evict` only indexed `(last_access_ns)`.
        {
            let conn = crate::db::ensure_local_db(&db_path, 1_000).unwrap();
            conn.execute_batch(
                "DROP INDEX idx_local_chunks_evict;
                 CREATE INDEX idx_local_chunks_evict
                     ON local_chunks (last_access_ns) WHERE state = 0 AND is_pinned = 0;",
            )
            .unwrap();
        }

        // Opening `LocalCache` upgrades the index idempotently and paginates tied timestamps cleanly.
        let cache = LocalCache::open(dir.path(), 2_000).unwrap();
        let mut expected = Vec::new();
        for i in 0u8..6 {
            let mut b = [0u8; 32];
            b[0] = i;
            let cid = ChunkId::from_bytes(b);
            cache
                .write_clean_chunk(cid, &[i; 128], false, 5_000)
                .unwrap();
            expected.push(cid);
        }

        let page1 = cache.list_eviction_candidates_after(None, 3).unwrap();
        assert_eq!(page1.len(), 3);
        let last1 = page1.last().unwrap();
        let page2 = cache
            .list_eviction_candidates_after(Some((last1.last_access_ns, last1.chunk_id)), 3)
            .unwrap();
        assert_eq!(page2.len(), 3);
        let last2 = page2.last().unwrap();
        assert!(
            cache
                .list_eviction_candidates_after(Some((last2.last_access_ns, last2.chunk_id)), 3)
                .unwrap()
                .is_empty()
        );

        let paged_ids: Vec<ChunkId> = page1.into_iter().chain(page2).map(|c| c.chunk_id).collect();
        assert_eq!(paged_ids, expected);
    }

    #[test]
    fn delete_chunks_reconciles_unlinked_chunks_on_partial_unlink_failure() {
        use crate::clock::ManualClock;
        use crate::space_manager::{SpaceManager, SpaceManagerConfig};

        let dir = tempfile::TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(10_000));
        let cache = LocalCache::open(dir.path(), 1_000).unwrap();
        let sm = Arc::new(
            SpaceManager::from_local_cache(&cache, clock, SpaceManagerConfig::default()).unwrap(),
        );
        cache.attach_space_manager(sm.clone());

        let c1 = ChunkId::from_bytes([1u8; 32]);
        let c2 = ChunkId::from_bytes([2u8; 32]);
        let c3 = ChunkId::from_bytes([3u8; 32]);
        let p1 = vec![0x11u8; 4096];
        let p2 = vec![0x22u8; 8192];
        let p3 = vec![0x33u8; 4096];

        cache.write_clean_chunk(c1, &p1, false, 1_000).unwrap();
        cache.write_clean_chunk(c2, &p2, false, 2_000).unwrap();
        cache.write_clean_chunk(c3, &p3, false, 3_000).unwrap();
        assert_eq!(
            sm.clean_unpinned_bytes(),
            (p1.len() + p2.len() + p3.len()) as u64
        );

        // Replace `c2`'s chunk file with a non-empty directory so `fs::remove_file` fails
        // with a non-NotFound error mid-batch.
        let c2_path = cache.chunk_path(&c2);
        fs::remove_file(&c2_path).unwrap();
        fs::create_dir(&c2_path).unwrap();
        fs::write(c2_path.join("blocker"), b"x").unwrap();

        let err = cache
            .delete_chunks(&[c1, c2, c3])
            .expect_err("mid-batch unlink failure must return error");
        assert!(err.to_string().contains(&c2.to_hex()));

        // `c1` and `c3` were unlinked and must be removed from both `local.db` and `SpaceManager`.
        assert!(!cache.chunk_path(&c1).exists());
        assert!(!cache.chunk_path(&c3).exists());
        let has_row = |cid: &ChunkId| -> bool {
            let conn = cache.local_db.lock();
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM local_chunks WHERE chunk_id = ?1)",
                [cid.as_bytes().as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
                != 0
        };
        assert!(!has_row(&c1));
        assert!(!has_row(&c3));
        // `c2` failed to unlink and must remain tracked in `local.db` and `SpaceManager`.
        assert!(has_row(&c2));
        assert_eq!(sm.clean_unpinned_bytes(), p2.len() as u64);
    }
}

//! Content-addressed 256-bucket `Local Cache` and 64-shard read-only `Chunk` FD cache (DESIGN.md §6).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "macos")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, params};

use crate::crypto::ChunkId;
use crate::db::ensure_local_db;
use crate::vfs::{InodeId, VfsError};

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

/// Row from `local.db`'s `local_chunks` table for a Dirty Chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalDirtyChunk {
    pub chunk_id: ChunkId,
    pub disk_bytes: u64,
    pub dirty_since_ns: i64,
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

type FdShard = RwLock<LruCache<ChunkId, Arc<File>>>;

/// 64-shard read-only file descriptor LRU cache for content-addressed `Chunk` files.
pub struct ChunkFdCache {
    shards: Box<[FdShard]>,
    total_capacity: usize,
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
            .map(|_| RwLock::new(LruCache::new(cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            total_capacity: per_shard * FD_CACHE_SHARDS,
        }
    }

    pub const fn capacity(&self) -> usize {
        self.total_capacity
    }

    #[inline]
    fn shard_index(chunk_id: &ChunkId) -> usize {
        (chunk_id.as_bytes()[0] as usize) & (FD_CACHE_SHARDS - 1)
    }

    /// Return a cached read-only `File` handle for `chunk_id`, opening `path` on cache miss.
    pub fn get_or_open(&self, chunk_id: &ChunkId, path: &Path) -> io::Result<Arc<File>> {
        let shard = &self.shards[Self::shard_index(chunk_id)];
        if let Some(mut guard) = shard.try_write() {
            if let Some(file) = guard.get(chunk_id) {
                return Ok(file.clone());
            }
        } else if let Some(file) = shard.read().peek(chunk_id) {
            return Ok(file.clone());
        }

        let opened = Arc::new(File::open(path)?);
        let mut guard = shard.write();
        if let Some(existing) = guard.get(chunk_id) {
            return Ok(existing.clone());
        }
        guard.put(*chunk_id, opened.clone());
        Ok(opened)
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
        let _ = shard.write().pop(chunk_id);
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
    local_db: Mutex<Connection>,
    in_flight_writes: Arc<Mutex<HashMap<ChunkId, usize>>>,
    tmp_seq: AtomicU64,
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

        let local_db = ensure_local_db(&data_dir.join("local.db"), now_ns)
            .map_err(|e| VfsError::Io(format!("open local.db failed: {e}")))?;

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            chunks_dir,
            tmp_dir,
            work_dir,
            fd_cache,
            local_db: Mutex::new(local_db),
            in_flight_writes: Arc::new(Mutex::new(HashMap::new())),
            tmp_seq: AtomicU64::new(1),
        })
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

        let mut seen = HashSet::with_capacity(chunks.len());
        let mut pending_syncs: Vec<(File, PathBuf, PathBuf, ChunkId, u64)> = Vec::new();
        let mut touched_buckets: HashSet<PathBuf> = HashSet::new();
        let mut db_records: Vec<(ChunkId, u64)> = Vec::new();

        for &(chunk_id, data) in chunks {
            if !seen.insert(chunk_id) {
                continue;
            }
            let dst_path = self.chunk_path(&chunk_id);
            if dst_path.exists() {
                // Content-addressed local deduplication: immutable file already on disk.
                db_records.push((chunk_id, data.len() as u64));
                continue;
            }

            let bucket_dir = dst_path.parent().expect("chunk_path has bucket parent");
            if !bucket_dir.exists() {
                fs::create_dir_all(bucket_dir).map_err(|e| {
                    VfsError::Io(format!(
                        "failed to create chunk bucket {}: {e}",
                        bucket_dir.display()
                    ))
                })?;
            }
            touched_buckets.insert(bucket_dir.to_path_buf());

            let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self.tmp_dir.join(format!(
                "{}-{}-{seq}.tmp",
                chunk_id.to_hex(),
                std::process::id()
            ));

            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| VfsError::Io(format!("create temp chunk file failed: {e}")))?;

            if let Err(e) = file.write_all(data) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(VfsError::Io(format!("write temp chunk file failed: {e}")));
            }

            if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o400)) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(VfsError::Io(format!("chmod 0400 chunk file failed: {e}")));
            }

            pending_syncs.push((file, tmp_path, dst_path, chunk_id, data.len() as u64));
        }

        // Batched sync + atomic rename pass.
        let written = pending_syncs.len();
        for (file, tmp_path, dst_path, chunk_id, len) in pending_syncs {
            if let Err(e) = sync_chunk_file(&file, sync_mode) {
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
            db_records.push((chunk_id, len));
        }

        // Sync touched bucket directories on full durability seals.
        if sync_mode == ChunkSyncMode::Full {
            for bucket in touched_buckets {
                if let Ok(dir_file) = File::open(&bucket) {
                    let _ = dir_file.sync_all();
                }
            }
        }

        // Record local_chunks rows in a single local.db transaction.
        if !db_records.is_empty() {
            let mut conn = self.local_db.lock();
            let tx = conn
                .transaction()
                .map_err(|e| VfsError::Io(format!("local.db begin failed: {e}")))?;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO local_chunks
                         (chunk_id, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns)
                         VALUES (?1, ?2, ?3, 0, ?4, ?4)",
                    )
                    .map_err(|e| VfsError::Io(format!("local.db prepare failed: {e}")))?;
                for (chunk_id, disk_bytes) in &db_records {
                    stmt.execute(params![
                        chunk_id.as_bytes().as_slice(),
                        *disk_bytes as i64,
                        LOCAL_CHUNK_STATE_DIRTY,
                        now_ns,
                    ])
                    .map_err(|e| VfsError::Io(format!("local.db insert chunk failed: {e}")))?;
                }
            }
            tx.commit()
                .map_err(|e| VfsError::Io(format!("local.db commit failed: {e}")))?;
        }

        Ok(written)
    }

    /// Read exact bytes from a cached `Chunk` starting at `offset` via the 64-shard FD cache.
    pub fn read_chunk_exact(
        &self,
        chunk_id: &ChunkId,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), VfsError> {
        let path = self.chunk_path(chunk_id);
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = self
                .fd_cache
                .read_at(chunk_id, &path, offset + filled as u64, &mut buf[filled..])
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

    /// Read the full contents of a cached `Chunk` by opening a direct read-only FD (without
    /// inserting into `ChunkFdCache` or holding any lock across I/O) and dropping the FD
    /// immediately after reading. Returns `Ok(None)` if the chunk file was unlinked concurrently.
    pub fn read_chunk_all(&self, chunk_id: &ChunkId) -> Result<Option<Vec<u8>>, VfsError> {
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
        let len = file
            .metadata()
            .map_err(|e| VfsError::Io(format!("stat chunk {} failed: {e}", chunk_id.to_hex())))?
            .len() as usize;
        let mut buf = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            let n = file
                .read_at(&mut buf[filled..], filled as u64)
                .map_err(|e| {
                    VfsError::Io(format!("pread chunk {} failed: {e}", chunk_id.to_hex()))
                })?;
            if n == 0 {
                return Err(VfsError::Io(format!(
                    "unexpected EOF reading chunk {} at offset {filled}",
                    chunk_id.to_hex()
                )));
            }
            filled += n;
        }
        drop(file);
        Ok(Some(buf))
    }

    /// Read the current `lease_epoch` from `local.db`'s `local_state`.
    pub fn lease_epoch(&self) -> Result<u64, VfsError> {
        let conn = self.local_db.lock();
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
        let conn = self.local_db.lock();
        let fenced: i64 = conn
            .query_row(
                "SELECT lease_fenced FROM local_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| VfsError::Io(format!("query local_state.lease_fenced failed: {e}")))?;
        Ok(fenced != 0)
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
        let mut conn = self.local_db.lock();
        let tx = conn
            .transaction()
            .map_err(|e| VfsError::Io(format!("local.db begin sync_states failed: {e}")))?;
        {
            if !dirty.is_empty() {
                let mut stmt = tx
                    .prepare_cached(
                        "UPDATE local_chunks
                         SET state = ?1, dirty_since_ns = COALESCE(dirty_since_ns, ?2)
                         WHERE chunk_id = ?3",
                    )
                    .map_err(|e| {
                        VfsError::Io(format!("local.db prepare sync_dirty failed: {e}"))
                    })?;
                for cid in dirty {
                    stmt.execute(params![
                        LOCAL_CHUNK_STATE_DIRTY,
                        now_ns,
                        cid.as_bytes().as_slice()
                    ])
                    .map_err(|e| VfsError::Io(format!("local.db sync_dirty failed: {e}")))?;
                }
            }
            if !clean.is_empty() {
                let mut stmt = tx
                    .prepare_cached(
                        "UPDATE local_chunks
                         SET state = ?1, dirty_since_ns = NULL
                         WHERE chunk_id = ?2",
                    )
                    .map_err(|e| {
                        VfsError::Io(format!("local.db prepare sync_clean failed: {e}"))
                    })?;
                for cid in clean {
                    stmt.execute(params![LOCAL_CHUNK_STATE_CLEAN, cid.as_bytes().as_slice()])
                        .map_err(|e| VfsError::Io(format!("local.db sync_clean failed: {e}")))?;
                }
            }
        }
        tx.commit()
            .map_err(|e| VfsError::Io(format!("local.db commit sync_states failed: {e}")))?;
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

    /// Mark packed Chunks as Clean (`state = 0, dirty_since_ns = NULL`) in `local.db` after
    /// `meta.db`'s `CommitPack` transaction succeeds.
    pub fn mark_chunks_clean(&self, chunk_ids: &[ChunkId]) -> Result<(), VfsError> {
        if chunk_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.local_db.lock();
        let tx = conn
            .transaction()
            .map_err(|e| VfsError::Io(format!("local.db begin mark_clean failed: {e}")))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE local_chunks
                     SET state = ?1, dirty_since_ns = NULL
                     WHERE chunk_id = ?2",
                )
                .map_err(|e| VfsError::Io(format!("local.db prepare mark_clean failed: {e}")))?;
            for cid in chunk_ids {
                stmt.execute(params![LOCAL_CHUNK_STATE_CLEAN, cid.as_bytes().as_slice()])
                    .map_err(|e| VfsError::Io(format!("local.db mark_clean failed: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| VfsError::Io(format!("local.db commit mark_clean failed: {e}")))?;
        Ok(())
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
        let mut stats = ReconcileStats::default();
        let mut seen_in_db: HashSet<ChunkId> = HashSet::new();
        let mut to_mark_clean: Vec<ChunkId> = Vec::new();
        let mut to_mark_dirty: Vec<ChunkId> = Vec::new();
        let mut to_update_pin: Vec<(ChunkId, bool)> = Vec::new();
        let mut orphans_in_db: Vec<ChunkId> = Vec::new();
        let mut missing_files_in_db: Vec<ChunkId> = Vec::new();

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
                seen_in_db.insert(cid);

                match meta_chunks.get(&cid) {
                    Some(meta_state) => {
                        if !self.chunk_path(&cid).exists() {
                            missing_files_in_db.push(cid);
                            continue;
                        }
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
                    }
                    None => {
                        orphans_in_db.push(cid);
                    }
                }
            }
        }

        // Also scan on-disk `chunks/<ab>/<hex>` buckets to remove unindexed orphan files and
        // backfill any live chunk files missing from `local_chunks`.
        let mut disk_backfill: Vec<(ChunkId, u64, MetaChunkState)> = Vec::new();
        if let Ok(buckets) = fs::read_dir(&self.chunks_dir) {
            for bucket in buckets.flatten() {
                let bucket_path = bucket.path();
                if !bucket_path.is_dir() {
                    continue;
                }
                let Ok(files) = fs::read_dir(&bucket_path) else {
                    continue;
                };
                for entry in files.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    let Ok(bytes) = hex::decode(&name) else {
                        let _ = fs::remove_file(&path);
                        stats.orphans_removed += 1;
                        continue;
                    };
                    let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
                        let _ = fs::remove_file(&path);
                        stats.orphans_removed += 1;
                        continue;
                    };
                    let cid = ChunkId::from_bytes(arr);
                    match meta_chunks.get(&cid) {
                        Some(&meta_state) => {
                            if !seen_in_db.contains(&cid) {
                                let disk_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                                disk_backfill.push((cid, disk_bytes, meta_state));
                            }
                        }
                        None => {
                            self.fd_cache.evict(&cid);
                            let _ = fs::remove_file(&path);
                            stats.orphans_removed += 1;
                        }
                    }
                }
            }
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
            let tx = conn
                .transaction()
                .map_err(|e| VfsError::Io(format!("local.db begin reconcile failed: {e}")))?;
            {
                let mut clean_stmt = tx
                    .prepare_cached(
                        "UPDATE local_chunks
                         SET state = ?1, dirty_since_ns = NULL
                         WHERE chunk_id = ?2",
                    )
                    .map_err(|e| VfsError::Io(format!("prepare reconcile clean failed: {e}")))?;
                for cid in &to_mark_clean {
                    clean_stmt
                        .execute(params![LOCAL_CHUNK_STATE_CLEAN, cid.as_bytes().as_slice()])
                        .map_err(|e| VfsError::Io(format!("reconcile clean failed: {e}")))?;
                    stats.marked_clean += 1;
                }

                let mut dirty_stmt = tx
                    .prepare_cached(
                        "UPDATE local_chunks
                         SET state = ?1, dirty_since_ns = COALESCE(dirty_since_ns, ?2)
                         WHERE chunk_id = ?3",
                    )
                    .map_err(|e| VfsError::Io(format!("prepare reconcile dirty failed: {e}")))?;
                for cid in &to_mark_dirty {
                    dirty_stmt
                        .execute(params![
                            LOCAL_CHUNK_STATE_DIRTY,
                            now_ns,
                            cid.as_bytes().as_slice()
                        ])
                        .map_err(|e| VfsError::Io(format!("reconcile dirty failed: {e}")))?;
                    stats.marked_dirty += 1;
                }

                let mut pin_stmt = tx
                    .prepare_cached("UPDATE local_chunks SET is_pinned = ?1 WHERE chunk_id = ?2")
                    .map_err(|e| VfsError::Io(format!("prepare reconcile pin failed: {e}")))?;
                for &(cid, is_pinned) in &to_update_pin {
                    pin_stmt
                        .execute(params![i64::from(is_pinned), cid.as_bytes().as_slice()])
                        .map_err(|e| VfsError::Io(format!("reconcile pin failed: {e}")))?;
                    stats.pin_states_updated += 1;
                }

                let mut insert_stmt = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO local_chunks
                         (chunk_id, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .map_err(|e| VfsError::Io(format!("prepare reconcile insert failed: {e}")))?;
                for (cid, disk_bytes, meta_state) in &disk_backfill {
                    let (state, dirty_since) = if meta_state.is_packed {
                        (LOCAL_CHUNK_STATE_CLEAN, None)
                    } else {
                        (LOCAL_CHUNK_STATE_DIRTY, Some(now_ns))
                    };
                    insert_stmt
                        .execute(params![
                            cid.as_bytes().as_slice(),
                            *disk_bytes as i64,
                            state,
                            i64::from(meta_state.is_pinned),
                            now_ns,
                            dirty_since,
                        ])
                        .map_err(|e| VfsError::Io(format!("reconcile insert failed: {e}")))?;
                }
            }
            tx.commit()
                .map_err(|e| VfsError::Io(format!("local.db commit reconcile failed: {e}")))?;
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

        for chunk_id in &to_delete {
            // DESIGN.md §6: ALWAYS evict/close from FD cache BEFORE unlink()!
            self.fd_cache.evict(chunk_id);
            let path = self.chunk_path(chunk_id);
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(VfsError::Io(format!(
                        "unlink chunk {} failed: {e}",
                        chunk_id.to_hex()
                    )));
                }
            }
        }

        let mut conn = self.local_db.lock();
        let tx = conn
            .transaction()
            .map_err(|e| VfsError::Io(format!("local.db begin delete failed: {e}")))?;
        {
            let mut stmt = tx
                .prepare_cached("DELETE FROM local_chunks WHERE chunk_id = ?1")
                .map_err(|e| VfsError::Io(format!("local.db prepare delete failed: {e}")))?;
            for chunk_id in &to_delete {
                stmt.execute([chunk_id.as_bytes().as_slice()])
                    .map_err(|e| VfsError::Io(format!("local.db delete chunk failed: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| VfsError::Io(format!("local.db commit delete failed: {e}")))?;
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
        let conn = self.local_db.lock();
        conn.execute(
            "INSERT INTO active_write_files (inode, rel_path, dirty_since_ns, stage_meta)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(inode) DO UPDATE SET
                 rel_path = excluded.rel_path,
                 stage_meta = excluded.stage_meta",
            params![inode.0 as i64, rel_path, dirty_since_ns, stage_meta_json],
        )
        .map_err(|e| VfsError::Io(format!("upsert active_write_files failed: {e}")))?;
        Ok(())
    }

    /// Remove an inode's row from `active_write_files`.
    pub fn remove_active_write_file(&self, inode: InodeId) -> Result<(), VfsError> {
        let conn = self.local_db.lock();
        conn.execute(
            "DELETE FROM active_write_files WHERE inode = ?1",
            [inode.0 as i64],
        )
        .map_err(|e| VfsError::Io(format!("delete active_write_files failed: {e}")))?;
        Ok(())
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

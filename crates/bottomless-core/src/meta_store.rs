//! Dedicated SQLite writer thread (opportunistic group commit) and read-only connection pool.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex, RwLock, RwLockReadGuard};
use rusqlite::hooks::Wal;
use rusqlite::{
    Connection, OpenFlags as SqliteOpenFlags, OptionalExtension, ToSql, params, params_from_iter,
};
use smallvec::SmallVec;
use tokio::sync::Notify;

use crate::bpack::{PackChunkEntry, PackId};
use crate::clock::Clock;
use crate::crypto::{ChunkId, VolumeId};
use crate::db::{STORAGE_KIND_CHUNKS, STORAGE_KIND_INLINE, open_meta_db};
use crate::hot_cache::{
    CachedDentry, CachedDentryEntry, CachedInode, HotCache, dentry_shard, inode_shard,
};
use crate::local_cache::{ChunkLocalityHint, MetaChunkState};
use crate::replicator::{WAL_FRAME_HEADER_SIZE, WAL_HEADER_SIZE, parse_sqlite_wal};
use crate::vfs::{
    CasePolicy, DirEntry, DirEntryPlus, FileAttr, FileExtent, INLINE_MAX_BYTES, InodeFlags,
    InodeId, NodeKind, OpenFlags, PrincipalId, ROOT_INODE, SetAttr, VfsError, XattrFlags,
    fold_filename_cow,
};

/// Maximum number of queued non-fsync write requests coalesced into a single
/// `BEGIN IMMEDIATE ... COMMIT` transaction (DESIGN.md §3.3).
pub const MAX_GROUP_COMMIT_BATCH: usize = 64;

/// Maximum number of path mutation entries retained in `MetaStore`'s in-memory
/// `core.fsmonitor` ring buffer before oldest entries are evicted.
pub const FSMONITOR_RING_CAPACITY: usize = 65_536;

/// Soft serialized-path byte budget for a single `fsmonitor_since` response so IPC
/// payloads stay safely under the `1 MiB` NDJSON line limit (overflowing cleanly to
/// `trivial_rescan = true`).
const FSMONITOR_MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// Maximum descendant entries expanded into the mutation ring when a directory is renamed;
/// larger directory renames record a `FullRescan` watermark instead of flooding the ring.
const FSMONITOR_MAX_RENAME_DIR_DESCENDANTS: usize = 512;

/// Maximum directory depth walked when resolving an inode or parent back to `ROOT_INODE`.
const FSMONITOR_MAX_PATH_DEPTH: usize = 256;

/// Maximum hardlink paths expanded for a single inode mutation.
const FSMONITOR_MAX_HARDLINK_PATHS: usize = 16;

/// Result of querying `MetaStore`'s in-memory mutation ring for Git `core.fsmonitor` v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsMonitorSnapshot {
    pub token: String,
    pub trivial_rescan: bool,
    pub paths: Vec<String>,
}

enum FsMutationEvent {
    Path(String),
    FullRescan,
}

struct FsMutationEntry {
    commit_seq: u64,
    path: String,
}

struct FsMutationRing {
    session_id: String,
    capacity: usize,
    next_seq: u64,
    evicted_through_seq: u64,
    full_rescan_through_seq: u64,
    entries: VecDeque<FsMutationEntry>,
}

impl FsMutationRing {
    fn new(capacity: usize) -> Self {
        Self {
            session_id: uuid::Uuid::new_v4().simple().to_string(),
            capacity: capacity.max(1),
            next_seq: 0,
            evicted_through_seq: 0,
            full_rescan_through_seq: 0,
            entries: VecDeque::new(),
        }
    }

    fn current_token(&self) -> String {
        format!("{}:{}", self.session_id, self.next_seq)
    }

    fn record_batch(&mut self, events: Vec<FsMutationEvent>) {
        for event in events {
            match event {
                FsMutationEvent::Path(path) => {
                    if path.is_empty() {
                        continue;
                    }
                    self.next_seq = self.next_seq.saturating_add(1);
                    while self.entries.len() >= self.capacity {
                        if let Some(evicted) = self.entries.pop_front() {
                            self.evicted_through_seq =
                                self.evicted_through_seq.max(evicted.commit_seq);
                        }
                    }
                    self.entries.push_back(FsMutationEntry {
                        commit_seq: self.next_seq,
                        path,
                    });
                }
                FsMutationEvent::FullRescan => {
                    self.next_seq = self.next_seq.saturating_add(1);
                    self.full_rescan_through_seq = self.next_seq;
                }
            }
        }
    }

    fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        while self.entries.len() > self.capacity {
            if let Some(evicted) = self.entries.pop_front() {
                self.evicted_through_seq = self.evicted_through_seq.max(evicted.commit_seq);
            }
        }
    }

    fn query_since(
        &self,
        since_token: Option<&str>,
        prefix: Option<&str>,
        case_policy: CasePolicy,
    ) -> FsMonitorSnapshot {
        let token = self.current_token();
        let Some(raw_token) = since_token.map(str::trim).filter(|s| !s.is_empty()) else {
            return FsMonitorSnapshot {
                token,
                trivial_rescan: true,
                paths: Vec::new(),
            };
        };
        let Some((sess, seq_str)) = raw_token.split_once(':') else {
            return FsMonitorSnapshot {
                token,
                trivial_rescan: true,
                paths: Vec::new(),
            };
        };
        let Ok(since_seq) = seq_str.parse::<u64>() else {
            return FsMonitorSnapshot {
                token,
                trivial_rescan: true,
                paths: Vec::new(),
            };
        };
        if sess != self.session_id || since_seq > self.next_seq {
            return FsMonitorSnapshot {
                token,
                trivial_rescan: true,
                paths: Vec::new(),
            };
        }
        if since_seq == self.next_seq {
            return FsMonitorSnapshot {
                token,
                trivial_rescan: false,
                paths: Vec::new(),
            };
        }
        if since_seq < self.evicted_through_seq || since_seq < self.full_rescan_through_seq {
            return FsMonitorSnapshot {
                token,
                trivial_rescan: true,
                paths: Vec::new(),
            };
        }

        let norm_prefix = prefix
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty());
        let start_idx = self.entries.partition_point(|e| e.commit_seq <= since_seq);
        let mut unique = BTreeSet::new();
        let mut approx_bytes = 0usize;
        for entry in self.entries.iter().skip(start_idx) {
            if let Some(rel) = strip_fsmonitor_prefix(&entry.path, norm_prefix, case_policy)
                && unique.insert(rel.to_owned())
            {
                approx_bytes = approx_bytes.saturating_add(rel.len() + 4);
                if approx_bytes > FSMONITOR_MAX_RESPONSE_BYTES {
                    return FsMonitorSnapshot {
                        token,
                        trivial_rescan: true,
                        paths: Vec::new(),
                    };
                }
            }
        }

        FsMonitorSnapshot {
            token,
            trivial_rescan: false,
            paths: unique.into_iter().collect(),
        }
    }
}

fn strip_fsmonitor_prefix<'a>(
    path: &'a str,
    prefix: Option<&str>,
    case_policy: CasePolicy,
) -> Option<&'a str> {
    let Some(pfx) = prefix else {
        return (!path.is_empty()).then_some(path);
    };
    if case_policy == CasePolicy::Sensitive {
        let rest = path.strip_prefix(pfx)?.strip_prefix('/')?;
        return (!rest.is_empty()).then_some(rest);
    }
    let mut rest = path;
    for pfx_comp in pfx.split('/') {
        let (path_comp, after_slash) = rest.split_once('/')?;
        if fold_filename_cow(path_comp, case_policy) != fold_filename_cow(pfx_comp, case_policy) {
            return None;
        }
        rest = after_slash;
    }
    (!rest.is_empty()).then_some(rest)
}

/// Maximum number of read-only SQLite connections in the pool (DESIGN.md §3.3).
pub const MAX_READ_POOL_SIZE: usize = 16;

/// SQLite prepared statement cache capacity for the dedicated `meta.db` writer connection.
const WRITER_STMT_CACHE_CAPACITY: usize = 128;

/// SQLite prepared statement cache capacity for each read-only `ReadPool` connection.
const READ_POOL_STMT_CACHE_CAPACITY: usize = 64;

/// Maximum bound SQL parameters per dynamically constructed batched statement, staying well
/// below SQLite's `SQLITE_MAX_VARIABLE_NUMBER` across all builds.
const SQLITE_MAX_BATCH_PARAMS: usize = 500;

/// Constant savepoint SQL for per-operation isolation inside a group-commit transaction.
/// Safe because the single writer thread never nests same-level operation savepoints.
const OP_SAVEPOINT_SQL: &str = "SAVEPOINT bl_op";
const OP_RELEASE_SQL: &str = "RELEASE bl_op";
const OP_ROLLBACK_SQL: &str = "ROLLBACK TO bl_op; RELEASE bl_op";

/// Append `count` comma-separated `?` placeholders (`?,?,...`) to `sql`.
#[inline]
fn push_placeholders(sql: &mut String, count: usize) {
    for i in 0..count {
        if i > 0 {
            sql.push(',');
        }
        sql.push('?');
    }
}

/// Append `count` comma-separated numbered placeholders (`?start,?(start+1),...`) to `sql`.
#[inline]
fn push_numbered_placeholders(sql: &mut String, start: usize, count: usize) {
    for i in 0..count {
        if i > 0 {
            sql.push(',');
        }
        let _ = write!(sql, "?{}", start + i);
    }
}

/// Maximum subtree descendant edge count propagated inline within a single SQLite transaction
/// before spilling to `pending_pin_propagations` (DESIGN.md §3.1).
pub const INLINE_PIN_PROPAGATION_THRESHOLD: usize = 1_024;

/// Maximum number of inodes updated per background `pending_pin_propagations` drain batch
/// (DESIGN.md §3.1).
pub const PIN_PROPAGATION_BATCH_SIZE: usize = 2_000;

/// Callback used by the writer thread to atomically check whether an inode has
/// open handles/reservations and mark it for sweep on final close if so.
pub type RetainIfOpen = Arc<dyn Fn(InodeId) -> bool + Send + Sync>;

/// Callback synchronizing Clean/Dirty `local_chunks` state on the `MetaStore` writer thread
/// immediately after `SealChunks` / `CommitPack` commits.
pub type OnChunkStatesChanged = Arc<dyn Fn(Vec<ChunkId>, Vec<ChunkId>, i64) + Send + Sync>;

/// Callback synchronizing `local_chunks.is_pinned` and `SpaceManager` counters on the `MetaStore`
/// writer thread immediately after any `chunks.pinned_refcount` `0 <-> >0` transition commits.
pub type OnChunkPinsChanged = Arc<dyn Fn(Vec<ChunkId>, Vec<ChunkId>) + Send + Sync>;

/// Callback invoked on the `MetaStore` writer thread after any commit that mutates
/// `pending_pin_propagations`, passing authoritative `(has_any_pending, has_positive_pending)`
/// so `Evictor` pause/unpause and `PinPropagator` wakeups are strictly serialized with commits.
pub type OnPendingPinStateChanged = Arc<dyn Fn(bool, bool) + Send + Sync>;

/// Callbacks synchronizing open-inode reservations, in-flight deletions, and dead dirty
/// chunk cleanup between the writer thread, `HandleTable`, and `LocalCache`.
#[derive(Clone)]
pub struct HandleHooks {
    pub retain_if_open: RetainIfOpen,
    pub finish_delete: Arc<dyn Fn(InodeId) + Send + Sync>,
    pub reserve_on_create: Arc<dyn Fn(InodeId) + Send + Sync>,
    pub cancel_reservation: Arc<dyn Fn(InodeId) + Send + Sync>,
    pub on_dead_dirty_chunks: Arc<dyn Fn(Vec<ChunkId>) + Send + Sync>,
    pub on_chunk_states_changed: OnChunkStatesChanged,
    pub on_chunk_pins_changed: OnChunkPinsChanged,
    pub on_pending_pin_state_changed: OnPendingPinStateChanged,
}

/// Result of a quiesced `PRAGMA wal_checkpoint(TRUNCATE)` barrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointResult {
    pub busy: i64,
    pub log: i64,
    pub checkpointed: i64,
    /// Monotonic writer-thread timestamp sampled inside the quiesced checkpoint barrier.
    pub checkpoint_ts_ns: i64,
    /// Duration readers were exclusively blocked (`checkpoint_guard.write()` + `TRUNCATE`),
    /// excluding the unlocked `PASSIVE` pre-checkpoint.
    pub exclusive_pause: Duration,
    /// Canonically sorted, deduplicated `PackId`s referenced in `meta.db` (`packs` UNION `chunks`)
    /// at the exact checkpointed snapshot boundary.
    pub referenced_pack_ids: Vec<PackId>,
}

/// Collect the canonically sorted, deduplicated set of `PackId`s referenced in `meta.db`
/// (`packs` UNION `chunks WHERE pack_id IS NOT NULL`) directly from an open SQLite connection.
pub(crate) fn collect_referenced_pack_ids_from_conn(
    conn: &Connection,
) -> Result<Vec<PackId>, rusqlite::Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT pack_id FROM packs
         UNION
         SELECT DISTINCT pack_id FROM chunks WHERE pack_id IS NOT NULL",
    )?;
    let mut out = Vec::new();
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    for row in rows {
        let bytes = row?;
        let arr: [u8; 16] = bytes.try_into().map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid pack_id length in meta.db",
                )),
            )
        })?;
        out.push(PackId::from_bytes(arr));
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(debug_assertions)]
thread_local! {
    /// Debug-only non-reentrancy guard preventing a thread from checking out two `ReadPool`
    /// connections concurrently (which could deadlock under pool exhaustion once `checkout()`
    /// pops a connection before acquiring `checkpoint_guard.read()`).
    static READ_POOL_CHECKED_OUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Read-only connection pool over `meta.db`.
struct ReadPool {
    conns: Mutex<Vec<Connection>>,
    cvar: Condvar,
    checkpoint_guard: Arc<RwLock<()>>,
}

impl ReadPool {
    fn open(meta_db_path: &Path, checkpoint_guard: Arc<RwLock<()>>) -> Result<Self, VfsError> {
        let pool_size = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, MAX_READ_POOL_SIZE);
        Self::open_with_size(meta_db_path, checkpoint_guard, pool_size)
    }

    fn open_with_size(
        meta_db_path: &Path,
        checkpoint_guard: Arc<RwLock<()>>,
        pool_size: usize,
    ) -> Result<Self, VfsError> {
        let pool_size = pool_size.clamp(1, MAX_READ_POOL_SIZE);
        let mut conns = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            let conn = Connection::open_with_flags(
                meta_db_path,
                SqliteOpenFlags::SQLITE_OPEN_READ_ONLY | SqliteOpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(sqlite_err)?;
            conn.execute_batch(
                "PRAGMA cache_size = -4096;
                 PRAGMA mmap_size = 268435456;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA busy_timeout = 5000;
                 PRAGMA query_only = ON;",
            )
            .map_err(sqlite_err)?;
            conn.set_prepared_statement_cache_capacity(READ_POOL_STMT_CACHE_CAPACITY);
            conns.push(conn);
        }

        Ok(Self {
            conns: Mutex::new(conns),
            cvar: Condvar::new(),
            checkpoint_guard,
        })
    }

    fn checkout(&self) -> ReadConnGuard<'_> {
        #[cfg(debug_assertions)]
        READ_POOL_CHECKED_OUT.with(|active| {
            debug_assert!(
                !active.get(),
                "nested ReadPool::checkout on the same thread can deadlock under pool exhaustion"
            );
            active.set(true);
        });

        // Construct `ReadConnGuard` immediately so any unwind restores both the debug
        // non-reentrancy flag and any popped `Connection`.
        let mut guard = ReadConnGuard {
            pool: self,
            conn: None,
            checkpoint_read: None,
        };

        // Pop a pooled Connection BEFORE acquiring `checkpoint_guard.read()` so threads queued
        // waiting for a free pool slot never hold `checkpoint_guard.read()` and delay checkpoints.
        let conn = {
            let mut pool_guard = self.conns.lock();
            loop {
                if let Some(conn) = pool_guard.pop() {
                    break conn;
                }
                self.cvar.wait(&mut pool_guard);
            }
        };
        guard.conn = Some(conn);
        guard.checkpoint_read = Some(self.checkpoint_guard.read());
        guard
    }
}

struct ReadConnGuard<'a> {
    pool: &'a ReadPool,
    conn: Option<Connection>,
    checkpoint_read: Option<RwLockReadGuard<'a, ()>>,
}

impl std::ops::Deref for ReadConnGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("connection present until drop")
    }
}

impl Drop for ReadConnGuard<'_> {
    fn drop(&mut self) {
        // If an unexpected panic unwound out of an active read transaction, roll it back
        // while still holding `checkpoint_guard.read()` so SQLite's `WAL_READ_LOCK` is
        // released before any waiting `TRUNCATE` checkpoint can proceed.
        if let Some(ref c) = self.conn
            && !c.is_autocommit()
        {
            let _ = c.execute_batch("ROLLBACK");
        }
        // Release `checkpoint_guard.read()` before returning `conn` to the pool so a waiting
        // checkpoint writer can acquire the exclusive guard immediately without racing woken
        // waiters.
        drop(self.checkpoint_read.take());
        if let Some(conn) = self.conn.take() {
            self.pool.conns.lock().push(conn);
            self.pool.cvar.notify_one();
        }
        #[cfg(debug_assertions)]
        READ_POOL_CHECKED_OUT.with(|active| active.set(false));
    }
}

/// Request payload for atomically committing a newly uploaded `.bpack` into `meta.db`
/// and promoting all eligible `pending_generation`s.
#[derive(Debug, Clone)]
pub struct CommitPackRequest {
    pub pack_id: PackId,
    pub created_epoch: u64,
    pub total_bytes: u64,
    pub payload_raw_bytes: u64,
    pub created_at_ns: i64,
    pub entries: Vec<PackChunkEntry>,
}

/// Canonical `packs.state` values per `DESIGN.md` §3.1.
pub const PACK_STATE_ACTIVE: i64 = 0;
pub const PACK_STATE_COMPACTING: i64 = 1;
pub const PACK_STATE_DRAINING_GRACE: i64 = 2;

/// Row snapshot from `meta.db`'s `packs` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackRow {
    pub pack_id: PackId,
    pub created_epoch: u64,
    pub total_bytes: u64,
    pub payload_raw_bytes: u64,
    pub live_raw_bytes: u64,
    pub live_chunks: u64,
    pub state: i64,
    pub created_at_ns: i64,
    pub cutover_commit_ns: Option<i64>,
    pub grace_until_ns: Option<i64>,
}

/// History-Aware Rewriting (HAR) fragmentation metrics computed for an `Active` `Pack`.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct PackFragmentationMetrics {
    pub live_chunks: usize,
    pub live_enc_bytes: u64,
    pub live_span_bytes: u64,
    pub discontiguous_gaps: usize,
    /// Fraction of the Pack's `[min_live_offset .. max_live_end)` byte span occupied by dead gaps.
    pub hole_ratio: f64,
    /// Fraction of adjacent live-Chunk pairs separated by at least one dead Chunk gap.
    pub run_fragmentation: f64,
    /// Cross-Pack file scatter ratio (`1 - 1/K`) averaged over live Chunks belonging to files
    /// scattered across `K >= 2` Packs (excluding healthy large sequential files).
    pub file_scatter_ratio: f64,
}

/// Combined output of [`MetaStore::compute_har_pack_analysis`]: per-Pack HAR fragmentation metrics
/// plus `(parent_inode, inode, logical_offset)` locality hints for Step 2 repacking into `P_new`.
#[derive(Debug, Default, Clone)]
pub struct HarPackAnalysis {
    pub metrics: HashMap<PackId, PackFragmentationMetrics>,
    pub chunk_locality: HashMap<ChunkId, ChunkLocalityHint>,
}

/// Newly encoded `P_new` metadata supplied to [`GcCutoverRequest`].
#[derive(Debug, Clone)]
pub struct GcNewPackMeta {
    pub pack_id: PackId,
    pub created_epoch: u64,
    pub total_bytes: u64,
    pub payload_raw_bytes: u64,
    pub entries: Vec<PackChunkEntry>,
}

/// Request to atomically cut over compacted `P_old` Packs (or drain empty `live_chunks == 0` Packs)
/// to `state = 2 (DrainingGrace)` in a single `meta.db` writer transaction.
///
/// The `cutover_commit_ns` timestamp is sampled monotonically on the dedicated writer thread
/// inside `op_cutover_gc_pack` so every GC cutover is strictly totally ordered with respect to
/// `checkpoint_truncate_quiesced()` snapshot checkpoints.
#[derive(Debug, Clone)]
pub struct GcCutoverRequest {
    pub old_pack_ids: Vec<PackId>,
    pub new_pack: Option<GcNewPackMeta>,
}

/// Outcome returned by [`MetaStore::cutover_gc_pack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcCutoverOutcome {
    pub new_pack_id: Option<PackId>,
    pub migrated_chunks: u64,
    pub migrated_raw_bytes: u64,
    pub draining_pack_ids: Vec<PackId>,
    pub deferred_pack_ids: Vec<PackId>,
}

/// Summary returned by [`MetaStore::commit_pack`].
#[derive(Debug, Clone)]
pub struct CommitPackOutcome {
    pub pack_id: PackId,
    pub live_chunks: u64,
    pub live_raw_bytes: u64,
    pub packed_chunk_ids: Vec<ChunkId>,
    pub promoted_inodes: Vec<InodeId>,
}

/// Remote `.bpack` location of a packed `Chunk` joined from `chunks` + `packs` in `meta.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkLocation {
    pub chunk_id: ChunkId,
    pub pack_id: PackId,
    pub created_epoch: u64,
    pub pack_offset: u64,
    pub pack_enc_len: u32,
    pub raw_len: u32,
    pub compression: u8,
    pub is_pinned: bool,
}

/// Summary returned by [`MetaStore::pin_inode`] and [`MetaStore::unpin_inode`].
#[derive(Debug, Clone)]
pub struct PinOpOutcome {
    pub inode: InodeId,
    pub changed: bool,
    pub propagated_inline: bool,
    pub pending_propagation: bool,
    pub newly_pinned_chunks: Vec<ChunkId>,
    pub newly_unpinned_chunks: Vec<ChunkId>,
}

/// Summary returned by [`MetaStore::drain_pin_propagation_batch`].
#[derive(Debug, Default, Clone)]
pub struct PinPropagationBatchOutcome {
    pub inodes_updated: usize,
    pub row_completed: bool,
    pub has_more_pending: bool,
    pub has_positive_pending: bool,
    pub newly_pinned_chunks: Vec<ChunkId>,
    pub newly_unpinned_chunks: Vec<ChunkId>,
}

/// Subtree chunk metadata entry returned by [`MetaStore::list_subtree_inodes_and_chunks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubtreeChunkInfo {
    pub chunk_id: ChunkId,
    pub raw_len: u64,
    pub is_packed: bool,
    pub is_pinned: bool,
}

type ChunkLocationRow = (Vec<u8>, i64, i64, i64, i64, i64, bool);

/// Write operations executed serially (with opportunistic group commit) on the dedicated writer thread.
pub enum WriteOp {
    Create {
        parent: InodeId,
        name: String,
        mode: u32,
        flags: OpenFlags,
        owner: PrincipalId,
        now_ns: i64,
    },
    Mkdir {
        parent: InodeId,
        name: String,
        mode: u32,
        owner: PrincipalId,
        now_ns: i64,
    },
    SetAttr {
        inode: InodeId,
        attr: SetAttr,
        now_ns: i64,
    },
    TruncateOnOpen {
        inode: InodeId,
        now_ns: i64,
    },
    WriteInline {
        inode: InodeId,
        offset: u64,
        append: bool,
        data: Vec<u8>,
        now_ns: i64,
        preserve_mtime: bool,
    },
    /// Commit a coalesced full inline payload buffer in one metadata transaction.
    FlushInline {
        inode: InodeId,
        data: Vec<u8>,
        mtime_ns: i64,
        ctime_ns: i64,
        fdatasync_wal: bool,
    },
    Unlink {
        parent: InodeId,
        name: String,
        now_ns: i64,
    },
    Rmdir {
        parent: InodeId,
        name: String,
        now_ns: i64,
    },
    Rename {
        parent: InodeId,
        name: String,
        new_parent: InodeId,
        new_name: String,
        no_replace: bool,
        now_ns: i64,
    },
    Link {
        inode: InodeId,
        new_parent: InodeId,
        new_name: String,
        now_ns: i64,
    },
    Symlink {
        parent: InodeId,
        name: String,
        target: Vec<u8>,
        owner: PrincipalId,
        now_ns: i64,
    },
    SetXattr {
        inode: InodeId,
        name: String,
        value: Vec<u8>,
        flags: XattrFlags,
        now_ns: i64,
    },
    RemoveXattr {
        inode: InodeId,
        name: String,
        now_ns: i64,
    },
    SweepIfUnlinked {
        inode: InodeId,
    },
    SyncStagedAttr {
        inode: InodeId,
        size: u64,
        mtime_ns: i64,
        ctime_ns: i64,
        mark_uncommitted: bool,
        fdatasync_wal: bool,
    },
    SealChunks {
        inode: InodeId,
        size: u64,
        mtime_ns: i64,
        ctime_ns: i64,
        now_ns: i64,
        extents: Vec<FileExtent>,
        chunk_raw_lens: Vec<(ChunkId, u64)>,
        fdatasync_wal: bool,
        mark_uncommitted: bool,
    },
    SealInline {
        inode: InodeId,
        data: Vec<u8>,
        mtime_ns: i64,
        ctime_ns: i64,
        fdatasync_wal: bool,
    },
    CommitPack(CommitPackRequest),
    MarkPacksCompacting {
        pack_ids: Vec<PackId>,
    },
    ResetCompactingPacks {
        pack_ids: Option<Vec<PackId>>,
    },
    CutoverGcPack(GcCutoverRequest),
    StampPacksGrace {
        pack_ids: Vec<PackId>,
        grace_until_ns: i64,
    },
    DeleteDrainedPacks {
        pack_ids: Vec<PackId>,
    },
    PromoteReadyPending,
    PinInode {
        inode: InodeId,
        original_path: String,
        now_ns: i64,
    },
    UnpinInode {
        inode: InodeId,
    },
    DrainPinPropagationBatch {
        max_inodes: usize,
    },
    /// Reconcile `local_chunks` pack/pin state for `chunk_ids` against `meta.db` on the writer
    /// thread so aborted-seal cleanup serializes strictly with `CommitPack`/`SealChunks`/`Unlink`/`Pin`.
    ReconcileLocalChunks {
        chunk_ids: Vec<ChunkId>,
        now_ns: i64,
    },
    FsyncWal,
    FsyncWalWithPackRefs,
    CheckpointTruncate,
    ShrinkMemory,
}

/// Result payload returned by the writer thread.
#[allow(clippy::large_enum_variant)]
pub enum WriteOutcome {
    Unit,
    Attr(CachedInode),
    Created {
        entry: CachedInode,
        is_new: bool,
    },
    Written(u32),
    WrittenWithAttr {
        written: u32,
        attr: FileAttr,
    },
    /// Sealing was skipped because the inode was unlinked (`nlink == 0`) or deleted before commit.
    SkippedUnlinked,
    /// Optional inode hard-deleted during `Unlink` / `Rename` (so callers can clean up any
    /// closed staged working file on the caller thread after commit without deadlocking the writer).
    DeletedInode(Option<InodeId>),
    PackCommitted(CommitPackOutcome),
    Count(usize),
    GcCutover(GcCutoverOutcome),
    PromotedInodes(Vec<InodeId>),
    PinOp(PinOpOutcome),
    PinPropagationBatch(PinPropagationBatchOutcome),
    CheckpointTruncated(CheckpointResult),
    FsyncWalLen(u64),
    FsyncWalWithPackRefs {
        wal_file_len: u64,
        committed_end: Option<u64>,
        referenced_pack_ids: Vec<PackId>,
    },
}

enum CacheMutation {
    UpdateInode(CachedInode),
    UpdateInodeAttrOnly(CachedInode),
    InvalidateInode(InodeId),
    DeleteInode(InodeId),
    UpdateDentry(InodeId, String, CachedDentry),
    UpdateInlinePayload(InodeId, Arc<[u8]>),
    UpdateSymlink(InodeId, Arc<[u8]>),
}

type WriteResult = Result<WriteOutcome, VfsError>;
type WriteReply = SyncSender<WriteResult>;

struct WriteTask {
    op: WriteOp,
    reply: WriteReply,
}

impl WriteTask {
    fn is_barrier(&self) -> bool {
        matches!(
            self.op,
            WriteOp::FsyncWal
                | WriteOp::FsyncWalWithPackRefs
                | WriteOp::CheckpointTruncate
                | WriteOp::ShrinkMemory
        )
    }

    fn needs_post_commit_wal_sync(&self) -> bool {
        matches!(
            self.op,
            WriteOp::SyncStagedAttr {
                fdatasync_wal: true,
                ..
            } | WriteOp::FlushInline {
                fdatasync_wal: true,
                ..
            } | WriteOp::SealChunks {
                fdatasync_wal: true,
                ..
            } | WriteOp::SealInline {
                fdatasync_wal: true,
                ..
            }
        )
    }
}

enum WriterMsg {
    Single(WriteTask),
    Batch(Vec<WriteTask>),
}

/// Metadata store combining the dedicated SQLite writer thread, read-only connection pool,
/// and 64-way sharded [`HotCache`].
pub struct MetaStore {
    meta_db_path: PathBuf,
    volume_id: VolumeId,
    case_policy: CasePolicy,
    read_pool: ReadPool,
    cache: Arc<HotCache>,
    tx: Option<Sender<WriterMsg>>,
    writer_handle: Option<JoinHandle<()>>,
    commit_batches: Arc<AtomicU64>,
    commit_notify: Arc<Notify>,
    submitted_ops: AtomicU64,
    inode_count: Arc<AtomicU64>,
    fs_ring: Arc<RwLock<FsMutationRing>>,
}

impl std::fmt::Debug for MetaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetaStore")
            .field("case_policy", &self.case_policy)
            .finish_non_exhaustive()
    }
}

impl MetaStore {
    /// Open `meta.db` inside `data_dir`, sweep any orphaned `nlink == 0` inodes from
    /// an unclean shutdown, open the read-only pool, and spawn the dedicated writer thread.
    pub fn open(
        data_dir: &Path,
        cache: Arc<HotCache>,
        handle_hooks: HandleHooks,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, VfsError> {
        Self::open_with_min_commit_ts(data_dir, cache, handle_hooks, clock, 0)
    }

    /// Open `meta.db` with an explicit monotonic commit-timestamp floor (`min_commit_ts_ns`,
    /// typically seeded from `local.db`'s `last_checkpoint_ts_ns`) so subsequent checkpoints
    /// and Pack GC cutovers strictly post-date prior snapshots even after a restart + backward
    /// wall-clock step.
    pub fn open_with_min_commit_ts(
        data_dir: &Path,
        cache: Arc<HotCache>,
        handle_hooks: HandleHooks,
        clock: Arc<dyn Clock>,
        min_commit_ts_ns: i64,
    ) -> Result<Self, VfsError> {
        let meta_db_path = data_dir.join("meta.db");
        let wal_path = wal_path_for(&meta_db_path);
        let mut writer_conn =
            open_meta_db(&meta_db_path).map_err(|e| VfsError::Io(e.to_string()))?;
        writer_conn.set_prepared_statement_cache_capacity(WRITER_STMT_CACHE_CAPACITY);

        let db_page_size_i64: i64 = writer_conn
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(sqlite_err)?;
        let db_page_size = u32::try_from(db_page_size_i64)
            .ok()
            .filter(|ps| ps.is_power_of_two() && (512..=65536).contains(ps))
            .unwrap_or(4096);

        // Seed exact committed `mxFrame` from any pre-existing `meta.db-wal` BEFORE registering
        // the `wal_hook` and running startup orphan sweep so uncommitted trailing frames from an
        // unclean shutdown (under `PERSIST_WAL = 1`) are excluded from `committed_end`.
        let (init_mx_frame, init_frames_known) = match std::fs::read(&wal_path) {
            Ok(bytes) => match parse_sqlite_wal(&bytes) {
                Ok(Some(parsed)) if parsed.header.page_size == db_page_size => {
                    (parsed.mx_committed_frame, true)
                }
                Ok(None) => (0, true),
                Ok(Some(_)) | Err(_) => (0, false),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, true),
            Err(_) => (0, false),
        };
        let committed_wal_frames = Arc::new(AtomicU32::new(init_mx_frame));
        let wal_frames_known = Arc::new(AtomicBool::new(init_frames_known));
        {
            let hook_frames = Arc::clone(&committed_wal_frames);
            let hook_known = Arc::clone(&wal_frames_known);
            // Registering `wal_hook` replaces SQLite's autocheckpoint callback; returning `Ok(())`
            // without checkpointing preserves `wal_autocheckpoint = 0` while tracking `mxFrame`
            // atomically on every commit with zero syscalls.
            writer_conn
                .wal_hook(Some(move |wal: &mut Wal, pages: std::ffi::c_int| {
                    if wal.name() == rusqlite::MAIN_DB
                        && let Ok(n) = u32::try_from(pages)
                    {
                        hook_frames.store(n, Ordering::Release);
                        hook_known.store(true, Ordering::Release);
                    }
                    Ok(())
                }))
                .map_err(sqlite_err)?;
        }

        let (volume_id_str, case_policy_str): (String, String) = writer_conn
            .query_row(
                "SELECT volume_id, case_policy FROM volume_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sqlite_err)?;
        let volume_id = volume_id_str
            .parse::<VolumeId>()
            .map_err(|e| VfsError::Io(format!("invalid volume_id in meta.db: {e}")))?;
        let case_policy = CasePolicy::from_db_str(&case_policy_str)?;

        // Crash recovery: sweep any open-unlinked (nlink = 0) inodes left behind by a prior crash.
        let dead_dirty = sweep_orphaned_unlinked_inodes(&mut writer_conn)?;
        if !dead_dirty.is_empty() {
            (handle_hooks.on_dead_dirty_chunks)(dead_dirty);
        }

        // Seed the writer thread's monotonic commit timestamp from both any previously recorded
        // `cutover_commit_ns` in `meta.db` and the persisted `last_checkpoint_ts_ns` floor from
        // `local.db` so checkpoints and cutovers after a reopen strictly post-date prior ones.
        let max_cutover_ts_ns: i64 = writer_conn
            .query_row(
                "SELECT COALESCE(MAX(cutover_commit_ns), 0) FROM packs",
                [],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;
        let initial_commit_ts_ns = max_cutover_ts_ns.max(min_commit_ts_ns);

        // O(1) primary-key rightmost seek instead of a mount-time full-table `COUNT(*)` scan.
        let initial_inode_count: i64 = writer_conn
            .query_row("SELECT COALESCE(MAX(inode), 0) FROM inodes", [], |r| {
                r.get(0)
            })
            .map_err(sqlite_err)?;
        let inode_count = Arc::new(AtomicU64::new(initial_inode_count.max(0) as u64));

        let checkpoint_guard = Arc::new(RwLock::new(()));
        let read_pool = ReadPool::open(&meta_db_path, checkpoint_guard.clone())?;
        let (tx, rx) = mpsc::channel::<WriterMsg>();
        let commit_batches = Arc::new(AtomicU64::new(0));
        let fs_ring = Arc::new(RwLock::new(FsMutationRing::new(FSMONITOR_RING_CAPACITY)));
        let commit_notify = Arc::new(Notify::new());

        let writer_cache = cache.clone();
        let writer_batches = commit_batches.clone();
        let writer_notify = commit_notify.clone();
        let writer_inode_count = inode_count.clone();
        let writer_fs_ring = fs_ring.clone();
        let writer_handle = thread::Builder::new()
            .name("bottomless-meta-writer".into())
            .spawn(move || {
                writer_loop(
                    writer_conn,
                    wal_path,
                    db_page_size,
                    committed_wal_frames,
                    wal_frames_known,
                    case_policy,
                    writer_cache,
                    handle_hooks,
                    writer_batches,
                    writer_notify,
                    writer_inode_count,
                    writer_fs_ring,
                    checkpoint_guard,
                    clock,
                    initial_commit_ts_ns,
                    rx,
                );
            })
            .map_err(|e| VfsError::Io(format!("failed to spawn meta writer thread: {e}")))?;

        Ok(Self {
            meta_db_path,
            volume_id,
            case_policy,
            read_pool,
            cache,
            tx: Some(tx),
            writer_handle: Some(writer_handle),
            commit_batches,
            commit_notify,
            submitted_ops: AtomicU64::new(0),
            inode_count,
            fs_ring,
        })
    }

    /// Query the in-memory writer-thread mutation ring for paths changed since `since_token`.
    ///
    /// When `prefix` is provided (e.g. a nested Git repository inside the `Volume`), only paths
    /// strictly inside `prefix/` are returned with `prefix/` stripped.
    pub fn fsmonitor_since(
        &self,
        since_token: Option<&str>,
        prefix: Option<&str>,
    ) -> FsMonitorSnapshot {
        self.fs_ring
            .read()
            .query_since(since_token, prefix, self.case_policy)
    }

    /// Return the current `fsmonitor` session token (`<session_id>:<commit_seq>`).
    pub fn fsmonitor_current_token(&self) -> String {
        self.fs_ring.read().current_token()
    }

    /// Override the bounded in-memory `fsmonitor` ring capacity (intended for testing overflow).
    pub fn set_fsmonitor_ring_capacity(&self, capacity: usize) {
        self.fs_ring.write().set_capacity(capacity);
    }

    /// Record an immediate in-memory mutation for `inode` (used by staged writes, `PendingInline`
    /// writes, and staged truncates that defer `WriteOp` submission until debounce/seal/flush).
    pub fn record_fs_mutation_inode(&self, inode: InodeId) {
        if inode == ROOT_INODE {
            return;
        }
        let conn = self.read_pool.checkout();
        let events = match resolve_inode_paths(&conn, inode) {
            Ok(paths) => paths
                .into_iter()
                .filter(|p| !p.is_empty())
                .map(FsMutationEvent::Path)
                .collect::<Vec<_>>(),
            Err(()) => vec![FsMutationEvent::FullRescan],
        };
        drop(conn);
        if !events.is_empty() {
            self.fs_ring.write().record_batch(events);
        }
    }

    pub fn meta_db_path(&self) -> &Path {
        &self.meta_db_path
    }

    pub fn wal_path(&self) -> PathBuf {
        wal_path_for(&self.meta_db_path)
    }

    pub const fn volume_id(&self) -> VolumeId {
        self.volume_id
    }

    pub const fn case_policy(&self) -> CasePolicy {
        self.case_policy
    }

    pub fn cache(&self) -> &Arc<HotCache> {
        &self.cache
    }

    pub fn commit_batches(&self) -> u64 {
        self.commit_batches.load(Ordering::Acquire)
    }

    /// Shared notification fired after every committed metadata batch that can introduce
    /// new Dirty Chunks, pending file extents, or WAL frames (i.e. excluding pure `CommitPack`
    /// batches, whose Pack commits are signaled separately after local bookkeeping completes).
    ///
    /// Background loops enable their `Notified` waiter BEFORE reading `commit_batches()` and
    /// use `notify_waiters()` so multiple waiters (`Packer` + `Replicator`) never miss a wakeup.
    pub fn commit_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.commit_notify)
    }

    /// Total number of [`WriteOp`] requests submitted to the metadata writer thread.
    pub fn submitted_ops(&self) -> u64 {
        self.submitted_ops.load(Ordering::Acquire)
    }

    /// Submit a write op to the dedicated writer thread and wait for its durable commit result.
    pub fn submit(&self, op: WriteOp) -> Result<WriteOutcome, VfsError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| VfsError::Io("meta writer thread shut down".into()))?;
        self.submitted_ops.fetch_add(1, Ordering::AcqRel);
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(WriterMsg::Single(WriteTask {
            op,
            reply: reply_tx,
        }))
        .map_err(|_| VfsError::Io("meta writer channel closed".into()))?;
        reply_rx
            .recv()
            .map_err(|_| VfsError::Io("meta writer dropped reply".into()))?
    }

    /// Submit a batch of write ops to the dedicated writer thread as a single atomic batch
    /// envelope so all ops execute within one SQLite writer transaction, returning each op's
    /// result in submission order.
    pub fn submit_batch(&self, ops: Vec<WriteOp>) -> Vec<Result<WriteOutcome, VfsError>> {
        let len = ops.len();
        if len == 0 {
            return Vec::new();
        }
        let Some(tx) = self.tx.as_ref() else {
            return (0..len)
                .map(|_| Err(VfsError::Io("meta writer thread shut down".into())))
                .collect();
        };
        self.submitted_ops.fetch_add(len as u64, Ordering::AcqRel);
        let mut tasks = Vec::with_capacity(len);
        let mut receivers = Vec::with_capacity(len);
        for op in ops {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            tasks.push(WriteTask {
                op,
                reply: reply_tx,
            });
            receivers.push(reply_rx);
        }
        let msg = if tasks.len() == 1 {
            WriterMsg::Single(tasks.pop().expect("len == 1"))
        } else {
            WriterMsg::Batch(tasks)
        };
        if tx.send(msg).is_err() {
            return (0..len)
                .map(|_| Err(VfsError::Io("meta writer channel closed".into())))
                .collect();
        }
        receivers
            .into_iter()
            .map(|rx| {
                rx.recv()
                    .unwrap_or_else(|_| Err(VfsError::Io("meta writer dropped reply".into())))
            })
            .collect()
    }

    /// Read-through cached inode lookup using per-shard seqlock epoch validation.
    ///
    /// Returns the shared [`Arc<CachedInode>`] directly from [`HotCache`] so warm lookups avoid
    /// cloning the inode entry.
    pub fn get_inode(&self, inode: InodeId) -> Result<Arc<CachedInode>, VfsError> {
        if let Some(hit) = self.cache.get_inode(inode) {
            return Ok(hit);
        }
        let epoch = self.cache.inode_epoch(inode);
        let conn = self.read_pool.checkout();
        let entry = with_read_tx(&conn, |c| query_inode(c, inode))?.ok_or(VfsError::NotFound)?;
        drop(conn);
        let entry = Arc::new(entry);
        let stored = self
            .cache
            .insert_inode_arc_if_epoch_matches(inode, Arc::clone(&entry), epoch)
            .unwrap_or(entry);
        Ok(stored)
    }

    pub(crate) fn lookup_dentry_miss(
        &self,
        parent: InodeId,
        name_folded: &str,
    ) -> Result<Option<(InodeId, NodeKind, String)>, VfsError> {
        let epoch = self.cache.dentry_epoch(parent, name_folded);
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT child_inode, child_kind, name FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            )
            .map_err(sqlite_err)?;
        let row: Option<(i64, i64, String)> = stmt
            .query_row(params![parent.0 as i64, name_folded], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()
            .map_err(sqlite_err)?;
        drop(stmt);
        drop(conn);

        match row {
            Some((child_id, child_kind, canonical_name)) => {
                let id = InodeId(child_id as u64);
                let kind = NodeKind::try_from_db_i64(child_kind)?;
                let entry = CachedDentryEntry::new(id, kind, &canonical_name, name_folded);
                let _ = self.cache.insert_dentry_if_epoch_matches(
                    parent,
                    name_folded,
                    Some(entry),
                    epoch,
                );
                Ok(Some((id, kind, canonical_name)))
            }
            None => {
                let _ = self
                    .cache
                    .insert_dentry_if_epoch_matches(parent, name_folded, None, epoch);
                Ok(None)
            }
        }
    }

    /// Read-through cached dentry lookup (caches both positive and negative `ENOENT` hits).
    ///
    /// # Precondition
    /// Callers MUST verify `parent` has `kind == NodeKind::Directory` before invoking this on a
    /// cold miss; negative (`None`) entries inserted into `HotCache::dentry_shards` rely on that
    /// invariant so `LocalVfs::lookup` can skip `get_inode(parent)` on warm hits without masking
    /// `VfsError::NotDirectory`.
    pub fn lookup_dentry(
        &self,
        parent: InodeId,
        name_folded: &str,
    ) -> Result<Option<(InodeId, NodeKind)>, VfsError> {
        if let Some(hit) = self.cache.get_dentry_id(parent, name_folded) {
            return Ok(hit);
        }
        Ok(self
            .lookup_dentry_miss(parent, name_folded)?
            .map(|(id, kind, _)| (id, kind)))
    }

    /// Look up `(parent, name_folded)` and return the canonical stored `dentries.name`.
    ///
    /// Serves both positive and negative (`ENOENT`) hits directly from [`HotCache`] for all
    /// [`CasePolicy`] values and Unicode filenames (storing an optional canonical name in
    /// [`CachedDentryEntry`] whenever `dentries.name != dentries.name_folded`).
    ///
    /// # Precondition
    /// Same as [`Self::lookup_dentry`]: callers MUST verify `parent` is a `NodeKind::Directory`
    /// before populating negative entries into `HotCache::dentry_shards`.
    pub fn lookup_dentry_with_name(
        &self,
        parent: InodeId,
        name_folded: &str,
    ) -> Result<Option<(InodeId, NodeKind, String)>, VfsError> {
        if let Some(hit) = self.cache.get_dentry(parent, name_folded) {
            return Ok(hit.map(|entry| {
                let canonical = entry.canonical_name_or(name_folded).to_owned();
                (entry.inode, entry.kind, canonical)
            }));
        }
        self.lookup_dentry_miss(parent, name_folded)
    }

    pub fn readdir(&self, parent: InodeId, offset: u64) -> Result<Vec<DirEntry>, VfsError> {
        self.readdir_limited(parent, offset, None)
    }

    pub fn readdir_limited(
        &self,
        parent: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<Vec<DirEntry>, VfsError> {
        self.readdir_page(parent, offset, limit).map(|(e, _)| e)
    }

    /// Read up to `limit` directory entries strictly after `offset` and return `(entries, eof)`.
    ///
    /// Serves warm directories directly from `HotCache::dir_shards` without querying SQLite.
    /// On a bounded miss, queries `LIMIT (limit + 1)` so `eof` is exact even when the directory
    /// size is an exact multiple of `limit`, and populates `dir_shards` when `offset == 0 && eof`.
    pub fn readdir_page(
        &self,
        parent: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<(Vec<DirEntry>, bool), VfsError> {
        if offset >= i64::MAX as u64 {
            return Ok((Vec::new(), true));
        }
        if limit == Some(0) {
            return Ok((Vec::new(), false));
        }
        if let Some(cached) = self.cache.get_dir_listing(parent) {
            let start = cached.partition_point(|e| e.cookie <= offset);
            let slice = &cached[start..];
            let (take, eof) = match limit {
                Some(lim) if slice.len() > lim => (lim, false),
                _ => (slice.len(), true),
            };
            return Ok((slice[..take].to_vec(), eof));
        }
        let epoch = self.cache.dir_epoch(parent);
        if let Some(lim) = limit {
            let query_lim = i64::try_from(lim.saturating_add(1)).unwrap_or(i64::MAX);
            let conn = self.read_pool.checkout();
            let mut stmt = conn
                .prepare_cached(
                    "SELECT cookie, child_inode, child_kind, name
                     FROM dentries
                     WHERE parent_inode = ?1 AND cookie > ?2
                     ORDER BY cookie ASC
                     LIMIT ?3",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![parent.0 as i64, offset as i64, query_lim], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(sqlite_err)?;

            let mut out = Vec::with_capacity(lim.min(1024));
            let mut eof = true;
            for row in rows {
                let (cookie, child_inode, child_kind, name) = row.map_err(sqlite_err)?;
                if out.len() == lim {
                    eof = false;
                    break;
                }
                out.push(DirEntry {
                    cookie: cookie as u64,
                    inode: InodeId(child_inode as u64),
                    kind: NodeKind::try_from_db_i64(child_kind)?,
                    name,
                });
            }
            drop(stmt);
            drop(conn);

            // When starting at offset 0 and we observed the complete directory listing (`eof`),
            // populate `dir_shards` safely guarded by the pre-query seqlock epoch.
            if offset == 0 && eof {
                let arc: Arc<[DirEntry]> = out.as_slice().into();
                let _ = self
                    .cache
                    .insert_dir_listing_if_epoch_matches(parent, arc, epoch);
            }
            return Ok((out, eof));
        }

        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT cookie, child_inode, child_kind, name
                 FROM dentries
                 WHERE parent_inode = ?1
                 ORDER BY cookie ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![parent.0 as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut all = Vec::new();
        for row in rows {
            let (cookie, child_inode, child_kind, name) = row.map_err(sqlite_err)?;
            all.push(DirEntry {
                cookie: cookie as u64,
                inode: InodeId(child_inode as u64),
                kind: NodeKind::try_from_db_i64(child_kind)?,
                name,
            });
        }
        drop(stmt);
        drop(conn);

        let arc: Arc<[DirEntry]> = all.into();
        let _ = self
            .cache
            .insert_dir_listing_if_epoch_matches(parent, arc.clone(), epoch);
        let start = arc.partition_point(|e| e.cookie <= offset);
        Ok((arc[start..].to_vec(), true))
    }

    pub fn readdirplus(&self, parent: InodeId, offset: u64) -> Result<Vec<DirEntryPlus>, VfsError> {
        self.readdirplus_limited(parent, offset, None)
    }

    pub fn readdirplus_limited(
        &self,
        parent: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<Vec<DirEntryPlus>, VfsError> {
        let (entries, _) = self.readdirplus_page(parent, offset, limit)?;
        Ok(entries
            .into_iter()
            .map(|(entry, cached)| DirEntryPlus {
                entry,
                attr: cached.attr.clone(),
            })
            .collect())
    }

    /// Read up to `limit` directory entries paired with shared [`Arc<CachedInode>`] metadata
    /// strictly after `offset`, returning `(entries, eof)`.
    ///
    /// Serves warm directories directly from `HotCache::dir_shards` + `inode_shards` with zero
    /// SQLite queries; falls back to a single SQLite `JOIN` on any directory or child inode miss
    /// and warms `inode_shards`, `dentry_shards`, and (when `offset == 0 && eof`) `dir_shards`.
    #[allow(clippy::type_complexity)]
    pub fn readdirplus_page(
        &self,
        parent: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<(Vec<(DirEntry, Arc<CachedInode>)>, bool), VfsError> {
        if offset >= i64::MAX as u64 {
            return Ok((Vec::new(), true));
        }
        if limit == Some(0) {
            return Ok((Vec::new(), false));
        }

        // Fast path: serve from HotCache::dir_shards + inode_shards (Arc<CachedInode>) with zero
        // SQLite queries whenever the full page is warm.
        if let Some(cached_dir) = self.cache.get_dir_listing(parent) {
            let start = cached_dir.partition_point(|e| e.cookie <= offset);
            let slice = &cached_dir[start..];
            let (take, eof) = match limit {
                Some(lim) if slice.len() > lim => (lim, false),
                _ => (slice.len(), true),
            };
            let page = &slice[..take];
            let mut out = Vec::with_capacity(page.len());
            let mut all_warm = true;
            for entry in page {
                if let Some(cached_inode) = self.cache.get_inode(entry.inode) {
                    out.push((entry.clone(), cached_inode));
                } else {
                    all_warm = false;
                    break;
                }
            }
            if all_warm {
                return Ok((out, eof));
            }
        }

        // Snapshot dir, inode, and dentry shard seqlock epochs BEFORE querying SQLite so any
        // concurrent writer mutation aborts stale HotCache inserts (ADR-0004).
        let dir_epoch = self.cache.dir_epoch(parent);
        let inode_epochs = self.cache.snapshot_inode_epochs();
        let dentry_epochs = self.cache.snapshot_dentry_epochs();

        let sql = if limit.is_some() {
            "SELECT d.cookie, d.child_inode, d.child_kind, d.name, d.name_folded,
                    i.kind, i.mode, i.uid, i.gid, i.nlink, i.size,
                    i.atime_ns, i.mtime_ns, i.ctime_ns, i.crtime_ns, i.flags, i.generation,
                    i.write_generation, i.has_pending, i.committed_storage_kind,
                    EXISTS(SELECT 1 FROM xattrs WHERE inode = i.inode)
             FROM dentries d
             JOIN inodes i ON i.inode = d.child_inode
             WHERE d.parent_inode = ?1 AND d.cookie > ?2
             ORDER BY d.cookie ASC
             LIMIT ?3"
        } else {
            "SELECT d.cookie, d.child_inode, d.child_kind, d.name, d.name_folded,
                    i.kind, i.mode, i.uid, i.gid, i.nlink, i.size,
                    i.atime_ns, i.mtime_ns, i.ctime_ns, i.crtime_ns, i.flags, i.generation,
                    i.write_generation, i.has_pending, i.committed_storage_kind,
                    EXISTS(SELECT 1 FROM xattrs WHERE inode = i.inode)
             FROM dentries d
             JOIN inodes i ON i.inode = d.child_inode
             WHERE d.parent_inode = ?1 AND d.cookie > ?2
             ORDER BY d.cookie ASC"
        };
        let conn = self.read_pool.checkout();
        let mut stmt = conn.prepare_cached(sql).map_err(sqlite_err)?;
        let mut rows = if let Some(lim) = limit {
            let query_lim = i64::try_from(lim.saturating_add(1)).unwrap_or(i64::MAX);
            stmt.query(params![parent.0 as i64, offset as i64, query_lim])
                .map_err(sqlite_err)?
        } else {
            stmt.query(params![parent.0 as i64, offset as i64])
                .map_err(sqlite_err)?
        };

        let init_cap = limit.map_or(0, |n| n.min(1024));
        let mut out = Vec::with_capacity(init_cap);
        let mut cache_fills = Vec::with_capacity(init_cap);
        let mut eof = true;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            if limit.is_some_and(|lim| out.len() == lim) {
                eof = false;
                break;
            }
            let cookie = r.get::<_, i64>(0).map_err(sqlite_err)?;
            let child_inode = r.get::<_, i64>(1).map_err(sqlite_err)?;
            let child_kind_raw = r.get::<_, i64>(2).map_err(sqlite_err)?;
            let name = r.get::<_, String>(3).map_err(sqlite_err)?;
            let name_folded = r.get::<_, String>(4).map_err(sqlite_err)?;
            let kind_raw = r.get::<_, i64>(5).map_err(sqlite_err)?;
            let mode = r.get::<_, i64>(6).map_err(sqlite_err)?;
            let uid = r.get::<_, i64>(7).map_err(sqlite_err)?;
            let gid = r.get::<_, i64>(8).map_err(sqlite_err)?;
            let nlink = r.get::<_, i64>(9).map_err(sqlite_err)?;
            let size = r.get::<_, i64>(10).map_err(sqlite_err)?;
            let atime_ns = r.get::<_, i64>(11).map_err(sqlite_err)?;
            let mtime_ns = r.get::<_, i64>(12).map_err(sqlite_err)?;
            let ctime_ns = r.get::<_, i64>(13).map_err(sqlite_err)?;
            let crtime_ns = r.get::<_, i64>(14).map_err(sqlite_err)?;
            let flags = r.get::<_, i64>(15).map_err(sqlite_err)?;
            let generation = r.get::<_, i64>(16).map_err(sqlite_err)?;
            let write_generation = r.get::<_, i64>(17).map_err(sqlite_err)?;
            let has_pending_raw = r.get::<_, i64>(18).map_err(sqlite_err)?;
            let committed_storage_kind = r.get::<_, i64>(19).map_err(sqlite_err)?;
            let has_xattrs = r.get::<_, bool>(20).map_err(sqlite_err)?;

            let inode = InodeId(child_inode as u64);
            let child_kind = NodeKind::try_from_db_i64(child_kind_raw)?;
            let kind = NodeKind::try_from_db_i64(kind_raw)?;
            let has_pending = has_pending_raw != 0;
            let is_chunked = kind == NodeKind::RegularFile
                && (has_pending || committed_storage_kind == STORAGE_KIND_CHUNKS);
            let inline_extents = if is_chunked {
                None
            } else {
                Some(SmallVec::new())
            };

            let attr = FileAttr {
                inode,
                kind,
                size: size as u64,
                mode: mode as u32,
                nlink: nlink as u32,
                owner: PrincipalId {
                    uid: uid as u32,
                    gid: gid as u32,
                },
                atime_ns,
                mtime_ns,
                ctime_ns,
                crtime_ns,
                flags: InodeFlags(flags as u32),
                generation: generation as u64,
            };
            let cached_inode = Arc::new(CachedInode {
                attr,
                write_generation: write_generation as u64,
                has_pending,
                committed_storage_kind,
                inline_extents,
                has_xattrs,
            });
            let dentry_entry = CachedDentryEntry::new(inode, child_kind, &name, &name_folded);
            let entry = DirEntry {
                cookie: cookie as u64,
                inode,
                kind: child_kind,
                name,
            };
            cache_fills.push((name_folded, dentry_entry, Arc::clone(&cached_inode)));
            out.push((entry, cached_inode));
        }
        drop(rows);
        drop(stmt);
        drop(conn);

        for (name_folded, dentry_entry, cached_inode) in cache_fills {
            let inode = cached_inode.attr.inode;
            let _ = self.cache.insert_inode_arc_if_epoch_matches(
                inode,
                cached_inode,
                inode_epochs[inode_shard(inode)],
            );
            let _ = self.cache.insert_dentry_if_epoch_matches(
                parent,
                &name_folded,
                Some(dentry_entry),
                dentry_epochs[dentry_shard(parent, &name_folded)],
            );
        }

        // When starting at offset 0 and we observed the complete directory listing (`eof`),
        // populate `dir_shards` so subsequent `readdir` and `readdirplus` calls hit HotCache.
        if offset == 0 && eof {
            let dir_entries: Arc<[DirEntry]> = out
                .iter()
                .map(|(entry, _)| entry.clone())
                .collect::<Vec<_>>()
                .into();
            let _ = self
                .cache
                .insert_dir_listing_if_epoch_matches(parent, dir_entries, dir_epoch);
        }

        Ok((out, eof))
    }

    pub fn read_inline_payload(&self, inode: InodeId) -> Result<Vec<u8>, VfsError> {
        Ok(self.read_inline_payload_arc(inode)?.to_vec())
    }

    /// Read-through cached inline payload (`<= 4 KiB`) validated by `inode`'s shard seqlock epoch.
    pub fn read_inline_payload_arc(&self, inode: InodeId) -> Result<Arc<[u8]>, VfsError> {
        if let Some(hit) = self.cache.get_inline_payload(inode) {
            return Ok(hit);
        }
        let epoch = self.cache.inode_epoch(inode);
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached("SELECT data FROM inline_payloads WHERE inode = ?1")
            .map_err(sqlite_err)?;
        let data: Option<Vec<u8>> = stmt
            .query_row([inode.0 as i64], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?;
        drop(stmt);
        drop(conn);
        let arc: Arc<[u8]> = data.unwrap_or_default().into();
        let _ = self
            .cache
            .insert_inline_payload_if_epoch_matches(inode, arc.clone(), epoch);
        Ok(arc)
    }

    /// Read the active extent list for a regular file (latest `pending_file_extents` if
    /// `has_pending = 1`, otherwise committed `file_extents`) backed by `HotCache::extent_cache`.
    pub fn read_extents(&self, inode: InodeId) -> Result<Vec<FileExtent>, VfsError> {
        Ok(self.read_extents_arc(inode)?.to_vec())
    }

    /// Read-through cached active extent list for a regular file (validated by `inode`'s shard
    /// seqlock epoch so hot random/sequential reads on large files perform zero SQLite queries).
    pub fn read_extents_arc(&self, inode: InodeId) -> Result<Arc<[FileExtent]>, VfsError> {
        if let Some(hit) = self.cache.get_extents(inode) {
            return Ok(hit);
        }
        let epoch = self.cache.inode_epoch(inode);
        let conn = self.read_pool.checkout();
        let extents = with_read_tx(&conn, |c| {
            let mut stmt = c
                .prepare_cached(
                    "SELECT has_pending, pending_generation FROM inodes WHERE inode = ?1",
                )
                .map_err(sqlite_err)?;
            let row: Option<(i64, i64)> = stmt
                .query_row([inode.0 as i64], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()
                .map_err(sqlite_err)?;
            let Some((has_pending, pending_gen)) = row else {
                return Err(VfsError::NotFound);
            };
            if has_pending != 0 {
                query_pending_extents(c, inode, pending_gen, None)
            } else {
                query_committed_extents(c, inode, None)
            }
        })?;
        drop(conn);
        let arc: Arc<[FileExtent]> = extents.into();
        let _ = self
            .cache
            .insert_extents_if_epoch_matches(inode, arc.clone(), epoch);
        Ok(arc)
    }

    /// Filter `chunk_ids` down to those that currently have no row in `meta.db`'s `chunks` table.
    /// Used when an aborted/skipped seal needs to clean up newly-written local chunk files without
    /// deleting deduplicated chunks referenced by other live inodes.
    pub fn filter_unreferenced_chunks(
        &self,
        chunk_ids: &[ChunkId],
    ) -> Result<Vec<ChunkId>, VfsError> {
        if chunk_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.read_pool.checkout();
        with_read_tx(&conn, |c| {
            let mut stmt = c
                .prepare_cached("SELECT 1 FROM chunks WHERE chunk_id = ?1")
                .map_err(sqlite_err)?;
            let mut unreferenced = Vec::new();
            for &cid in chunk_ids {
                let exists: Option<i64> = stmt
                    .query_row([cid.as_bytes().as_slice()], |r| r.get(0))
                    .optional()
                    .map_err(sqlite_err)?;
                if exists.is_none() {
                    unreferenced.push(cid);
                }
            }
            Ok(unreferenced)
        })
    }

    pub fn read_symlink(&self, inode: InodeId) -> Result<Vec<u8>, VfsError> {
        if let Some(hit) = self.cache.get_symlink(inode) {
            return Ok(hit.to_vec());
        }
        let epoch = self.cache.inode_epoch(inode);
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached("SELECT target FROM symlinks WHERE inode = ?1")
            .map_err(sqlite_err)?;
        let target: Vec<u8> = stmt
            .query_row([inode.0 as i64], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?
            .ok_or(VfsError::NotFound)?;
        drop(stmt);
        drop(conn);
        let arc: Arc<[u8]> = target.clone().into();
        let _ = self
            .cache
            .insert_symlink_if_epoch_matches(inode, arc, epoch);
        Ok(target)
    }

    pub fn get_xattr(&self, inode: InodeId, name: &str) -> Result<Vec<u8>, VfsError> {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached("SELECT value FROM xattrs WHERE inode = ?1 AND name = ?2")
            .map_err(sqlite_err)?;
        stmt.query_row(params![inode.0 as i64, name], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?
            .ok_or(VfsError::NoData)
    }

    pub fn list_xattrs(&self, inode: InodeId) -> Result<Vec<String>, VfsError> {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached("SELECT name FROM xattrs WHERE inode = ?1 ORDER BY name ASC")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([inode.0 as i64], |r| r.get::<_, String>(0))
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(sqlite_err)?);
        }
        Ok(out)
    }

    /// Return the advisory inode count (seeded in O(1) from `MAX(inode)` on mount and maintained
    /// via atomic deltas on inode create/delete).
    #[inline]
    pub fn count_inodes(&self) -> Result<u64, VfsError> {
        Ok(self.inode_count.load(Ordering::Relaxed))
    }

    /// List all currently dirty (`pack_id IS NULL`) `Dirty Chunks` referenced by at least one live
    /// (`inodes.nlink > 0`) inode and their `raw_len` from `meta.db`.
    ///
    /// Enforces DESIGN.md §5: `Dirty Chunks` belonging exclusively to open-unlinked (`nlink == 0`)
    /// inodes are excluded so deleted open files are never packed or uploaded to remote storage.
    pub fn list_dirty_chunks(&self) -> Result<Vec<(ChunkId, u64)>, VfsError> {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT c.chunk_id, c.raw_len
                 FROM chunks c
                 WHERE c.pack_id IS NULL
                   AND (
                       EXISTS (
                           SELECT 1
                           FROM pending_file_extents pfe
                           JOIN inodes i ON i.inode = pfe.inode
                           WHERE pfe.chunk_id = c.chunk_id AND i.nlink > 0
                       )
                       OR EXISTS (
                           SELECT 1
                           FROM file_extents fe
                           JOIN inodes i ON i.inode = fe.inode
                           WHERE fe.chunk_id = c.chunk_id AND i.nlink > 0
                       )
                   )",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            if let Some(cid) =
                decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
            {
                let raw_len = r.get::<_, i64>(1).map_err(sqlite_err)?.max(0) as u64;
                out.push((cid, raw_len));
            }
        }
        Ok(out)
    }

    /// Look up the remote `.bpack` location of a single packed `Chunk` (`pack_id IS NOT NULL`).
    pub fn get_chunk_location(
        &self,
        chunk_id: &ChunkId,
    ) -> Result<Option<ChunkLocation>, VfsError> {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT c.pack_id, p.created_epoch, c.pack_offset, c.pack_enc_len,
                        c.raw_len, c.compression, c.pinned_refcount > 0
                 FROM chunks c
                 JOIN packs p ON p.pack_id = c.pack_id
                 WHERE c.chunk_id = ?1 AND c.pack_id IS NOT NULL",
            )
            .map_err(sqlite_err)?;
        let row: Option<ChunkLocationRow> = stmt
            .query_row([chunk_id.as_bytes().as_slice()], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .optional()
            .map_err(sqlite_err)?;

        let Some((
            pack_id_blob,
            created_epoch,
            pack_offset,
            pack_enc_len,
            raw_len,
            compression,
            is_pinned,
        )) = row
        else {
            return Ok(None);
        };
        let pack_arr: [u8; 16] = pack_id_blob.try_into().map_err(|v: Vec<u8>| {
            VfsError::Io(format!("invalid pack_id length {} in chunks", v.len()))
        })?;
        Ok(Some(ChunkLocation {
            chunk_id: *chunk_id,
            pack_id: PackId::from_bytes(pack_arr),
            created_epoch: created_epoch.max(1) as u64,
            pack_offset: pack_offset.max(0) as u64,
            pack_enc_len: pack_enc_len.max(0) as u32,
            raw_len: raw_len.max(0) as u32,
            compression: compression as u8,
            is_pinned,
        }))
    }

    /// Look up remote `.bpack` locations for a batch of `ChunkIds` in a single read transaction.
    pub fn get_chunk_locations_batch(
        &self,
        chunk_ids: &[ChunkId],
    ) -> Result<HashMap<ChunkId, ChunkLocation>, VfsError> {
        if chunk_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let conn = self.read_pool.checkout();
        with_read_tx(&conn, |c| {
            let mut stmt = c
                .prepare_cached(
                    "SELECT c.pack_id, p.created_epoch, c.pack_offset, c.pack_enc_len,
                            c.raw_len, c.compression, c.pinned_refcount > 0
                     FROM chunks c
                     JOIN packs p ON p.pack_id = c.pack_id
                     WHERE c.chunk_id = ?1 AND c.pack_id IS NOT NULL",
                )
                .map_err(sqlite_err)?;
            let mut out = HashMap::with_capacity(chunk_ids.len());
            for &cid in chunk_ids {
                if out.contains_key(&cid) {
                    continue;
                }
                let row: Option<ChunkLocationRow> = stmt
                    .query_row([cid.as_bytes().as_slice()], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    })
                    .optional()
                    .map_err(sqlite_err)?;
                if let Some((
                    pack_id_blob,
                    created_epoch,
                    pack_offset,
                    pack_enc_len,
                    raw_len,
                    compression,
                    is_pinned,
                )) = row
                {
                    let pack_arr: [u8; 16] = pack_id_blob.try_into().map_err(|v: Vec<u8>| {
                        VfsError::Io(format!("invalid pack_id length {} in chunks", v.len()))
                    })?;
                    out.insert(
                        cid,
                        ChunkLocation {
                            chunk_id: cid,
                            pack_id: PackId::from_bytes(pack_arr),
                            created_epoch: created_epoch.max(1) as u64,
                            pack_offset: pack_offset.max(0) as u64,
                            pack_enc_len: pack_enc_len.max(0) as u32,
                            raw_len: raw_len.max(0) as u32,
                            compression: compression as u8,
                            is_pinned,
                        },
                    );
                }
            }
            Ok(out)
        })
    }

    /// List up to `limit` live `Chunks` residing in `pack_id` with
    /// `pack_offset >= start_offset` and `pack_offset < max_end_offset`, ordered by `pack_offset`.
    /// Used for Pack-locality speculative read-around on small-Chunk cold misses.
    pub fn list_pack_chunks_from_offset(
        &self,
        pack_id: PackId,
        created_epoch: u64,
        start_offset: u64,
        max_end_offset: u64,
        limit: usize,
    ) -> Result<Vec<ChunkLocation>, VfsError> {
        if limit == 0 || start_offset >= max_end_offset {
            return Ok(Vec::new());
        }
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT chunk_id, pack_offset, pack_enc_len, raw_len, compression, pinned_refcount > 0
                 FROM chunks
                 WHERE pack_id = ?1
                   AND pack_id IS NOT NULL
                   AND refcount > 0
                   AND pack_offset >= ?2
                   AND pack_offset < ?3
                 ORDER BY pack_offset ASC
                 LIMIT ?4",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt
            .query(params![
                pack_id.as_bytes().as_slice(),
                start_offset as i64,
                max_end_offset as i64,
                limit as i64,
            ])
            .map_err(sqlite_err)?;
        let mut out = Vec::with_capacity(limit.min(64));
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            let cid_blob: Vec<u8> = r.get(0).map_err(sqlite_err)?;
            let Ok(arr) = <[u8; 32]>::try_from(cid_blob) else {
                continue;
            };
            let pack_offset = r.get::<_, i64>(1).map_err(sqlite_err)?.max(0) as u64;
            let pack_enc_len = r.get::<_, i64>(2).map_err(sqlite_err)?.max(0) as u32;
            let raw_len = r.get::<_, i64>(3).map_err(sqlite_err)?.max(0) as u32;
            let compression = r.get::<_, i64>(4).map_err(sqlite_err)? as u8;
            let is_pinned: bool = r.get(5).map_err(sqlite_err)?;
            out.push(ChunkLocation {
                chunk_id: ChunkId::from_bytes(arr),
                pack_id,
                created_epoch,
                pack_offset,
                pack_enc_len,
                raw_len,
                compression,
                is_pinned,
            });
        }
        Ok(out)
    }

    /// List up to `limit` live `Chunks` residing in `pack_id` with
    /// `min_start_offset <= pack_offset < before_offset`, ordered by `pack_offset DESC`
    /// (closest to `before_offset` first). Used for bidirectional Pack-locality read-around.
    pub fn list_pack_chunks_before_offset(
        &self,
        pack_id: PackId,
        created_epoch: u64,
        min_start_offset: u64,
        before_offset: u64,
        limit: usize,
    ) -> Result<Vec<ChunkLocation>, VfsError> {
        if limit == 0 || min_start_offset >= before_offset {
            return Ok(Vec::new());
        }
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT chunk_id, pack_offset, pack_enc_len, raw_len, compression, pinned_refcount > 0
                 FROM chunks
                 WHERE pack_id = ?1
                   AND pack_id IS NOT NULL
                   AND refcount > 0
                   AND pack_offset >= ?2
                   AND pack_offset < ?3
                 ORDER BY pack_offset DESC
                 LIMIT ?4",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt
            .query(params![
                pack_id.as_bytes().as_slice(),
                min_start_offset as i64,
                before_offset as i64,
                limit as i64,
            ])
            .map_err(sqlite_err)?;
        let mut out = Vec::with_capacity(limit.min(64));
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            let cid_blob: Vec<u8> = r.get(0).map_err(sqlite_err)?;
            let Ok(arr) = <[u8; 32]>::try_from(cid_blob) else {
                continue;
            };
            let pack_offset = r.get::<_, i64>(1).map_err(sqlite_err)?.max(0) as u64;
            let pack_enc_len = r.get::<_, i64>(2).map_err(sqlite_err)?.max(0) as u32;
            let raw_len = r.get::<_, i64>(3).map_err(sqlite_err)?.max(0) as u32;
            let compression = r.get::<_, i64>(4).map_err(sqlite_err)? as u8;
            let is_pinned: bool = r.get(5).map_err(sqlite_err)?;
            out.push(ChunkLocation {
                chunk_id: ChunkId::from_bytes(arr),
                pack_id,
                created_epoch,
                pack_offset,
                pack_enc_len,
                raw_len,
                compression,
                is_pinned,
            });
        }
        Ok(out)
    }

    /// Look up the canonical (lowest) `parent_inode` for each inode in `inodes` via
    /// `idx_dentries_child` in a single read transaction.
    pub fn get_parent_inodes_batch(
        &self,
        inodes: &[InodeId],
    ) -> Result<HashMap<InodeId, InodeId>, VfsError> {
        if inodes.is_empty() {
            return Ok(HashMap::new());
        }
        let conn = self.read_pool.checkout();
        with_read_tx(&conn, |c| {
            let mut stmt = c
                .prepare_cached("SELECT MIN(parent_inode) FROM dentries WHERE child_inode = ?1")
                .map_err(sqlite_err)?;
            let mut out = HashMap::with_capacity(inodes.len());
            for &ino in inodes {
                if out.contains_key(&ino) {
                    continue;
                }
                let parent: Option<i64> = stmt
                    .query_row([ino.0 as i64], |r| r.get(0))
                    .map_err(sqlite_err)?;
                if let Some(p) = parent
                    && p > 0
                {
                    out.insert(ino, InodeId(p as u64));
                }
            }
            Ok(out)
        })
    }

    /// List up to `limit` live `Chunks` belonging to sibling regular files (`child_inode != inode`)
    /// in the same `(parent_inode, pack_id)` as `inode`, ordered by `pack_offset ASC`.
    ///
    /// Used exclusively on cold data read misses to prefetch directory siblings co-located in the
    /// same `Pack` (never called on `readdir` or `stat`).
    pub fn list_sibling_pack_chunks(
        &self,
        inode: InodeId,
        pack_id: PackId,
        created_epoch: u64,
        limit: usize,
    ) -> Result<(Option<InodeId>, Vec<ChunkLocation>), VfsError> {
        if limit == 0 {
            return Ok((None, Vec::new()));
        }
        let conn = self.read_pool.checkout();
        with_read_tx(&conn, |c| {
            let parent_opt: Option<i64> = c
                .prepare_cached("SELECT MIN(parent_inode) FROM dentries WHERE child_inode = ?1")
                .map_err(sqlite_err)?
                .query_row([inode.0 as i64], |r| r.get(0))
                .map_err(sqlite_err)?;
            let Some(parent_raw) = parent_opt.filter(|&p| p > 0) else {
                return Ok((None, Vec::new()));
            };
            let parent_inode = InodeId(parent_raw as u64);

            let mut stmt = c
                .prepare_cached(
                    "SELECT DISTINCT c.chunk_id, c.pack_offset, c.pack_enc_len,
                                     c.raw_len, c.compression, c.pinned_refcount > 0
                     FROM dentries d
                     INNER JOIN file_extents fe ON fe.inode = d.child_inode
                     INNER JOIN chunks c ON c.chunk_id = fe.chunk_id
                     WHERE d.parent_inode = ?1
                       AND d.child_inode != ?2
                       AND d.child_kind = ?3
                       AND c.pack_id = ?4
                       AND c.refcount > 0
                     ORDER BY c.pack_offset ASC
                     LIMIT ?5",
                )
                .map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params![
                    parent_raw,
                    inode.0 as i64,
                    NodeKind::RegularFile.as_db_i64(),
                    pack_id.as_bytes().as_slice(),
                    limit as i64,
                ])
                .map_err(sqlite_err)?;
            let mut out = Vec::with_capacity(limit.min(128));
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                let cid_blob: Vec<u8> = r.get(0).map_err(sqlite_err)?;
                let Ok(arr) = <[u8; 32]>::try_from(cid_blob) else {
                    continue;
                };
                let pack_offset = r.get::<_, i64>(1).map_err(sqlite_err)?.max(0) as u64;
                let pack_enc_len = r.get::<_, i64>(2).map_err(sqlite_err)?.max(0) as u32;
                let raw_len = r.get::<_, i64>(3).map_err(sqlite_err)?.max(0) as u32;
                let compression = r.get::<_, i64>(4).map_err(sqlite_err)? as u8;
                let is_pinned: bool = r.get(5).map_err(sqlite_err)?;
                out.push(ChunkLocation {
                    chunk_id: ChunkId::from_bytes(arr),
                    pack_id,
                    created_epoch,
                    pack_offset,
                    pack_enc_len,
                    raw_len,
                    compression,
                    is_pinned,
                });
            }
            Ok((Some(parent_inode), out))
        })
    }

    /// Compute History-Aware Rewriting (HAR) fragmentation metrics and `(parent_inode, inode,
    /// logical_offset)` repack locality hints for `candidate_pack_ids` in a single read
    /// transaction with zero `meta.db` schema changes.
    pub fn compute_har_pack_analysis(
        &self,
        candidate_pack_ids: &[PackId],
        pack_target_bytes: u64,
    ) -> Result<HarPackAnalysis, VfsError> {
        if candidate_pack_ids.is_empty() {
            return Ok(HarPackAnalysis::default());
        }
        let candidate_set: HashSet<PackId> = candidate_pack_ids.iter().copied().collect();
        let conn = self.read_pool.checkout();
        with_read_tx(&conn, |c| {
            let mut metrics: HashMap<PackId, PackFragmentationMetrics> =
                HashMap::with_capacity(candidate_set.len());
            let mut chunk_to_pack: HashMap<ChunkId, PackId> = HashMap::new();

            // Pass 1: Indexed intra-Pack hole & discontiguous-run scan via `idx_chunks_packed`.
            {
                let mut stmt = c
                    .prepare_cached(
                        "SELECT chunk_id, pack_offset, pack_enc_len
                         FROM chunks
                         WHERE pack_id = ?1 AND refcount > 0
                         ORDER BY pack_offset ASC",
                    )
                    .map_err(sqlite_err)?;
                for &pid in &candidate_set {
                    let mut rows = stmt
                        .query([pid.as_bytes().as_slice()])
                        .map_err(sqlite_err)?;
                    let mut live_chunks = 0usize;
                    let mut live_enc_bytes = 0u64;
                    let mut min_offset: Option<u64> = None;
                    let mut max_end = 0u64;
                    let mut prev_end: Option<u64> = None;
                    let mut discontiguous_gaps = 0usize;

                    while let Some(r) = rows.next().map_err(sqlite_err)? {
                        let cid_blob: Vec<u8> = r.get(0).map_err(sqlite_err)?;
                        let Ok(arr) = <[u8; 32]>::try_from(cid_blob) else {
                            continue;
                        };
                        let off = r.get::<_, i64>(1).map_err(sqlite_err)?.max(0) as u64;
                        let enc_len = r.get::<_, i64>(2).map_err(sqlite_err)?.max(0) as u64;
                        let end = off.saturating_add(enc_len);

                        if min_offset.is_none() {
                            min_offset = Some(off);
                        }
                        if let Some(pe) = prev_end
                            && off > pe
                        {
                            discontiguous_gaps += 1;
                        }
                        prev_end = Some(prev_end.map_or(end, |pe| pe.max(end)));
                        max_end = max_end.max(end);
                        live_enc_bytes = live_enc_bytes.saturating_add(enc_len);
                        live_chunks += 1;
                        chunk_to_pack.insert(ChunkId::from_bytes(arr), pid);
                    }

                    let live_span_bytes =
                        min_offset.map_or(0, |start| max_end.saturating_sub(start));
                    let hole_ratio = if live_span_bytes > 0 {
                        (1.0 - (live_enc_bytes as f64 / live_span_bytes as f64)).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let run_fragmentation = if live_chunks > 1 {
                        (discontiguous_gaps as f64 / (live_chunks - 1) as f64).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    metrics.insert(
                        pid,
                        PackFragmentationMetrics {
                            live_chunks,
                            live_enc_bytes,
                            live_span_bytes,
                            discontiguous_gaps,
                            hole_ratio,
                            run_fragmentation,
                            file_scatter_ratio: 0.0,
                        },
                    );
                }
            }

            if chunk_to_pack.is_empty() {
                return Ok(HarPackAnalysis {
                    metrics,
                    chunk_locality: HashMap::new(),
                });
            }

            // Pass 2: Single streaming scan of `file_extents` (in native `(inode, logical_offset)`
            // primary-key order) joined with `chunks` to measure cross-Pack file scatter without
            // falsely penalizing healthy large sequential files (`pack_inode_bytes >= pack_target/2`),
            // while simultaneously collecting `(inode, logical_offset)` locality for Step 2 repacking.
            let large_file_pack_floor = (pack_target_bytes / 2).max(1);
            let mut scatter_acc: HashMap<PackId, (f64, usize)> =
                HashMap::with_capacity(candidate_set.len());
            let mut chunk_inode_offset: HashMap<ChunkId, (u64, u64)> =
                HashMap::with_capacity(chunk_to_pack.len());
            let mut referenced_inodes: HashSet<u64> = HashSet::new();

            let flush_inode =
                |inode_packs: &HashMap<PackId, (usize, u64)>,
                 scatter_acc: &mut HashMap<PackId, (f64, usize)>| {
                    let distinct_packs = inode_packs.len();
                    if distinct_packs == 0 {
                        return;
                    }
                    for (&pid, &(chunk_cnt, raw_bytes)) in inode_packs {
                        if !candidate_set.contains(&pid) {
                            continue;
                        }
                        let entry = scatter_acc.entry(pid).or_insert((0.0, 0));
                        if distinct_packs >= 2 && raw_bytes < large_file_pack_floor {
                            let scatter_weight = 1.0 - (1.0 / (distinct_packs as f64));
                            entry.0 += (chunk_cnt as f64) * scatter_weight;
                        }
                        entry.1 += chunk_cnt;
                    }
                };

            {
                let mut stmt = c
                    .prepare_cached(
                        "SELECT fe.inode, fe.logical_offset, fe.chunk_id, c.pack_id, c.raw_len
                         FROM file_extents fe
                         INNER JOIN chunks c ON c.chunk_id = fe.chunk_id
                         WHERE fe.chunk_id IS NOT NULL AND c.pack_id IS NOT NULL
                         ORDER BY fe.inode, fe.logical_offset",
                    )
                    .map_err(sqlite_err)?;
                let mut rows = stmt.query([]).map_err(sqlite_err)?;
                let mut cur_inode: Option<u64> = None;
                let mut cur_inode_packs: HashMap<PackId, (usize, u64)> = HashMap::new();

                while let Some(r) = rows.next().map_err(sqlite_err)? {
                    let inode = r.get::<_, i64>(0).map_err(sqlite_err)?.max(0) as u64;
                    let logical_offset = r.get::<_, i64>(1).map_err(sqlite_err)?.max(0) as u64;
                    let cid_blob: Vec<u8> = r.get(2).map_err(sqlite_err)?;
                    let pid_blob: Vec<u8> = r.get(3).map_err(sqlite_err)?;
                    let raw_len = r.get::<_, i64>(4).map_err(sqlite_err)?.max(0) as u64;
                    let (Ok(cid_arr), Ok(pid_arr)) = (
                        <[u8; 32]>::try_from(cid_blob),
                        <[u8; 16]>::try_from(pid_blob),
                    ) else {
                        continue;
                    };
                    let cid = ChunkId::from_bytes(cid_arr);
                    let pid = PackId::from_bytes(pid_arr);

                    if cur_inode != Some(inode) {
                        if cur_inode.is_some() {
                            flush_inode(&cur_inode_packs, &mut scatter_acc);
                            cur_inode_packs.clear();
                        }
                        cur_inode = Some(inode);
                    }

                    let pack_entry = cur_inode_packs.entry(pid).or_insert((0, 0));
                    pack_entry.0 += 1;
                    pack_entry.1 = pack_entry.1.saturating_add(raw_len);

                    if chunk_to_pack.contains_key(&cid) {
                        referenced_inodes.insert(inode);
                        chunk_inode_offset
                            .entry(cid)
                            .and_modify(|existing| {
                                if (inode, logical_offset) < *existing {
                                    *existing = (inode, logical_offset);
                                }
                            })
                            .or_insert((inode, logical_offset));
                    }
                }
                if cur_inode.is_some() {
                    flush_inode(&cur_inode_packs, &mut scatter_acc);
                }
            }

            for (pid, (sum, count)) in scatter_acc {
                if count > 0
                    && let Some(m) = metrics.get_mut(&pid)
                {
                    m.file_scatter_ratio = (sum / (count as f64)).clamp(0.0, 1.0);
                }
            }

            // Pass 3: Resolve canonical `parent_inode` for referenced inodes via `idx_dentries_child`.
            let mut parent_by_inode: HashMap<u64, u64> =
                HashMap::with_capacity(referenced_inodes.len());
            if !referenced_inodes.is_empty() {
                let mut parent_stmt = c
                    .prepare_cached("SELECT MIN(parent_inode) FROM dentries WHERE child_inode = ?1")
                    .map_err(sqlite_err)?;
                for ino in referenced_inodes {
                    let parent: Option<i64> = parent_stmt
                        .query_row([ino as i64], |r| r.get(0))
                        .map_err(sqlite_err)?;
                    if let Some(p) = parent
                        && p > 0
                    {
                        parent_by_inode.insert(ino, p as u64);
                    }
                }
            }

            let chunk_locality = chunk_inode_offset
                .into_iter()
                .map(|(cid, (inode, logical_offset))| {
                    let parent_inode = parent_by_inode.get(&inode).copied().unwrap_or(0);
                    (
                        cid,
                        ChunkLocalityHint {
                            parent_inode,
                            inode,
                            logical_offset,
                        },
                    )
                })
                .collect();

            Ok(HarPackAnalysis {
                metrics,
                chunk_locality,
            })
        })
    }

    /// Stream all `chunks` rows as `(chunk_id, MetaChunkState)` (`is_packed`, `is_pinned`) through
    /// `f` without materializing a full-table map for mount-time `LocalCache` reconciliation.
    pub fn visit_chunk_pack_states<F>(&self, mut f: F) -> Result<(), VfsError>
    where
        F: FnMut(ChunkId, MetaChunkState) -> Result<(), VfsError>,
    {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached("SELECT chunk_id, pack_id IS NOT NULL, pinned_refcount > 0 FROM chunks")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            if let Some(cid) =
                decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
            {
                let is_packed: bool = r.get(1).map_err(sqlite_err)?;
                let is_pinned: bool = r.get(2).map_err(sqlite_err)?;
                f(
                    cid,
                    MetaChunkState {
                        is_packed,
                        is_pinned,
                    },
                )?;
            }
        }
        Ok(())
    }

    /// Snapshot all `chunks` rows as `chunk_id -> MetaChunkState` (`is_packed`, `is_pinned`)
    /// for tests and callers that explicitly need a materialized map.
    pub fn chunk_pack_states(&self) -> Result<HashMap<ChunkId, MetaChunkState>, VfsError> {
        let mut out = HashMap::new();
        self.visit_chunk_pack_states(|cid, state| {
            out.insert(cid, state);
            Ok(())
        })?;
        Ok(out)
    }

    /// Force `fdatasync(meta.db-wal)` via the dedicated writer thread and return the exact
    /// synced WAL byte length captured on the writer thread immediately after `sync_data()`.
    pub fn fsync_wal(&self) -> Result<u64, VfsError> {
        match self.submit(WriteOp::FsyncWal)? {
            WriteOutcome::FsyncWalLen(len) => Ok(len),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for fsync_wal".into(),
            )),
        }
    }

    /// Force `fdatasync(meta.db-wal)` via the dedicated writer thread and atomically capture:
    /// - `wal_file_len`: the synced WAL file byte length (`st_size`),
    /// - `committed_end`: `Some(WAL_HEADER_SIZE + mxFrame * frame_stride)` computed from the
    ///   writer connection's `wal_hook` `mxFrame` (or `None` if the WAL header was unparseable at
    ///   open so callers still read `0..wal_file_len` for divergence detection),
    /// - `referenced_pack_ids`: canonically sorted `PackId`s referenced in `meta.db` (`packs`
    ///   UNION `chunks`) at that exact committed WAL prefix.
    pub(crate) fn fsync_wal_with_pack_refs(
        &self,
    ) -> Result<(u64, Option<u64>, Vec<PackId>), VfsError> {
        match self.submit(WriteOp::FsyncWalWithPackRefs)? {
            WriteOutcome::FsyncWalWithPackRefs {
                wal_file_len,
                committed_end,
                referenced_pack_ids,
            } => Ok((wal_file_len, committed_end, referenced_pack_ids)),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for fsync_wal_with_pack_refs".into(),
            )),
        }
    }

    /// Release rebuildable SQLite page-cache memory (`PRAGMA shrink_memory` on the writer
    /// connection) and trim [`HotCache`] entries in response to memory pressure.
    pub fn shrink_memory(&self, aggressive: bool) {
        let _ = self.submit(WriteOp::ShrinkMemory);
        self.cache.trim(aggressive);
    }

    /// Execute the DESIGN.md §8 quiesced `PRAGMA wal_checkpoint(TRUNCATE)` barrier:
    /// first runs an unlocked `PRAGMA wal_checkpoint(PASSIVE)` pre-checkpoint on the dedicated
    /// writer thread so concurrent `ReadPool` readers keep reading while bulk WAL pages flush
    /// into `meta.db`, then acquires the exclusive `checkpoint_guard` across all `ReadPool`
    /// connections, runs `PRAGMA wal_checkpoint(TRUNCATE)` over only the remaining tail delta,
    /// and strictly asserts `busy == 0 && log == checkpointed` (`ADR-0007`).
    ///
    /// Callers MUST persist `needs_full_snapshot = 1` in `local.db` (`synchronous = FULL`)
    /// before invoking this barrier.
    pub fn checkpoint_truncate_quiesced(&self) -> Result<CheckpointResult, VfsError> {
        match self.submit(WriteOp::CheckpointTruncate)? {
            WriteOutcome::CheckpointTruncated(res) => Ok(res),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for checkpoint_truncate_quiesced".into(),
            )),
        }
    }

    /// Atomically commit an uploaded `.bpack` to `meta.db` (`packs` + `chunks` + `pending_generation`
    /// promotion) via the dedicated writer thread.
    pub fn commit_pack(&self, req: CommitPackRequest) -> Result<CommitPackOutcome, VfsError> {
        match self.submit(WriteOp::CommitPack(req))? {
            WriteOutcome::PackCommitted(outcome) => Ok(outcome),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for commit_pack".into(),
            )),
        }
    }

    /// List all `Pack` rows currently recorded in `meta.db`'s `packs` table.
    pub fn list_packs(&self) -> Result<Vec<PackRow>, VfsError> {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT pack_id, created_epoch, total_bytes, payload_raw_bytes,
                        live_raw_bytes, live_chunks, state, created_at_ns,
                        cutover_commit_ns, grace_until_ns
                 FROM packs
                 ORDER BY created_at_ns ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], parse_pack_row)
            .map_err(sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_err)?;
        Ok(rows)
    }

    /// List `Pack` rows in `meta.db` matching `state` (`0=Active, 1=Compacting, 2=DrainingGrace`).
    pub fn list_packs_by_state(&self, state: i64) -> Result<Vec<PackRow>, VfsError> {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT pack_id, created_epoch, total_bytes, payload_raw_bytes,
                        live_raw_bytes, live_chunks, state, created_at_ns,
                        cutover_commit_ns, grace_until_ns
                 FROM packs
                 WHERE state = ?1
                 ORDER BY created_at_ns ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([state], parse_pack_row)
            .map_err(sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_err)?;
        Ok(rows)
    }

    /// Return the maximum `cutover_commit_ns` among `DrainingGrace` (`state = 2`) Packs in
    /// `meta.db`, or `None` if no `DrainingGrace` Packs are currently awaiting deletion.
    pub fn max_draining_cutover_commit_ns(&self) -> Result<Option<i64>, VfsError> {
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT MAX(cutover_commit_ns)
                 FROM packs
                 WHERE state = ?1 AND cutover_commit_ns IS NOT NULL",
            )
            .map_err(sqlite_err)?;
        stmt.query_row([PACK_STATE_DRAINING_GRACE], |r| r.get::<_, Option<i64>>(0))
            .map_err(sqlite_err)
    }

    /// Return the set of all `PackId`s currently referenced in `meta.db` (`packs` UNION `chunks`).
    pub fn list_all_referenced_pack_ids(&self) -> Result<HashSet<PackId>, VfsError> {
        let conn = self.read_pool.checkout();
        let ids = collect_referenced_pack_ids_from_conn(&conn).map_err(sqlite_err)?;
        Ok(ids.into_iter().collect())
    }

    /// List all live (`refcount > 0`) packed `Chunk` locations currently pointing into any of
    /// `pack_ids`.
    pub fn list_live_chunks_in_packs(
        &self,
        pack_ids: &[PackId],
    ) -> Result<Vec<ChunkLocation>, VfsError> {
        if pack_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT c.chunk_id, p.created_epoch, c.pack_offset, c.pack_enc_len,
                        c.raw_len, c.compression, c.pinned_refcount > 0
                 FROM chunks c
                 INNER JOIN packs p ON p.pack_id = c.pack_id
                 WHERE c.pack_id = ?1 AND c.pack_id IS NOT NULL AND c.refcount > 0
                 ORDER BY c.pack_offset ASC",
            )
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for &pid in pack_ids {
            let rows = stmt
                .query_map([pid.as_bytes().as_slice()], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, bool>(6)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (cid_blob, created_epoch, pack_offset, pack_enc_len, raw_len, comp, is_pinned) =
                    row.map_err(sqlite_err)?;
                let cid_arr: [u8; 32] = cid_blob
                    .try_into()
                    .map_err(|_| VfsError::Io("invalid chunk_id length in chunks".into()))?;
                out.push(ChunkLocation {
                    chunk_id: ChunkId::from_bytes(cid_arr),
                    pack_id: pid,
                    created_epoch: created_epoch as u64,
                    pack_offset: pack_offset as u64,
                    pack_enc_len: pack_enc_len as u32,
                    raw_len: raw_len as u32,
                    compression: comp as u8,
                    is_pinned,
                });
            }
        }
        Ok(out)
    }

    /// Transition `Active` (`state = 0`) Packs to `Compacting` (`state = 1`).
    pub fn mark_packs_compacting(&self, pack_ids: Vec<PackId>) -> Result<usize, VfsError> {
        match self.submit(WriteOp::MarkPacksCompacting { pack_ids })? {
            WriteOutcome::Count(n) => Ok(n),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for mark_packs_compacting".into(),
            )),
        }
    }

    /// Roll back `Compacting` (`state = 1`, `cutover_commit_ns IS NULL`) Packs to `Active` (`state = 0`).
    pub fn reset_compacting_packs(&self, pack_ids: Option<Vec<PackId>>) -> Result<usize, VfsError> {
        match self.submit(WriteOp::ResetCompactingPacks { pack_ids })? {
            WriteOutcome::Count(n) => Ok(n),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for reset_compacting_packs".into(),
            )),
        }
    }

    /// Atomically cut over compacted `P_old` Packs (or drain empty `live_chunks == 0` Packs) to
    /// `state = 2 (DrainingGrace)` with `cutover_commit_ns` set and `grace_until_ns = NULL`.
    pub fn cutover_gc_pack(&self, req: GcCutoverRequest) -> Result<GcCutoverOutcome, VfsError> {
        match self.submit(WriteOp::CutoverGcPack(req))? {
            WriteOutcome::GcCutover(outcome) => Ok(outcome),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for cutover_gc_pack".into(),
            )),
        }
    }

    /// Stamp `grace_until_ns` on `DrainingGrace` (`state = 2`) Packs whose `grace_until_ns IS NULL`.
    pub fn stamp_packs_grace(
        &self,
        pack_ids: Vec<PackId>,
        grace_until_ns: i64,
    ) -> Result<usize, VfsError> {
        match self.submit(WriteOp::StampPacksGrace {
            pack_ids,
            grace_until_ns,
        })? {
            WriteOutcome::Count(n) => Ok(n),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for stamp_packs_grace".into(),
            )),
        }
    }

    /// Delete `DrainingGrace` Pack rows from `meta.db` AFTER remote deletion has succeeded.
    pub fn delete_drained_packs(&self, pack_ids: Vec<PackId>) -> Result<usize, VfsError> {
        match self.submit(WriteOp::DeleteDrainedPacks { pack_ids })? {
            WriteOutcome::Count(n) => Ok(n),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for delete_drained_packs".into(),
            )),
        }
    }

    /// Promote any `has_pending = 1` inodes whose highest ready `pending_generation` has no
    /// unpacked chunks (e.g. pure-sparse-hole files or already-packed deduplicated chunks).
    pub fn promote_ready_pending(&self) -> Result<Vec<InodeId>, VfsError> {
        {
            let conn = self.read_pool.checkout();
            let has_pending: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_file_extents)",
                    [],
                    |r| r.get(0),
                )
                .map_err(sqlite_err)?;
            if !has_pending {
                return Ok(Vec::new());
            }
        }
        match self.submit(WriteOp::PromoteReadyPending)? {
            WriteOutcome::PromotedInodes(inodes) => Ok(inodes),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for promote_ready_pending".into(),
            )),
        }
    }

    /// Directly Pin `inode` (anchored on the inode, never its path) and propagate `pin_count`
    /// inline (`<= 1,024` descendants) or via `pending_pin_propagations` (`> 1,024`).
    pub fn pin_inode(
        &self,
        inode: InodeId,
        original_path: String,
        now_ns: i64,
    ) -> Result<PinOpOutcome, VfsError> {
        match self.submit(WriteOp::PinInode {
            inode,
            original_path,
            now_ns,
        })? {
            WriteOutcome::PinOp(outcome) => Ok(outcome),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for pin_inode".into(),
            )),
        }
    }

    /// Remove the direct Pin on `inode` and propagate `-1` inline (`<= 1,024`) or via
    /// `pending_pin_propagations` (`> 1,024`).
    pub fn unpin_inode(&self, inode: InodeId) -> Result<PinOpOutcome, VfsError> {
        match self.submit(WriteOp::UnpinInode { inode })? {
            WriteOutcome::PinOp(outcome) => Ok(outcome),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for unpin_inode".into(),
            )),
        }
    }

    /// Drain up to `max_inodes` (default `2,000`) descendants from the oldest pending row in
    /// `pending_pin_propagations` in a single atomic SQLite transaction using its durable
    /// `(last_cookie, max_cookie)` cursor.
    pub fn drain_pin_propagation_batch(
        &self,
        max_inodes: usize,
    ) -> Result<PinPropagationBatchOutcome, VfsError> {
        match self.submit(WriteOp::DrainPinPropagationBatch {
            max_inodes: max_inodes.max(1),
        })? {
            WriteOutcome::PinPropagationBatch(outcome) => Ok(outcome),
            _ => Err(VfsError::Io(
                "unexpected writer outcome for drain_pin_propagation_batch".into(),
            )),
        }
    }

    /// Read `inodes.pin_count` for `inode`.
    pub fn get_inode_pin_count(&self, inode: InodeId) -> Result<i64, VfsError> {
        let conn = self.read_pool.checkout();
        conn.prepare_cached("SELECT pin_count FROM inodes WHERE inode = ?1")
            .map_err(sqlite_err)?
            .query_row([inode.0 as i64], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?
            .ok_or(VfsError::NotFound)
    }

    /// Returns `true` if `inode` has a direct row in `pins`.
    pub fn is_directly_pinned(&self, inode: InodeId) -> Result<bool, VfsError> {
        let conn = self.read_pool.checkout();
        let exists: Option<i64> = conn
            .prepare_cached("SELECT 1 FROM pins WHERE inode = ?1")
            .map_err(sqlite_err)?
            .query_row([inode.0 as i64], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?;
        Ok(exists.is_some())
    }

    /// Read `chunks.pinned_refcount` for `chunk_id` (or `None` if absent).
    pub fn get_chunk_pinned_refcount(&self, chunk_id: &ChunkId) -> Result<Option<i64>, VfsError> {
        let conn = self.read_pool.checkout();
        conn.prepare_cached("SELECT pinned_refcount FROM chunks WHERE chunk_id = ?1")
            .map_err(sqlite_err)?
            .query_row([chunk_id.as_bytes().as_slice()], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)
    }

    /// Count total direct `pins` rows in `meta.db`.
    pub fn count_direct_pins(&self) -> Result<u64, VfsError> {
        let conn = self.read_pool.checkout();
        let count: i64 = conn
            .prepare_cached("SELECT COUNT(*) FROM pins")
            .map_err(sqlite_err)?
            .query_row([], |r| r.get(0))
            .map_err(sqlite_err)?;
        Ok(count.max(0) as u64)
    }

    /// Count rows currently queued in `pending_pin_propagations`.
    pub fn count_pending_pin_propagations(&self) -> Result<u64, VfsError> {
        let conn = self.read_pool.checkout();
        let count: i64 = conn
            .prepare_cached("SELECT COUNT(*) FROM pending_pin_propagations")
            .map_err(sqlite_err)?
            .query_row([], |r| r.get(0))
            .map_err(sqlite_err)?;
        Ok(count.max(0) as u64)
    }

    /// Returns `true` if any `delta > 0` row is currently queued in `pending_pin_propagations`.
    pub fn has_positive_pending_pin_propagations(&self) -> Result<bool, VfsError> {
        let conn = self.read_pool.checkout();
        let exists: bool = conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM pending_pin_propagations WHERE delta > 0)")
            .map_err(sqlite_err)?
            .query_row([], |r| r.get(0))
            .map_err(sqlite_err)?;
        Ok(exists)
    }

    /// Resolve a Volume-relative or `/`-rooted path to `(InodeId, NodeKind)` using the Volume's
    /// `CasePolicy` (preserving leading/trailing spaces and rejecting `\0` or `..` components).
    pub fn resolve_path(&self, path: &str) -> Result<(InodeId, NodeKind), VfsError> {
        if path.contains('\0') {
            return Err(VfsError::InvalidArgument(
                "path must not contain NUL bytes".into(),
            ));
        }
        if path.is_empty() || path == "/" || path == "." {
            return Ok((ROOT_INODE, NodeKind::Directory));
        }
        let mut current = ROOT_INODE;
        let mut current_kind = NodeKind::Directory;
        for component in path.split('/') {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                return Err(VfsError::InvalidArgument(
                    "path must not contain '..' components".into(),
                ));
            }
            if current_kind != NodeKind::Directory {
                return Err(VfsError::NotDirectory);
            }
            let folded = fold_filename_cow(component, self.case_policy);
            let (child_inode, child_kind) = self
                .lookup_dentry(current, &folded)?
                .ok_or(VfsError::NotFound)?;
            current = child_inode;
            current_kind = child_kind;
        }
        Ok((current, current_kind))
    }

    /// Walk the subtree rooted at `root` (including `root` itself) in a single snapshot read
    /// transaction and return `(regular_file_inodes, unique_chunks)` across both `file_extents`
    /// and `pending_file_extents`.
    pub fn list_subtree_inodes_and_chunks(
        &self,
        root: InodeId,
    ) -> Result<(Vec<InodeId>, Vec<SubtreeChunkInfo>), VfsError> {
        let never = AtomicBool::new(false);
        self.list_subtree_inodes_and_chunks_cancellable(root, &never)
    }

    /// Cancellable variant of [`Self::list_subtree_inodes_and_chunks`], aborting with
    /// [`VfsError::WouldBlock`] if `cancelled` becomes `true` mid-scan.
    pub fn list_subtree_inodes_and_chunks_cancellable(
        &self,
        root: InodeId,
        cancelled: &AtomicBool,
    ) -> Result<(Vec<InodeId>, Vec<SubtreeChunkInfo>), VfsError> {
        let conn = self.read_pool.checkout();
        with_read_tx(&conn, |c| {
            if cancelled.load(Ordering::Acquire) {
                return Err(VfsError::WouldBlock);
            }
            let root_entry = query_inode_row(c, root)?.ok_or(VfsError::NotFound)?;
            let mut file_inodes = Vec::new();

            match root_entry.attr.kind {
                NodeKind::Directory => {
                    let dir_kind = NodeKind::Directory.as_db_i64();
                    let mut seen_inodes = HashSet::new();
                    seen_inodes.insert(root);
                    let mut tree_stmt = c
                        .prepare_cached(
                            "WITH RECURSIVE tree(inode, kind) AS (
                                 SELECT ?1, ?2
                                 UNION
                                 SELECT d.child_inode, d.child_kind
                                 FROM dentries d
                                 JOIN tree t ON d.parent_inode = t.inode
                                 WHERE t.kind = ?2
                             )
                             SELECT inode, kind FROM tree",
                        )
                        .map_err(sqlite_err)?;
                    let mut rows = tree_stmt
                        .query(params![root.0 as i64, dir_kind])
                        .map_err(sqlite_err)?;
                    let mut steps = 0usize;
                    while let Some(r) = rows.next().map_err(sqlite_err)? {
                        steps += 1;
                        if steps.is_multiple_of(256) && cancelled.load(Ordering::Acquire) {
                            return Err(VfsError::WouldBlock);
                        }
                        let child_inode = InodeId(r.get::<_, i64>(0).map_err(sqlite_err)? as u64);
                        let child_kind =
                            NodeKind::try_from_db_i64(r.get::<_, i64>(1).map_err(sqlite_err)?)?;
                        if !seen_inodes.insert(child_inode) {
                            continue;
                        }
                        if child_kind == NodeKind::RegularFile {
                            file_inodes.push(child_inode);
                        }
                    }
                }
                NodeKind::RegularFile => file_inodes.push(root),
                NodeKind::Symlink => {}
            }

            if file_inodes.is_empty() {
                return Ok((file_inodes, Vec::new()));
            }

            let mut seen_chunks = HashSet::new();
            let mut chunks = Vec::new();
            let mut push_chunk_row = |r: &rusqlite::Row<'_>| -> Result<(), VfsError> {
                let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
                else {
                    return Ok(());
                };
                if !seen_chunks.insert(cid) {
                    return Ok(());
                }
                let raw_len = r.get::<_, i64>(1).map_err(sqlite_err)?;
                let is_packed = r.get::<_, bool>(2).map_err(sqlite_err)?;
                let is_pinned = r.get::<_, bool>(3).map_err(sqlite_err)?;
                chunks.push(SubtreeChunkInfo {
                    chunk_id: cid,
                    raw_len: raw_len.max(0) as u64,
                    is_packed,
                    is_pinned,
                });
                Ok(())
            };

            if file_inodes.len() == 1 {
                if cancelled.load(Ordering::Acquire) {
                    return Err(VfsError::WouldBlock);
                }
                let mut stmt = c
                    .prepare_cached(
                        "SELECT c.chunk_id, c.raw_len, c.pack_id IS NOT NULL, c.pinned_refcount > 0
                         FROM chunks c
                         WHERE c.chunk_id IN (
                             SELECT chunk_id FROM file_extents
                             WHERE inode = ?1 AND chunk_id IS NOT NULL
                             UNION
                             SELECT chunk_id FROM pending_file_extents
                             WHERE inode = ?1 AND chunk_id IS NOT NULL
                         )",
                    )
                    .map_err(sqlite_err)?;
                let mut rows = stmt.query([file_inodes[0].0 as i64]).map_err(sqlite_err)?;
                let mut steps = 0usize;
                while let Some(r) = rows.next().map_err(sqlite_err)? {
                    steps += 1;
                    if steps.is_multiple_of(256) && cancelled.load(Ordering::Acquire) {
                        return Err(VfsError::WouldBlock);
                    }
                    push_chunk_row(r)?;
                }
                return Ok((file_inodes, chunks));
            }

            let mut steps = 0usize;
            for batch in file_inodes.chunks(SQLITE_MAX_BATCH_PARAMS) {
                if cancelled.load(Ordering::Acquire) {
                    return Err(VfsError::WouldBlock);
                }
                let mut sql = String::with_capacity(220 + batch.len() * 10);
                sql.push_str(
                    "SELECT c.chunk_id, c.raw_len, c.pack_id IS NOT NULL, c.pinned_refcount > 0 \
                     FROM chunks c WHERE c.chunk_id IN (\
                     SELECT chunk_id FROM file_extents WHERE inode IN (",
                );
                push_numbered_placeholders(&mut sql, 1, batch.len());
                sql.push_str(
                    ") AND chunk_id IS NOT NULL UNION \
                     SELECT chunk_id FROM pending_file_extents WHERE inode IN (",
                );
                push_numbered_placeholders(&mut sql, 1, batch.len());
                sql.push_str(") AND chunk_id IS NOT NULL)");

                let mut stmt = c.prepare(&sql).map_err(sqlite_err)?;
                let mut rows = stmt
                    .query(params_from_iter(batch.iter().map(|ino| ino.0 as i64)))
                    .map_err(sqlite_err)?;
                while let Some(r) = rows.next().map_err(sqlite_err)? {
                    steps += 1;
                    if steps.is_multiple_of(256) && cancelled.load(Ordering::Acquire) {
                        return Err(VfsError::WouldBlock);
                    }
                    push_chunk_row(r)?;
                }
            }

            Ok((file_inodes, chunks))
        })
    }
}

impl Drop for MetaStore {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.writer_handle.take() {
            let _ = handle.join();
        }
    }
}

fn with_read_tx<T>(
    conn: &Connection,
    f: impl FnOnce(&Connection) -> Result<T, VfsError>,
) -> Result<T, VfsError> {
    conn.execute_batch("BEGIN DEFERRED").map_err(sqlite_err)?;
    match f(conn) {
        Ok(val) => {
            conn.execute_batch("COMMIT").map_err(sqlite_err)?;
            Ok(val)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

fn wal_path_for(meta_db_path: &Path) -> PathBuf {
    let mut os = meta_db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn fdatasync_wal(wal_path: &Path) -> Result<u64, VfsError> {
    match OpenOptions::new().read(true).write(true).open(wal_path) {
        Ok(file) => {
            file.sync_data()
                .map_err(|e| VfsError::Io(format!("fdatasync(meta.db-wal) failed: {e}")))?;
            let len = file
                .metadata()
                .map_err(|e| VfsError::Io(format!("stat(meta.db-wal) failed: {e}")))?
                .len();
            Ok(len)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(VfsError::Io(format!("open(meta.db-wal) failed: {e}"))),
    }
}

fn sweep_orphaned_unlinked_inodes(conn: &mut Connection) -> Result<Vec<ChunkId>, VfsError> {
    let tx = conn.transaction().map_err(sqlite_err)?;
    let mut dead_chunks = Vec::new();
    {
        let mut stmt = tx
            .prepare("SELECT inode FROM inodes WHERE nlink = 0")
            .map_err(sqlite_err)?;
        let inodes: Vec<InodeId> = stmt
            .query_map([], |r| Ok(InodeId(r.get::<_, i64>(0)? as u64)))
            .map_err(sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_err)?;
        drop(stmt);
        let mut unused_pin_sync = ChunkPinSync::default();
        for inode in inodes {
            let (dead, _) = delete_inode_completely(&tx, inode, &mut unused_pin_sync)?;
            dead_chunks.extend(dead);
        }
    }
    tx.commit().map_err(sqlite_err)?;
    Ok(dead_chunks)
}

fn next_writer_ts(clock: &dyn Clock, last_commit_ts_ns: &mut i64) -> i64 {
    let ts = clock.now_ns().max(last_commit_ts_ns.saturating_add(1));
    *last_commit_ts_ns = ts;
    ts
}

#[allow(clippy::too_many_arguments)]
fn writer_loop(
    conn: Connection,
    wal_path: PathBuf,
    db_page_size: u32,
    committed_wal_frames: Arc<AtomicU32>,
    wal_frames_known: Arc<AtomicBool>,
    case_policy: CasePolicy,
    cache: Arc<HotCache>,
    handle_hooks: HandleHooks,
    commit_batches: Arc<AtomicU64>,
    commit_notify: Arc<Notify>,
    inode_count: Arc<AtomicU64>,
    fs_ring: Arc<RwLock<FsMutationRing>>,
    checkpoint_guard: Arc<RwLock<()>>,
    clock: Arc<dyn Clock>,
    mut last_commit_ts_ns: i64,
    rx: Receiver<WriterMsg>,
) {
    let mut batch: Vec<WriteTask> = Vec::with_capacity(MAX_GROUP_COMMIT_BATCH);
    let mut pending_msg: Option<WriterMsg> = None;

    loop {
        let first = match pending_msg.take() {
            Some(msg) => msg,
            None => match rx.recv() {
                Ok(msg) => msg,
                Err(_) => break,
            },
        };

        match first {
            WriterMsg::Single(task) if task.is_barrier() => {
                execute_barrier_task(
                    &conn,
                    &wal_path,
                    db_page_size,
                    &committed_wal_frames,
                    &wal_frames_known,
                    &checkpoint_guard,
                    clock.as_ref(),
                    &mut last_commit_ts_ns,
                    task,
                );
                continue;
            }
            WriterMsg::Single(task) => {
                batch.clear();
                batch.push(task);
            }
            WriterMsg::Batch(tasks) => {
                if tasks.is_empty() {
                    continue;
                }
                if tasks.iter().any(WriteTask::is_barrier) {
                    run_mixed_batch_with_barriers(
                        &conn,
                        &wal_path,
                        db_page_size,
                        &committed_wal_frames,
                        &wal_frames_known,
                        case_policy,
                        &cache,
                        &handle_hooks,
                        &commit_batches,
                        &commit_notify,
                        &inode_count,
                        &fs_ring,
                        &checkpoint_guard,
                        clock.as_ref(),
                        &mut last_commit_ts_ns,
                        tasks,
                        &mut batch,
                    );
                    continue;
                }
                batch.clear();
                batch.extend(tasks);
            }
        }

        while batch.len() < MAX_GROUP_COMMIT_BATCH {
            match rx.try_recv() {
                Ok(WriterMsg::Single(task)) if task.is_barrier() => {
                    pending_msg = Some(WriterMsg::Single(task));
                    break;
                }
                Ok(WriterMsg::Single(task)) => batch.push(task),
                Ok(WriterMsg::Batch(tasks)) => {
                    if tasks.is_empty() {
                        continue;
                    }
                    if !tasks.iter().any(WriteTask::is_barrier)
                        && batch.len() + tasks.len() <= MAX_GROUP_COMMIT_BATCH
                    {
                        batch.extend(tasks);
                    } else {
                        pending_msg = Some(WriterMsg::Batch(tasks));
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        execute_group_commit_batch(
            &conn,
            &wal_path,
            case_policy,
            &cache,
            &handle_hooks,
            &commit_batches,
            &commit_notify,
            &inode_count,
            &fs_ring,
            clock.as_ref(),
            &mut last_commit_ts_ns,
            &mut batch,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn run_mixed_batch_with_barriers(
    conn: &Connection,
    wal_path: &Path,
    db_page_size: u32,
    committed_wal_frames: &AtomicU32,
    wal_frames_known: &AtomicBool,
    case_policy: CasePolicy,
    cache: &HotCache,
    handle_hooks: &HandleHooks,
    commit_batches: &AtomicU64,
    commit_notify: &Notify,
    inode_count: &AtomicU64,
    fs_ring: &RwLock<FsMutationRing>,
    checkpoint_guard: &RwLock<()>,
    clock: &dyn Clock,
    last_commit_ts_ns: &mut i64,
    tasks: Vec<WriteTask>,
    scratch: &mut Vec<WriteTask>,
) {
    scratch.clear();
    for task in tasks {
        if task.is_barrier() {
            if !scratch.is_empty() {
                execute_group_commit_batch(
                    conn,
                    wal_path,
                    case_policy,
                    cache,
                    handle_hooks,
                    commit_batches,
                    commit_notify,
                    inode_count,
                    fs_ring,
                    clock,
                    last_commit_ts_ns,
                    scratch,
                );
            }
            execute_barrier_task(
                conn,
                wal_path,
                db_page_size,
                committed_wal_frames,
                wal_frames_known,
                checkpoint_guard,
                clock,
                last_commit_ts_ns,
                task,
            );
        } else {
            scratch.push(task);
        }
    }
    if !scratch.is_empty() {
        execute_group_commit_batch(
            conn,
            wal_path,
            case_policy,
            cache,
            handle_hooks,
            commit_batches,
            commit_notify,
            inode_count,
            fs_ring,
            clock,
            last_commit_ts_ns,
            scratch,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_barrier_task(
    conn: &Connection,
    wal_path: &Path,
    db_page_size: u32,
    committed_wal_frames: &AtomicU32,
    wal_frames_known: &AtomicBool,
    checkpoint_guard: &RwLock<()>,
    clock: &dyn Clock,
    last_commit_ts_ns: &mut i64,
    task: WriteTask,
) {
    let res = match task.op {
        WriteOp::FsyncWal => fdatasync_wal(wal_path).map(WriteOutcome::FsyncWalLen),
        WriteOp::FsyncWalWithPackRefs => fdatasync_wal(wal_path).and_then(|wal_file_len| {
            let committed_end = if wal_frames_known.load(Ordering::Acquire) {
                let mx_frame = committed_wal_frames.load(Ordering::Acquire);
                let frame_stride = WAL_FRAME_HEADER_SIZE as u64 + u64::from(db_page_size);
                Some(WAL_HEADER_SIZE as u64 + u64::from(mx_frame).saturating_mul(frame_stride))
            } else {
                None
            };
            let referenced_pack_ids = if wal_file_len > 0 {
                collect_referenced_pack_ids_from_conn(conn).map_err(sqlite_err)?
            } else {
                Vec::new()
            };
            Ok(WriteOutcome::FsyncWalWithPackRefs {
                wal_file_len,
                committed_end,
                referenced_pack_ids,
            })
        }),
        WriteOp::CheckpointTruncate => {
            // Run an unlocked PASSIVE pre-checkpoint first so concurrent ReadPool readers continue
            // without pausing while bulk WAL pages flush into `meta.db` (`OPT-23`). Callers must
            // persist `needs_full_snapshot = 1` (`synchronous = FULL`) beforehand (`ADR-0007`).
            let passive_res = conn
                .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(sqlite_err);
            match passive_res {
                Err(err) => Err(err),
                Ok(_) => {
                    // Snapshot exact `PackId` references on the sole writer connection before
                    // taking `checkpoint_guard.write()` (zero added reader-pause time, and no
                    // writes can intervene before `TRUNCATE` completes).
                    let pack_ids_res =
                        collect_referenced_pack_ids_from_conn(conn).map_err(sqlite_err);
                    match pack_ids_res {
                        Err(err) => Err(err),
                        Ok(referenced_pack_ids) => {
                            // Measure ONLY the exclusive reader-pause window (`checkpoint_guard.write()` +
                            // `TRUNCATE`), excluding the unlocked `PASSIVE` pre-checkpoint above.
                            let pause_start = Instant::now();
                            let guard = checkpoint_guard.write();
                            let truncate_res = conn
                                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                                    Ok((
                                        r.get::<_, i64>(0)?,
                                        r.get::<_, i64>(1)?,
                                        r.get::<_, i64>(2)?,
                                    ))
                                })
                                .map_err(sqlite_err)
                                .and_then(|(busy, log, checkpointed)| {
                                    if busy != 0 || log != checkpointed {
                                        Err(VfsError::Io(format!(
                                            "quiesced PRAGMA wal_checkpoint(TRUNCATE) incomplete: busy={busy}, log={log}, checkpointed={checkpointed}"
                                        )))
                                    } else {
                                        committed_wal_frames.store(0, Ordering::Release);
                                        wal_frames_known.store(true, Ordering::Release);
                                        let checkpoint_ts_ns =
                                            next_writer_ts(clock, last_commit_ts_ns);
                                        Ok((busy, log, checkpointed, checkpoint_ts_ns))
                                    }
                                });
                            drop(guard);
                            let exclusive_pause = pause_start.elapsed();
                            truncate_res.map(|(busy, log, checkpointed, checkpoint_ts_ns)| {
                                WriteOutcome::CheckpointTruncated(CheckpointResult {
                                    busy,
                                    log,
                                    checkpointed,
                                    checkpoint_ts_ns,
                                    exclusive_pause,
                                    referenced_pack_ids,
                                })
                            })
                        }
                    }
                }
            }
        }
        WriteOp::ShrinkMemory => {
            let _ = conn.execute_batch("PRAGMA shrink_memory");
            Ok(WriteOutcome::Unit)
        }
        _ => Err(VfsError::Io(
            "unexpected non-barrier op in barrier handler".into(),
        )),
    };
    let _ = task.reply.send(res);
}

#[allow(clippy::too_many_arguments)]
fn execute_group_commit_batch(
    conn: &Connection,
    wal_path: &Path,
    case_policy: CasePolicy,
    cache: &HotCache,
    handle_hooks: &HandleHooks,
    commit_batches: &AtomicU64,
    commit_notify: &Notify,
    inode_count: &AtomicU64,
    fs_ring: &RwLock<FsMutationRing>,
    clock: &dyn Clock,
    last_commit_ts_ns: &mut i64,
    batch: &mut Vec<WriteTask>,
) {
    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
        let msg = e.to_string();
        for task in batch.drain(..) {
            let _ = task.reply.send(Err(VfsError::Io(msg.clone())));
        }
        return;
    }

    // Fast path for single-op batches: skip SAVEPOINT/RELEASE SQL.
    if batch.len() == 1 {
        let task = batch.pop().expect("len == 1");
        let is_pack_commit = matches!(&task.op, WriteOp::CommitPack(_));
        let is_create = matches!(task.op, WriteOp::Create { .. });
        let is_mkdir_or_symlink =
            matches!(task.op, WriteOp::Mkdir { .. } | WriteOp::Symlink { .. });
        let task_needs_wal_sync = task.needs_post_commit_wal_sync();
        let mut op_deletes: Vec<InodeId> = Vec::new();
        let mut op_fs_events: Vec<FsMutationEvent> = Vec::new();

        match execute_write_op(
            conn,
            case_policy,
            handle_hooks,
            &mut op_deletes,
            &mut op_fs_events,
            clock,
            last_commit_ts_ns,
            task.op,
        ) {
            Ok(mut op_ok) => {
                if matches!(op_ok.outcome, WriteOutcome::PromotedInodes(ref promoted) if promoted.is_empty())
                    && op_ok.mutations.is_empty()
                    && op_ok.dead_chunks.is_empty()
                    && op_ok.state_sync.is_none()
                    && !op_ok.pending_pin_touched
                {
                    if !conn.is_autocommit() {
                        let _ = conn.execute_batch("ROLLBACK");
                    }
                    let _ = task.reply.send(Ok(op_ok.outcome));
                    return;
                }
                if let Err(e) = conn.execute_batch("COMMIT") {
                    if !conn.is_autocommit() {
                        let _ = conn.execute_batch("ROLLBACK");
                    }
                    if is_create
                        && let WriteOutcome::Created {
                            entry: ref created, ..
                        } = op_ok.outcome
                    {
                        (handle_hooks.cancel_reservation)(created.attr.inode);
                    }
                    for inode in op_deletes {
                        (handle_hooks.finish_delete)(inode);
                    }
                    let _ = task.reply.send(Err(VfsError::Io(e.to_string())));
                    return;
                }

                commit_batches.fetch_add(1, Ordering::Release);
                if !op_fs_events.is_empty() {
                    fs_ring.write().record_batch(op_fs_events);
                }
                let mut delta: i64 = 0;
                if is_mkdir_or_symlink
                    || matches!(op_ok.outcome, WriteOutcome::Created { is_new: true, .. })
                {
                    delta += 1;
                }
                for m in &op_ok.mutations {
                    if matches!(m, CacheMutation::DeleteInode(_)) {
                        delta -= 1;
                    }
                }
                apply_inode_count_delta(inode_count, delta);

                let wal_sync_err = if task_needs_wal_sync {
                    fdatasync_wal(wal_path).err()
                } else {
                    None
                };

                let pending_pin_state = if op_ok.pending_pin_touched {
                    Some(query_pending_pin_state(conn))
                } else {
                    None
                };

                let mut state_syncs = ChunkStateSyncBatch::default();
                if let Some(sync) = op_ok.state_sync.take() {
                    state_syncs.push(sync);
                }
                apply_post_commit_side_effects(
                    cache,
                    handle_hooks,
                    op_ok.mutations,
                    op_deletes,
                    op_ok.dead_chunks,
                    state_syncs,
                    op_ok.pin_sync,
                    pending_pin_state,
                );
                if !is_pack_commit {
                    commit_notify.notify_waiters();
                }

                if let Some(err) = wal_sync_err {
                    let _ = task.reply.send(Err(VfsError::Io(err.to_string())));
                } else {
                    let _ = task.reply.send(Ok(op_ok.outcome));
                }
                return;
            }
            Err(err) => {
                if !conn.is_autocommit() {
                    let _ = conn.execute_batch("ROLLBACK");
                }
                for inode in op_deletes {
                    (handle_hooks.finish_delete)(inode);
                }
                let _ = task.reply.send(Err(err));
                return;
            }
        }
    }

    let mut outcomes: Vec<(WriteReply, WriteResult)> = Vec::with_capacity(batch.len());
    let mut mutations: Vec<CacheMutation> = Vec::new();
    let mut create_reservations: Vec<InodeId> = Vec::new();
    let mut batch_deletes: Vec<InodeId> = Vec::new();
    let mut op_deletes: Vec<InodeId> = Vec::new();
    let mut batch_fs_events: Vec<FsMutationEvent> = Vec::new();
    let mut op_fs_events: Vec<FsMutationEvent> = Vec::new();
    let mut batch_dead_chunks: Vec<ChunkId> = Vec::new();
    let mut batch_state_syncs = ChunkStateSyncBatch::default();
    let mut batch_pin_sync = ChunkPinSync::default();
    let mut batch_pending_pin_touched = false;
    let mut batch_inode_delta: i64 = 0;
    let mut needs_wal_sync = false;
    let mut fatal_abort: Option<String> = None;

    let has_non_pack_commit_op = batch
        .iter()
        .any(|t| !matches!(t.op, WriteOp::CommitPack(_)));
    let mut iter = batch.drain(..);
    for task in iter.by_ref() {
        if let Err(e) = conn.execute_batch(OP_SAVEPOINT_SQL) {
            if conn.is_autocommit() {
                outcomes.push((task.reply, Err(sqlite_err(e))));
                fatal_abort = Some("outer transaction aborted during savepoint".into());
                break;
            }
            outcomes.push((task.reply, Err(sqlite_err(e))));
            continue;
        }

        let is_create = matches!(task.op, WriteOp::Create { .. });
        let is_mkdir_or_symlink =
            matches!(task.op, WriteOp::Mkdir { .. } | WriteOp::Symlink { .. });
        let task_needs_wal_sync = task.needs_post_commit_wal_sync();
        op_deletes.clear();
        op_fs_events.clear();

        match execute_write_op(
            conn,
            case_policy,
            handle_hooks,
            &mut op_deletes,
            &mut op_fs_events,
            clock,
            last_commit_ts_ns,
            task.op,
        ) {
            Ok(mut op_ok) => {
                if let Err(e) = conn.execute_batch(OP_RELEASE_SQL) {
                    let msg = e.to_string();
                    let rb_err = conn.execute_batch(OP_ROLLBACK_SQL).err();
                    if is_create
                        && let WriteOutcome::Created {
                            entry: ref created, ..
                        } = op_ok.outcome
                    {
                        (handle_hooks.cancel_reservation)(created.attr.inode);
                    }
                    for inode in op_deletes.drain(..) {
                        (handle_hooks.finish_delete)(inode);
                    }
                    outcomes.push((
                        task.reply,
                        Err(VfsError::Io(format!("sqlite error: {msg}"))),
                    ));
                    if conn.is_autocommit() || rb_err.is_some() {
                        fatal_abort = Some(format!("savepoint release failed: {msg}"));
                        break;
                    }
                } else {
                    if is_create
                        && let WriteOutcome::Created {
                            entry: ref created,
                            is_new,
                        } = op_ok.outcome
                    {
                        create_reservations.push(created.attr.inode);
                        if is_new {
                            batch_inode_delta += 1;
                        }
                    } else if is_mkdir_or_symlink {
                        batch_inode_delta += 1;
                    }
                    for m in &op_ok.mutations {
                        if matches!(m, CacheMutation::DeleteInode(_)) {
                            batch_inode_delta -= 1;
                        }
                    }
                    if task_needs_wal_sync {
                        needs_wal_sync = true;
                    }
                    batch_deletes.append(&mut op_deletes);
                    batch_fs_events.append(&mut op_fs_events);
                    batch_dead_chunks.append(&mut op_ok.dead_chunks);
                    if let Some(sync) = op_ok.state_sync.take() {
                        batch_state_syncs.push(sync);
                    }
                    batch_pin_sync.extend(op_ok.pin_sync);
                    if op_ok.pending_pin_touched {
                        batch_pending_pin_touched = true;
                    }
                    mutations.append(&mut op_ok.mutations);
                    outcomes.push((task.reply, Ok(op_ok.outcome)));
                }
            }
            Err(err) => {
                let rb_err = conn.execute_batch(OP_ROLLBACK_SQL).err();
                for inode in op_deletes.drain(..) {
                    (handle_hooks.finish_delete)(inode);
                }
                outcomes.push((task.reply, Err(err)));
                if conn.is_autocommit() || rb_err.is_some() {
                    let msg = rb_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "outer transaction aborted by sqlite".into());
                    fatal_abort = Some(msg);
                    break;
                }
            }
        }
    }

    if let Some(reason) = fatal_abort {
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        for inode in create_reservations {
            (handle_hooks.cancel_reservation)(inode);
        }
        for inode in batch_deletes {
            (handle_hooks.finish_delete)(inode);
        }
        for (reply, _) in outcomes {
            let _ = reply.send(Err(VfsError::Io(reason.clone())));
        }
        for task in iter {
            let _ = task.reply.send(Err(VfsError::Io(reason.clone())));
        }
        return;
    }

    if let Err(e) = conn.execute_batch("COMMIT") {
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        for inode in create_reservations {
            (handle_hooks.cancel_reservation)(inode);
        }
        for inode in batch_deletes {
            (handle_hooks.finish_delete)(inode);
        }
        let msg = e.to_string();
        for (reply, _) in outcomes {
            let _ = reply.send(Err(VfsError::Io(msg.clone())));
        }
        return;
    }

    commit_batches.fetch_add(1, Ordering::Release);
    if !batch_fs_events.is_empty() {
        fs_ring.write().record_batch(batch_fs_events);
    }
    apply_inode_count_delta(inode_count, batch_inode_delta);

    let wal_sync_err = if needs_wal_sync {
        fdatasync_wal(wal_path).err()
    } else {
        None
    };

    let pending_pin_state = if batch_pending_pin_touched {
        Some(query_pending_pin_state(conn))
    } else {
        None
    };

    apply_post_commit_side_effects(
        cache,
        handle_hooks,
        mutations,
        batch_deletes,
        batch_dead_chunks,
        batch_state_syncs,
        batch_pin_sync,
        pending_pin_state,
    );
    if has_non_pack_commit_op {
        commit_notify.notify_waiters();
    }

    if let Some(err) = wal_sync_err {
        let msg = err.to_string();
        for (reply, _) in outcomes {
            let _ = reply.send(Err(VfsError::Io(msg.clone())));
        }
        return;
    }

    for (reply, result) in outcomes {
        let _ = reply.send(result);
    }
}

#[inline]
fn apply_inode_count_delta(inode_count: &AtomicU64, delta: i64) {
    if delta > 0 {
        inode_count.fetch_add(delta as u64, Ordering::Relaxed);
    } else if delta < 0 {
        let sub = delta.unsigned_abs();
        let mut cur = inode_count.load(Ordering::Relaxed);
        while let Err(next) = inode_count.compare_exchange_weak(
            cur,
            cur.saturating_sub(sub),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = next;
        }
    }
}

fn query_pending_pin_state(conn: &Connection) -> (bool, bool) {
    let has_any = conn
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM pending_pin_propagations)")
        .and_then(|mut s| s.query_row([], |r| r.get::<_, bool>(0)))
        .unwrap_or(false);
    let has_positive = if has_any {
        conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM pending_pin_propagations WHERE delta > 0)")
            .and_then(|mut s| s.query_row([], |r| r.get::<_, bool>(0)))
            .unwrap_or(false)
    } else {
        false
    };
    (has_any, has_positive)
}

/// Apply post-commit cache mutations (each bumps its shard's seqlock epoch) BEFORE releasing
/// in-flight deletion guards so concurrent `open()` cannot observe a stale cache entry for a
/// hard-deleted inode, then notify `LocalCache` of any dead dirty chunks.
#[allow(clippy::too_many_arguments)]
fn apply_post_commit_side_effects(
    cache: &HotCache,
    handle_hooks: &HandleHooks,
    mutations: Vec<CacheMutation>,
    batch_deletes: Vec<InodeId>,
    batch_dead_chunks: Vec<ChunkId>,
    batch_state_syncs: ChunkStateSyncBatch,
    batch_pin_sync: ChunkPinSync,
    pending_pin_state: Option<(bool, bool)>,
) {
    for mutation in mutations {
        match mutation {
            CacheMutation::UpdateInode(entry) => cache.update_inode(entry),
            CacheMutation::UpdateInodeAttrOnly(entry) => cache.update_inode_attr_only(entry),
            CacheMutation::InvalidateInode(inode) | CacheMutation::DeleteInode(inode) => {
                cache.invalidate_inode(inode);
            }
            CacheMutation::UpdateDentry(parent, name_folded, val) => {
                cache.update_dentry(parent, &name_folded, val);
            }
            CacheMutation::UpdateInlinePayload(inode, data) => {
                cache.update_inline_payload(inode, data);
            }
            CacheMutation::UpdateSymlink(inode, target) => {
                let epoch = cache.inode_epoch(inode);
                let _ = cache.insert_symlink_if_epoch_matches(inode, target, epoch);
            }
        }
    }

    for inode in batch_deletes {
        (handle_hooks.finish_delete)(inode);
    }

    if !batch_dead_chunks.is_empty() {
        (handle_hooks.on_dead_dirty_chunks)(batch_dead_chunks);
    }

    if let Some((has_any, true)) = pending_pin_state {
        (handle_hooks.on_pending_pin_state_changed)(has_any, true);
    }

    // Apply pin transitions BEFORE state transitions so `SealChunks` deduplicated packed chunks
    // already carry `is_pinned = 1` when transitioning Dirty -> Clean under `in_flight_guard`.
    if !batch_pin_sync.is_empty() {
        let (newly_pinned, newly_unpinned) = batch_pin_sync.into_vecs();
        (handle_hooks.on_chunk_pins_changed)(newly_pinned, newly_unpinned);
    }

    if !batch_state_syncs.is_empty() {
        let (dirty, clean, now_ns) = batch_state_syncs.into_parts();
        (handle_hooks.on_chunk_states_changed)(dirty, clean, now_ns);
    }

    if let Some((has_any, false)) = pending_pin_state {
        (handle_hooks.on_pending_pin_state_changed)(has_any, false);
    }
}

struct ChunkStateSync {
    dirty: Vec<ChunkId>,
    clean: Vec<ChunkId>,
    now_ns: i64,
}

/// Coalesced per-`ChunkId` Clean/Dirty transitions across a group-commit batch
/// (`true` = Dirty, `false` = Clean). Later transitions within the batch overwrite earlier ones
/// so `local.db` is synced in a single transaction per group commit.
#[derive(Default)]
struct ChunkStateSyncBatch {
    transitions: BTreeMap<ChunkId, bool>,
    dirty_now_ns: Option<i64>,
}

impl ChunkStateSyncBatch {
    fn is_empty(&self) -> bool {
        self.transitions.is_empty()
    }

    fn push(&mut self, sync: ChunkStateSync) {
        if !sync.dirty.is_empty() {
            self.dirty_now_ns = Some(match self.dirty_now_ns {
                Some(prev) => prev.max(sync.now_ns),
                None => sync.now_ns,
            });
        }
        for cid in sync.dirty {
            self.transitions.insert(cid, true);
        }
        for cid in sync.clean {
            self.transitions.insert(cid, false);
        }
    }

    fn into_parts(self) -> (Vec<ChunkId>, Vec<ChunkId>, i64) {
        let mut dirty = Vec::new();
        let mut clean = Vec::new();
        for (cid, is_dirty) in self.transitions {
            if is_dirty {
                dirty.push(cid);
            } else {
                clean.push(cid);
            }
        }
        (dirty, clean, self.dirty_now_ns.unwrap_or(0))
    }
}

/// Deduplicated per-`ChunkId` pin state transitions (`false` = unpinned, `true` = pinned).
/// Later transitions within an op or group-commit batch overwrite earlier ones so same-op
/// overwrite+move never clobbers a final `is_pinned = 1` with a stale `0`.
#[derive(Default)]
struct ChunkPinSync {
    transitions: BTreeMap<ChunkId, bool>,
}

impl ChunkPinSync {
    fn is_empty(&self) -> bool {
        self.transitions.is_empty()
    }

    fn mark_pinned(&mut self, cid: ChunkId) {
        self.transitions.insert(cid, true);
    }

    fn mark_unpinned(&mut self, cid: ChunkId) {
        self.transitions.insert(cid, false);
    }

    fn extend(&mut self, other: Self) {
        for (cid, pinned) in other.transitions {
            self.transitions.insert(cid, pinned);
        }
    }

    fn to_vecs(&self) -> (Vec<ChunkId>, Vec<ChunkId>) {
        let mut pinned = Vec::new();
        let mut unpinned = Vec::new();
        for (&cid, &is_pinned) in &self.transitions {
            if is_pinned {
                pinned.push(cid);
            } else {
                unpinned.push(cid);
            }
        }
        (pinned, unpinned)
    }

    fn into_vecs(self) -> (Vec<ChunkId>, Vec<ChunkId>) {
        let mut pinned = Vec::new();
        let mut unpinned = Vec::new();
        for (cid, is_pinned) in self.transitions {
            if is_pinned {
                pinned.push(cid);
            } else {
                unpinned.push(cid);
            }
        }
        (pinned, unpinned)
    }
}

struct OpSuccess {
    outcome: WriteOutcome,
    mutations: Vec<CacheMutation>,
    dead_chunks: Vec<ChunkId>,
    state_sync: Option<ChunkStateSync>,
    pin_sync: ChunkPinSync,
    pending_pin_touched: bool,
}

type ExecOpResult = Result<OpSuccess, VfsError>;

fn no_dead(res: Result<(WriteOutcome, Vec<CacheMutation>), VfsError>) -> ExecOpResult {
    res.map(|(outcome, mutations)| OpSuccess {
        outcome,
        mutations,
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync: ChunkPinSync::default(),
        pending_pin_touched: false,
    })
}

enum FsMutationHint {
    None,
    ParentName {
        parent: InodeId,
        name: String,
    },
    Inode(InodeId),
    Rename {
        parent: InodeId,
        name: String,
        new_parent: InodeId,
        new_name: String,
    },
}

fn fs_mutation_hint(op: &WriteOp) -> FsMutationHint {
    match op {
        WriteOp::Create { parent, name, .. }
        | WriteOp::Mkdir { parent, name, .. }
        | WriteOp::Symlink { parent, name, .. }
        | WriteOp::Unlink { parent, name, .. }
        | WriteOp::Rmdir { parent, name, .. } => FsMutationHint::ParentName {
            parent: *parent,
            name: name.clone(),
        },
        WriteOp::Link {
            new_parent,
            new_name,
            ..
        } => FsMutationHint::ParentName {
            parent: *new_parent,
            name: new_name.clone(),
        },
        WriteOp::Rename {
            parent,
            name,
            new_parent,
            new_name,
            ..
        } => FsMutationHint::Rename {
            parent: *parent,
            name: name.clone(),
            new_parent: *new_parent,
            new_name: new_name.clone(),
        },
        WriteOp::SetAttr { inode, .. }
        | WriteOp::TruncateOnOpen { inode, .. }
        | WriteOp::WriteInline { inode, .. }
        | WriteOp::FlushInline { inode, .. }
        | WriteOp::SetXattr { inode, .. }
        | WriteOp::RemoveXattr { inode, .. }
        | WriteOp::SyncStagedAttr { inode, .. }
        | WriteOp::SealChunks { inode, .. }
        | WriteOp::SealInline { inode, .. } => FsMutationHint::Inode(*inode),
        _ => FsMutationHint::None,
    }
}

fn join_rel_path(dir_path: &str, name: &str) -> String {
    if dir_path.is_empty() {
        name.to_owned()
    } else {
        format!("{dir_path}/{name}")
    }
}

fn resolve_dir_path(conn: &Connection, dir: InodeId) -> Result<Option<String>, ()> {
    if dir == ROOT_INODE {
        return Ok(Some(String::new()));
    }
    let mut components: Vec<String> = Vec::new();
    let mut cur = dir;
    for _ in 0..FSMONITOR_MAX_PATH_DEPTH {
        let row: Option<(i64, String)> = conn
            .prepare_cached(
                "SELECT parent_inode, name FROM dentries WHERE child_inode = ?1 LIMIT 1",
            )
            .map_err(|_| ())?
            .query_row([cur.0 as i64], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(|_| ())?;
        let Some((parent_raw, name)) = row else {
            return Ok(None);
        };
        components.push(name);
        let parent = InodeId(parent_raw as u64);
        if parent == ROOT_INODE {
            components.reverse();
            return Ok(Some(components.join("/")));
        }
        cur = parent;
    }
    Err(())
}

fn resolve_inode_paths(conn: &Connection, inode: InodeId) -> Result<Vec<String>, ()> {
    if inode == ROOT_INODE {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare_cached("SELECT parent_inode, name FROM dentries WHERE child_inode = ?1 LIMIT ?2")
        .map_err(|_| ())?;
    let rows = stmt
        .query_map(
            params![inode.0 as i64, (FSMONITOR_MAX_HARDLINK_PATHS + 1) as i64],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .map_err(|_| ())?;
    let mut links = Vec::new();
    for row in rows {
        links.push(row.map_err(|_| ())?);
        if links.len() > FSMONITOR_MAX_HARDLINK_PATHS {
            return Err(());
        }
    }
    drop(stmt);

    let mut paths = Vec::with_capacity(links.len());
    for (parent_raw, name) in links {
        if let Some(dir_path) = resolve_dir_path(conn, InodeId(parent_raw as u64))? {
            paths.push(join_rel_path(&dir_path, &name));
        }
    }
    Ok(paths)
}

fn collect_renamed_dir_descendants(
    conn: &Connection,
    dir_inode: InodeId,
    old_prefix: &str,
    new_prefix: &str,
    out: &mut Vec<FsMutationEvent>,
) {
    let mut queue: VecDeque<(InodeId, String)> = VecDeque::new();
    queue.push_back((dir_inode, String::new()));
    let mut visited = 0usize;

    while let Some((cur_dir, rel_dir)) = queue.pop_front() {
        let Ok(mut stmt) = conn.prepare_cached(
            "SELECT child_inode, child_kind, name FROM dentries WHERE parent_inode = ?1",
        ) else {
            out.push(FsMutationEvent::FullRescan);
            return;
        };
        let Ok(rows) = stmt.query_map([cur_dir.0 as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) else {
            out.push(FsMutationEvent::FullRescan);
            return;
        };
        let mut children = Vec::new();
        for row in rows {
            match row {
                Ok(entry) => children.push(entry),
                Err(_) => {
                    out.push(FsMutationEvent::FullRescan);
                    return;
                }
            }
        }
        drop(stmt);

        for (child_raw, child_kind_raw, name) in children {
            visited += 1;
            if visited > FSMONITOR_MAX_RENAME_DIR_DESCENDANTS {
                out.push(FsMutationEvent::FullRescan);
                return;
            }
            let rel = join_rel_path(&rel_dir, &name);
            out.push(FsMutationEvent::Path(format!("{old_prefix}/{rel}")));
            out.push(FsMutationEvent::Path(format!("{new_prefix}/{rel}")));
            if child_kind_raw == NodeKind::Directory.as_db_i64() {
                queue.push_back((InodeId(child_raw as u64), rel));
            }
        }
    }
}

fn collect_fs_mutation_events(
    conn: &Connection,
    case_policy: CasePolicy,
    hint: FsMutationHint,
    out: &mut Vec<FsMutationEvent>,
) {
    match hint {
        FsMutationHint::None => {}
        FsMutationHint::ParentName { parent, name } => match resolve_dir_path(conn, parent) {
            Ok(Some(dir_path)) => out.push(FsMutationEvent::Path(join_rel_path(&dir_path, &name))),
            Ok(None) => {}
            Err(()) => out.push(FsMutationEvent::FullRescan),
        },
        FsMutationHint::Inode(inode) => match resolve_inode_paths(conn, inode) {
            Ok(paths) => {
                for path in paths {
                    if !path.is_empty() {
                        out.push(FsMutationEvent::Path(path));
                    }
                }
            }
            Err(()) => out.push(FsMutationEvent::FullRescan),
        },
        FsMutationHint::Rename {
            parent,
            name,
            new_parent,
            new_name,
        } => {
            let old_res = resolve_dir_path(conn, parent);
            let new_res = resolve_dir_path(conn, new_parent);
            let (Ok(old_dir), Ok(new_dir)) = (old_res, new_res) else {
                out.push(FsMutationEvent::FullRescan);
                return;
            };
            let old_path = old_dir.map(|d| join_rel_path(&d, &name));
            let new_path = new_dir.map(|d| join_rel_path(&d, &new_name));
            if let Some(ref p) = old_path {
                out.push(FsMutationEvent::Path(p.clone()));
            }
            if let Some(ref p) = new_path {
                out.push(FsMutationEvent::Path(p.clone()));
            }
            if let (Some(old_p), Some(new_p)) = (old_path, new_path) {
                let dst_folded = fold_filename_cow(&new_name, case_policy);
                match conn
                    .prepare_cached(
                        "SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
                    )
                    .and_then(|mut s| {
                        s.query_row(params![new_parent.0 as i64, dst_folded.as_ref()], |r| {
                            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                        })
                        .optional()
                    }) {
                    Ok(Some((child_id, child_kind_raw)))
                        if child_kind_raw == NodeKind::Directory.as_db_i64() =>
                    {
                        collect_renamed_dir_descendants(
                            conn,
                            InodeId(child_id as u64),
                            &old_p,
                            &new_p,
                            out,
                        );
                    }
                    Ok(_) => {}
                    Err(_) => out.push(FsMutationEvent::FullRescan),
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_write_op(
    conn: &Connection,
    case_policy: CasePolicy,
    handle_hooks: &HandleHooks,
    op_deletes: &mut Vec<InodeId>,
    op_fs_events: &mut Vec<FsMutationEvent>,
    clock: &dyn Clock,
    last_commit_ts_ns: &mut i64,
    op: WriteOp,
) -> ExecOpResult {
    let hint = fs_mutation_hint(&op);
    let res = execute_write_op_inner(
        conn,
        case_policy,
        handle_hooks,
        op_deletes,
        clock,
        last_commit_ts_ns,
        op,
    )?;
    if !matches!(res.outcome, WriteOutcome::SkippedUnlinked) {
        collect_fs_mutation_events(conn, case_policy, hint, op_fs_events);
    }
    Ok(res)
}

fn execute_write_op_inner(
    conn: &Connection,
    case_policy: CasePolicy,
    handle_hooks: &HandleHooks,
    op_deletes: &mut Vec<InodeId>,
    clock: &dyn Clock,
    last_commit_ts_ns: &mut i64,
    op: WriteOp,
) -> ExecOpResult {
    let mut track_retain = |inode: InodeId| {
        let open = (handle_hooks.retain_if_open)(inode);
        if !open {
            op_deletes.push(inode);
        }
        open
    };
    match op {
        WriteOp::Create {
            parent,
            name,
            mode,
            flags,
            owner,
            now_ns,
        } => no_dead(op_create(
            conn,
            case_policy,
            handle_hooks,
            parent,
            &name,
            mode,
            flags,
            owner,
            now_ns,
        )),
        WriteOp::Mkdir {
            parent,
            name,
            mode,
            owner,
            now_ns,
        } => no_dead(op_mkdir(
            conn,
            case_policy,
            parent,
            &name,
            mode,
            owner,
            now_ns,
        )),
        WriteOp::SetAttr {
            inode,
            attr,
            now_ns,
        } => no_dead(op_setattr(conn, inode, attr, now_ns)),
        WriteOp::TruncateOnOpen { inode, now_ns } => {
            no_dead(op_truncate_on_open(conn, inode, now_ns))
        }
        WriteOp::WriteInline {
            inode,
            offset,
            append,
            data,
            now_ns,
            preserve_mtime,
        } => no_dead(op_write_inline(
            conn,
            inode,
            offset,
            append,
            &data,
            now_ns,
            preserve_mtime,
        )),
        WriteOp::FlushInline {
            inode,
            data,
            mtime_ns,
            ctime_ns,
            fdatasync_wal: _,
        } => no_dead(op_flush_inline(conn, inode, &data, mtime_ns, ctime_ns)),
        WriteOp::Unlink {
            parent,
            name,
            now_ns,
        } => op_unlink(conn, case_policy, &mut track_retain, parent, &name, now_ns),
        WriteOp::Rmdir {
            parent,
            name,
            now_ns,
        } => op_rmdir(conn, case_policy, &mut track_retain, parent, &name, now_ns),
        WriteOp::Rename {
            parent,
            name,
            new_parent,
            new_name,
            no_replace,
            now_ns,
        } => op_rename(
            conn,
            case_policy,
            &mut track_retain,
            parent,
            &name,
            new_parent,
            &new_name,
            no_replace,
            now_ns,
        ),
        WriteOp::Link {
            inode,
            new_parent,
            new_name,
            now_ns,
        } => op_link(conn, case_policy, inode, new_parent, &new_name, now_ns),
        WriteOp::Symlink {
            parent,
            name,
            target,
            owner,
            now_ns,
        } => no_dead(op_symlink(
            conn,
            case_policy,
            parent,
            &name,
            &target,
            owner,
            now_ns,
        )),
        WriteOp::SetXattr {
            inode,
            name,
            value,
            flags,
            now_ns,
        } => no_dead(op_setxattr(conn, inode, &name, &value, flags, now_ns)),
        WriteOp::RemoveXattr {
            inode,
            name,
            now_ns,
        } => no_dead(op_removexattr(conn, inode, &name, now_ns)),
        WriteOp::SweepIfUnlinked { inode } => op_sweep_if_unlinked(conn, &mut track_retain, inode),
        WriteOp::SyncStagedAttr {
            inode,
            size,
            mtime_ns,
            ctime_ns,
            mark_uncommitted,
            fdatasync_wal: _,
        } => no_dead(op_sync_staged_attr(
            conn,
            inode,
            size,
            mtime_ns,
            ctime_ns,
            mark_uncommitted,
        )),
        WriteOp::SealChunks {
            inode,
            size,
            mtime_ns,
            ctime_ns,
            now_ns,
            extents,
            chunk_raw_lens,
            fdatasync_wal: _,
            mark_uncommitted,
        } => op_seal_chunks(
            conn,
            inode,
            size,
            mtime_ns,
            ctime_ns,
            now_ns,
            &extents,
            &chunk_raw_lens,
            mark_uncommitted,
        ),
        WriteOp::SealInline {
            inode,
            data,
            mtime_ns,
            ctime_ns,
            fdatasync_wal: _,
        } => op_seal_inline(conn, inode, &data, mtime_ns, ctime_ns),
        WriteOp::CommitPack(req) => op_commit_pack(conn, req),
        WriteOp::MarkPacksCompacting { pack_ids } => op_mark_packs_compacting(conn, &pack_ids),
        WriteOp::ResetCompactingPacks { pack_ids } => {
            op_reset_compacting_packs(conn, pack_ids.as_deref())
        }
        WriteOp::CutoverGcPack(req) => {
            let cutover_commit_ns = next_writer_ts(clock, last_commit_ts_ns);
            op_cutover_gc_pack(conn, req, cutover_commit_ns)
        }
        WriteOp::StampPacksGrace {
            pack_ids,
            grace_until_ns,
        } => op_stamp_packs_grace(conn, &pack_ids, grace_until_ns),
        WriteOp::DeleteDrainedPacks { pack_ids } => op_delete_drained_packs(conn, &pack_ids),
        WriteOp::PromoteReadyPending => {
            let mut pin_sync = ChunkPinSync::default();
            let (promoted, mutations, dead_chunks) =
                promote_ready_pending_inodes(conn, None, &mut pin_sync)?;
            Ok(OpSuccess {
                outcome: WriteOutcome::PromotedInodes(promoted),
                mutations,
                dead_chunks,
                state_sync: None,
                pin_sync,
                pending_pin_touched: false,
            })
        }
        WriteOp::PinInode {
            inode,
            original_path,
            now_ns,
        } => op_pin_inode(conn, inode, &original_path, now_ns),
        WriteOp::UnpinInode { inode } => op_unpin_inode(conn, inode),
        WriteOp::DrainPinPropagationBatch { max_inodes } => {
            op_drain_pin_propagation_batch(conn, max_inodes)
        }
        WriteOp::ReconcileLocalChunks { chunk_ids, now_ns } => {
            op_reconcile_local_chunks(conn, &chunk_ids, now_ns)
        }
        WriteOp::FsyncWal
        | WriteOp::FsyncWalWithPackRefs
        | WriteOp::CheckpointTruncate
        | WriteOp::ShrinkMemory => {
            unreachable!("barrier ops are handled outside batch execution")
        }
    }
}

fn op_reconcile_local_chunks(
    conn: &Connection,
    chunk_ids: &[ChunkId],
    now_ns: i64,
) -> ExecOpResult {
    if chunk_ids.is_empty() {
        return Ok(OpSuccess {
            outcome: WriteOutcome::Unit,
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    }
    let mut stmt = conn
        .prepare_cached(
            "SELECT pack_id IS NOT NULL, pinned_refcount > 0 FROM chunks WHERE chunk_id = ?1",
        )
        .map_err(sqlite_err)?;
    let mut dirty = Vec::new();
    let mut clean = Vec::new();
    let mut pin_sync = ChunkPinSync::default();
    for &cid in chunk_ids {
        if let Some((is_packed, is_pinned)) = stmt
            .query_row([cid.as_bytes().as_slice()], |r| {
                Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?))
            })
            .optional()
            .map_err(sqlite_err)?
        {
            if is_packed {
                clean.push(cid);
            } else {
                dirty.push(cid);
            }
            if is_pinned {
                pin_sync.mark_pinned(cid);
            } else {
                pin_sync.mark_unpinned(cid);
            }
        }
    }
    let state_sync = (!dirty.is_empty() || !clean.is_empty()).then_some(ChunkStateSync {
        dirty,
        clean,
        now_ns,
    });
    Ok(OpSuccess {
        outcome: WriteOutcome::Unit,
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync,
        pin_sync,
        pending_pin_touched: false,
    })
}

fn alloc_inode_and_cookie(conn: &Connection) -> Result<(InodeId, u64), VfsError> {
    let (next_inode, next_cookie): (i64, i64) = conn
        .prepare_cached("SELECT next_inode, next_dentry_cookie FROM volume_meta WHERE id = 1")
        .map_err(sqlite_err)?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(sqlite_err)?;
    conn.prepare_cached(
        "UPDATE volume_meta SET next_inode = ?1, next_dentry_cookie = ?2 WHERE id = 1",
    )
    .map_err(sqlite_err)?
    .execute(params![next_inode + 1, next_cookie + 1])
    .map_err(sqlite_err)?;
    Ok((InodeId(next_inode as u64), next_cookie as u64))
}

fn alloc_cookie(conn: &Connection) -> Result<u64, VfsError> {
    let next_cookie: i64 = conn
        .prepare_cached("SELECT next_dentry_cookie FROM volume_meta WHERE id = 1")
        .map_err(sqlite_err)?
        .query_row([], |r| r.get(0))
        .map_err(sqlite_err)?;
    conn.prepare_cached("UPDATE volume_meta SET next_dentry_cookie = ?1 WHERE id = 1")
        .map_err(sqlite_err)?
        .execute(params![next_cookie + 1])
        .map_err(sqlite_err)?;
    Ok(next_cookie as u64)
}

fn decode_chunk_id_blob(blob: Option<Vec<u8>>) -> Result<Option<ChunkId>, VfsError> {
    match blob {
        None => Ok(None),
        Some(bytes) => {
            let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
                VfsError::Io(format!(
                    "invalid chunk_id blob length {} in meta.db",
                    v.len()
                ))
            })?;
            Ok(Some(ChunkId::from_bytes(arr)))
        }
    }
}

fn query_pending_extents(
    conn: &Connection,
    inode: InodeId,
    pending_gen: i64,
    limit: Option<i64>,
) -> Result<Vec<FileExtent>, VfsError> {
    let sql = if limit.is_some() {
        "SELECT logical_offset, length, chunk_id, chunk_offset
         FROM pending_file_extents
         WHERE inode = ?1 AND pending_generation = ?2
         ORDER BY logical_offset ASC
         LIMIT ?3"
    } else {
        "SELECT logical_offset, length, chunk_id, chunk_offset
         FROM pending_file_extents
         WHERE inode = ?1 AND pending_generation = ?2
         ORDER BY logical_offset ASC"
    };
    let mut stmt = conn.prepare_cached(sql).map_err(sqlite_err)?;
    let mut out = Vec::new();
    let mut rows = if let Some(lim) = limit {
        stmt.query(params![inode.0 as i64, pending_gen, lim])
            .map_err(sqlite_err)?
    } else {
        stmt.query(params![inode.0 as i64, pending_gen])
            .map_err(sqlite_err)?
    };
    while let Some(r) = rows.next().map_err(sqlite_err)? {
        let logical_offset = r.get::<_, i64>(0).map_err(sqlite_err)? as u64;
        let length = r.get::<_, i64>(1).map_err(sqlite_err)? as u64;
        let chunk_id = decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(2).map_err(sqlite_err)?)?;
        let chunk_offset = r.get::<_, i64>(3).map_err(sqlite_err)? as u32;
        out.push(FileExtent {
            logical_offset,
            length,
            chunk_id,
            chunk_offset,
        });
    }
    Ok(out)
}

fn query_committed_extents(
    conn: &Connection,
    inode: InodeId,
    limit: Option<i64>,
) -> Result<Vec<FileExtent>, VfsError> {
    let sql = if limit.is_some() {
        "SELECT logical_offset, length, chunk_id, chunk_offset
         FROM file_extents
         WHERE inode = ?1
         ORDER BY logical_offset ASC
         LIMIT ?2"
    } else {
        "SELECT logical_offset, length, chunk_id, chunk_offset
         FROM file_extents
         WHERE inode = ?1
         ORDER BY logical_offset ASC"
    };
    let mut stmt = conn.prepare_cached(sql).map_err(sqlite_err)?;
    let mut out = Vec::new();
    let mut rows = if let Some(lim) = limit {
        stmt.query(params![inode.0 as i64, lim])
            .map_err(sqlite_err)?
    } else {
        stmt.query(params![inode.0 as i64]).map_err(sqlite_err)?
    };
    while let Some(r) = rows.next().map_err(sqlite_err)? {
        let logical_offset = r.get::<_, i64>(0).map_err(sqlite_err)? as u64;
        let length = r.get::<_, i64>(1).map_err(sqlite_err)? as u64;
        let chunk_id = decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(2).map_err(sqlite_err)?)?;
        let chunk_offset = r.get::<_, i64>(3).map_err(sqlite_err)? as u32;
        out.push(FileExtent {
            logical_offset,
            length,
            chunk_id,
            chunk_offset,
        });
    }
    Ok(out)
}

fn inline_extents_option(extents: &[FileExtent]) -> Option<SmallVec<[FileExtent; 2]>> {
    if extents.len() <= 2 {
        Some(SmallVec::from_slice(extents))
    } else {
        None
    }
}

struct InodeRow {
    attr: FileAttr,
    write_generation: u64,
    has_pending: bool,
    committed_storage_kind: i64,
    pending_generation: i64,
    has_xattrs: bool,
}

fn parse_inode_row_from_columns(
    inode: InodeId,
    r: &rusqlite::Row<'_>,
    col_offset: usize,
) -> Result<InodeRow, VfsError> {
    let kind_raw = r.get::<_, i64>(col_offset).map_err(sqlite_err)?;
    let mode = r.get::<_, i64>(col_offset + 1).map_err(sqlite_err)?;
    let uid = r.get::<_, i64>(col_offset + 2).map_err(sqlite_err)?;
    let gid = r.get::<_, i64>(col_offset + 3).map_err(sqlite_err)?;
    let nlink = r.get::<_, i64>(col_offset + 4).map_err(sqlite_err)?;
    let size = r.get::<_, i64>(col_offset + 5).map_err(sqlite_err)?;
    let write_gen = r.get::<_, i64>(col_offset + 6).map_err(sqlite_err)?;
    let atime_ns = r.get::<_, i64>(col_offset + 7).map_err(sqlite_err)?;
    let mtime_ns = r.get::<_, i64>(col_offset + 8).map_err(sqlite_err)?;
    let ctime_ns = r.get::<_, i64>(col_offset + 9).map_err(sqlite_err)?;
    let crtime_ns = r.get::<_, i64>(col_offset + 10).map_err(sqlite_err)?;
    let flags = r.get::<_, i64>(col_offset + 11).map_err(sqlite_err)?;
    let generation = r.get::<_, i64>(col_offset + 12).map_err(sqlite_err)?;
    let has_pending_raw = r.get::<_, i64>(col_offset + 13).map_err(sqlite_err)?;
    let committed_storage_kind = r.get::<_, i64>(col_offset + 14).map_err(sqlite_err)?;
    let pending_gen = r.get::<_, i64>(col_offset + 15).map_err(sqlite_err)?;
    let has_xattrs = r.get::<_, bool>(col_offset + 16).map_err(sqlite_err)?;

    let kind = NodeKind::try_from_db_i64(kind_raw)?;
    Ok(InodeRow {
        attr: FileAttr {
            inode,
            kind,
            size: size as u64,
            mode: mode as u32,
            nlink: nlink as u32,
            owner: PrincipalId {
                uid: uid as u32,
                gid: gid as u32,
            },
            atime_ns,
            mtime_ns,
            ctime_ns,
            crtime_ns,
            flags: InodeFlags(flags as u32),
            generation: generation as u64,
        },
        write_generation: write_gen as u64,
        has_pending: has_pending_raw != 0,
        committed_storage_kind,
        pending_generation: pending_gen,
        has_xattrs,
    })
}

fn query_inode_row_parts(conn: &Connection, inode: InodeId) -> Result<Option<InodeRow>, VfsError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT kind, mode, uid, gid, nlink, size, write_generation,
                    atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, generation,
                    has_pending, committed_storage_kind, pending_generation,
                    EXISTS(SELECT 1 FROM xattrs WHERE inode = ?1)
             FROM inodes WHERE inode = ?1",
        )
        .map_err(sqlite_err)?;
    let mut rows = stmt.query([inode.0 as i64]).map_err(sqlite_err)?;
    if let Some(r) = rows.next().map_err(sqlite_err)? {
        Ok(Some(parse_inode_row_from_columns(inode, r, 0)?))
    } else {
        Ok(None)
    }
}

fn query_inode_rows_batch(
    conn: &Connection,
    inodes: &[InodeId],
) -> Result<HashMap<InodeId, InodeRow>, VfsError> {
    let mut out = HashMap::with_capacity(inodes.len());
    for batch in inodes.chunks(SQLITE_MAX_BATCH_PARAMS) {
        let mut sql = String::with_capacity(280 + batch.len() * 2);
        sql.push_str(
            "SELECT inode, kind, mode, uid, gid, nlink, size, write_generation, \
             atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, generation, \
             has_pending, committed_storage_kind, pending_generation, \
             EXISTS(SELECT 1 FROM xattrs WHERE xattrs.inode = inodes.inode) \
             FROM inodes WHERE inode IN (",
        );
        push_placeholders(&mut sql, batch.len());
        sql.push(')');
        let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
        let mut rows = stmt
            .query(params_from_iter(batch.iter().map(|ino| ino.0 as i64)))
            .map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            let ino = InodeId(r.get::<_, i64>(0).map_err(sqlite_err)? as u64);
            out.insert(ino, parse_inode_row_from_columns(ino, r, 1)?);
        }
    }
    Ok(out)
}

/// Lightweight inode lookup that skips the follow-up `file_extents`/`pending_file_extents`
/// probe for callers that only need inode attributes/state (no inline extent fast path).
fn query_inode_row(conn: &Connection, inode: InodeId) -> Result<Option<CachedInode>, VfsError> {
    let Some(row) = query_inode_row_parts(conn, inode)? else {
        return Ok(None);
    };
    let is_chunked = row.attr.kind == NodeKind::RegularFile
        && (row.has_pending || row.committed_storage_kind == STORAGE_KIND_CHUNKS);
    Ok(Some(CachedInode {
        attr: row.attr,
        write_generation: row.write_generation,
        has_pending: row.has_pending,
        committed_storage_kind: row.committed_storage_kind,
        inline_extents: if is_chunked {
            None
        } else {
            Some(SmallVec::new())
        },
        has_xattrs: row.has_xattrs,
    }))
}

fn query_inode(conn: &Connection, inode: InodeId) -> Result<Option<CachedInode>, VfsError> {
    let Some(row) = query_inode_row_parts(conn, inode)? else {
        return Ok(None);
    };
    let is_chunked = row.attr.kind == NodeKind::RegularFile
        && (row.has_pending || row.committed_storage_kind == STORAGE_KIND_CHUNKS);
    let inline_extents = if is_chunked {
        let probed = if row.has_pending {
            query_pending_extents(conn, inode, row.pending_generation, Some(3))?
        } else {
            query_committed_extents(conn, inode, Some(3))?
        };
        inline_extents_option(&probed)
    } else {
        Some(SmallVec::new())
    };

    Ok(Some(CachedInode {
        attr: row.attr,
        write_generation: row.write_generation,
        has_pending: row.has_pending,
        committed_storage_kind: row.committed_storage_kind,
        inline_extents,
        has_xattrs: row.has_xattrs,
    }))
}

fn require_dir(conn: &Connection, inode: InodeId) -> Result<CachedInode, VfsError> {
    let entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    if entry.attr.kind != NodeKind::Directory {
        return Err(VfsError::NotDirectory);
    }
    if entry.attr.nlink == 0 {
        return Err(VfsError::NotFound);
    }
    Ok(entry)
}

fn require_regular_file(kind: NodeKind, action: &str) -> Result<(), VfsError> {
    match kind {
        NodeKind::RegularFile => Ok(()),
        NodeKind::Directory => Err(VfsError::IsDirectory),
        NodeKind::Symlink => Err(VfsError::InvalidArgument(format!(
            "cannot {action} a symlink"
        ))),
    }
}

/// Decrement `chunks.refcount` (and `pinned_refcount` if `was_pinned`) for a list of dropped
/// chunk references, deleting any dirty (`pack_id IS NULL`) chunks whose refcount drops to `<= 0`
/// and returning those dead dirty [`ChunkId`]s for local cache removal.
///
/// Records every `ChunkId` whose `pinned_refcount` transitions `>0 -> 0` (including deleted
/// packed chunk rows that had `pinned_refcount > 0`) into `pin_sync`.
fn release_chunk_refs(
    conn: &Connection,
    chunk_ids: &[ChunkId],
    was_pinned: bool,
    pin_sync: &mut ChunkPinSync,
) -> Result<Vec<ChunkId>, VfsError> {
    if chunk_ids.is_empty() {
        return Ok(Vec::new());
    }
    let pin_delta: i64 = if was_pinned { 1 } else { 0 };

    // Fast path for single-chunk release: avoid HashMap and dynamic SQL formatting.
    if chunk_ids.len() == 1 {
        let chunk_id = chunk_ids[0];
        let blob = chunk_id.as_bytes().as_slice();
        let old_pinned: i64 = if was_pinned {
            conn.prepare_cached("SELECT pinned_refcount FROM chunks WHERE chunk_id = ?1")
                .map_err(sqlite_err)?
                .query_row([blob], |r| r.get(0))
                .optional()
                .map_err(sqlite_err)?
                .unwrap_or(0)
        } else {
            0
        };

        let row: Option<(i64, i64, i64, Option<Vec<u8>>)> = conn
            .prepare_cached(
                "UPDATE chunks
                 SET refcount = MAX(0, refcount - 1),
                     pinned_refcount = MAX(0, pinned_refcount - ?1)
                 WHERE chunk_id = ?2
                 RETURNING refcount, pinned_refcount, raw_len, pack_id",
            )
            .map_err(sqlite_err)?
            .query_row(params![pin_delta, blob], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .map_err(sqlite_err)?;

        let mut dead_dirty = Vec::new();
        if let Some((refcount, new_pinned, raw_len, pack_id_opt)) = row {
            if was_pinned && old_pinned > 0 && (new_pinned <= 0 || refcount <= 0) {
                pin_sync.mark_unpinned(chunk_id);
            }
            if refcount <= 0 {
                if let Some(pack_id_blob) = pack_id_opt {
                    conn.prepare_cached(
                        "UPDATE packs
                         SET live_raw_bytes = MAX(0, live_raw_bytes - ?1),
                             live_chunks = MAX(0, live_chunks - 1)
                         WHERE pack_id = ?2",
                    )
                    .map_err(sqlite_err)?
                    .execute(params![raw_len, pack_id_blob])
                    .map_err(sqlite_err)?;
                    conn.prepare_cached("DELETE FROM chunks WHERE chunk_id = ?1")
                        .map_err(sqlite_err)?
                        .execute([blob])
                        .map_err(sqlite_err)?;
                } else {
                    conn.prepare_cached("DELETE FROM chunks WHERE chunk_id = ?1")
                        .map_err(sqlite_err)?
                        .execute([blob])
                        .map_err(sqlite_err)?;
                    dead_dirty.push(chunk_id);
                }
            }
        }
        return Ok(dead_dirty);
    }

    // Aggregate duplicate occurrences so each unique `ChunkId` is decremented in one batched pass.
    let mut counts: HashMap<ChunkId, i64> = HashMap::with_capacity(chunk_ids.len());
    for &cid in chunk_ids {
        *counts.entry(cid).or_insert(0) += 1;
    }

    let mut single_cids: Vec<ChunkId> = Vec::with_capacity(counts.len());
    let mut multi_cids: Vec<(ChunkId, i64)> = Vec::new();
    for (cid, cnt) in counts {
        if cnt == 1 {
            single_cids.push(cid);
        } else {
            multi_cids.push((cid, cnt));
        }
    }

    let mut previously_pinned: HashSet<ChunkId> = HashSet::new();
    if was_pinned {
        let all_unique: Vec<ChunkId> = single_cids
            .iter()
            .copied()
            .chain(multi_cids.iter().map(|&(cid, _)| cid))
            .collect();
        for batch in all_unique.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(80 + batch.len() * 2);
            sql.push_str("SELECT chunk_id FROM chunks WHERE pinned_refcount > 0 AND chunk_id IN (");
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params_from_iter(
                    batch.iter().map(|c| c.as_bytes().as_slice()),
                ))
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                if let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
                {
                    previously_pinned.insert(cid);
                }
            }
        }
    }

    let mut dead_all: Vec<ChunkId> = Vec::new();
    let mut dead_dirty: Vec<ChunkId> = Vec::new();
    let mut pack_decrements: HashMap<Vec<u8>, (i64, i64)> = HashMap::new();

    let mut handle_returned_row = |r: &rusqlite::Row<'_>| -> Result<(), VfsError> {
        let Some(cid) = decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
        else {
            return Ok(());
        };
        let refcount: i64 = r.get(1).map_err(sqlite_err)?;
        let new_pinned: i64 = r.get(2).map_err(sqlite_err)?;
        let raw_len: i64 = r.get(3).map_err(sqlite_err)?;
        let pack_id_opt: Option<Vec<u8>> = r.get(4).map_err(sqlite_err)?;

        if was_pinned && previously_pinned.contains(&cid) && (new_pinned <= 0 || refcount <= 0) {
            pin_sync.mark_unpinned(cid);
        }
        if refcount <= 0 {
            dead_all.push(cid);
            if let Some(pack_id_blob) = pack_id_opt {
                let entry = pack_decrements.entry(pack_id_blob).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(raw_len);
                entry.1 += 1;
            } else {
                dead_dirty.push(cid);
            }
        }
        Ok(())
    };

    // 1. Batched decrement for chunks referenced once (`IN (?, ...)` up to 499 chunks/stmt).
    for batch in single_cids.chunks(SQLITE_MAX_BATCH_PARAMS - 1) {
        let mut sql = String::with_capacity(180 + batch.len() * 2);
        sql.push_str(
            "UPDATE chunks \
             SET refcount = MAX(0, refcount - 1), \
                 pinned_refcount = MAX(0, pinned_refcount - ?) \
             WHERE chunk_id IN (",
        );
        push_placeholders(&mut sql, batch.len());
        sql.push_str(") RETURNING chunk_id, refcount, pinned_refcount, raw_len, pack_id");

        let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(1 + batch.len());
        bind_params.push(&pin_delta);
        let slices: Vec<&[u8]> = batch.iter().map(|c| c.as_bytes().as_slice()).collect();
        for s in &slices {
            bind_params.push(s);
        }
        let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
        let mut rows = stmt.query(bind_params.as_slice()).map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            handle_returned_row(r)?;
        }
    }

    // 2. Batched decrement for chunks appearing multiple times (`WITH v(cid, cnt)` up to 249/stmt).
    for batch in multi_cids.chunks((SQLITE_MAX_BATCH_PARAMS - 1) / 2) {
        let mut sql = String::with_capacity(240 + batch.len() * 12);
        sql.push_str("WITH v(cid, cnt) AS (VALUES ");
        for i in 0..batch.len() {
            if i > 0 {
                sql.push(',');
            }
            let b = 2 + i * 2;
            let _ = write!(sql, "(?{b},?{})", b + 1);
        }
        sql.push_str(
            ") UPDATE chunks \
             SET refcount = MAX(0, chunks.refcount - v.cnt), \
                 pinned_refcount = MAX(0, chunks.pinned_refcount - v.cnt * ?1) \
             FROM v \
             WHERE chunks.chunk_id = v.cid \
             RETURNING chunks.chunk_id, chunks.refcount, chunks.pinned_refcount, chunks.raw_len, chunks.pack_id",
        );

        let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(1 + batch.len() * 2);
        bind_params.push(&pin_delta);
        let pairs: Vec<(&[u8], i64)> = batch
            .iter()
            .map(|(cid, cnt)| (cid.as_bytes().as_slice(), *cnt))
            .collect();
        for (s, cnt) in &pairs {
            bind_params.push(s);
            bind_params.push(cnt);
        }
        let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
        let mut rows = stmt.query(bind_params.as_slice()).map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            handle_returned_row(r)?;
        }
    }

    // 3. Batched pack live accounting updates (aggregated per `pack_id`).
    if pack_decrements.len() == 1 {
        let (pid, (raw_bytes, chunk_cnt)) = pack_decrements.into_iter().next().unwrap();
        conn.prepare_cached(
            "UPDATE packs
             SET live_raw_bytes = MAX(0, live_raw_bytes - ?1),
                 live_chunks = MAX(0, live_chunks - ?2)
             WHERE pack_id = ?3",
        )
        .map_err(sqlite_err)?
        .execute(params![raw_bytes, chunk_cnt, pid])
        .map_err(sqlite_err)?;
    } else if pack_decrements.len() > 1 {
        let pack_updates: Vec<(Vec<u8>, i64, i64)> = pack_decrements
            .into_iter()
            .map(|(pid, (raw_bytes, chunk_cnt))| (pid, raw_bytes, chunk_cnt))
            .collect();
        for batch in pack_updates.chunks(SQLITE_MAX_BATCH_PARAMS / 3) {
            let mut sql = String::with_capacity(200 + batch.len() * 8);
            sql.push_str("WITH v(pid, rb, cc) AS (VALUES ");
            for i in 0..batch.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?,?)");
            }
            sql.push_str(
                ") UPDATE packs \
                 SET live_raw_bytes = MAX(0, packs.live_raw_bytes - v.rb), \
                     live_chunks = MAX(0, packs.live_chunks - v.cc) \
                 FROM v \
                 WHERE packs.pack_id = v.pid",
            );
            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(batch.len() * 3);
            for (pid, rb, cc) in batch {
                bind_params.push(pid);
                bind_params.push(rb);
                bind_params.push(cc);
            }
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(bind_params.as_slice())
                .map_err(sqlite_err)?;
        }
    }

    // 4. Batched delete of zero-ref chunk rows.
    if dead_all.len() == 1 {
        conn.prepare_cached("DELETE FROM chunks WHERE chunk_id = ?1")
            .map_err(sqlite_err)?
            .execute([dead_all[0].as_bytes().as_slice()])
            .map_err(sqlite_err)?;
    } else if dead_all.len() > 1 {
        for batch in dead_all.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(48 + batch.len() * 2);
            sql.push_str("DELETE FROM chunks WHERE chunk_id IN (");
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(params_from_iter(
                    batch.iter().map(|c| c.as_bytes().as_slice()),
                ))
                .map_err(sqlite_err)?;
        }
    }

    Ok(dead_dirty)
}

fn collect_inode_chunk_refs(
    conn: &Connection,
    inode: InodeId,
    include_committed: bool,
    include_pending: bool,
) -> Result<Vec<ChunkId>, VfsError> {
    let mut refs = Vec::new();
    let id = inode.0 as i64;
    if include_committed {
        let mut stmt = conn
            .prepare_cached(
                "SELECT chunk_id FROM file_extents WHERE inode = ?1 AND chunk_id IS NOT NULL",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([id]).map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            if let Some(cid) =
                decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
            {
                refs.push(cid);
            }
        }
    }
    if include_pending {
        let mut stmt = conn
            .prepare_cached(
                "SELECT chunk_id FROM pending_file_extents WHERE inode = ?1 AND chunk_id IS NOT NULL",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([id]).map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            if let Some(cid) =
                decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
            {
                refs.push(cid);
            }
        }
    }
    Ok(refs)
}

fn delete_inode_completely(
    conn: &Connection,
    inode: InodeId,
    pin_sync: &mut ChunkPinSync,
) -> Result<(Vec<ChunkId>, bool), VfsError> {
    let id = inode.0 as i64;
    let meta_row: Option<(i64, i64, i64, i64)> = conn
        .prepare_cached(
            "SELECT kind, committed_storage_kind, has_pending, pin_count FROM inodes WHERE inode = ?1",
        )
        .map_err(sqlite_err)?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()
        .map_err(sqlite_err)?;

    let (kind_raw, storage_kind, has_pending, pin_count) =
        meta_row.unwrap_or((NodeKind::RegularFile.as_db_i64(), STORAGE_KIND_CHUNKS, 1, 0));

    let is_regular = kind_raw == NodeKind::RegularFile.as_db_i64();
    let is_symlink = kind_raw == NodeKind::Symlink.as_db_i64();
    let is_chunked = is_regular && (has_pending != 0 || storage_kind == STORAGE_KIND_CHUNKS);

    let dead_dirty = if is_chunked {
        let chunk_refs = collect_inode_chunk_refs(conn, inode, true, has_pending != 0)?;
        conn.prepare_cached("DELETE FROM file_extents WHERE inode = ?1")
            .map_err(sqlite_err)?
            .execute([id])
            .map_err(sqlite_err)?;
        if has_pending != 0 {
            conn.prepare_cached("DELETE FROM pending_file_extents WHERE inode = ?1")
                .map_err(sqlite_err)?
                .execute([id])
                .map_err(sqlite_err)?;
        }
        release_chunk_refs(conn, &chunk_refs, pin_count > 0, pin_sync)?
    } else {
        Vec::new()
    };

    if is_regular {
        conn.prepare_cached("DELETE FROM inline_payloads WHERE inode = ?1")
            .map_err(sqlite_err)?
            .execute([id])
            .map_err(sqlite_err)?;
    } else if is_symlink {
        conn.prepare_cached("DELETE FROM symlinks WHERE inode = ?1")
            .map_err(sqlite_err)?
            .execute([id])
            .map_err(sqlite_err)?;
    }
    conn.prepare_cached("DELETE FROM xattrs WHERE inode = ?1")
        .map_err(sqlite_err)?
        .execute([id])
        .map_err(sqlite_err)?;
    if pin_count > 0 {
        conn.prepare_cached("DELETE FROM pins WHERE inode = ?1")
            .map_err(sqlite_err)?
            .execute([id])
            .map_err(sqlite_err)?;
    }
    let removed_pending = conn
        .prepare_cached("DELETE FROM pending_pin_propagations WHERE root_inode = ?1")
        .map_err(sqlite_err)?
        .execute([id])
        .map_err(sqlite_err)?;
    conn.prepare_cached("DELETE FROM inodes WHERE inode = ?1")
        .map_err(sqlite_err)?
        .execute([id])
        .map_err(sqlite_err)?;
    Ok((dead_dirty, removed_pending > 0))
}

fn query_pin_count(conn: &Connection, inode: InodeId) -> Result<i64, VfsError> {
    conn.prepare_cached("SELECT pin_count FROM inodes WHERE inode = ?1")
        .map_err(sqlite_err)?
        .query_row([inode.0 as i64], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)
}

/// Sum of queued `delta`s in `pending_pin_propagations` for `parent_inode` that have NOT yet
/// been applied to the dentry with `cookie` (`last_cookie < cookie <= max_cookie`).
fn pending_delta_for_edge(
    conn: &Connection,
    parent_inode: InodeId,
    cookie: u64,
) -> Result<i64, VfsError> {
    conn.prepare_cached(
        "SELECT COALESCE(SUM(delta), 0)
         FROM pending_pin_propagations
         WHERE root_inode = ?1 AND last_cookie < ?2 AND ?2 <= max_cookie",
    )
    .map_err(sqlite_err)?
    .query_row(params![parent_inode.0 as i64, cookie as i64], |r| r.get(0))
    .map_err(sqlite_err)
}

/// Return the maximum dentry `cookie` currently under `parent_inode` (`0` if empty).
fn query_dir_max_cookie(conn: &Connection, parent_inode: InodeId) -> Result<u64, VfsError> {
    let max_c: i64 = conn
        .prepare_cached("SELECT COALESCE(MAX(cookie), 0) FROM dentries WHERE parent_inode = ?1")
        .map_err(sqlite_err)?
        .query_row([parent_inode.0 as i64], |r| r.get(0))
        .map_err(sqlite_err)?;
    Ok(max_c.max(0) as u64)
}

fn has_any_pending_propagations(conn: &Connection) -> Result<bool, VfsError> {
    conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM pending_pin_propagations)")
        .map_err(sqlite_err)?
        .query_row([], |r| r.get(0))
        .map_err(sqlite_err)
}

/// Update `chunks.pinned_refcount` for all extent references of `inode` (across BOTH
/// `file_extents` and `pending_file_extents`) when `inode.pin_count` crosses `0 <-> >0`.
fn adjust_inode_chunk_pinned_refcounts(
    conn: &Connection,
    inode: InodeId,
    sign: i64,
    pin_sync: &mut ChunkPinSync,
) -> Result<(), VfsError> {
    if sign == 0 {
        return Ok(());
    }
    let refs = collect_inode_chunk_refs(conn, inode, true, true)?;
    if refs.is_empty() {
        return Ok(());
    }
    let mut counts: HashMap<ChunkId, i64> = HashMap::new();
    for cid in refs {
        *counts.entry(cid).or_insert(0) += 1;
    }

    let mut select_stmt = conn
        .prepare_cached("SELECT pinned_refcount FROM chunks WHERE chunk_id = ?1")
        .map_err(sqlite_err)?;
    let mut update_stmt = conn
        .prepare_cached("UPDATE chunks SET pinned_refcount = ?1 WHERE chunk_id = ?2")
        .map_err(sqlite_err)?;

    for (cid, ref_count) in counts {
        let blob = cid.as_bytes().as_slice();
        let Some(old_pinned) = select_stmt
            .query_row([blob], |r| r.get::<_, i64>(0))
            .optional()
            .map_err(sqlite_err)?
        else {
            continue;
        };
        let new_pinned = (old_pinned + ref_count * sign).max(0);
        if new_pinned != old_pinned {
            update_stmt
                .execute(params![new_pinned, blob])
                .map_err(sqlite_err)?;
            if old_pinned == 0 && new_pinned > 0 {
                pin_sync.mark_pinned(cid);
            } else if old_pinned > 0 && new_pinned == 0 {
                pin_sync.mark_unpinned(cid);
            }
        }
    }
    Ok(())
}

/// Apply `delta` to `inode.pin_count` and update `chunks.pinned_refcount` strictly on `0 <-> >0`
/// transitions (DESIGN.md §3.1).
fn adjust_inode_pin_count(
    conn: &Connection,
    inode: InodeId,
    delta: i64,
    pin_sync: &mut ChunkPinSync,
) -> Result<(), VfsError> {
    if delta == 0 {
        return Ok(());
    }
    let old_pin = match conn
        .prepare_cached("SELECT pin_count FROM inodes WHERE inode = ?1")
        .map_err(sqlite_err)?
        .query_row([inode.0 as i64], |r| r.get::<_, i64>(0))
        .optional()
        .map_err(sqlite_err)?
    {
        Some(v) => v,
        None => return Ok(()),
    };
    let new_pin = (old_pin + delta).max(0);
    if new_pin == old_pin {
        return Ok(());
    }
    conn.prepare_cached("UPDATE inodes SET pin_count = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![new_pin, inode.0 as i64])
        .map_err(sqlite_err)?;

    if old_pin == 0 && new_pin > 0 {
        adjust_inode_chunk_pinned_refcounts(conn, inode, 1, pin_sync)?;
    } else if old_pin > 0 && new_pin == 0 {
        adjust_inode_chunk_pinned_refcounts(conn, inode, -1, pin_sync)?;
    }
    Ok(())
}

/// Propagate `delta` to all descendants of `root_inode` (whose own `pin_count` was already
/// updated).
///
/// - Skips empty directories (`max_cookie == 0`) immediately (`Ok(true)`).
/// - If any row is already queued in `pending_pin_propagations` OR descendant dentry edge count
///   `> INLINE_PIN_PROPAGATION_THRESHOLD` (`1,024`), inserts a single
///   `(root_inode, delta, last_cookie=0, max_cookie)` row in `O(1)` to preserve strict FIFO
///   ordering and returns `Ok(false)`.
/// - Otherwise applies all updates inline in the current SQLite transaction and returns `Ok(true)`.
fn apply_subtree_pin_delta(
    conn: &Connection,
    root_inode: InodeId,
    delta: i64,
    pin_sync: &mut ChunkPinSync,
) -> Result<bool, VfsError> {
    if delta == 0 {
        return Ok(true);
    }

    let max_cookie = query_dir_max_cookie(conn, root_inode)?;
    if max_cookie == 0 {
        return Ok(true);
    }

    if has_any_pending_propagations(conn)? {
        conn.execute(
            "INSERT INTO pending_pin_propagations (root_inode, delta, last_cookie, max_cookie)
             VALUES (?1, ?2, 0, ?3)",
            params![root_inode.0 as i64, delta, max_cookie as i64],
        )
        .map_err(sqlite_err)?;
        return Ok(false);
    }

    let mut dir_queue: VecDeque<InodeId> = VecDeque::new();
    dir_queue.push_back(root_inode);
    let mut child_deltas: HashMap<InodeId, i64> = HashMap::new();
    let mut edge_count: usize = 0;

    {
        let mut stmt = conn
            .prepare_cached("SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1")
            .map_err(sqlite_err)?;

        while let Some(dir) = dir_queue.pop_front() {
            let mut rows = stmt.query([dir.0 as i64]).map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                edge_count += 1;
                if edge_count > INLINE_PIN_PROPAGATION_THRESHOLD {
                    drop(rows);
                    drop(stmt);
                    conn.execute(
                        "INSERT INTO pending_pin_propagations (root_inode, delta, last_cookie, max_cookie)
                         VALUES (?1, ?2, 0, ?3)",
                        params![root_inode.0 as i64, delta, max_cookie as i64],
                    )
                    .map_err(sqlite_err)?;
                    return Ok(false);
                }
                let child_inode = InodeId(r.get::<_, i64>(0).map_err(sqlite_err)? as u64);
                let child_kind =
                    NodeKind::try_from_db_i64(r.get::<_, i64>(1).map_err(sqlite_err)?)?;
                *child_deltas.entry(child_inode).or_insert(0) += delta;
                if child_kind == NodeKind::Directory {
                    dir_queue.push_back(child_inode);
                }
            }
        }
    }

    for (child_inode, total_delta) in child_deltas {
        adjust_inode_pin_count(conn, child_inode, total_delta, pin_sync)?;
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn op_create(
    conn: &Connection,
    case_policy: CasePolicy,
    handle_hooks: &HandleHooks,
    parent: InodeId,
    name: &str,
    mode: u32,
    flags: OpenFlags,
    owner: PrincipalId,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut parent_entry = require_dir(conn, parent)?;
    let folded = fold_filename_cow(name, case_policy);

    let existing: Option<(i64, i64)> = conn
        .prepare_cached(
            "SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![parent.0 as i64, folded.as_ref()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(sqlite_err)?;

    if let Some((child_id, child_kind)) = existing {
        if flags.contains(OpenFlags::EXCLUSIVE) {
            return Err(VfsError::AlreadyExists);
        }
        let kind = NodeKind::try_from_db_i64(child_kind)?;
        require_regular_file(kind, "open for file I/O")?;
        let child_inode = InodeId(child_id as u64);
        let existing_entry = query_inode_row(conn, child_inode)?.ok_or(VfsError::NotFound)?;
        let (outcome, mutations) =
            if flags.contains(OpenFlags::TRUNCATE) && !existing_entry.is_chunked() {
                let (trunc_out, muts) = op_truncate_on_open(conn, child_inode, now_ns)?;
                let entry = match trunc_out {
                    WriteOutcome::Attr(e) => e,
                    _ => existing_entry,
                };
                (
                    WriteOutcome::Created {
                        entry,
                        is_new: false,
                    },
                    muts,
                )
            } else {
                (
                    WriteOutcome::Created {
                        entry: existing_entry,
                        is_new: false,
                    },
                    Vec::new(),
                )
            };
        (handle_hooks.reserve_on_create)(child_inode);
        return Ok((outcome, mutations));
    }

    let (inode, cookie) = alloc_inode_and_cookie(conn)?;
    let parent_pin_count = query_pin_count(conn, parent)?;
    let clean_mode = mode & 0o7777;
    conn.prepare_cached(
        "INSERT INTO inodes (
            inode, kind, mode, uid, gid, nlink, size,
            committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
            has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
            atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, 1, 0,
            0, ?6, ?7, 1,
            0, 0, 0, 0, 0,
            ?6, ?6, ?6, ?6, 0, ?8, 1
        )",
    )
    .map_err(sqlite_err)?
    .execute(params![
        inode.0 as i64,
        NodeKind::RegularFile.as_db_i64(),
        i64::from(clean_mode),
        i64::from(owner.uid),
        i64::from(owner.gid),
        now_ns,
        STORAGE_KIND_INLINE,
        parent_pin_count,
    ])
    .map_err(sqlite_err)?;

    conn.prepare_cached("INSERT INTO inline_payloads (inode, data) VALUES (?1, ?2)")
        .map_err(sqlite_err)?
        .execute(params![inode.0 as i64, &[] as &[u8]])
        .map_err(sqlite_err)?;

    conn.prepare_cached(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .map_err(sqlite_err)?
    .execute(params![
        cookie as i64,
        parent.0 as i64,
        name,
        folded.as_ref(),
        inode.0 as i64,
        NodeKind::RegularFile.as_db_i64(),
    ])
    .map_err(sqlite_err)?;

    conn.prepare_cached("UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![now_ns, parent.0 as i64])
        .map_err(sqlite_err)?;
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;

    let created = CachedInode::inline(
        FileAttr {
            inode,
            kind: NodeKind::RegularFile,
            size: 0,
            mode: clean_mode,
            nlink: 1,
            owner,
            atime_ns: now_ns,
            mtime_ns: now_ns,
            ctime_ns: now_ns,
            crtime_ns: now_ns,
            flags: InodeFlags::NONE,
            generation: 1,
        },
        0,
    );

    (handle_hooks.reserve_on_create)(inode);

    let dentry_entry = CachedDentryEntry::new(inode, NodeKind::RegularFile, name, &folded);
    let mutations = vec![
        CacheMutation::UpdateInode(created.clone()),
        CacheMutation::UpdateInlinePayload(inode, Arc::from(&[][..])),
        CacheMutation::UpdateInodeAttrOnly(parent_entry),
        CacheMutation::UpdateDentry(parent, folded.into_owned(), Some(dentry_entry)),
    ];
    Ok((
        WriteOutcome::Created {
            entry: created,
            is_new: true,
        },
        mutations,
    ))
}

fn op_mkdir(
    conn: &Connection,
    case_policy: CasePolicy,
    parent: InodeId,
    name: &str,
    mode: u32,
    owner: PrincipalId,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut parent_entry = require_dir(conn, parent)?;
    let folded = fold_filename_cow(name, case_policy);

    let exists: Option<i64> = conn
        .prepare_cached(
            "SELECT child_inode FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![parent.0 as i64, folded.as_ref()], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?;
    if exists.is_some() {
        return Err(VfsError::AlreadyExists);
    }

    let (inode, cookie) = alloc_inode_and_cookie(conn)?;
    let parent_pin_count = query_pin_count(conn, parent)?;
    let clean_mode = mode & 0o7777;
    conn.prepare_cached(
        "INSERT INTO inodes (
            inode, kind, mode, uid, gid, nlink, size,
            committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
            has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
            atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, 2, 0,
            0, ?6, ?7, 1,
            0, 0, 0, 0, 0,
            ?6, ?6, ?6, ?6, 0, ?8, 1
        )",
    )
    .map_err(sqlite_err)?
    .execute(params![
        inode.0 as i64,
        NodeKind::Directory.as_db_i64(),
        i64::from(clean_mode),
        i64::from(owner.uid),
        i64::from(owner.gid),
        now_ns,
        STORAGE_KIND_INLINE,
        parent_pin_count,
    ])
    .map_err(sqlite_err)?;

    conn.prepare_cached(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .map_err(sqlite_err)?
    .execute(params![
        cookie as i64,
        parent.0 as i64,
        name,
        folded.as_ref(),
        inode.0 as i64,
        NodeKind::Directory.as_db_i64(),
    ])
    .map_err(sqlite_err)?;

    conn.prepare_cached(
        "UPDATE inodes SET nlink = nlink + 1, mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2",
    )
    .map_err(sqlite_err)?
    .execute(params![now_ns, parent.0 as i64])
    .map_err(sqlite_err)?;
    parent_entry.attr.nlink += 1;
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;

    let created = CachedInode::inline(
        FileAttr {
            inode,
            kind: NodeKind::Directory,
            size: 0,
            mode: clean_mode,
            nlink: 2,
            owner,
            atime_ns: now_ns,
            mtime_ns: now_ns,
            ctime_ns: now_ns,
            crtime_ns: now_ns,
            flags: InodeFlags::NONE,
            generation: 1,
        },
        0,
    );

    let dentry_entry = CachedDentryEntry::new(inode, NodeKind::Directory, name, &folded);
    let mutations = vec![
        CacheMutation::UpdateInode(created.clone()),
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded.into_owned(), Some(dentry_entry)),
    ];
    Ok((WriteOutcome::Attr(created), mutations))
}

fn op_setattr(
    conn: &Connection,
    inode: InodeId,
    set: SetAttr,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;

    let mut size_changed = false;
    if let Some(new_size) = set.size {
        require_regular_file(entry.attr.kind, "truncate")?;
        if new_size > INLINE_MAX_BYTES as u64 {
            return Err(VfsError::FileTooLarge);
        }

        let mut payload: Vec<u8> = conn
            .prepare_cached("SELECT data FROM inline_payloads WHERE inode = ?1")
            .map_err(sqlite_err)?
            .query_row([inode.0 as i64], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?
            .unwrap_or_default();
        payload.resize(new_size as usize, 0);
        conn.prepare_cached("INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)")
            .map_err(sqlite_err)?
            .execute(params![inode.0 as i64, &payload])
            .map_err(sqlite_err)?;

        entry.attr.size = new_size;
        entry.write_generation += 1;
        entry.attr.mtime_ns = set.mtime_ns.unwrap_or(now_ns);
        size_changed = true;
    } else if let Some(mtime) = set.mtime_ns {
        entry.attr.mtime_ns = mtime;
    }

    if let Some(mode) = set.mode {
        entry.attr.mode = mode & 0o7777;
    }
    if let Some(owner_update) = set.owner {
        if let Some(uid) = owner_update.uid {
            entry.attr.owner.uid = uid;
        }
        if let Some(gid) = owner_update.gid {
            entry.attr.owner.gid = gid;
        }
    }
    if let Some(atime) = set.atime_ns {
        entry.attr.atime_ns = atime;
    }
    if let Some(crtime) = set.crtime_ns {
        entry.attr.crtime_ns = crtime;
    }
    if let Some(flags) = set.flags {
        entry.attr.flags = flags;
    }
    entry.attr.ctime_ns = set.ctime_ns.unwrap_or(now_ns);

    if size_changed {
        conn.prepare_cached(
            "UPDATE inodes
             SET mode = ?1, uid = ?2, gid = ?3, size = ?4,
                 committed_size = ?4, committed_mtime_ns = ?5,
                 committed_storage_kind = ?6, ever_committed = 1,
                 write_generation = ?7,
                 atime_ns = ?8, mtime_ns = ?5, ctime_ns = ?9, crtime_ns = ?10, flags = ?11
             WHERE inode = ?12",
        )
        .map_err(sqlite_err)?
        .execute(params![
            i64::from(entry.attr.mode),
            i64::from(entry.attr.owner.uid),
            i64::from(entry.attr.owner.gid),
            entry.attr.size as i64,
            entry.attr.mtime_ns,
            STORAGE_KIND_INLINE,
            entry.write_generation as i64,
            entry.attr.atime_ns,
            entry.attr.ctime_ns,
            entry.attr.crtime_ns,
            i64::from(entry.attr.flags.bits()),
            inode.0 as i64,
        ])
        .map_err(sqlite_err)?;
        Ok((
            WriteOutcome::Attr(entry.clone()),
            vec![CacheMutation::UpdateInode(entry)],
        ))
    } else {
        // DESIGN.md §3.1 & §8: non-size metadata updates (chmod/chown/utimens/flags)
        // must preserve `committed_*`, `ever_committed`, and `write_generation`.
        conn.prepare_cached(
            "UPDATE inodes
             SET mode = ?1, uid = ?2, gid = ?3,
                 atime_ns = ?4, mtime_ns = ?5, ctime_ns = ?6, crtime_ns = ?7, flags = ?8
             WHERE inode = ?9",
        )
        .map_err(sqlite_err)?
        .execute(params![
            i64::from(entry.attr.mode),
            i64::from(entry.attr.owner.uid),
            i64::from(entry.attr.owner.gid),
            entry.attr.atime_ns,
            entry.attr.mtime_ns,
            entry.attr.ctime_ns,
            entry.attr.crtime_ns,
            i64::from(entry.attr.flags.bits()),
            inode.0 as i64,
        ])
        .map_err(sqlite_err)?;
        Ok((
            WriteOutcome::Attr(entry.clone()),
            vec![CacheMutation::UpdateInodeAttrOnly(entry)],
        ))
    }
}

fn op_flush_inline(
    conn: &Connection,
    inode: InodeId,
    data: &[u8],
    mtime_ns: i64,
    ctime_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    if data.len() > INLINE_MAX_BYTES {
        return Err(VfsError::FileTooLarge);
    }
    let mut entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    require_regular_file(entry.attr.kind, "write to")?;
    let id = inode.0 as i64;
    conn.prepare_cached("INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)")
        .map_err(sqlite_err)?
        .execute(params![id, data])
        .map_err(sqlite_err)?;
    let new_size = data.len() as i64;
    let new_write_gen = entry.write_generation + 1;
    conn.prepare_cached(
        "UPDATE inodes
         SET size = ?1, committed_size = ?1, committed_mtime_ns = ?2,
             committed_storage_kind = ?3, ever_committed = 1,
             write_generation = ?4, mtime_ns = ?2, ctime_ns = ?5
         WHERE inode = ?6",
    )
    .map_err(sqlite_err)?
    .execute(params![
        new_size,
        mtime_ns,
        STORAGE_KIND_INLINE,
        new_write_gen as i64,
        ctime_ns,
        id,
    ])
    .map_err(sqlite_err)?;
    entry.attr.size = data.len() as u64;
    entry.attr.mtime_ns = mtime_ns;
    entry.attr.ctime_ns = ctime_ns;
    entry.write_generation = new_write_gen;
    entry.committed_storage_kind = STORAGE_KIND_INLINE;
    let attr = entry.attr.clone();
    Ok((
        WriteOutcome::WrittenWithAttr {
            written: data.len() as u32,
            attr,
        },
        vec![
            CacheMutation::UpdateInode(entry),
            CacheMutation::UpdateInlinePayload(inode, data.into()),
        ],
    ))
}

fn op_truncate_on_open(
    conn: &Connection,
    inode: InodeId,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    require_regular_file(entry.attr.kind, "truncate")?;
    conn.prepare_cached("INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)")
        .map_err(sqlite_err)?
        .execute(params![inode.0 as i64, &[] as &[u8]])
        .map_err(sqlite_err)?;
    entry.attr.size = 0;
    entry.attr.mtime_ns = now_ns;
    entry.attr.ctime_ns = now_ns;
    entry.write_generation += 1;
    conn.prepare_cached(
        "UPDATE inodes
         SET size = 0, committed_size = 0, committed_mtime_ns = ?1,
             committed_storage_kind = ?2, ever_committed = 1,
             write_generation = ?3, mtime_ns = ?1, ctime_ns = ?1
         WHERE inode = ?4",
    )
    .map_err(sqlite_err)?
    .execute(params![
        now_ns,
        STORAGE_KIND_INLINE,
        entry.write_generation as i64,
        inode.0 as i64,
    ])
    .map_err(sqlite_err)?;

    Ok((
        WriteOutcome::Attr(entry.clone()),
        vec![CacheMutation::UpdateInode(entry)],
    ))
}

fn op_write_inline(
    conn: &Connection,
    inode: InodeId,
    offset: u64,
    append: bool,
    data: &[u8],
    now_ns: i64,
    preserve_mtime: bool,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    require_regular_file(entry.attr.kind, "write to")?;
    if data.is_empty() {
        return Ok((
            WriteOutcome::WrittenWithAttr {
                written: 0,
                attr: entry.attr,
            },
            Vec::new(),
        ));
    }

    let mut payload: Vec<u8> = conn
        .prepare_cached("SELECT data FROM inline_payloads WHERE inode = ?1")
        .map_err(sqlite_err)?
        .query_row([inode.0 as i64], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?
        .unwrap_or_default();

    let effective_offset = if append { payload.len() as u64 } else { offset };
    let end = effective_offset
        .checked_add(data.len() as u64)
        .ok_or(VfsError::FileTooLarge)?;
    if end > INLINE_MAX_BYTES as u64 {
        return Err(VfsError::FileTooLarge);
    }

    let start = effective_offset as usize;
    let end_usize = end as usize;
    if payload.len() < end_usize {
        payload.resize(end_usize, 0);
    }
    payload[start..end_usize].copy_from_slice(data);

    conn.prepare_cached("INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)")
        .map_err(sqlite_err)?
        .execute(params![inode.0 as i64, &payload])
        .map_err(sqlite_err)?;

    let new_size = payload.len() as u64;
    let new_mtime_ns = if preserve_mtime {
        entry.attr.mtime_ns
    } else {
        now_ns
    };
    entry.attr.size = new_size;
    entry.attr.mtime_ns = new_mtime_ns;
    entry.attr.ctime_ns = now_ns;
    entry.write_generation += 1;

    conn.prepare_cached(
        "UPDATE inodes
         SET size = ?1, committed_size = ?1, committed_mtime_ns = ?2,
             committed_storage_kind = ?3, ever_committed = 1,
             write_generation = ?4, mtime_ns = ?2, ctime_ns = ?5
         WHERE inode = ?6",
    )
    .map_err(sqlite_err)?
    .execute(params![
        new_size as i64,
        new_mtime_ns,
        STORAGE_KIND_INLINE,
        entry.write_generation as i64,
        now_ns,
        inode.0 as i64,
    ])
    .map_err(sqlite_err)?;

    let attr = entry.attr.clone();
    Ok((
        WriteOutcome::WrittenWithAttr {
            written: data.len() as u32,
            attr,
        },
        vec![
            CacheMutation::UpdateInode(entry),
            CacheMutation::UpdateInlinePayload(inode, payload.into()),
        ],
    ))
}

fn op_unlink(
    conn: &Connection,
    case_policy: CasePolicy,
    retain_if_open: &mut impl FnMut(InodeId) -> bool,
    parent: InodeId,
    name: &str,
    now_ns: i64,
) -> ExecOpResult {
    let mut parent_entry = require_dir(conn, parent)?;
    let parent_pin_count = query_pin_count(conn, parent)?;
    let folded = fold_filename_cow(name, case_policy);

    let (child_cookie, child_id, child_kind): (i64, i64, i64) = conn
        .prepare_cached(
            "SELECT cookie, child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![parent.0 as i64, folded.as_ref()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)?;

    if NodeKind::try_from_db_i64(child_kind)? == NodeKind::Directory {
        return Err(VfsError::IsDirectory);
    }

    let inherited_pin =
        parent_pin_count - pending_delta_for_edge(conn, parent, child_cookie.max(0) as u64)?;
    let child_inode = InodeId(child_id as u64);
    conn.prepare_cached("DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2")
        .map_err(sqlite_err)?
        .execute(params![parent.0 as i64, folded.as_ref()])
        .map_err(sqlite_err)?;

    conn.prepare_cached("UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![now_ns, parent.0 as i64])
        .map_err(sqlite_err)?;
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;

    let mut mutations = vec![
        CacheMutation::UpdateInodeAttrOnly(parent_entry),
        CacheMutation::UpdateDentry(parent, folded.into_owned(), None),
    ];
    let mut dead_chunks = Vec::new();
    let mut pin_sync = ChunkPinSync::default();
    let mut pending_pin_touched = false;

    let mut deleted_inode = None;
    if let Some(mut child) = query_inode_row(conn, child_inode)? {
        let new_nlink = child.attr.nlink.saturating_sub(1);
        child.attr.nlink = new_nlink;
        child.attr.ctime_ns = now_ns;

        if new_nlink == 0 && !retain_if_open(child_inode) {
            let (dead, touched) = delete_inode_completely(conn, child_inode, &mut pin_sync)?;
            dead_chunks = dead;
            pending_pin_touched = touched;
            deleted_inode = Some(child_inode);
            mutations.push(CacheMutation::DeleteInode(child_inode));
        } else {
            conn.prepare_cached("UPDATE inodes SET nlink = ?1, ctime_ns = ?2 WHERE inode = ?3")
                .map_err(sqlite_err)?
                .execute(params![i64::from(new_nlink), now_ns, child_inode.0 as i64])
                .map_err(sqlite_err)?;
            if inherited_pin != 0 {
                adjust_inode_pin_count(conn, child_inode, -inherited_pin, &mut pin_sync)?;
            }
            mutations.push(CacheMutation::UpdateInodeAttrOnly(child));
        }
    }

    Ok(OpSuccess {
        outcome: WriteOutcome::DeletedInode(deleted_inode),
        mutations,
        dead_chunks,
        state_sync: None,
        pin_sync,
        pending_pin_touched,
    })
}

fn op_rmdir(
    conn: &Connection,
    case_policy: CasePolicy,
    retain_if_open: &mut impl FnMut(InodeId) -> bool,
    parent: InodeId,
    name: &str,
    now_ns: i64,
) -> ExecOpResult {
    let mut parent_entry = require_dir(conn, parent)?;
    let parent_pin_count = query_pin_count(conn, parent)?;
    let folded = fold_filename_cow(name, case_policy);

    let (child_cookie, child_id, child_kind): (i64, i64, i64) = conn
        .prepare_cached(
            "SELECT cookie, child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![parent.0 as i64, folded.as_ref()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)?;

    if NodeKind::try_from_db_i64(child_kind)? != NodeKind::Directory {
        return Err(VfsError::NotDirectory);
    }

    let child_inode = InodeId(child_id as u64);
    let has_child: Option<i64> = conn
        .prepare_cached("SELECT 1 FROM dentries WHERE parent_inode = ?1 LIMIT 1")
        .map_err(sqlite_err)?
        .query_row([child_inode.0 as i64], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?;
    if has_child.is_some() {
        return Err(VfsError::NotEmpty);
    }

    let inherited_pin =
        parent_pin_count - pending_delta_for_edge(conn, parent, child_cookie.max(0) as u64)?;

    conn.prepare_cached("DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2")
        .map_err(sqlite_err)?
        .execute(params![parent.0 as i64, folded.as_ref()])
        .map_err(sqlite_err)?;

    parent_entry.attr.nlink = parent_entry.attr.nlink.saturating_sub(1);
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;
    conn.prepare_cached(
        "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
    )
    .map_err(sqlite_err)?
    .execute(params![
        i64::from(parent_entry.attr.nlink),
        now_ns,
        parent.0 as i64
    ])
    .map_err(sqlite_err)?;

    let mut mutations = vec![
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded.into_owned(), None),
    ];
    let mut dead_chunks = Vec::new();
    let mut pin_sync = ChunkPinSync::default();
    let mut pending_pin_touched = false;

    if retain_if_open(child_inode) {
        conn.prepare_cached(
            "UPDATE inodes SET nlink = 0, pin_count = MAX(0, pin_count - ?1), ctime_ns = ?2 WHERE inode = ?3",
        )
        .map_err(sqlite_err)?
        .execute(params![inherited_pin, now_ns, child_inode.0 as i64])
        .map_err(sqlite_err)?;
        mutations.push(CacheMutation::InvalidateInode(child_inode));
    } else {
        let (dead, touched) = delete_inode_completely(conn, child_inode, &mut pin_sync)?;
        dead_chunks = dead;
        pending_pin_touched = touched;
        mutations.push(CacheMutation::DeleteInode(child_inode));
    }

    Ok(OpSuccess {
        outcome: WriteOutcome::Unit,
        mutations,
        dead_chunks,
        state_sync: None,
        pin_sync,
        pending_pin_touched,
    })
}

fn is_ancestor_of(
    conn: &Connection,
    candidate_ancestor: InodeId,
    mut current: InodeId,
) -> Result<bool, VfsError> {
    let mut stmt = conn
        .prepare_cached("SELECT parent_inode FROM dentries WHERE child_inode = ?1 LIMIT 1")
        .map_err(sqlite_err)?;
    loop {
        if current == candidate_ancestor {
            return Ok(true);
        }
        if current == ROOT_INODE {
            return Ok(false);
        }
        let parent: Option<i64> = stmt
            .query_row([current.0 as i64], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?;
        match parent {
            Some(p) => current = InodeId(p as u64),
            None => return Ok(false),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn op_rename(
    conn: &Connection,
    case_policy: CasePolicy,
    retain_if_open: &mut impl FnMut(InodeId) -> bool,
    parent: InodeId,
    name: &str,
    new_parent: InodeId,
    new_name: &str,
    no_replace: bool,
    now_ns: i64,
) -> ExecOpResult {
    let mut src_parent_entry = require_dir(conn, parent)?;
    let mut dst_parent_entry = if new_parent == parent {
        src_parent_entry.clone()
    } else {
        require_dir(conn, new_parent)?
    };
    let old_parent_pin = query_pin_count(conn, parent)?;
    let new_parent_pin = if new_parent == parent {
        old_parent_pin
    } else {
        query_pin_count(conn, new_parent)?
    };

    let src_folded = fold_filename_cow(name, case_policy);
    let dst_folded = fold_filename_cow(new_name, case_policy);

    let (src_cookie, src_id, src_kind_raw, src_stored_name): (i64, i64, i64, String) = conn
        .prepare_cached(
            "SELECT cookie, child_inode, child_kind, name
             FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![parent.0 as i64, src_folded.as_ref()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)?;

    let src_inode = InodeId(src_id as u64);
    let src_kind = NodeKind::try_from_db_i64(src_kind_raw)?;

    // Same-entry or case-only / spelling-only rename within the same directory
    if parent == new_parent && src_folded == dst_folded {
        if no_replace {
            return Err(VfsError::AlreadyExists);
        }
        if src_stored_name == new_name {
            return Ok(OpSuccess {
                outcome: WriteOutcome::Unit,
                mutations: Vec::new(),
                dead_chunks: Vec::new(),
                state_sync: None,
                pin_sync: ChunkPinSync::default(),
                pending_pin_touched: false,
            });
        }
        conn.prepare_cached("UPDATE dentries SET name = ?1 WHERE cookie = ?2")
            .map_err(sqlite_err)?
            .execute(params![new_name, src_cookie])
            .map_err(sqlite_err)?;
        conn.prepare_cached("UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2")
            .map_err(sqlite_err)?
            .execute(params![now_ns, parent.0 as i64])
            .map_err(sqlite_err)?;
        conn.prepare_cached("UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2")
            .map_err(sqlite_err)?
            .execute(params![now_ns, src_inode.0 as i64])
            .map_err(sqlite_err)?;
        src_parent_entry.attr.mtime_ns = now_ns;
        src_parent_entry.attr.ctime_ns = now_ns;
        let updated_dentry = CachedDentryEntry::new(src_inode, src_kind, new_name, &src_folded);
        return Ok(OpSuccess {
            outcome: WriteOutcome::Unit,
            mutations: vec![
                CacheMutation::UpdateInode(src_parent_entry),
                CacheMutation::InvalidateInode(src_inode),
                CacheMutation::UpdateDentry(parent, src_folded.into_owned(), Some(updated_dentry)),
            ],
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    }

    // Reject moving a directory into itself or any descendant
    if src_kind == NodeKind::Directory && is_ancestor_of(conn, src_inode, new_parent)? {
        return Err(VfsError::InvalidArgument(
            "cannot move directory into itself or a descendant".into(),
        ));
    }

    let mut mutations = Vec::new();
    let mut dead_chunks = Vec::new();
    let mut pin_sync = ChunkPinSync::default();
    let mut pending_pin_touched = false;

    // Check destination conflict
    let dst_existing: Option<(i64, i64, i64)> = conn
        .prepare_cached(
            "SELECT cookie, child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![new_parent.0 as i64, dst_folded.as_ref()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()
        .map_err(sqlite_err)?;

    let mut deleted_inode = None;
    if let Some((dst_cookie, dst_id, dst_kind_raw)) = dst_existing {
        if no_replace {
            return Err(VfsError::AlreadyExists);
        }
        let dst_inode = InodeId(dst_id as u64);
        let dst_kind = NodeKind::try_from_db_i64(dst_kind_raw)?;

        // POSIX: renaming a hardlink onto another hardlink of the same inode is a no-op
        if dst_inode == src_inode {
            return Ok(OpSuccess {
                outcome: WriteOutcome::DeletedInode(None),
                mutations: Vec::new(),
                dead_chunks: Vec::new(),
                state_sync: None,
                pin_sync: ChunkPinSync::default(),
                pending_pin_touched: false,
            });
        }

        let dst_inherited =
            new_parent_pin - pending_delta_for_edge(conn, new_parent, dst_cookie.max(0) as u64)?;

        match (src_kind, dst_kind) {
            (NodeKind::Directory, NodeKind::Directory) => {
                let has_child: Option<i64> = conn
                    .prepare_cached("SELECT 1 FROM dentries WHERE parent_inode = ?1 LIMIT 1")
                    .map_err(sqlite_err)?
                    .query_row([dst_inode.0 as i64], |r| r.get(0))
                    .optional()
                    .map_err(sqlite_err)?;
                if has_child.is_some() {
                    return Err(VfsError::NotEmpty);
                }
                conn.prepare_cached(
                    "DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
                )
                .map_err(sqlite_err)?
                .execute(params![new_parent.0 as i64, dst_folded.as_ref()])
                .map_err(sqlite_err)?;
                dst_parent_entry.attr.nlink = dst_parent_entry.attr.nlink.saturating_sub(1);
                if new_parent == parent {
                    src_parent_entry.attr.nlink = dst_parent_entry.attr.nlink;
                }
                if retain_if_open(dst_inode) {
                    conn.prepare_cached(
                        "UPDATE inodes SET nlink = 0, pin_count = MAX(0, pin_count - ?1), ctime_ns = ?2 WHERE inode = ?3",
                    )
                    .map_err(sqlite_err)?
                    .execute(params![dst_inherited, now_ns, dst_inode.0 as i64])
                    .map_err(sqlite_err)?;
                    mutations.push(CacheMutation::InvalidateInode(dst_inode));
                } else {
                    let (dead, touched) = delete_inode_completely(conn, dst_inode, &mut pin_sync)?;
                    dead_chunks.extend(dead);
                    pending_pin_touched |= touched;
                    deleted_inode = Some(dst_inode);
                    mutations.push(CacheMutation::DeleteInode(dst_inode));
                }
            }
            (NodeKind::Directory, _) => return Err(VfsError::NotDirectory),
            (_, NodeKind::Directory) => return Err(VfsError::IsDirectory),
            (_, _) => {
                conn.prepare_cached(
                    "DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
                )
                .map_err(sqlite_err)?
                .execute(params![new_parent.0 as i64, dst_folded.as_ref()])
                .map_err(sqlite_err)?;
                if let Some(mut dst_entry) = query_inode_row(conn, dst_inode)? {
                    let new_nlink = dst_entry.attr.nlink.saturating_sub(1);
                    dst_entry.attr.nlink = new_nlink;
                    dst_entry.attr.ctime_ns = now_ns;
                    if new_nlink == 0 && !retain_if_open(dst_inode) {
                        let (dead, touched) =
                            delete_inode_completely(conn, dst_inode, &mut pin_sync)?;
                        dead_chunks.extend(dead);
                        pending_pin_touched |= touched;
                        deleted_inode = Some(dst_inode);
                        mutations.push(CacheMutation::DeleteInode(dst_inode));
                    } else {
                        conn.prepare_cached(
                            "UPDATE inodes SET nlink = ?1, ctime_ns = ?2 WHERE inode = ?3",
                        )
                        .map_err(sqlite_err)?
                        .execute(params![i64::from(new_nlink), now_ns, dst_inode.0 as i64])
                        .map_err(sqlite_err)?;
                        if dst_inherited != 0 {
                            adjust_inode_pin_count(conn, dst_inode, -dst_inherited, &mut pin_sync)?;
                        }
                        mutations.push(CacheMutation::UpdateInode(dst_entry));
                    }
                }
            }
        }
    }

    // Compute exact inherited contribution of `(parent, src_cookie)` BEFORE deleting it so
    // renames during active `pending_pin_propagations` never double-count or clobber pins.
    let src_inherited =
        old_parent_pin - pending_delta_for_edge(conn, parent, src_cookie.max(0) as u64)?;

    // Remove old dentry and insert new dentry with a fresh monotonic cookie (`> max_cookie`).
    conn.prepare_cached("DELETE FROM dentries WHERE cookie = ?1")
        .map_err(sqlite_err)?
        .execute([src_cookie])
        .map_err(sqlite_err)?;
    let new_cookie = alloc_cookie(conn)?;
    conn.prepare_cached(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .map_err(sqlite_err)?
    .execute(params![
        new_cookie as i64,
        new_parent.0 as i64,
        new_name,
        dst_folded.as_ref(),
        src_inode.0 as i64,
        src_kind.as_db_i64(),
    ])
    .map_err(sqlite_err)?;

    if src_kind == NodeKind::Directory && parent != new_parent {
        src_parent_entry.attr.nlink = src_parent_entry.attr.nlink.saturating_sub(1);
        dst_parent_entry.attr.nlink += 1;
    }

    if parent == new_parent {
        dst_parent_entry.attr.mtime_ns = now_ns;
        dst_parent_entry.attr.ctime_ns = now_ns;
        conn.prepare_cached(
            "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
        )
        .map_err(sqlite_err)?
        .execute(params![
            i64::from(dst_parent_entry.attr.nlink),
            now_ns,
            parent.0 as i64
        ])
        .map_err(sqlite_err)?;
        mutations.push(CacheMutation::UpdateInode(dst_parent_entry));
    } else {
        src_parent_entry.attr.mtime_ns = now_ns;
        src_parent_entry.attr.ctime_ns = now_ns;
        dst_parent_entry.attr.mtime_ns = now_ns;
        dst_parent_entry.attr.ctime_ns = now_ns;
        conn.prepare_cached(
            "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
        )
        .map_err(sqlite_err)?
        .execute(params![
            i64::from(src_parent_entry.attr.nlink),
            now_ns,
            parent.0 as i64
        ])
        .map_err(sqlite_err)?;
        conn.prepare_cached(
            "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
        )
        .map_err(sqlite_err)?
        .execute(params![
            i64::from(dst_parent_entry.attr.nlink),
            now_ns,
            new_parent.0 as i64
        ])
        .map_err(sqlite_err)?;
        mutations.push(CacheMutation::UpdateInode(src_parent_entry));
        mutations.push(CacheMutation::UpdateInode(dst_parent_entry));
    }

    conn.prepare_cached("UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![now_ns, src_inode.0 as i64])
        .map_err(sqlite_err)?;

    // Propagate exact Pin refcount delta (`new_parent_pin - src_inherited`), handling both
    // cross-directory and same-directory renames during active pending propagation.
    let move_delta = new_parent_pin - src_inherited;
    if move_delta != 0 {
        adjust_inode_pin_count(conn, src_inode, move_delta, &mut pin_sync)?;
        if src_kind == NodeKind::Directory {
            let inline = apply_subtree_pin_delta(conn, src_inode, move_delta, &mut pin_sync)?;
            if !inline {
                pending_pin_touched = true;
            }
        }
    }

    let new_dentry = CachedDentryEntry::new(src_inode, src_kind, new_name, &dst_folded);
    mutations.push(CacheMutation::InvalidateInode(src_inode));
    mutations.push(CacheMutation::UpdateDentry(
        parent,
        src_folded.into_owned(),
        None,
    ));
    mutations.push(CacheMutation::UpdateDentry(
        new_parent,
        dst_folded.into_owned(),
        Some(new_dentry),
    ));

    Ok(OpSuccess {
        outcome: WriteOutcome::DeletedInode(deleted_inode),
        mutations,
        dead_chunks,
        state_sync: None,
        pin_sync,
        pending_pin_touched,
    })
}

fn op_link(
    conn: &Connection,
    case_policy: CasePolicy,
    inode: InodeId,
    new_parent: InodeId,
    new_name: &str,
    now_ns: i64,
) -> ExecOpResult {
    let mut target = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    if target.attr.kind == NodeKind::Directory {
        return Err(VfsError::PermissionDenied);
    }
    if target.attr.nlink == 0 {
        return Err(VfsError::NotFound);
    }

    let mut parent_entry = require_dir(conn, new_parent)?;
    let parent_pin_count = query_pin_count(conn, new_parent)?;
    let folded = fold_filename_cow(new_name, case_policy);

    let exists: Option<i64> = conn
        .prepare_cached(
            "SELECT child_inode FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![new_parent.0 as i64, folded.as_ref()], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?;
    if exists.is_some() {
        return Err(VfsError::AlreadyExists);
    }

    let cookie = alloc_cookie(conn)?;
    conn.prepare_cached(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .map_err(sqlite_err)?
    .execute(params![
        cookie as i64,
        new_parent.0 as i64,
        new_name,
        folded.as_ref(),
        inode.0 as i64,
        target.attr.kind.as_db_i64(),
    ])
    .map_err(sqlite_err)?;

    target.attr.nlink += 1;
    target.attr.ctime_ns = now_ns;
    conn.prepare_cached("UPDATE inodes SET nlink = ?1, ctime_ns = ?2 WHERE inode = ?3")
        .map_err(sqlite_err)?
        .execute(params![
            i64::from(target.attr.nlink),
            now_ns,
            inode.0 as i64
        ])
        .map_err(sqlite_err)?;

    let mut pin_sync = ChunkPinSync::default();
    if parent_pin_count > 0 {
        adjust_inode_pin_count(conn, inode, parent_pin_count, &mut pin_sync)?;
    }

    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;
    conn.prepare_cached("UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![now_ns, new_parent.0 as i64])
        .map_err(sqlite_err)?;

    let dentry_entry = CachedDentryEntry::new(inode, target.attr.kind, new_name, &folded);
    let mutations = vec![
        CacheMutation::UpdateInode(target.clone()),
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(new_parent, folded.into_owned(), Some(dentry_entry)),
    ];
    Ok(OpSuccess {
        outcome: WriteOutcome::Attr(target),
        mutations,
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync,
        pending_pin_touched: false,
    })
}

fn op_symlink(
    conn: &Connection,
    case_policy: CasePolicy,
    parent: InodeId,
    name: &str,
    target: &[u8],
    owner: PrincipalId,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut parent_entry = require_dir(conn, parent)?;
    let folded = fold_filename_cow(name, case_policy);

    let exists: Option<i64> = conn
        .prepare_cached(
            "SELECT child_inode FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        )
        .map_err(sqlite_err)?
        .query_row(params![parent.0 as i64, folded.as_ref()], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?;
    if exists.is_some() {
        return Err(VfsError::AlreadyExists);
    }

    let (inode, cookie) = alloc_inode_and_cookie(conn)?;
    let parent_pin_count = query_pin_count(conn, parent)?;
    let size = target.len() as u64;
    conn.prepare_cached(
        "INSERT INTO inodes (
            inode, kind, mode, uid, gid, nlink, size,
            committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
            has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
            atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, 1, ?6,
            ?6, ?7, ?8, 1,
            0, 0, 0, 0, 0,
            ?7, ?7, ?7, ?7, 0, ?9, 1
        )",
    )
    .map_err(sqlite_err)?
    .execute(params![
        inode.0 as i64,
        NodeKind::Symlink.as_db_i64(),
        0o777i64,
        i64::from(owner.uid),
        i64::from(owner.gid),
        size as i64,
        now_ns,
        STORAGE_KIND_INLINE,
        parent_pin_count,
    ])
    .map_err(sqlite_err)?;

    conn.prepare_cached("INSERT INTO symlinks (inode, target) VALUES (?1, ?2)")
        .map_err(sqlite_err)?
        .execute(params![inode.0 as i64, target])
        .map_err(sqlite_err)?;

    conn.prepare_cached(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .map_err(sqlite_err)?
    .execute(params![
        cookie as i64,
        parent.0 as i64,
        name,
        folded.as_ref(),
        inode.0 as i64,
        NodeKind::Symlink.as_db_i64(),
    ])
    .map_err(sqlite_err)?;

    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;
    conn.prepare_cached("UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![now_ns, parent.0 as i64])
        .map_err(sqlite_err)?;

    let created = CachedInode::inline(
        FileAttr {
            inode,
            kind: NodeKind::Symlink,
            size,
            mode: 0o777,
            nlink: 1,
            owner,
            atime_ns: now_ns,
            mtime_ns: now_ns,
            ctime_ns: now_ns,
            crtime_ns: now_ns,
            flags: InodeFlags::NONE,
            generation: 1,
        },
        0,
    );

    let dentry_entry = CachedDentryEntry::new(inode, NodeKind::Symlink, name, &folded);
    let mutations = vec![
        CacheMutation::UpdateInode(created.clone()),
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded.into_owned(), Some(dentry_entry)),
        CacheMutation::UpdateSymlink(inode, Arc::from(target)),
    ];
    Ok((WriteOutcome::Attr(created), mutations))
}

fn op_setxattr(
    conn: &Connection,
    inode: InodeId,
    name: &str,
    value: &[u8],
    flags: XattrFlags,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    let exists: Option<i64> = conn
        .prepare_cached("SELECT 1 FROM xattrs WHERE inode = ?1 AND name = ?2")
        .map_err(sqlite_err)?
        .query_row(params![inode.0 as i64, name], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?;

    match (flags, exists.is_some()) {
        (XattrFlags::Create, true) => return Err(VfsError::AlreadyExists),
        (XattrFlags::Replace, false) => return Err(VfsError::NoData),
        _ => {}
    }

    conn.prepare_cached("INSERT OR REPLACE INTO xattrs (inode, name, value) VALUES (?1, ?2, ?3)")
        .map_err(sqlite_err)?
        .execute(params![inode.0 as i64, name, value])
        .map_err(sqlite_err)?;

    entry.attr.ctime_ns = now_ns;
    entry.has_xattrs = true;
    conn.prepare_cached("UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![now_ns, inode.0 as i64])
        .map_err(sqlite_err)?;

    Ok((
        WriteOutcome::Unit,
        vec![CacheMutation::UpdateInodeAttrOnly(entry)],
    ))
}

fn op_removexattr(
    conn: &Connection,
    inode: InodeId,
    name: &str,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    let changed = conn
        .prepare_cached("DELETE FROM xattrs WHERE inode = ?1 AND name = ?2")
        .map_err(sqlite_err)?
        .execute(params![inode.0 as i64, name])
        .map_err(sqlite_err)?;
    if changed == 0 {
        return Err(VfsError::NoData);
    }

    let still_has_xattrs: bool = conn
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM xattrs WHERE inode = ?1)")
        .map_err(sqlite_err)?
        .query_row([inode.0 as i64], |r| r.get(0))
        .map_err(sqlite_err)?;
    entry.has_xattrs = still_has_xattrs;
    entry.attr.ctime_ns = now_ns;
    conn.prepare_cached("UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2")
        .map_err(sqlite_err)?
        .execute(params![now_ns, inode.0 as i64])
        .map_err(sqlite_err)?;

    Ok((
        WriteOutcome::Unit,
        vec![CacheMutation::UpdateInodeAttrOnly(entry)],
    ))
}

fn op_sweep_if_unlinked(
    conn: &Connection,
    retain_if_open: &mut impl FnMut(InodeId) -> bool,
    inode: InodeId,
) -> ExecOpResult {
    if retain_if_open(inode) {
        return Ok(OpSuccess {
            outcome: WriteOutcome::Unit,
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    }
    let Some(entry) = query_inode_row(conn, inode)? else {
        return Ok(OpSuccess {
            outcome: WriteOutcome::Unit,
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    };
    if entry.attr.nlink == 0 {
        let mut pin_sync = ChunkPinSync::default();
        let (dead_chunks, pending_pin_touched) =
            delete_inode_completely(conn, inode, &mut pin_sync)?;
        return Ok(OpSuccess {
            outcome: WriteOutcome::Unit,
            mutations: vec![CacheMutation::DeleteInode(inode)],
            dead_chunks,
            state_sync: None,
            pin_sync,
            pending_pin_touched,
        });
    }
    Ok(OpSuccess {
        outcome: WriteOutcome::Unit,
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync: ChunkPinSync::default(),
        pending_pin_touched: false,
    })
}

fn op_sync_staged_attr(
    conn: &Connection,
    inode: InodeId,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    mark_uncommitted: bool,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    // DESIGN.md §5: fsync() updates inodes (size, mtime_ns, ctime_ns) WITHOUT mutating committed_*.
    if mark_uncommitted {
        conn.prepare_cached(
            "UPDATE inodes SET size = ?1, mtime_ns = ?2, ctime_ns = ?3, ever_committed = 0 WHERE inode = ?4",
        )
        .map_err(sqlite_err)?
        .execute(params![size as i64, mtime_ns, ctime_ns, inode.0 as i64])
        .map_err(sqlite_err)?;
    } else {
        conn.prepare_cached(
            "UPDATE inodes SET size = ?1, mtime_ns = ?2, ctime_ns = ?3 WHERE inode = ?4",
        )
        .map_err(sqlite_err)?
        .execute(params![size as i64, mtime_ns, ctime_ns, inode.0 as i64])
        .map_err(sqlite_err)?;
    }
    entry.attr.size = size;
    entry.attr.mtime_ns = mtime_ns;
    entry.attr.ctime_ns = ctime_ns;
    Ok((
        WriteOutcome::Attr(entry.clone()),
        vec![CacheMutation::UpdateInode(entry)],
    ))
}

#[allow(clippy::too_many_arguments)]
fn op_seal_chunks(
    conn: &Connection,
    inode: InodeId,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    now_ns: i64,
    extents: &[FileExtent],
    chunk_raw_lens: &[(ChunkId, u64)],
    mark_uncommitted: bool,
) -> ExecOpResult {
    struct SealInodeRow {
        nlink: i64,
        prev_pending_gen: i64,
        pin_count: i64,
        write_gen: i64,
        has_pending: i64,
        prev_pending_size: i64,
        ever_committed: i64,
    }

    let id = inode.0 as i64;
    let row: Option<SealInodeRow> = conn
        .prepare_cached(
            "SELECT nlink, pending_generation, pin_count, write_generation, has_pending, pending_size,
                    ever_committed
             FROM inodes WHERE inode = ?1",
        )
        .map_err(sqlite_err)?
        .query_row([id], |r| {
            Ok(SealInodeRow {
                nlink: r.get(0)?,
                prev_pending_gen: r.get(1)?,
                pin_count: r.get(2)?,
                write_gen: r.get(3)?,
                has_pending: r.get(4)?,
                prev_pending_size: r.get(5)?,
                ever_committed: r.get(6)?,
            })
        })
        .optional()
        .map_err(sqlite_err)?;

    let Some(SealInodeRow {
        nlink,
        prev_pending_gen,
        pin_count,
        write_gen,
        has_pending,
        prev_pending_size,
        ever_committed,
    }) = row
    else {
        return Ok(OpSuccess {
            outcome: WriteOutcome::SkippedUnlinked,
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    };
    // DESIGN.md §5: NEVER seal nlink == 0 open-unlinked inodes!
    if nlink == 0 {
        return Ok(OpSuccess {
            outcome: WriteOutcome::SkippedUnlinked,
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    }

    let is_pinned = pin_count > 0;
    let pin_delta: i64 = if is_pinned { 1 } else { 0 };
    let new_pending_gen = prev_pending_gen + 1;
    let new_write_gen = write_gen + 1;

    // Build lookup map for newly produced chunk raw lengths.
    let raw_len_map: HashMap<ChunkId, u64> = chunk_raw_lens.iter().copied().collect();

    // Aggregate per-chunk refcount deltas (preserving first-seen order and first-seen raw_len
    // fallback for deduplicated chunks within the same seal).
    struct ChunkUpsert {
        chunk_id: ChunkId,
        raw_len: i64,
        ref_delta: i64,
    }
    let mut upserts: Vec<ChunkUpsert> = Vec::with_capacity(extents.len());
    let mut upsert_idx: HashMap<ChunkId, usize> = HashMap::with_capacity(extents.len());
    for ext in extents {
        if let Some(chunk_id) = ext.chunk_id {
            if let Some(&idx) = upsert_idx.get(&chunk_id) {
                upserts[idx].ref_delta += 1;
            } else {
                let raw_len = raw_len_map.get(&chunk_id).copied().unwrap_or(ext.length) as i64;
                upsert_idx.insert(chunk_id, upserts.len());
                upserts.push(ChunkUpsert {
                    chunk_id,
                    raw_len,
                    ref_delta: 1,
                });
            }
        }
    }

    let will_truncate = has_pending != 0 && size < prev_pending_size.max(0) as u64;
    let mut pin_sync = ChunkPinSync::default();
    let mut dirty_ids = Vec::new();
    let mut clean_ids = Vec::new();

    // Increment/insert chunk refcounts for the new pending generation BEFORE reclaiming any
    // shrunk prior generations so shared chunks keep refcount >= 1. When not truncating, capture
    // final Clean/Dirty + Pinned state directly via `RETURNING` to avoid a second scan.
    if upserts.len() == 1 {
        let u = &upserts[0];
        let (is_dirty, chunk_is_pinned): (bool, bool) = conn
            .prepare_cached(
                "INSERT INTO chunks
                 (chunk_id, raw_len, refcount, pinned_refcount, pack_id, pack_offset, pack_enc_len, compression)
                 VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, 0)
                 ON CONFLICT(chunk_id) DO UPDATE SET
                     refcount = chunks.refcount + excluded.refcount,
                     pinned_refcount = chunks.pinned_refcount + excluded.pinned_refcount
                 RETURNING pack_id IS NULL, pinned_refcount > 0",
            )
            .map_err(sqlite_err)?
            .query_row(
                params![
                    u.chunk_id.as_bytes().as_slice(),
                    u.raw_len,
                    u.ref_delta,
                    u.ref_delta * pin_delta,
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sqlite_err)?;
        if !will_truncate {
            if is_dirty {
                dirty_ids.push(u.chunk_id);
            } else {
                clean_ids.push(u.chunk_id);
            }
            if chunk_is_pinned {
                pin_sync.mark_pinned(u.chunk_id);
            }
        }
    } else if upserts.len() > 1 {
        for batch in upserts.chunks((SQLITE_MAX_BATCH_PARAMS - 1) / 3) {
            let mut sql = String::with_capacity(280 + batch.len() * 34);
            sql.push_str(
                "INSERT INTO chunks \
                 (chunk_id, raw_len, refcount, pinned_refcount, pack_id, pack_offset, pack_enc_len, compression) \
                 VALUES ",
            );
            for i in 0..batch.len() {
                if i > 0 {
                    sql.push(',');
                }
                let b = 2 + i * 3;
                let _ = write!(
                    sql,
                    "(?{b},?{},?{},?{}*?1,NULL,NULL,NULL,0)",
                    b + 1,
                    b + 2,
                    b + 2
                );
            }
            sql.push_str(
                " ON CONFLICT(chunk_id) DO UPDATE SET \
                 refcount = chunks.refcount + excluded.refcount, \
                 pinned_refcount = chunks.pinned_refcount + excluded.pinned_refcount \
                 RETURNING chunk_id, pack_id IS NULL, pinned_refcount > 0",
            );

            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(1 + batch.len() * 3);
            bind_params.push(&pin_delta);
            let triples: Vec<(&[u8], i64, i64)> = batch
                .iter()
                .map(|u| (u.chunk_id.as_bytes().as_slice(), u.raw_len, u.ref_delta))
                .collect();
            for (blob, raw_len, ref_delta) in &triples {
                bind_params.push(blob);
                bind_params.push(raw_len);
                bind_params.push(ref_delta);
            }
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt.query(bind_params.as_slice()).map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                if !will_truncate
                    && let Some(cid) =
                        decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
                {
                    let is_dirty: bool = r.get(1).map_err(sqlite_err)?;
                    let chunk_is_pinned: bool = r.get(2).map_err(sqlite_err)?;
                    if is_dirty {
                        dirty_ids.push(cid);
                    } else {
                        clean_ids.push(cid);
                    }
                    if chunk_is_pinned {
                        pin_sync.mark_pinned(cid);
                    }
                }
            }
        }
    }

    // Insert the new pending generation in batches under SQLite's bind-parameter limit.
    if extents.len() == 1 {
        let ext = &extents[0];
        conn.prepare_cached(
            "INSERT INTO pending_file_extents
             (inode, pending_generation, logical_offset, length, chunk_id, chunk_offset)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .map_err(sqlite_err)?
        .execute(params![
            id,
            new_pending_gen,
            ext.logical_offset as i64,
            ext.length as i64,
            ext.chunk_id.as_ref().map(|c| c.as_bytes().as_slice()),
            i64::from(ext.chunk_offset),
        ])
        .map_err(sqlite_err)?;
    } else if extents.len() > 1 {
        for batch in extents.chunks((SQLITE_MAX_BATCH_PARAMS - 2) / 4) {
            let mut sql = String::with_capacity(120 + batch.len() * 24);
            sql.push_str(
                "INSERT INTO pending_file_extents \
                 (inode, pending_generation, logical_offset, length, chunk_id, chunk_offset) \
                 VALUES ",
            );
            let mut vals: Vec<(i64, i64, Option<&[u8]>, i64)> = Vec::with_capacity(batch.len());
            for (i, ext) in batch.iter().enumerate() {
                if i > 0 {
                    sql.push(',');
                }
                let b = 3 + i * 4;
                let _ = write!(sql, "(?1,?2,?{b},?{},?{},?{})", b + 1, b + 2, b + 3);
                vals.push((
                    ext.logical_offset as i64,
                    ext.length as i64,
                    ext.chunk_id.as_ref().map(|c| c.as_bytes().as_slice()),
                    i64::from(ext.chunk_offset),
                ));
            }
            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(2 + vals.len() * 4);
            bind_params.push(&id);
            bind_params.push(&new_pending_gen);
            for (off, len, cid, coff) in &vals {
                bind_params.push(off);
                bind_params.push(len);
                bind_params.push(cid);
                bind_params.push(coff);
            }
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(bind_params.as_slice())
                .map_err(sqlite_err)?;
        }
    }

    // When a pending file shrinks (truncate), immediately drop superseded prior pending
    // generations and reclaim any truncated-away Dirty Chunks. Pure appends (`size >= prev_pending_size`)
    // preserve prior `pending_generation` rows for anti-livelock promotion.
    let mut dead_chunks = Vec::new();
    if will_truncate {
        let mut superseded_refs = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT chunk_id
                     FROM pending_file_extents
                     WHERE inode = ?1 AND pending_generation <= ?2 AND chunk_id IS NOT NULL",
                )
                .map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params![id, prev_pending_gen])
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                if let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
                {
                    superseded_refs.push(cid);
                }
            }
        }
        conn.prepare_cached(
            "DELETE FROM pending_file_extents WHERE inode = ?1 AND pending_generation <= ?2",
        )
        .map_err(sqlite_err)?
        .execute(params![id, prev_pending_gen])
        .map_err(sqlite_err)?;
        dead_chunks = release_chunk_refs(conn, &superseded_refs, is_pinned, &mut pin_sync)?;

        // Re-read post-release Clean/Dirty + Pinned state in batches for `local_chunks` sync.
        for batch in upserts.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(96 + batch.len() * 2);
            sql.push_str(
                "SELECT chunk_id, pack_id IS NULL, pinned_refcount > 0 \
                 FROM chunks WHERE chunk_id IN (",
            );
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params_from_iter(
                    batch.iter().map(|u| u.chunk_id.as_bytes().as_slice()),
                ))
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                if let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
                {
                    let is_dirty: bool = r.get(1).map_err(sqlite_err)?;
                    let chunk_is_pinned: bool = r.get(2).map_err(sqlite_err)?;
                    if is_dirty {
                        dirty_ids.push(cid);
                    } else {
                        clean_ids.push(cid);
                    }
                    if chunk_is_pinned {
                        pin_sync.mark_pinned(cid);
                    }
                }
            }
        }
    }

    let new_ever_committed: i64 = if mark_uncommitted { 0 } else { ever_committed };

    // Update inode pending metadata; leave committed_*, file_extents, inline_payloads UNTOUCHED.
    conn.prepare_cached(
        "UPDATE inodes
         SET size = ?1, mtime_ns = ?2, ctime_ns = ?3,
             has_pending = 1, pending_size = ?1, pending_mtime_ns = ?2,
             pending_generation = ?4, write_generation = ?5, ever_committed = ?6
         WHERE inode = ?7",
    )
    .map_err(sqlite_err)?
    .execute(params![
        size as i64,
        mtime_ns,
        ctime_ns,
        new_pending_gen,
        new_write_gen,
        new_ever_committed,
        id,
    ])
    .map_err(sqlite_err)?;

    let updated = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;
    Ok(OpSuccess {
        outcome: WriteOutcome::Attr(updated.clone()),
        mutations: vec![CacheMutation::UpdateInode(updated)],
        dead_chunks,
        state_sync: Some(ChunkStateSync {
            dirty: dirty_ids,
            clean: clean_ids,
            now_ns,
        }),
        pin_sync,
        pending_pin_touched: false,
    })
}

fn op_seal_inline(
    conn: &Connection,
    inode: InodeId,
    data: &[u8],
    mtime_ns: i64,
    ctime_ns: i64,
) -> ExecOpResult {
    if data.len() > INLINE_MAX_BYTES {
        return Err(VfsError::FileTooLarge);
    }
    let id = inode.0 as i64;
    let row: Option<(i64, i64, i64)> = conn
        .prepare_cached("SELECT nlink, pin_count, write_generation FROM inodes WHERE inode = ?1")
        .map_err(sqlite_err)?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()
        .map_err(sqlite_err)?;

    let Some((nlink, pin_count, write_gen)) = row else {
        return Ok(OpSuccess {
            outcome: WriteOutcome::SkippedUnlinked,
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    };
    if nlink == 0 {
        return Ok(OpSuccess {
            outcome: WriteOutcome::SkippedUnlinked,
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    }

    let old_refs = collect_inode_chunk_refs(conn, inode, true, true)?;
    conn.prepare_cached("DELETE FROM pending_file_extents WHERE inode = ?1")
        .map_err(sqlite_err)?
        .execute([id])
        .map_err(sqlite_err)?;
    conn.prepare_cached("DELETE FROM file_extents WHERE inode = ?1")
        .map_err(sqlite_err)?
        .execute([id])
        .map_err(sqlite_err)?;
    let mut pin_sync = ChunkPinSync::default();
    let dead_chunks = release_chunk_refs(conn, &old_refs, pin_count > 0, &mut pin_sync)?;

    conn.prepare_cached("INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)")
        .map_err(sqlite_err)?
        .execute(params![id, data])
        .map_err(sqlite_err)?;

    let new_size = data.len() as i64;
    let new_write_gen = write_gen + 1;
    conn.prepare_cached(
        "UPDATE inodes
         SET size = ?1, committed_size = ?1, committed_mtime_ns = ?2,
             committed_storage_kind = ?3, ever_committed = 1,
             has_pending = 0, pending_size = 0, pending_mtime_ns = 0,
             write_generation = ?4, mtime_ns = ?2, ctime_ns = ?5
         WHERE inode = ?6",
    )
    .map_err(sqlite_err)?
    .execute(params![
        new_size,
        mtime_ns,
        STORAGE_KIND_INLINE,
        new_write_gen,
        ctime_ns,
        id,
    ])
    .map_err(sqlite_err)?;

    let updated = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    Ok(OpSuccess {
        outcome: WriteOutcome::Attr(updated.clone()),
        mutations: vec![CacheMutation::UpdateInode(updated)],
        dead_chunks,
        state_sync: None,
        pin_sync,
        pending_pin_touched: false,
    })
}

fn op_commit_pack(conn: &Connection, req: CommitPackRequest) -> ExecOpResult {
    let pack_id_blob = req.pack_id.as_bytes().as_slice();
    let mut initial_live_chunks: u64 = 0;
    let mut initial_live_raw_bytes: u64 = 0;
    let mut packed_chunk_ids: Vec<ChunkId> = Vec::with_capacity(req.entries.len());

    // 1. Update only still-live dirty chunks (reconciling chunks unlinked/truncated during upload).
    if req.entries.len() == 1 {
        let entry = &req.entries[0];
        let changed = conn
            .prepare_cached(
                "UPDATE chunks
                 SET pack_id = ?1, pack_offset = ?2, pack_enc_len = ?3, compression = ?4
                 WHERE chunk_id = ?5 AND pack_id IS NULL",
            )
            .map_err(sqlite_err)?
            .execute(params![
                pack_id_blob,
                entry.pack_offset as i64,
                i64::from(entry.pack_enc_len),
                i64::from(entry.compression),
                entry.chunk_id.as_bytes().as_slice(),
            ])
            .map_err(sqlite_err)?;
        if changed > 0 {
            initial_live_chunks += 1;
            initial_live_raw_bytes =
                initial_live_raw_bytes.saturating_add(u64::from(entry.raw_len));
            packed_chunk_ids.push(entry.chunk_id);
        }
    } else if req.entries.len() > 1 {
        // Deduplicate entries by `chunk_id` (first wins, matching sequential `pack_id IS NULL`).
        let mut unique_entries: Vec<&PackChunkEntry> = Vec::with_capacity(req.entries.len());
        let mut raw_len_by_cid: HashMap<ChunkId, u64> = HashMap::with_capacity(req.entries.len());
        for entry in &req.entries {
            if raw_len_by_cid
                .insert(entry.chunk_id, u64::from(entry.raw_len))
                .is_none()
            {
                unique_entries.push(entry);
            }
        }

        for batch in unique_entries.chunks((SQLITE_MAX_BATCH_PARAMS - 1) / 4) {
            let mut sql = String::with_capacity(220 + batch.len() * 20);
            sql.push_str("WITH v(cid, poff, plen, comp) AS (VALUES ");
            for i in 0..batch.len() {
                if i > 0 {
                    sql.push(',');
                }
                let b = 2 + i * 4;
                let _ = write!(sql, "(?{b},?{},?{},?{})", b + 1, b + 2, b + 3);
            }
            sql.push_str(
                ") UPDATE chunks \
                 SET pack_id = ?1, \
                     pack_offset = v.poff, \
                     pack_enc_len = v.plen, \
                     compression = v.comp \
                 FROM v \
                 WHERE chunks.chunk_id = v.cid AND chunks.pack_id IS NULL \
                 RETURNING chunks.chunk_id",
            );

            let mut vals: Vec<(&[u8], i64, i64, i64)> = Vec::with_capacity(batch.len());
            for entry in batch {
                vals.push((
                    entry.chunk_id.as_bytes().as_slice(),
                    entry.pack_offset as i64,
                    i64::from(entry.pack_enc_len),
                    i64::from(entry.compression),
                ));
            }
            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(1 + vals.len() * 4);
            bind_params.push(&pack_id_blob);
            for (cid, poff, plen, comp) in &vals {
                bind_params.push(cid);
                bind_params.push(poff);
                bind_params.push(plen);
                bind_params.push(comp);
            }
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt.query(bind_params.as_slice()).map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                if let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
                {
                    initial_live_chunks += 1;
                    if let Some(&raw_len) = raw_len_by_cid.get(&cid) {
                        initial_live_raw_bytes = initial_live_raw_bytes.saturating_add(raw_len);
                    }
                    packed_chunk_ids.push(cid);
                }
            }
        }
    }

    // 2. Insert `packs` row (state = 0 Active) before pending promotion so any chunks superseded
    //    during promotion accurately decrement this pack's `live_raw_bytes` / `live_chunks`.
    conn.prepare_cached(
        "INSERT INTO packs (
            pack_id, created_epoch, total_bytes, payload_raw_bytes,
            live_raw_bytes, live_chunks, state, created_at_ns,
            cutover_commit_ns, grace_until_ns
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, NULL, NULL)",
    )
    .map_err(sqlite_err)?
    .execute(params![
        pack_id_blob,
        req.created_epoch as i64,
        req.total_bytes as i64,
        req.payload_raw_bytes as i64,
        initial_live_raw_bytes as i64,
        initial_live_chunks as i64,
        req.created_at_ns,
    ])
    .map_err(sqlite_err)?;

    // 3. Per-`pending_generation` promotion (anti-livelock), scoped via `idx_pending_extents_chunk`.
    let mut pin_sync = ChunkPinSync::default();
    let (promoted_inodes, mutations, mut dead_chunks) =
        promote_ready_pending_inodes(conn, Some(&packed_chunk_ids), &mut pin_sync)?;

    // 4. Filter `packed_chunk_ids` down to those STILL live and packed (excluding any chunks
    //    superseded and deleted during promotion in step 3) for synchronous `local_chunks` Clean
    //    sync, and forward superseded chunks to `dead_chunks` so `LocalCache` unlinks them.
    let still_live_packed = if packed_chunk_ids.is_empty() || promoted_inodes.is_empty() {
        packed_chunk_ids
    } else if packed_chunk_ids.len() == 1 {
        let cid = packed_chunk_ids[0];
        let exists: Option<i64> = conn
            .prepare_cached("SELECT 1 FROM chunks WHERE chunk_id = ?1 AND pack_id IS NOT NULL")
            .map_err(sqlite_err)?
            .query_row([cid.as_bytes().as_slice()], |r| r.get(0))
            .optional()
            .map_err(sqlite_err)?;
        if exists.is_some() {
            packed_chunk_ids
        } else {
            dead_chunks.push(cid);
            Vec::new()
        }
    } else {
        let mut live_set: HashSet<ChunkId> = HashSet::with_capacity(packed_chunk_ids.len());
        for batch in packed_chunk_ids.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(80 + batch.len() * 2);
            sql.push_str("SELECT chunk_id FROM chunks WHERE pack_id IS NOT NULL AND chunk_id IN (");
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params_from_iter(
                    batch.iter().map(|c| c.as_bytes().as_slice()),
                ))
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                if let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
                {
                    live_set.insert(cid);
                }
            }
        }
        let mut live = Vec::with_capacity(live_set.len());
        for cid in packed_chunk_ids {
            if live_set.contains(&cid) {
                live.push(cid);
            } else {
                dead_chunks.push(cid);
            }
        }
        live
    };

    let (final_live_chunks, final_live_raw_bytes): (i64, i64) = conn
        .prepare_cached("SELECT live_chunks, live_raw_bytes FROM packs WHERE pack_id = ?1")
        .map_err(sqlite_err)?
        .query_row([pack_id_blob], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(sqlite_err)?;

    Ok(OpSuccess {
        outcome: WriteOutcome::PackCommitted(CommitPackOutcome {
            pack_id: req.pack_id,
            live_chunks: final_live_chunks.max(0) as u64,
            live_raw_bytes: final_live_raw_bytes.max(0) as u64,
            packed_chunk_ids: still_live_packed.clone(),
            promoted_inodes,
        }),
        mutations,
        dead_chunks,
        state_sync: Some(ChunkStateSync {
            dirty: Vec::new(),
            clean: still_live_packed,
            now_ns: req.created_at_ns,
        }),
        pin_sync,
        pending_pin_touched: false,
    })
}

fn parse_pack_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PackRow> {
    let blob: Vec<u8> = r.get(0)?;
    let arr: [u8; 16] = blob.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "pack_id".into(), rusqlite::types::Type::Blob)
    })?;
    Ok(PackRow {
        pack_id: PackId::from_bytes(arr),
        created_epoch: r.get::<_, i64>(1)?.max(0) as u64,
        total_bytes: r.get::<_, i64>(2)?.max(0) as u64,
        payload_raw_bytes: r.get::<_, i64>(3)?.max(0) as u64,
        live_raw_bytes: r.get::<_, i64>(4)?.max(0) as u64,
        live_chunks: r.get::<_, i64>(5)?.max(0) as u64,
        state: r.get(6)?,
        created_at_ns: r.get(7)?,
        cutover_commit_ns: r.get(8)?,
        grace_until_ns: r.get(9)?,
    })
}

fn op_mark_packs_compacting(conn: &Connection, pack_ids: &[PackId]) -> ExecOpResult {
    let mut updated = 0usize;
    let mut stmt = conn
        .prepare_cached("UPDATE packs SET state = ?1 WHERE pack_id = ?2 AND state = ?3")
        .map_err(sqlite_err)?;
    for &pid in pack_ids {
        updated += stmt
            .execute(params![
                PACK_STATE_COMPACTING,
                pid.as_bytes().as_slice(),
                PACK_STATE_ACTIVE,
            ])
            .map_err(sqlite_err)?;
    }
    Ok(OpSuccess {
        outcome: WriteOutcome::Count(updated),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync: ChunkPinSync::default(),
        pending_pin_touched: false,
    })
}

fn op_reset_compacting_packs(conn: &Connection, pack_ids: Option<&[PackId]>) -> ExecOpResult {
    let updated = match pack_ids {
        None => conn
            .execute(
                "UPDATE packs SET state = ?1 WHERE state = ?2 AND cutover_commit_ns IS NULL",
                params![PACK_STATE_ACTIVE, PACK_STATE_COMPACTING],
            )
            .map_err(sqlite_err)?,
        Some(ids) => {
            let mut count = 0usize;
            let mut stmt = conn
                .prepare_cached(
                    "UPDATE packs
                     SET state = ?1
                     WHERE pack_id = ?2 AND state = ?3 AND cutover_commit_ns IS NULL",
                )
                .map_err(sqlite_err)?;
            for &pid in ids {
                count += stmt
                    .execute(params![
                        PACK_STATE_ACTIVE,
                        pid.as_bytes().as_slice(),
                        PACK_STATE_COMPACTING,
                    ])
                    .map_err(sqlite_err)?;
            }
            count
        }
    };
    Ok(OpSuccess {
        outcome: WriteOutcome::Count(updated),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync: ChunkPinSync::default(),
        pending_pin_touched: false,
    })
}

fn op_cutover_gc_pack(
    conn: &Connection,
    req: GcCutoverRequest,
    cutover_commit_ns: i64,
) -> ExecOpResult {
    let old_set: HashSet<PackId> = req.old_pack_ids.iter().copied().collect();
    let mut migrated_chunks: u64 = 0;
    let mut migrated_raw_bytes: u64 = 0;
    let mut new_pack_id: Option<PackId> = None;

    if let Some(ref np) = req.new_pack {
        let new_pid_blob = np.pack_id.as_bytes().as_slice();
        let mut lookup_stmt = conn
            .prepare_cached("SELECT pack_id, refcount FROM chunks WHERE chunk_id = ?1")
            .map_err(sqlite_err)?;
        let mut update_stmt = conn
            .prepare_cached(
                "UPDATE chunks
                 SET pack_id = ?1, pack_offset = ?2, pack_enc_len = ?3, compression = ?4
                 WHERE chunk_id = ?5 AND pack_id = ?6 AND refcount > 0",
            )
            .map_err(sqlite_err)?;

        for entry in &np.entries {
            let existing: Option<(Option<Vec<u8>>, i64)> = lookup_stmt
                .query_row([entry.chunk_id.as_bytes().as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()
                .map_err(sqlite_err)?;

            let Some((Some(cur_pack_blob), refcount)) = existing else {
                continue;
            };
            if refcount <= 0 {
                continue;
            }
            let Ok(cur_pack_arr): Result<[u8; 16], _> = cur_pack_blob.as_slice().try_into() else {
                continue;
            };
            let cur_pack_id = PackId::from_bytes(cur_pack_arr);
            if !old_set.contains(&cur_pack_id) {
                continue;
            }

            let changed = update_stmt
                .execute(params![
                    new_pid_blob,
                    entry.pack_offset as i64,
                    i64::from(entry.pack_enc_len),
                    i64::from(entry.compression),
                    entry.chunk_id.as_bytes().as_slice(),
                    cur_pack_id.as_bytes().as_slice(),
                ])
                .map_err(sqlite_err)?;
            if changed > 0 {
                migrated_chunks += 1;
                migrated_raw_bytes = migrated_raw_bytes.saturating_add(u64::from(entry.raw_len));
            }
        }

        // Always record `P_new` in `packs` (with exact migrated counts; if all chunks were
        // concurrently unlinked during Step 2, `P_new` starts with `live_chunks = 0` and will be
        // cleanly drained on the next pass rather than becoming an orphan).
        conn.execute(
            "INSERT INTO packs (
                pack_id, created_epoch, total_bytes, payload_raw_bytes,
                live_raw_bytes, live_chunks, state, created_at_ns,
                cutover_commit_ns, grace_until_ns
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL)",
            params![
                new_pid_blob,
                np.created_epoch as i64,
                np.total_bytes as i64,
                np.payload_raw_bytes as i64,
                migrated_raw_bytes as i64,
                migrated_chunks as i64,
                PACK_STATE_ACTIVE,
                cutover_commit_ns,
            ],
        )
        .map_err(sqlite_err)?;
        new_pack_id = Some(np.pack_id);
    }

    let mut draining_pack_ids = Vec::with_capacity(req.old_pack_ids.len());
    let mut deferred_pack_ids = Vec::new();
    let mut count_stmt = conn
        .prepare_cached("SELECT COUNT(*) FROM chunks WHERE pack_id = ?1")
        .map_err(sqlite_err)?;
    let mut live_stats_stmt = conn
        .prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(raw_len), 0)
             FROM chunks
             WHERE pack_id = ?1 AND refcount > 0",
        )
        .map_err(sqlite_err)?;
    let mut drain_stmt = conn
        .prepare_cached(
            "UPDATE packs
             SET live_chunks = 0,
                 live_raw_bytes = 0,
                 state = ?1,
                 cutover_commit_ns = ?2,
                 grace_until_ns = NULL
             WHERE pack_id = ?3 AND state IN (?4, ?5)",
        )
        .map_err(sqlite_err)?;
    let mut restore_stmt = conn
        .prepare_cached(
            "UPDATE packs
             SET state = ?1,
                 live_chunks = ?2,
                 live_raw_bytes = ?3
             WHERE pack_id = ?4
               AND state IN (?5, ?6)
               AND cutover_commit_ns IS NULL",
        )
        .map_err(sqlite_err)?;

    for &old_id in &req.old_pack_ids {
        let remaining: i64 = count_stmt
            .query_row([old_id.as_bytes().as_slice()], |r| r.get(0))
            .map_err(sqlite_err)?;
        if remaining == 0 {
            let changed = drain_stmt
                .execute(params![
                    PACK_STATE_DRAINING_GRACE,
                    cutover_commit_ns,
                    old_id.as_bytes().as_slice(),
                    PACK_STATE_ACTIVE,
                    PACK_STATE_COMPACTING,
                ])
                .map_err(sqlite_err)?;
            if changed > 0 {
                draining_pack_ids.push(old_id);
            }
        } else {
            let (live_chunks, live_raw_bytes): (i64, i64) = live_stats_stmt
                .query_row([old_id.as_bytes().as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .map_err(sqlite_err)?;
            let _ = restore_stmt
                .execute(params![
                    PACK_STATE_ACTIVE,
                    live_chunks,
                    live_raw_bytes,
                    old_id.as_bytes().as_slice(),
                    PACK_STATE_ACTIVE,
                    PACK_STATE_COMPACTING,
                ])
                .map_err(sqlite_err)?;
            deferred_pack_ids.push(old_id);
        }
    }

    Ok(OpSuccess {
        outcome: WriteOutcome::GcCutover(GcCutoverOutcome {
            new_pack_id,
            migrated_chunks,
            migrated_raw_bytes,
            draining_pack_ids,
            deferred_pack_ids,
        }),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync: ChunkPinSync::default(),
        pending_pin_touched: false,
    })
}

fn op_stamp_packs_grace(
    conn: &Connection,
    pack_ids: &[PackId],
    grace_until_ns: i64,
) -> ExecOpResult {
    let mut updated = 0usize;
    let mut stmt = conn
        .prepare_cached(
            "UPDATE packs
             SET grace_until_ns = ?1
             WHERE pack_id = ?2
               AND state = ?3
               AND cutover_commit_ns IS NOT NULL
               AND grace_until_ns IS NULL",
        )
        .map_err(sqlite_err)?;
    for &pid in pack_ids {
        updated += stmt
            .execute(params![
                grace_until_ns,
                pid.as_bytes().as_slice(),
                PACK_STATE_DRAINING_GRACE,
            ])
            .map_err(sqlite_err)?;
    }
    Ok(OpSuccess {
        outcome: WriteOutcome::Count(updated),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync: ChunkPinSync::default(),
        pending_pin_touched: false,
    })
}

fn op_delete_drained_packs(conn: &Connection, pack_ids: &[PackId]) -> ExecOpResult {
    let mut deleted = 0usize;
    let mut stmt = conn
        .prepare_cached(
            "DELETE FROM packs
             WHERE pack_id = ?1
               AND state = ?2
               AND grace_until_ns IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM chunks c WHERE c.pack_id = packs.pack_id)",
        )
        .map_err(sqlite_err)?;
    for &pid in pack_ids {
        deleted += stmt
            .execute(params![
                pid.as_bytes().as_slice(),
                PACK_STATE_DRAINING_GRACE,
            ])
            .map_err(sqlite_err)?;
    }
    Ok(OpSuccess {
        outcome: WriteOutcome::Count(deleted),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync: ChunkPinSync::default(),
        pending_pin_touched: false,
    })
}

fn op_pin_inode(
    conn: &Connection,
    inode: InodeId,
    original_path: &str,
    now_ns: i64,
) -> ExecOpResult {
    let entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    if entry.attr.nlink == 0 {
        return Err(VfsError::NotFound);
    }

    let already_pinned: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM pins WHERE inode = ?1",
            [inode.0 as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    if already_pinned.is_some() {
        return Ok(OpSuccess {
            outcome: WriteOutcome::PinOp(PinOpOutcome {
                inode,
                changed: false,
                propagated_inline: true,
                pending_propagation: false,
                newly_pinned_chunks: Vec::new(),
                newly_unpinned_chunks: Vec::new(),
            }),
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    }

    conn.execute(
        "INSERT INTO pins (inode, created_at_ns, original_path) VALUES (?1, ?2, ?3)",
        params![inode.0 as i64, now_ns, original_path],
    )
    .map_err(sqlite_err)?;

    let mut pin_sync = ChunkPinSync::default();
    let mut pending_pin_touched = false;
    adjust_inode_pin_count(conn, inode, 1, &mut pin_sync)?;

    let propagated_inline = if entry.attr.kind == NodeKind::Directory {
        let inline = apply_subtree_pin_delta(conn, inode, 1, &mut pin_sync)?;
        if !inline {
            pending_pin_touched = true;
        }
        inline
    } else {
        true
    };

    let (newly_pinned_chunks, newly_unpinned_chunks) = pin_sync.to_vecs();
    let outcome = PinOpOutcome {
        inode,
        changed: true,
        propagated_inline,
        pending_propagation: !propagated_inline,
        newly_pinned_chunks,
        newly_unpinned_chunks,
    };

    Ok(OpSuccess {
        outcome: WriteOutcome::PinOp(outcome),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync,
        pending_pin_touched,
    })
}

fn op_unpin_inode(conn: &Connection, inode: InodeId) -> ExecOpResult {
    let entry = query_inode_row(conn, inode)?.ok_or(VfsError::NotFound)?;
    let deleted = conn
        .execute("DELETE FROM pins WHERE inode = ?1", [inode.0 as i64])
        .map_err(sqlite_err)?;

    if deleted == 0 {
        return Ok(OpSuccess {
            outcome: WriteOutcome::PinOp(PinOpOutcome {
                inode,
                changed: false,
                propagated_inline: true,
                pending_propagation: false,
                newly_pinned_chunks: Vec::new(),
                newly_unpinned_chunks: Vec::new(),
            }),
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: false,
        });
    }

    let mut pin_sync = ChunkPinSync::default();
    let mut pending_pin_touched = false;
    adjust_inode_pin_count(conn, inode, -1, &mut pin_sync)?;

    let propagated_inline = if entry.attr.kind == NodeKind::Directory {
        let inline = apply_subtree_pin_delta(conn, inode, -1, &mut pin_sync)?;
        if !inline {
            pending_pin_touched = true;
        }
        inline
    } else {
        true
    };

    let (newly_pinned_chunks, newly_unpinned_chunks) = pin_sync.to_vecs();
    let outcome = PinOpOutcome {
        inode,
        changed: true,
        propagated_inline,
        pending_propagation: !propagated_inline,
        newly_pinned_chunks,
        newly_unpinned_chunks,
    };

    Ok(OpSuccess {
        outcome: WriteOutcome::PinOp(outcome),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync,
        pending_pin_touched,
    })
}

fn op_drain_pin_propagation_batch(conn: &Connection, max_inodes: usize) -> ExecOpResult {
    let next_row: Option<(i64, i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT id, root_inode, delta, last_cookie, max_cookie
             FROM pending_pin_propagations
             ORDER BY id ASC
             LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((prop_id, root_inode_raw, delta, last_cookie, max_cookie)) = next_row else {
        return Ok(OpSuccess {
            outcome: WriteOutcome::PinPropagationBatch(PinPropagationBatchOutcome::default()),
            mutations: Vec::new(),
            dead_chunks: Vec::new(),
            state_sync: None,
            pin_sync: ChunkPinSync::default(),
            pending_pin_touched: true,
        });
    };

    let fetch_limit = (max_inodes.max(1) as i64).saturating_add(1);
    let mut edges: Vec<(i64, InodeId, NodeKind)> = Vec::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT cookie, child_inode, child_kind
                 FROM dentries
                 WHERE parent_inode = ?1 AND cookie > ?2 AND cookie <= ?3
                 ORDER BY cookie ASC
                 LIMIT ?4",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt
            .query(params![
                root_inode_raw,
                last_cookie,
                max_cookie,
                fetch_limit
            ])
            .map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            let cookie = r.get::<_, i64>(0).map_err(sqlite_err)?;
            let child_inode = InodeId(r.get::<_, i64>(1).map_err(sqlite_err)? as u64);
            let child_kind = NodeKind::try_from_db_i64(r.get::<_, i64>(2).map_err(sqlite_err)?)?;
            edges.push((cookie, child_inode, child_kind));
        }
    }

    let has_more_in_dir = edges.len() > max_inodes;
    if has_more_in_dir {
        edges.truncate(max_inodes);
    }

    let mut child_deltas: HashMap<InodeId, i64> = HashMap::new();
    let mut child_dirs: Vec<InodeId> = Vec::new();
    let mut new_last_cookie = last_cookie;
    for (cookie, child_inode, child_kind) in edges {
        new_last_cookie = cookie;
        *child_deltas.entry(child_inode).or_insert(0) += delta;
        if child_kind == NodeKind::Directory {
            child_dirs.push(child_inode);
        }
    }

    let inodes_updated = child_deltas.len();
    let mut pin_sync = ChunkPinSync::default();
    for (child_inode, total_delta) in child_deltas {
        adjust_inode_pin_count(conn, child_inode, total_delta, &mut pin_sync)?;
    }

    if !child_dirs.is_empty() {
        let mut ins = conn
            .prepare_cached(
                "INSERT INTO pending_pin_propagations (root_inode, delta, last_cookie, max_cookie)
                 VALUES (?1, ?2, 0, ?3)",
            )
            .map_err(sqlite_err)?;
        for dir_inode in child_dirs {
            let dir_max_cookie = query_dir_max_cookie(conn, dir_inode)?;
            if dir_max_cookie > 0 {
                ins.execute(params![dir_inode.0 as i64, delta, dir_max_cookie as i64])
                    .map_err(sqlite_err)?;
            }
        }
    }

    let row_completed = !has_more_in_dir;
    if row_completed {
        conn.execute(
            "DELETE FROM pending_pin_propagations WHERE id = ?1",
            [prop_id],
        )
        .map_err(sqlite_err)?;
    } else {
        conn.execute(
            "UPDATE pending_pin_propagations SET last_cookie = ?1 WHERE id = ?2",
            params![new_last_cookie, prop_id],
        )
        .map_err(sqlite_err)?;
    }

    let (has_more_pending, has_positive_pending) = query_pending_pin_state(conn);
    let (newly_pinned_chunks, newly_unpinned_chunks) = pin_sync.to_vecs();
    let outcome = PinPropagationBatchOutcome {
        inodes_updated,
        row_completed,
        has_more_pending,
        has_positive_pending,
        newly_pinned_chunks,
        newly_unpinned_chunks,
    };

    Ok(OpSuccess {
        outcome: WriteOutcome::PinPropagationBatch(outcome),
        mutations: Vec::new(),
        dead_chunks: Vec::new(),
        state_sync: None,
        pin_sync,
        pending_pin_touched: true,
    })
}

type PromoteResult = Result<(Vec<InodeId>, Vec<CacheMutation>, Vec<ChunkId>), VfsError>;

fn promote_ready_pending_inodes(
    conn: &Connection,
    candidate_chunks: Option<&[ChunkId]>,
    pin_sync: &mut ChunkPinSync,
) -> PromoteResult {
    // 1. Collect candidate inodes using `idx_pending_extents_chunk` when called from
    //    `op_commit_pack`, or `pending_file_extents` directly on `PromoteReadyPending`.
    let mut candidate_inode_ids: Vec<i64> = Vec::new();
    let mut seen_inodes: HashSet<i64> = HashSet::new();
    match candidate_chunks {
        Some([]) => return Ok((Vec::new(), Vec::new(), Vec::new())),
        Some([only_cid]) => {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT DISTINCT inode FROM pending_file_extents WHERE chunk_id = ?1",
                )
                .map_err(sqlite_err)?;
            let mut rows = stmt
                .query([only_cid.as_bytes().as_slice()])
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                let id: i64 = r.get(0).map_err(sqlite_err)?;
                if seen_inodes.insert(id) {
                    candidate_inode_ids.push(id);
                }
            }
        }
        Some(chunks) => {
            for batch in chunks.chunks(SQLITE_MAX_BATCH_PARAMS) {
                let mut sql = String::with_capacity(72 + batch.len() * 2);
                sql.push_str("SELECT DISTINCT inode FROM pending_file_extents WHERE chunk_id IN (");
                push_placeholders(&mut sql, batch.len());
                sql.push(')');
                let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
                let mut rows = stmt
                    .query(params_from_iter(
                        batch.iter().map(|c| c.as_bytes().as_slice()),
                    ))
                    .map_err(sqlite_err)?;
                while let Some(r) = rows.next().map_err(sqlite_err)? {
                    let id: i64 = r.get(0).map_err(sqlite_err)?;
                    if seen_inodes.insert(id) {
                        candidate_inode_ids.push(id);
                    }
                }
            }
        }
        None => {
            let mut stmt = conn
                .prepare_cached("SELECT DISTINCT inode FROM pending_file_extents")
                .map_err(sqlite_err)?;
            let mut rows = stmt.query([]).map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                let id: i64 = r.get(0).map_err(sqlite_err)?;
                if seen_inodes.insert(id) {
                    candidate_inode_ids.push(id);
                }
            }
        }
    }

    if candidate_inode_ids.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }

    // 2. Load pending metadata for candidate inodes in batches.
    struct PendingInodeMeta {
        inode: InodeId,
        latest_pending_gen: i64,
        pending_size: i64,
        pending_mtime_ns: i64,
        pin_count: i64,
    }
    let mut pending_inodes: Vec<PendingInodeMeta> = Vec::with_capacity(candidate_inode_ids.len());
    if candidate_inode_ids.len() == 1 {
        let id = candidate_inode_ids[0];
        if let Some((latest_pending_gen, pending_size, pending_mtime_ns, pin_count)) = conn
            .prepare_cached(
                "SELECT pending_generation, pending_size, pending_mtime_ns, pin_count
                 FROM inodes
                 WHERE inode = ?1 AND has_pending = 1",
            )
            .map_err(sqlite_err)?
            .query_row([id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .optional()
            .map_err(sqlite_err)?
        {
            pending_inodes.push(PendingInodeMeta {
                inode: InodeId(id as u64),
                latest_pending_gen,
                pending_size,
                pending_mtime_ns,
                pin_count,
            });
        }
    } else {
        for batch in candidate_inode_ids.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(128 + batch.len() * 2);
            sql.push_str(
                "SELECT inode, pending_generation, pending_size, pending_mtime_ns, pin_count \
                 FROM inodes WHERE has_pending = 1 AND inode IN (",
            );
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params_from_iter(batch.iter().copied()))
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                pending_inodes.push(PendingInodeMeta {
                    inode: InodeId(r.get::<_, i64>(0).map_err(sqlite_err)? as u64),
                    latest_pending_gen: r.get(1).map_err(sqlite_err)?,
                    pending_size: r.get(2).map_err(sqlite_err)?,
                    pending_mtime_ns: r.get(3).map_err(sqlite_err)?,
                    pin_count: r.get(4).map_err(sqlite_err)?,
                });
            }
        }
    }

    if pending_inodes.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }

    // 3. Find the highest fully-packed `pending_generation` (plus extent count and max end offset)
    //    per pending inode in batches, avoiding per-generation `EXISTS` round-trips.
    let mut best_gen: HashMap<InodeId, (i64, i64, i64)> =
        HashMap::with_capacity(pending_inodes.len());
    if pending_inodes.len() == 1 {
        let mut stmt = conn
            .prepare_cached(
                "SELECT p.inode, p.pending_generation, COUNT(*), COALESCE(MAX(p.logical_offset + p.length), 0)
                 FROM pending_file_extents p
                 LEFT JOIN chunks c ON c.chunk_id = p.chunk_id
                 WHERE p.inode = ?1
                 GROUP BY p.inode, p.pending_generation
                 HAVING SUM(CASE WHEN p.chunk_id IS NOT NULL AND (c.chunk_id IS NULL OR c.pack_id IS NULL) THEN 1 ELSE 0 END) = 0",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt
            .query([pending_inodes[0].inode.0 as i64])
            .map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            let ino = InodeId(r.get::<_, i64>(0).map_err(sqlite_err)? as u64);
            let g: i64 = r.get(1).map_err(sqlite_err)?;
            let ext_count: i64 = r.get(2).map_err(sqlite_err)?;
            let g_size: i64 = r.get(3).map_err(sqlite_err)?;
            best_gen
                .entry(ino)
                .and_modify(|cur| {
                    if g > cur.0 {
                        *cur = (g, ext_count, g_size);
                    }
                })
                .or_insert((g, ext_count, g_size));
        }
    } else {
        for batch in pending_inodes.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(340 + batch.len() * 2);
            sql.push_str(
                "SELECT p.inode, p.pending_generation, COUNT(*), COALESCE(MAX(p.logical_offset + p.length), 0) \
                 FROM pending_file_extents p \
                 LEFT JOIN chunks c ON c.chunk_id = p.chunk_id \
                 WHERE p.inode IN (",
            );
            push_placeholders(&mut sql, batch.len());
            sql.push_str(
                ") GROUP BY p.inode, p.pending_generation \
                 HAVING SUM(CASE WHEN p.chunk_id IS NOT NULL AND (c.chunk_id IS NULL OR c.pack_id IS NULL) THEN 1 ELSE 0 END) = 0",
            );
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params_from_iter(batch.iter().map(|m| m.inode.0 as i64)))
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                let ino = InodeId(r.get::<_, i64>(0).map_err(sqlite_err)? as u64);
                let g: i64 = r.get(1).map_err(sqlite_err)?;
                let ext_count: i64 = r.get(2).map_err(sqlite_err)?;
                let g_size: i64 = r.get(3).map_err(sqlite_err)?;
                best_gen
                    .entry(ino)
                    .and_modify(|cur| {
                        if g > cur.0 {
                            *cur = (g, ext_count, g_size);
                        }
                    })
                    .or_insert((g, ext_count, g_size));
            }
        }
    }

    struct PromotableInode {
        inode: InodeId,
        g: i64,
        extent_count: i64,
        g_size: i64,
        latest_pending_gen: i64,
        pending_size: i64,
        pending_mtime_ns: i64,
        is_pinned: bool,
    }
    let mut promotable: Vec<PromotableInode> = Vec::with_capacity(best_gen.len());
    for meta in pending_inodes {
        if let Some(&(g, extent_count, g_size)) = best_gen.get(&meta.inode) {
            promotable.push(PromotableInode {
                inode: meta.inode,
                g,
                extent_count,
                g_size,
                latest_pending_gen: meta.latest_pending_gen,
                pending_size: meta.pending_size,
                pending_mtime_ns: meta.pending_mtime_ns,
                is_pinned: meta.pin_count > 0,
            });
        }
    }

    if promotable.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }

    // 4. Collect superseded chunk refs across all promoted inodes: old committed `file_extents`
    //    + superseded `pending_generation < g`, split into pinned vs unpinned buckets.
    //    Generation `g` moves from `pending_file_extents` to `file_extents` with net 0 ref delta.
    let mut pinned_to_release: Vec<ChunkId> = Vec::new();
    let mut unpinned_to_release: Vec<ChunkId> = Vec::new();

    if promotable.len() == 1 {
        let p = &promotable[0];
        let id = p.inode.0 as i64;
        let bucket = if p.is_pinned {
            &mut pinned_to_release
        } else {
            &mut unpinned_to_release
        };
        bucket.extend(collect_inode_chunk_refs(conn, p.inode, true, false)?);
        let mut stmt = conn
            .prepare_cached(
                "SELECT chunk_id
                 FROM pending_file_extents
                 WHERE inode = ?1 AND pending_generation < ?2 AND chunk_id IS NOT NULL",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query(params![id, p.g]).map_err(sqlite_err)?;
        while let Some(r) = rows.next().map_err(sqlite_err)? {
            if let Some(cid) =
                decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(0).map_err(sqlite_err)?)?
            {
                bucket.push(cid);
            }
        }
    } else {
        let is_pinned_by_id: HashMap<i64, bool> = promotable
            .iter()
            .map(|p| (p.inode.0 as i64, p.is_pinned))
            .collect();

        for batch in promotable.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(88 + batch.len() * 2);
            sql.push_str(
                "SELECT inode, chunk_id FROM file_extents WHERE chunk_id IS NOT NULL AND inode IN (",
            );
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params_from_iter(batch.iter().map(|p| p.inode.0 as i64)))
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                let id: i64 = r.get(0).map_err(sqlite_err)?;
                if let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(1).map_err(sqlite_err)?)?
                {
                    if is_pinned_by_id.get(&id).copied().unwrap_or(false) {
                        pinned_to_release.push(cid);
                    } else {
                        unpinned_to_release.push(cid);
                    }
                }
            }
        }

        for batch in promotable.chunks(SQLITE_MAX_BATCH_PARAMS / 2) {
            let mut sql = String::with_capacity(180 + batch.len() * 6);
            sql.push_str("WITH v(inode, g) AS (VALUES ");
            for i in 0..batch.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?)");
            }
            sql.push_str(
                ") SELECT p.inode, p.chunk_id \
                 FROM pending_file_extents p \
                 JOIN v ON p.inode = v.inode \
                 WHERE p.pending_generation < v.g AND p.chunk_id IS NOT NULL",
            );
            let mut vals: Vec<(i64, i64)> = Vec::with_capacity(batch.len());
            for p in batch {
                vals.push((p.inode.0 as i64, p.g));
            }
            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(vals.len() * 2);
            for (id, g) in &vals {
                bind_params.push(id);
                bind_params.push(g);
            }
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt.query(bind_params.as_slice()).map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                let id: i64 = r.get(0).map_err(sqlite_err)?;
                if let Some(cid) =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(1).map_err(sqlite_err)?)?
                {
                    if is_pinned_by_id.get(&id).copied().unwrap_or(false) {
                        pinned_to_release.push(cid);
                    } else {
                        unpinned_to_release.push(cid);
                    }
                }
            }
        }
    }

    // 5. Promote extents server-side (`INSERT ... SELECT`) and clean up old inline/pending rows.
    if promotable.len() == 1 {
        let p = &promotable[0];
        let id = p.inode.0 as i64;
        conn.prepare_cached("DELETE FROM file_extents WHERE inode = ?1")
            .map_err(sqlite_err)?
            .execute([id])
            .map_err(sqlite_err)?;
        conn.prepare_cached(
            "INSERT INTO file_extents (inode, logical_offset, length, chunk_id, chunk_offset)
             SELECT inode, logical_offset, length, chunk_id, chunk_offset
             FROM pending_file_extents
             WHERE inode = ?1 AND pending_generation = ?2",
        )
        .map_err(sqlite_err)?
        .execute(params![id, p.g])
        .map_err(sqlite_err)?;
        conn.prepare_cached("DELETE FROM inline_payloads WHERE inode = ?1")
            .map_err(sqlite_err)?
            .execute([id])
            .map_err(sqlite_err)?;
        conn.prepare_cached(
            "DELETE FROM pending_file_extents WHERE inode = ?1 AND pending_generation <= ?2",
        )
        .map_err(sqlite_err)?
        .execute(params![id, p.g])
        .map_err(sqlite_err)?;
    } else {
        for batch in promotable.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(48 + batch.len() * 2);
            sql.push_str("DELETE FROM file_extents WHERE inode IN (");
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(params_from_iter(batch.iter().map(|p| p.inode.0 as i64)))
                .map_err(sqlite_err)?;
        }

        for batch in promotable.chunks(SQLITE_MAX_BATCH_PARAMS / 2) {
            let mut sql = String::with_capacity(240 + batch.len() * 6);
            sql.push_str("WITH v(inode, g) AS (VALUES ");
            for i in 0..batch.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?)");
            }
            sql.push_str(
                ") INSERT INTO file_extents (inode, logical_offset, length, chunk_id, chunk_offset) \
                 SELECT p.inode, p.logical_offset, p.length, p.chunk_id, p.chunk_offset \
                 FROM pending_file_extents p \
                 JOIN v ON p.inode = v.inode AND p.pending_generation = v.g",
            );
            let mut vals: Vec<(i64, i64)> = Vec::with_capacity(batch.len());
            for p in batch {
                vals.push((p.inode.0 as i64, p.g));
            }
            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(vals.len() * 2);
            for (id, g) in &vals {
                bind_params.push(id);
                bind_params.push(g);
            }
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(bind_params.as_slice())
                .map_err(sqlite_err)?;
        }

        for batch in promotable.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(56 + batch.len() * 2);
            sql.push_str("DELETE FROM inline_payloads WHERE inode IN (");
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(params_from_iter(batch.iter().map(|p| p.inode.0 as i64)))
                .map_err(sqlite_err)?;
        }

        let mut full_ids: Vec<i64> = Vec::new();
        let mut partial_pairs: Vec<(i64, i64)> = Vec::new();
        for p in &promotable {
            if p.g == p.latest_pending_gen {
                full_ids.push(p.inode.0 as i64);
            } else {
                partial_pairs.push((p.inode.0 as i64, p.g));
            }
        }
        for batch in full_ids.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(60 + batch.len() * 2);
            sql.push_str("DELETE FROM pending_file_extents WHERE inode IN (");
            push_placeholders(&mut sql, batch.len());
            sql.push(')');
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(params_from_iter(batch.iter().copied()))
                .map_err(sqlite_err)?;
        }
        if partial_pairs.len() == 1 {
            let (id, g) = partial_pairs[0];
            conn.prepare_cached(
                "DELETE FROM pending_file_extents WHERE inode = ?1 AND pending_generation <= ?2",
            )
            .map_err(sqlite_err)?
            .execute(params![id, g])
            .map_err(sqlite_err)?;
        } else if partial_pairs.len() > 1 {
            for batch in partial_pairs.chunks(SQLITE_MAX_BATCH_PARAMS / 2) {
                let mut sql = String::with_capacity(210 + batch.len() * 6);
                sql.push_str("WITH v(inode, g) AS (VALUES ");
                for i in 0..batch.len() {
                    if i > 0 {
                        sql.push(',');
                    }
                    sql.push_str("(?,?)");
                }
                sql.push_str(
                    ") DELETE FROM pending_file_extents \
                     WHERE inode IN (SELECT inode FROM v) \
                       AND pending_generation <= (SELECT g FROM v WHERE v.inode = pending_file_extents.inode)",
                );
                let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(batch.len() * 2);
                for (id, g) in batch {
                    bind_params.push(id);
                    bind_params.push(g);
                }
                conn.prepare(&sql)
                    .map_err(sqlite_err)?
                    .execute(bind_params.as_slice())
                    .map_err(sqlite_err)?;
            }
        }
    }

    // 6. Release superseded chunk refs (pinned first so unpin transitions fire before deletion).
    let mut dead_chunks: Vec<ChunkId> = Vec::new();
    if !pinned_to_release.is_empty() {
        dead_chunks.extend(release_chunk_refs(
            conn,
            &pinned_to_release,
            true,
            pin_sync,
        )?);
    }
    if !unpinned_to_release.is_empty() {
        dead_chunks.extend(release_chunk_refs(
            conn,
            &unpinned_to_release,
            false,
            pin_sync,
        )?);
    }

    // 7. Update `inodes` rows in batches.
    let mut full_promoted: Vec<&PromotableInode> = Vec::new();
    let mut partial_promoted: Vec<&PromotableInode> = Vec::new();
    for p in &promotable {
        if p.g == p.latest_pending_gen {
            full_promoted.push(p);
        } else {
            partial_promoted.push(p);
        }
    }

    if full_promoted.len() == 1 {
        let p = full_promoted[0];
        conn.prepare_cached(
            "UPDATE inodes
             SET committed_storage_kind = ?1,
                 ever_committed = 1,
                 committed_size = ?2,
                 committed_mtime_ns = ?3,
                 has_pending = 0,
                 pending_size = 0,
                 pending_mtime_ns = 0
             WHERE inode = ?4",
        )
        .map_err(sqlite_err)?
        .execute(params![
            STORAGE_KIND_CHUNKS,
            p.pending_size,
            p.pending_mtime_ns,
            p.inode.0 as i64,
        ])
        .map_err(sqlite_err)?;
    } else if full_promoted.len() > 1 {
        for batch in full_promoted.chunks((SQLITE_MAX_BATCH_PARAMS - 1) / 3) {
            let mut sql = String::with_capacity(260 + batch.len() * 16);
            sql.push_str("WITH v(inode, psize, pmtime) AS (VALUES ");
            for i in 0..batch.len() {
                if i > 0 {
                    sql.push(',');
                }
                let b = 2 + i * 3;
                let _ = write!(sql, "(?{b},?{},?{})", b + 1, b + 2);
            }
            sql.push_str(
                ") UPDATE inodes \
                 SET committed_storage_kind = ?1, \
                     ever_committed = 1, \
                     committed_size = v.psize, \
                     committed_mtime_ns = v.pmtime, \
                     has_pending = 0, \
                     pending_size = 0, \
                     pending_mtime_ns = 0 \
                 FROM v \
                 WHERE inodes.inode = v.inode",
            );
            let mut vals: Vec<(i64, i64, i64)> = Vec::with_capacity(batch.len());
            for p in batch {
                vals.push((p.inode.0 as i64, p.pending_size, p.pending_mtime_ns));
            }
            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(1 + vals.len() * 3);
            bind_params.push(&STORAGE_KIND_CHUNKS);
            for (id, psize, pmtime) in &vals {
                bind_params.push(id);
                bind_params.push(psize);
                bind_params.push(pmtime);
            }
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(bind_params.as_slice())
                .map_err(sqlite_err)?;
        }
    }

    if partial_promoted.len() == 1 {
        let p = partial_promoted[0];
        conn.prepare_cached(
            "UPDATE inodes
             SET committed_storage_kind = ?1,
                 ever_committed = 1,
                 committed_size = ?2,
                 committed_mtime_ns = ?3
             WHERE inode = ?4",
        )
        .map_err(sqlite_err)?
        .execute(params![
            STORAGE_KIND_CHUNKS,
            p.g_size,
            p.pending_mtime_ns,
            p.inode.0 as i64,
        ])
        .map_err(sqlite_err)?;
    } else if partial_promoted.len() > 1 {
        for batch in partial_promoted.chunks((SQLITE_MAX_BATCH_PARAMS - 1) / 3) {
            let mut sql = String::with_capacity(220 + batch.len() * 16);
            sql.push_str("WITH v(inode, gsize, pmtime) AS (VALUES ");
            for i in 0..batch.len() {
                if i > 0 {
                    sql.push(',');
                }
                let b = 2 + i * 3;
                let _ = write!(sql, "(?{b},?{},?{})", b + 1, b + 2);
            }
            sql.push_str(
                ") UPDATE inodes \
                 SET committed_storage_kind = ?1, \
                     ever_committed = 1, \
                     committed_size = v.gsize, \
                     committed_mtime_ns = v.pmtime \
                 FROM v \
                 WHERE inodes.inode = v.inode",
            );
            let mut vals: Vec<(i64, i64, i64)> = Vec::with_capacity(batch.len());
            for p in batch {
                vals.push((p.inode.0 as i64, p.g_size, p.pending_mtime_ns));
            }
            let mut bind_params: Vec<&dyn ToSql> = Vec::with_capacity(1 + vals.len() * 3);
            bind_params.push(&STORAGE_KIND_CHUNKS);
            for (id, gsize, pmtime) in &vals {
                bind_params.push(id);
                bind_params.push(gsize);
                bind_params.push(pmtime);
            }
            conn.prepare(&sql)
                .map_err(sqlite_err)?
                .execute(bind_params.as_slice())
                .map_err(sqlite_err)?;
        }
    }

    // 8. Refresh `HotCache` entries for all promoted inodes in batches.
    let promoted_inodes: Vec<InodeId> = promotable.iter().map(|p| p.inode).collect();
    let mut mutations: Vec<CacheMutation> = Vec::with_capacity(promoted_inodes.len());
    if promoted_inodes.len() == 1 {
        if let Some(updated) = query_inode(conn, promoted_inodes[0])? {
            mutations.push(CacheMutation::UpdateInode(updated));
        }
    } else {
        let mut inode_rows = query_inode_rows_batch(conn, &promoted_inodes)?;
        // Only fetch committed extents for fully promoted inodes known to have <= 2 extents
        // (matching `inline_extents_option`), avoiding scanning large files' extents.
        let small_full_ids: Vec<InodeId> = promotable
            .iter()
            .filter(|p| p.g == p.latest_pending_gen && p.extent_count <= 2)
            .map(|p| p.inode)
            .collect();
        let mut small_extents: HashMap<InodeId, Vec<FileExtent>> =
            HashMap::with_capacity(small_full_ids.len());
        for batch in small_full_ids.chunks(SQLITE_MAX_BATCH_PARAMS) {
            let mut sql = String::with_capacity(120 + batch.len() * 2);
            sql.push_str(
                "SELECT inode, logical_offset, length, chunk_id, chunk_offset \
                 FROM file_extents WHERE inode IN (",
            );
            push_placeholders(&mut sql, batch.len());
            sql.push_str(") ORDER BY inode ASC, logical_offset ASC");
            let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
            let mut rows = stmt
                .query(params_from_iter(batch.iter().map(|ino| ino.0 as i64)))
                .map_err(sqlite_err)?;
            while let Some(r) = rows.next().map_err(sqlite_err)? {
                let ino = InodeId(r.get::<_, i64>(0).map_err(sqlite_err)? as u64);
                let logical_offset = r.get::<_, i64>(1).map_err(sqlite_err)? as u64;
                let length = r.get::<_, i64>(2).map_err(sqlite_err)? as u64;
                let chunk_id =
                    decode_chunk_id_blob(r.get::<_, Option<Vec<u8>>>(3).map_err(sqlite_err)?)?;
                let chunk_offset = r.get::<_, i64>(4).map_err(sqlite_err)? as u32;
                small_extents.entry(ino).or_default().push(FileExtent {
                    logical_offset,
                    length,
                    chunk_id,
                    chunk_offset,
                });
            }
        }

        for p in &promotable {
            let Some(row) = inode_rows.remove(&p.inode) else {
                continue;
            };
            let is_chunked = row.attr.kind == NodeKind::RegularFile
                && (row.has_pending || row.committed_storage_kind == STORAGE_KIND_CHUNKS);
            let inline_extents = if !is_chunked {
                Some(SmallVec::new())
            } else if row.has_pending {
                let probed = query_pending_extents(conn, p.inode, row.pending_generation, Some(3))?;
                inline_extents_option(&probed)
            } else if p.extent_count <= 2 {
                let probed = small_extents.remove(&p.inode).unwrap_or_default();
                inline_extents_option(&probed)
            } else {
                None
            };
            mutations.push(CacheMutation::UpdateInode(CachedInode {
                attr: row.attr,
                write_generation: row.write_generation,
                has_pending: row.has_pending,
                committed_storage_kind: row.committed_storage_kind,
                inline_extents,
                has_xattrs: row.has_xattrs,
            }));
        }
    }

    Ok((promoted_inodes, mutations, dead_chunks))
}

fn sqlite_err(err: rusqlite::Error) -> VfsError {
    VfsError::Io(format!("sqlite error: {err}"))
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;
    use crate::db::init_meta_db;

    #[test]
    fn queued_read_pool_waiter_does_not_starve_checkpoint_writer() {
        let dir = tempfile::tempdir().unwrap();
        let meta_db_path = dir.path().join("meta.db");
        let conn = init_meta_db(
            &meta_db_path,
            VolumeId::new_v4(),
            CasePolicy::Sensitive,
            1_000,
            true,
        )
        .unwrap();
        drop(conn);

        let checkpoint_guard = Arc::new(RwLock::new(()));
        let pool = Arc::new(
            ReadPool::open_with_size(&meta_db_path, Arc::clone(&checkpoint_guard), 1).unwrap(),
        );

        let holder_ready = Arc::new(Barrier::new(2));
        let release_holder = Arc::new(Barrier::new(2));
        let p_holder = Arc::clone(&pool);
        let hr = Arc::clone(&holder_ready);
        let rh = Arc::clone(&release_holder);
        let holder_handle = thread::spawn(move || {
            let _conn = p_holder.checkout();
            hr.wait();
            rh.wait();
        });
        holder_ready.wait();

        // Spawn a waiter that blocks on the 1-slot pool before requesting `checkpoint_guard`.
        let waiter_starting = Arc::new(Barrier::new(2));
        let waiter_acquired = Arc::new(AtomicBool::new(false));
        let p_waiter = Arc::clone(&pool);
        let ws = Arc::clone(&waiter_starting);
        let wa = Arc::clone(&waiter_acquired);
        let waiter_handle = thread::spawn(move || {
            ws.wait();
            let _conn = p_waiter.checkout();
            wa.store(true, Ordering::Release);
        });
        waiter_starting.wait();
        for _ in 0..64 {
            thread::yield_now();
        }

        // Spawn an exclusive checkpoint writer and wait deterministically until it registers on
        // the write-preferring `RwLock` (`try_read()` returns `None`).
        let writer_starting = Arc::new(Barrier::new(2));
        let writer_acquired = Arc::new(AtomicBool::new(false));
        let release_writer = Arc::new(Barrier::new(2));
        let cg_writer = Arc::clone(&checkpoint_guard);
        let wrs = Arc::clone(&writer_starting);
        let wra = Arc::clone(&writer_acquired);
        let rw = Arc::clone(&release_writer);
        let writer_handle = thread::spawn(move || {
            wrs.wait();
            let _w = cg_writer.write();
            wra.store(true, Ordering::Release);
            rw.wait();
        });
        writer_starting.wait();
        while checkpoint_guard.try_read().is_some() {
            thread::yield_now();
        }

        // Releasing the active holder must let the exclusive writer acquire immediately while the
        // queued pool waiter remains blocked behind `checkpoint_guard`.
        release_holder.wait();
        holder_handle.join().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !writer_acquired.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "checkpoint writer was starved by queued ReadPool waiter"
            );
            thread::yield_now();
        }
        assert!(
            !waiter_acquired.load(Ordering::Acquire),
            "queued ReadPool waiter must wait behind exclusive checkpoint writer"
        );

        release_writer.wait();
        writer_handle.join().unwrap();
        waiter_handle.join().unwrap();
        assert!(waiter_acquired.load(Ordering::Acquire));
    }
}

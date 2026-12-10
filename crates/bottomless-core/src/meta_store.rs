//! Dedicated SQLite writer thread (opportunistic group commit) and read-only connection pool.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread::{self, JoinHandle};

use parking_lot::{Condvar, Mutex};
use rusqlite::{Connection, OpenFlags as SqliteOpenFlags, OptionalExtension, params};

use crate::db::{STORAGE_KIND_INLINE, open_meta_db};
use crate::hot_cache::{CachedDentry, CachedInode, HotCache};
use crate::vfs::{
    CasePolicy, DirEntry, DirEntryPlus, FileAttr, INLINE_MAX_BYTES, InodeFlags, InodeId, NodeKind,
    OpenFlags, PrincipalId, ROOT_INODE, SetAttr, VfsError, XattrFlags, fold_filename,
};

/// Maximum number of queued non-fsync write requests coalesced into a single
/// `BEGIN IMMEDIATE ... COMMIT` transaction (DESIGN.md §3.3).
pub const MAX_GROUP_COMMIT_BATCH: usize = 64;

/// Maximum number of read-only SQLite connections in the pool (DESIGN.md §3.3).
pub const MAX_READ_POOL_SIZE: usize = 8;

/// Callback used by the writer thread to atomically check whether an inode has
/// open handles/reservations and mark it for sweep on final close if so.
pub type RetainIfOpen = Arc<dyn Fn(InodeId) -> bool + Send + Sync>;

/// Callbacks synchronizing open-inode reservations and in-flight deletions
/// between the writer thread and `HandleTable`.
#[derive(Clone)]
pub struct HandleHooks {
    pub retain_if_open: RetainIfOpen,
    pub finish_delete: Arc<dyn Fn(InodeId) + Send + Sync>,
    pub reserve_on_create: Arc<dyn Fn(InodeId) + Send + Sync>,
    pub cancel_reservation: Arc<dyn Fn(InodeId) + Send + Sync>,
}

/// Read-only connection pool over `meta.db`.
pub struct ReadPool {
    conns: Mutex<Vec<Connection>>,
    cvar: Condvar,
}

impl ReadPool {
    pub fn open(meta_db_path: &Path) -> Result<Self, VfsError> {
        let pool_size = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, MAX_READ_POOL_SIZE);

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
            conns.push(conn);
        }

        Ok(Self {
            conns: Mutex::new(conns),
            cvar: Condvar::new(),
        })
    }

    pub fn checkout(&self) -> ReadConnGuard<'_> {
        let mut guard = self.conns.lock();
        loop {
            if let Some(conn) = guard.pop() {
                return ReadConnGuard {
                    pool: self,
                    conn: Some(conn),
                };
            }
            self.cvar.wait(&mut guard);
        }
    }
}

pub struct ReadConnGuard<'a> {
    pool: &'a ReadPool,
    conn: Option<Connection>,
}

impl std::ops::Deref for ReadConnGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("connection present until drop")
    }
}

impl Drop for ReadConnGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.conns.lock().push(conn);
            self.pool.cvar.notify_one();
        }
    }
}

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
    FsyncWal,
}

/// Result payload returned by the writer thread.
pub enum WriteOutcome {
    Unit,
    Attr(CachedInode),
    Written(u32),
}

enum CacheMutation {
    UpdateInode(CachedInode),
    InvalidateInode(InodeId),
    UpdateDentry(InodeId, String, CachedDentry),
}

type WriteResult = Result<WriteOutcome, VfsError>;
type WriteReply = SyncSender<WriteResult>;

struct WriteTask {
    op: WriteOp,
    reply: WriteReply,
}

impl WriteTask {
    fn is_fsync_barrier(&self) -> bool {
        matches!(self.op, WriteOp::FsyncWal)
    }
}

/// Metadata store combining the dedicated SQLite writer thread, read-only connection pool,
/// and 64-way sharded [`HotCache`].
pub struct MetaStore {
    case_policy: CasePolicy,
    read_pool: ReadPool,
    cache: Arc<HotCache>,
    tx: Option<Sender<WriteTask>>,
    writer_handle: Option<JoinHandle<()>>,
    commit_batches: Arc<AtomicU64>,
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
    ) -> Result<Self, VfsError> {
        let meta_db_path = data_dir.join("meta.db");
        let mut writer_conn =
            open_meta_db(&meta_db_path).map_err(|e| VfsError::Io(e.to_string()))?;

        let case_policy_str: String = writer_conn
            .query_row(
                "SELECT case_policy FROM volume_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;
        let case_policy = CasePolicy::from_db_str(&case_policy_str)?;

        // Crash recovery: sweep any open-unlinked (nlink = 0) inodes left behind by a prior crash.
        sweep_orphaned_unlinked_inodes(&mut writer_conn)?;

        let read_pool = ReadPool::open(&meta_db_path)?;
        let wal_path = wal_path_for(&meta_db_path);
        let (tx, rx) = mpsc::channel::<WriteTask>();
        let commit_batches = Arc::new(AtomicU64::new(0));

        let writer_cache = cache.clone();
        let writer_batches = commit_batches.clone();
        let writer_handle = thread::Builder::new()
            .name("bottomless-meta-writer".into())
            .spawn(move || {
                writer_loop(
                    writer_conn,
                    wal_path,
                    case_policy,
                    writer_cache,
                    handle_hooks,
                    writer_batches,
                    rx,
                );
            })
            .map_err(|e| VfsError::Io(format!("failed to spawn meta writer thread: {e}")))?;

        Ok(Self {
            case_policy,
            read_pool,
            cache,
            tx: Some(tx),
            writer_handle: Some(writer_handle),
            commit_batches,
        })
    }

    pub const fn case_policy(&self) -> CasePolicy {
        self.case_policy
    }

    pub fn cache(&self) -> &Arc<HotCache> {
        &self.cache
    }

    pub fn commit_batches(&self) -> u64 {
        self.commit_batches.load(Ordering::Relaxed)
    }

    /// Submit a write op to the dedicated writer thread and wait for its durable commit result.
    pub fn submit(&self, op: WriteOp) -> Result<WriteOutcome, VfsError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| VfsError::Io("meta writer thread shut down".into()))?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(WriteTask {
            op,
            reply: reply_tx,
        })
        .map_err(|_| VfsError::Io("meta writer channel closed".into()))?;
        reply_rx
            .recv()
            .map_err(|_| VfsError::Io("meta writer dropped reply".into()))?
    }

    /// Read-through cached inode lookup using per-shard seqlock epoch validation.
    pub fn get_inode(&self, inode: InodeId) -> Result<CachedInode, VfsError> {
        if let Some(hit) = self.cache.get_inode(inode) {
            return Ok(hit);
        }
        let epoch = self.cache.inode_epoch(inode);
        let conn = self.read_pool.checkout();
        let entry = query_inode(&conn, inode)?.ok_or(VfsError::NotFound)?;
        drop(conn);
        let _ = self
            .cache
            .insert_inode_if_epoch_matches(inode, entry.clone(), epoch);
        Ok(entry)
    }

    /// Read-through cached dentry lookup (caches both positive and negative `ENOENT` hits).
    pub fn lookup_dentry(
        &self,
        parent: InodeId,
        name_folded: &str,
    ) -> Result<Option<(InodeId, NodeKind)>, VfsError> {
        if let Some(hit) = self.cache.get_dentry(parent, name_folded) {
            return Ok(hit);
        }
        let epoch = self.cache.dentry_epoch(parent, name_folded);
        let conn = self.read_pool.checkout();
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
                params![parent.0 as i64, name_folded],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?;
        drop(conn);

        let value = match row {
            Some((child_id, child_kind)) => Some((
                InodeId(child_id as u64),
                NodeKind::try_from_db_i64(child_kind)?,
            )),
            None => None,
        };
        let _ =
            self.cache
                .insert_dentry_if_epoch_matches(parent, name_folded.to_owned(), value, epoch);
        Ok(value)
    }

    pub fn readdir(&self, parent: InodeId, offset: u64) -> Result<Vec<DirEntry>, VfsError> {
        if offset >= i64::MAX as u64 {
            return Ok(Vec::new());
        }
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT cookie, child_inode, child_kind, name
                 FROM dentries
                 WHERE parent_inode = ?1 AND cookie > ?2
                 ORDER BY cookie ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![parent.0 as i64, offset as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (cookie, child_inode, child_kind, name) = row.map_err(sqlite_err)?;
            out.push(DirEntry {
                cookie: cookie as u64,
                inode: InodeId(child_inode as u64),
                kind: NodeKind::try_from_db_i64(child_kind)?,
                name,
            });
        }
        Ok(out)
    }

    pub fn readdirplus(&self, parent: InodeId, offset: u64) -> Result<Vec<DirEntryPlus>, VfsError> {
        if offset >= i64::MAX as u64 {
            return Ok(Vec::new());
        }
        let conn = self.read_pool.checkout();
        let mut stmt = conn
            .prepare_cached(
                "SELECT d.cookie, d.child_inode, d.child_kind, d.name,
                        i.kind, i.mode, i.uid, i.gid, i.nlink, i.size,
                        i.atime_ns, i.mtime_ns, i.ctime_ns, i.crtime_ns, i.flags, i.generation
                 FROM dentries d
                 JOIN inodes i ON i.inode = d.child_inode
                 WHERE d.parent_inode = ?1 AND d.cookie > ?2
                 ORDER BY d.cookie ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![parent.0 as i64, offset as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, i64>(12)?,
                    r.get::<_, i64>(13)?,
                    r.get::<_, i64>(14)?,
                    r.get::<_, i64>(15)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (
                cookie,
                child_inode,
                child_kind,
                name,
                kind,
                mode,
                uid,
                gid,
                nlink,
                size,
                atime_ns,
                mtime_ns,
                ctime_ns,
                crtime_ns,
                flags,
                generation,
            ) = row.map_err(sqlite_err)?;
            let inode = InodeId(child_inode as u64);
            let entry = DirEntry {
                cookie: cookie as u64,
                inode,
                kind: NodeKind::try_from_db_i64(child_kind)?,
                name,
            };
            let attr = FileAttr {
                inode,
                kind: NodeKind::try_from_db_i64(kind)?,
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
            out.push(DirEntryPlus { entry, attr });
        }
        Ok(out)
    }

    pub fn read_inline_payload(&self, inode: InodeId) -> Result<Vec<u8>, VfsError> {
        let conn = self.read_pool.checkout();
        let data: Option<Vec<u8>> = conn
            .query_row(
                "SELECT data FROM inline_payloads WHERE inode = ?1",
                [inode.0 as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        Ok(data.unwrap_or_default())
    }

    pub fn read_symlink(&self, inode: InodeId) -> Result<Vec<u8>, VfsError> {
        let conn = self.read_pool.checkout();
        conn.query_row(
            "SELECT target FROM symlinks WHERE inode = ?1",
            [inode.0 as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)
    }

    pub fn get_xattr(&self, inode: InodeId, name: &str) -> Result<Vec<u8>, VfsError> {
        let conn = self.read_pool.checkout();
        conn.query_row(
            "SELECT value FROM xattrs WHERE inode = ?1 AND name = ?2",
            params![inode.0 as i64, name],
            |r| r.get(0),
        )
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

    pub fn count_inodes(&self) -> Result<u64, VfsError> {
        let conn = self.read_pool.checkout();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM inodes", [], |r| r.get(0))
            .map_err(sqlite_err)?;
        Ok(count.max(0) as u64)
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

fn wal_path_for(meta_db_path: &Path) -> PathBuf {
    let mut os = meta_db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn fdatasync_wal(wal_path: &Path) -> Result<(), VfsError> {
    match OpenOptions::new().read(true).write(true).open(wal_path) {
        Ok(file) => file
            .sync_data()
            .map_err(|e| VfsError::Io(format!("fdatasync(meta.db-wal) failed: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(VfsError::Io(format!("open(meta.db-wal) failed: {e}"))),
    }
}

fn sweep_orphaned_unlinked_inodes(conn: &mut Connection) -> Result<(), VfsError> {
    let tx = conn.transaction().map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM inline_payloads WHERE inode IN (SELECT inode FROM inodes WHERE nlink = 0)",
        [],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM symlinks WHERE inode IN (SELECT inode FROM inodes WHERE nlink = 0)",
        [],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM xattrs WHERE inode IN (SELECT inode FROM inodes WHERE nlink = 0)",
        [],
    )
    .map_err(sqlite_err)?;
    tx.execute("DELETE FROM inodes WHERE nlink = 0", [])
        .map_err(sqlite_err)?;
    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

fn writer_loop(
    conn: Connection,
    wal_path: PathBuf,
    case_policy: CasePolicy,
    cache: Arc<HotCache>,
    handle_hooks: HandleHooks,
    commit_batches: Arc<AtomicU64>,
    rx: Receiver<WriteTask>,
) {
    let mut batch: Vec<WriteTask> = Vec::with_capacity(MAX_GROUP_COMMIT_BATCH);

    while let Ok(first) = rx.recv() {
        if first.is_fsync_barrier() {
            let res = fdatasync_wal(&wal_path).map(|()| WriteOutcome::Unit);
            let _ = first.reply.send(res);
            continue;
        }

        batch.clear();
        batch.push(first);
        let mut pending_barrier: Option<WriteTask> = None;

        while batch.len() < MAX_GROUP_COMMIT_BATCH {
            match rx.try_recv() {
                Ok(task) if task.is_fsync_barrier() => {
                    pending_barrier = Some(task);
                    break;
                }
                Ok(task) => batch.push(task),
                Err(_) => break,
            }
        }

        execute_group_commit_batch(
            &conn,
            case_policy,
            &cache,
            &handle_hooks,
            &commit_batches,
            &mut batch,
        );

        if let Some(barrier) = pending_barrier {
            let res = fdatasync_wal(&wal_path).map(|()| WriteOutcome::Unit);
            let _ = barrier.reply.send(res);
        }
    }
}

fn execute_group_commit_batch(
    conn: &Connection,
    case_policy: CasePolicy,
    cache: &HotCache,
    handle_hooks: &HandleHooks,
    commit_batches: &AtomicU64,
    batch: &mut Vec<WriteTask>,
) {
    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
        let msg = e.to_string();
        for task in batch.drain(..) {
            let _ = task.reply.send(Err(VfsError::Io(msg.clone())));
        }
        return;
    }

    let mut outcomes: Vec<(WriteReply, WriteResult)> = Vec::with_capacity(batch.len());
    let mut mutations: Vec<CacheMutation> = Vec::new();
    let mut create_reservations: Vec<InodeId> = Vec::new();
    let mut batch_deletes: Vec<InodeId> = Vec::new();
    let mut fatal_abort: Option<String> = None;

    let mut iter = batch.drain(..).enumerate();
    for (idx, task) in iter.by_ref() {
        let sp = format!("sp_{idx}");
        if let Err(e) = conn.execute_batch(&format!("SAVEPOINT {sp}")) {
            if conn.is_autocommit() {
                outcomes.push((task.reply, Err(sqlite_err(e))));
                fatal_abort = Some("outer transaction aborted during savepoint".into());
                break;
            }
            outcomes.push((task.reply, Err(sqlite_err(e))));
            continue;
        }

        let is_create = matches!(task.op, WriteOp::Create { .. });
        let op_deletes = Arc::new(Mutex::new(Vec::<InodeId>::new()));
        let base_retain = handle_hooks.retain_if_open.clone();
        let tracked_deletes = op_deletes.clone();
        let tracked_hooks = HandleHooks {
            retain_if_open: Arc::new(move |inode| {
                let open = base_retain(inode);
                if !open {
                    tracked_deletes.lock().push(inode);
                }
                open
            }),
            finish_delete: handle_hooks.finish_delete.clone(),
            reserve_on_create: handle_hooks.reserve_on_create.clone(),
            cancel_reservation: handle_hooks.cancel_reservation.clone(),
        };

        match execute_write_op(conn, case_policy, &tracked_hooks, task.op) {
            Ok((outcome, mut op_mutations)) => {
                if let Err(e) = conn.execute_batch(&format!("RELEASE {sp}")) {
                    let msg = e.to_string();
                    let rb_err = conn
                        .execute_batch(&format!("ROLLBACK TO {sp}; RELEASE {sp}"))
                        .err();
                    if is_create && let WriteOutcome::Attr(ref created) = outcome {
                        (handle_hooks.cancel_reservation)(created.attr.inode);
                    }
                    for inode in op_deletes.lock().drain(..) {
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
                    if is_create && let WriteOutcome::Attr(ref created) = outcome {
                        create_reservations.push(created.attr.inode);
                    }
                    batch_deletes.extend(op_deletes.lock().drain(..));
                    mutations.append(&mut op_mutations);
                    outcomes.push((task.reply, Ok(outcome)));
                }
            }
            Err(err) => {
                let rb_err = conn
                    .execute_batch(&format!("ROLLBACK TO {sp}; RELEASE {sp}"))
                    .err();
                for inode in op_deletes.lock().drain(..) {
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
        for (_, task) in iter {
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

    commit_batches.fetch_add(1, Ordering::Relaxed);

    // Apply post-commit cache mutations (each bumps its shard's seqlock epoch)
    // BEFORE releasing in-flight deletion guards so concurrent `open()` cannot
    // observe a stale cache entry for a hard-deleted inode.
    for mutation in mutations {
        match mutation {
            CacheMutation::UpdateInode(entry) => cache.update_inode(entry),
            CacheMutation::InvalidateInode(inode) => cache.invalidate_inode(inode),
            CacheMutation::UpdateDentry(parent, name_folded, val) => {
                cache.update_dentry(parent, name_folded, val);
            }
        }
    }

    for inode in batch_deletes {
        (handle_hooks.finish_delete)(inode);
    }

    for (reply, result) in outcomes {
        let _ = reply.send(result);
    }
}

fn execute_write_op(
    conn: &Connection,
    case_policy: CasePolicy,
    handle_hooks: &HandleHooks,
    op: WriteOp,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    match op {
        WriteOp::Create {
            parent,
            name,
            mode,
            flags,
            owner,
            now_ns,
        } => op_create(
            conn,
            case_policy,
            handle_hooks,
            parent,
            &name,
            mode,
            flags,
            owner,
            now_ns,
        ),
        WriteOp::Mkdir {
            parent,
            name,
            mode,
            owner,
            now_ns,
        } => op_mkdir(conn, case_policy, parent, &name, mode, owner, now_ns),
        WriteOp::SetAttr {
            inode,
            attr,
            now_ns,
        } => op_setattr(conn, inode, attr, now_ns),
        WriteOp::TruncateOnOpen { inode, now_ns } => op_truncate_on_open(conn, inode, now_ns),
        WriteOp::WriteInline {
            inode,
            offset,
            append,
            data,
            now_ns,
        } => op_write_inline(conn, inode, offset, append, &data, now_ns),
        WriteOp::Unlink {
            parent,
            name,
            now_ns,
        } => op_unlink(
            conn,
            case_policy,
            &handle_hooks.retain_if_open,
            parent,
            &name,
            now_ns,
        ),
        WriteOp::Rmdir {
            parent,
            name,
            now_ns,
        } => op_rmdir(
            conn,
            case_policy,
            &handle_hooks.retain_if_open,
            parent,
            &name,
            now_ns,
        ),
        WriteOp::Rename {
            parent,
            name,
            new_parent,
            new_name,
            now_ns,
        } => op_rename(
            conn,
            case_policy,
            &handle_hooks.retain_if_open,
            parent,
            &name,
            new_parent,
            &new_name,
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
        } => op_symlink(conn, case_policy, parent, &name, &target, owner, now_ns),
        WriteOp::SetXattr {
            inode,
            name,
            value,
            flags,
            now_ns,
        } => op_setxattr(conn, inode, &name, &value, flags, now_ns),
        WriteOp::RemoveXattr {
            inode,
            name,
            now_ns,
        } => op_removexattr(conn, inode, &name, now_ns),
        WriteOp::SweepIfUnlinked { inode } => {
            op_sweep_if_unlinked(conn, &handle_hooks.retain_if_open, inode)
        }
        WriteOp::FsyncWal => unreachable!("fsync barriers are handled outside batch execution"),
    }
}

fn alloc_inode_and_cookie(conn: &Connection) -> Result<(InodeId, u64), VfsError> {
    let (next_inode, next_cookie): (i64, i64) = conn
        .query_row(
            "SELECT next_inode, next_dentry_cookie FROM volume_meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sqlite_err)?;
    conn.execute(
        "UPDATE volume_meta SET next_inode = ?1, next_dentry_cookie = ?2 WHERE id = 1",
        params![next_inode + 1, next_cookie + 1],
    )
    .map_err(sqlite_err)?;
    Ok((InodeId(next_inode as u64), next_cookie as u64))
}

fn alloc_cookie(conn: &Connection) -> Result<u64, VfsError> {
    let next_cookie: i64 = conn
        .query_row(
            "SELECT next_dentry_cookie FROM volume_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .map_err(sqlite_err)?;
    conn.execute(
        "UPDATE volume_meta SET next_dentry_cookie = ?1 WHERE id = 1",
        params![next_cookie + 1],
    )
    .map_err(sqlite_err)?;
    Ok(next_cookie as u64)
}

fn query_inode(conn: &Connection, inode: InodeId) -> Result<Option<CachedInode>, VfsError> {
    conn.query_row(
        "SELECT kind, mode, uid, gid, nlink, size, write_generation,
                atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, generation
         FROM inodes WHERE inode = ?1",
        [inode.0 as i64],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
            ))
        },
    )
    .optional()
    .map_err(sqlite_err)?
    .map(
        |(
            kind,
            mode,
            uid,
            gid,
            nlink,
            size,
            write_gen,
            atime_ns,
            mtime_ns,
            ctime_ns,
            crtime_ns,
            flags,
            generation,
        )| {
            Ok(CachedInode {
                attr: FileAttr {
                    inode,
                    kind: NodeKind::try_from_db_i64(kind)?,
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
            })
        },
    )
    .transpose()
}

fn require_dir(conn: &Connection, inode: InodeId) -> Result<CachedInode, VfsError> {
    let entry = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;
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

fn delete_inode_completely(conn: &Connection, inode: InodeId) -> Result<(), VfsError> {
    let id = inode.0 as i64;
    conn.execute("DELETE FROM inline_payloads WHERE inode = ?1", [id])
        .map_err(sqlite_err)?;
    conn.execute("DELETE FROM symlinks WHERE inode = ?1", [id])
        .map_err(sqlite_err)?;
    conn.execute("DELETE FROM xattrs WHERE inode = ?1", [id])
        .map_err(sqlite_err)?;
    conn.execute("DELETE FROM inodes WHERE inode = ?1", [id])
        .map_err(sqlite_err)?;
    Ok(())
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
    let folded = fold_filename(name, case_policy);

    let existing: Option<(i64, i64)> = conn
        .query_row(
            "SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![parent.0 as i64, &folded],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    if let Some((child_id, child_kind)) = existing {
        if flags.contains(OpenFlags::EXCLUSIVE) {
            return Err(VfsError::AlreadyExists);
        }
        let kind = NodeKind::try_from_db_i64(child_kind)?;
        require_regular_file(kind, "open for file I/O")?;
        let child_inode = InodeId(child_id as u64);
        let (outcome, mutations) = if flags.contains(OpenFlags::TRUNCATE) {
            op_truncate_on_open(conn, child_inode, now_ns)?
        } else {
            let entry = query_inode(conn, child_inode)?.ok_or(VfsError::NotFound)?;
            (WriteOutcome::Attr(entry), Vec::new())
        };
        (handle_hooks.reserve_on_create)(child_inode);
        return Ok((outcome, mutations));
    }

    let (inode, cookie) = alloc_inode_and_cookie(conn)?;
    let clean_mode = mode & 0o7777;
    conn.execute(
        "INSERT INTO inodes (
            inode, kind, mode, uid, gid, nlink, size,
            committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
            has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
            atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, 1, 0,
            0, ?6, ?7, 1,
            0, 0, 0, 0, 0,
            ?6, ?6, ?6, ?6, 0, 0, 1
        )",
        params![
            inode.0 as i64,
            NodeKind::RegularFile.as_db_i64(),
            i64::from(clean_mode),
            i64::from(owner.uid),
            i64::from(owner.gid),
            now_ns,
            STORAGE_KIND_INLINE,
        ],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "INSERT INTO inline_payloads (inode, data) VALUES (?1, ?2)",
        params![inode.0 as i64, &[] as &[u8]],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            cookie as i64,
            parent.0 as i64,
            name,
            &folded,
            inode.0 as i64,
            NodeKind::RegularFile.as_db_i64(),
        ],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, parent.0 as i64],
    )
    .map_err(sqlite_err)?;
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;

    let created = CachedInode {
        attr: FileAttr {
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
        write_generation: 0,
    };

    (handle_hooks.reserve_on_create)(inode);

    let mutations = vec![
        CacheMutation::UpdateInode(created.clone()),
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded, Some((inode, NodeKind::RegularFile))),
    ];
    Ok((WriteOutcome::Attr(created), mutations))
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
    let folded = fold_filename(name, case_policy);

    let exists: Option<i64> = conn
        .query_row(
            "SELECT child_inode FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![parent.0 as i64, &folded],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if exists.is_some() {
        return Err(VfsError::AlreadyExists);
    }

    let (inode, cookie) = alloc_inode_and_cookie(conn)?;
    let clean_mode = mode & 0o7777;
    conn.execute(
        "INSERT INTO inodes (
            inode, kind, mode, uid, gid, nlink, size,
            committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
            has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
            atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, 2, 0,
            0, ?6, ?7, 1,
            0, 0, 0, 0, 0,
            ?6, ?6, ?6, ?6, 0, 0, 1
        )",
        params![
            inode.0 as i64,
            NodeKind::Directory.as_db_i64(),
            i64::from(clean_mode),
            i64::from(owner.uid),
            i64::from(owner.gid),
            now_ns,
            STORAGE_KIND_INLINE,
        ],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            cookie as i64,
            parent.0 as i64,
            name,
            &folded,
            inode.0 as i64,
            NodeKind::Directory.as_db_i64(),
        ],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "UPDATE inodes SET nlink = nlink + 1, mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, parent.0 as i64],
    )
    .map_err(sqlite_err)?;
    parent_entry.attr.nlink += 1;
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;

    let created = CachedInode {
        attr: FileAttr {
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
        write_generation: 0,
    };

    let mutations = vec![
        CacheMutation::UpdateInode(created.clone()),
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded, Some((inode, NodeKind::Directory))),
    ];
    Ok((WriteOutcome::Attr(created), mutations))
}

fn op_setattr(
    conn: &Connection,
    inode: InodeId,
    set: SetAttr,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;

    let mut size_changed = false;
    if let Some(new_size) = set.size {
        require_regular_file(entry.attr.kind, "truncate")?;
        if new_size > INLINE_MAX_BYTES as u64 {
            return Err(VfsError::FileTooLarge);
        }

        let mut payload: Vec<u8> = conn
            .query_row(
                "SELECT data FROM inline_payloads WHERE inode = ?1",
                [inode.0 as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_err)?
            .unwrap_or_default();
        payload.resize(new_size as usize, 0);
        conn.execute(
            "INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)",
            params![inode.0 as i64, &payload],
        )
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
        conn.execute(
            "UPDATE inodes
             SET mode = ?1, uid = ?2, gid = ?3, size = ?4,
                 committed_size = ?4, committed_mtime_ns = ?5,
                 committed_storage_kind = ?6, ever_committed = 1,
                 write_generation = ?7,
                 atime_ns = ?8, mtime_ns = ?5, ctime_ns = ?9, crtime_ns = ?10, flags = ?11
             WHERE inode = ?12",
            params![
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
            ],
        )
        .map_err(sqlite_err)?;
    } else {
        // DESIGN.md §3.1 & §8: non-size metadata updates (chmod/chown/utimens/flags)
        // must preserve `committed_*`, `ever_committed`, and `write_generation`.
        conn.execute(
            "UPDATE inodes
             SET mode = ?1, uid = ?2, gid = ?3,
                 atime_ns = ?4, mtime_ns = ?5, ctime_ns = ?6, crtime_ns = ?7, flags = ?8
             WHERE inode = ?9",
            params![
                i64::from(entry.attr.mode),
                i64::from(entry.attr.owner.uid),
                i64::from(entry.attr.owner.gid),
                entry.attr.atime_ns,
                entry.attr.mtime_ns,
                entry.attr.ctime_ns,
                entry.attr.crtime_ns,
                i64::from(entry.attr.flags.bits()),
                inode.0 as i64,
            ],
        )
        .map_err(sqlite_err)?;
    }

    Ok((
        WriteOutcome::Attr(entry.clone()),
        vec![CacheMutation::UpdateInode(entry)],
    ))
}

fn op_truncate_on_open(
    conn: &Connection,
    inode: InodeId,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;
    require_regular_file(entry.attr.kind, "truncate")?;
    conn.execute(
        "INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)",
        params![inode.0 as i64, &[] as &[u8]],
    )
    .map_err(sqlite_err)?;
    entry.attr.size = 0;
    entry.attr.mtime_ns = now_ns;
    entry.attr.ctime_ns = now_ns;
    entry.write_generation += 1;
    conn.execute(
        "UPDATE inodes
         SET size = 0, committed_size = 0, committed_mtime_ns = ?1,
             committed_storage_kind = ?2, ever_committed = 1,
             write_generation = ?3, mtime_ns = ?1, ctime_ns = ?1
         WHERE inode = ?4",
        params![
            now_ns,
            STORAGE_KIND_INLINE,
            entry.write_generation as i64,
            inode.0 as i64,
        ],
    )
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
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;
    require_regular_file(entry.attr.kind, "write to")?;
    if data.is_empty() {
        return Ok((WriteOutcome::Written(0), Vec::new()));
    }

    let mut payload: Vec<u8> = conn
        .query_row(
            "SELECT data FROM inline_payloads WHERE inode = ?1",
            [inode.0 as i64],
            |r| r.get(0),
        )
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

    conn.execute(
        "INSERT OR REPLACE INTO inline_payloads (inode, data) VALUES (?1, ?2)",
        params![inode.0 as i64, &payload],
    )
    .map_err(sqlite_err)?;

    let new_size = payload.len() as u64;
    entry.attr.size = new_size;
    entry.attr.mtime_ns = now_ns;
    entry.attr.ctime_ns = now_ns;
    entry.write_generation += 1;

    conn.execute(
        "UPDATE inodes
         SET size = ?1, committed_size = ?1, committed_mtime_ns = ?2,
             committed_storage_kind = ?3, ever_committed = 1,
             write_generation = ?4, mtime_ns = ?2, ctime_ns = ?2
         WHERE inode = ?5",
        params![
            new_size as i64,
            now_ns,
            STORAGE_KIND_INLINE,
            entry.write_generation as i64,
            inode.0 as i64,
        ],
    )
    .map_err(sqlite_err)?;

    Ok((
        WriteOutcome::Written(data.len() as u32),
        vec![CacheMutation::UpdateInode(entry)],
    ))
}

fn op_unlink(
    conn: &Connection,
    case_policy: CasePolicy,
    retain_if_open: &RetainIfOpen,
    parent: InodeId,
    name: &str,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut parent_entry = require_dir(conn, parent)?;
    let folded = fold_filename(name, case_policy);

    let (child_id, child_kind): (i64, i64) = conn
        .query_row(
            "SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![parent.0 as i64, &folded],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)?;

    if NodeKind::try_from_db_i64(child_kind)? == NodeKind::Directory {
        return Err(VfsError::IsDirectory);
    }

    let child_inode = InodeId(child_id as u64);
    conn.execute(
        "DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        params![parent.0 as i64, &folded],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, parent.0 as i64],
    )
    .map_err(sqlite_err)?;
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;

    let mut mutations = vec![
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded, None),
    ];

    if let Some(mut child) = query_inode(conn, child_inode)? {
        let new_nlink = child.attr.nlink.saturating_sub(1);
        child.attr.nlink = new_nlink;
        child.attr.ctime_ns = now_ns;

        if new_nlink == 0 && !retain_if_open(child_inode) {
            delete_inode_completely(conn, child_inode)?;
            mutations.push(CacheMutation::InvalidateInode(child_inode));
        } else {
            conn.execute(
                "UPDATE inodes SET nlink = ?1, ctime_ns = ?2 WHERE inode = ?3",
                params![i64::from(new_nlink), now_ns, child_inode.0 as i64],
            )
            .map_err(sqlite_err)?;
            mutations.push(CacheMutation::UpdateInode(child));
        }
    }

    Ok((WriteOutcome::Unit, mutations))
}

fn op_rmdir(
    conn: &Connection,
    case_policy: CasePolicy,
    retain_if_open: &RetainIfOpen,
    parent: InodeId,
    name: &str,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut parent_entry = require_dir(conn, parent)?;
    let folded = fold_filename(name, case_policy);

    let (child_id, child_kind): (i64, i64) = conn
        .query_row(
            "SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![parent.0 as i64, &folded],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)?;

    if NodeKind::try_from_db_i64(child_kind)? != NodeKind::Directory {
        return Err(VfsError::NotDirectory);
    }

    let child_inode = InodeId(child_id as u64);
    let has_child: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM dentries WHERE parent_inode = ?1 LIMIT 1",
            [child_inode.0 as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if has_child.is_some() {
        return Err(VfsError::NotEmpty);
    }

    conn.execute(
        "DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
        params![parent.0 as i64, &folded],
    )
    .map_err(sqlite_err)?;

    parent_entry.attr.nlink = parent_entry.attr.nlink.saturating_sub(1);
    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;
    conn.execute(
        "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
        params![i64::from(parent_entry.attr.nlink), now_ns, parent.0 as i64],
    )
    .map_err(sqlite_err)?;

    let mut mutations = vec![
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded, None),
    ];

    if retain_if_open(child_inode) {
        conn.execute(
            "UPDATE inodes SET nlink = 0, ctime_ns = ?1 WHERE inode = ?2",
            params![now_ns, child_inode.0 as i64],
        )
        .map_err(sqlite_err)?;
        mutations.push(CacheMutation::InvalidateInode(child_inode));
    } else {
        delete_inode_completely(conn, child_inode)?;
        mutations.push(CacheMutation::InvalidateInode(child_inode));
    }

    Ok((WriteOutcome::Unit, mutations))
}

fn is_ancestor_of(
    conn: &Connection,
    candidate_ancestor: InodeId,
    mut current: InodeId,
) -> Result<bool, VfsError> {
    loop {
        if current == candidate_ancestor {
            return Ok(true);
        }
        if current == ROOT_INODE {
            return Ok(false);
        }
        let parent: Option<i64> = conn
            .query_row(
                "SELECT parent_inode FROM dentries WHERE child_inode = ?1 LIMIT 1",
                [current.0 as i64],
                |r| r.get(0),
            )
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
    retain_if_open: &RetainIfOpen,
    parent: InodeId,
    name: &str,
    new_parent: InodeId,
    new_name: &str,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut src_parent_entry = require_dir(conn, parent)?;
    let mut dst_parent_entry = if new_parent == parent {
        src_parent_entry.clone()
    } else {
        require_dir(conn, new_parent)?
    };

    let src_folded = fold_filename(name, case_policy);
    let dst_folded = fold_filename(new_name, case_policy);

    let (src_cookie, src_id, src_kind_raw, src_stored_name): (i64, i64, i64, String) = conn
        .query_row(
            "SELECT cookie, child_inode, child_kind, name
             FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![parent.0 as i64, &src_folded],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(sqlite_err)?
        .ok_or(VfsError::NotFound)?;

    let src_inode = InodeId(src_id as u64);
    let src_kind = NodeKind::try_from_db_i64(src_kind_raw)?;

    // Same-entry or case-only / spelling-only rename within the same directory
    if parent == new_parent && src_folded == dst_folded {
        if src_stored_name == new_name {
            return Ok((WriteOutcome::Unit, Vec::new()));
        }
        conn.execute(
            "UPDATE dentries SET name = ?1 WHERE cookie = ?2",
            params![new_name, src_cookie],
        )
        .map_err(sqlite_err)?;
        conn.execute(
            "UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2",
            params![now_ns, parent.0 as i64],
        )
        .map_err(sqlite_err)?;
        conn.execute(
            "UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2",
            params![now_ns, src_inode.0 as i64],
        )
        .map_err(sqlite_err)?;
        src_parent_entry.attr.mtime_ns = now_ns;
        src_parent_entry.attr.ctime_ns = now_ns;
        return Ok((
            WriteOutcome::Unit,
            vec![
                CacheMutation::UpdateInode(src_parent_entry),
                CacheMutation::InvalidateInode(src_inode),
            ],
        ));
    }

    // Reject moving a directory into itself or any descendant
    if src_kind == NodeKind::Directory && is_ancestor_of(conn, src_inode, new_parent)? {
        return Err(VfsError::InvalidArgument(
            "cannot move directory into itself or a descendant".into(),
        ));
    }

    let mut mutations = Vec::new();

    // Check destination conflict
    let dst_existing: Option<(i64, i64)> = conn
        .query_row(
            "SELECT child_inode, child_kind FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![new_parent.0 as i64, &dst_folded],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    if let Some((dst_id, dst_kind_raw)) = dst_existing {
        let dst_inode = InodeId(dst_id as u64);
        let dst_kind = NodeKind::try_from_db_i64(dst_kind_raw)?;

        // POSIX: renaming a hardlink onto another hardlink of the same inode is a no-op
        if dst_inode == src_inode {
            return Ok((WriteOutcome::Unit, Vec::new()));
        }

        match (src_kind, dst_kind) {
            (NodeKind::Directory, NodeKind::Directory) => {
                let has_child: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM dentries WHERE parent_inode = ?1 LIMIT 1",
                        [dst_inode.0 as i64],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(sqlite_err)?;
                if has_child.is_some() {
                    return Err(VfsError::NotEmpty);
                }
                conn.execute(
                    "DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
                    params![new_parent.0 as i64, &dst_folded],
                )
                .map_err(sqlite_err)?;
                dst_parent_entry.attr.nlink = dst_parent_entry.attr.nlink.saturating_sub(1);
                if new_parent == parent {
                    src_parent_entry.attr.nlink = dst_parent_entry.attr.nlink;
                }
                if retain_if_open(dst_inode) {
                    conn.execute(
                        "UPDATE inodes SET nlink = 0, ctime_ns = ?1 WHERE inode = ?2",
                        params![now_ns, dst_inode.0 as i64],
                    )
                    .map_err(sqlite_err)?;
                } else {
                    delete_inode_completely(conn, dst_inode)?;
                }
                mutations.push(CacheMutation::InvalidateInode(dst_inode));
            }
            (NodeKind::Directory, _) => return Err(VfsError::NotDirectory),
            (_, NodeKind::Directory) => return Err(VfsError::IsDirectory),
            (_, _) => {
                conn.execute(
                    "DELETE FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
                    params![new_parent.0 as i64, &dst_folded],
                )
                .map_err(sqlite_err)?;
                if let Some(mut dst_entry) = query_inode(conn, dst_inode)? {
                    let new_nlink = dst_entry.attr.nlink.saturating_sub(1);
                    dst_entry.attr.nlink = new_nlink;
                    dst_entry.attr.ctime_ns = now_ns;
                    if new_nlink == 0 && !retain_if_open(dst_inode) {
                        delete_inode_completely(conn, dst_inode)?;
                        mutations.push(CacheMutation::InvalidateInode(dst_inode));
                    } else {
                        conn.execute(
                            "UPDATE inodes SET nlink = ?1, ctime_ns = ?2 WHERE inode = ?3",
                            params![i64::from(new_nlink), now_ns, dst_inode.0 as i64],
                        )
                        .map_err(sqlite_err)?;
                        mutations.push(CacheMutation::UpdateInode(dst_entry));
                    }
                }
            }
        }
    }

    // Remove old dentry and insert new dentry with a fresh monotonic cookie
    conn.execute("DELETE FROM dentries WHERE cookie = ?1", [src_cookie])
        .map_err(sqlite_err)?;
    let new_cookie = alloc_cookie(conn)?;
    conn.execute(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            new_cookie as i64,
            new_parent.0 as i64,
            new_name,
            &dst_folded,
            src_inode.0 as i64,
            src_kind.as_db_i64(),
        ],
    )
    .map_err(sqlite_err)?;

    if src_kind == NodeKind::Directory && parent != new_parent {
        src_parent_entry.attr.nlink = src_parent_entry.attr.nlink.saturating_sub(1);
        dst_parent_entry.attr.nlink += 1;
    }

    if parent == new_parent {
        dst_parent_entry.attr.mtime_ns = now_ns;
        dst_parent_entry.attr.ctime_ns = now_ns;
        conn.execute(
            "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
            params![
                i64::from(dst_parent_entry.attr.nlink),
                now_ns,
                parent.0 as i64
            ],
        )
        .map_err(sqlite_err)?;
        mutations.push(CacheMutation::UpdateInode(dst_parent_entry));
    } else {
        src_parent_entry.attr.mtime_ns = now_ns;
        src_parent_entry.attr.ctime_ns = now_ns;
        dst_parent_entry.attr.mtime_ns = now_ns;
        dst_parent_entry.attr.ctime_ns = now_ns;
        conn.execute(
            "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
            params![
                i64::from(src_parent_entry.attr.nlink),
                now_ns,
                parent.0 as i64
            ],
        )
        .map_err(sqlite_err)?;
        conn.execute(
            "UPDATE inodes SET nlink = ?1, mtime_ns = ?2, ctime_ns = ?2 WHERE inode = ?3",
            params![
                i64::from(dst_parent_entry.attr.nlink),
                now_ns,
                new_parent.0 as i64
            ],
        )
        .map_err(sqlite_err)?;
        mutations.push(CacheMutation::UpdateInode(src_parent_entry));
        mutations.push(CacheMutation::UpdateInode(dst_parent_entry));
    }

    conn.execute(
        "UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, src_inode.0 as i64],
    )
    .map_err(sqlite_err)?;
    mutations.push(CacheMutation::InvalidateInode(src_inode));
    mutations.push(CacheMutation::UpdateDentry(parent, src_folded, None));
    mutations.push(CacheMutation::UpdateDentry(
        new_parent,
        dst_folded,
        Some((src_inode, src_kind)),
    ));

    Ok((WriteOutcome::Unit, mutations))
}

fn op_link(
    conn: &Connection,
    case_policy: CasePolicy,
    inode: InodeId,
    new_parent: InodeId,
    new_name: &str,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut target = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;
    if target.attr.kind == NodeKind::Directory {
        return Err(VfsError::PermissionDenied);
    }
    if target.attr.nlink == 0 {
        return Err(VfsError::NotFound);
    }

    let mut parent_entry = require_dir(conn, new_parent)?;
    let folded = fold_filename(new_name, case_policy);

    let exists: Option<i64> = conn
        .query_row(
            "SELECT child_inode FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![new_parent.0 as i64, &folded],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if exists.is_some() {
        return Err(VfsError::AlreadyExists);
    }

    let cookie = alloc_cookie(conn)?;
    conn.execute(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            cookie as i64,
            new_parent.0 as i64,
            new_name,
            &folded,
            inode.0 as i64,
            target.attr.kind.as_db_i64(),
        ],
    )
    .map_err(sqlite_err)?;

    target.attr.nlink += 1;
    target.attr.ctime_ns = now_ns;
    conn.execute(
        "UPDATE inodes SET nlink = ?1, ctime_ns = ?2 WHERE inode = ?3",
        params![i64::from(target.attr.nlink), now_ns, inode.0 as i64],
    )
    .map_err(sqlite_err)?;

    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;
    conn.execute(
        "UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, new_parent.0 as i64],
    )
    .map_err(sqlite_err)?;

    let mutations = vec![
        CacheMutation::UpdateInode(target.clone()),
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(new_parent, folded, Some((inode, target.attr.kind))),
    ];
    Ok((WriteOutcome::Attr(target), mutations))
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
    let folded = fold_filename(name, case_policy);

    let exists: Option<i64> = conn
        .query_row(
            "SELECT child_inode FROM dentries WHERE parent_inode = ?1 AND name_folded = ?2",
            params![parent.0 as i64, &folded],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if exists.is_some() {
        return Err(VfsError::AlreadyExists);
    }

    let (inode, cookie) = alloc_inode_and_cookie(conn)?;
    let size = target.len() as u64;
    conn.execute(
        "INSERT INTO inodes (
            inode, kind, mode, uid, gid, nlink, size,
            committed_size, committed_mtime_ns, committed_storage_kind, ever_committed,
            has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation,
            atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, 1, ?6,
            ?6, ?7, ?8, 1,
            0, 0, 0, 0, 0,
            ?7, ?7, ?7, ?7, 0, 0, 1
        )",
        params![
            inode.0 as i64,
            NodeKind::Symlink.as_db_i64(),
            0o777i64,
            i64::from(owner.uid),
            i64::from(owner.gid),
            size as i64,
            now_ns,
            STORAGE_KIND_INLINE,
        ],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "INSERT INTO symlinks (inode, target) VALUES (?1, ?2)",
        params![inode.0 as i64, target],
    )
    .map_err(sqlite_err)?;

    conn.execute(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            cookie as i64,
            parent.0 as i64,
            name,
            &folded,
            inode.0 as i64,
            NodeKind::Symlink.as_db_i64(),
        ],
    )
    .map_err(sqlite_err)?;

    parent_entry.attr.mtime_ns = now_ns;
    parent_entry.attr.ctime_ns = now_ns;
    conn.execute(
        "UPDATE inodes SET mtime_ns = ?1, ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, parent.0 as i64],
    )
    .map_err(sqlite_err)?;

    let created = CachedInode {
        attr: FileAttr {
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
        write_generation: 0,
    };

    let mutations = vec![
        CacheMutation::UpdateInode(created.clone()),
        CacheMutation::UpdateInode(parent_entry),
        CacheMutation::UpdateDentry(parent, folded, Some((inode, NodeKind::Symlink))),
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
    let mut entry = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM xattrs WHERE inode = ?1 AND name = ?2",
            params![inode.0 as i64, name],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    match (flags, exists.is_some()) {
        (XattrFlags::Create, true) => return Err(VfsError::AlreadyExists),
        (XattrFlags::Replace, false) => return Err(VfsError::NoData),
        _ => {}
    }

    conn.execute(
        "INSERT OR REPLACE INTO xattrs (inode, name, value) VALUES (?1, ?2, ?3)",
        params![inode.0 as i64, name, value],
    )
    .map_err(sqlite_err)?;

    entry.attr.ctime_ns = now_ns;
    conn.execute(
        "UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, inode.0 as i64],
    )
    .map_err(sqlite_err)?;

    Ok((WriteOutcome::Unit, vec![CacheMutation::UpdateInode(entry)]))
}

fn op_removexattr(
    conn: &Connection,
    inode: InodeId,
    name: &str,
    now_ns: i64,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    let mut entry = query_inode(conn, inode)?.ok_or(VfsError::NotFound)?;
    let changed = conn
        .execute(
            "DELETE FROM xattrs WHERE inode = ?1 AND name = ?2",
            params![inode.0 as i64, name],
        )
        .map_err(sqlite_err)?;
    if changed == 0 {
        return Err(VfsError::NoData);
    }

    entry.attr.ctime_ns = now_ns;
    conn.execute(
        "UPDATE inodes SET ctime_ns = ?1 WHERE inode = ?2",
        params![now_ns, inode.0 as i64],
    )
    .map_err(sqlite_err)?;

    Ok((WriteOutcome::Unit, vec![CacheMutation::UpdateInode(entry)]))
}

fn op_sweep_if_unlinked(
    conn: &Connection,
    retain_if_open: &RetainIfOpen,
    inode: InodeId,
) -> Result<(WriteOutcome, Vec<CacheMutation>), VfsError> {
    if retain_if_open(inode) {
        return Ok((WriteOutcome::Unit, Vec::new()));
    }
    let Some(entry) = query_inode(conn, inode)? else {
        return Ok((WriteOutcome::Unit, Vec::new()));
    };
    if entry.attr.nlink == 0 {
        delete_inode_completely(conn, inode)?;
        return Ok((
            WriteOutcome::Unit,
            vec![CacheMutation::InvalidateInode(inode)],
        ));
    }
    Ok((WriteOutcome::Unit, Vec::new()))
}

fn sqlite_err(err: rusqlite::Error) -> VfsError {
    VfsError::Io(format!("sqlite error: {err}"))
}

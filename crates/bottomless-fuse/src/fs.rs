//! `fuser::Filesystem` implementation backed by `bottomless-core`'s [`Vfs`] seam.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::future::Future;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bottomless_core::clock::Clock;
use bottomless_core::vfs::{
    ByteRangeLock, ByteRangeLockKind, DEFAULT_VIRTUAL_CAPACITY_BYTES, FileAttr as VfsFileAttr,
    FileHandle as VfsFileHandle, FlockKind, FlockOp, InodeFlags, InodeId,
    LockOwner as VfsLockOwner, NodeKind, OpenFlags as VfsOpenFlags, OwnerUpdate, PrincipalId,
    ROOT_INODE, ReadOutcome, SetAttr, StatFs, VFS_BLOCK_SIZE, Vfs, VfsError, XattrFlags,
};
use fuser::{
    AccessFlags, BsdFileFlags, Errno, FileAttr as FuseFileAttr, FileHandle as FuseFileHandle,
    FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags, KernelConfig,
    LockOwner as FuseLockOwner, OpenAccMode, OpenFlags as FuseOpenFlags, Owner, RenameFlags,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry,
    ReplyLock, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow, WriteFlags,
};
use parking_lot::{Mutex, RwLock};

use crate::MountConfig;
use crate::error::{MountError, vfs_error_to_errno};
use crate::platform::{local_available_bytes, local_fs_stats};

/// Default entry and attribute cache TTL (`60s` per `DESIGN.md` §9).
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// Default Linux dirty-page writeback headroom reserved before hard `ENOSPC` (`1 GiB`).
pub const DEFAULT_LINUX_WRITEBACK_HEADROOM_BYTES: u64 = 1024 * 1024 * 1024;

/// Minimum host free-space safety floor (`5 GiB` per `DESIGN.md` §6).
pub const DEFAULT_ENOSPC_FLOOR_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Requested `max_readahead` and `max_write` (`1 MiB` on Linux, `4 MiB` on macOS).
#[cfg(target_os = "macos")]
pub const DEFAULT_MAX_IO_BYTES: u32 = 4 * 1024 * 1024;
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_MAX_IO_BYTES: u32 = 1024 * 1024;

/// Requested `max_background` (`128` for deep async readahead & concurrent ops).
pub const DEFAULT_MAX_BACKGROUND: u16 = 128;

/// Requested `congestion_threshold` (`96`).
pub const DEFAULT_CONGESTION_THRESHOLD: u16 = 96;

/// Cache TTL for host `statvfs` probes inside `SpaceBudget::for_data_dir` (`250 ms`).
const STATFS_FREE_CACHE_TTL_NS: u64 = 250_000_000;

const WRITE_GEN_SHARDS: usize = 64;
const SECURITY_CAPABILITY_XATTR: &[u8] = b"security.capability";

/// Compute `host_free_floor_bytes = max(5 GiB, 5% host fs)` per `DESIGN.md` §6.
pub const fn compute_host_free_floor_bytes(host_total_bytes: u64) -> u64 {
    let five_percent = host_total_bytes / 20;
    if five_percent > DEFAULT_ENOSPC_FLOOR_BYTES {
        five_percent
    } else {
        DEFAULT_ENOSPC_FLOOR_BYTES
    }
}

/// 64-way sharded tracker of last-seen `inodes.write_generation` per inode, used to
/// conditionally set [`FopenFlags::FOPEN_KEEP_CACHE`] on `open()`.
#[derive(Debug)]
pub struct WriteGenTracker {
    shards: [Mutex<HashMap<InodeId, u64>>; WRITE_GEN_SHARDS],
}

impl Default for WriteGenTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WriteGenTracker {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }

    fn shard_index(inode: InodeId) -> usize {
        // Fibonacci hash mix across the 64 shards.
        ((inode.0.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 58) as usize
    }

    /// Record `write_gen` and return `true` if the inode was previously observed at the
    /// exact same `write_gen` (meaning kernel page cache contents are still valid).
    pub fn should_keep_cache(&self, inode: InodeId, write_gen: u64) -> bool {
        let mut shard = self.shards[Self::shard_index(inode)].lock();
        match shard.insert(inode, write_gen) {
            Some(prev) => prev == write_gen,
            None => false,
        }
    }

    /// Record the initial `write_gen` for a newly created inode.
    pub fn record(&self, inode: InodeId, write_gen: u64) {
        let mut shard = self.shards[Self::shard_index(inode)].lock();
        shard.insert(inode, write_gen);
    }

    /// Remove tracking state for an evicted/forgotten inode.
    pub fn forget(&self, inode: InodeId) {
        let mut shard = self.shards[Self::shard_index(inode)].lock();
        shard.remove(&inode);
    }
}

/// Callback returning currently available bytes on the local cache filesystem.
pub type LocalFreeBytesFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Virtual capacity and local `ENOSPC` / writeback-headroom budget used by `statfs`.
pub struct SpaceBudget {
    virtual_capacity_bytes: u64,
    enospc_floor_bytes: u64,
    writeback_headroom_bytes: u64,
    local_free_bytes: LocalFreeBytesFn,
    cache_ttl_ns: u64,
    epoch_start: Instant,
    cached_free_bytes: AtomicU64,
    cached_at_ns: AtomicU64,
}

impl std::fmt::Debug for SpaceBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceBudget")
            .field("virtual_capacity_bytes", &self.virtual_capacity_bytes)
            .field("enospc_floor_bytes", &self.enospc_floor_bytes)
            .field("writeback_headroom_bytes", &self.writeback_headroom_bytes)
            .finish_non_exhaustive()
    }
}

impl SpaceBudget {
    pub fn new(
        virtual_capacity_bytes: u64,
        enospc_floor_bytes: u64,
        writeback_headroom_bytes: u64,
        local_free_bytes: LocalFreeBytesFn,
    ) -> Self {
        Self {
            virtual_capacity_bytes,
            enospc_floor_bytes,
            writeback_headroom_bytes,
            local_free_bytes,
            cache_ttl_ns: 0,
            epoch_start: Instant::now(),
            cached_free_bytes: AtomicU64::new(u64::MAX),
            cached_at_ns: AtomicU64::new(0),
        }
    }

    /// Construct a default `SpaceBudget` probing `data_dir` via `statvfs` (amortized over 250ms)
    /// with `host_free_floor_bytes = max(5 GiB, 5% host fs)` (or unlimited if `data_dir` is unset).
    pub fn for_data_dir(data_dir: Option<&Path>) -> Self {
        let writeback_headroom = if cfg!(target_os = "linux") {
            DEFAULT_LINUX_WRITEBACK_HEADROOM_BYTES
        } else {
            0
        };
        let (floor, free_fn, ttl): (u64, LocalFreeBytesFn, u64) = match data_dir {
            Some(dir) => {
                let floor = local_fs_stats(dir)
                    .map(|s| compute_host_free_floor_bytes(s.total_bytes))
                    .unwrap_or(DEFAULT_ENOSPC_FLOOR_BYTES);
                let path = dir.to_path_buf();
                (
                    floor,
                    Arc::new(move || local_available_bytes(&path).unwrap_or(u64::MAX)),
                    STATFS_FREE_CACHE_TTL_NS,
                )
            }
            None => (DEFAULT_ENOSPC_FLOOR_BYTES, Arc::new(|| u64::MAX), 0),
        };
        let mut budget = Self::new(
            DEFAULT_VIRTUAL_CAPACITY_BYTES,
            floor,
            writeback_headroom,
            free_fn,
        );
        budget.cache_ttl_ns = ttl;
        budget
    }

    /// Configured local `ENOSPC` safety floor in bytes.
    pub const fn enospc_floor_bytes(&self) -> u64 {
        self.enospc_floor_bytes
    }

    #[inline]
    fn probe_local_free_bytes(&self) -> u64 {
        if self.cache_ttl_ns == 0 {
            return (self.local_free_bytes)();
        }
        let now_ns = self.epoch_start.elapsed().as_nanos() as u64;
        let last_ns = self.cached_at_ns.load(Ordering::Acquire);
        if last_ns != 0 && now_ns.saturating_sub(last_ns) < self.cache_ttl_ns {
            return self.cached_free_bytes.load(Ordering::Relaxed);
        }
        let fresh = (self.local_free_bytes)();
        self.cached_free_bytes.store(fresh, Ordering::Relaxed);
        self.cached_at_ns.store(now_ns.max(1), Ordering::Release);
        fresh
    }

    /// Returns `true` when the local cache filesystem is at or below
    /// `enospc_floor_bytes + writeback_headroom_bytes`.
    pub fn is_at_enospc_floor(&self) -> bool {
        let effective_floor = self
            .enospc_floor_bytes
            .saturating_add(self.writeback_headroom_bytes);
        self.probe_local_free_bytes() <= effective_floor
    }

    /// Adjust `Vfs::statfs` output to report virtual capacity (`1 PiB` default) while
    /// dropping `bavail` to `0` when the local cache hits its `ENOSPC` safety floor
    /// (including Linux writeback headroom).
    pub fn adjust_statfs(&self, mut stat: StatFs) -> StatFs {
        let bsize = u64::from(if stat.bsize == 0 {
            VFS_BLOCK_SIZE
        } else {
            stat.bsize
        });
        let virtual_blocks = self.virtual_capacity_bytes / bsize;
        stat.blocks = virtual_blocks;
        stat.bfree = virtual_blocks;
        stat.bavail = if self.is_at_enospc_floor() {
            0
        } else {
            virtual_blocks
        };
        stat
    }
}

/// Owned Tokio runtime wrapper that avoids panicking if dropped inside an async context
/// (for example when `mount_volume` fails inside an `async fn` and drops `BottomlessFs`).
struct RemoteRuntime(Option<tokio::runtime::Runtime>);

impl RemoteRuntime {
    fn new(rt: tokio::runtime::Runtime) -> Self {
        Self(Some(rt))
    }

    fn as_runtime(&self) -> &tokio::runtime::Runtime {
        self.0
            .as_ref()
            .expect("RemoteRuntime is always populated until Drop")
    }
}

impl Drop for RemoteRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
    }
}

/// FUSE filesystem adapter mapping `fuser` callbacks onto [`Vfs`].
///
/// Inline local operations run directly on `fuser`'s OS worker pool (`Config::n_threads`),
/// while [`BottomlessFs::spawn_remote`] provides a dedicated Tokio `remote_rt` (`2..4` threads)
/// ready to accept moved `Send + 'static` `Reply*` handles for non-blocking remote operations.
pub struct BottomlessFs {
    vfs: Arc<dyn Vfs>,
    clock: Arc<dyn Clock>,
    remote_rt: RemoteRuntime,
    write_gen_tracker: WriteGenTracker,
    /// 64-shard per-inode lock serializing `FUSE_WRITE_CACHE` mtime preservation against
    /// concurrent `FUSE_SETATTR(mtime)` under Linux `FUSE_WRITEBACK_CACHE`.
    mtime_locks: [Mutex<()>; WRITE_GEN_SHARDS],
    parent_map: [RwLock<HashMap<InodeId, InodeId>>; WRITE_GEN_SHARDS],
    space_budget: SpaceBudget,
    mount_uid: u32,
    mount_gid: u32,
    writeback_cache_enabled: AtomicBool,
    read_only: bool,
    fenced_flag: Option<Arc<AtomicBool>>,
    entry_ttl: Duration,
    attr_ttl: Duration,
}

impl std::fmt::Debug for BottomlessFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BottomlessFs")
            .field("read_only", &self.is_read_only())
            .field("mount_uid", &self.mount_uid)
            .field("mount_gid", &self.mount_gid)
            .field(
                "writeback_cache_enabled",
                &self.writeback_cache_enabled.load(Ordering::Relaxed),
            )
            .field("entry_ttl", &self.entry_ttl)
            .field("attr_ttl", &self.attr_ttl)
            .field("space_budget", &self.space_budget)
            .finish_non_exhaustive()
    }
}

impl BottomlessFs {
    /// Create a new [`BottomlessFs`] with a dedicated `2..4`-thread Tokio `remote_rt`.
    pub fn new(
        vfs: Arc<dyn Vfs>,
        clock: Arc<dyn Clock>,
        config: MountConfig,
    ) -> Result<Self, MountError> {
        let remote_threads = config.remote_worker_threads.clamp(2, 8);
        let remote_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(remote_threads)
            .thread_name("bottomless-remote")
            .enable_all()
            .build()
            .map_err(MountError::Runtime)?;

        let space_budget = match config.space_budget {
            Some(budget) => budget,
            None => SpaceBudget::for_data_dir(config.data_dir.as_deref()),
        };

        let mount_uid = unsafe { libc::geteuid() };
        let mount_gid = unsafe { libc::getegid() };

        let parent_map: [RwLock<HashMap<InodeId, InodeId>>; WRITE_GEN_SHARDS] =
            std::array::from_fn(|_| RwLock::new(HashMap::new()));
        parent_map[WriteGenTracker::shard_index(ROOT_INODE)]
            .write()
            .insert(ROOT_INODE, ROOT_INODE);

        // Wire `remote_rt`'s persistent handle into `Vfs` so inline cached/hydrated reads on
        // `fuser-{i}` OS threads can still spawn background sequential prefetch onto `remote_rt`.
        vfs.attach_remote_runtime(remote_rt.handle().clone());

        Ok(Self {
            vfs,
            clock,
            remote_rt: RemoteRuntime::new(remote_rt),
            write_gen_tracker: WriteGenTracker::new(),
            mtime_locks: std::array::from_fn(|_| Mutex::new(())),
            parent_map,
            space_budget,
            mount_uid,
            mount_gid,
            writeback_cache_enabled: AtomicBool::new(false),
            read_only: config.read_only,
            fenced_flag: config.fenced_flag.clone(),
            entry_ttl: config.entry_ttl,
            attr_ttl: config.attr_ttl,
        })
    }

    /// Reference to the dedicated Tokio `remote_rt`.
    pub fn remote_runtime(&self) -> &tokio::runtime::Runtime {
        self.remote_rt.as_runtime()
    }

    /// Spawn a non-blocking remote operation onto the dedicated Tokio `remote_rt`.
    ///
    /// `fuser`'s `Reply*` handles are `Send + 'static` and can be moved directly into `fut`.
    pub fn spawn_remote<F>(&self, fut: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.remote_rt.as_runtime().spawn(fut)
    }

    /// Toggle writeback-cache mode (set automatically during `Filesystem::init` on Linux;
    /// exposed for cross-platform unit testing).
    pub fn set_writeback_cache_enabled(&self, enabled: bool) {
        self.writeback_cache_enabled
            .store(enabled, Ordering::Release);
    }

    /// Whether `FUSE_WRITEBACK_CACHE` is active on this mount.
    pub fn is_writeback_cache_enabled(&self) -> bool {
        self.writeback_cache_enabled.load(Ordering::Acquire)
    }

    /// Execute a `Vfs::write`, preserving kernel-driven `mtime_ns` when `FUSE_WRITEBACK_CACHE`
    /// is active and the write is a delayed page-cache flush (`FUSE_WRITE_CACHE`).
    pub fn write_preserving_mtime(
        &self,
        inode: InodeId,
        fh: VfsFileHandle,
        offset: u64,
        data: &[u8],
        is_writeback_flush: bool,
    ) -> Result<u32, VfsError> {
        let preserve_mtime = is_writeback_flush && self.is_writeback_cache_enabled();
        let _mtime_guard = if preserve_mtime {
            Some(self.mtime_locks[(inode.0 as usize) & (WRITE_GEN_SHARDS - 1)].lock())
        } else {
            None
        };
        let prev_mtime_ns = if preserve_mtime {
            self.vfs.getattr(inode).ok().map(|a| a.mtime_ns)
        } else {
            None
        };

        let written = self.vfs.write(fh, offset, data)?;

        if let Some(prev_mtime) = prev_mtime_ns {
            let _ = self.vfs.setattr(
                inode,
                SetAttr {
                    mtime_ns: Some(prev_mtime),
                    ..Default::default()
                },
            );
        }

        Ok(written)
    }

    /// Honor `FUSE_HANDLE_KILLPRIV_V2`: strip suid/sgid (`0o6000`) and clear
    /// `security.capability` xattr (ignoring `VfsError::NoData`).
    pub fn clear_killpriv(&self, inode: InodeId) -> Result<(), VfsError> {
        let cur = self.vfs.getattr(inode)?;
        if (cur.mode & 0o6000) != 0 {
            self.vfs.setattr(
                inode,
                SetAttr {
                    mode: Some((cur.mode & 0o7777) & !0o6000),
                    ..Default::default()
                },
            )?;
        }
        self.clear_security_capability(inode)
    }

    fn clear_security_capability(&self, inode: InodeId) -> Result<(), VfsError> {
        match self.vfs.removexattr(inode, SECURITY_CAPABILITY_XATTR) {
            Ok(()) | Err(VfsError::NoData) => Ok(()),
            Err(err) => Err(err),
        }
    }

    #[inline]
    fn record_parent(&self, child: InodeId, parent: InodeId) {
        let shard = &self.parent_map[WriteGenTracker::shard_index(child)];
        if shard.read().get(&child).copied() == Some(parent) {
            return;
        }
        shard.write().insert(child, parent);
    }

    #[inline]
    fn parent_of(&self, inode: InodeId) -> InodeId {
        self.parent_map[WriteGenTracker::shard_index(inode)]
            .read()
            .get(&inode)
            .copied()
            .unwrap_or(ROOT_INODE)
    }

    fn fuse_attr(&self, attr: &VfsFileAttr) -> FuseFileAttr {
        vfs_attr_to_fuse_for_mount(attr, self.mount_uid, self.mount_gid)
    }

    fn reply_entry(&self, attr: &VfsFileAttr, reply: ReplyEntry) {
        let fuse_attr = self.fuse_attr(attr);
        reply.entry_with_ttls(
            &self.attr_ttl,
            &self.entry_ttl,
            &fuse_attr,
            Generation(attr.generation),
        );
    }

    /// Returns `true` if mounted read-only or dynamically fenced by a remote `Lease` takeover.
    pub fn is_read_only(&self) -> bool {
        self.read_only
            || self
                .fenced_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn check_writable(&self) -> Result<(), Errno> {
        if self.is_read_only() {
            Err(Errno::EROFS)
        } else {
            Ok(())
        }
    }
}

impl Filesystem for BottomlessFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        let offered = config.capabilities();

        #[cfg(not(target_os = "macos"))]
        let desired = InitFlags::FUSE_WRITEBACK_CACHE
            | InitFlags::FUSE_HANDLE_KILLPRIV_V2
            | InitFlags::FUSE_DO_READDIRPLUS
            | InitFlags::FUSE_READDIRPLUS_AUTO
            | InitFlags::FUSE_ASYNC_READ
            | InitFlags::FUSE_ASYNC_DIO
            | InitFlags::FUSE_BIG_WRITES
            | InitFlags::FUSE_MAX_PAGES
            | InitFlags::FUSE_CACHE_SYMLINKS
            | InitFlags::FUSE_NO_OPENDIR_SUPPORT
            | InitFlags::FUSE_FLOCK_LOCKS
            | InitFlags::FUSE_POSIX_LOCKS
            | InitFlags::FUSE_ATOMIC_O_TRUNC
            | InitFlags::FUSE_PARALLEL_DIROPS;

        // Never negotiate FUSE_WRITEBACK_CACHE on macOS; enable concurrent per-node ops
        // (`FUSE_NODE_RWLOCK`), large writes (`FUSE_BIG_WRITES`), and `FUSE_FILE_OPS`.
        #[cfg(target_os = "macos")]
        let desired = InitFlags::FUSE_ASYNC_READ
            | InitFlags::FUSE_BIG_WRITES
            | InitFlags::FUSE_FILE_OPS
            | InitFlags::FUSE_NODE_RWLOCK
            | InitFlags::FUSE_FLOCK_LOCKS
            | InitFlags::FUSE_POSIX_LOCKS
            | InitFlags::FUSE_ATOMIC_O_TRUNC;

        let to_add = offered & desired;
        if !to_add.is_empty() && config.add_capabilities(to_add).is_ok() {
            #[cfg(not(target_os = "macos"))]
            if to_add.contains(InitFlags::FUSE_WRITEBACK_CACHE) {
                self.writeback_cache_enabled.store(true, Ordering::Release);
            }
        }

        if let Err(nearest) = config.set_max_readahead(DEFAULT_MAX_IO_BYTES) {
            let _ = config.set_max_readahead(nearest);
        }
        if let Err(nearest) = config.set_max_write(DEFAULT_MAX_IO_BYTES) {
            let _ = config.set_max_write(nearest);
        }
        let _ = config.set_max_background(DEFAULT_MAX_BACKGROUND);
        let _ = config.set_congestion_threshold(DEFAULT_CONGESTION_THRESHOLD);

        Ok(())
    }

    fn forget(&self, _req: &Request, ino: INodeNo, _nlookup: u64) {
        let inode = InodeId(ino.0);
        self.write_gen_tracker.forget(inode);
        if inode != ROOT_INODE {
            self.parent_map[WriteGenTracker::shard_index(inode)]
                .write()
                .remove(&inode);
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        match self.vfs.statfs() {
            Ok(stat) => {
                let adjusted = self.space_budget.adjust_statfs(stat);
                reply.statfs(
                    adjusted.blocks,
                    adjusted.bfree,
                    adjusted.bavail,
                    adjusted.files,
                    adjusted.ffree,
                    adjusted.bsize,
                    adjusted.namelen,
                    adjusted.frsize,
                );
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let parent_id = InodeId(parent.0);
        match self.vfs.lookup(parent_id, name.as_bytes()) {
            Ok(attr) => {
                self.record_parent(attr.inode, parent_id);
                self.reply_entry(&attr, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FuseFileHandle>, reply: ReplyAttr) {
        match self.vfs.getattr(InodeId(ino.0)) {
            Ok(attr) => reply.attr(&self.attr_ttl, &self.fuse_attr(&attr)),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        ctime: Option<SystemTime>,
        _fh: Option<FuseFileHandle>,
        crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }

        let inode = InodeId(ino.0);
        let now_ns = self.clock.now_ns();

        // Honor FUSE_HANDLE_KILLPRIV_V2: strip suid/sgid when requested by the kernel.
        let effective_mode = match (mode, kill_suid_gid) {
            (Some(m), true) => Some((m & 0o7777) & !0o6000),
            (Some(m), false) => Some(m & 0o7777),
            (None, true) => match self.vfs.getattr(inode) {
                Ok(cur) if (cur.mode & 0o6000) != 0 => Some((cur.mode & 0o7777) & !0o6000),
                Ok(_) => None,
                Err(err) => {
                    reply.error(vfs_error_to_errno(&err));
                    return;
                }
            },
            (None, false) => None,
        };

        let owner = if uid.is_some() || gid.is_some() {
            Some(OwnerUpdate { uid, gid })
        } else {
            None
        };

        let should_clear_cap = kill_suid_gid || owner.is_some() || size.is_some();

        let update = SetAttr {
            mode: effective_mode,
            owner,
            size,
            atime_ns: atime.map(|t| time_or_now_to_ns(t, now_ns)),
            mtime_ns: mtime.map(|t| time_or_now_to_ns(t, now_ns)),
            ctime_ns: ctime.map(system_time_to_ns),
            crtime_ns: crtime.map(system_time_to_ns),
            flags: flags.map(bsd_flags_to_inode_flags),
        };

        let _mtime_guard = if mtime.is_some() && self.is_writeback_cache_enabled() {
            Some(self.mtime_locks[(inode.0 as usize) & (WRITE_GEN_SHARDS - 1)].lock())
        } else {
            None
        };

        match self.vfs.setattr(inode, update) {
            Ok(attr) => {
                if should_clear_cap {
                    let _ = self.clear_security_capability(inode);
                }
                reply.attr(&self.attr_ttl, &self.fuse_attr(&attr));
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: FuseOpenFlags, reply: ReplyOpen) {
        match self.vfs.getattr(InodeId(ino.0)) {
            Ok(attr) if attr.kind == NodeKind::Directory => {
                reply.opened(FuseFileHandle(0), FopenFlags::FOPEN_CACHE_DIR);
            }
            Ok(_) => reply.error(Errno::ENOTDIR),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FuseFileHandle,
        _flags: FuseOpenFlags,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FuseFileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let dir_inode = InodeId(ino.0);
        let parent_inode = self.parent_of(dir_inode);

        if offset == 0 && reply.add(ino, 1, FileType::Directory, ".") {
            reply.ok();
            return;
        }
        if offset <= 1 && reply.add(INodeNo(parent_inode.0), 2, FileType::Directory, "..") {
            reply.ok();
            return;
        }

        let vfs_offset = offset.saturating_sub(2);
        match self.vfs.readdir(dir_inode, vfs_offset) {
            Ok(entries) => {
                for entry in entries {
                    self.record_parent(entry.inode, dir_inode);
                    let next_offset = entry.cookie.saturating_add(2);
                    if reply.add(
                        INodeNo(entry.inode.0),
                        next_offset,
                        node_kind_to_file_type(entry.kind),
                        &entry.name,
                    ) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn readdirplus(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FuseFileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let dir_inode = InodeId(ino.0);
        if offset <= 1 {
            let dir_attr = match self.vfs.getattr(dir_inode) {
                Ok(a) => a,
                Err(err) => {
                    reply.error(vfs_error_to_errno(&err));
                    return;
                }
            };
            if offset == 0 {
                let fuse_dir_attr = self.fuse_attr(&dir_attr);
                if reply.add_with_ttls(
                    ino,
                    1,
                    ".",
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_dir_attr,
                    Generation(dir_attr.generation),
                ) {
                    reply.ok();
                    return;
                }
            }
            let parent_inode = self.parent_of(dir_inode);
            let parent_attr = if parent_inode == dir_inode {
                dir_attr
            } else {
                self.vfs.getattr(parent_inode).unwrap_or(dir_attr)
            };
            let fuse_parent_attr = self.fuse_attr(&parent_attr);
            if reply.add_with_ttls(
                INodeNo(parent_inode.0),
                2,
                "..",
                &self.attr_ttl,
                &self.entry_ttl,
                &fuse_parent_attr,
                Generation(parent_attr.generation),
            ) {
                reply.ok();
                return;
            }
        }

        let vfs_offset = offset.saturating_sub(2);
        match self.vfs.readdirplus(dir_inode, vfs_offset) {
            Ok(entries) => {
                for item in entries {
                    self.record_parent(item.entry.inode, dir_inode);
                    let next_offset = item.entry.cookie.saturating_add(2);
                    let fuse_attr = self.fuse_attr(&item.attr);
                    if reply.add_with_ttls(
                        INodeNo(item.entry.inode.0),
                        next_offset,
                        &item.entry.name,
                        &self.attr_ttl,
                        &self.entry_ttl,
                        &fuse_attr,
                        Generation(item.attr.generation),
                    ) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: FuseOpenFlags,
        kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let strip_append = self.is_writeback_cache_enabled();
        let vfs_flags = translate_open_flags(flags.0, strip_append);
        if self.is_read_only()
            && (vfs_flags.contains(VfsOpenFlags::WRITE)
                || vfs_flags.contains(VfsOpenFlags::APPEND)
                || vfs_flags.contains(VfsOpenFlags::TRUNCATE))
        {
            reply.error(Errno::EROFS);
            return;
        }

        let inode = InodeId(ino.0);
        if kill_suid_gid {
            let _ = self.clear_killpriv(inode);
        } else if vfs_flags.contains(VfsOpenFlags::TRUNCATE) {
            let _ = self.clear_security_capability(inode);
        }

        match self.vfs.open(inode, vfs_flags) {
            Ok(opened) => {
                let mut fopen_flags = FopenFlags::empty();
                if self
                    .write_gen_tracker
                    .should_keep_cache(inode, opened.write_generation)
                {
                    fopen_flags |= FopenFlags::FOPEN_KEEP_CACHE;
                }
                reply.opened(FuseFileHandle(opened.fh.0), fopen_flags);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FuseFileHandle,
        offset: u64,
        size: u32,
        _flags: FuseOpenFlags,
        _lock_owner: Option<FuseLockOwner>,
        reply: ReplyData,
    ) {
        // Inline local read on the FUSE worker thread; Vfs::try_read_inline allows reading on any
        // valid open regular-file handle (including O_WRONLY) so Linux FUSE_WRITEBACK_CACHE RMW
        // page fills succeed. Only cold Hydrate misses move `ReplyData` to `remote_rt` (DESIGN.md §9).
        let vfs_fh = VfsFileHandle(fh.0);
        match self.vfs.try_read_inline(vfs_fh, offset, size) {
            Ok(ReadOutcome::Ready(data)) => reply.data(&data),
            Ok(ReadOutcome::NeedsHydrate(missing_chunks)) => {
                let vfs = self.vfs.clone();
                self.spawn_remote(async move {
                    match vfs
                        .read_cold_async(vfs_fh, offset, size, missing_chunks)
                        .await
                    {
                        Ok(data) => reply.data(&data),
                        Err(err) => reply.error(vfs_error_to_errno(&err)),
                    }
                });
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FuseFileHandle,
        offset: u64,
        data: &[u8],
        write_flags: WriteFlags,
        _flags: FuseOpenFlags,
        _lock_owner: Option<FuseLockOwner>,
        reply: ReplyWrite,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }

        let inode = InodeId(ino.0);
        if write_flags.contains(WriteFlags::FUSE_WRITE_KILL_SUIDGID) {
            let _ = self.clear_killpriv(inode);
        }

        let is_writeback_flush = write_flags.contains(WriteFlags::FUSE_WRITE_CACHE);
        match self.write_preserving_mtime(
            inode,
            VfsFileHandle(fh.0),
            offset,
            data,
            is_writeback_flush,
        ) {
            Ok(written) => reply.written(written),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        kill_suid_gid: bool,
        owner: Owner,
        reply: ReplyCreate,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }

        let strip_append = self.is_writeback_cache_enabled();
        let mut vfs_flags = translate_open_flags(flags, strip_append).union(VfsOpenFlags::CREATE);
        if !vfs_flags.contains(VfsOpenFlags::READ) && !vfs_flags.contains(VfsOpenFlags::WRITE) {
            vfs_flags = vfs_flags
                .union(VfsOpenFlags::READ)
                .union(VfsOpenFlags::WRITE);
        }
        let perm = (mode & !umask) & 0o7777;
        let principal = PrincipalId {
            uid: owner.uid,
            gid: owner.gid,
        };
        let parent_id = InodeId(parent.0);

        match self
            .vfs
            .create(parent_id, name.as_bytes(), perm, vfs_flags, principal)
        {
            Ok((mut attr, opened)) => {
                if kill_suid_gid {
                    let _ = self.clear_killpriv(attr.inode);
                    if let Ok(refreshed) = self.vfs.getattr(attr.inode) {
                        attr = refreshed;
                    }
                }
                self.record_parent(attr.inode, parent_id);
                let keep_cache = self
                    .write_gen_tracker
                    .should_keep_cache(attr.inode, opened.write_generation);
                let open_flags = if keep_cache {
                    FopenFlags::FOPEN_KEEP_CACHE
                } else {
                    FopenFlags::empty()
                };
                let fuse_attr = self.fuse_attr(&attr);
                reply.created_with_ttls(
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_attr,
                    Generation(attr.generation),
                    FuseFileHandle(opened.fh.0),
                    open_flags,
                );
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        owner: Owner,
        reply: ReplyEntry,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let perm = (mode & !umask) & 0o7777;
        let principal = PrincipalId {
            uid: owner.uid,
            gid: owner.gid,
        };
        let parent_id = InodeId(parent.0);
        match self.vfs.mkdir(parent_id, name.as_bytes(), perm, principal) {
            Ok(attr) => {
                self.record_parent(attr.inode, parent_id);
                self.reply_entry(&attr, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        match self.vfs.unlink(InodeId(parent.0), name.as_bytes()) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        match self.vfs.rmdir(InodeId(parent.0), name.as_bytes()) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let no_replace = match parse_rename_flags(flags) {
            Ok(no_replace) => no_replace,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };

        let old_parent = InodeId(parent.0);
        let new_parent = InodeId(newparent.0);
        let moved_inode = self
            .vfs
            .lookup(old_parent, name.as_bytes())
            .ok()
            .map(|a| a.inode);

        let rename_res = if no_replace {
            self.vfs
                .rename_noreplace(old_parent, name.as_bytes(), new_parent, newname.as_bytes())
        } else {
            self.vfs
                .rename(old_parent, name.as_bytes(), new_parent, newname.as_bytes())
        };
        match rename_res {
            Ok(()) => {
                if let Some(child) = moved_inode {
                    self.record_parent(child, new_parent);
                }
                reply.ok();
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn link(
        &self,
        _req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let new_parent = InodeId(newparent.0);
        match self
            .vfs
            .link(InodeId(ino.0), new_parent, newname.as_bytes())
        {
            Ok(attr) => {
                self.record_parent(attr.inode, new_parent);
                self.reply_entry(&attr, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        owner: Owner,
        reply: ReplyEntry,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let principal = PrincipalId {
            uid: owner.uid,
            gid: owner.gid,
        };
        let parent_id = InodeId(parent.0);
        match self.vfs.symlink(
            parent_id,
            link_name.as_bytes(),
            target.as_os_str().as_bytes(),
            principal,
        ) {
            Ok(attr) => {
                self.record_parent(attr.inode, parent_id);
                self.reply_entry(&attr, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        match self.vfs.readlink(InodeId(ino.0)) {
            Ok(target) => reply.data(&target),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn setxattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        position: u32,
        reply: ReplyEmpty,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        if position != 0 {
            reply.error(Errno::EINVAL);
            return;
        }
        let xattr_flags = match parse_xattr_flags(flags) {
            Ok(f) => f,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self
            .vfs
            .setxattr(InodeId(ino.0), name.as_bytes(), value, xattr_flags)
        {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        match self.vfs.getxattr(InodeId(ino.0), name.as_bytes()) {
            Ok(val) => reply_xattr_bytes(&val, size, reply),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        match self.vfs.listxattr(InodeId(ino.0)) {
            Ok(names) => {
                let mut buf = Vec::new();
                for name in names {
                    buf.extend_from_slice(name.as_bytes());
                    buf.push(0);
                }
                reply_xattr_bytes(&buf, size, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn removexattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        match self.vfs.removexattr(InodeId(ino.0), name.as_bytes()) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn flock(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FuseFileHandle,
        _lock_owner: FuseLockOwner,
        typ: i32,
        _pid: u32,
        sleep: bool,
        reply: ReplyEmpty,
    ) {
        let kind = match posix_lock_type_to_flock(typ) {
            Ok(k) => k,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let op = FlockOp {
            kind,
            non_blocking: !sleep,
        };
        match self.vfs.flock(VfsFileHandle(fh.0), op) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn getlk(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FuseFileHandle,
        lock_owner: FuseLockOwner,
        start: u64,
        end: u64,
        typ: i32,
        pid: u32,
        reply: ReplyLock,
    ) {
        let kind = match posix_lock_type_to_byte_range(typ) {
            Ok(k) => k,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let query = ByteRangeLock {
            start,
            end,
            kind,
            pid,
        };
        match self
            .vfs
            .getlk(InodeId(ino.0), VfsLockOwner(lock_owner.0), query)
        {
            Ok(None) => {
                #[allow(clippy::unnecessary_cast)]
                reply.locked(start, end, libc::F_UNLCK as i32, 0);
            }
            Ok(Some(conflict)) => {
                reply.locked(
                    conflict.start,
                    conflict.end,
                    byte_range_kind_to_posix(conflict.kind),
                    conflict.pid,
                );
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn setlk(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FuseFileHandle,
        lock_owner: FuseLockOwner,
        start: u64,
        end: u64,
        typ: i32,
        pid: u32,
        sleep: bool,
        reply: ReplyEmpty,
    ) {
        let kind = match posix_lock_type_to_byte_range(typ) {
            Ok(k) => k,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let lock = ByteRangeLock {
            start,
            end,
            kind,
            pid,
        };
        match self
            .vfs
            .setlk(InodeId(ino.0), VfsLockOwner(lock_owner.0), lock, sleep)
        {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FuseFileHandle,
        lock_owner: FuseLockOwner,
        reply: ReplyEmpty,
    ) {
        match self
            .vfs
            .release_posix_locks(InodeId(ino.0), VfsLockOwner(lock_owner.0))
        {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FuseFileHandle,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.vfs.fsync(VfsFileHandle(fh.0), datasync) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FuseFileHandle,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.vfs.fsyncdir(InodeId(ino.0), datasync) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FuseFileHandle,
        _flags: FuseOpenFlags,
        _lock_owner: Option<FuseLockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        match self.vfs.release(VfsFileHandle(fh.0)) {
            Ok(()) | Err(VfsError::BadFileHandle) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        // On macOS FSKit, returning `ENOSYS` on read-write mounts disables redundant `FUSE_ACCESS`
        // RPC storms on every `stat`/`open`/`write`/`unlink` (saving 200-1000+ XPC round-trips per
        // workload) while mutating ops still enforce `check_writable() -> EROFS`.
        #[cfg(target_os = "macos")]
        if !self.is_read_only() {
            reply.error(Errno::ENOSYS);
            return;
        }
        match self.vfs.getattr(InodeId(ino.0)) {
            Ok(_) => {
                if self.is_read_only() && mask.contains(AccessFlags::W_OK) {
                    reply.error(Errno::EROFS);
                } else {
                    reply.ok();
                }
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }
}

fn reply_xattr_bytes(bytes: &[u8], size: u32, reply: ReplyXattr) {
    if size == 0 {
        match u32::try_from(bytes.len()) {
            Ok(len) => reply.size(len),
            Err(_) => reply.error(Errno::EOVERFLOW),
        }
    } else if bytes.len() > size as usize {
        reply.error(Errno::ERANGE);
    } else {
        reply.data(bytes);
    }
}

fn node_kind_to_file_type(kind: NodeKind) -> FileType {
    match kind {
        NodeKind::RegularFile => FileType::RegularFile,
        NodeKind::Directory => FileType::Directory,
        NodeKind::Symlink => FileType::Symlink,
    }
}

fn ns_to_system_time(ns: i64) -> SystemTime {
    if ns >= 0 {
        UNIX_EPOCH + Duration::from_nanos(ns as u64)
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::from_nanos(ns.unsigned_abs()))
            .unwrap_or(UNIX_EPOCH)
    }
}

fn system_time_to_ns(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => {
            let neg = i64::try_from(e.duration().as_nanos()).unwrap_or(i64::MAX);
            neg.saturating_neg()
        }
    }
}

fn time_or_now_to_ns(t: TimeOrNow, now_ns: i64) -> i64 {
    match t {
        TimeOrNow::SpecificTime(st) => system_time_to_ns(st),
        TimeOrNow::Now => now_ns,
    }
}

/// Convert [`VfsFileAttr`] to [`FuseFileAttr`], remapping seeded root-owned `(uid=0, gid=0)`
/// inodes to `(mount_uid, mount_gid)` when mounted by a non-root user so `DefaultPermissions`
/// does not reject unprivileged access to `/`.
pub fn vfs_attr_to_fuse_for_mount(
    attr: &VfsFileAttr,
    mount_uid: u32,
    mount_gid: u32,
) -> FuseFileAttr {
    let (uid, gid) = if mount_uid != 0 && attr.owner.uid == 0 && attr.owner.gid == 0 {
        (mount_uid, mount_gid)
    } else {
        (attr.owner.uid, attr.owner.gid)
    };
    let blocks = attr.size.div_ceil(512);
    FuseFileAttr {
        ino: INodeNo(attr.inode.0),
        size: attr.size,
        blocks,
        atime: ns_to_system_time(attr.atime_ns),
        mtime: ns_to_system_time(attr.mtime_ns),
        ctime: ns_to_system_time(attr.ctime_ns),
        crtime: ns_to_system_time(attr.crtime_ns),
        kind: node_kind_to_file_type(attr.kind),
        perm: (attr.mode & 0o7777) as u16,
        nlink: attr.nlink,
        uid,
        gid,
        rdev: 0,
        blksize: VFS_BLOCK_SIZE,
        flags: inode_flags_to_bsd_bits(attr.flags),
    }
}

#[cfg(target_os = "macos")]
fn inode_flags_to_bsd_bits(flags: InodeFlags) -> u32 {
    let mut bsd = BsdFileFlags::empty();
    if flags.contains(InodeFlags::HIDDEN) {
        bsd |= BsdFileFlags::UF_HIDDEN;
    }
    if flags.contains(InodeFlags::IMMUTABLE) {
        bsd |= BsdFileFlags::UF_IMMUTABLE;
    }
    if flags.contains(InodeFlags::ARCHIVE) {
        bsd |= BsdFileFlags::SF_ARCHIVED;
    }
    bsd.bits()
}

#[cfg(not(target_os = "macos"))]
fn inode_flags_to_bsd_bits(_flags: InodeFlags) -> u32 {
    0
}

#[cfg(target_os = "macos")]
fn bsd_flags_to_inode_flags(flags: BsdFileFlags) -> InodeFlags {
    let mut out = InodeFlags::NONE;
    if flags.contains(BsdFileFlags::UF_HIDDEN) {
        out = out.union(InodeFlags::HIDDEN);
    }
    if flags.contains(BsdFileFlags::UF_IMMUTABLE) || flags.contains(BsdFileFlags::SF_IMMUTABLE) {
        out = out.union(InodeFlags::IMMUTABLE);
    }
    if flags.contains(BsdFileFlags::SF_ARCHIVED) {
        out = out.union(InodeFlags::ARCHIVE);
    }
    out
}

#[cfg(not(target_os = "macos"))]
fn bsd_flags_to_inode_flags(_flags: BsdFileFlags) -> InodeFlags {
    InodeFlags::NONE
}

/// Translate raw OS `O_*` flags to [`VfsOpenFlags`].
///
/// When `strip_append` is `true` (Linux `FUSE_WRITEBACK_CACHE`), `O_APPEND` is stripped because
/// the kernel already computes explicit EOF write offsets and flushes dirty pages starting at
/// page-aligned offsets.
pub fn translate_open_flags(raw: i32, strip_append: bool) -> VfsOpenFlags {
    let flags = FuseOpenFlags(raw);
    let mut out = match flags.acc_mode() {
        OpenAccMode::O_RDONLY => VfsOpenFlags::READ,
        OpenAccMode::O_WRONLY => VfsOpenFlags::WRITE,
        OpenAccMode::O_RDWR => VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
    };
    if !strip_append && (raw & libc::O_APPEND) != 0 {
        out = out.union(VfsOpenFlags::APPEND);
    }
    if (raw & libc::O_CREAT) != 0 {
        out = out.union(VfsOpenFlags::CREATE);
    }
    if (raw & libc::O_TRUNC) != 0 {
        out = out.union(VfsOpenFlags::TRUNCATE);
    }
    if (raw & libc::O_EXCL) != 0 {
        out = out.union(VfsOpenFlags::EXCLUSIVE);
    }
    out
}

/// Validate FUSE rename flags and return whether no-replace semantics were requested.
///
/// Accepts `RENAME_EXCL` on macOS and `RENAME_NOREPLACE` on Linux; rejects all other flags
/// (including `RENAME_SWAP`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`, and unknown bits) with
/// `EINVAL`.
pub fn parse_rename_flags(flags: RenameFlags) -> Result<bool, Errno> {
    #[cfg(target_os = "macos")]
    let allowed_noreplace = RenameFlags::RENAME_EXCL;
    #[cfg(target_os = "linux")]
    let allowed_noreplace = RenameFlags::RENAME_NOREPLACE;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let allowed_noreplace = RenameFlags::empty();

    let unsupported_flags = flags.difference(allowed_noreplace);
    if !unsupported_flags.is_empty() {
        return Err(Errno::EINVAL);
    }
    Ok(!allowed_noreplace.is_empty() && flags.contains(allowed_noreplace))
}

fn parse_xattr_flags(flags: i32) -> Result<XattrFlags, Errno> {
    let create = (flags & libc::XATTR_CREATE) != 0;
    let replace = (flags & libc::XATTR_REPLACE) != 0;
    match (create, replace) {
        (true, true) => Err(Errno::EINVAL),
        (true, false) => Ok(XattrFlags::Create),
        (false, true) => Ok(XattrFlags::Replace),
        (false, false) => Ok(XattrFlags::CreateOrReplace),
    }
}

#[allow(clippy::unnecessary_cast)]
fn posix_lock_type_to_flock(typ: i32) -> Result<FlockKind, Errno> {
    if typ == libc::F_RDLCK as i32 {
        Ok(FlockKind::Shared)
    } else if typ == libc::F_WRLCK as i32 {
        Ok(FlockKind::Exclusive)
    } else if typ == libc::F_UNLCK as i32 {
        Ok(FlockKind::Unlock)
    } else {
        Err(Errno::EINVAL)
    }
}

#[allow(clippy::unnecessary_cast)]
fn posix_lock_type_to_byte_range(typ: i32) -> Result<ByteRangeLockKind, Errno> {
    if typ == libc::F_RDLCK as i32 {
        Ok(ByteRangeLockKind::Shared)
    } else if typ == libc::F_WRLCK as i32 {
        Ok(ByteRangeLockKind::Exclusive)
    } else if typ == libc::F_UNLCK as i32 {
        Ok(ByteRangeLockKind::Unlock)
    } else {
        Err(Errno::EINVAL)
    }
}

#[allow(clippy::unnecessary_cast)]
fn byte_range_kind_to_posix(kind: ByteRangeLockKind) -> i32 {
    match kind {
        ByteRangeLockKind::Shared => libc::F_RDLCK as i32,
        ByteRangeLockKind::Exclusive => libc::F_WRLCK as i32,
        ByteRangeLockKind::Unlock => libc::F_UNLCK as i32,
    }
}

//! `fuser::Filesystem` implementation backed by `bottomless-core`'s [`Vfs`] seam.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::future::Future;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bottomless_core::clock::Clock;
use bottomless_core::vfs::{
    ByteRangeLock, ByteRangeLockKind, DEFAULT_VIRTUAL_CAPACITY_BYTES, FileAttr as VfsFileAttr,
    FileHandle as VfsFileHandle, FlockKind, FlockOp, InodeFlags, InodeId,
    LockOwner as VfsLockOwner, NodeKind, OpenFlags as VfsOpenFlags, OwnerUpdate, PrincipalId,
    ROOT_INODE, SetAttr, StatFs, VFS_BLOCK_SIZE, Vfs, VfsError, XattrFlags,
};
use fuser::{
    AccessFlags, BsdFileFlags, Errno, FileAttr as FuseFileAttr, FileHandle as FuseFileHandle,
    FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags, KernelConfig,
    LockOwner as FuseLockOwner, OpenAccMode, OpenFlags as FuseOpenFlags, Owner, RenameFlags,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry,
    ReplyLock, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow, WriteFlags,
};
use parking_lot::Mutex;

use crate::MountConfig;
use crate::error::{MountError, vfs_error_to_errno};
use crate::platform::local_available_bytes;

/// Default entry and attribute cache TTL (`60s` per `DESIGN.md` §9).
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// Default Linux dirty-page writeback headroom reserved before hard `ENOSPC` (`1 GiB`).
pub const DEFAULT_LINUX_WRITEBACK_HEADROOM_BYTES: u64 = 1024 * 1024 * 1024;

/// Default host free-space safety floor (`5 GiB` per `DESIGN.md` §6).
pub const DEFAULT_ENOSPC_FLOOR_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Requested `max_readahead` and `max_write` (`1 MiB` per `DESIGN.md` §9).
pub const DEFAULT_MAX_IO_BYTES: u32 = 1024 * 1024;

/// Requested `max_background` (`64` per `DESIGN.md` §9).
pub const DEFAULT_MAX_BACKGROUND: u16 = 64;

/// Requested `congestion_threshold` (`48` per `DESIGN.md` §9).
pub const DEFAULT_CONGESTION_THRESHOLD: u16 = 48;

const WRITE_GEN_SHARDS: usize = 64;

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
        }
    }

    /// Construct a default `SpaceBudget` probing `data_dir` via `statvfs` (or unlimited if unset).
    pub fn for_data_dir(data_dir: Option<&Path>) -> Self {
        let writeback_headroom = if cfg!(target_os = "linux") {
            DEFAULT_LINUX_WRITEBACK_HEADROOM_BYTES
        } else {
            0
        };
        let free_fn: LocalFreeBytesFn = match data_dir {
            Some(dir) => {
                let path = dir.to_path_buf();
                Arc::new(move || local_available_bytes(&path).unwrap_or(u64::MAX))
            }
            None => Arc::new(|| u64::MAX),
        };
        Self::new(
            DEFAULT_VIRTUAL_CAPACITY_BYTES,
            DEFAULT_ENOSPC_FLOOR_BYTES,
            writeback_headroom,
            free_fn,
        )
    }

    /// Returns `true` when the local cache filesystem is at or below
    /// `enospc_floor_bytes + writeback_headroom_bytes`.
    pub fn is_at_enospc_floor(&self) -> bool {
        let effective_floor = self
            .enospc_floor_bytes
            .saturating_add(self.writeback_headroom_bytes);
        (self.local_free_bytes)() <= effective_floor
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

/// FUSE filesystem adapter mapping `fuser` callbacks onto [`Vfs`].
///
/// Inline local operations run directly on `fuser`'s OS worker pool (`Config::n_threads`),
/// while [`BottomlessFs::spawn_remote`] provides a dedicated Tokio `remote_rt` (`2..4` threads)
/// ready to accept moved `Send + 'static` `Reply*` handles for non-blocking remote operations.
pub struct BottomlessFs {
    vfs: Arc<dyn Vfs>,
    clock: Arc<dyn Clock>,
    remote_rt: Arc<tokio::runtime::Runtime>,
    write_gen_tracker: WriteGenTracker,
    space_budget: SpaceBudget,
    read_only: bool,
    entry_ttl: Duration,
    attr_ttl: Duration,
}

impl std::fmt::Debug for BottomlessFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BottomlessFs")
            .field("read_only", &self.read_only)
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
        let remote_threads = config.remote_worker_threads.clamp(2, 4);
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

        Ok(Self {
            vfs,
            clock,
            remote_rt: Arc::new(remote_rt),
            write_gen_tracker: WriteGenTracker::new(),
            space_budget,
            read_only: config.read_only,
            entry_ttl: config.entry_ttl,
            attr_ttl: config.attr_ttl,
        })
    }

    /// Reference to the dedicated Tokio `remote_rt`.
    pub fn remote_runtime(&self) -> &tokio::runtime::Runtime {
        &self.remote_rt
    }

    /// Spawn a non-blocking remote operation onto the dedicated Tokio `remote_rt`.
    ///
    /// `fuser`'s `Reply*` handles are `Send + 'static` and can be moved directly into `fut`.
    pub fn spawn_remote<F>(&self, fut: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.remote_rt.spawn(fut)
    }

    fn to_fuse_attr(&self, attr: &VfsFileAttr) -> FuseFileAttr {
        vfs_attr_to_fuse(attr)
    }

    fn check_writable(&self) -> Result<(), Errno> {
        if self.read_only {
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
            | InitFlags::FUSE_CACHE_SYMLINKS
            | InitFlags::FUSE_FLOCK_LOCKS
            | InitFlags::FUSE_POSIX_LOCKS
            | InitFlags::FUSE_ATOMIC_O_TRUNC
            | InitFlags::FUSE_PARALLEL_DIROPS;

        // Never negotiate FUSE_WRITEBACK_CACHE on macOS.
        #[cfg(target_os = "macos")]
        let desired = InitFlags::FUSE_ASYNC_READ
            | InitFlags::FUSE_FLOCK_LOCKS
            | InitFlags::FUSE_POSIX_LOCKS
            | InitFlags::FUSE_ATOMIC_O_TRUNC;

        let to_add = offered & desired;
        if !to_add.is_empty() {
            let _ = config.add_capabilities(to_add);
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
        self.write_gen_tracker.forget(InodeId(ino.0));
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
        match self.vfs.lookup(InodeId(parent.0), name.as_bytes()) {
            Ok(attr) => {
                let fuse_attr = self.to_fuse_attr(&attr);
                reply.entry_with_ttls(
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_attr,
                    Generation(attr.generation),
                );
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FuseFileHandle>, reply: ReplyAttr) {
        match self.vfs.getattr(InodeId(ino.0)) {
            Ok(attr) => reply.attr(&self.attr_ttl, &self.to_fuse_attr(&attr)),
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

        match self.vfs.setattr(inode, update) {
            Ok(attr) => reply.attr(&self.attr_ttl, &self.to_fuse_attr(&attr)),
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
        if offset == 0 && reply.add(ino, 1, FileType::Directory, ".") {
            reply.ok();
            return;
        }
        if offset <= 1 && reply.add(INodeNo(ROOT_INODE.0), 2, FileType::Directory, "..") {
            reply.ok();
            return;
        }

        let vfs_offset = offset.saturating_sub(2);
        match self.vfs.readdir(InodeId(ino.0), vfs_offset) {
            Ok(entries) => {
                for entry in entries {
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
        if offset <= 1 {
            let dir_attr = match self.vfs.getattr(InodeId(ino.0)) {
                Ok(a) => a,
                Err(err) => {
                    reply.error(vfs_error_to_errno(&err));
                    return;
                }
            };
            let fuse_dir_attr = self.to_fuse_attr(&dir_attr);
            let dir_gen = Generation(dir_attr.generation);
            if offset == 0
                && reply.add_with_ttls(
                    ino,
                    1,
                    ".",
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_dir_attr,
                    dir_gen,
                )
            {
                reply.ok();
                return;
            }
            if reply.add_with_ttls(
                INodeNo(ROOT_INODE.0),
                2,
                "..",
                &self.attr_ttl,
                &self.entry_ttl,
                &fuse_dir_attr,
                dir_gen,
            ) {
                reply.ok();
                return;
            }
        }

        let vfs_offset = offset.saturating_sub(2);
        match self.vfs.readdirplus(InodeId(ino.0), vfs_offset) {
            Ok(entries) => {
                for item in entries {
                    let next_offset = item.entry.cookie.saturating_add(2);
                    let fuse_attr = self.to_fuse_attr(&item.attr);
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
        let vfs_flags = fuse_open_flags_to_vfs(flags);
        if self.read_only
            && (vfs_flags.contains(VfsOpenFlags::WRITE)
                || vfs_flags.contains(VfsOpenFlags::APPEND)
                || vfs_flags.contains(VfsOpenFlags::TRUNCATE))
        {
            reply.error(Errno::EROFS);
            return;
        }

        let inode = InodeId(ino.0);
        if kill_suid_gid
            && let Ok(cur) = self.vfs.getattr(inode)
            && (cur.mode & 0o6000) != 0
        {
            let _ = self.vfs.setattr(
                inode,
                SetAttr {
                    mode: Some((cur.mode & 0o7777) & !0o6000),
                    ..Default::default()
                },
            );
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
        // Inline local read; Vfs::read allows reading on any valid open regular-file handle
        // (including O_WRONLY) so Linux FUSE_WRITEBACK_CACHE RMW page fills succeed.
        match self.vfs.read(VfsFileHandle(fh.0), offset, size) {
            Ok(data) => reply.data(&data),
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

        #[cfg(not(target_os = "macos"))]
        if write_flags.contains(WriteFlags::FUSE_WRITE_KILL_SUIDGID)
            && let Ok(cur) = self.vfs.getattr(InodeId(ino.0))
            && (cur.mode & 0o6000) != 0
        {
            let _ = self.vfs.setattr(
                InodeId(ino.0),
                SetAttr {
                    mode: Some((cur.mode & 0o7777) & !0o6000),
                    ..Default::default()
                },
            );
        }
        #[cfg(target_os = "macos")]
        let _ = (ino, write_flags);

        match self.vfs.write(VfsFileHandle(fh.0), offset, data) {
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
        _kill_suid_gid: bool,
        owner: Owner,
        reply: ReplyCreate,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }

        let mut vfs_flags = raw_open_flags_to_vfs(flags).union(VfsOpenFlags::CREATE);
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

        match self.vfs.create(
            InodeId(parent.0),
            name.as_bytes(),
            perm,
            vfs_flags,
            principal,
        ) {
            Ok((attr, opened)) => {
                self.write_gen_tracker
                    .record(attr.inode, opened.write_generation);
                let fuse_attr = self.to_fuse_attr(&attr);
                reply.created_with_ttls(
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_attr,
                    Generation(attr.generation),
                    FuseFileHandle(opened.fh.0),
                    FopenFlags::empty(),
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
        match self
            .vfs
            .mkdir(InodeId(parent.0), name.as_bytes(), perm, principal)
        {
            Ok(attr) => {
                let fuse_attr = self.to_fuse_attr(&attr);
                reply.entry_with_ttls(
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_attr,
                    Generation(attr.generation),
                );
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
        if !flags.is_empty() {
            reply.error(Errno::EINVAL);
            return;
        }
        match self.vfs.rename(
            InodeId(parent.0),
            name.as_bytes(),
            InodeId(newparent.0),
            newname.as_bytes(),
        ) {
            Ok(()) => reply.ok(),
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
        match self
            .vfs
            .link(InodeId(ino.0), InodeId(newparent.0), newname.as_bytes())
        {
            Ok(attr) => {
                let fuse_attr = self.to_fuse_attr(&attr);
                reply.entry_with_ttls(
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_attr,
                    Generation(attr.generation),
                );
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
        match self.vfs.symlink(
            InodeId(parent.0),
            link_name.as_bytes(),
            target.as_os_str().as_bytes(),
            principal,
        ) {
            Ok(attr) => {
                let fuse_attr = self.to_fuse_attr(&attr);
                reply.entry_with_ttls(
                    &self.attr_ttl,
                    &self.entry_ttl,
                    &fuse_attr,
                    Generation(attr.generation),
                );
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
            Ok(val) => {
                if size == 0 {
                    match u32::try_from(val.len()) {
                        Ok(len) => reply.size(len),
                        Err(_) => reply.error(Errno::EOVERFLOW),
                    }
                } else if val.len() > size as usize {
                    reply.error(Errno::ERANGE);
                } else {
                    reply.data(&val);
                }
            }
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
                if size == 0 {
                    match u32::try_from(buf.len()) {
                        Ok(len) => reply.size(len),
                        Err(_) => reply.error(Errno::EOVERFLOW),
                    }
                } else if buf.len() > size as usize {
                    reply.error(Errno::ERANGE);
                } else {
                    reply.data(&buf);
                }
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

    fn access(&self, _req: &Request, ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        match self.vfs.getattr(InodeId(ino.0)) {
            Ok(_) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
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

fn vfs_attr_to_fuse(attr: &VfsFileAttr) -> FuseFileAttr {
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
        uid: attr.owner.uid,
        gid: attr.owner.gid,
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

fn fuse_open_flags_to_vfs(flags: FuseOpenFlags) -> VfsOpenFlags {
    let mut out = match flags.acc_mode() {
        OpenAccMode::O_RDONLY => VfsOpenFlags::READ,
        OpenAccMode::O_WRONLY => VfsOpenFlags::WRITE,
        OpenAccMode::O_RDWR => VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
    };
    let raw = flags.0;
    if (raw & libc::O_APPEND) != 0 {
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

fn raw_open_flags_to_vfs(raw: i32) -> VfsOpenFlags {
    fuse_open_flags_to_vfs(FuseOpenFlags(raw))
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

//! [`FuseHandler`] implementation backed by `bottomless-core`'s [`Vfs`] seam.

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bottomless_core::clock::Clock;
use bottomless_core::vfs::{
    ByteRangeLock, ByteRangeLockKind, CasePolicy, DEFAULT_VIRTUAL_CAPACITY_BYTES,
    FileAttr as VfsFileAttr, FileHandle as VfsFileHandle, FlockOp, InodeFlags, InodeId,
    LockOwner as VfsLockOwner, NodeKind, OpenFlags as VfsOpenFlags, OwnerUpdate, PrincipalId,
    ROOT_INODE, ReadIntoOutcome, SetAttr, StatFs, VFS_BLOCK_SIZE, VFS_IO_BLOCK_SIZE, Vfs, VfsError,
};
use parking_lot::{Mutex, RwLock};

use crate::MountConfig;
use crate::dispatch::{
    FuseHandler, InterruptRegistration, InterruptRegistry, KernelConfig, RequestCtx,
};
use crate::error::{MountError, vfs_error_to_errno};
use crate::platform::{local_available_bytes, local_fs_stats};
use crate::reply::{
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry,
    ReplyLock, ReplyOpen, ReplyRead, ReplyStatfs, ReplyWrite, ReplyXattr,
};
use crate::types::{
    AccessFlags, BsdFileFlags, FopenFlags, FuseErrno, FuseFileAttr, FuseFileType, RenameFlags,
    TimeOrNow, WriteFlags,
};
use crate::wire::{
    Dialect, LockIn, ReadIn, SetattrIn, WriteIn, decode_byte_range_kind, decode_flock_kind,
    init_flags, parse_rename_flags_for_dialect, parse_xattr_flags_for_dialect,
    translate_open_flags_for_dialect,
};

/// Default entry and attribute cache TTL (`60s` per `DESIGN.md` §9).
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// Upper bound on Linux negative dentry cache TTL (`nodeid = 0` on `FUSE_LOOKUP` `NotFound`).
pub const DEFAULT_NEGATIVE_ENTRY_TTL: Duration = Duration::from_secs(5);

/// Recommended single-writer positive entry/attribute cache TTL (`300s`).
pub const SINGLE_WRITER_DEFAULT_TTL: Duration = Duration::from_secs(300);

/// Recommended single-writer Linux negative dentry cache TTL (`30s`).
pub const SINGLE_WRITER_DEFAULT_NEGATIVE_ENTRY_TTL: Duration = Duration::from_secs(30);

/// Maximum positive entry/attribute cache TTL emitted on Darwin (`60s`).
///
/// macFUSE `5.5+` FSKit lacks `FUSE_NOTIFY_INVAL_INODE`, so capping Darwin TTLs limits hardlink
/// attribute and `lease_fenced` staleness.
pub const DARWIN_MAX_TTL: Duration = Duration::from_secs(60);

/// Default wall-time bound for foreground cold `Hydrate` reads (`30s`) so retries or
/// `macfuse#1223` `AsyncReadWriteLock` contention cannot stall Finder metadata probes indefinitely.
pub const DEFAULT_COLD_READ_TIMEOUT: Duration = Duration::from_secs(30);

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

    /// Record `write_gen` and return `true` if the Linux kernel page cache can safely be kept:
    /// - `Some(prev)`: `true` iff `prev == write_gen` (no intervening write/truncate/seal bumped
    ///   `inodes.write_generation`).
    /// - `None` (first sight after mount or `FUSE_FORGET`): `true` because the Linux kernel has
    ///   no prior stale pages for an unseen/evicted inode, avoiding a redundant cache flush on
    ///   first open.
    pub fn should_keep_cache(&self, inode: InodeId, write_gen: u64) -> bool {
        let mut shard = self.shards[Self::shard_index(inode)].lock();
        match shard.insert(inode, write_gen) {
            Some(prev) => prev == write_gen,
            None => true,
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
        let unit = u64::from(if stat.frsize != 0 {
            stat.frsize
        } else if stat.bsize != 0 {
            stat.bsize
        } else {
            VFS_BLOCK_SIZE
        });
        let virtual_blocks = self.virtual_capacity_bytes / unit;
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

/// Tokio runtime backing async cold `Hydrate` reads and contended blocking locks.
///
/// Reuses an externally owned [`tokio::runtime::Handle`] when provided (or when constructed inside
/// a multi-thread Tokio runtime) to avoid spawning a duplicate runtime (`CS-08`). Falls back to a
/// dedicated owned [`tokio::runtime::Runtime`] for standalone/test callers without an outer
/// runtime, shutting down safely if dropped inside an async context.
enum RemoteRuntime {
    Shared(tokio::runtime::Handle),
    Owned(Option<tokio::runtime::Runtime>),
}

impl RemoteRuntime {
    fn shared(handle: tokio::runtime::Handle) -> Self {
        Self::Shared(handle)
    }

    fn owned(rt: tokio::runtime::Runtime) -> Self {
        Self::Owned(Some(rt))
    }

    fn handle(&self) -> &tokio::runtime::Handle {
        match self {
            Self::Shared(handle) => handle,
            Self::Owned(rt) => rt
                .as_ref()
                .expect("RemoteRuntime::Owned is always populated until Drop")
                .handle(),
        }
    }
}

impl Drop for RemoteRuntime {
    fn drop(&mut self) {
        if let Self::Owned(slot) = self
            && let Some(rt) = slot.take()
        {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
    }
}

/// FUSE filesystem adapter mapping decoded FUSE requests onto [`Vfs`].
///
/// Inline local operations run directly on our OS worker pool (`SessionConfig::n_threads`),
/// while [`BottomlessFs::spawn_remote`] dispatches non-blocking remote `Hydrate` reads and
/// contended blocking lock acquisitions onto the shared (or fallback dedicated) Tokio runtime
/// handle with moved `Send + 'static` `Reply*` handles.
pub struct BottomlessFs {
    vfs: Arc<dyn Vfs>,
    clock: Arc<dyn Clock>,
    remote_rt: RemoteRuntime,
    write_gen_tracker: WriteGenTracker,
    /// 64-shard per-inode lock serializing `FUSE_WRITE_CACHE` mtime preservation against
    /// concurrent `FUSE_SETATTR(mtime)` under Linux `FUSE_WRITEBACK_CACHE`.
    mtime_locks: [Mutex<()>; WRITE_GEN_SHARDS],
    /// Directory-only child -> parent map used to synthesize `".."` entries.
    parent_map: [RwLock<HashMap<InodeId, InodeId>>; WRITE_GEN_SHARDS],
    space_budget: SpaceBudget,
    mount_uid: u32,
    mount_gid: u32,
    writeback_cache_enabled: AtomicBool,
    no_opendir_support: AtomicBool,
    no_open_support: AtomicBool,
    read_only: bool,
    fenced_flag: Option<Arc<AtomicBool>>,
    entry_ttl: Duration,
    attr_ttl: Duration,
    negative_entry_ttl: Duration,
    cold_read_timeout: Duration,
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
            .field(
                "no_opendir_support",
                &self.no_opendir_support.load(Ordering::Relaxed),
            )
            .field(
                "no_open_support",
                &self.no_open_support.load(Ordering::Relaxed),
            )
            .field("entry_ttl", &self.entry_ttl)
            .field("attr_ttl", &self.attr_ttl)
            .field("negative_entry_ttl", &self.negative_entry_ttl)
            .field("cold_read_timeout", &self.cold_read_timeout)
            .field("space_budget", &self.space_budget)
            .finish_non_exhaustive()
    }
}

impl BottomlessFs {
    /// Create a new [`BottomlessFs`], reusing `config.runtime_handle` (must be a multi-threaded
    /// Tokio runtime) or an ambient multi-thread Tokio runtime via `Handle::try_current()`, and
    /// only building a fallback dedicated Tokio runtime when no outer multi-thread runtime is
    /// available.
    pub fn new(
        vfs: Arc<dyn Vfs>,
        clock: Arc<dyn Clock>,
        config: MountConfig,
    ) -> Result<Self, MountError> {
        let remote_rt = if let Some(handle) = config.runtime_handle.clone() {
            if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
                return Err(MountError::Runtime(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "MountConfig::runtime_handle requires a multi-threaded Tokio runtime",
                )));
            }
            RemoteRuntime::shared(handle)
        } else if let Ok(handle) = tokio::runtime::Handle::try_current()
            && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        {
            RemoteRuntime::shared(handle)
        } else {
            let remote_threads = config.remote_worker_threads.clamp(2, 8);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(remote_threads)
                .thread_name("bottomless-remote")
                .enable_all()
                .build()
                .map_err(MountError::Runtime)?;
            RemoteRuntime::owned(rt)
        };

        let space_budget = match config.space_budget {
            Some(budget) => budget,
            None => SpaceBudget::for_data_dir(config.data_dir.as_deref()),
        };

        // SAFETY: `geteuid()` and `getegid()` are always safe.
        let mount_uid = unsafe { libc::geteuid() };
        let mount_gid = unsafe { libc::getegid() };

        let parent_map: [RwLock<HashMap<InodeId, InodeId>>; WRITE_GEN_SHARDS] =
            std::array::from_fn(|_| RwLock::new(HashMap::new()));
        parent_map[WriteGenTracker::shard_index(ROOT_INODE)]
            .write()
            .insert(ROOT_INODE, ROOT_INODE);

        // Wire the persistent Tokio handle into `Vfs` so inline cached/hydrated reads on FUSE
        // worker threads can still spawn background sequential prefetch without spawning another
        // runtime.
        vfs.attach_remote_runtime(remote_rt.handle().clone());

        Ok(Self {
            vfs,
            clock,
            remote_rt,
            write_gen_tracker: WriteGenTracker::new(),
            mtime_locks: std::array::from_fn(|_| Mutex::new(())),
            parent_map,
            space_budget,
            mount_uid,
            mount_gid,
            writeback_cache_enabled: AtomicBool::new(false),
            no_opendir_support: AtomicBool::new(false),
            no_open_support: AtomicBool::new(false),
            read_only: config.read_only,
            fenced_flag: config.fenced_flag.clone(),
            entry_ttl: config.entry_ttl,
            attr_ttl: config.attr_ttl,
            negative_entry_ttl: config.negative_entry_ttl,
            cold_read_timeout: config.cold_read_timeout,
        })
    }

    /// Handle to the shared (or fallback dedicated) Tokio runtime used for remote operations.
    pub fn remote_handle(&self) -> &tokio::runtime::Handle {
        self.remote_rt.handle()
    }

    /// Spawn a non-blocking remote operation onto the Tokio runtime handle.
    pub fn spawn_remote<F>(&self, fut: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.remote_rt.handle().spawn(fut)
    }

    /// Toggle writeback-cache mode (set automatically during `FUSE_INIT` on Linux;
    /// exposed for cross-platform unit testing).
    pub fn set_writeback_cache_enabled(&self, enabled: bool) {
        self.writeback_cache_enabled
            .store(enabled, Ordering::Release);
    }

    /// Whether `FUSE_WRITEBACK_CACHE` is active on this mount.
    pub fn is_writeback_cache_enabled(&self) -> bool {
        self.writeback_cache_enabled.load(Ordering::Acquire)
    }

    /// Whether Linux `FUSE_NO_OPENDIR_SUPPORT` was negotiated (always `false` on Darwin).
    pub fn is_no_opendir_support(&self) -> bool {
        self.no_opendir_support.load(Ordering::Acquire)
    }

    /// Whether Linux read-only `FUSE_NO_OPEN_SUPPORT` was negotiated (always `false` on RW/Darwin).
    pub fn is_no_open_support(&self) -> bool {
        self.no_open_support.load(Ordering::Acquire)
    }

    /// Execute a `Vfs::write_with_options`, preserving kernel-driven `mtime_ns` atomically when
    /// `FUSE_WRITEBACK_CACHE` is active and the write is a delayed page-cache flush
    /// (`FUSE_WRITE_CACHE`).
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

        self.vfs
            .write_with_options(fh, offset, data, preserve_mtime)
    }

    /// Honor `FUSE_HANDLE_KILLPRIV_V2`: strip suid/sgid (`0o6000`) and, on Linux, clear
    /// `security.capability` xattr (ignoring `VfsError::NoData`).
    pub fn clear_killpriv(&self, inode: InodeId) -> Result<(), VfsError> {
        self.clear_killpriv_for_dialect(Dialect::Linux, inode)
    }

    /// Dialect-aware variant of [`BottomlessFs::clear_killpriv`].
    ///
    /// `security.capability` is a Linux-only VFS extended attribute; on Darwin it is skipped so
    /// macOS callers never issue redundant `removexattr` calls.
    pub fn clear_killpriv_for_dialect(
        &self,
        dialect: Dialect,
        inode: InodeId,
    ) -> Result<(), VfsError> {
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
        self.clear_security_capability(dialect, inode).map(|_| ())
    }

    fn clear_security_capability(
        &self,
        dialect: Dialect,
        inode: InodeId,
    ) -> Result<bool, VfsError> {
        if dialect != Dialect::Linux {
            return Ok(false);
        }
        match self.vfs.removexattr(inode, SECURITY_CAPABILITY_XATTR) {
            Ok(()) => Ok(true),
            Err(VfsError::NoData) => Ok(false),
            Err(err) => Err(err),
        }
    }

    #[inline]
    fn record_parent(&self, child: InodeId, kind: NodeKind, parent: InodeId) {
        if kind != NodeKind::Directory {
            return;
        }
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

    #[inline]
    fn effective_entry_ttl(&self, dialect: Dialect) -> Duration {
        match dialect {
            Dialect::Darwin => self.entry_ttl.min(DARWIN_MAX_TTL),
            Dialect::Linux => self.entry_ttl,
        }
    }

    #[inline]
    fn effective_attr_ttl(&self, dialect: Dialect) -> Duration {
        match dialect {
            Dialect::Darwin => self.attr_ttl.min(DARWIN_MAX_TTL),
            Dialect::Linux => self.attr_ttl,
        }
    }

    fn reply_entry(&self, dialect: Dialect, attr: &VfsFileAttr, reply: ReplyEntry) {
        let fuse_attr = self.fuse_attr(attr);
        reply.entry_with_ttls(
            self.effective_attr_ttl(dialect),
            self.effective_entry_ttl(dialect),
            &fuse_attr,
            attr.generation,
        );
    }

    #[inline]
    fn negative_entry_ttl(&self) -> Duration {
        self.entry_ttl.min(self.negative_entry_ttl)
    }

    /// Returns `true` if mounted read-only or dynamically fenced by a remote `Lease` takeover.
    pub fn is_read_only(&self) -> bool {
        self.read_only
            || self
                .fenced_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn check_writable(&self) -> Result<(), FuseErrno> {
        if self.is_read_only() {
            Err(FuseErrno::EROFS)
        } else {
            Ok(())
        }
    }
}

impl FuseHandler for BottomlessFs {
    fn init(&self, config: &mut KernelConfig) -> Result<(), FuseErrno> {
        let negotiated =
            init_flags::negotiate_for_mount(config.dialect, config.offered_flags, self.read_only);
        config.negotiated_flags = negotiated;

        let is_linux = config.dialect == Dialect::Linux;
        if is_linux && (negotiated & init_flags::FUSE_WRITEBACK_CACHE) != 0 {
            self.writeback_cache_enabled.store(true, Ordering::Release);
        }
        // NEVER enable `no_opendir_support` on Darwin: bit 24 is `DARWIN_FUSE_THREAD_SAFE`.
        let no_opendir = is_linux && (negotiated & init_flags::LINUX_FUSE_NO_OPENDIR_SUPPORT) != 0;
        self.no_opendir_support.store(no_opendir, Ordering::Release);
        // Enable `FUSE_NO_OPEN_SUPPORT` on Linux read-only mounts only (never RW, never Darwin).
        let no_open =
            is_linux && self.read_only && (negotiated & init_flags::FUSE_NO_OPEN_SUPPORT) != 0;
        self.no_open_support.store(no_open, Ordering::Release);

        let max_io = match config.dialect {
            Dialect::Darwin => 4 * 1024 * 1024,
            Dialect::Linux => 1024 * 1024,
        };
        config.clamp_max_readahead(max_io);
        config.max_write = max_io;
        config.max_background = DEFAULT_MAX_BACKGROUND;
        config.congestion_threshold = DEFAULT_CONGESTION_THRESHOLD;
        config.time_gran = 1;
        Ok(())
    }

    fn forget(&self, _req: &RequestCtx, ino: u64, _nlookup: u64) {
        let inode = InodeId(ino);
        self.write_gen_tracker.forget(inode);
        if inode != ROOT_INODE {
            self.parent_map[WriteGenTracker::shard_index(inode)]
                .write()
                .remove(&inode);
        }
    }

    fn statfs(&self, _req: &RequestCtx, _ino: u64, reply: ReplyStatfs) {
        match self.vfs.statfs() {
            Ok(stat) => {
                let adjusted = self.space_budget.adjust_statfs(stat);
                reply.statfs(&adjusted);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn lookup(&self, req: &RequestCtx, parent: u64, name: &[u8], reply: ReplyEntry) {
        let parent_id = InodeId(parent);
        match self.vfs.lookup(parent_id, name) {
            Ok(attr) => {
                self.record_parent(attr.inode, attr.kind, parent_id);
                self.reply_entry(req.dialect, &attr, reply);
            }
            Err(VfsError::NotFound)
                if req.dialect == Dialect::Linux
                    && self.vfs.case_policy() == CasePolicy::Sensitive =>
            {
                let neg_ttl = self.negative_entry_ttl();
                if !neg_ttl.is_zero() {
                    reply.negative_entry(neg_ttl);
                } else {
                    reply.error(FuseErrno::ENOENT);
                }
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn getattr(&self, req: &RequestCtx, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.vfs.getattr(InodeId(ino)) {
            Ok(attr) => reply.attr(self.effective_attr_ttl(req.dialect), &self.fuse_attr(&attr)),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn setattr(&self, req: &RequestCtx, ino: u64, sa: SetattrIn, reply: ReplyAttr) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }

        let inode = InodeId(ino);
        let now_ns = self.clock.now_ns();

        // Honor FUSE_HANDLE_KILLPRIV_V2: strip suid/sgid when requested by the kernel.
        let effective_mode = match (sa.mode, sa.kill_suid_gid) {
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

        let owner = if sa.uid.is_some() || sa.gid.is_some() {
            Some(OwnerUpdate {
                uid: sa.uid,
                gid: sa.gid,
            })
        } else {
            None
        };

        let should_clear_cap = sa.kill_suid_gid || owner.is_some() || sa.size.is_some();

        let update = SetAttr {
            mode: effective_mode,
            owner,
            size: sa.size,
            atime_ns: sa.atime.map(|t| time_or_now_to_ns(t, now_ns)),
            mtime_ns: sa.mtime.map(|t| time_or_now_to_ns(t, now_ns)),
            ctime_ns: sa.ctime_ns,
            crtime_ns: sa.crtime_ns,
            flags: sa.flags.map(bsd_flags_to_inode_flags),
        };

        let _mtime_guard = if sa.mtime.is_some() && self.is_writeback_cache_enabled() {
            Some(self.mtime_locks[(inode.0 as usize) & (WRITE_GEN_SHARDS - 1)].lock())
        } else {
            None
        };

        match self.vfs.setattr(inode, update) {
            Ok(attr) => {
                if should_clear_cap {
                    let _ = self.clear_security_capability(req.dialect, inode);
                }
                reply.attr(self.effective_attr_ttl(req.dialect), &self.fuse_attr(&attr));
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn opendir(&self, req: &RequestCtx, ino: u64, _raw_flags: i32, reply: ReplyOpen) {
        if req.dialect == Dialect::Linux && self.no_opendir_support.load(Ordering::Acquire) {
            reply.error(FuseErrno::ENOSYS);
            return;
        }
        match self.vfs.getattr(InodeId(ino)) {
            Ok(attr) if attr.kind == NodeKind::Directory => {
                reply.opened(0, FopenFlags::FOPEN_CACHE_DIR);
            }
            Ok(_) => reply.error(FuseErrno::ENOTDIR),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn releasedir(
        &self,
        _req: &RequestCtx,
        _ino: u64,
        _fh: u64,
        _raw_flags: i32,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn readdir(
        &self,
        req: &RequestCtx,
        ino: u64,
        _fh: u64,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let dir_inode = InodeId(ino);
        // When `FUSE_NO_OPENDIR_SUPPORT` skips `opendir`, validate directory type before emitting
        // `.`/`..` so even tiny reply buffers return `ENOTDIR` for non-directories.
        if offset <= 1
            && req.dialect == Dialect::Linux
            && self.no_opendir_support.load(Ordering::Acquire)
        {
            match self.vfs.getattr(dir_inode) {
                Ok(attr) if attr.kind != NodeKind::Directory => {
                    reply.error(FuseErrno::ENOTDIR);
                    return;
                }
                Ok(_) => {}
                Err(err) => {
                    reply.error(vfs_error_to_errno(&err));
                    return;
                }
            }
        }
        let parent_inode = self.parent_of(dir_inode);

        if offset == 0 && reply.add(ino, 1, FuseFileType::Directory, b".") {
            reply.ok();
            return;
        }
        if offset <= 1 && reply.add(parent_inode.0, 2, FuseFileType::Directory, b"..") {
            reply.ok();
            return;
        }

        let vfs_offset = offset.saturating_sub(2);
        let max_entries = (reply.remaining_bytes() / reply.min_entry_bytes()).max(1);
        match self
            .vfs
            .readdir_limited(dir_inode, vfs_offset, Some(max_entries))
        {
            Ok(entries) => {
                for entry in entries {
                    self.record_parent(entry.inode, entry.kind, dir_inode);
                    let next_offset = entry.cookie.saturating_add(2);
                    if reply.add(
                        entry.inode.0,
                        next_offset,
                        node_kind_to_file_type(entry.kind),
                        entry.name.as_bytes(),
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
        req: &RequestCtx,
        ino: u64,
        _fh: u64,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let attr_ttl = self.effective_attr_ttl(req.dialect);
        let entry_ttl = self.effective_entry_ttl(req.dialect);
        let dir_inode = InodeId(ino);
        if offset <= 1 {
            let dir_attr = match self.vfs.getattr(dir_inode) {
                Ok(a) => a,
                Err(err) => {
                    reply.error(vfs_error_to_errno(&err));
                    return;
                }
            };
            if dir_attr.kind != NodeKind::Directory {
                reply.error(FuseErrno::ENOTDIR);
                return;
            }
            if offset == 0 {
                let fuse_dir_attr = self.fuse_attr(&dir_attr);
                if reply.add_with_ttls(
                    ino,
                    1,
                    b".",
                    attr_ttl,
                    entry_ttl,
                    &fuse_dir_attr,
                    dir_attr.generation,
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
                parent_inode.0,
                2,
                b"..",
                attr_ttl,
                entry_ttl,
                &fuse_parent_attr,
                parent_attr.generation,
            ) {
                reply.ok();
                return;
            }
        }

        let vfs_offset = offset.saturating_sub(2);
        let max_entries = (reply.remaining_bytes() / reply.min_entry_bytes()).max(1);
        match self
            .vfs
            .readdirplus_limited(dir_inode, vfs_offset, Some(max_entries))
        {
            Ok(entries) => {
                for item in entries {
                    self.record_parent(item.entry.inode, item.attr.kind, dir_inode);
                    let next_offset = item.entry.cookie.saturating_add(2);
                    let fuse_attr = self.fuse_attr(&item.attr);
                    if reply.add_with_ttls(
                        item.entry.inode.0,
                        next_offset,
                        item.entry.name.as_bytes(),
                        attr_ttl,
                        entry_ttl,
                        &fuse_attr,
                        item.attr.generation,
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
        req: &RequestCtx,
        ino: u64,
        raw_flags: i32,
        kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let strip_append = self.is_writeback_cache_enabled();
        let vfs_flags = translate_open_flags_for_dialect(req.dialect, raw_flags, strip_append);
        if self.is_read_only()
            && (vfs_flags.contains(VfsOpenFlags::WRITE)
                || vfs_flags.contains(VfsOpenFlags::APPEND)
                || vfs_flags.contains(VfsOpenFlags::TRUNCATE))
        {
            reply.error(FuseErrno::EROFS);
            return;
        }
        if req.dialect == Dialect::Linux && self.no_open_support.load(Ordering::Acquire) {
            reply.error(FuseErrno::ENOSYS);
            return;
        }

        let inode = InodeId(ino);
        match self.vfs.open(inode, vfs_flags) {
            Ok(opened) => {
                if kill_suid_gid {
                    let _ = self.clear_killpriv_for_dialect(req.dialect, inode);
                } else if vfs_flags.contains(VfsOpenFlags::TRUNCATE) {
                    let _ = self.clear_security_capability(req.dialect, inode);
                }
                let mut fopen_flags = FopenFlags::empty();
                // Apply `WriteGenTracker` `FOPEN_KEEP_CACHE` on Linux only (do not assume macFUSE
                // honors `FOPEN_KEEP_CACHE`). Update tracking on `O_TRUNC` without advertising
                // `FOPEN_KEEP_CACHE`.
                if req.dialect == Dialect::Linux {
                    let keep = self
                        .write_gen_tracker
                        .should_keep_cache(inode, opened.write_generation);
                    if keep && !vfs_flags.contains(VfsOpenFlags::TRUNCATE) {
                        fopen_flags |= FopenFlags::FOPEN_KEEP_CACHE;
                    }
                }
                reply.opened(opened.fh.0, fopen_flags);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn read(
        &self,
        req: &RequestCtx,
        ino: u64,
        read_in: ReadIn,
        scratch: &mut Vec<u8>,
        interrupts: &Arc<InterruptRegistry>,
        mut reply: ReplyRead,
    ) {
        // Inline Local Cache read directly into `MFMessageGetReplyBuffer` (macOS) or worker
        // scratch slice (Linux) via `Vfs::try_read_inline_into`. Only cold `Hydrate` misses
        // move `ReplyRead` onto `remote_rt` with `FUSE_INTERRUPT` cancellation and bounded
        // wall-time timeout.
        let use_inode_read = read_in.fh == 0
            && req.dialect == Dialect::Linux
            && self.no_open_support.load(Ordering::Acquire);
        let vfs_fh = VfsFileHandle(read_in.fh);
        let inode = InodeId(ino);
        let (inline_res, filled) = {
            let mut target = reply.inline_buf(read_in.size, scratch);
            let res = if use_inode_read {
                self.vfs
                    .try_read_inode_into(inode, read_in.offset, &mut target)
                    .map(|(outcome, _)| outcome)
            } else {
                self.vfs
                    .try_read_inline_into(vfs_fh, read_in.offset, &mut target)
            };
            (res, target.filled().len())
        };
        match inline_res {
            Ok(ReadIntoOutcome::Ready(n)) if n <= filled => reply.finish_inline(n, scratch),
            Ok(ReadIntoOutcome::Ready(_)) => reply.error(FuseErrno::EIO),
            Ok(ReadIntoOutcome::NeedsHydrate(missing_chunks)) => {
                let unique = reply.unique();
                match interrupts.register_remote(unique) {
                    InterruptRegistration::AlreadyInterrupted => {
                        reply.error(FuseErrno::EINTR);
                    }
                    InterruptRegistration::Registered { cancel_rx, guard } => {
                        let vfs = self.vfs.clone();
                        let cold_read_timeout = self.cold_read_timeout;
                        self.spawn_remote(async move {
                            let _guard = guard;
                            let read_fut = async move {
                                if use_inode_read {
                                    vfs.read_cold_inode_async(
                                        inode,
                                        read_in.offset,
                                        read_in.size,
                                        missing_chunks,
                                    )
                                    .await
                                } else {
                                    vfs.read_cold_async(
                                        vfs_fh,
                                        read_in.offset,
                                        read_in.size,
                                        missing_chunks,
                                    )
                                    .await
                                }
                            };
                            tokio::select! {
                                biased;
                                _ = cancel_rx => {
                                    reply.error(FuseErrno::EINTR);
                                }
                                timed = tokio::time::timeout(cold_read_timeout, read_fut) => {
                                    match timed {
                                        Ok(Ok(data)) => reply.data(&data),
                                        Ok(Err(err)) => reply.error(vfs_error_to_errno(&err)),
                                        Err(_) => reply.error(FuseErrno::EIO),
                                    }
                                }
                            }
                        });
                    }
                }
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn write(&self, req: &RequestCtx, ino: u64, write_in: WriteIn<'_>, reply: ReplyWrite) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }

        let inode = InodeId(ino);
        let is_writeback_flush = write_in.write_flags.contains(WriteFlags::FUSE_WRITE_CACHE);
        match self.write_preserving_mtime(
            inode,
            VfsFileHandle(write_in.fh),
            write_in.offset,
            write_in.data,
            is_writeback_flush,
        ) {
            Ok(written) => {
                if write_in
                    .write_flags
                    .contains(WriteFlags::FUSE_WRITE_KILL_SUIDGID)
                {
                    let _ = self.clear_killpriv_for_dialect(req.dialect, inode);
                }
                reply.written(written);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn create(
        &self,
        req: &RequestCtx,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
        raw_flags: i32,
        kill_suid_gid: bool,
        reply: ReplyCreate,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }

        let strip_append = self.is_writeback_cache_enabled();
        let mut vfs_flags = translate_open_flags_for_dialect(req.dialect, raw_flags, strip_append)
            .union(VfsOpenFlags::CREATE);
        if !vfs_flags.contains(VfsOpenFlags::READ) && !vfs_flags.contains(VfsOpenFlags::WRITE) {
            vfs_flags = vfs_flags
                .union(VfsOpenFlags::READ)
                .union(VfsOpenFlags::WRITE);
        }
        let perm = (mode & !umask) & 0o7777;
        let principal = PrincipalId {
            uid: req.uid,
            gid: req.gid,
        };
        let parent_id = InodeId(parent);

        match self.vfs.create(parent_id, name, perm, vfs_flags, principal) {
            Ok((mut attr, opened)) => {
                if kill_suid_gid {
                    let _ = self.clear_killpriv_for_dialect(req.dialect, attr.inode);
                    if let Ok(refreshed) = self.vfs.getattr(attr.inode) {
                        attr = refreshed;
                    }
                } else if vfs_flags.contains(VfsOpenFlags::TRUNCATE)
                    && matches!(
                        self.clear_security_capability(req.dialect, attr.inode),
                        Ok(true)
                    )
                    && let Ok(refreshed) = self.vfs.getattr(attr.inode)
                {
                    attr = refreshed;
                }
                self.record_parent(attr.inode, attr.kind, parent_id);
                let mut open_flags = FopenFlags::empty();
                if req.dialect == Dialect::Linux {
                    let keep_cache = self
                        .write_gen_tracker
                        .should_keep_cache(attr.inode, opened.write_generation);
                    if keep_cache && !vfs_flags.contains(VfsOpenFlags::TRUNCATE) {
                        open_flags |= FopenFlags::FOPEN_KEEP_CACHE;
                    }
                }
                let fuse_attr = self.fuse_attr(&attr);
                reply.created_with_ttls(
                    self.effective_attr_ttl(req.dialect),
                    self.effective_entry_ttl(req.dialect),
                    &fuse_attr,
                    attr.generation,
                    opened.fh.0,
                    open_flags,
                );
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn mkdir(
        &self,
        req: &RequestCtx,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let perm = (mode & !umask) & 0o7777;
        let principal = PrincipalId {
            uid: req.uid,
            gid: req.gid,
        };
        let parent_id = InodeId(parent);
        match self.vfs.mkdir(parent_id, name, perm, principal) {
            Ok(attr) => {
                self.record_parent(attr.inode, attr.kind, parent_id);
                self.reply_entry(req.dialect, &attr, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn unlink(&self, _req: &RequestCtx, parent: u64, name: &[u8], reply: ReplyEmpty) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        match self.vfs.unlink(InodeId(parent), name) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn rmdir(&self, _req: &RequestCtx, parent: u64, name: &[u8], reply: ReplyEmpty) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        match self.vfs.rmdir(InodeId(parent), name) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn rename(
        &self,
        req: &RequestCtx,
        parent: u64,
        name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let no_replace = match parse_rename_flags_for_dialect(req.dialect, flags) {
            Ok(no_replace) => no_replace,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };

        let old_parent_id = InodeId(parent);
        let new_parent_id = InodeId(new_parent);
        // Same-directory rename does not change the child's parent inode, so skip the redundant
        // pre-lookup that only exists to update `parent_map` on cross-directory directory moves.
        let moved_dir = if old_parent_id != new_parent_id {
            self.vfs
                .lookup(old_parent_id, name)
                .ok()
                .filter(|a| a.kind == NodeKind::Directory)
                .map(|a| a.inode)
        } else {
            None
        };

        let rename_res = if no_replace {
            self.vfs
                .rename_noreplace(old_parent_id, name, new_parent_id, new_name)
        } else {
            self.vfs
                .rename(old_parent_id, name, new_parent_id, new_name)
        };
        match rename_res {
            Ok(()) => {
                if let Some(child) = moved_dir {
                    self.record_parent(child, NodeKind::Directory, new_parent_id);
                }
                reply.ok();
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn link(
        &self,
        req: &RequestCtx,
        ino: u64,
        new_parent: u64,
        new_name: &[u8],
        reply: ReplyEntry,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let new_parent_id = InodeId(new_parent);
        match self.vfs.link(InodeId(ino), new_parent_id, new_name) {
            Ok(attr) => {
                self.record_parent(attr.inode, attr.kind, new_parent_id);
                self.reply_entry(req.dialect, &attr, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn symlink(
        &self,
        req: &RequestCtx,
        parent: u64,
        link_name: &[u8],
        target: &[u8],
        reply: ReplyEntry,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        let principal = PrincipalId {
            uid: req.uid,
            gid: req.gid,
        };
        let parent_id = InodeId(parent);
        match self.vfs.symlink(parent_id, link_name, target, principal) {
            Ok(attr) => {
                self.record_parent(attr.inode, attr.kind, parent_id);
                self.reply_entry(req.dialect, &attr, reply);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn readlink(&self, _req: &RequestCtx, ino: u64, reply: ReplyData) {
        match self.vfs.readlink(InodeId(ino)) {
            Ok(target) => reply.data(&target),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn setxattr(
        &self,
        req: &RequestCtx,
        ino: u64,
        name: &[u8],
        value: &[u8],
        raw_flags: i32,
        position: u32,
        reply: ReplyEmpty,
    ) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        if position != 0 {
            reply.error(FuseErrno::EINVAL);
            return;
        }
        let xattr_flags = match parse_xattr_flags_for_dialect(req.dialect, raw_flags) {
            Ok(f) => f,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.vfs.setxattr(InodeId(ino), name, value, xattr_flags) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn getxattr(
        &self,
        _req: &RequestCtx,
        ino: u64,
        name: &[u8],
        size: u32,
        position: u32,
        reply: ReplyXattr,
    ) {
        if position != 0 {
            reply.error(FuseErrno::EINVAL);
            return;
        }
        match self.vfs.getxattr(InodeId(ino), name) {
            Ok(val) => reply_xattr_bytes(&val, size, reply),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn listxattr(&self, _req: &RequestCtx, ino: u64, size: u32, _position: u32, reply: ReplyXattr) {
        match self.vfs.listxattr(InodeId(ino)) {
            Ok(names) => {
                let total: usize = names.iter().map(|name| name.len() + 1).sum();
                if size == 0 {
                    match u32::try_from(total) {
                        Ok(len) => reply.size(len),
                        Err(_) => reply.error(FuseErrno::EOVERFLOW),
                    }
                    return;
                }
                if total > size as usize {
                    reply.error(FuseErrno::ERANGE);
                    return;
                }
                let mut buf = Vec::with_capacity(total);
                for name in names {
                    buf.extend_from_slice(name.as_bytes());
                    buf.push(0);
                }
                reply.data(&buf);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn removexattr(&self, _req: &RequestCtx, ino: u64, name: &[u8], reply: ReplyEmpty) {
        if let Err(errno) = self.check_writable() {
            reply.error(errno);
            return;
        }
        match self.vfs.removexattr(InodeId(ino), name) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn getlk(&self, req: &RequestCtx, ino: u64, lock: LockIn, reply: ReplyLock) {
        let kind = match decode_byte_range_kind(req.dialect, lock.typ) {
            Ok(k) => k,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let query = ByteRangeLock {
            start: lock.start,
            end: lock.end,
            kind,
            pid: lock.pid,
        };
        match self
            .vfs
            .getlk(InodeId(ino), VfsLockOwner(lock.owner), query)
        {
            Ok(None) => reply.locked(lock.start, lock.end, ByteRangeLockKind::Unlock, 0),
            Ok(Some(conflict)) => {
                reply.locked(conflict.start, conflict.end, conflict.kind, conflict.pid);
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn setlk(&self, req: &RequestCtx, ino: u64, lock: LockIn, sleep: bool, reply: ReplyEmpty) {
        if lock.is_flock {
            let kind = match decode_flock_kind(req.dialect, lock.typ) {
                Ok(k) => k,
                Err(errno) => {
                    reply.error(errno);
                    return;
                }
            };
            let fh = VfsFileHandle(lock.fh);
            // Try non-blocking inline first; only offload contended blocking `flock` onto
            // `remote_rt.spawn_blocking` so waiters cannot starve all FUSE worker threads.
            let try_op = FlockOp {
                kind,
                non_blocking: true,
            };
            match self.vfs.flock(fh, try_op) {
                Ok(()) => reply.ok(),
                Err(VfsError::WouldBlock) if sleep => {
                    let vfs = self.vfs.clone();
                    let blocking_op = FlockOp {
                        kind,
                        non_blocking: false,
                    };
                    self.remote_rt.handle().spawn_blocking(move || {
                        match vfs.flock(fh, blocking_op) {
                            Ok(()) => reply.ok(),
                            Err(err) => reply.error(vfs_error_to_errno(&err)),
                        }
                    });
                }
                Err(err) => reply.error(vfs_error_to_errno(&err)),
            }
            return;
        }

        let kind = match decode_byte_range_kind(req.dialect, lock.typ) {
            Ok(k) => k,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let range = ByteRangeLock {
            start: lock.start,
            end: lock.end,
            kind,
            pid: lock.pid,
        };
        let inode = InodeId(ino);
        let owner = VfsLockOwner(lock.owner);
        // Try non-blocking inline first; offload contended `FUSE_SETLKW` onto `spawn_blocking`.
        match self.vfs.setlk(inode, owner, range, false) {
            Ok(()) => reply.ok(),
            Err(VfsError::WouldBlock) if sleep => {
                let vfs = self.vfs.clone();
                self.remote_rt.handle().spawn_blocking(move || {
                    match vfs.setlk(inode, owner, range, true) {
                        Ok(()) => reply.ok(),
                        Err(err) => reply.error(vfs_error_to_errno(&err)),
                    }
                });
            }
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn flush(&self, req: &RequestCtx, ino: u64, _fh: u64, lock_owner: u64, reply: ReplyEmpty) {
        // On macFUSE 5.5+ FSKit, returning `ENOSYS` permanently latches `_isFlushInhibited`
        // and eliminates per-close flush RPCs without setting `FOPEN_NOFLUSH` (which is stripped
        // on Darwin and breaks Linux `fcntl` lock release). Linux keeps POSIX lock release here.
        if req.dialect == Dialect::Darwin {
            reply.error(FuseErrno::ENOSYS);
            return;
        }
        match self
            .vfs
            .release_posix_locks(InodeId(ino), VfsLockOwner(lock_owner))
        {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn fsync(&self, req: &RequestCtx, ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty) {
        if req.dialect == Dialect::Linux && fh == 0 && self.no_open_support.load(Ordering::Acquire)
        {
            match self.vfs.getattr(InodeId(ino)) {
                Ok(_) => reply.ok(),
                Err(err) => reply.error(vfs_error_to_errno(&err)),
            }
            return;
        }
        match self.vfs.fsync(VfsFileHandle(fh), datasync) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn fsyncdir(&self, _req: &RequestCtx, ino: u64, _fh: u64, datasync: bool, reply: ReplyEmpty) {
        match self.vfs.fsyncdir(InodeId(ino), datasync) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn release(
        &self,
        _req: &RequestCtx,
        _ino: u64,
        fh: u64,
        _raw_flags: i32,
        _flush: bool,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        match self.vfs.release(VfsFileHandle(fh)) {
            Ok(()) | Err(VfsError::BadFileHandle) => reply.ok(),
            Err(err) => reply.error(vfs_error_to_errno(&err)),
        }
    }

    fn access(&self, req: &RequestCtx, ino: u64, mask: AccessFlags, reply: ReplyEmpty) {
        // On macOS FSKit, returning `ENOSYS` on read-write mounts disables redundant `FUSE_ACCESS`
        // RPC storms on every `stat`/`open`/`write`/`unlink` (saving 200-1000+ XPC round-trips per
        // workload) while mutating ops still enforce `check_writable() -> EROFS`.
        if req.dialect == Dialect::Darwin && !self.is_read_only() {
            reply.error(FuseErrno::ENOSYS);
            return;
        }
        match self.vfs.getattr(InodeId(ino)) {
            Ok(_) => {
                if self.is_read_only() && mask.contains(AccessFlags::W_OK) {
                    reply.error(FuseErrno::EROFS);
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
            Err(_) => reply.error(FuseErrno::EOVERFLOW),
        }
    } else if bytes.len() > size as usize {
        reply.error(FuseErrno::ERANGE);
    } else {
        reply.data(bytes);
    }
}

fn node_kind_to_file_type(kind: NodeKind) -> FuseFileType {
    match kind {
        NodeKind::RegularFile => FuseFileType::RegularFile,
        NodeKind::Directory => FuseFileType::Directory,
        NodeKind::Symlink => FuseFileType::Symlink,
    }
}

fn time_or_now_to_ns(t: TimeOrNow, now_ns: i64) -> i64 {
    match t {
        TimeOrNow::SpecificTimeNs(ns) => ns,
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
        ino: attr.inode.0,
        size: attr.size,
        blocks,
        atime_ns: attr.atime_ns,
        mtime_ns: attr.mtime_ns,
        ctime_ns: attr.ctime_ns,
        crtime_ns: attr.crtime_ns,
        kind: node_kind_to_file_type(attr.kind),
        perm: (attr.mode & 0o7777) as u16,
        nlink: attr.nlink,
        uid,
        gid,
        rdev: 0,
        blksize: VFS_IO_BLOCK_SIZE,
        flags: inode_flags_to_bsd_bits(attr.flags),
    }
}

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

/// Translate raw host OS `O_*` flags to [`VfsOpenFlags`].
///
/// When `strip_append` is `true` (Linux `FUSE_WRITEBACK_CACHE`), `O_APPEND` is stripped because
/// the kernel already computes explicit EOF write offsets and flushes dirty pages starting at
/// page-aligned offsets.
pub fn translate_open_flags(raw: i32, strip_append: bool) -> VfsOpenFlags {
    translate_open_flags_for_dialect(Dialect::host(), raw, strip_append)
}

/// Validate FUSE rename flags for the host dialect and return whether no-replace semantics
/// were requested.
pub fn parse_rename_flags(flags: RenameFlags) -> Result<bool, FuseErrno> {
    parse_rename_flags_for_dialect(Dialect::host(), flags)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;

    use bottomless_core::clock::SystemClock;
    use bottomless_core::config::KeyStoreConfig;
    use bottomless_core::crypto::ChunkId;
    use bottomless_core::init::{InitOptions, init_volume};
    use bottomless_core::local_vfs::LocalVfs;
    use bottomless_core::remote::OpenDalRemoteStore;
    use bottomless_core::vfs::{CasePolicy, ReadOutcome};

    use super::*;
    use crate::dispatch::{SessionState, dispatch_message};
    use crate::reply::ReplySink;
    use crate::reply::mock::MockSink;
    use crate::types::SessionAcl;
    use crate::wire::{FUSE_IN_HEADER_SIZE, Opcode};

    fn build_msg(opcode: Opcode, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(FUSE_IN_HEADER_SIZE + body.len());
        buf.extend_from_slice(&((FUSE_IN_HEADER_SIZE + body.len()) as u32).to_ne_bytes());
        buf.extend_from_slice(&(opcode as u32).to_ne_bytes());
        buf.extend_from_slice(&unique.to_ne_bytes());
        buf.extend_from_slice(&nodeid.to_ne_bytes());
        buf.extend_from_slice(&501u32.to_ne_bytes()); // uid
        buf.extend_from_slice(&20u32.to_ne_bytes()); // gid
        buf.extend_from_slice(&100u32.to_ne_bytes()); // pid
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(body);
        buf
    }

    fn make_test_fs() -> (tempfile::TempDir, BottomlessFs) {
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("cfg");
        let data_dir = tmp.path().join("data");
        let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
        let clock = Arc::new(SystemClock::new());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            init_volume(
                InitOptions {
                    name: "disp".into(),
                    remote_uri: "memory://".into(),
                    config_dir: Some(config_dir),
                    data_dir: Some(data_dir.clone()),
                    case_policy: CasePolicy::Sensitive,
                    allow_spotlight: true,
                    key_store_config: KeyStoreConfig::Env,
                    s3_endpoint: None,
                    s3_region: None,
                    gdrive_account: None,
                    tls_policy: None,
                },
                &remote,
                None,
                clock.as_ref(),
            )
            .await
            .unwrap();
        });
        let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
        let fs = BottomlessFs::new(vfs, clock, MountConfig::new("disp")).unwrap();
        (tmp, fs)
    }

    #[test]
    fn cold_hydrate_read_cancelled_by_fuse_interrupt_replies_eintr() {
        struct SlowColdVfs;
        impl Vfs for SlowColdVfs {
            fn statfs(&self) -> Result<StatFs, VfsError> {
                Err(VfsError::Io("unused".into()))
            }
            fn lookup(&self, _: InodeId, _: &[u8]) -> Result<VfsFileAttr, VfsError> {
                Err(VfsError::NotFound)
            }
            fn getattr(&self, _: InodeId) -> Result<VfsFileAttr, VfsError> {
                Err(VfsError::NotFound)
            }
            fn setattr(&self, _: InodeId, _: SetAttr) -> Result<VfsFileAttr, VfsError> {
                Err(VfsError::NotFound)
            }
            fn readdir(
                &self,
                _: InodeId,
                _: u64,
            ) -> Result<Vec<bottomless_core::vfs::DirEntry>, VfsError> {
                Ok(vec![])
            }
            fn readdirplus(
                &self,
                _: InodeId,
                _: u64,
            ) -> Result<Vec<bottomless_core::vfs::DirEntryPlus>, VfsError> {
                Ok(vec![])
            }
            fn open(
                &self,
                _: InodeId,
                _: VfsOpenFlags,
            ) -> Result<bottomless_core::vfs::OpenResult, VfsError> {
                Err(VfsError::NotFound)
            }
            fn read(&self, _: VfsFileHandle, _: u64, _: u32) -> Result<Vec<u8>, VfsError> {
                Ok(vec![])
            }
            fn try_read_inline(
                &self,
                _: VfsFileHandle,
                _: u64,
                _: u32,
            ) -> Result<ReadOutcome, VfsError> {
                Ok(ReadOutcome::NeedsHydrate(vec![ChunkId::from_bytes(
                    [1u8; 32],
                )]))
            }
            fn try_read_inline_into(
                &self,
                fh: VfsFileHandle,
                _offset: u64,
                buf: &mut bottomless_core::vfs::ReadBuf<'_>,
            ) -> Result<ReadIntoOutcome, VfsError> {
                // Sentinel fh == 99 simulates a buggy safe Vfs impl overreporting Ready(n)
                // beyond ReadBuf::filled().len().
                if fh.0 == 99 {
                    buf.put_slice(b"ok");
                    return Ok(ReadIntoOutcome::Ready(16));
                }
                Ok(ReadIntoOutcome::NeedsHydrate(vec![ChunkId::from_bytes(
                    [1u8; 32],
                )]))
            }
            fn read_cold_async(
                &self,
                _: VfsFileHandle,
                _: u64,
                _: u32,
                _: Vec<ChunkId>,
            ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, VfsError>> + Send + '_>> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(b"late".to_vec())
                })
            }
            fn write(&self, _: VfsFileHandle, _: u64, _: &[u8]) -> Result<u32, VfsError> {
                Ok(0)
            }
            fn create(
                &self,
                _: InodeId,
                _: &[u8],
                _: u32,
                _: VfsOpenFlags,
                _: PrincipalId,
            ) -> Result<(VfsFileAttr, bottomless_core::vfs::OpenResult), VfsError> {
                Err(VfsError::NotFound)
            }
            fn mkdir(
                &self,
                _: InodeId,
                _: &[u8],
                _: u32,
                _: PrincipalId,
            ) -> Result<VfsFileAttr, VfsError> {
                Err(VfsError::NotFound)
            }
            fn unlink(&self, _: InodeId, _: &[u8]) -> Result<(), VfsError> {
                Ok(())
            }
            fn rmdir(&self, _: InodeId, _: &[u8]) -> Result<(), VfsError> {
                Ok(())
            }
            fn rename(&self, _: InodeId, _: &[u8], _: InodeId, _: &[u8]) -> Result<(), VfsError> {
                Ok(())
            }
            fn link(&self, _: InodeId, _: InodeId, _: &[u8]) -> Result<VfsFileAttr, VfsError> {
                Err(VfsError::NotFound)
            }
            fn symlink(
                &self,
                _: InodeId,
                _: &[u8],
                _: &[u8],
                _: PrincipalId,
            ) -> Result<VfsFileAttr, VfsError> {
                Err(VfsError::NotFound)
            }
            fn readlink(&self, _: InodeId) -> Result<Vec<u8>, VfsError> {
                Ok(vec![])
            }
            fn setxattr(
                &self,
                _: InodeId,
                _: &[u8],
                _: &[u8],
                _: bottomless_core::vfs::XattrFlags,
            ) -> Result<(), VfsError> {
                Ok(())
            }
            fn getxattr(&self, _: InodeId, _: &[u8]) -> Result<Vec<u8>, VfsError> {
                Err(VfsError::NoData)
            }
            fn listxattr(&self, _: InodeId) -> Result<Vec<String>, VfsError> {
                Ok(vec![])
            }
            fn removexattr(&self, _: InodeId, _: &[u8]) -> Result<(), VfsError> {
                Ok(())
            }
            fn flock(&self, _: VfsFileHandle, _: FlockOp) -> Result<(), VfsError> {
                Ok(())
            }
            fn getlk(
                &self,
                _: InodeId,
                _: VfsLockOwner,
                _: ByteRangeLock,
            ) -> Result<Option<ByteRangeLock>, VfsError> {
                Ok(None)
            }
            fn setlk(
                &self,
                _: InodeId,
                _: VfsLockOwner,
                _: ByteRangeLock,
                _: bool,
            ) -> Result<(), VfsError> {
                Ok(())
            }
            fn release_posix_locks(&self, _: InodeId, _: VfsLockOwner) -> Result<(), VfsError> {
                Ok(())
            }
            fn fsync(&self, _: VfsFileHandle, _: bool) -> Result<(), VfsError> {
                Ok(())
            }
            fn fsyncdir(&self, _: InodeId, _: bool) -> Result<(), VfsError> {
                Ok(())
            }
            fn release(&self, _: VfsFileHandle) -> Result<(), VfsError> {
                Ok(())
            }
        }

        let fs = BottomlessFs::new(
            Arc::new(SlowColdVfs),
            Arc::new(SystemClock::new()),
            MountConfig::new("cold"),
        )
        .unwrap();
        let state = SessionState::new(Dialect::Linux, SessionAcl::Owner, 501, 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // Dispatch cold FUSE_READ (unique = 77)
        let mut r_body = Vec::new();
        r_body.extend_from_slice(&1u64.to_ne_bytes()); // fh
        r_body.extend_from_slice(&0u64.to_ne_bytes()); // offset
        r_body.extend_from_slice(&4096u32.to_ne_bytes()); // size
        r_body.extend_from_slice(&0u32.to_ne_bytes());
        r_body.extend_from_slice(&0u64.to_ne_bytes());
        r_body.extend_from_slice(&0u32.to_ne_bytes());
        r_body.extend_from_slice(&0u32.to_ne_bytes());
        let r_msg = build_msg(Opcode::Read, 77, 2, &r_body);
        dispatch_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &r_msg,
            None,
            None,
            &mut scratch,
        );

        // Send FUSE_INTERRUPT targeting unique = 77
        let int_msg = build_msg(Opcode::Interrupt, 78, 0, &77u64.to_ne_bytes());
        dispatch_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &int_msg,
            None,
            None,
            &mut scratch,
        );

        let replies = sink.wait_for_count(1, Duration::from_secs(2));
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].unique, 77);
        assert_eq!(replies[0].error, -FuseErrno::EINTR.to_wire(Dialect::Linux));

        // Verify ReadBuf initialization watermark enforcement across safe `dyn Vfs`:
        // fh == 99 writes only 2 bytes into ReadBuf but reports Ready(16) -> must reply -EIO.
        let mut over_body = Vec::new();
        over_body.extend_from_slice(&99u64.to_ne_bytes()); // fh
        over_body.extend_from_slice(&0u64.to_ne_bytes()); // offset
        over_body.extend_from_slice(&64u32.to_ne_bytes()); // size
        over_body.extend_from_slice(&0u32.to_ne_bytes());
        over_body.extend_from_slice(&0u64.to_ne_bytes());
        over_body.extend_from_slice(&0u32.to_ne_bytes());
        over_body.extend_from_slice(&0u32.to_ne_bytes());
        let over_msg = build_msg(Opcode::Read, 79, 2, &over_body);
        dispatch_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &over_msg,
            None,
            None,
            &mut scratch,
        );
        let over_replies = sink.take_all();
        assert_eq!(over_replies.len(), 1);
        assert_eq!(over_replies[0].unique, 79);
        assert_eq!(
            over_replies[0].error,
            -FuseErrno::EIO.to_wire(Dialect::Linux)
        );

        // Verify foreground cold-read timeout bounds stalled Hydrate reads and replies -EIO.
        let mut timeout_cfg = MountConfig::new("cold-timeout");
        timeout_cfg.cold_read_timeout = Duration::from_millis(50);
        let timeout_fs = BottomlessFs::new(
            Arc::new(SlowColdVfs),
            Arc::new(SystemClock::new()),
            timeout_cfg,
        )
        .unwrap();
        let timed_msg = build_msg(Opcode::Read, 80, 2, &r_body);
        dispatch_message(
            &state,
            &timeout_fs,
            ReplySink::Mock(sink.clone()),
            &timed_msg,
            None,
            None,
            &mut scratch,
        );
        let timed_replies = sink.wait_for_count(1, Duration::from_secs(2));
        assert_eq!(timed_replies.len(), 1);
        assert_eq!(timed_replies[0].unique, 80);
        assert_eq!(
            timed_replies[0].error,
            -FuseErrno::EIO.to_wire(Dialect::Linux)
        );
    }

    #[test]
    fn darwin_nonzero_xattr_position_returns_einval_and_contended_setlkw_offloads_to_remote_rt() {
        let (_tmp, fs) = make_test_fs();
        let state = SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // 1. Darwin SETXATTR & GETXATTR with position != 0 -> -EINVAL
        let mut sx = Vec::new();
        sx.extend_from_slice(&3u32.to_ne_bytes()); // size
        sx.extend_from_slice(&0u32.to_ne_bytes()); // flags
        sx.extend_from_slice(&4u32.to_ne_bytes()); // position = 4
        sx.extend_from_slice(&0u32.to_ne_bytes()); // setxattr_flags
        sx.extend_from_slice(b"com.test\0abc");
        let sx_msg = build_msg(Opcode::Setxattr, 10, ROOT_INODE.0, &sx);
        dispatch_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &sx_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all()[0].error,
            -FuseErrno::EINVAL.to_wire(Dialect::Darwin)
        );

        let mut gx = Vec::new();
        gx.extend_from_slice(&64u32.to_ne_bytes()); // size
        gx.extend_from_slice(&0u32.to_ne_bytes()); // padding
        gx.extend_from_slice(&4u32.to_ne_bytes()); // position = 4
        gx.extend_from_slice(&0u32.to_ne_bytes()); // padding2
        gx.extend_from_slice(b"com.test\0");
        let gx_msg = build_msg(Opcode::Getxattr, 11, ROOT_INODE.0, &gx);
        dispatch_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &gx_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all()[0].error,
            -FuseErrno::EINVAL.to_wire(Dialect::Darwin)
        );

        // 2. Contended blocking FUSE_SETLKW offloads onto remote_rt without blocking worker thread
        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::Owner, 501, 1024 * 1024);
        let (attr, open1) = fs
            .vfs
            .create(
                ROOT_INODE,
                b"lockfile",
                0o644,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
                PrincipalId { uid: 501, gid: 20 },
            )
            .unwrap();
        let open2 = fs
            .vfs
            .open(attr.inode, VfsOpenFlags::READ.union(VfsOpenFlags::WRITE))
            .unwrap();

        let make_lk = |fh: u64, owner: u64, typ: u32, lk_flags: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&fh.to_ne_bytes());
            b.extend_from_slice(&owner.to_ne_bytes());
            b.extend_from_slice(&0u64.to_ne_bytes()); // start
            b.extend_from_slice(&u64::MAX.to_ne_bytes()); // end
            b.extend_from_slice(&typ.to_ne_bytes());
            b.extend_from_slice(&100u32.to_ne_bytes()); // pid
            b.extend_from_slice(&lk_flags.to_ne_bytes());
            b.extend_from_slice(&0u32.to_ne_bytes());
            b
        };

        // Acquire exclusive flock on open1 (Linux F_WRLCK = 1, FUSE_LK_FLOCK = 1)
        let lk1 = build_msg(
            Opcode::Setlk,
            20,
            attr.inode.0,
            &make_lk(open1.fh.0, 1, 1, 1),
        );
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &lk1,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);

        // Blocking SETLKW on open2 must return immediately (offloaded to remote_rt) while waiting!
        let lk2 = build_msg(
            Opcode::Setlkw,
            21,
            attr.inode.0,
            &make_lk(open2.fh.0, 2, 1, 1),
        );
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &lk2,
            None,
            None,
            &mut scratch,
        );
        assert!(
            sink.take_all().is_empty(),
            "contended blocking flock must offload rather than block the worker thread"
        );

        // Unlock open1 (Linux F_UNLCK = 2) -> offloaded open2 waiter acquires lock and replies Ok!
        let unlk1 = build_msg(
            Opcode::Setlk,
            22,
            attr.inode.0,
            &make_lk(open1.fh.0, 1, 2, 1),
        );
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &unlk1,
            None,
            None,
            &mut scratch,
        );
        let replies = sink.wait_for_count(2, Duration::from_secs(2));
        assert_eq!(replies.len(), 2);
        assert!(replies.iter().any(|r| r.unique == 21 && r.error == 0));
        assert!(replies.iter().any(|r| r.unique == 22 && r.error == 0));

        fs.vfs.release(open2.fh).unwrap();
        fs.vfs.release(open1.fh).unwrap();
    }

    #[test]
    fn readdirplus_multi_page_matches_unbounded_and_respects_buffer_limit() {
        use std::sync::Mutex;

        struct SpyVfs {
            inner: Arc<dyn Vfs>,
            recorded_limits: Mutex<Vec<Option<usize>>>,
        }

        impl Vfs for SpyVfs {
            fn case_policy(&self) -> CasePolicy {
                self.inner.case_policy()
            }
            fn statfs(&self) -> Result<StatFs, VfsError> {
                self.inner.statfs()
            }
            fn lookup(&self, p: InodeId, n: &[u8]) -> Result<VfsFileAttr, VfsError> {
                self.inner.lookup(p, n)
            }
            fn getattr(&self, i: InodeId) -> Result<VfsFileAttr, VfsError> {
                self.inner.getattr(i)
            }
            fn setattr(&self, i: InodeId, a: SetAttr) -> Result<VfsFileAttr, VfsError> {
                self.inner.setattr(i, a)
            }
            fn readdir(
                &self,
                i: InodeId,
                o: u64,
            ) -> Result<Vec<bottomless_core::vfs::DirEntry>, VfsError> {
                self.inner.readdir(i, o)
            }
            fn readdir_limited(
                &self,
                i: InodeId,
                o: u64,
                limit: Option<usize>,
            ) -> Result<Vec<bottomless_core::vfs::DirEntry>, VfsError> {
                self.recorded_limits.lock().unwrap().push(limit);
                self.inner.readdir_limited(i, o, limit)
            }
            fn readdirplus(
                &self,
                i: InodeId,
                o: u64,
            ) -> Result<Vec<bottomless_core::vfs::DirEntryPlus>, VfsError> {
                self.inner.readdirplus(i, o)
            }
            fn readdirplus_limited(
                &self,
                i: InodeId,
                o: u64,
                limit: Option<usize>,
            ) -> Result<Vec<bottomless_core::vfs::DirEntryPlus>, VfsError> {
                self.recorded_limits.lock().unwrap().push(limit);
                self.inner.readdirplus_limited(i, o, limit)
            }
            fn open(
                &self,
                i: InodeId,
                f: VfsOpenFlags,
            ) -> Result<bottomless_core::vfs::OpenResult, VfsError> {
                self.inner.open(i, f)
            }
            fn read(&self, fh: VfsFileHandle, o: u64, s: u32) -> Result<Vec<u8>, VfsError> {
                self.inner.read(fh, o, s)
            }
            fn write(&self, fh: VfsFileHandle, o: u64, d: &[u8]) -> Result<u32, VfsError> {
                self.inner.write(fh, o, d)
            }
            fn fsync(&self, fh: VfsFileHandle, ds: bool) -> Result<(), VfsError> {
                self.inner.fsync(fh, ds)
            }
            fn release(&self, fh: VfsFileHandle) -> Result<(), VfsError> {
                self.inner.release(fh)
            }
            fn create(
                &self,
                p: InodeId,
                n: &[u8],
                m: u32,
                f: VfsOpenFlags,
                o: PrincipalId,
            ) -> Result<(VfsFileAttr, bottomless_core::vfs::OpenResult), VfsError> {
                self.inner.create(p, n, m, f, o)
            }
            fn mkdir(
                &self,
                p: InodeId,
                n: &[u8],
                m: u32,
                o: PrincipalId,
            ) -> Result<VfsFileAttr, VfsError> {
                self.inner.mkdir(p, n, m, o)
            }
            fn unlink(&self, p: InodeId, n: &[u8]) -> Result<(), VfsError> {
                self.inner.unlink(p, n)
            }
            fn rmdir(&self, p: InodeId, n: &[u8]) -> Result<(), VfsError> {
                self.inner.rmdir(p, n)
            }
            fn rename(
                &self,
                op: InodeId,
                on: &[u8],
                np: InodeId,
                nn: &[u8],
            ) -> Result<(), VfsError> {
                self.inner.rename(op, on, np, nn)
            }
            fn link(&self, i: InodeId, np: InodeId, nn: &[u8]) -> Result<VfsFileAttr, VfsError> {
                self.inner.link(i, np, nn)
            }
            fn symlink(
                &self,
                p: InodeId,
                n: &[u8],
                t: &[u8],
                o: PrincipalId,
            ) -> Result<VfsFileAttr, VfsError> {
                self.inner.symlink(p, n, t, o)
            }
            fn readlink(&self, i: InodeId) -> Result<Vec<u8>, VfsError> {
                self.inner.readlink(i)
            }
            fn setxattr(
                &self,
                i: InodeId,
                n: &[u8],
                v: &[u8],
                f: bottomless_core::vfs::XattrFlags,
            ) -> Result<(), VfsError> {
                self.inner.setxattr(i, n, v, f)
            }
            fn getxattr(&self, i: InodeId, n: &[u8]) -> Result<Vec<u8>, VfsError> {
                self.inner.getxattr(i, n)
            }
            fn listxattr(&self, i: InodeId) -> Result<Vec<String>, VfsError> {
                self.inner.listxattr(i)
            }
            fn removexattr(&self, i: InodeId, n: &[u8]) -> Result<(), VfsError> {
                self.inner.removexattr(i, n)
            }
            fn flock(&self, fh: VfsFileHandle, op: FlockOp) -> Result<(), VfsError> {
                self.inner.flock(fh, op)
            }
            fn getlk(
                &self,
                i: InodeId,
                o: VfsLockOwner,
                l: ByteRangeLock,
            ) -> Result<Option<ByteRangeLock>, VfsError> {
                self.inner.getlk(i, o, l)
            }
            fn setlk(
                &self,
                i: InodeId,
                o: VfsLockOwner,
                l: ByteRangeLock,
                b: bool,
            ) -> Result<(), VfsError> {
                self.inner.setlk(i, o, l, b)
            }
            fn release_posix_locks(&self, i: InodeId, o: VfsLockOwner) -> Result<(), VfsError> {
                self.inner.release_posix_locks(i, o)
            }
            fn fsyncdir(&self, i: InodeId, ds: bool) -> Result<(), VfsError> {
                self.inner.fsyncdir(i, ds)
            }
        }

        let (_tmp, base_fs) = make_test_fs();
        let owner = PrincipalId { uid: 501, gid: 20 };
        for i in 0..25usize {
            let name = if i % 3 == 0 {
                format!("long_file_name_for_alignment_test_{i:02}.dat")
            } else {
                format!("f{i:02}")
            };
            let (_, open) = base_fs
                .vfs
                .create(
                    ROOT_INODE,
                    name.as_bytes(),
                    0o644,
                    VfsOpenFlags::WRITE,
                    owner,
                )
                .unwrap();
            base_fs.vfs.release(open.fh).unwrap();
        }
        let expected = base_fs.vfs.readdirplus(ROOT_INODE, 0).unwrap();
        let spy = Arc::new(SpyVfs {
            inner: base_fs.vfs.clone(),
            recorded_limits: Mutex::new(Vec::new()),
        });
        let fs = BottomlessFs::new(spy.clone(), base_fs.clock.clone(), MountConfig::new("disp"))
            .unwrap();

        let state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 4 * 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();
        let entry_out_size = 128usize; // Linux fuse_entry_out

        let make_readdirplus_body = |offset: u64, size: u32| {
            let mut b = Vec::with_capacity(40);
            b.extend_from_slice(&1u64.to_ne_bytes()); // fh
            b.extend_from_slice(&offset.to_ne_bytes());
            b.extend_from_slice(&size.to_ne_bytes());
            b.extend_from_slice(&0u32.to_ne_bytes()); // read_flags
            b.extend_from_slice(&0u64.to_ne_bytes()); // lock_owner
            b.extend_from_slice(&0u32.to_ne_bytes()); // flags
            b.extend_from_slice(&0u32.to_ne_bytes()); // padding
            b
        };

        let decode_entries = |payload: &[u8]| -> Vec<(u64, u64, String)> {
            let mut out = Vec::new();
            let mut pos = 0usize;
            while pos < payload.len() {
                let dirent_off = pos + entry_out_size;
                let ino =
                    u64::from_ne_bytes(payload[dirent_off..dirent_off + 8].try_into().unwrap());
                let off = u64::from_ne_bytes(
                    payload[dirent_off + 8..dirent_off + 16].try_into().unwrap(),
                );
                let namelen = u32::from_ne_bytes(
                    payload[dirent_off + 16..dirent_off + 20]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let name_start = dirent_off + 24;
                let name =
                    String::from_utf8(payload[name_start..name_start + namelen].to_vec()).unwrap();
                out.push((ino, off, name));
                let entry_size = (entry_out_size + 24 + namelen + 7) & !7;
                pos += entry_size;
            }
            out
        };

        for buf_size in [200u32, 512, 1024, 4096, 65536] {
            spy.recorded_limits.lock().unwrap().clear();
            let mut offset = 0u64;
            let mut walked = Vec::new();
            let mut unique = 100u64;
            loop {
                let msg = build_msg(
                    Opcode::Readdirplus,
                    unique,
                    ROOT_INODE.0,
                    &make_readdirplus_body(offset, buf_size),
                );
                unique += 1;
                dispatch_message(
                    &state,
                    &fs,
                    ReplySink::Mock(sink.clone()),
                    &msg,
                    None,
                    None,
                    &mut scratch,
                );
                let reply = sink.take_all().pop().unwrap();
                assert_eq!(reply.error, 0);
                if reply.payload.is_empty() {
                    break;
                }
                let page = decode_entries(&reply.payload);
                assert!(!page.is_empty());
                offset = page.last().unwrap().1;
                walked.extend(page);
            }

            assert_eq!(walked[0], (ROOT_INODE.0, 1, ".".to_string()));
            assert_eq!(walked[1], (ROOT_INODE.0, 2, "..".to_string()));
            let children: Vec<(u64, u64, String)> = walked[2..].to_vec();
            let expected_tuples: Vec<(u64, u64, String)> = expected
                .iter()
                .map(|e| (e.entry.inode.0, e.entry.cookie + 2, e.entry.name.clone()))
                .collect();
            assert_eq!(
                children, expected_tuples,
                "mismatch for buf_size={buf_size}"
            );

            let max_possible = ((buf_size as usize) / (entry_out_size + 24)).max(1);
            let limits = spy.recorded_limits.lock().unwrap();
            assert!(!limits.is_empty());
            for lim in limits.iter() {
                let lim = lim.expect("FUSE readdirplus must pass a bounded Some(limit)");
                assert!(
                    (1..=max_possible).contains(&lim),
                    "buf_size={buf_size}: expected limit in 1..={max_possible}, got {lim}"
                );
            }
        }

        // Tiny buffer (< min_entry_bytes) on missing inode still propagates -ENOENT.
        let missing_msg = build_msg(
            Opcode::Readdirplus,
            999,
            999_999,
            &make_readdirplus_body(2, 64),
        );
        dispatch_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &missing_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all()[0].error,
            -FuseErrno::ENOENT.to_wire(Dialect::Linux)
        );

        // Now verify `FUSE_READDIR` also passes bounded `readdir_limited` limits across pages.
        let decode_dirents = |payload: &[u8]| -> Vec<(u64, u64, String)> {
            let mut out = Vec::new();
            let mut pos = 0usize;
            while pos < payload.len() {
                let ino = u64::from_ne_bytes(payload[pos..pos + 8].try_into().unwrap());
                let off = u64::from_ne_bytes(payload[pos + 8..pos + 16].try_into().unwrap());
                let namelen =
                    u32::from_ne_bytes(payload[pos + 16..pos + 20].try_into().unwrap()) as usize;
                let name_start = pos + 24;
                let name =
                    String::from_utf8(payload[name_start..name_start + namelen].to_vec()).unwrap();
                out.push((ino, off, name));
                pos += (24 + namelen + 7) & !7;
            }
            out
        };

        for buf_size in [64u32, 128, 256, 1024, 4096] {
            spy.recorded_limits.lock().unwrap().clear();
            let mut offset = 0u64;
            let mut walked = Vec::new();
            let mut unique = 500u64;
            loop {
                let msg = build_msg(
                    Opcode::Readdir,
                    unique,
                    ROOT_INODE.0,
                    &make_readdirplus_body(offset, buf_size),
                );
                unique += 1;
                dispatch_message(
                    &state,
                    &fs,
                    ReplySink::Mock(sink.clone()),
                    &msg,
                    None,
                    None,
                    &mut scratch,
                );
                let reply = sink.take_all().pop().unwrap();
                assert_eq!(reply.error, 0);
                if reply.payload.is_empty() {
                    break;
                }
                let page = decode_dirents(&reply.payload);
                assert!(!page.is_empty());
                offset = page.last().unwrap().1;
                walked.extend(page);
            }

            assert_eq!(walked[0], (ROOT_INODE.0, 1, ".".to_string()));
            assert_eq!(walked[1], (ROOT_INODE.0, 2, "..".to_string()));
            let children: Vec<(u64, u64, String)> = walked[2..].to_vec();
            let expected_tuples: Vec<(u64, u64, String)> = expected
                .iter()
                .map(|e| (e.entry.inode.0, e.entry.cookie + 2, e.entry.name.clone()))
                .collect();
            assert_eq!(
                children, expected_tuples,
                "readdir mismatch for buf_size={buf_size}"
            );

            let max_possible = ((buf_size as usize) / 24).max(1);
            let limits = spy.recorded_limits.lock().unwrap();
            assert!(!limits.is_empty());
            for lim in limits.iter() {
                let lim = lim.expect("FUSE readdir must pass a bounded Some(limit)");
                assert!(
                    (1..=max_possible).contains(&lim),
                    "readdir buf_size={buf_size}: expected limit in 1..={max_possible}, got {lim}"
                );
            }
        }
    }

    struct CountingVfs {
        inner: Arc<dyn Vfs>,
        getattr_calls: AtomicU64,
        setattr_calls: AtomicU64,
        write_calls: AtomicU64,
        write_with_options_calls: AtomicU64,
        last_preserve_mtime: AtomicBool,
        removexattr_calls: AtomicU64,
    }

    impl CountingVfs {
        fn new(inner: Arc<dyn Vfs>) -> Self {
            Self {
                inner,
                getattr_calls: AtomicU64::new(0),
                setattr_calls: AtomicU64::new(0),
                write_calls: AtomicU64::new(0),
                write_with_options_calls: AtomicU64::new(0),
                last_preserve_mtime: AtomicBool::new(false),
                removexattr_calls: AtomicU64::new(0),
            }
        }

        fn reset_counts(&self) {
            self.getattr_calls.store(0, Ordering::SeqCst);
            self.setattr_calls.store(0, Ordering::SeqCst);
            self.write_calls.store(0, Ordering::SeqCst);
            self.write_with_options_calls.store(0, Ordering::SeqCst);
            self.removexattr_calls.store(0, Ordering::SeqCst);
        }
    }

    impl Vfs for CountingVfs {
        fn case_policy(&self) -> CasePolicy {
            self.inner.case_policy()
        }
        fn statfs(&self) -> Result<StatFs, VfsError> {
            self.inner.statfs()
        }
        fn lookup(&self, p: InodeId, n: &[u8]) -> Result<VfsFileAttr, VfsError> {
            self.inner.lookup(p, n)
        }
        fn getattr(&self, i: InodeId) -> Result<VfsFileAttr, VfsError> {
            self.getattr_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.getattr(i)
        }
        fn setattr(&self, i: InodeId, a: SetAttr) -> Result<VfsFileAttr, VfsError> {
            self.setattr_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.setattr(i, a)
        }
        fn readdir(
            &self,
            i: InodeId,
            o: u64,
        ) -> Result<Vec<bottomless_core::vfs::DirEntry>, VfsError> {
            self.inner.readdir(i, o)
        }
        fn readdirplus(
            &self,
            i: InodeId,
            o: u64,
        ) -> Result<Vec<bottomless_core::vfs::DirEntryPlus>, VfsError> {
            self.inner.readdirplus(i, o)
        }
        fn open(
            &self,
            i: InodeId,
            f: VfsOpenFlags,
        ) -> Result<bottomless_core::vfs::OpenResult, VfsError> {
            self.inner.open(i, f)
        }
        fn read(&self, fh: VfsFileHandle, o: u64, s: u32) -> Result<Vec<u8>, VfsError> {
            self.inner.read(fh, o, s)
        }
        fn write(&self, fh: VfsFileHandle, o: u64, d: &[u8]) -> Result<u32, VfsError> {
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.write(fh, o, d)
        }
        fn write_with_options(
            &self,
            fh: VfsFileHandle,
            o: u64,
            d: &[u8],
            preserve_mtime: bool,
        ) -> Result<u32, VfsError> {
            self.write_with_options_calls.fetch_add(1, Ordering::SeqCst);
            self.last_preserve_mtime
                .store(preserve_mtime, Ordering::SeqCst);
            self.inner.write_with_options(fh, o, d, preserve_mtime)
        }
        fn create(
            &self,
            p: InodeId,
            n: &[u8],
            m: u32,
            f: VfsOpenFlags,
            o: PrincipalId,
        ) -> Result<(VfsFileAttr, bottomless_core::vfs::OpenResult), VfsError> {
            self.inner.create(p, n, m, f, o)
        }
        fn mkdir(
            &self,
            p: InodeId,
            n: &[u8],
            m: u32,
            o: PrincipalId,
        ) -> Result<VfsFileAttr, VfsError> {
            self.inner.mkdir(p, n, m, o)
        }
        fn unlink(&self, p: InodeId, n: &[u8]) -> Result<(), VfsError> {
            self.inner.unlink(p, n)
        }
        fn rmdir(&self, p: InodeId, n: &[u8]) -> Result<(), VfsError> {
            self.inner.rmdir(p, n)
        }
        fn rename(&self, op: InodeId, on: &[u8], np: InodeId, nn: &[u8]) -> Result<(), VfsError> {
            self.inner.rename(op, on, np, nn)
        }
        fn link(&self, i: InodeId, np: InodeId, nn: &[u8]) -> Result<VfsFileAttr, VfsError> {
            self.inner.link(i, np, nn)
        }
        fn symlink(
            &self,
            p: InodeId,
            n: &[u8],
            t: &[u8],
            o: PrincipalId,
        ) -> Result<VfsFileAttr, VfsError> {
            self.inner.symlink(p, n, t, o)
        }
        fn readlink(&self, i: InodeId) -> Result<Vec<u8>, VfsError> {
            self.inner.readlink(i)
        }
        fn setxattr(
            &self,
            i: InodeId,
            n: &[u8],
            v: &[u8],
            f: bottomless_core::vfs::XattrFlags,
        ) -> Result<(), VfsError> {
            self.inner.setxattr(i, n, v, f)
        }
        fn getxattr(&self, i: InodeId, n: &[u8]) -> Result<Vec<u8>, VfsError> {
            self.inner.getxattr(i, n)
        }
        fn listxattr(&self, i: InodeId) -> Result<Vec<String>, VfsError> {
            self.inner.listxattr(i)
        }
        fn removexattr(&self, i: InodeId, n: &[u8]) -> Result<(), VfsError> {
            self.removexattr_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.removexattr(i, n)
        }
        fn flock(&self, fh: VfsFileHandle, op: FlockOp) -> Result<(), VfsError> {
            self.inner.flock(fh, op)
        }
        fn getlk(
            &self,
            i: InodeId,
            o: VfsLockOwner,
            l: ByteRangeLock,
        ) -> Result<Option<ByteRangeLock>, VfsError> {
            self.inner.getlk(i, o, l)
        }
        fn setlk(
            &self,
            i: InodeId,
            o: VfsLockOwner,
            l: ByteRangeLock,
            b: bool,
        ) -> Result<(), VfsError> {
            self.inner.setlk(i, o, l, b)
        }
        fn release_posix_locks(&self, i: InodeId, o: VfsLockOwner) -> Result<(), VfsError> {
            self.inner.release_posix_locks(i, o)
        }
        fn fsync(&self, fh: VfsFileHandle, ds: bool) -> Result<(), VfsError> {
            self.inner.fsync(fh, ds)
        }
        fn fsyncdir(&self, i: InodeId, ds: bool) -> Result<(), VfsError> {
            self.inner.fsyncdir(i, ds)
        }
        fn release(&self, fh: VfsFileHandle) -> Result<(), VfsError> {
            self.inner.release(fh)
        }
    }

    fn make_setattr_body(
        dialect: Dialect,
        valid: u32,
        size: u64,
        mtime_ns: Option<i64>,
        uid: u32,
        gid: u32,
    ) -> Vec<u8> {
        let (mtime_sec, mtime_nsec) = match mtime_ns {
            Some(ns) => (
                ns.div_euclid(1_000_000_000),
                ns.rem_euclid(1_000_000_000) as u32,
            ),
            None => (0, 0),
        };
        let mut b = Vec::new();
        b.extend_from_slice(&valid.to_ne_bytes()); // valid
        b.extend_from_slice(&0u32.to_ne_bytes()); // padding
        b.extend_from_slice(&0u64.to_ne_bytes()); // fh
        b.extend_from_slice(&size.to_ne_bytes()); // size
        b.extend_from_slice(&0u64.to_ne_bytes()); // lock_owner
        b.extend_from_slice(&0i64.to_ne_bytes()); // atime
        b.extend_from_slice(&mtime_sec.to_ne_bytes()); // mtime
        b.extend_from_slice(&0i64.to_ne_bytes()); // ctime
        b.extend_from_slice(&0u32.to_ne_bytes()); // atimensec
        b.extend_from_slice(&mtime_nsec.to_ne_bytes()); // mtimensec
        b.extend_from_slice(&0u32.to_ne_bytes()); // ctimensec
        b.extend_from_slice(&0u32.to_ne_bytes()); // mode
        b.extend_from_slice(&0u32.to_ne_bytes()); // unused4
        b.extend_from_slice(&uid.to_ne_bytes()); // uid
        b.extend_from_slice(&gid.to_ne_bytes()); // gid
        b.extend_from_slice(&0u32.to_ne_bytes()); // unused5
        if dialect == Dialect::Darwin {
            b.extend_from_slice(&0i64.to_ne_bytes()); // bkuptime
            b.extend_from_slice(&0i64.to_ne_bytes()); // ctime_darwin
            b.extend_from_slice(&0i64.to_ne_bytes()); // btime
            b.extend_from_slice(&0u32.to_ne_bytes()); // bkuptimensec
            b.extend_from_slice(&0u32.to_ne_bytes()); // ctimensec_darwin
            b.extend_from_slice(&0u32.to_ne_bytes()); // btimensec
            b.extend_from_slice(&0u32.to_ne_bytes()); // flags
        }
        b
    }

    fn make_write_body(fh: u64, offset: u64, write_flags: u32, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(40 + data.len());
        b.extend_from_slice(&fh.to_ne_bytes());
        b.extend_from_slice(&offset.to_ne_bytes());
        b.extend_from_slice(&(data.len() as u32).to_ne_bytes());
        b.extend_from_slice(&write_flags.to_ne_bytes());
        b.extend_from_slice(&0u64.to_ne_bytes()); // lock_owner
        b.extend_from_slice(&0u32.to_ne_bytes()); // flags
        b.extend_from_slice(&0u32.to_ne_bytes()); // padding
        b.extend_from_slice(data);
        b
    }

    #[test]
    fn writeback_flush_uses_atomic_write_with_options_and_serializes_with_setattr_mtime() {
        use crate::wire::fattr;
        use bottomless_core::clock::ManualClock;

        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("cfg");
        let data_dir = tmp.path().join("data");
        let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            init_volume(
                InitOptions {
                    name: "wb-atomic".into(),
                    remote_uri: "memory://".into(),
                    config_dir: Some(config_dir),
                    data_dir: Some(data_dir.clone()),
                    case_policy: CasePolicy::Sensitive,
                    allow_spotlight: true,
                    key_store_config: KeyStoreConfig::Env,
                    s3_endpoint: None,
                    s3_region: None,
                    gdrive_account: None,
                    tls_policy: None,
                },
                &remote,
                None,
                clock.as_ref(),
            )
            .await
            .unwrap();
        });

        let raw_vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
        let spy = Arc::new(CountingVfs::new(raw_vfs.clone()));
        let fs = Arc::new(
            BottomlessFs::new(spy.clone(), clock.clone(), MountConfig::new("wb-atomic")).unwrap(),
        );
        fs.set_writeback_cache_enabled(true);

        let (attr, opened) = raw_vfs
            .create(
                ROOT_INODE,
                b"wb.bin",
                0o644,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
                PrincipalId { uid: 501, gid: 20 },
            )
            .unwrap();

        let state = SessionState::new(Dialect::Linux, SessionAcl::Owner, 501, 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // Kernel sets authoritative mtime via FUSE_SETATTR.
        let kernel_mtime_ns = 1_500_000_000i64;
        let sa_msg = build_msg(
            Opcode::Setattr,
            1,
            attr.inode.0,
            &make_setattr_body(Dialect::Linux, fattr::MTIME, 0, Some(kernel_mtime_ns), 0, 0),
        );
        dispatch_message(
            &state,
            fs.as_ref(),
            ReplySink::Mock(sink.clone()),
            &sa_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);

        // Advance clock, then send an inline FUSE_WRITE_CACHE flush: must invoke
        // write_with_options(preserve_mtime=true) with ZERO getattr/setattr calls.
        clock.set_ns(9_000_000_000);
        spy.reset_counts();
        let w_inline = build_msg(
            Opcode::Write,
            2,
            attr.inode.0,
            &make_write_body(
                opened.fh.0,
                0,
                WriteFlags::FUSE_WRITE_CACHE.bits(),
                b"inline-wb",
            ),
        );
        dispatch_message(
            &state,
            fs.as_ref(),
            ReplySink::Mock(sink.clone()),
            &w_inline,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);
        assert_eq!(spy.write_with_options_calls.load(Ordering::SeqCst), 1);
        assert!(spy.last_preserve_mtime.load(Ordering::SeqCst));
        assert_eq!(spy.getattr_calls.load(Ordering::SeqCst), 0);
        assert_eq!(spy.setattr_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            raw_vfs.getattr(attr.inode).unwrap().mtime_ns,
            kernel_mtime_ns
        );

        // Transition to staged chunked file (> 4 KiB) via FUSE_WRITE_CACHE: still zero
        // getattr/setattr calls and mtime remains preserved.
        spy.reset_counts();
        let big = vec![0xABu8; bottomless_core::vfs::INLINE_MAX_BYTES + 512];
        let w_staged = build_msg(
            Opcode::Write,
            3,
            attr.inode.0,
            &make_write_body(opened.fh.0, 0, WriteFlags::FUSE_WRITE_CACHE.bits(), &big),
        );
        dispatch_message(
            &state,
            fs.as_ref(),
            ReplySink::Mock(sink.clone()),
            &w_staged,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);
        assert_eq!(spy.write_with_options_calls.load(Ordering::SeqCst), 1);
        assert_eq!(spy.getattr_calls.load(Ordering::SeqCst), 0);
        assert_eq!(spy.setattr_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            raw_vfs.getattr(attr.inode).unwrap().mtime_ns,
            kernel_mtime_ns
        );

        // Concurrent FUSE_WRITE_CACHE flushes must serialize with explicit FUSE_SETATTR(mtime)
        // and never clobber the explicit utimensat timestamp.
        let fs_writer = fs.clone();
        let fh = opened.fh;
        let ino = attr.inode;
        let writer_handle = std::thread::spawn(move || {
            for i in 0..40u64 {
                fs_writer
                    .write_preserving_mtime(ino, fh, i * 64, &[0xCCu8; 64], true)
                    .unwrap();
            }
        });
        let explicit_mtime_1 = 5_000_000_000i64;
        let explicit_mtime_2 = 7_000_000_000i64;
        for (unique, mtime) in [(10, explicit_mtime_1), (11, explicit_mtime_2)] {
            let sa = build_msg(
                Opcode::Setattr,
                unique,
                ino.0,
                &make_setattr_body(Dialect::Linux, fattr::MTIME, 0, Some(mtime), 0, 0),
            );
            dispatch_message(
                &state,
                fs.as_ref(),
                ReplySink::Mock(sink.clone()),
                &sa,
                None,
                None,
                &mut scratch,
            );
            assert_eq!(sink.take_all()[0].error, 0);
        }
        writer_handle.join().unwrap();
        assert_eq!(
            raw_vfs.getattr(ino).unwrap().mtime_ns,
            explicit_mtime_2,
            "writeback flushes must never clobber explicit setattr(mtime)"
        );

        raw_vfs.release(opened.fh).unwrap();
    }

    #[test]
    fn security_capability_clearing_is_linux_only() {
        use crate::wire::fattr;
        use bottomless_core::vfs::XattrFlags;

        let (_tmp, base_fs) = make_test_fs();
        let spy = Arc::new(CountingVfs::new(base_fs.vfs.clone()));
        let fs = BottomlessFs::new(
            spy.clone(),
            base_fs.clock.clone(),
            MountConfig::new("cap-gate"),
        )
        .unwrap();

        let (attr, opened) = base_fs
            .vfs
            .create(
                ROOT_INODE,
                b"tool",
                0o6755,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
                PrincipalId { uid: 501, gid: 20 },
            )
            .unwrap();
        base_fs
            .vfs
            .setxattr(
                attr.inode,
                b"security.capability",
                b"cap-v2",
                XattrFlags::CreateOrReplace,
            )
            .unwrap();

        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // 1. Darwin dialect: O_TRUNC (0x0400), setattr(size), setattr(uid), and
        //    write(FUSE_WRITE_KILL_SUIDGID) must NEVER invoke removexattr.
        let darwin_state =
            SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        spy.reset_counts();

        let mut open_darwin = Vec::new();
        open_darwin.extend_from_slice(&(0x0002u32 | 0x0400u32).to_ne_bytes()); // O_RDWR | O_TRUNC (Darwin)
        open_darwin.extend_from_slice(&0u32.to_ne_bytes());
        let open_msg = build_msg(Opcode::Open, 1, attr.inode.0, &open_darwin);
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &open_msg,
            None,
            None,
            &mut scratch,
        );
        let open_reply = sink.take_all().pop().unwrap();
        assert_eq!(open_reply.error, 0);
        let darwin_fh = u64::from_ne_bytes(open_reply.payload[0..8].try_into().unwrap());
        base_fs.vfs.release(VfsFileHandle(darwin_fh)).unwrap();

        let sa_size_darwin = build_msg(
            Opcode::Setattr,
            2,
            attr.inode.0,
            &make_setattr_body(Dialect::Darwin, fattr::SIZE, 0, None, 0, 0),
        );
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &sa_size_darwin,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);

        let sa_uid_darwin = build_msg(
            Opcode::Setattr,
            3,
            attr.inode.0,
            &make_setattr_body(Dialect::Darwin, fattr::UID, 0, None, 501, 20),
        );
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &sa_uid_darwin,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);

        let w_killpriv_darwin = build_msg(
            Opcode::Write,
            4,
            attr.inode.0,
            &make_write_body(
                opened.fh.0,
                0,
                WriteFlags::FUSE_WRITE_KILL_SUIDGID.bits(),
                b"hi",
            ),
        );
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &w_killpriv_darwin,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);

        assert_eq!(
            spy.removexattr_calls.load(Ordering::SeqCst),
            0,
            "Darwin dialect must never call removexattr(security.capability)"
        );
        assert_eq!(
            base_fs
                .vfs
                .getxattr(attr.inode, b"security.capability")
                .unwrap(),
            b"cap-v2"
        );
        // suid/sgid bits were still stripped on FUSE_WRITE_KILL_SUIDGID.
        assert_eq!(base_fs.vfs.getattr(attr.inode).unwrap().mode & 0o6000, 0);

        // 2. Linux dialect: O_TRUNC (0x0200), setattr(size), and write(FUSE_WRITE_KILL_SUIDGID)
        //    all clear security.capability when present.
        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::Owner, 501, 1024 * 1024);

        let mut open_linux = Vec::new();
        open_linux.extend_from_slice(&(0x0002u32 | 0x0200u32).to_ne_bytes()); // O_RDWR | O_TRUNC (Linux)
        open_linux.extend_from_slice(&0u32.to_ne_bytes());
        let open_linux_msg = build_msg(Opcode::Open, 10, attr.inode.0, &open_linux);
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &open_linux_msg,
            None,
            None,
            &mut scratch,
        );
        let open_linux_reply = sink.take_all().pop().unwrap();
        assert_eq!(open_linux_reply.error, 0);
        let linux_fh = u64::from_ne_bytes(open_linux_reply.payload[0..8].try_into().unwrap());
        base_fs.vfs.release(VfsFileHandle(linux_fh)).unwrap();
        assert!(matches!(
            base_fs.vfs.getxattr(attr.inode, b"security.capability"),
            Err(VfsError::NoData)
        ));

        // Re-set capability and verify Linux setattr(size) clears it.
        base_fs
            .vfs
            .setxattr(
                attr.inode,
                b"security.capability",
                b"cap-v3",
                XattrFlags::CreateOrReplace,
            )
            .unwrap();
        let sa_size_linux = build_msg(
            Opcode::Setattr,
            11,
            attr.inode.0,
            &make_setattr_body(Dialect::Linux, fattr::SIZE, 0, None, 0, 0),
        );
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &sa_size_linux,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);
        assert!(matches!(
            base_fs.vfs.getxattr(attr.inode, b"security.capability"),
            Err(VfsError::NoData)
        ));

        // Re-set capability and verify Linux write(FUSE_WRITE_KILL_SUIDGID) clears it.
        base_fs
            .vfs
            .setxattr(
                attr.inode,
                b"security.capability",
                b"cap-v4",
                XattrFlags::CreateOrReplace,
            )
            .unwrap();
        let w_killpriv_linux = build_msg(
            Opcode::Write,
            12,
            attr.inode.0,
            &make_write_body(
                opened.fh.0,
                0,
                WriteFlags::FUSE_WRITE_KILL_SUIDGID.bits(),
                b"ok",
            ),
        );
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &w_killpriv_linux,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, 0);
        assert!(matches!(
            base_fs.vfs.getxattr(attr.inode, b"security.capability"),
            Err(VfsError::NoData)
        ));

        base_fs.vfs.release(opened.fh).unwrap();
    }

    #[test]
    fn open_trunc_without_xattrs_submits_zero_meta_ops_on_linux_and_darwin() {
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("cfg");
        let data_dir = tmp.path().join("data");
        let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
        let clock = Arc::new(SystemClock::new());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            init_volume(
                InitOptions {
                    name: "otrunc-zero".into(),
                    remote_uri: "memory://".into(),
                    config_dir: Some(config_dir),
                    data_dir: Some(data_dir.clone()),
                    case_policy: CasePolicy::Sensitive,
                    allow_spotlight: true,
                    key_store_config: KeyStoreConfig::Env,
                    s3_endpoint: None,
                    s3_region: None,
                    gdrive_account: None,
                    tls_policy: None,
                },
                &remote,
                None,
                clock.as_ref(),
            )
            .await
            .unwrap();
        });

        let local_vfs = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
        let vfs: Arc<dyn Vfs> = local_vfs.clone();
        let fs = BottomlessFs::new(vfs.clone(), clock, MountConfig::new("otrunc-zero")).unwrap();

        // Create a staged/chunked file (> INLINE_MAX_BYTES) with NO xattrs.
        let (attr, opened) = vfs
            .create(
                ROOT_INODE,
                b"staged.bin",
                0o644,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
                PrincipalId { uid: 501, gid: 20 },
            )
            .unwrap();
        let payload = vec![0x42u8; bottomless_core::vfs::INLINE_MAX_BYTES + 1024];
        vfs.write(opened.fh, 0, &payload).unwrap();

        let sink = MockSink::new();
        let mut scratch = Vec::new();

        for (unique, dialect, o_trunc) in [
            (1u64, Dialect::Linux, 0x0200u32),
            (2u64, Dialect::Darwin, 0x0400u32),
        ] {
            let state = SessionState::new(dialect, SessionAcl::All, 501, 1024 * 1024);
            let ops_before = local_vfs.meta_store().submitted_ops();

            let mut body = Vec::new();
            body.extend_from_slice(&(0x0002u32 | o_trunc).to_ne_bytes()); // O_RDWR | O_TRUNC
            body.extend_from_slice(&0u32.to_ne_bytes());
            let msg = build_msg(Opcode::Open, unique, attr.inode.0, &body);
            dispatch_message(
                &state,
                &fs,
                ReplySink::Mock(sink.clone()),
                &msg,
                None,
                None,
                &mut scratch,
            );
            let reply = sink.take_all().pop().unwrap();
            assert_eq!(reply.error, 0);
            assert_eq!(
                local_vfs.meta_store().submitted_ops(),
                ops_before,
                "O_TRUNC on staged file without xattrs must submit zero metadata writer ops on {dialect:?}"
            );
            let fh = u64::from_ne_bytes(reply.payload[0..8].try_into().unwrap());
            vfs.release(VfsFileHandle(fh)).unwrap();
        }

        vfs.release(opened.fh).unwrap();
    }

    fn make_lookup_msg(unique: u64, parent: u64, name: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(name.len() + 1);
        body.extend_from_slice(name);
        body.push(0);
        build_msg(Opcode::Lookup, unique, parent, &body)
    }

    fn make_rename2_msg(
        unique: u64,
        old_parent: u64,
        old_name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
    ) -> Vec<u8> {
        let mut body = Vec::with_capacity(16 + old_name.len() + new_name.len() + 2);
        body.extend_from_slice(&new_parent.to_ne_bytes());
        body.extend_from_slice(&flags.to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        body.extend_from_slice(old_name);
        body.push(0);
        body.extend_from_slice(new_name);
        body.push(0);
        build_msg(Opcode::Rename2, unique, old_parent, &body)
    }

    #[test]
    fn linux_lookup_emits_bounded_negative_entry_and_invalidates_after_create_rename_link() {
        let (_tmp, fs) = make_test_fs();
        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        let darwin_state =
            SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // 1. Linux FUSE_LOOKUP on missing entry emits 128 B negative fuse_entry_out (`nodeid = 0`)
        //    with bounded `entry_valid = DEFAULT_NEGATIVE_ENTRY_TTL` (5s) and zeroed `fuse_attr`.
        let miss = make_lookup_msg(1, ROOT_INODE.0, b"absent.txt");
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &miss,
            None,
            None,
            &mut scratch,
        );
        let rep = sink.take_all().pop().unwrap();
        assert_eq!(rep.error, 0);
        assert_eq!(
            rep.payload.len(),
            crate::wire::entry_out_wire_size(Dialect::Linux)
        );
        let nodeid = u64::from_ne_bytes(rep.payload[0..8].try_into().unwrap());
        let generation = u64::from_ne_bytes(rep.payload[8..16].try_into().unwrap());
        let entry_valid = u64::from_ne_bytes(rep.payload[16..24].try_into().unwrap());
        let attr_valid = u64::from_ne_bytes(rep.payload[24..32].try_into().unwrap());
        let entry_valid_nsec = u32::from_ne_bytes(rep.payload[32..36].try_into().unwrap());
        let attr_valid_nsec = u32::from_ne_bytes(rep.payload[36..40].try_into().unwrap());
        assert_eq!(nodeid, 0);
        assert_eq!(generation, 0);
        assert_eq!(entry_valid, DEFAULT_NEGATIVE_ENTRY_TTL.as_secs());
        assert_eq!(entry_valid_nsec, DEFAULT_NEGATIVE_ENTRY_TTL.subsec_nanos());
        assert_eq!(attr_valid, 0);
        assert_eq!(attr_valid_nsec, 0);
        assert!(rep.payload[40..].iter().all(|&b| b == 0));

        // 2. Darwin FUSE_LOOKUP on missing entry replies -ENOENT (never nodeid = 0).
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &miss,
            None,
            None,
            &mut scratch,
        );
        let darwin_rep = sink.take_all().pop().unwrap();
        assert_eq!(
            darwin_rep.error,
            -FuseErrno::ENOENT.to_wire(Dialect::Darwin)
        );
        assert!(darwin_rep.payload.is_empty());

        // 3. Creating the previously missing name resolves to a positive fuse_entry_out immediately.
        let (created_attr, opened) = fs
            .vfs
            .create(
                ROOT_INODE,
                b"absent.txt",
                0o644,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
                PrincipalId { uid: 501, gid: 20 },
            )
            .unwrap();
        fs.vfs.release(opened.fh).unwrap();
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(2, ROOT_INODE.0, b"absent.txt"),
            None,
            None,
            &mut scratch,
        );
        let pos = sink.take_all().pop().unwrap();
        assert_eq!(pos.error, 0);
        assert_eq!(
            u64::from_ne_bytes(pos.payload[0..8].try_into().unwrap()),
            created_attr.inode.0
        );

        // 4. Negative lookup on target name -> rename into that name -> lookup returns positive.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(3, ROOT_INODE.0, b"renamed.txt"),
            None,
            None,
            &mut scratch,
        );
        let neg2 = sink.take_all().pop().unwrap();
        assert_eq!(neg2.error, 0);
        assert_eq!(
            u64::from_ne_bytes(neg2.payload[0..8].try_into().unwrap()),
            0
        );

        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_rename2_msg(
                4,
                ROOT_INODE.0,
                b"absent.txt",
                ROOT_INODE.0,
                b"renamed.txt",
                0,
            ),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);

        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(5, ROOT_INODE.0, b"renamed.txt"),
            None,
            None,
            &mut scratch,
        );
        let pos_after_rename = sink.take_all().pop().unwrap();
        assert_eq!(pos_after_rename.error, 0);
        assert_eq!(
            u64::from_ne_bytes(pos_after_rename.payload[0..8].try_into().unwrap()),
            created_attr.inode.0
        );

        // 5. Negative lookup on link target -> link -> lookup returns positive.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(6, ROOT_INODE.0, b"linked.txt"),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            u64::from_ne_bytes(
                sink.take_all().pop().unwrap().payload[0..8]
                    .try_into()
                    .unwrap()
            ),
            0
        );
        let mut link_body = Vec::new();
        link_body.extend_from_slice(&created_attr.inode.0.to_ne_bytes());
        link_body.extend_from_slice(b"linked.txt\0");
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &build_msg(Opcode::Link, 7, ROOT_INODE.0, &link_body),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(8, ROOT_INODE.0, b"linked.txt"),
            None,
            None,
            &mut scratch,
        );
        let pos_after_link = sink.take_all().pop().unwrap();
        assert_eq!(pos_after_link.error, 0);
        assert_eq!(
            u64::from_ne_bytes(pos_after_link.payload[0..8].try_into().unwrap()),
            created_attr.inode.0
        );

        // 6. Case-insensitive Volume on Linux MUST return -ENOENT (never negative entry) so
        //    creating `"foo"` cannot be shadowed by a cached negative dentry for `"Foo"`.
        let tmp_ci = tempfile::tempdir().unwrap();
        let remote_ci = OpenDalRemoteStore::from_uri("memory://").unwrap();
        let clock_ci = Arc::new(SystemClock::new());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            init_volume(
                InitOptions {
                    name: "ci".into(),
                    remote_uri: "memory://".into(),
                    config_dir: Some(tmp_ci.path().join("cfg")),
                    data_dir: Some(tmp_ci.path().join("data")),
                    case_policy: CasePolicy::Insensitive,
                    allow_spotlight: true,
                    key_store_config: KeyStoreConfig::Env,
                    s3_endpoint: None,
                    s3_region: None,
                    gdrive_account: None,
                    tls_policy: None,
                },
                &remote_ci,
                None,
                clock_ci.as_ref(),
            )
            .await
            .unwrap();
        });
        let vfs_ci: Arc<dyn Vfs> =
            Arc::new(LocalVfs::open(&tmp_ci.path().join("data"), clock_ci.clone()).unwrap());
        let fs_ci = BottomlessFs::new(vfs_ci, clock_ci, MountConfig::new("ci")).unwrap();
        dispatch_message(
            &linux_state,
            &fs_ci,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(9, ROOT_INODE.0, b"Missing.TXT"),
            None,
            None,
            &mut scratch,
        );
        let ci_rep = sink.take_all().pop().unwrap();
        assert_eq!(ci_rep.error, -FuseErrno::ENOENT.to_wire(Dialect::Linux));
    }

    #[test]
    fn same_dir_and_cross_dir_rename_preserve_contents_and_parent_dotdot() {
        let (_tmp, fs) = make_test_fs();
        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();
        let owner = PrincipalId { uid: 501, gid: 20 };

        let (_, h1) = fs
            .vfs
            .create(ROOT_INODE, b"src.txt", 0o644, VfsOpenFlags::WRITE, owner)
            .unwrap();
        fs.vfs.write(h1.fh, 0, b"new-content").unwrap();
        fs.vfs.release(h1.fh).unwrap();
        let (_, h2) = fs
            .vfs
            .create(ROOT_INODE, b"dst.txt", 0o644, VfsOpenFlags::WRITE, owner)
            .unwrap();
        fs.vfs.write(h2.fh, 0, b"old-content").unwrap();
        fs.vfs.release(h2.fh).unwrap();

        let dir_a = fs.vfs.mkdir(ROOT_INODE, b"dir_a", 0o755, owner).unwrap();
        let dir_b = fs.vfs.mkdir(ROOT_INODE, b"dir_b", 0o755, owner).unwrap();
        let child_dir = fs
            .vfs
            .mkdir(dir_a.inode, b"moved_dir", 0o755, owner)
            .unwrap();

        // 1. Same-directory rename overwriting existing target succeeds and replaces contents.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_rename2_msg(1, ROOT_INODE.0, b"src.txt", ROOT_INODE.0, b"dst.txt", 0),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);
        assert!(matches!(
            fs.vfs.lookup(ROOT_INODE, b"src.txt"),
            Err(VfsError::NotFound)
        ));
        let dst_attr = fs.vfs.lookup(ROOT_INODE, b"dst.txt").unwrap();
        let ro = fs.vfs.open(dst_attr.inode, VfsOpenFlags::READ).unwrap();
        assert_eq!(fs.vfs.read(ro.fh, 0, 64).unwrap(), b"new-content");
        fs.vfs.release(ro.fh).unwrap();

        // 2. Cross-directory rename updates `..` as observed through real FUSE `Opcode::Readdir`.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_rename2_msg(
                2,
                dir_a.inode.0,
                b"moved_dir",
                dir_b.inode.0,
                b"moved_dir",
                0,
            ),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);

        let mut readdir_body = Vec::with_capacity(40);
        readdir_body.extend_from_slice(&0u64.to_ne_bytes()); // fh
        readdir_body.extend_from_slice(&0u64.to_ne_bytes()); // offset
        readdir_body.extend_from_slice(&4096u32.to_ne_bytes()); // size
        readdir_body.extend_from_slice(&0u32.to_ne_bytes()); // read_flags
        readdir_body.extend_from_slice(&0u64.to_ne_bytes()); // lock_owner
        readdir_body.extend_from_slice(&0u32.to_ne_bytes()); // flags
        readdir_body.extend_from_slice(&0u32.to_ne_bytes()); // padding
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &build_msg(Opcode::Readdir, 3, child_dir.inode.0, &readdir_body),
            None,
            None,
            &mut scratch,
        );
        let dir_reply = sink.take_all().pop().unwrap();
        assert_eq!(dir_reply.error, 0);

        let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut pos = 0usize;
        while pos < dir_reply.payload.len() {
            let ino = u64::from_ne_bytes(dir_reply.payload[pos..pos + 8].try_into().unwrap());
            let namelen =
                u32::from_ne_bytes(dir_reply.payload[pos + 16..pos + 20].try_into().unwrap())
                    as usize;
            let name = dir_reply.payload[pos + 24..pos + 24 + namelen].to_vec();
            entries.push((ino, name));
            pos += crate::wire::align8(24 + namelen);
        }
        assert!(
            entries.contains(&(child_dir.inode.0, b".".to_vec())),
            "expected '.' entry for moved dir, got {entries:?}"
        );
        assert!(
            entries.contains(&(dir_b.inode.0, b"..".to_vec())),
            "expected '..' to point to new parent dir_b ({}), got {entries:?}",
            dir_b.inode.0
        );
    }

    #[test]
    fn statfs_capacity_uses_frsize_and_attr_blksize_is_256kib() {
        let budget = SpaceBudget::new(DEFAULT_VIRTUAL_CAPACITY_BYTES, 0, 0, Arc::new(|| u64::MAX));
        let raw = StatFs {
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 100,
            ffree: 99,
            bsize: bottomless_core::vfs::VFS_PREFERRED_IO_SIZE,
            namelen: 255,
            frsize: VFS_BLOCK_SIZE,
        };
        let adjusted = budget.adjust_statfs(raw);
        assert_eq!(adjusted.frsize, 4096);
        assert_eq!(adjusted.bsize, 1_048_576);
        assert_eq!(
            adjusted.blocks * u64::from(adjusted.frsize),
            DEFAULT_VIRTUAL_CAPACITY_BYTES
        );
        assert_eq!(
            adjusted.bfree * u64::from(adjusted.frsize),
            DEFAULT_VIRTUAL_CAPACITY_BYTES
        );
        assert_eq!(
            adjusted.bavail * u64::from(adjusted.frsize),
            DEFAULT_VIRTUAL_CAPACITY_BYTES
        );

        let vfs_attr = VfsFileAttr {
            inode: InodeId(42),
            kind: NodeKind::RegularFile,
            size: 123,
            mode: 0o644,
            nlink: 1,
            owner: PrincipalId { uid: 501, gid: 20 },
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            crtime_ns: 0,
            flags: InodeFlags::NONE,
            generation: 1,
        };
        let fuse_attr = vfs_attr_to_fuse_for_mount(&vfs_attr, 501, 20);
        assert_eq!(fuse_attr.blksize, 262_144);
    }

    fn make_init_msg(unique: u64, minor: u32, max_readahead: u32, flags: u32) -> Vec<u8> {
        let mut body = Vec::with_capacity(16);
        body.extend_from_slice(&crate::wire::FUSE_KERNEL_VERSION.to_ne_bytes());
        body.extend_from_slice(&minor.to_ne_bytes());
        body.extend_from_slice(&max_readahead.to_ne_bytes());
        body.extend_from_slice(&flags.to_ne_bytes());
        build_msg(Opcode::Init, unique, 0, &body)
    }

    fn make_read_msg(unique: u64, ino: u64, fh: u64, offset: u64, size: u32) -> Vec<u8> {
        let mut body = Vec::with_capacity(40);
        body.extend_from_slice(&fh.to_ne_bytes());
        body.extend_from_slice(&offset.to_ne_bytes());
        body.extend_from_slice(&size.to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        body.extend_from_slice(&0u64.to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        build_msg(Opcode::Read, unique, ino, &body)
    }

    fn make_open_msg(opcode: Opcode, unique: u64, ino: u64, raw_flags: i32) -> Vec<u8> {
        let mut body = Vec::with_capacity(8);
        body.extend_from_slice(&(raw_flags as u32).to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        build_msg(opcode, unique, ino, &body)
    }

    fn make_fs_with_config(config: MountConfig) -> (tempfile::TempDir, BottomlessFs) {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            init_volume(
                InitOptions {
                    name: "disp".into(),
                    remote_uri: "memory://".into(),
                    config_dir: Some(tmp.path().join("cfg")),
                    data_dir: Some(data_dir.clone()),
                    case_policy: CasePolicy::Sensitive,
                    allow_spotlight: true,
                    key_store_config: KeyStoreConfig::Env,
                    s3_endpoint: None,
                    s3_region: None,
                    gdrive_account: None,
                    tls_policy: None,
                },
                &remote,
                None,
                clock.as_ref(),
            )
            .await
            .unwrap();
        });
        let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
        let fs = BottomlessFs::new(vfs, clock, config).unwrap();
        (tmp, fs)
    }

    #[test]
    fn darwin_flush_returns_enosys_while_linux_releases_posix_locks() {
        let (_tmp, fs) = make_test_fs();
        let owner = PrincipalId { uid: 501, gid: 20 };
        let (attr, opened) = fs
            .vfs
            .create(
                ROOT_INODE,
                b"locked.txt",
                0o644,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
                owner,
            )
            .unwrap();
        let lock_owner = VfsLockOwner(42);
        fs.vfs
            .setlk(
                attr.inode,
                lock_owner,
                ByteRangeLock {
                    start: 0,
                    end: 100,
                    kind: ByteRangeLockKind::Exclusive,
                    pid: 123,
                },
                false,
            )
            .unwrap();

        let darwin_state =
            SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        let mut flush_body = Vec::with_capacity(24);
        flush_body.extend_from_slice(&opened.fh.0.to_ne_bytes());
        flush_body.extend_from_slice(&0u32.to_ne_bytes());
        flush_body.extend_from_slice(&0u32.to_ne_bytes());
        flush_body.extend_from_slice(&lock_owner.0.to_ne_bytes());
        let flush_msg = build_msg(Opcode::Flush, 1, attr.inode.0, &flush_body);

        // Darwin flush returns -ENOSYS (latches _isFlushInhibited) and does NOT drop the lock.
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &flush_msg,
            None,
            None,
            &mut scratch,
        );
        let d_rep = sink.take_all().pop().unwrap();
        assert_eq!(d_rep.error, -FuseErrno::ENOSYS.to_wire(Dialect::Darwin));
        assert!(
            fs.vfs
                .getlk(
                    attr.inode,
                    VfsLockOwner(99),
                    ByteRangeLock {
                        start: 0,
                        end: 10,
                        kind: ByteRangeLockKind::Exclusive,
                        pid: 456,
                    },
                )
                .unwrap()
                .is_some()
        );

        // Linux flush returns 0 and releases the POSIX lock.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &flush_msg,
            None,
            None,
            &mut scratch,
        );
        let l_rep = sink.take_all().pop().unwrap();
        assert_eq!(l_rep.error, 0);
        assert!(
            fs.vfs
                .getlk(
                    attr.inode,
                    VfsLockOwner(99),
                    ByteRangeLock {
                        start: 0,
                        end: 10,
                        kind: ByteRangeLockKind::Exclusive,
                        pid: 456,
                    },
                )
                .unwrap()
                .is_none()
        );
        fs.vfs.release(opened.fh).unwrap();
    }

    #[test]
    fn linux_no_opendir_support_returns_enosys_never_on_darwin_and_enforces_enotdir() {
        let (_tmp, fs) = make_test_fs();
        let owner = PrincipalId { uid: 501, gid: 20 };
        let (file_attr, fh) = fs
            .vfs
            .create(
                ROOT_INODE,
                b"regular.txt",
                0o644,
                VfsOpenFlags::WRITE,
                owner,
            )
            .unwrap();
        fs.vfs.release(fh.fh).unwrap();

        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // 1. Darwin init with bit 24 (DARWIN_FUSE_THREAD_SAFE) must NEVER enable no_opendir_support.
        let darwin_state =
            SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_init_msg(1, 19, 4 * 1024 * 1024, init_flags::DARWIN_FUSE_THREAD_SAFE),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);
        assert!(!fs.is_no_opendir_support());

        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Opendir, 2, ROOT_INODE.0, 0),
            None,
            None,
            &mut scratch,
        );
        let darwin_opendir = sink.take_all().pop().unwrap();
        assert_eq!(darwin_opendir.error, 0);
        let darwin_open_flags =
            u32::from_ne_bytes(darwin_opendir.payload[8..12].try_into().unwrap());
        assert_ne!(darwin_open_flags & FopenFlags::FOPEN_CACHE_DIR.bits(), 0);

        // 2. Linux init with bit 24 (LINUX_FUSE_NO_OPENDIR_SUPPORT) enables no_opendir_support,
        //    returns -ENOSYS from opendir, and enforces -ENOTDIR on readdir/readdirplus (even with
        //    a tiny buffer that would otherwise stop after emitting ".").
        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_init_msg(
                3,
                36,
                1024 * 1024,
                init_flags::LINUX_FUSE_NO_OPENDIR_SUPPORT,
            ),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);
        assert!(fs.is_no_opendir_support());

        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Opendir, 4, ROOT_INODE.0, 0),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all().pop().unwrap().error,
            -FuseErrno::ENOSYS.to_wire(Dialect::Linux)
        );

        // Tiny buffer size (32 B) for readdir and readdirplus on a regular file -> -ENOTDIR.
        let rd_msg = make_read_msg(5, file_attr.inode.0, 0, 0, 32);
        let mut readdir_msg = rd_msg.clone();
        readdir_msg[4..8].copy_from_slice(&(Opcode::Readdir as u32).to_ne_bytes());
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &readdir_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all().pop().unwrap().error,
            -FuseErrno::ENOTDIR.to_wire(Dialect::Linux)
        );

        let mut readdirplus_msg = rd_msg;
        readdirplus_msg[4..8].copy_from_slice(&(Opcode::Readdirplus as u32).to_ne_bytes());
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &readdirplus_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all().pop().unwrap().error,
            -FuseErrno::ENOTDIR.to_wire(Dialect::Linux)
        );
    }

    #[test]
    fn linux_ro_no_open_support_serves_handleless_reads_and_rw_or_darwin_never_negotiate_it() {
        let sink = MockSink::new();
        let mut scratch = Vec::new();
        let owner = PrincipalId { uid: 501, gid: 20 };

        // Linux RO mount negotiates FUSE_NO_OPEN_SUPPORT, returns -ENOSYS on O_RDONLY open,
        // preserves -EROFS on O_WRONLY open, and serves handle-less fh=0 reads.
        let mut ro_cfg = MountConfig::new("ro");
        ro_cfg.read_only = true;
        let (_tmp_ro, ro_fs) = make_fs_with_config(ro_cfg);
        let (attr, opened) = ro_fs
            .vfs
            .create(ROOT_INODE, b"hello.txt", 0o644, VfsOpenFlags::WRITE, owner)
            .unwrap();
        ro_fs.vfs.write(opened.fh, 0, b"handleless-data").unwrap();
        ro_fs.vfs.release(opened.fh).unwrap();

        let linux_ro_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        dispatch_message(
            &linux_ro_state,
            &ro_fs,
            ReplySink::Mock(sink.clone()),
            &make_init_msg(
                1,
                36,
                1024 * 1024,
                init_flags::FUSE_NO_OPEN_SUPPORT | init_flags::FUSE_FLOCK_LOCKS,
            ),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);
        assert!(ro_fs.is_no_open_support());
        assert_ne!(
            linux_ro_state.negotiated_flags() & init_flags::FUSE_NO_OPEN_SUPPORT,
            0
        );
        assert_eq!(
            linux_ro_state.negotiated_flags() & init_flags::FUSE_FLOCK_LOCKS,
            0
        );

        dispatch_message(
            &linux_ro_state,
            &ro_fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Open, 2, attr.inode.0, 0 /* O_RDONLY */),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all().pop().unwrap().error,
            -FuseErrno::ENOSYS.to_wire(Dialect::Linux)
        );

        dispatch_message(
            &linux_ro_state,
            &ro_fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Open, 3, attr.inode.0, 1 /* O_WRONLY */),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(
            sink.take_all().pop().unwrap().error,
            -FuseErrno::EROFS.to_wire(Dialect::Linux)
        );

        dispatch_message(
            &linux_ro_state,
            &ro_fs,
            ReplySink::Mock(sink.clone()),
            &make_read_msg(4, attr.inode.0, 0, 0, 64),
            None,
            None,
            &mut scratch,
        );
        let read_rep = sink.take_all().pop().unwrap();
        assert_eq!(read_rep.error, 0);
        assert_eq!(read_rep.payload, b"handleless-data");

        // Handle-less fsync(fh=0) on an existing inode succeeds (not -EBADF).
        let mut fsync_body = Vec::with_capacity(16);
        fsync_body.extend_from_slice(&0u64.to_ne_bytes()); // fh = 0
        fsync_body.extend_from_slice(&0u32.to_ne_bytes()); // fsync_flags
        fsync_body.extend_from_slice(&0u32.to_ne_bytes()); // padding
        dispatch_message(
            &linux_ro_state,
            &ro_fs,
            ReplySink::Mock(sink.clone()),
            &build_msg(Opcode::Fsync, 7, attr.inode.0, &fsync_body),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);

        // Darwin RO mount must NEVER negotiate FUSE_NO_OPEN_SUPPORT.
        let mut darwin_ro_cfg = MountConfig::new("dro");
        darwin_ro_cfg.read_only = true;
        let (_tmp_dro, dro_fs) = make_fs_with_config(darwin_ro_cfg);
        let darwin_ro_state =
            SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        dispatch_message(
            &darwin_ro_state,
            &dro_fs,
            ReplySink::Mock(sink.clone()),
            &make_init_msg(5, 19, 4 * 1024 * 1024, init_flags::FUSE_NO_OPEN_SUPPORT),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);
        assert!(!dro_fs.is_no_open_support());
        assert_eq!(
            darwin_ro_state.negotiated_flags() & init_flags::FUSE_NO_OPEN_SUPPORT,
            0
        );

        // Linux RW mount must NEVER negotiate FUSE_NO_OPEN_SUPPORT.
        let (_tmp_rw, rw_fs) = make_test_fs();
        let linux_rw_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        dispatch_message(
            &linux_rw_state,
            &rw_fs,
            ReplySink::Mock(sink.clone()),
            &make_init_msg(6, 36, 1024 * 1024, init_flags::FUSE_NO_OPEN_SUPPORT),
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all().pop().unwrap().error, 0);
        assert!(!rw_fs.is_no_open_support());
        assert_eq!(
            linux_rw_state.negotiated_flags() & init_flags::FUSE_NO_OPEN_SUPPORT,
            0
        );
    }

    #[test]
    fn write_gen_tracker_first_sight_keep_cache_invalidates_on_write_and_is_linux_only() {
        let (_tmp, fs) = make_test_fs();
        let owner = PrincipalId { uid: 501, gid: 20 };
        let (attr, fh) = fs
            .vfs
            .create(ROOT_INODE, b"cache.txt", 0o644, VfsOpenFlags::WRITE, owner)
            .unwrap();
        fs.vfs.write(fh.fh, 0, b"v1").unwrap();
        fs.vfs.release(fh.fh).unwrap();

        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        let darwin_state =
            SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // 1. Darwin open never sets FOPEN_KEEP_CACHE.
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Open, 1, attr.inode.0, 0),
            None,
            None,
            &mut scratch,
        );
        let d_open = sink.take_all().pop().unwrap();
        assert_eq!(d_open.error, 0);
        let d_flags = u32::from_ne_bytes(d_open.payload[8..12].try_into().unwrap());
        let d_fh = u64::from_ne_bytes(d_open.payload[0..8].try_into().unwrap());
        assert_eq!(d_flags & FopenFlags::FOPEN_KEEP_CACHE.bits(), 0);
        fs.vfs.release(VfsFileHandle(d_fh)).unwrap();

        // 2. First-sight Linux open sets FOPEN_KEEP_CACHE.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Open, 2, attr.inode.0, 0),
            None,
            None,
            &mut scratch,
        );
        let l_open1 = sink.take_all().pop().unwrap();
        let l_flags1 = u32::from_ne_bytes(l_open1.payload[8..12].try_into().unwrap());
        let l_fh1 = u64::from_ne_bytes(l_open1.payload[0..8].try_into().unwrap());
        assert_ne!(l_flags1 & FopenFlags::FOPEN_KEEP_CACHE.bits(), 0);
        fs.vfs.release(VfsFileHandle(l_fh1)).unwrap();

        // 3. Inline write bumps write_generation -> next Linux open clears FOPEN_KEEP_CACHE.
        let wf = fs.vfs.open(attr.inode, VfsOpenFlags::WRITE).unwrap();
        fs.vfs.write(wf.fh, 0, b"v2").unwrap();
        fs.vfs.release(wf.fh).unwrap();

        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Open, 3, attr.inode.0, 0),
            None,
            None,
            &mut scratch,
        );
        let l_open2 = sink.take_all().pop().unwrap();
        let l_flags2 = u32::from_ne_bytes(l_open2.payload[8..12].try_into().unwrap());
        let l_fh2 = u64::from_ne_bytes(l_open2.payload[0..8].try_into().unwrap());
        assert_eq!(l_flags2 & FopenFlags::FOPEN_KEEP_CACHE.bits(), 0);
        fs.vfs.release(VfsFileHandle(l_fh2)).unwrap();

        // 4. Subsequent unchanged Linux open sets FOPEN_KEEP_CACHE again.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(Opcode::Open, 4, attr.inode.0, 0),
            None,
            None,
            &mut scratch,
        );
        let l_open3 = sink.take_all().pop().unwrap();
        let l_flags3 = u32::from_ne_bytes(l_open3.payload[8..12].try_into().unwrap());
        let l_fh3 = u64::from_ne_bytes(l_open3.payload[0..8].try_into().unwrap());
        assert_ne!(l_flags3 & FopenFlags::FOPEN_KEEP_CACHE.bits(), 0);
        fs.vfs.release(VfsFileHandle(l_fh3)).unwrap();

        // 5. Linux O_TRUNC omits FOPEN_KEEP_CACHE even if write_generation had not bumped yet.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_open_msg(
                Opcode::Open,
                5,
                attr.inode.0,
                0x200 | 1, /* O_TRUNC | O_WRONLY */
            ),
            None,
            None,
            &mut scratch,
        );
        let l_open4 = sink.take_all().pop().unwrap();
        let l_flags4 = u32::from_ne_bytes(l_open4.payload[8..12].try_into().unwrap());
        let l_fh4 = u64::from_ne_bytes(l_open4.payload[0..8].try_into().unwrap());
        assert_eq!(l_flags4 & FopenFlags::FOPEN_KEEP_CACHE.bits(), 0);
        fs.vfs.release(VfsFileHandle(l_fh4)).unwrap();
    }

    #[test]
    fn single_writer_ttls_apply_on_linux_and_cap_on_darwin() {
        let (_tmp, fs) = make_fs_with_config(MountConfig::new("sw").with_single_writer_ttls());
        let owner = PrincipalId { uid: 501, gid: 20 };
        let (_, fh) = fs
            .vfs
            .create(ROOT_INODE, b"ttl.txt", 0o644, VfsOpenFlags::WRITE, owner)
            .unwrap();
        fs.vfs.release(fh.fh).unwrap();

        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::All, 501, 1024 * 1024);
        let darwin_state =
            SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // Linux positive lookup gets 300s / 300s; negative lookup gets 30s.
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(1, ROOT_INODE.0, b"ttl.txt"),
            None,
            None,
            &mut scratch,
        );
        let l_pos = sink.take_all().pop().unwrap();
        assert_eq!(
            u64::from_ne_bytes(l_pos.payload[16..24].try_into().unwrap()),
            SINGLE_WRITER_DEFAULT_TTL.as_secs()
        );
        assert_eq!(
            u64::from_ne_bytes(l_pos.payload[24..32].try_into().unwrap()),
            SINGLE_WRITER_DEFAULT_TTL.as_secs()
        );

        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(2, ROOT_INODE.0, b"missing.txt"),
            None,
            None,
            &mut scratch,
        );
        let l_neg = sink.take_all().pop().unwrap();
        assert_eq!(l_neg.error, 0);
        assert_eq!(
            u64::from_ne_bytes(l_neg.payload[0..8].try_into().unwrap()),
            0
        );
        assert_eq!(
            u64::from_ne_bytes(l_neg.payload[16..24].try_into().unwrap()),
            SINGLE_WRITER_DEFAULT_NEGATIVE_ENTRY_TTL.as_secs()
        );

        // Darwin positive lookup caps at DARWIN_MAX_TTL (60s).
        dispatch_message(
            &darwin_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &make_lookup_msg(3, ROOT_INODE.0, b"ttl.txt"),
            None,
            None,
            &mut scratch,
        );
        let d_pos = sink.take_all().pop().unwrap();
        assert_eq!(
            u64::from_ne_bytes(d_pos.payload[16..24].try_into().unwrap()),
            DARWIN_MAX_TTL.as_secs()
        );
        assert_eq!(
            u64::from_ne_bytes(d_pos.payload[24..32].try_into().unwrap()),
            DARWIN_MAX_TTL.as_secs()
        );
    }

    #[test]
    fn failed_open_and_write_do_not_mutate_suid_or_security_capability() {
        use bottomless_core::vfs::XattrFlags;

        let (_tmp, fs) = make_test_fs();
        let principal = PrincipalId { uid: 501, gid: 20 };

        // Create a directory with suid/sgid and `security.capability` set: opening a directory
        // via `FUSE_OPEN` with `O_RDWR | O_TRUNC | FUSE_OPEN_KILL_SUIDGID` fails with `EISDIR`
        // in `LocalVfs::open`, and MUST NOT mutate its mode bits or xattrs.
        let dir_attr = fs
            .vfs
            .mkdir(ROOT_INODE, b"privdir", 0o6755, principal)
            .unwrap();
        fs.vfs
            .setxattr(
                dir_attr.inode,
                b"security.capability",
                b"dir-cap",
                XattrFlags::CreateOrReplace,
            )
            .unwrap();

        let (file_attr, opened) = fs
            .vfs
            .create(
                ROOT_INODE,
                b"privfile",
                0o6755,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
                principal,
            )
            .unwrap();
        fs.vfs
            .setxattr(
                file_attr.inode,
                b"security.capability",
                b"file-cap",
                XattrFlags::CreateOrReplace,
            )
            .unwrap();
        fs.vfs.release(opened.fh).unwrap();

        let linux_state = SessionState::new(Dialect::Linux, SessionAcl::Owner, 501, 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // 1a. Failed FUSE_OPEN (EISDIR) with KILL_SUIDGID + O_TRUNC must preserve suid/sgid & xattr.
        let mut open_body = Vec::new();
        open_body.extend_from_slice(&(0x0002u32 | 0x0200u32).to_ne_bytes()); // O_RDWR | O_TRUNC
        open_body.extend_from_slice(&crate::wire::FUSE_OPEN_KILL_SUIDGID.to_ne_bytes());
        let open_dir_msg = build_msg(Opcode::Open, 1, dir_attr.inode.0, &open_body);
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &open_dir_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, -(libc::EISDIR));
        assert_eq!(
            fs.vfs.getattr(dir_attr.inode).unwrap().mode & 0o6000,
            0o6000,
            "failed open() must not clear suid/sgid bits"
        );
        assert_eq!(
            fs.vfs
                .getxattr(dir_attr.inode, b"security.capability")
                .unwrap(),
            b"dir-cap",
            "failed open() must not remove security.capability"
        );

        // 1b. Failed FUSE_OPEN (EISDIR) with plain O_TRUNC (open_flags = 0, no KILL_SUIDGID)
        //     must also preserve `security.capability`.
        let mut open_trunc_only = Vec::new();
        open_trunc_only.extend_from_slice(&(0x0002u32 | 0x0200u32).to_ne_bytes());
        open_trunc_only.extend_from_slice(&0u32.to_ne_bytes());
        let open_dir_trunc_msg = build_msg(Opcode::Open, 10, dir_attr.inode.0, &open_trunc_only);
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &open_dir_trunc_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, -(libc::EISDIR));
        assert_eq!(
            fs.vfs
                .getxattr(dir_attr.inode, b"security.capability")
                .unwrap(),
            b"dir-cap",
            "failed O_TRUNC open() without KILL_SUIDGID must not remove security.capability"
        );

        // 2. Failed FUSE_WRITE (EBADF) with FUSE_WRITE_KILL_SUIDGID must preserve suid/sgid & xattr.
        let bad_write_msg = build_msg(
            Opcode::Write,
            2,
            file_attr.inode.0,
            &make_write_body(
                999_999,
                0,
                WriteFlags::FUSE_WRITE_KILL_SUIDGID.bits(),
                b"nope",
            ),
        );
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &bad_write_msg,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(sink.take_all()[0].error, -(libc::EBADF));
        assert_eq!(
            fs.vfs.getattr(file_attr.inode).unwrap().mode & 0o6000,
            0o6000,
            "failed write() must not clear suid/sgid bits"
        );
        assert_eq!(
            fs.vfs
                .getxattr(file_attr.inode, b"security.capability")
                .unwrap(),
            b"file-cap",
            "failed write() must not remove security.capability"
        );

        // 3. Succeeding FUSE_OPEN on the regular file clears both suid/sgid and security.capability.
        let open_file_msg = build_msg(Opcode::Open, 3, file_attr.inode.0, &open_body);
        dispatch_message(
            &linux_state,
            &fs,
            ReplySink::Mock(sink.clone()),
            &open_file_msg,
            None,
            None,
            &mut scratch,
        );
        let ok_reply = sink.take_all().pop().unwrap();
        assert_eq!(ok_reply.error, 0);
        let fh = u64::from_ne_bytes(ok_reply.payload[0..8].try_into().unwrap());
        fs.vfs.release(VfsFileHandle(fh)).unwrap();
        assert_eq!(fs.vfs.getattr(file_attr.inode).unwrap().mode & 0o6000, 0);
        assert!(matches!(
            fs.vfs.getxattr(file_attr.inode, b"security.capability"),
            Err(VfsError::NoData)
        ));
    }
}

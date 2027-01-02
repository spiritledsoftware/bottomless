//! Thin C-ABI staticlib bridge between macOS FSKit V3 (`BottomlessFS.appex`) and `bottomless-core`
//! (ADR-0010, ADR-0011).
//!
//! Every `extern "C"` entrypoint is wrapped in `std::panic::catch_unwind` and returns a POSIX
//! `errno` (`0` on success, positive `E*` on error, `EIO` on panic), except
//! [`bottomless_vfs_try_read_inline_into`] and [`bottomless_vfs_try_read_inode_into`] which
//! return `-1` (`BOTTOMLESS_READ_NEEDS_HYDRATE`) when evicted `Chunks` require asynchronous
//! `Hydrate`.

#![allow(clippy::missing_safety_doc)]

pub mod session;

use std::ffi::{CStr, c_char, c_void};
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;

use bottomless_core::vfs::{
    CasePolicy, FileAttr, FileHandle, InodeFlags, InodeId, NodeKind, OpenFlags, OwnerUpdate,
    PrincipalId, ReadBuf, ReadIntoOutcome, SetAttr, StatFs, Vfs, VfsError, XattrFlags,
};

use session::OpenParams;
pub use session::{BottomlessSession, OwnedCacheHooks};

pub const BOTTOMLESS_NODE_REGULAR: u8 = 1;
pub const BOTTOMLESS_NODE_DIRECTORY: u8 = 2;
pub const BOTTOMLESS_NODE_SYMLINK: u8 = 3;

pub const BOTTOMLESS_SETATTR_MODE: u32 = 1 << 0;
pub const BOTTOMLESS_SETATTR_UID: u32 = 1 << 1;
pub const BOTTOMLESS_SETATTR_GID: u32 = 1 << 2;
pub const BOTTOMLESS_SETATTR_SIZE: u32 = 1 << 3;
pub const BOTTOMLESS_SETATTR_ATIME: u32 = 1 << 4;
pub const BOTTOMLESS_SETATTR_MTIME: u32 = 1 << 5;
pub const BOTTOMLESS_SETATTR_CTIME: u32 = 1 << 6;
pub const BOTTOMLESS_SETATTR_CRTIME: u32 = 1 << 7;
pub const BOTTOMLESS_SETATTR_FLAGS: u32 = 1 << 8;

pub const BOTTOMLESS_XATTR_CREATE_OR_REPLACE: u32 = 0;
pub const BOTTOMLESS_XATTR_CREATE: u32 = 1;
pub const BOTTOMLESS_XATTR_REPLACE: u32 = 2;

pub const BOTTOMLESS_CASE_SENSITIVE: u8 = 0;
pub const BOTTOMLESS_CASE_INSENSITIVE: u8 = 1;

pub const BOTTOMLESS_ATTR_FLAG_HAS_XATTRS: u8 = 1 << 0;

pub const BOTTOMLESS_READ_NEEDS_HYDRATE: i32 = -1;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BottomlessFileAttr {
    pub inode: u64,
    pub size: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub crtime_ns: i64,
    pub generation: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    pub kind: u8,
    pub _pad: [u8; 3],
}

impl BottomlessFileAttr {
    #[inline]
    pub fn from_attr(attr: &FileAttr, has_xattrs: bool) -> Self {
        let mut out = Self::from(attr);
        if has_xattrs {
            out._pad[0] |= BOTTOMLESS_ATTR_FLAG_HAS_XATTRS;
        }
        out
    }

    #[inline]
    fn from_session_attr(session: &BottomlessSession, attr: &FileAttr) -> Self {
        // Conservatively default to `true` if evicted from HotCache between lookup and encode
        // so Swift never suppresses an existing extended attribute.
        let has_xattrs = session
            .vfs
            .hot_cache()
            .peek_has_xattrs(attr.inode)
            .unwrap_or(true);
        Self::from_attr(attr, has_xattrs)
    }

    #[inline]
    pub const fn has_xattrs(&self) -> bool {
        (self._pad[0] & BOTTOMLESS_ATTR_FLAG_HAS_XATTRS) != 0
    }
}

impl From<&FileAttr> for BottomlessFileAttr {
    fn from(attr: &FileAttr) -> Self {
        Self {
            inode: attr.inode.0,
            size: attr.size,
            atime_ns: attr.atime_ns,
            mtime_ns: attr.mtime_ns,
            ctime_ns: attr.ctime_ns,
            crtime_ns: attr.crtime_ns,
            generation: attr.generation,
            mode: attr.mode,
            nlink: attr.nlink,
            uid: attr.owner.uid,
            gid: attr.owner.gid,
            flags: attr.flags.bits(),
            kind: match attr.kind {
                NodeKind::RegularFile => BOTTOMLESS_NODE_REGULAR,
                NodeKind::Directory => BOTTOMLESS_NODE_DIRECTORY,
                NodeKind::Symlink => BOTTOMLESS_NODE_SYMLINK,
            },
            _pad: [0; 3],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BottomlessSetAttr {
    pub size: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub crtime_ns: i64,
    pub valid_mask: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    pub _pad: u32,
}

impl BottomlessSetAttr {
    fn to_core(self) -> SetAttr {
        let m = self.valid_mask;
        let owner = match (
            (m & BOTTOMLESS_SETATTR_UID) != 0,
            (m & BOTTOMLESS_SETATTR_GID) != 0,
        ) {
            (false, false) => None,
            (has_uid, has_gid) => Some(OwnerUpdate {
                uid: has_uid.then_some(self.uid),
                gid: has_gid.then_some(self.gid),
            }),
        };
        SetAttr {
            mode: ((m & BOTTOMLESS_SETATTR_MODE) != 0).then_some(self.mode),
            owner,
            size: ((m & BOTTOMLESS_SETATTR_SIZE) != 0).then_some(self.size),
            atime_ns: ((m & BOTTOMLESS_SETATTR_ATIME) != 0).then_some(self.atime_ns),
            mtime_ns: ((m & BOTTOMLESS_SETATTR_MTIME) != 0).then_some(self.mtime_ns),
            ctime_ns: ((m & BOTTOMLESS_SETATTR_CTIME) != 0).then_some(self.ctime_ns),
            crtime_ns: ((m & BOTTOMLESS_SETATTR_CRTIME) != 0).then_some(self.crtime_ns),
            flags: ((m & BOTTOMLESS_SETATTR_FLAGS) != 0).then_some(InodeFlags(self.flags)),
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BottomlessStatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
    pub _pad: u32,
}

impl From<StatFs> for BottomlessStatFs {
    fn from(s: StatFs) -> Self {
        Self {
            blocks: s.blocks,
            bfree: s.bfree,
            bavail: s.bavail,
            files: s.files,
            ffree: s.ffree,
            bsize: s.bsize,
            namelen: s.namelen,
            frsize: s.frsize,
            _pad: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BottomlessDirEntryHeader {
    pub cookie: u64,
    pub attr: BottomlessFileAttr,
    pub name_len: u32,
    pub entry_stride: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BottomlessDirEntryLiteHeader {
    pub cookie: u64,
    pub inode: u64,
    pub name_len: u32,
    pub entry_stride: u32,
    pub kind: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BottomlessByteBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl BottomlessByteBuf {
    pub fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(mut vec: Vec<u8>) -> Self {
        if vec.is_empty() {
            return Self::empty();
        }
        let ptr = vec.as_mut_ptr();
        let len = vec.len();
        let cap = vec.capacity();
        std::mem::forget(vec);
        Self { ptr, len, cap }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BottomlessOpenConfig {
    pub data_dir: *const c_char,
    pub volume_name: *const c_char,
    pub config_path: *const c_char,
    pub remote_dir_override: *const c_char,
    pub mountpoint: *const c_char,
    pub app_group_id: *const c_char,
    pub app_group_container_dir: *const c_char,
    pub keychain_access_group: *const c_char,
    pub bootstrap_socket_path: *const c_char,
    pub bootstrap_nonce: *const c_char,
    pub read_only: bool,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BottomlessCacheHooks {
    pub user_data: *mut c_void,
    pub push_all_dirty: Option<extern "C" fn(*mut c_void) -> i32>,
    pub invalidate_inodes: Option<extern "C" fn(*mut c_void, *const u64, usize) -> i32>,
    pub on_lease_fenced: Option<extern "C" fn(*mut c_void)>,
}

pub type BottomlessStatusCallback = extern "C" fn(ctx: *mut c_void, errno_code: i32);
pub type BottomlessSessionCallback =
    extern "C" fn(ctx: *mut c_void, errno_code: i32, session: *mut BottomlessSession);
pub type BottomlessReadCallback = extern "C" fn(
    ctx: *mut c_void,
    errno_code: i32,
    data: *const u8,
    len: usize,
    attr: *const BottomlessFileAttr,
);

#[derive(Clone, Copy)]
struct SendPtr(*mut c_void);
// SAFETY: Opaque callback context pointer owned by caller until callback fires.
unsafe impl Send for SendPtr {}

/// RAII guard guaranteeing [`BottomlessReadCallback`] is invoked exactly once (`FSKIT_CALLED_ONCE`),
/// even if the spawned async task panics or is cancelled during shutdown.
struct ReadCbGuard {
    ctx: SendPtr,
    cb: BottomlessReadCallback,
    fired: bool,
}

impl ReadCbGuard {
    fn new(ctx: SendPtr, cb: BottomlessReadCallback) -> Self {
        Self {
            ctx,
            cb,
            fired: false,
        }
    }

    fn finish(mut self, errno: i32, data: *const u8, len: usize, attr: *const BottomlessFileAttr) {
        self.fired = true;
        (self.cb)(self.ctx.0, errno, data, len, attr);
    }
}

impl Drop for ReadCbGuard {
    fn drop(&mut self) {
        if !self.fired {
            self.fired = true;
            (self.cb)(self.ctx.0, libc::EIO, ptr::null(), 0, ptr::null());
        }
    }
}

/// RAII guard guaranteeing [`BottomlessStatusCallback`] is invoked exactly once even if a
/// spawned blocking task panics or is cancelled during shutdown.
struct StatusCbGuard {
    ctx: SendPtr,
    cb: BottomlessStatusCallback,
    fired: bool,
}

impl StatusCbGuard {
    fn new(ctx: SendPtr, cb: BottomlessStatusCallback) -> Self {
        Self {
            ctx,
            cb,
            fired: false,
        }
    }

    fn finish(mut self, errno: i32) {
        self.fired = true;
        (self.cb)(self.ctx.0, errno);
    }
}

impl Drop for StatusCbGuard {
    fn drop(&mut self) {
        if !self.fired {
            self.fired = true;
            (self.cb)(self.ctx.0, libc::EIO);
        }
    }
}

fn vfs_err_to_errno(err: &VfsError) -> i32 {
    match err {
        VfsError::NotFound => libc::ENOENT,
        VfsError::AlreadyExists => libc::EEXIST,
        VfsError::NotEmpty => libc::ENOTEMPTY,
        VfsError::NotDirectory => libc::ENOTDIR,
        VfsError::IsDirectory => libc::EISDIR,
        VfsError::InvalidUtf8 => libc::EILSEQ,
        VfsError::InvalidName(_) | VfsError::InvalidArgument(_) => libc::EINVAL,
        VfsError::NameTooLong => libc::ENAMETOOLONG,
        VfsError::BadFileHandle => libc::EBADF,
        VfsError::WouldBlock => libc::EAGAIN,
        VfsError::Deadlock => libc::EDEADLK,
        VfsError::NoData => {
            #[cfg(target_os = "macos")]
            {
                libc::ENOATTR
            }
            #[cfg(not(target_os = "macos"))]
            {
                libc::ENODATA
            }
        }
        VfsError::FileTooLarge => libc::EFBIG,
        VfsError::PermissionDenied => libc::EACCES,
        VfsError::NoSpace => libc::ENOSPC,
        VfsError::ReadOnly => libc::EROFS,
        VfsError::Io(_) => libc::EIO,
    }
}

fn ffi_guard(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(libc::EIO)
}

unsafe fn optional_cstr_to_string(ptr: *const c_char) -> Result<Option<String>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| libc::EINVAL)?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s.to_owned()))
    }
}

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(libc::EINVAL);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_byte_buf_free(buf: BottomlessByteBuf) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !buf.ptr.is_null() && buf.cap > 0 {
            // SAFETY: `buf` was produced by `BottomlessByteBuf::from_vec`.
            unsafe {
                drop(Vec::from_raw_parts(buf.ptr, buf.len, buf.cap));
            }
        }
    }));
}

/// Strictly read-only probe checking that `<data_dir>/meta.db` exists as a regular file.
/// Never opens SQLite, never mutates WAL, and never acquires `VolumeLock` (ADR-0011).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_probe_data_dir(data_dir: *const c_char) -> i32 {
    ffi_guard(|| {
        let Ok(Some(dir_str)) = (unsafe { optional_cstr_to_string(data_dir) }) else {
            return libc::EINVAL;
        };
        let meta_path = Path::new(&dir_str).join("meta.db");
        match std::fs::metadata(&meta_path) {
            Ok(md) if md.is_file() => 0,
            Ok(_) => libc::EINVAL,
            Err(e) => e.raw_os_error().unwrap_or(libc::ENOENT),
        }
    })
}

/// Strictly read-only lookup of the Volume's `volume_id` UUID string from `<data_dir>/meta.db`.
/// Writes a NUL-terminated UTF-8 UUID into `out_buf` (`out_buf_len` must be >= 37).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_probe_volume_id(
    data_dir: *const c_char,
    out_buf: *mut c_char,
    out_buf_len: usize,
) -> i32 {
    ffi_guard(|| {
        if out_buf.is_null() || out_buf_len == 0 {
            return libc::EINVAL;
        }
        let Ok(Some(dir_str)) = (unsafe { optional_cstr_to_string(data_dir) }) else {
            return libc::EINVAL;
        };
        match bottomless_core::db::read_volume_id_readonly(Path::new(&dir_str)) {
            Ok(vol_id) => {
                let s = vol_id.to_string();
                let bytes = s.as_bytes();
                if bytes.len() + 1 > out_buf_len {
                    return libc::ERANGE;
                }
                // SAFETY: caller supplied a valid writable buffer of at least `bytes.len() + 1` bytes.
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf.cast::<u8>(), bytes.len());
                    *out_buf.add(bytes.len()) = 0;
                }
                0
            }
            Err(_) => libc::ENOENT,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_session_open_async(
    cfg: *const BottomlessOpenConfig,
    hooks: *const BottomlessCacheHooks,
    ctx: *mut c_void,
    cb: BottomlessSessionCallback,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let ctx_send = SendPtr(ctx);
        let init_res: Result<(OpenParams, OwnedCacheHooks), i32> = (|| {
            if cfg.is_null() {
                return Err(libc::EINVAL);
            }
            let raw_cfg = unsafe { &*cfg };
            let data_dir = unsafe { optional_cstr_to_string(raw_cfg.data_dir)? }
                .map(PathBuf::from)
                .ok_or(libc::EINVAL)?;
            let params = OpenParams {
                data_dir,
                volume_name: unsafe { optional_cstr_to_string(raw_cfg.volume_name)? },
                config_path: unsafe { optional_cstr_to_string(raw_cfg.config_path)? }
                    .map(PathBuf::from),
                remote_dir_override: unsafe {
                    optional_cstr_to_string(raw_cfg.remote_dir_override)?
                }
                .map(PathBuf::from),
                mountpoint: unsafe { optional_cstr_to_string(raw_cfg.mountpoint)? }
                    .map(PathBuf::from),
                app_group_id: unsafe { optional_cstr_to_string(raw_cfg.app_group_id)? },
                app_group_container_dir: unsafe {
                    optional_cstr_to_string(raw_cfg.app_group_container_dir)?
                }
                .map(PathBuf::from),
                keychain_access_group: unsafe {
                    optional_cstr_to_string(raw_cfg.keychain_access_group)?
                },
                bootstrap_socket_path: unsafe {
                    optional_cstr_to_string(raw_cfg.bootstrap_socket_path)?
                }
                .map(PathBuf::from),
                bootstrap_nonce: unsafe { optional_cstr_to_string(raw_cfg.bootstrap_nonce)? },
                read_only: raw_cfg.read_only,
            };
            let owned_hooks = OwnedCacheHooks::from_raw(unsafe { hooks.as_ref() });
            Ok((params, owned_hooks))
        })();

        match init_res {
            Ok((params, owned_hooks)) => {
                let spawn_res = std::thread::Builder::new()
                    .name("bottomless-fskit-open".into())
                    .spawn(move || {
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            BottomlessSession::open(params, owned_hooks)
                        }));
                        let c = ctx_send;
                        match res {
                            Ok(Ok(session)) => {
                                cb(c.0, 0, BottomlessSession::into_raw(Arc::new(session)))
                            }
                            Ok(Err(errno)) => cb(c.0, errno, ptr::null_mut()),
                            Err(_) => cb(c.0, libc::EIO, ptr::null_mut()),
                        }
                    });
                if spawn_res.is_err() {
                    cb(ctx_send.0, libc::ENOMEM, ptr::null_mut());
                }
            }
            Err(errno) => cb(ctx_send.0, errno, ptr::null_mut()),
        }
    }));
}

fn close_from_slot(
    slot: &parking_lot::Mutex<Option<Arc<BottomlessSession>>>,
    empty_rc: i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if let Some(owned) = slot.lock().take() {
            let rc = owned.close();
            drop(owned);
            rc
        } else {
            empty_rc
        }
    }))
    .unwrap_or(libc::EIO)
}

fn close_session_with_spawner<F>(
    owned: Arc<BottomlessSession>,
    ctx_send: SendPtr,
    cb: BottomlessStatusCallback,
    spawn: F,
) where
    F: FnOnce(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>,
{
    let slot = Arc::new(parking_lot::Mutex::new(Some(owned)));
    let slot_for_thread = Arc::clone(&slot);
    let spawn_res = spawn(Box::new(move || {
        let rc = close_from_slot(&slot_for_thread, 0);
        let c = ctx_send;
        cb(c.0, rc);
    }));
    if spawn_res.is_err() {
        // Fall back to synchronous close so background tasks, SQLite handles, and `VolumeLock`
        // are cleanly shut down instead of leaking/dropping an unclosed session.
        let rc = close_from_slot(&slot, libc::EIO);
        cb(ctx_send.0, rc);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_session_close_async(
    session: *mut BottomlessSession,
    ctx: *mut c_void,
    cb: BottomlessStatusCallback,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let ctx_send = SendPtr(ctx);
        // SAFETY: Caller transfers ownership of `session` (originally created by `into_raw`).
        let Some(owned) = (unsafe { BottomlessSession::from_raw(session) }) else {
            cb(ctx_send.0, libc::EINVAL);
            return;
        };
        close_session_with_spawner(owned, ctx_send, cb, |job| {
            std::thread::Builder::new()
                .name("bottomless-fskit-close".into())
                .spawn(job)
                .map(|_| ())
        });
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_session_is_fenced(session: *const BottomlessSession) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return false;
        };
        s.is_fenced()
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_session_is_readonly(session: *const BottomlessSession) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return true;
        };
        s.is_effective_readonly()
    }))
    .unwrap_or(true)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_session_case_policy(session: *const BottomlessSession) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return BOTTOMLESS_CASE_SENSITIVE;
        };
        match s.case_policy {
            CasePolicy::Sensitive => BOTTOMLESS_CASE_SENSITIVE,
            CasePolicy::Insensitive => BOTTOMLESS_CASE_INSENSITIVE,
        }
    }))
    .unwrap_or(BOTTOMLESS_CASE_SENSITIVE)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_session_trim_memory(
    session: *const BottomlessSession,
    aggressive: bool,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        s.vfs.trim_memory(aggressive);
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_session_synchronize_async(
    session: *const BottomlessSession,
    ctx: *mut c_void,
    cb: BottomlessStatusCallback,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let guard = StatusCbGuard::new(SendPtr(ctx), cb);
        // SAFETY: Caller guarantees `session` is live for the duration of this call.
        let Some(sess) = (unsafe { BottomlessSession::clone_arc_from_raw(session) }) else {
            guard.finish(libc::EINVAL);
            return;
        };
        let in_flight = sess.track_in_flight();
        let rt_handle = sess.remote_rt_handle.clone();
        rt_handle.spawn_blocking(move || {
            let _in_flight = in_flight;
            let rc = catch_unwind(AssertUnwindSafe(|| match sess.vfs.fdatasync_all() {
                Ok(()) => 0,
                Err(e) => vfs_err_to_errno(&e),
            }))
            .unwrap_or(libc::EIO);
            guard.finish(rc);
        });
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_statfs(
    session: *const BottomlessSession,
    out_statfs: *mut BottomlessStatFs,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(out)) = (unsafe { session.as_ref() }, unsafe { out_statfs.as_mut() })
        else {
            return libc::EINVAL;
        };
        match s.vfs.statfs() {
            Ok(st) => {
                *out = BottomlessStatFs::from(st);
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_lookup(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
    out_attr: *mut BottomlessFileAttr,
    out_canonical_name: *mut BottomlessByteBuf,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(out)) = (unsafe { session.as_ref() }, unsafe { out_attr.as_mut() })
        else {
            return libc::EINVAL;
        };
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        match s.vfs.lookup_with_name(InodeId(parent_inode), name_bytes) {
            Ok((attr, canonical)) => {
                *out = BottomlessFileAttr::from_session_attr(s, &attr);
                if let Some(name_out) = unsafe { out_canonical_name.as_mut() } {
                    *name_out = BottomlessByteBuf::from_vec(canonical.into_bytes());
                }
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_getattr(
    session: *const BottomlessSession,
    inode: u64,
    out_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(out)) = (unsafe { session.as_ref() }, unsafe { out_attr.as_mut() })
        else {
            return libc::EINVAL;
        };
        match s.vfs.getattr(InodeId(inode)) {
            Ok(attr) => {
                *out = BottomlessFileAttr::from_session_attr(s, &attr);
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_setattr(
    session: *const BottomlessSession,
    inode: u64,
    attr: *const BottomlessSetAttr,
    out_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(set_attr)) = (unsafe { session.as_ref() }, unsafe { attr.as_ref() })
        else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let ino = InodeId(inode);
        let _guard = s.io_attr_lock(ino).lock();
        match s.vfs.setattr(ino, set_attr.to_core()) {
            Ok(updated) => {
                if let Some(out) = unsafe { out_attr.as_mut() } {
                    *out = BottomlessFileAttr::from_session_attr(s, &updated);
                }
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

fn node_kind_to_u8(kind: NodeKind) -> u8 {
    match kind {
        NodeKind::RegularFile => BOTTOMLESS_NODE_REGULAR,
        NodeKind::Directory => BOTTOMLESS_NODE_DIRECTORY,
        NodeKind::Symlink => BOTTOMLESS_NODE_SYMLINK,
    }
}

#[allow(clippy::too_many_arguments)]
fn pack_readdir_lite(
    s: &BottomlessSession,
    dir_inode: u64,
    offset: u64,
    limit: Option<usize>,
    packed_out: &mut BottomlessByteBuf,
    cnt_out: Option<&mut usize>,
    verifier_out: Option<&mut u64>,
    eof_out: Option<&mut bool>,
) -> i32 {
    *packed_out = BottomlessByteBuf::empty();
    let mut cnt_out = cnt_out;
    if let Some(cnt) = cnt_out.as_deref_mut() {
        *cnt = 0;
    }
    let mut verifier_out = verifier_out;
    if let Some(v) = verifier_out.as_deref_mut() {
        *v = 0;
    }
    let mut eof_out = eof_out;
    if let Some(e) = eof_out.as_deref_mut() {
        *e = false;
    }
    let page = match s.vfs.readdir_page(InodeId(dir_inode), offset, limit) {
        Ok(p) => p,
        Err(e) => return vfs_err_to_errno(&e),
    };
    let header_size = std::mem::size_of::<BottomlessDirEntryLiteHeader>();
    let mut total_bytes = 0usize;
    for entry in &page.entries {
        let unaligned = header_size + entry.name.len();
        let stride = (unaligned + 7) & !7;
        total_bytes = total_bytes.saturating_add(stride);
    }
    let mut buf = Vec::with_capacity(total_bytes);
    for entry in &page.entries {
        let name_bytes = entry.name.as_bytes();
        let unaligned = header_size + name_bytes.len();
        let stride = (unaligned + 7) & !7;
        let header = BottomlessDirEntryLiteHeader {
            cookie: entry.cookie,
            inode: entry.inode.0,
            name_len: name_bytes.len() as u32,
            entry_stride: stride as u32,
            kind: node_kind_to_u8(entry.kind),
            _pad: [0; 7],
        };
        // SAFETY: `BottomlessDirEntryLiteHeader` is `#[repr(C)]` with no uninitialized padding.
        let hdr_bytes =
            unsafe { std::slice::from_raw_parts((&raw const header).cast::<u8>(), header_size) };
        buf.extend_from_slice(hdr_bytes);
        buf.extend_from_slice(name_bytes);
        let pad = stride - unaligned;
        if pad > 0 {
            buf.resize(buf.len() + pad, 0);
        }
    }
    let count = page.entries.len();
    *packed_out = BottomlessByteBuf::from_vec(buf);
    if let Some(cnt) = cnt_out {
        *cnt = count;
    }
    if let Some(v) = verifier_out {
        *v = page.verifier;
    }
    if let Some(e) = eof_out {
        *e = page.eof;
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn pack_readdirplus(
    s: &BottomlessSession,
    dir_inode: u64,
    offset: u64,
    limit: Option<usize>,
    packed_out: &mut BottomlessByteBuf,
    cnt_out: Option<&mut usize>,
    verifier_out: Option<&mut u64>,
    eof_out: Option<&mut bool>,
) -> i32 {
    *packed_out = BottomlessByteBuf::empty();
    let mut cnt_out = cnt_out;
    if let Some(cnt) = cnt_out.as_deref_mut() {
        *cnt = 0;
    }
    let mut verifier_out = verifier_out;
    if let Some(v) = verifier_out.as_deref_mut() {
        *v = 0;
    }
    let mut eof_out = eof_out;
    if let Some(e) = eof_out.as_deref_mut() {
        *e = false;
    }
    let page = match s.vfs.readdirplus_page(InodeId(dir_inode), offset, limit) {
        Ok(p) => p,
        Err(e) => return vfs_err_to_errno(&e),
    };
    let header_size = std::mem::size_of::<BottomlessDirEntryHeader>();
    let mut total_bytes = 0usize;
    for item in &page.entries {
        let unaligned = header_size + item.entry.name.len();
        let stride = (unaligned + 7) & !7;
        total_bytes = total_bytes.saturating_add(stride);
    }
    let mut buf = Vec::with_capacity(total_bytes);
    for item in &page.entries {
        let name_bytes = item.entry.name.as_bytes();
        let unaligned = header_size + name_bytes.len();
        let stride = (unaligned + 7) & !7;
        let header = BottomlessDirEntryHeader {
            cookie: item.entry.cookie,
            attr: BottomlessFileAttr::from_attr(&item.attr, item.has_xattrs),
            name_len: name_bytes.len() as u32,
            entry_stride: stride as u32,
        };
        // SAFETY: `BottomlessDirEntryHeader` is `#[repr(C)]` with no uninitialized padding.
        let hdr_bytes =
            unsafe { std::slice::from_raw_parts((&raw const header).cast::<u8>(), header_size) };
        buf.extend_from_slice(hdr_bytes);
        buf.extend_from_slice(name_bytes);
        let pad = stride - unaligned;
        if pad > 0 {
            buf.resize(buf.len() + pad, 0);
        }
    }
    let count = page.entries.len();
    *packed_out = BottomlessByteBuf::from_vec(buf);
    if let Some(cnt) = cnt_out {
        *cnt = count;
    }
    if let Some(v) = verifier_out {
        *v = page.verifier;
    }
    if let Some(e) = eof_out {
        *e = page.eof;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_readdir_limited(
    session: *const BottomlessSession,
    dir_inode: u64,
    offset: u64,
    max_entries: usize,
    out_packed: *mut BottomlessByteBuf,
    out_entry_count: *mut usize,
    out_verifier: *mut u64,
    out_eof: *mut bool,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(packed_out)) =
            (unsafe { session.as_ref() }, unsafe { out_packed.as_mut() })
        else {
            return libc::EINVAL;
        };
        pack_readdir_lite(
            s,
            dir_inode,
            offset,
            Some(max_entries),
            packed_out,
            unsafe { out_entry_count.as_mut() },
            unsafe { out_verifier.as_mut() },
            unsafe { out_eof.as_mut() },
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_readdirplus(
    session: *const BottomlessSession,
    dir_inode: u64,
    offset: u64,
    out_packed: *mut BottomlessByteBuf,
    out_entry_count: *mut usize,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(packed_out)) =
            (unsafe { session.as_ref() }, unsafe { out_packed.as_mut() })
        else {
            return libc::EINVAL;
        };
        pack_readdirplus(
            s,
            dir_inode,
            offset,
            None,
            packed_out,
            unsafe { out_entry_count.as_mut() },
            None,
            None,
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_readdirplus_limited(
    session: *const BottomlessSession,
    dir_inode: u64,
    offset: u64,
    max_entries: usize,
    out_packed: *mut BottomlessByteBuf,
    out_entry_count: *mut usize,
    out_verifier: *mut u64,
    out_eof: *mut bool,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(packed_out)) =
            (unsafe { session.as_ref() }, unsafe { out_packed.as_mut() })
        else {
            return libc::EINVAL;
        };
        pack_readdirplus(
            s,
            dir_inode,
            offset,
            Some(max_entries),
            packed_out,
            unsafe { out_entry_count.as_mut() },
            unsafe { out_verifier.as_mut() },
            unsafe { out_eof.as_mut() },
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_open(
    session: *const BottomlessSession,
    inode: u64,
    open_flags: u32,
    out_fh: *mut u64,
    out_write_generation: *mut u64,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(fh_out)) = (unsafe { session.as_ref() }, unsafe { out_fh.as_mut() })
        else {
            return libc::EINVAL;
        };
        let flags = OpenFlags(open_flags);
        if (flags.contains(OpenFlags::WRITE)
            || flags.contains(OpenFlags::APPEND)
            || flags.contains(OpenFlags::TRUNCATE))
            && s.is_effective_readonly()
        {
            return libc::EROFS;
        }
        match s.vfs.open(InodeId(inode), flags) {
            Ok(res) => {
                *fh_out = res.fh.0;
                if let Some(gen_out) = unsafe { out_write_generation.as_mut() } {
                    *gen_out = res.write_generation;
                }
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_release(session: *const BottomlessSession, fh: u64) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        match s.vfs.release(FileHandle(fh)) {
            Ok(()) => 0,
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_downgrade_readonly(
    session: *const BottomlessSession,
    fh: u64,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        match s.vfs.downgrade_handle_readonly(FileHandle(fh)) {
            Ok(()) => 0,
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn try_read_into_common(
    session: *const BottomlessSession,
    buf: *mut u8,
    buf_len: usize,
    out_bytes_read: *mut usize,
    out_attr: *mut BottomlessFileAttr,
    read_fn: impl FnOnce(
        &BottomlessSession,
        &mut ReadBuf<'_>,
    ) -> Result<(ReadIntoOutcome, Option<FileAttr>), VfsError>,
) -> i32 {
    if let Some(read_out) = unsafe { out_bytes_read.as_mut() } {
        *read_out = 0;
    }
    if let Some(attr_out) = unsafe { out_attr.as_mut() } {
        *attr_out = BottomlessFileAttr::default();
    }
    let (Some(s), Some(read_out)) = (unsafe { session.as_ref() }, unsafe {
        out_bytes_read.as_mut()
    }) else {
        return libc::EINVAL;
    };
    let mut read_buf = if buf_len == 0 {
        ReadBuf::uninit(&mut [])
    } else if buf.is_null() || buf_len > isize::MAX as usize {
        return libc::EINVAL;
    } else {
        // SAFETY: Caller provides a writable buffer of length `buf_len <= isize::MAX`
        // (which need not be initialized prior to this call).
        let uninit =
            unsafe { std::slice::from_raw_parts_mut(buf.cast::<MaybeUninit<u8>>(), buf_len) };
        ReadBuf::uninit(uninit)
    };
    match read_fn(s, &mut read_buf) {
        Ok((ReadIntoOutcome::Ready(n), attr)) => {
            if n > read_buf.filled().len() {
                return libc::EIO;
            }
            if let Some(attr_out) = unsafe { out_attr.as_mut() } {
                let Some(file_attr) = attr else {
                    return libc::EIO;
                };
                *attr_out = BottomlessFileAttr::from_session_attr(s, &file_attr);
            }
            *read_out = n;
            0
        }
        Ok((ReadIntoOutcome::NeedsHydrate(_), _)) => BOTTOMLESS_READ_NEEDS_HYDRATE,
        Err(e) => vfs_err_to_errno(&e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_try_read_inline_into(
    session: *const BottomlessSession,
    fh: u64,
    offset: u64,
    buf: *mut u8,
    buf_len: usize,
    out_bytes_read: *mut usize,
    out_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| unsafe {
        try_read_into_common(session, buf, buf_len, out_bytes_read, out_attr, |s, rb| {
            s.vfs
                .try_read_inline_into_with_attr(FileHandle(fh), offset, rb)
        })
    })
}

/// Handle-less inline `Local Cache` read by inode returning inline [`BottomlessFileAttr`]
/// without opening/releasing a transient handle or touching `LockManager` (`CS-06`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_try_read_inode_into(
    session: *const BottomlessSession,
    inode: u64,
    offset: u64,
    buf: *mut u8,
    buf_len: usize,
    out_bytes_read: *mut usize,
    out_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| unsafe {
        try_read_into_common(session, buf, buf_len, out_bytes_read, out_attr, |s, rb| {
            s.vfs.try_read_inode_into(InodeId(inode), offset, rb)
        })
    })
}

#[derive(Clone, Copy)]
enum ColdReadTarget {
    Handle(FileHandle),
    Inode(InodeId),
}

unsafe fn spawn_cold_read_common(
    session: *const BottomlessSession,
    target: ColdReadTarget,
    offset: u64,
    size: u32,
    ctx: *mut c_void,
    cb: BottomlessReadCallback,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let guard = ReadCbGuard::new(SendPtr(ctx), cb);
        // SAFETY: Caller guarantees `session` is live for the duration of this call; cloning the
        // `Arc` keeps `BottomlessSession` allocated until the async task finishes.
        let Some(sess) = (unsafe { BottomlessSession::clone_arc_from_raw(session) }) else {
            guard.finish(libc::EINVAL, ptr::null(), 0, ptr::null());
            return;
        };
        let in_flight = sess.track_in_flight();
        let rt_handle = sess.remote_rt_handle.clone();
        rt_handle.spawn(async move {
            // Bind in LIFO drop order so `guard` fires `cb` before `_in_flight` wakes `close()`
            // and before `_sess` releases the `Arc` even on panic or cancellation.
            let _sess = sess;
            let _in_flight = in_flight;
            let guard = guard;
            let res = match target {
                ColdReadTarget::Handle(fh) => {
                    _sess.vfs.read_async_with_attr(fh, offset, size).await
                }
                ColdReadTarget::Inode(inode) => {
                    _sess
                        .vfs
                        .read_inode_async_with_attr(inode, offset, size)
                        .await
                }
            };
            match res {
                Ok((data, attr)) => {
                    let raw_attr = BottomlessFileAttr::from_session_attr(&_sess, &attr);
                    guard.finish(0, data.as_ptr(), data.len(), &raw const raw_attr);
                }
                Err(e) => guard.finish(vfs_err_to_errno(&e), ptr::null(), 0, ptr::null()),
            }
        });
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_read_cold_async(
    session: *const BottomlessSession,
    fh: u64,
    offset: u64,
    size: u32,
    ctx: *mut c_void,
    cb: BottomlessReadCallback,
) {
    unsafe {
        spawn_cold_read_common(
            session,
            ColdReadTarget::Handle(FileHandle(fh)),
            offset,
            size,
            ctx,
            cb,
        );
    }
}

/// Handle-less asynchronous cold `Hydrate` read by inode returning inline [`BottomlessFileAttr`]
/// without opening or releasing a transient handle (`CS-06`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_read_inode_cold_async(
    session: *const BottomlessSession,
    inode: u64,
    offset: u64,
    size: u32,
    ctx: *mut c_void,
    cb: BottomlessReadCallback,
) {
    unsafe {
        spawn_cold_read_common(
            session,
            ColdReadTarget::Inode(InodeId(inode)),
            offset,
            size,
            ctx,
            cb,
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_write(
    session: *const BottomlessSession,
    fh: u64,
    offset: u64,
    data: *const u8,
    data_len: usize,
    preserve_mtime: bool,
    out_written: *mut u32,
    out_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_mount_readonly() {
            return libc::EROFS;
        }
        let Ok(bytes) = (unsafe { slice_from_raw(data, data_len) }) else {
            return libc::EINVAL;
        };
        let Some(inode) = s.vfs.handle_inode(FileHandle(fh)) else {
            return libc::EBADF;
        };
        let _guard = s.io_attr_lock(inode).lock();
        match s
            .vfs
            .write_with_options(FileHandle(fh), offset, bytes, preserve_mtime)
        {
            Ok((written, attr)) => {
                if let Some(w_out) = unsafe { out_written.as_mut() } {
                    *w_out = written;
                }
                if let Some(a_out) = unsafe { out_attr.as_mut() } {
                    *a_out = BottomlessFileAttr::from_session_attr(s, &attr);
                }
                0
            }
            Err(VfsError::BadFileHandle)
                if s.is_fenced() && s.vfs.handle_inode(FileHandle(fh)).is_some() =>
            {
                libc::EROFS
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

unsafe fn zero_optional_attr(ptr: *mut BottomlessFileAttr) {
    if let Some(out) = unsafe { ptr.as_mut() } {
        *out = BottomlessFileAttr::default();
    }
}

unsafe fn write_item_and_dir_attrs(
    s: &BottomlessSession,
    parent_inode: InodeId,
    attr: &FileAttr,
    out_attr: *mut BottomlessFileAttr,
    out_dir_attr: *mut BottomlessFileAttr,
) -> i32 {
    if let Some(out) = unsafe { out_attr.as_mut() } {
        *out = BottomlessFileAttr::from_session_attr(s, attr);
    }
    if let Some(dir_out) = unsafe { out_dir_attr.as_mut() } {
        match s.vfs.getattr(parent_inode) {
            Ok(dir_attr) => *dir_out = BottomlessFileAttr::from_session_attr(s, &dir_attr),
            Err(e) => return vfs_err_to_errno(&e),
        }
    }
    0
}

/// Create a regular file and immediately release its initial [`FileHandle`] so FSKit opens
/// the item cleanly via `openItem:` without leaking a handle reference (ADR-0010).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_create(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
    mode: u32,
    uid: u32,
    gid: u32,
    out_attr: *mut BottomlessFileAttr,
    out_dir_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        unsafe {
            zero_optional_attr(out_attr);
            zero_optional_attr(out_dir_attr);
        }
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        let flags = OpenFlags::READ
            .union(OpenFlags::WRITE)
            .union(OpenFlags::CREATE)
            .union(OpenFlags::EXCLUSIVE);
        match s.vfs.create(
            InodeId(parent_inode),
            name_bytes,
            mode,
            flags,
            PrincipalId { uid, gid },
        ) {
            Ok((attr, open_res)) => {
                let _ = s.vfs.release(open_res.fh);
                unsafe {
                    write_item_and_dir_attrs(
                        s,
                        InodeId(parent_inode),
                        &attr,
                        out_attr,
                        out_dir_attr,
                    )
                }
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_mkdir(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
    mode: u32,
    uid: u32,
    gid: u32,
    out_attr: *mut BottomlessFileAttr,
    out_dir_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        unsafe {
            zero_optional_attr(out_attr);
            zero_optional_attr(out_dir_attr);
        }
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        match s.vfs.mkdir(
            InodeId(parent_inode),
            name_bytes,
            mode,
            PrincipalId { uid, gid },
        ) {
            Ok(attr) => unsafe {
                write_item_and_dir_attrs(s, InodeId(parent_inode), &attr, out_attr, out_dir_attr)
            },
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_unlink(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        match s.vfs.unlink(InodeId(parent_inode), name_bytes) {
            Ok(()) => 0,
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_rmdir(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        match s.vfs.rmdir(InodeId(parent_inode), name_bytes) {
            Ok(()) => 0,
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_rename(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
    new_parent_inode: u64,
    new_name: *const u8,
    new_name_len: usize,
    no_replace: bool,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        let Ok(new_name_bytes) = (unsafe { slice_from_raw(new_name, new_name_len) }) else {
            return libc::EINVAL;
        };
        let res = if no_replace {
            s.vfs.rename_noreplace(
                InodeId(parent_inode),
                name_bytes,
                InodeId(new_parent_inode),
                new_name_bytes,
            )
        } else {
            s.vfs.rename(
                InodeId(parent_inode),
                name_bytes,
                InodeId(new_parent_inode),
                new_name_bytes,
            )
        };
        match res {
            Ok(()) => 0,
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[inline]
fn synthetic_removed_attr(inode: u64, kind: u8) -> BottomlessFileAttr {
    BottomlessFileAttr {
        inode,
        nlink: 0,
        kind,
        ..BottomlessFileAttr::default()
    }
}

/// Single-crossing `removeItem` variant returning post-operation item and parent directory
/// attributes (with `nlink = 0` / synthetic fallback when the inode was hard-deleted).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_remove_with_attrs(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
    item_inode: u64,
    item_kind: u8,
    out_item_attr: *mut BottomlessFileAttr,
    out_dir_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        unsafe {
            zero_optional_attr(out_item_attr);
            zero_optional_attr(out_dir_attr);
        }
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        let pre_attr = s.vfs.getattr(InodeId(item_inode)).ok();
        let removed = if item_kind == BOTTOMLESS_NODE_DIRECTORY {
            s.vfs.rmdir(InodeId(parent_inode), name_bytes)
        } else {
            s.vfs.unlink(InodeId(parent_inode), name_bytes)
        };
        if let Err(e) = removed {
            return vfs_err_to_errno(&e);
        }
        if let Some(out) = unsafe { out_item_attr.as_mut() } {
            *out = match s.vfs.getattr(InodeId(item_inode)) {
                Ok(post) => BottomlessFileAttr::from_session_attr(s, &post),
                Err(VfsError::NotFound) => match pre_attr {
                    Some(mut pre) => {
                        pre.nlink = 0;
                        BottomlessFileAttr::from_session_attr(s, &pre)
                    }
                    None => synthetic_removed_attr(item_inode, item_kind),
                },
                Err(e) => return vfs_err_to_errno(&e),
            };
        }
        if let Some(dir_out) = unsafe { out_dir_attr.as_mut() } {
            match s.vfs.getattr(InodeId(parent_inode)) {
                Ok(dir_attr) => *dir_out = BottomlessFileAttr::from_session_attr(s, &dir_attr),
                Err(e) => return vfs_err_to_errno(&e),
            }
        }
        0
    })
}

/// Single-crossing `renameItem` variant returning renamed item, source/destination directory,
/// and optionally overwritten-target attributes.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_rename_with_attrs(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
    new_parent_inode: u64,
    new_name: *const u8,
    new_name_len: usize,
    no_replace: bool,
    renamed_inode: u64,
    over_inode: u64,
    over_kind: u8,
    out_item_attr: *mut BottomlessFileAttr,
    out_src_dir_attr: *mut BottomlessFileAttr,
    out_dst_dir_attr: *mut BottomlessFileAttr,
    out_over_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        unsafe {
            zero_optional_attr(out_item_attr);
            zero_optional_attr(out_src_dir_attr);
            zero_optional_attr(out_dst_dir_attr);
            zero_optional_attr(out_over_attr);
        }
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        let Ok(new_name_bytes) = (unsafe { slice_from_raw(new_name, new_name_len) }) else {
            return libc::EINVAL;
        };
        let over_pre = if over_inode != 0 {
            s.vfs.getattr(InodeId(over_inode)).ok()
        } else {
            None
        };
        let renamed = if no_replace {
            s.vfs.rename_noreplace(
                InodeId(parent_inode),
                name_bytes,
                InodeId(new_parent_inode),
                new_name_bytes,
            )
        } else {
            s.vfs.rename(
                InodeId(parent_inode),
                name_bytes,
                InodeId(new_parent_inode),
                new_name_bytes,
            )
        };
        if let Err(e) = renamed {
            return vfs_err_to_errno(&e);
        }
        let item_attr = match s.vfs.getattr(InodeId(renamed_inode)) {
            Ok(attr) => attr,
            Err(e) => return vfs_err_to_errno(&e),
        };
        let src_dir_attr = match s.vfs.getattr(InodeId(parent_inode)) {
            Ok(attr) => attr,
            Err(e) => return vfs_err_to_errno(&e),
        };
        let dst_dir_attr = if new_parent_inode == parent_inode {
            src_dir_attr.clone()
        } else {
            match s.vfs.getattr(InodeId(new_parent_inode)) {
                Ok(attr) => attr,
                Err(e) => return vfs_err_to_errno(&e),
            }
        };
        let over_attr = if over_inode != 0 {
            match s.vfs.getattr(InodeId(over_inode)) {
                Ok(attr) => Some(BottomlessFileAttr::from_session_attr(s, &attr)),
                Err(VfsError::NotFound) => Some(match over_pre {
                    Some(mut pre) => {
                        pre.nlink = 0;
                        BottomlessFileAttr::from_session_attr(s, &pre)
                    }
                    None => synthetic_removed_attr(over_inode, over_kind),
                }),
                Err(e) => return vfs_err_to_errno(&e),
            }
        } else {
            None
        };
        if let Some(out) = unsafe { out_item_attr.as_mut() } {
            *out = BottomlessFileAttr::from_session_attr(s, &item_attr);
        }
        if let Some(out) = unsafe { out_src_dir_attr.as_mut() } {
            *out = BottomlessFileAttr::from_session_attr(s, &src_dir_attr);
        }
        if let Some(out) = unsafe { out_dst_dir_attr.as_mut() } {
            *out = BottomlessFileAttr::from_session_attr(s, &dst_dir_attr);
        }
        if let (Some(out), Some(over)) = (unsafe { out_over_attr.as_mut() }, over_attr) {
            *out = over;
        }
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_link(
    session: *const BottomlessSession,
    inode: u64,
    new_parent_inode: u64,
    new_name: *const u8,
    new_name_len: usize,
    out_attr: *mut BottomlessFileAttr,
    out_dir_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        unsafe {
            zero_optional_attr(out_attr);
            zero_optional_attr(out_dir_attr);
        }
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(new_name_bytes) = (unsafe { slice_from_raw(new_name, new_name_len) }) else {
            return libc::EINVAL;
        };
        match s
            .vfs
            .link(InodeId(inode), InodeId(new_parent_inode), new_name_bytes)
        {
            Ok(attr) => unsafe {
                write_item_and_dir_attrs(
                    s,
                    InodeId(new_parent_inode),
                    &attr,
                    out_attr,
                    out_dir_attr,
                )
            },
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_symlink(
    session: *const BottomlessSession,
    parent_inode: u64,
    name: *const u8,
    name_len: usize,
    target: *const u8,
    target_len: usize,
    uid: u32,
    gid: u32,
    out_attr: *mut BottomlessFileAttr,
    out_dir_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        unsafe {
            zero_optional_attr(out_attr);
            zero_optional_attr(out_dir_attr);
        }
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        let Ok(target_bytes) = (unsafe { slice_from_raw(target, target_len) }) else {
            return libc::EINVAL;
        };
        match s.vfs.symlink(
            InodeId(parent_inode),
            name_bytes,
            target_bytes,
            PrincipalId { uid, gid },
        ) {
            Ok(attr) => unsafe {
                write_item_and_dir_attrs(s, InodeId(parent_inode), &attr, out_attr, out_dir_attr)
            },
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_readlink(
    session: *const BottomlessSession,
    inode: u64,
    out_target: *mut BottomlessByteBuf,
    out_attr: *mut BottomlessFileAttr,
) -> i32 {
    ffi_guard(|| {
        if let Some(attr_out) = unsafe { out_attr.as_mut() } {
            *attr_out = BottomlessFileAttr::default();
        }
        let (Some(s), Some(out)) = (unsafe { session.as_ref() }, unsafe { out_target.as_mut() })
        else {
            return libc::EINVAL;
        };
        match s.vfs.readlink_with_attr(InodeId(inode)) {
            Ok((target, attr)) => {
                *out = BottomlessByteBuf::from_vec(target);
                if let Some(attr_out) = unsafe { out_attr.as_mut() } {
                    *attr_out = BottomlessFileAttr::from_session_attr(s, &attr);
                }
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_getxattr(
    session: *const BottomlessSession,
    inode: u64,
    name: *const u8,
    name_len: usize,
    out_value: *mut BottomlessByteBuf,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(out)) = (unsafe { session.as_ref() }, unsafe { out_value.as_mut() })
        else {
            return libc::EINVAL;
        };
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        match s.vfs.getxattr(InodeId(inode), name_bytes) {
            Ok(val) => {
                *out = BottomlessByteBuf::from_vec(val);
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_setxattr(
    session: *const BottomlessSession,
    inode: u64,
    name: *const u8,
    name_len: usize,
    value: *const u8,
    value_len: usize,
    flags: u32,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        let Ok(value_bytes) = (unsafe { slice_from_raw(value, value_len) }) else {
            return libc::EINVAL;
        };
        let xflags = match flags {
            BOTTOMLESS_XATTR_CREATE_OR_REPLACE => XattrFlags::CreateOrReplace,
            BOTTOMLESS_XATTR_CREATE => XattrFlags::Create,
            BOTTOMLESS_XATTR_REPLACE => XattrFlags::Replace,
            _ => return libc::EINVAL,
        };
        match s
            .vfs
            .setxattr(InodeId(inode), name_bytes, value_bytes, xflags)
        {
            Ok(()) => 0,
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_listxattr(
    session: *const BottomlessSession,
    inode: u64,
    out_nul_list: *mut BottomlessByteBuf,
) -> i32 {
    ffi_guard(|| {
        let (Some(s), Some(out)) = (unsafe { session.as_ref() }, unsafe {
            out_nul_list.as_mut()
        }) else {
            return libc::EINVAL;
        };
        match s.vfs.listxattr(InodeId(inode)) {
            Ok(names) => {
                let total: usize = names.iter().map(|n| n.len() + 1).sum();
                let mut buf = Vec::with_capacity(total);
                for name in names {
                    buf.extend_from_slice(name.as_bytes());
                    buf.push(0);
                }
                *out = BottomlessByteBuf::from_vec(buf);
                0
            }
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bottomless_vfs_removexattr(
    session: *const BottomlessSession,
    inode: u64,
    name: *const u8,
    name_len: usize,
) -> i32 {
    ffi_guard(|| {
        let Some(s) = (unsafe { session.as_ref() }) else {
            return libc::EINVAL;
        };
        if s.is_effective_readonly() {
            return libc::EROFS;
        }
        let Ok(name_bytes) = (unsafe { slice_from_raw(name, name_len) }) else {
            return libc::EINVAL;
        };
        match s.vfs.removexattr(InodeId(inode), name_bytes) {
            Ok(()) => 0,
            Err(e) => vfs_err_to_errno(&e),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use bottomless_core::clock::SystemClock;
    use bottomless_core::config::KeyStoreConfig;
    use bottomless_core::crypto::MasterKey;
    use bottomless_core::init::{InitOptions, init_volume};
    use bottomless_core::keystore::InMemoryKeyStore;
    use bottomless_core::remote::OpenDalRemoteStore;
    use tempfile::TempDir;

    use super::*;
    use crate::session::VolumeLock;

    extern "C" fn capture_status_cb(ctx: *mut c_void, errno_code: i32) {
        let tx = unsafe { Box::from_raw(ctx.cast::<mpsc::Sender<i32>>()) };
        let _ = tx.send(errno_code);
    }

    #[test]
    fn close_async_spawn_failure_closes_session_synchronously_and_releases_lock() {
        let tmp = TempDir::new().unwrap();
        let remote_dir = tmp.path().join("remote");
        std::fs::create_dir_all(&remote_dir).unwrap();
        let data_dir = tmp.path().join("data");
        let config_dir = tmp.path().join("config");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let remote = OpenDalRemoteStore::from_fs(&remote_dir).unwrap();
        let ks = InMemoryKeyStore::new();
        let clock = SystemClock::new();
        let init = rt
            .block_on(init_volume(
                InitOptions {
                    name: "close-fallback".into(),
                    remote_uri: format!("file://{}", remote_dir.display()),
                    config_dir: Some(config_dir),
                    data_dir: Some(data_dir.clone()),
                    case_policy: CasePolicy::Sensitive,
                    allow_spotlight: false,
                    key_store_config: KeyStoreConfig::Env,
                    s3_endpoint: None,
                    s3_region: None,
                    gdrive_account: None,
                    tls_policy: None,
                },
                &remote,
                Some(&ks),
                &clock,
            ))
            .unwrap();
        let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();

        let session = Arc::new(
            BottomlessSession::open_local_for_test(
                &data_dir,
                &remote_dir,
                "close-fallback".into(),
                init.volume_id,
                master_key,
                None,
                false,
                OwnedCacheHooks::default(),
            )
            .unwrap(),
        );
        assert_eq!(VolumeLock::acquire(&data_dir).err(), Some(libc::EBUSY));

        // Hold an extra `Arc` clone across `close_session_with_spawner` so `VolumeLock::acquire`
        // strictly proves `BottomlessSession::close()` ran rather than sole-`Arc` drop.
        let _keep_alive = Arc::clone(&session);
        let (tx, rx) = mpsc::channel::<i32>();
        let ctx = SendPtr(Box::into_raw(Box::new(tx)).cast::<c_void>());
        close_session_with_spawner(session, ctx, capture_status_cb, |_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "injected thread spawn failure",
            ))
        });

        assert_eq!(rx.recv().unwrap(), 0);
        // Synchronous fallback close must have released `VolumeLock` while `_keep_alive` is live.
        assert!(VolumeLock::acquire(&data_dir).is_ok());
        drop(_keep_alive);
    }
}

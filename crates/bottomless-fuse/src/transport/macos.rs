//! macOS macFUSE 5.5+ FSKit (`MFMount.framework`) transport loaded via `dlopen`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::dispatch::{DispatchAction, FuseHandler, SessionState, dispatch_message};
use crate::fs::DEFAULT_MAX_IO_BYTES;
use crate::platform::DEFAULT_MACFUSE_FRAMEWORK_PATHS;
use crate::reply::{ReplyBufOwner, ReplySink};
use crate::transport::{escape_mount_option_value, pack_iovecs, resolve_mountpoint};
use crate::types::{MountOption, SessionAcl, SessionConfig};
use crate::wire::{Dialect, FUSE_IN_HEADER_SIZE, Opcode, peek_opcode};

/// Maximum time to wait for macFUSE's `MFMount()` helper during startup.
const MFMOUNT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// `MFMountResult` enum values from `MFMount.h:614-659`.
const MFMOUNT_RESULT_SUCCESS: i32 = 0;
const MFMOUNT_RESULT_UNSUPPORTED_OS: i32 = 1;
const MFMOUNT_RESULT_HELPER_INSTALL_FAILED: i32 = 2;
const MFMOUNT_RESULT_EXT_NOT_FOUND: i32 = 3;
const MFMOUNT_RESULT_EXT_REQUIRES_APPROVAL: i32 = 4;
const MFMOUNT_RESULT_CREATING_MP_FAILED: i32 = 5;

type MFTypeRef = *mut c_void;
type MFChannelRef = MFTypeRef;
type MFMessageRef = MFTypeRef;

#[allow(non_snake_case)]
struct MfMountApi {
    MFRelease: unsafe extern "C" fn(MFTypeRef),
    MFMessageGetBodyBuffers:
        unsafe extern "C" fn(MFMessageRef, *mut *const libc::iovec) -> libc::ssize_t,
    MFMessageGetReplyBuffer: unsafe extern "C" fn(MFMessageRef, *mut *mut c_void) -> libc::ssize_t,
    MFChannelCreate: unsafe extern "C" fn() -> MFChannelRef,
    MFChannelInterrupt: unsafe extern "C" fn(MFChannelRef) -> bool,
    MFChannelCopyNextMessage: unsafe extern "C" fn(MFChannelRef) -> MFMessageRef,
    MFChannelSendMessage:
        unsafe extern "C" fn(MFChannelRef, *const libc::iovec, usize) -> libc::ssize_t,
    MFChannelClose: unsafe extern "C" fn(MFChannelRef) -> bool,
    MFMount: unsafe extern "C" fn(MFChannelRef, *const c_char, *const c_char, bool) -> i32,
}

// SAFETY: All fields are immutable C function pointers loaded once from `MFMount.framework`
// (which is never unloaded for the lifetime of the process).
unsafe impl Send for MfMountApi {}
unsafe impl Sync for MfMountApi {}

static MFMOUNT_API: OnceLock<Result<MfMountApi, String>> = OnceLock::new();

fn load_mfmount_api() -> io::Result<&'static MfMountApi> {
    let res = MFMOUNT_API.get_or_init(|| {
        let mut handle = std::ptr::null_mut();
        let mut errors = Vec::new();
        for base in DEFAULT_MACFUSE_FRAMEWORK_PATHS {
            let dylib_path = format!("{base}/MFMount");
            let Ok(c_path) = CString::new(dylib_path.as_str()) else {
                continue;
            };
            // SAFETY: `c_path` is a valid NUL-terminated path; `RTLD_NOW` resolves all symbols
            // eagerly at load time so missing symbols fail during startup rather than mid-I/O.
            let h = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if !h.is_null() {
                handle = h;
                break;
            }
            // SAFETY: `dlerror()` returns a static/thread-local C string or NULL.
            let err_str = unsafe {
                let p = libc::dlerror();
                if p.is_null() {
                    "unknown dlopen error".to_string()
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            errors.push(format!("{dylib_path}: {err_str}"));
        }
        if handle.is_null() {
            return Err(format!(
                "failed to dlopen MFMount.framework ({})",
                errors.join("; ")
            ));
        }

        macro_rules! load_sym {
            ($name:literal, $ty:ty) => {{
                let c_name = CString::new($name).unwrap();
                // SAFETY: `handle` is a valid `dlopen` handle and `c_name` is NUL-terminated.
                let sym = unsafe { libc::dlsym(handle, c_name.as_ptr()) };
                if sym.is_null() {
                    return Err(format!(
                        "missing required MFMount.framework symbol: {}",
                        $name
                    ));
                }
                // SAFETY: `sym` is a non-null C function pointer matching `MFMount.h`.
                unsafe { std::mem::transmute::<*mut c_void, $ty>(sym) }
            }};
        }

        Ok(MfMountApi {
            MFRelease: load_sym!("MFRelease", unsafe extern "C" fn(MFTypeRef)),
            MFMessageGetBodyBuffers: load_sym!(
                "MFMessageGetBodyBuffers",
                unsafe extern "C" fn(MFMessageRef, *mut *const libc::iovec) -> libc::ssize_t
            ),
            MFMessageGetReplyBuffer: load_sym!(
                "MFMessageGetReplyBuffer",
                unsafe extern "C" fn(MFMessageRef, *mut *mut c_void) -> libc::ssize_t
            ),
            MFChannelCreate: load_sym!("MFChannelCreate", unsafe extern "C" fn() -> MFChannelRef),
            MFChannelInterrupt: load_sym!(
                "MFChannelInterrupt",
                unsafe extern "C" fn(MFChannelRef) -> bool
            ),
            MFChannelCopyNextMessage: load_sym!(
                "MFChannelCopyNextMessage",
                unsafe extern "C" fn(MFChannelRef) -> MFMessageRef
            ),
            MFChannelSendMessage: load_sym!(
                "MFChannelSendMessage",
                unsafe extern "C" fn(MFChannelRef, *const libc::iovec, usize) -> libc::ssize_t
            ),
            MFChannelClose: load_sym!("MFChannelClose", unsafe extern "C" fn(MFChannelRef) -> bool),
            MFMount: load_sym!(
                "MFMount",
                unsafe extern "C" fn(MFChannelRef, *const c_char, *const c_char, bool) -> i32
            ),
        })
    });

    res.as_ref()
        .map_err(|msg| io::Error::new(io::ErrorKind::NotFound, msg.clone()))
}

/// Owned `MFMessageRef` (+1 retained reference) released on drop via `MFRelease`.
pub(crate) struct OwnedMfMessage {
    api: &'static MfMountApi,
    raw: NonNull<c_void>,
}

// SAFETY: `MFMessageRef` is a CoreFoundation-compatible reference-counted object safe to
// pass across threads (e.g., into Tokio `remote_rt` for cold `Hydrate` reads) and release there.
unsafe impl Send for OwnedMfMessage {}

impl OwnedMfMessage {
    /// Inspect the 1 or 2 borrowed body `iovec` slices for this FUSE message.
    pub(crate) fn body_buffers(&self) -> io::Result<(&[u8], Option<&[u8]>)> {
        let mut bufs: *const libc::iovec = std::ptr::null();
        // SAFETY: `self.raw` is a valid retained `MFMessageRef`; `bufs` is a valid out-pointer.
        let count = unsafe { (self.api.MFMessageGetBodyBuffers)(self.raw.as_ptr(), &mut bufs) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count == 0 || bufs.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MFMessageGetBodyBuffers returned no body buffers",
            ));
        }
        // SAFETY: `MFMessageGetBodyBuffers` returned `count > 0` valid `iovec` entries borrowed
        // from `self.raw` for the lifetime of `&self`.
        let iovecs = unsafe { std::slice::from_raw_parts(bufs, count as usize) };
        let b0 = self.iovec_slice(&iovecs[0]);
        if b0.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MFMessageGetBodyBuffers returned empty first body buffer",
            ));
        }
        let b1 = if iovecs.len() >= 2 {
            Some(self.iovec_slice(&iovecs[1]))
        } else {
            None
        };
        Ok((b0, b1))
    }

    #[inline]
    fn iovec_slice<'a>(&'a self, iov: &libc::iovec) -> &'a [u8] {
        if iov.iov_len == 0 || iov.iov_base.is_null() {
            &[]
        } else {
            // SAFETY: `iov.iov_base` is non-null and valid for `iov.iov_len` readable bytes
            // borrowed from `self.raw` for lifetime `'a` (tied to `&'a self`).
            unsafe { std::slice::from_raw_parts(iov.iov_base.cast::<u8>(), iov.iov_len) }
        }
    }

    /// Consume this message into an opaque [`MacOsReplyBuf`] if `MFMessageGetReplyBuffer`
    /// attached a non-empty reply buffer.
    pub(crate) fn into_reply_buf(self) -> Result<MacOsReplyBuf, Self> {
        let mut ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: `self.raw` is a valid retained `MFMessageRef`; `ptr` is a valid out-pointer.
        let len = unsafe { (self.api.MFMessageGetReplyBuffer)(self.raw.as_ptr(), &mut ptr) };
        if len > 0
            && let Some(nn) = NonNull::new(ptr.cast::<u8>())
        {
            Ok(MacOsReplyBuf {
                _msg: self,
                ptr: nn,
                cap: len as usize,
            })
        } else {
            Err(self)
        }
    }
}

impl Drop for OwnedMfMessage {
    fn drop(&mut self) {
        // SAFETY: `self.raw` is a non-null owned `MFMessageRef` being released once.
        unsafe {
            (self.api.MFRelease)(self.raw.as_ptr());
        }
    }
}

/// Opaque, memory-safe owner of a macOS `MFMessageRef`'s borrowed reply buffer.
///
/// All raw pointer access and `unsafe` operations are encapsulated here inside `transport::macos`
/// with runtime bounds checks; `_msg` is dropped strictly after `MFChannelSendMessage` returns.
pub(crate) struct MacOsReplyBuf {
    _msg: OwnedMfMessage,
    ptr: NonNull<u8>,
    cap: usize,
}

// SAFETY: `ptr` points into the transport-owned reply buffer of `_msg` (`MFMessageRef`),
// which is exclusively owned by this `MacOsReplyBuf` and remains valid until `_msg` drops.
unsafe impl Send for MacOsReplyBuf {}

impl MacOsReplyBuf {
    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        self.cap
    }

    /// Borrow `&mut [MaybeUninit<u8>]` of exact length `len` if `len <= self.cap`.
    ///
    /// Avoids pre-zeroing the transport reply buffer before `Vfs::try_read_inline_into`
    /// populates `0..n`.
    pub(crate) fn uninit_slice_mut(&mut self, len: usize) -> Option<&mut [MaybeUninit<u8>]> {
        if len > self.cap {
            return None;
        }
        if len == 0 {
            return Some(&mut []);
        }
        // SAFETY: `self.ptr` is non-null and valid for `self.cap >= len` writable bytes
        // exclusively owned by `&mut self`; `MaybeUninit<u8>` imposes no initialization
        // requirement on the underlying `MFMount` reply buffer pages.
        unsafe {
            Some(std::slice::from_raw_parts_mut(
                self.ptr.as_ptr().cast::<MaybeUninit<u8>>(),
                len,
            ))
        }
    }

    /// Copy `src` into the reply buffer with a runtime bounds check.
    pub(crate) fn copy_from_slice(&mut self, src: &[u8]) -> Result<(), ()> {
        if src.len() > self.cap {
            return Err(());
        }
        if src.is_empty() {
            return Ok(());
        }
        // SAFETY: `self.ptr` is non-null and valid for `self.cap >= src.len()` writable bytes
        // exclusively owned by `&mut self`, and `src` cannot alias `self.ptr`.
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr(), self.ptr.as_ptr(), src.len());
        }
        Ok(())
    }
}

/// Thread-safe `MFChannelRef` owner with single-call `MFChannelClose` guard and `MFRelease`
/// strictly in `Drop` (after all workers and in-flight `remote_rt` replies release their `Arc`).
pub(crate) struct MfChannel {
    api: &'static MfMountApi,
    raw: NonNull<c_void>,
    closed: AtomicBool,
}

// SAFETY: `MFChannelRef` is thread-safe for concurrent `MFChannelCopyNextMessage`,
// `MFChannelSendMessage`, `MFChannelInterrupt`, and `Arc`-serialized `MFChannelClose`/`MFRelease`.
unsafe impl Send for MfChannel {}
unsafe impl Sync for MfChannel {}

impl MfChannel {
    fn create(api: &'static MfMountApi) -> io::Result<Arc<Self>> {
        // SAFETY: `MFChannelCreate()` takes no arguments and returns a new owned channel or NULL.
        let ptr = unsafe { (api.MFChannelCreate)() };
        let raw =
            NonNull::new(ptr).ok_or_else(|| io::Error::other("MFChannelCreate returned NULL"))?;
        Ok(Arc::new(Self {
            api,
            raw,
            closed: AtomicBool::new(false),
        }))
    }

    fn copy_next_message(&self) -> io::Result<OwnedMfMessage> {
        // SAFETY: `self.raw` is a valid `MFChannelRef`.
        let ptr = unsafe { (self.api.MFChannelCopyNextMessage)(self.raw.as_ptr()) };
        match NonNull::new(ptr) {
            Some(raw) => Ok(OwnedMfMessage { api: self.api, raw }),
            None => Err(io::Error::last_os_error()),
        }
    }

    pub(crate) fn send_iov(&self, iovs: &[&[u8]]) -> io::Result<()> {
        let (c_iovs, count) = pack_iovecs(iovs);
        // SAFETY: `self.raw` is valid and `c_iovs[..count]` borrow live slices for the call duration.
        let rc =
            unsafe { (self.api.MFChannelSendMessage)(self.raw.as_ptr(), c_iovs.as_ptr(), count) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Wake blocked workers and close the channel at most once (double-close is UB per `MFMount.h:592`).
    pub(crate) fn shutdown(&self) {
        // SAFETY: `MFChannelInterrupt` returns false/`ENODEV` safely if already closed.
        unsafe {
            let _ = (self.api.MFChannelInterrupt)(self.raw.as_ptr());
        }
        if !self.closed.swap(true, Ordering::AcqRel) {
            // SAFETY: Guaranteed to execute at most once for this channel.
            unsafe {
                let _ = (self.api.MFChannelClose)(self.raw.as_ptr());
            }
        }
    }
}

impl Drop for MfChannel {
    fn drop(&mut self) {
        self.shutdown();
        // SAFETY: Final `Arc<MfChannel>` drop — no worker, `MFMount` thread, or `remote_rt`
        // reply holds a reference anymore.
        unsafe {
            (self.api.MFRelease)(self.raw.as_ptr());
        }
    }
}

/// Format macOS `MFMount` comma-separated options string.
///
/// Filters out Linux-only options (`Subtype`, `AutoUnmount`, `DirSync`), escapes `,` and `\`
/// in option values, and appends `allow_other` whenever `acl != SessionAcl::Owner` (required
/// on macOS `< 27`).
pub(crate) fn format_macos_mount_options(options: &[MountOption], acl: SessionAcl) -> String {
    let mut parts = Vec::with_capacity(options.len() + 1);
    let mut has_allow_other = false;

    for opt in options {
        match opt {
            MountOption::FSName(v) => {
                parts.push(format!("fsname={}", escape_mount_option_value(v)));
            }
            MountOption::CUSTOM(raw) => {
                if raw == "allow_other" {
                    has_allow_other = true;
                }
                if let Some((k, v)) = raw.split_once('=') {
                    parts.push(format!("{k}={}", escape_mount_option_value(v)));
                } else {
                    parts.push(raw.clone());
                }
            }
            MountOption::DefaultPermissions => parts.push("default_permissions".into()),
            MountOption::Dev => parts.push("dev".into()),
            MountOption::NoDev => parts.push("nodev".into()),
            MountOption::Suid => parts.push("suid".into()),
            MountOption::NoSuid => parts.push("nosuid".into()),
            MountOption::RO => parts.push("ro".into()),
            MountOption::RW => parts.push("rw".into()),
            MountOption::Exec => parts.push("exec".into()),
            MountOption::NoExec => parts.push("noexec".into()),
            MountOption::Atime => parts.push("atime".into()),
            MountOption::NoAtime => parts.push("noatime".into()),
            MountOption::Sync => parts.push("sync".into()),
            MountOption::Async => parts.push("async".into()),
            // Linux-only options omitted from MFMount
            MountOption::Subtype(_) | MountOption::AutoUnmount | MountOption::DirSync => {}
        }
    }

    if acl != SessionAcl::Owner && !has_allow_other {
        parts.push("allow_other".into());
    }

    parts.join(",")
}

fn mfmount_result_error(code: i32, errno: i32) -> io::Error {
    match code {
        MFMOUNT_RESULT_UNSUPPORTED_OS => io::Error::new(
            io::ErrorKind::Unsupported,
            "MFMount failed: current macOS version is unsupported by macFUSE FSKit",
        ),
        MFMOUNT_RESULT_HELPER_INSTALL_FAILED => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "MFMount failed: macFUSE helper tools could not be installed; reinstall macFUSE 5.5+",
        ),
        MFMOUNT_RESULT_EXT_NOT_FOUND => io::Error::new(
            io::ErrorKind::NotFound,
            "MFMount failed: macFUSE File System Extension not found; reinstall macFUSE 5.5+",
        ),
        MFMOUNT_RESULT_EXT_REQUIRES_APPROVAL => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "MFMount failed: macFUSE File System Extension requires approval in \
             System Settings -> General -> Login Items & Extensions -> File System Extensions",
        ),
        MFMOUNT_RESULT_CREATING_MP_FAILED => {
            io::Error::other("MFMount failed: could not create mount point directory")
        }
        _ => io::Error::new(
            io::Error::from_raw_os_error(errno).kind(),
            format!(
                "MFMount failed with code {code} ({})",
                io::Error::from_raw_os_error(errno)
            ),
        ),
    }
}

/// RAII guard cleaning up pre-spawned workers if `MFMount()` fails or times out before
/// [`MacOsSession`] is constructed.
struct WorkerPoolGuard {
    state: Arc<SessionState>,
    channel: Arc<MfChannel>,
    workers: Vec<JoinHandle<()>>,
    disarmed: bool,
}

impl WorkerPoolGuard {
    fn disarm(mut self) -> Vec<JoinHandle<()>> {
        self.disarmed = true;
        std::mem::take(&mut self.workers)
    }
}

impl Drop for WorkerPoolGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.state.mark_shutting_down();
            self.channel.shutdown();
            for w in self.workers.drain(..) {
                let _ = w.join();
            }
        }
    }
}

type FsidBytes = [u8; std::mem::size_of::<libc::fsid_t>()];

fn fsid_to_bytes(fsid: libc::fsid_t) -> FsidBytes {
    // SAFETY: `libc::fsid_t` is a POD C struct (`struct { int32_t val[2]; }`, no padding)
    // populated by `statfs`/`getfsstat`.
    unsafe { std::mem::transmute_copy(&fsid) }
}

fn statfs_fsid(path: &Path) -> Option<FsidBytes> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `libc::statfs` is a C POD struct where all-zero bytes are valid before `statfs(2)`.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is valid NUL-terminated and `st` is writable.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut st) };
    if rc == 0 {
        Some(fsid_to_bytes(st.f_fsid))
    } else {
        None
    }
}

fn fsid_is_mounted(target: FsidBytes) -> bool {
    // SAFETY: First `getfsstat(NULL, 0, MNT_NOWAIT)` queries active mount count.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return false;
    }
    let cap = (count as usize).saturating_add(8);
    // SAFETY: `libc::statfs` is a C POD struct where all-zero bytes are valid.
    let mut list: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; cap];
    let bufsize = (list.len() * std::mem::size_of::<libc::statfs>()) as libc::c_int;
    // SAFETY: `list` is allocated for `bufsize` bytes.
    let n = unsafe { libc::getfsstat(list.as_mut_ptr(), bufsize, libc::MNT_NOWAIT) };
    if n <= 0 {
        return false;
    }
    list[..(n as usize).min(list.len())]
        .iter()
        .any(|st| fsid_to_bytes(st.f_fsid) == target)
}

/// Shared macOS teardown state surviving `wait_or_shutdown`.
pub(crate) struct MacOsTeardown {
    mountpoint: PathBuf,
    fsid: Option<FsidBytes>,
    state: Arc<SessionState>,
    channel: Arc<MfChannel>,
}

impl MacOsTeardown {
    fn is_our_mount_live(&self) -> bool {
        match self.fsid {
            Some(id) => fsid_is_mounted(id),
            None => true,
        }
    }

    fn unmount_libc(&self, flags: libc::c_int) -> io::Result<()> {
        if !self.is_our_mount_live() {
            return Ok(());
        }
        let c_mp = CString::new(self.mountpoint.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mountpoint has NUL byte"))?;
        // SAFETY: `c_mp` is a valid NUL-terminated path.
        let rc = unsafe { libc::unmount(c_mp.as_ptr(), flags) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        // EINVAL / ENOENT means the mountpoint is no longer mounted.
        if matches!(err.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOENT)) {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub(crate) fn unmount_clean(&self) -> io::Result<()> {
        self.unmount_libc(0)?;
        self.state.mark_shutting_down();
        self.channel.shutdown();
        Ok(())
    }

    pub(crate) fn force_cleanup_on_drop(&self) {
        if self.is_our_mount_live() && self.unmount_libc(0).is_err() {
            let _ = self.unmount_libc(libc::MNT_FORCE);
        }
        self.state.mark_shutting_down();
        self.channel.shutdown();
    }
}

pub(crate) struct MacOsSession {
    teardown: Arc<MacOsTeardown>,
    workers: Vec<JoinHandle<()>>,
}

impl MacOsSession {
    pub(crate) fn spawn<H: FuseHandler>(
        handler: H,
        mountpoint: &Path,
        config: &SessionConfig,
    ) -> io::Result<(Self, PathBuf, Arc<MacOsTeardown>)> {
        let api = load_mfmount_api()?;
        let canonical_mp = resolve_mountpoint(mountpoint)?;
        let c_mp = CString::new(canonical_mp.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mountpoint has NUL byte"))?;
        let opts_str = format_macos_mount_options(&config.mount_options, config.acl);
        let c_opts = CString::new(opts_str)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mount options have NUL"))?;

        let channel = MfChannel::create(api)?;
        // SAFETY: `geteuid()` is always safe.
        let mount_uid = unsafe { libc::geteuid() };
        let state = Arc::new(SessionState::new(
            Dialect::Darwin,
            config.acl,
            mount_uid,
            DEFAULT_MAX_IO_BYTES,
        ));
        let handler = Arc::new(handler);
        let n_threads = config.n_threads.unwrap_or(4).max(1);

        let mut guard = WorkerPoolGuard {
            state: Arc::clone(&state),
            channel: Arc::clone(&channel),
            workers: Vec::with_capacity(n_threads),
            disarmed: false,
        };

        for idx in 0..n_threads {
            let w_state = Arc::clone(&state);
            let w_handler = Arc::clone(&handler);
            let w_channel = Arc::clone(&channel);
            let handle = thread::Builder::new()
                .name(format!("bottomless-fuse-{idx}"))
                .spawn(move || {
                    macos_worker_loop(w_state, w_handler, w_channel);
                })?;
            guard.workers.push(handle);
        }

        // Run blocking `MFMount()` on its own thread so `mount_volume()` enforces a bounded
        // deadline and workers can concurrently serve `FUSE_INIT` / `GETATTR` / `STATFS`.
        let mount_channel = Arc::clone(&channel);
        let (tx, rx) = mpsc::sync_channel::<(i32, i32)>(1);
        let mount_thread = thread::Builder::new()
            .name("bottomless-mfmount".into())
            .spawn(move || {
                // SAFETY: `mount_channel.raw` is retained by `mount_channel`, and `c_mp`/`c_opts`
                // are valid NUL-terminated C strings for the entire `MFMount` call.
                let code = unsafe {
                    (api.MFMount)(
                        mount_channel.raw.as_ptr(),
                        c_mp.as_ptr(),
                        c_opts.as_ptr(),
                        true,
                    )
                };
                let errno = if code == MFMOUNT_RESULT_SUCCESS {
                    0
                } else {
                    io::Error::last_os_error().raw_os_error().unwrap_or(0)
                };
                let _ = tx.send((code, errno));
            })?;

        match rx.recv_timeout(MFMOUNT_STARTUP_TIMEOUT) {
            Ok((MFMOUNT_RESULT_SUCCESS, _)) => {
                let _ = mount_thread.join();
            }
            Ok((code, errno)) => {
                drop(guard);
                let _ = mount_thread.join();
                if let Some(init_err) = state.take_init_error() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, init_err));
                }
                return Err(mfmount_result_error(code, errno));
            }
            Err(_) => {
                // Timed out waiting for MFMount helper — shut down channel so workers exit,
                // detach mount_thread if it remains stuck inside macFUSE XPC.
                drop(guard);
                if let Some(init_err) = state.take_init_error() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, init_err));
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "timed out after {}s waiting for macFUSE MFMount() to complete",
                        MFMOUNT_STARTUP_TIMEOUT.as_secs()
                    ),
                ));
            }
        }

        let fsid = statfs_fsid(&canonical_mp);
        let teardown = Arc::new(MacOsTeardown {
            mountpoint: canonical_mp.clone(),
            fsid,
            state,
            channel,
        });
        let workers = guard.disarm();
        Ok((
            Self {
                teardown: Arc::clone(&teardown),
                workers,
            },
            canonical_mp,
            teardown,
        ))
    }

    pub(crate) fn negotiated_flags(&self) -> u32 {
        self.teardown.state.negotiated_flags()
    }

    pub(crate) fn join(mut self) -> io::Result<()> {
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
        Ok(())
    }

    pub(crate) fn unmount_and_join(mut self) -> io::Result<()> {
        self.teardown.unmount_clean()?;
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
        Ok(())
    }

    pub(crate) fn drop_cleanup(mut self) {
        self.teardown.force_cleanup_on_drop();
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

fn macos_worker_loop<H: FuseHandler>(
    state: Arc<SessionState>,
    handler: Arc<H>,
    channel: Arc<MfChannel>,
) {
    let mut scratch = Vec::new();
    loop {
        let msg = match channel.copy_next_message() {
            Ok(m) => m,
            Err(err) => match err.raw_os_error() {
                Some(libc::EINTR) => {
                    if state.is_shutting_down() {
                        break;
                    }
                    continue;
                }
                Some(libc::EAGAIN) => continue,
                Some(libc::ENODEV) => break,
                _ => break,
            },
        };

        let sink = ReplySink::MacOsChannel(Arc::clone(&channel));
        match dispatch_macos_message(&state, &*handler, sink, msg, &mut scratch) {
            Ok(DispatchAction::Continue) => {}
            Ok(DispatchAction::InitFailed | DispatchAction::Destroy) | Err(_) => {
                state.mark_shutting_down();
                channel.shutdown();
                break;
            }
        }
    }
}

/// Dispatch one `OwnedMfMessage`, moving `+1` `OwnedMfMessage` directly into `MacOsReplyBuf`
/// for `FUSE_READ` (zero `MFRetain` calls!) by copying only the fixed 80-byte `FUSE_READ`
/// header+args onto the stack before ending all borrows of `msg`.
///
/// Returns `Err(_)` on unrecoverable transport framing failure (unreadable/empty body buffers
/// where `hdr.unique` cannot be extracted to send a FUSE reply), signalling the worker loop to
/// shut down the `MFChannel` rather than silently dropping the request and hanging the caller.
fn dispatch_macos_message<H: FuseHandler>(
    state: &SessionState,
    handler: &H,
    sink: ReplySink,
    msg: OwnedMfMessage,
    scratch: &mut Vec<u8>,
) -> io::Result<DispatchAction> {
    // Inspect body buffers once; if this is a FUSE_READ with FUSE_DARWIN_REPLY_BUF negotiated,
    // copy the 80-byte header+args onto the stack so `msg` can be moved into `MacOsReplyBuf`.
    let hdr_and_read: [u8; FUSE_IN_HEADER_SIZE + 40] = {
        let (b0, b1) = match msg.body_buffers() {
            Ok(bufs) => bufs,
            Err(err) => {
                // `hdr.unique` lives inside the body buffer and `MFMount.framework` provides no
                // per-message cancel/header API, so a FUSE reply cannot be constructed. Abort the
                // channel instead of silently dropping the message and hanging the kernel caller.
                eprintln!(
                    "bottomless-fuse: MFMessageGetBodyBuffers failed ({err}); \
                     closing macFUSE channel to avoid hanging kernel caller"
                );
                if !state.is_initialized() {
                    state.record_init_error(format!("MFMessageGetBodyBuffers failed: {err}"));
                }
                return Err(err);
            }
        };
        if b1.is_none()
            && b0.len() >= FUSE_IN_HEADER_SIZE + 40
            && peek_opcode(b0) == Some(Opcode::Read as u32)
            && state.darwin_reply_buf_negotiated()
        {
            let mut copy = [0u8; FUSE_IN_HEADER_SIZE + 40];
            copy.copy_from_slice(&b0[..FUSE_IN_HEADER_SIZE + 40]);
            copy
        } else {
            return Ok(dispatch_message(
                state, handler, sink, b0, b1, None, scratch,
            ));
        }
    };

    let rb = msg.into_reply_buf().ok().map(ReplyBufOwner::MacOs);
    Ok(dispatch_message(
        state,
        handler,
        sink,
        &hdr_and_read,
        None,
        rb,
        scratch,
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bottomless_core::clock::SystemClock;
    use bottomless_core::config::KeyStoreConfig;
    use bottomless_core::init::{InitOptions, init_volume};
    use bottomless_core::local_vfs::LocalVfs;
    use bottomless_core::remote::OpenDalRemoteStore;
    use bottomless_core::vfs::{CasePolicy, Vfs};

    use super::*;
    use crate::MountConfig;
    use crate::fs::BottomlessFs;
    use crate::reply::mock::MockSink;

    struct FakeMfState {
        next_msg_mode: AtomicUsize,
        body_buf_mode: AtomicUsize, // 0 = -1 (EINVAL), 1 = 0 (empty), 2 = count 1 with 0-len iovec
        releases: AtomicUsize,
        interrupts: AtomicUsize,
        closes: AtomicUsize,
    }

    static TEST_MUTEX: Mutex<()> = Mutex::new(());

    struct SyncIovec(libc::iovec);
    // SAFETY: `EMPTY_IOVEC` is immutable and never dereferenced (`iov_len == 0`).
    unsafe impl Sync for SyncIovec {}

    static EMPTY_IOVEC: SyncIovec = SyncIovec(libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    });

    static FAKE_STATE: FakeMfState = FakeMfState {
        next_msg_mode: AtomicUsize::new(0),
        body_buf_mode: AtomicUsize::new(0),
        releases: AtomicUsize::new(0),
        interrupts: AtomicUsize::new(0),
        closes: AtomicUsize::new(0),
    };

    unsafe extern "C" fn fake_release(_: MFTypeRef) {
        FAKE_STATE.releases.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn fake_get_body_buffers(
        _: MFMessageRef,
        bufs: *mut *const libc::iovec,
    ) -> libc::ssize_t {
        match FAKE_STATE.body_buf_mode.load(Ordering::SeqCst) {
            0 => {
                unsafe {
                    *libc::__error() = libc::EINVAL;
                }
                -1
            }
            1 => {
                unsafe {
                    *bufs = std::ptr::null();
                }
                0
            }
            _ => {
                unsafe {
                    *bufs = &raw const EMPTY_IOVEC.0;
                }
                1
            }
        }
    }

    unsafe extern "C" fn fake_get_reply_buffer(
        _: MFMessageRef,
        buf: *mut *mut c_void,
    ) -> libc::ssize_t {
        unsafe {
            *buf = std::ptr::null_mut();
        }
        0
    }

    unsafe extern "C" fn fake_channel_create() -> MFChannelRef {
        std::ptr::without_provenance_mut(0x1000)
    }

    unsafe extern "C" fn fake_channel_interrupt(_: MFChannelRef) -> bool {
        FAKE_STATE.interrupts.fetch_add(1, Ordering::SeqCst);
        true
    }

    unsafe extern "C" fn fake_channel_copy_next(_: MFChannelRef) -> MFMessageRef {
        if FAKE_STATE.next_msg_mode.swap(0, Ordering::SeqCst) == 1 {
            std::ptr::without_provenance_mut(0x2000)
        } else {
            unsafe {
                *libc::__error() = libc::ENODEV;
            }
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn fake_channel_send(
        _: MFChannelRef,
        _: *const libc::iovec,
        _: usize,
    ) -> libc::ssize_t {
        0
    }

    unsafe extern "C" fn fake_channel_close(_: MFChannelRef) -> bool {
        FAKE_STATE.closes.fetch_add(1, Ordering::SeqCst);
        true
    }

    unsafe extern "C" fn fake_mount(
        _: MFChannelRef,
        _: *const c_char,
        _: *const c_char,
        _: bool,
    ) -> i32 {
        MFMOUNT_RESULT_SUCCESS
    }

    static FAKE_API: MfMountApi = MfMountApi {
        MFRelease: fake_release,
        MFMessageGetBodyBuffers: fake_get_body_buffers,
        MFMessageGetReplyBuffer: fake_get_reply_buffer,
        MFChannelCreate: fake_channel_create,
        MFChannelInterrupt: fake_channel_interrupt,
        MFChannelCopyNextMessage: fake_channel_copy_next,
        MFChannelSendMessage: fake_channel_send,
        MFChannelClose: fake_channel_close,
        MFMount: fake_mount,
    };

    fn make_test_handler() -> (tempfile::TempDir, BottomlessFs) {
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
                    name: "macos-transport".into(),
                    remote_uri: "memory://".into(),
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
                None,
                clock.as_ref(),
            )
            .await
            .unwrap();
        });
        let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
        let fs = BottomlessFs::new(vfs, clock, MountConfig::new("macos-transport")).unwrap();
        (tmp, fs)
    }

    #[test]
    fn dispatch_and_worker_loop_abort_channel_on_body_buffers_failure() {
        let _guard = TEST_MUTEX.lock().unwrap();
        let (_tmp, fs) = make_test_handler();
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // 1. Negative return (EINVAL) from MFMessageGetBodyBuffers returns Err,
        //    records init_error while uninitialized, and releases the MFMessageRef.
        FAKE_STATE.releases.store(0, Ordering::SeqCst);
        FAKE_STATE.body_buf_mode.store(0, Ordering::SeqCst);
        let state = SessionState::new(Dialect::Darwin, SessionAcl::All, 501, DEFAULT_MAX_IO_BYTES);
        let msg = OwnedMfMessage {
            api: &FAKE_API,
            raw: NonNull::new(std::ptr::without_provenance_mut(0x2000)).unwrap(),
        };
        let err = dispatch_macos_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            msg,
            &mut scratch,
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(FAKE_STATE.releases.load(Ordering::SeqCst), 1);
        assert!(
            state
                .take_init_error()
                .is_some_and(|m| m.contains("MFMessageGetBodyBuffers")),
            "uninitialized body_buffers failure should record startup diagnostic"
        );

        // 2. Zero/null body buffers returns InvalidData -> Err (never stale errno).
        FAKE_STATE.body_buf_mode.store(1, Ordering::SeqCst);
        let msg_empty = OwnedMfMessage {
            api: &FAKE_API,
            raw: NonNull::new(std::ptr::without_provenance_mut(0x2000)).unwrap(),
        };
        assert_eq!(
            msg_empty.body_buffers().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let err_empty = dispatch_macos_message(
            &state,
            &fs,
            ReplySink::Mock(sink.clone()),
            msg_empty,
            &mut scratch,
        )
        .unwrap_err();
        assert_eq!(err_empty.kind(), io::ErrorKind::InvalidData);
        assert_eq!(FAKE_STATE.releases.load(Ordering::SeqCst), 2);

        // 3. Zero-length first iovec also returns InvalidData -> Err instead of silent drop.
        FAKE_STATE.body_buf_mode.store(2, Ordering::SeqCst);
        let msg_zero_iov = OwnedMfMessage {
            api: &FAKE_API,
            raw: NonNull::new(std::ptr::without_provenance_mut(0x2000)).unwrap(),
        };
        let err_zero_iov = dispatch_macos_message(
            &state,
            &fs,
            ReplySink::Mock(sink),
            msg_zero_iov,
            &mut scratch,
        )
        .unwrap_err();
        assert_eq!(err_zero_iov.kind(), io::ErrorKind::InvalidData);
        assert_eq!(FAKE_STATE.releases.load(Ordering::SeqCst), 3);

        // 4. Full worker loop tears down the MFChannel and exits cleanly instead of continuing.
        FAKE_STATE.releases.store(0, Ordering::SeqCst);
        FAKE_STATE.interrupts.store(0, Ordering::SeqCst);
        FAKE_STATE.closes.store(0, Ordering::SeqCst);
        FAKE_STATE.next_msg_mode.store(1, Ordering::SeqCst);
        let loop_state = Arc::new(SessionState::new(
            Dialect::Darwin,
            SessionAcl::All,
            501,
            DEFAULT_MAX_IO_BYTES,
        ));
        let channel = MfChannel::create(&FAKE_API).unwrap();
        macos_worker_loop(Arc::clone(&loop_state), Arc::new(fs), Arc::clone(&channel));
        assert!(loop_state.is_shutting_down());
        assert_eq!(FAKE_STATE.releases.load(Ordering::SeqCst), 1);
        assert!(FAKE_STATE.interrupts.load(Ordering::SeqCst) >= 1);
        assert_eq!(FAKE_STATE.closes.load(Ordering::SeqCst), 1);
        drop(channel);
        assert_eq!(FAKE_STATE.releases.load(Ordering::SeqCst), 2);
    }
}

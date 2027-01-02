//! macOS App Sandbox helpers (ADR-0011):
//! - One-shot, `0600`, peer-UID-verified Unix socket secret handoff (`BootstrapServer` / `BootstrapClient`)
//!   for `Keyfile`, `Env`, and S3/B2 shell credentials (cross-platform protocol & tests).
//! - macOS Data Protection Keychain [`KeyStore`] (`kSecUseDataProtectionKeychain = true`,
//!   `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecAttrAccessGroup`).
//! - Side-effect-free `SecCodeCopySelf` entitlement preflight (`has_fskit_cli_entitlements`).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::MAX_FSKIT_SOCKET_PATH_BYTES;
use crate::crypto::fill_os_random;

/// Default timeout for [`BootstrapServer::serve_once_default`].
pub const DEFAULT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum size of the nonce line sent by [`BootstrapClient`].
const MAX_NONCE_LINE_BYTES: usize = 256;

/// Maximum size of the JSON payload line sent by [`BootstrapServer`] (`1 MiB`).
const MAX_PAYLOAD_LINE_BYTES: usize = 1024 * 1024;

/// Errors returned by the bootstrap secret handoff server and client.
#[derive(Debug, Error)]
pub enum BootstrapError {
    #[error("bootstrap socket path exceeds Unix sun_path limit ({0} bytes > 103)")]
    PathTooLong(usize),
    #[error("bootstrap peer UID mismatch (expected {expected}, got {actual})")]
    PeerUidMismatch { expected: u32, actual: u32 },
    #[error("bootstrap nonce mismatch")]
    InvalidNonce,
    #[error("timed out waiting for bootstrap peer connection")]
    Timeout,
    #[error("bootstrap server cancelled before peer connected")]
    Cancelled,
    #[error("bootstrap payload exceeds size limit")]
    PayloadTooLarge,
    #[error("bootstrap JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("bootstrap i/o error: {0}")]
    Io(#[from] io::Error),
}

/// One-shot secret handoff payload transferred from the unsandboxed CLI to the sandboxed FSKit
/// `.appex` over a `0600`, peer-UID-verified App Group Unix socket (ADR-0011).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BootstrapSecretPayload {
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_creds_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_access_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_access_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_session_token: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_name: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_config_json: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<PathBuf>,
    #[zeroize(skip)]
    #[serde(default)]
    pub read_only: bool,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<PathBuf>,
}

impl fmt::Debug for BootstrapSecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn redact_opt(v: &Option<String>) -> &'static str {
            if v.is_some() {
                "Some(<redacted>)"
            } else {
                "None"
            }
        }
        f.debug_struct("BootstrapSecretPayload")
            .field(
                "nonce",
                &if self.nonce.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("master_key_hex", &redact_opt(&self.master_key_hex))
            .field("gdrive_creds_json", &redact_opt(&self.gdrive_creds_json))
            .field("s3_access_key_id", &redact_opt(&self.s3_access_key_id))
            .field(
                "s3_secret_access_key",
                &redact_opt(&self.s3_secret_access_key),
            )
            .field("s3_session_token", &redact_opt(&self.s3_session_token))
            .field("s3_region", &self.s3_region)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("volume_name", &self.volume_name)
            .field(
                "volume_config_json",
                &self
                    .volume_config_json
                    .as_ref()
                    .map(|s| format!("<{} bytes>", s.len())),
            )
            .field("mountpoint", &self.mountpoint)
            .field("read_only", &self.read_only)
            .field("config_path", &self.config_path)
            .finish()
    }
}

/// Single-use `0600` Unix domain socket server for mount-time secret handoff (ADR-0011).
///
/// Always unlinks both its socket file (`b-<id>.s`) and sibling nonce file (`b-<id>.n`) on [`Drop`].
pub struct BootstrapServer {
    listener: UnixListener,
    socket_path: PathBuf,
    nonce_path: PathBuf,
    bootstrap_id: String,
    nonce: Zeroizing<String>,
}

impl fmt::Debug for BootstrapServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapServer")
            .field("socket_path", &self.socket_path)
            .field("nonce_path", &self.nonce_path)
            .field("bootstrap_id", &self.bootstrap_id)
            .finish_non_exhaustive()
    }
}

impl Drop for BootstrapServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_file(&self.nonce_path);
    }
}

impl BootstrapServer {
    /// Bind a new single-use `0600` bootstrap socket at `<socket_dir>/b-<8-hex>.s` and write a
    /// fresh 128-bit random hex nonce to the sibling `0600` file `<socket_dir>/b-<8-hex>.n`
    /// (avoiding passing secrets via `argv`, ADR-0011).
    pub fn bind(socket_dir: &Path) -> Result<Self, BootstrapError> {
        if !socket_dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(socket_dir)?;
        }

        let mut id_bytes = [0u8; 4];
        fill_os_random(&mut id_bytes);
        let bootstrap_id = hex::encode(id_bytes);

        let mut nonce_bytes = [0u8; 16];
        fill_os_random(&mut nonce_bytes);
        let nonce = Zeroizing::new(hex::encode(nonce_bytes));
        nonce_bytes.zeroize();

        let socket_path = socket_dir.join(format!("b-{bootstrap_id}.s"));
        let nonce_path = socket_dir.join(format!("b-{bootstrap_id}.n"));
        let path_bytes = socket_path.as_os_str().as_bytes();
        if path_bytes.len() > MAX_FSKIT_SOCKET_PATH_BYTES {
            return Err(BootstrapError::PathTooLong(path_bytes.len()));
        }

        let listener = bind_unix_socket_0600(&socket_path)?;
        let write_nonce_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&nonce_path)
            .and_then(|mut f| {
                f.write_all(nonce.as_bytes())?;
                f.flush()
            });
        if let Err(err) = write_nonce_res {
            let _ = fs::remove_file(&socket_path);
            let _ = fs::remove_file(&nonce_path);
            return Err(BootstrapError::Io(err));
        }

        Ok(Self {
            listener,
            socket_path,
            nonce_path,
            bootstrap_id,
            nonce,
        })
    }

    /// Full filesystem path to the bound bootstrap Unix socket (`b-<id>.s`).
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Full filesystem path to the `0600` sibling nonce file (`b-<id>.n`).
    pub fn nonce_path(&self) -> &Path {
        &self.nonce_path
    }

    /// Short 8-hex identifier (`<id>` in `b-<id>.s` / `b-<id>.n`) passed to the `.appex`.
    pub fn bootstrap_id(&self) -> &str {
        &self.bootstrap_id
    }

    /// 128-bit random hex nonce the peer must present to receive the payload.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Wait up to [`DEFAULT_BOOTSTRAP_TIMEOUT`] for a single peer connection and deliver `payload`.
    pub fn serve_once_default(self, payload: BootstrapSecretPayload) -> Result<(), BootstrapError> {
        self.serve_once(payload, DEFAULT_BOOTSTRAP_TIMEOUT)
    }

    /// Wait up to `timeout` for a single peer connection, verify peer UID == `geteuid()` and
    /// matching nonce, write `payload` once, flush, close, and unlink the socket and nonce file
    /// on drop.
    pub fn serve_once(
        self,
        payload: BootstrapSecretPayload,
        timeout: Duration,
    ) -> Result<(), BootstrapError> {
        self.serve_once_inner(payload, timeout, None)
    }

    /// Same as [`Self::serve_once`], polling `cancel` every 20 ms so a failed mount can abort
    /// the wait immediately without hanging for the full timeout.
    pub fn serve_once_cancellable(
        self,
        payload: BootstrapSecretPayload,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<(), BootstrapError> {
        self.serve_once_inner(payload, timeout, Some(cancel))
    }

    fn serve_once_inner(
        self,
        mut payload: BootstrapSecretPayload,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), BootstrapError> {
        let deadline = Instant::now() + timeout;
        wait_fd_readable(self.listener.as_raw_fd(), deadline, cancel)?;

        let (mut stream, _) = self.listener.accept()?;
        verify_peer_uid(&stream)?;

        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::from_millis(100));
        stream.set_read_timeout(Some(remaining))?;
        stream.set_write_timeout(Some(remaining))?;

        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = Zeroizing::new(String::new());
        read_bounded_line(&mut reader, &mut line, MAX_NONCE_LINE_BYTES)?;
        let presented = line.trim_end_matches(['\r', '\n']);

        if !constant_time_eq(presented.as_bytes(), self.nonce.as_bytes()) {
            return Err(BootstrapError::InvalidNonce);
        }

        if payload.nonce.is_empty() {
            payload.nonce = self.nonce.as_str().to_owned();
        }
        let mut encoded = Zeroizing::new(serde_json::to_string(&payload)?);
        encoded.push('\n');
        stream.write_all(encoded.as_bytes())?;
        stream.flush()?;
        let _ = stream.shutdown(std::net::Shutdown::Both);
        Ok(())
    }
}

/// Client side of the one-shot bootstrap secret handoff protocol (ADR-0011).
pub struct BootstrapClient;

impl BootstrapClient {
    /// Read and immediately unlink `<socket_dir>/b-<bootstrap_id>.n`, then exchange over
    /// `<socket_dir>/b-<bootstrap_id>.s` (ADR-0011).
    pub fn exchange_by_id(
        socket_dir: &Path,
        bootstrap_id: &str,
    ) -> Result<BootstrapSecretPayload, BootstrapError> {
        let socket_path = socket_dir.join(format!("b-{bootstrap_id}.s"));
        Self::exchange_with_nonce_file(&socket_path)
    }

    /// Read and immediately unlink the sibling `.n` nonce file next to `socket_path`
    /// (`b-<id>.s` -> `b-<id>.n`), then perform [`Self::exchange`].
    pub fn exchange_with_nonce_file(
        socket_path: &Path,
    ) -> Result<BootstrapSecretPayload, BootstrapError> {
        let nonce_path = socket_path.with_extension("n");
        let read_res = fs::read_to_string(&nonce_path);
        let _ = fs::remove_file(&nonce_path);
        let raw_nonce = Zeroizing::new(read_res?);
        let trimmed = raw_nonce.trim();
        if trimmed.is_empty() {
            return Err(BootstrapError::InvalidNonce);
        }
        Self::exchange(socket_path, trimmed)
    }

    /// Connect to `socket_path`, verify peer UID == `geteuid()`, send `nonce`, and receive the
    /// [`BootstrapSecretPayload`].
    pub fn exchange(
        socket_path: &Path,
        nonce: &str,
    ) -> Result<BootstrapSecretPayload, BootstrapError> {
        Self::exchange_with_timeout(socket_path, nonce, DEFAULT_BOOTSTRAP_TIMEOUT)
    }

    /// Same as [`Self::exchange`] with an explicit socket I/O timeout.
    pub fn exchange_with_timeout(
        socket_path: &Path,
        nonce: &str,
        timeout: Duration,
    ) -> Result<BootstrapSecretPayload, BootstrapError> {
        let mut stream = UnixStream::connect(socket_path)?;
        verify_peer_uid(&stream)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let mut req = Zeroizing::new(String::with_capacity(nonce.len() + 1));
        req.push_str(nonce);
        req.push('\n');
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut resp = Zeroizing::new(String::new());
        read_bounded_line(&mut reader, &mut resp, MAX_PAYLOAD_LINE_BYTES)?;
        if resp.is_empty() {
            return Err(BootstrapError::InvalidNonce);
        }
        let payload: BootstrapSecretPayload = serde_json::from_str(resp.trim())?;
        if !payload.nonce.is_empty()
            && !constant_time_eq(payload.nonce.as_bytes(), nonce.as_bytes())
        {
            return Err(BootstrapError::InvalidNonce);
        }
        Ok(payload)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> Result<(), BootstrapError> {
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_line(out)?;
    if n > max_bytes {
        return Err(BootstrapError::PayloadTooLarge);
    }
    Ok(())
}

fn wait_fd_readable(
    fd: i32,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> Result<(), BootstrapError> {
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(BootstrapError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(BootstrapError::Timeout);
        }
        let remaining_ms = deadline
            .duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as i32;
        let poll_ms = if cancel.is_some() {
            remaining_ms.clamp(1, 20)
        } else {
            remaining_ms.max(1)
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element `pollfd` for an open socket fd.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, poll_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            if cancel.is_some() {
                continue;
            }
            return Err(BootstrapError::Timeout);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(BootstrapError::Io(err));
    }
}

fn bind_unix_socket_0600(socket_path: &Path) -> Result<UnixListener, BootstrapError> {
    let path_bytes = socket_path.as_os_str().as_bytes();
    if path_bytes.len() > MAX_FSKIT_SOCKET_PATH_BYTES || path_bytes.contains(&0) {
        return Err(BootstrapError::PathTooLong(path_bytes.len()));
    }

    // SAFETY: Creating an AF_UNIX SOCK_STREAM socket is always safe.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(BootstrapError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw_fd` is a freshly created valid file descriptor owned exclusively here.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: `owned_fd` is a valid open socket file descriptor.
    if unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(BootstrapError::Io(io::Error::last_os_error()));
    }

    // SAFETY: Zeroed `sockaddr_un` is valid on all Unix platforms.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
        *dst = src as libc::c_char;
    }

    let addr_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: `owned_fd` is valid and `addr` is properly initialized with NUL-terminated path.
    let bind_rc = unsafe {
        libc::bind(
            owned_fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if bind_rc != 0 {
        return Err(BootstrapError::Io(io::Error::last_os_error()));
    }

    if let Err(err) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(socket_path);
        return Err(BootstrapError::Io(err));
    }

    // SAFETY: `owned_fd` is bound; listen with backlog 1 for single-use handoff.
    if unsafe { libc::listen(owned_fd.as_raw_fd(), 1) } != 0 {
        let err = io::Error::last_os_error();
        let _ = fs::remove_file(socket_path);
        return Err(BootstrapError::Io(err));
    }

    Ok(UnixListener::from(owned_fd))
}

fn verify_peer_uid(stream: &UnixStream) -> Result<(), BootstrapError> {
    // SAFETY: `geteuid()` is always safe on Unix.
    let expected = unsafe { libc::geteuid() };
    let actual = peer_euid(stream)?;
    if actual != expected {
        return Err(BootstrapError::PeerUidMismatch { expected, actual });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn peer_euid(stream: &UnixStream) -> Result<u32, BootstrapError> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `stream.as_raw_fd()` is a valid connected AF_UNIX socket.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut euid, &raw mut egid) };
    if rc != 0 {
        return Err(BootstrapError::Io(io::Error::last_os_error()));
    }
    Ok(euid)
}

#[cfg(target_os = "linux")]
fn peer_euid(stream: &UnixStream) -> Result<u32, BootstrapError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream.as_raw_fd()` is a valid connected AF_UNIX socket.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(BootstrapError::Io(io::Error::last_os_error()));
    }
    Ok(cred.uid)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn peer_euid(_stream: &UnixStream) -> Result<u32, BootstrapError> {
    Err(BootstrapError::Io(io::Error::new(
        io::ErrorKind::Unsupported,
        "peer UID verification for Unix domain sockets is unsupported on this platform",
    )))
}

/// Result of side-effect-free macOS FSKit CLI entitlement preflight (`SecCodeCopySelf`, ADR-0011).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntitlementPreflight {
    /// Binary is signed with both `com.apple.security.application-groups` and
    /// `keychain-access-groups` entitlements.
    Ready {
        app_group_id: String,
        keychain_group: String,
    },
    /// Binary lacks required FSKit App Group / Data Protection Keychain entitlements
    /// (e.g., unsigned `cargo` dev build; callers should stay on `--backend fuse`).
    MissingEntitlements(String),
    /// Non-macOS platform where FSKit entitlements do not apply.
    UnsupportedPlatform,
}

/// Inspect the current process's code-signing entitlements for FSKit App Group and Data Protection
/// Keychain access WITHOUT touching `~/Library/Group Containers/` or Keychain (avoiding TCC
/// prompts and `-34018` errors on unsigned builds, ADR-0011).
#[cfg(not(target_os = "macos"))]
pub fn has_fskit_cli_entitlements(_expected_app_group_id: Option<&str>) -> EntitlementPreflight {
    EntitlementPreflight::UnsupportedPlatform
}

#[cfg(target_os = "macos")]
mod macos_native {
    use std::ffi::{CStr, CString, c_void};
    use std::ptr;
    use std::sync::OnceLock;

    use zeroize::Zeroize;

    use super::EntitlementPreflight;
    use crate::crypto::{MasterKey, VolumeId};
    use crate::keystore::{KEYCHAIN_SERVICE_NAME, KeyStore, KeyStoreError};

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFArrayRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type SecCodeRef = *const c_void;
    type OSStatus = i32;
    type CFIndex = isize;
    type CFStringEncoding = u32;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;
    const K_SEC_CS_SIGNING_INFORMATION: u32 = 2;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        static kCFBooleanTrue: CFBooleanRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFArrayGetTypeID() -> usize;
        fn CFDictionaryGetTypeID() -> usize;

        fn CFStringCreateWithCString(
            alloc: CFAllocatorRef,
            c_str: *const libc::c_char,
            encoding: CFStringEncoding,
        ) -> CFStringRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut libc::c_char,
            buffer_size: CFIndex,
            encoding: CFStringEncoding,
        ) -> u8;
        fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(
            length: CFIndex,
            encoding: CFStringEncoding,
        ) -> CFIndex;

        fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;

        fn CFDictionaryCreateMutable(
            allocator: CFAllocatorRef,
            capacity: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFMutableDictionaryRef;
        fn CFDictionarySetValue(the_dict: CFMutableDictionaryRef, key: CFTypeRef, value: CFTypeRef);
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;

        fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> CFTypeRef;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        static kSecAttrAccessGroup: CFStringRef;
        static kSecAttrAccessible: CFStringRef;
        static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
        static kSecUseDataProtectionKeychain: CFStringRef;
        static kSecValueData: CFStringRef;
        static kSecReturnData: CFStringRef;
        static kSecMatchLimit: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;
        static kSecCodeInfoEntitlementsDict: CFStringRef;

        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemUpdate(query: CFDictionaryRef, attributes_to_update: CFDictionaryRef)
        -> OSStatus;
        fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;

        fn SecCodeCopySelf(flags: u32, self_code: *mut SecCodeRef) -> OSStatus;
        fn SecCodeCopySigningInformation(
            code: SecCodeRef,
            flags: u32,
            information: *mut CFDictionaryRef,
        ) -> OSStatus;
    }

    /// RAII guard for owned CoreFoundation objects (`CFRelease` on drop).
    struct CfOwned(CFTypeRef);

    impl CfOwned {
        fn new(ptr: CFTypeRef) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        fn as_ptr(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid owned CFTypeRef.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string(s: &str) -> Result<CfOwned, KeyStoreError> {
        let cstr = CString::new(s)
            .map_err(|_| KeyStoreError::Keychain("string contains interior NUL".into()))?;
        // SAFETY: `cstr` is a valid NUL-terminated UTF-8 string.
        let raw = unsafe {
            CFStringCreateWithCString(
                kCFAllocatorDefault,
                cstr.as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        CfOwned::new(raw).ok_or_else(|| KeyStoreError::Keychain("CFStringCreate failed".into()))
    }

    fn cf_string_to_rust(cf_str: CFStringRef) -> Option<String> {
        if cf_str.is_null() {
            return None;
        }
        // SAFETY: Validated non-null CFTypeRef; checking type ID before CFString calls.
        unsafe {
            if CFGetTypeID(cf_str) != CFStringGetTypeID() {
                return None;
            }
            let len = CFStringGetLength(cf_str);
            let max_size = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
            let mut buf = vec![0u8; max_size as usize];
            if CFStringGetCString(
                cf_str,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                max_size,
                K_CF_STRING_ENCODING_UTF8,
            ) == 0
            {
                return None;
            }
            let cstr = CStr::from_ptr(buf.as_ptr().cast::<libc::c_char>());
            cstr.to_str().ok().map(str::to_owned)
        }
    }

    fn cf_array_of_strings(arr: CFArrayRef) -> Vec<String> {
        if arr.is_null() {
            return Vec::new();
        }
        // SAFETY: Checking CFArray type ID before iterating.
        unsafe {
            if CFGetTypeID(arr) != CFArrayGetTypeID() {
                return Vec::new();
            }
            let count = CFArrayGetCount(arr);
            let mut out = Vec::with_capacity(count.max(0) as usize);
            for i in 0..count {
                let elem = CFArrayGetValueAtIndex(arr, i);
                if let Some(s) = cf_string_to_rust(elem) {
                    out.push(s);
                }
            }
            out
        }
    }

    fn create_mutable_dict() -> Result<CfOwned, KeyStoreError> {
        // SAFETY: Standard CoreFoundation mutable dictionary creation.
        let dict = unsafe {
            CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                0,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        };
        CfOwned::new(dict.cast_const())
            .ok_or_else(|| KeyStoreError::Keychain("CFDictionaryCreateMutable failed".into()))
    }

    fn dict_set(dict: &CfOwned, key: CFTypeRef, value: CFTypeRef) {
        // SAFETY: `dict` is a mutable CFDictionary created by `create_mutable_dict`.
        unsafe {
            CFDictionarySetValue(dict.as_ptr().cast_mut(), key, value);
        }
    }

    /// macOS Data Protection Keychain adapter (`kSecUseDataProtectionKeychain = true`,
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecAttrAccessGroup`, ADR-0011).
    #[derive(Debug, Clone)]
    pub struct DataProtectionKeyStore {
        service: String,
        access_group: String,
    }

    impl DataProtectionKeyStore {
        /// Construct a Data Protection Keychain store scoped to `access_group`
        /// (e.g., `<TeamID>.bottomless`).
        pub fn new(access_group: impl Into<String>) -> Self {
            Self {
                service: KEYCHAIN_SERVICE_NAME.to_owned(),
                access_group: access_group.into(),
            }
        }

        pub fn access_group(&self) -> &str {
            &self.access_group
        }

        fn base_query(&self, account: &str) -> Result<CfOwned, KeyStoreError> {
            let dict = create_mutable_dict()?;
            let service_cf = cf_string(&self.service)?;
            let account_cf = cf_string(account)?;
            let group_cf = cf_string(&self.access_group)?;
            // SAFETY: Extern Security.framework constants are valid CFTypeRef pointers.
            unsafe {
                dict_set(&dict, kSecClass, kSecClassGenericPassword);
                dict_set(&dict, kSecAttrService, service_cf.as_ptr());
                dict_set(&dict, kSecAttrAccount, account_cf.as_ptr());
                dict_set(&dict, kSecAttrAccessGroup, group_cf.as_ptr());
                dict_set(&dict, kSecUseDataProtectionKeychain, kCFBooleanTrue);
            }
            Ok(dict)
        }

        fn set_bytes(&self, account: &str, bytes: &[u8]) -> Result<(), KeyStoreError> {
            let query = self.base_query(account)?;
            // SAFETY: `bytes` slice is valid for `bytes.len()`.
            let data_raw = unsafe {
                CFDataCreate(kCFAllocatorDefault, bytes.as_ptr(), bytes.len() as CFIndex)
            };
            let data_cf = CfOwned::new(data_raw)
                .ok_or_else(|| KeyStoreError::Keychain("CFDataCreate failed".into()))?;

            // SAFETY: Extern Security.framework constants are valid CFTypeRef pointers.
            unsafe {
                dict_set(
                    &query,
                    kSecAttrAccessible,
                    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                );
                dict_set(&query, kSecValueData, data_cf.as_ptr());
            }

            // SAFETY: `query` is a valid CFDictionary.
            let status = unsafe { SecItemAdd(query.as_ptr(), ptr::null_mut()) };
            if status == ERR_SEC_SUCCESS {
                return Ok(());
            }
            if status == ERR_SEC_DUPLICATE_ITEM {
                let update_query = self.base_query(account)?;
                let attrs = create_mutable_dict()?;
                // SAFETY: Valid dictionary + Security constants.
                unsafe {
                    dict_set(&attrs, kSecValueData, data_cf.as_ptr());
                    dict_set(
                        &attrs,
                        kSecAttrAccessible,
                        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                    );
                }
                // SAFETY: Both dictionaries are valid.
                let upd_status = unsafe { SecItemUpdate(update_query.as_ptr(), attrs.as_ptr()) };
                if upd_status == ERR_SEC_SUCCESS {
                    return Ok(());
                }
                return Err(KeyStoreError::Keychain(format!(
                    "SecItemUpdate failed with OSStatus {upd_status}"
                )));
            }
            Err(KeyStoreError::Keychain(format!(
                "SecItemAdd failed with OSStatus {status}"
            )))
        }

        fn get_bytes(&self, account: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
            let query = self.base_query(account)?;
            // SAFETY: Valid Security/CF constants.
            unsafe {
                dict_set(&query, kSecReturnData, kCFBooleanTrue);
                dict_set(&query, kSecMatchLimit, kSecMatchLimitOne);
            }
            let mut result: CFTypeRef = ptr::null();
            // SAFETY: `query` is a valid CFDictionary and `result` is writable.
            let status = unsafe { SecItemCopyMatching(query.as_ptr(), &raw mut result) };
            if status == ERR_SEC_ITEM_NOT_FOUND {
                return Ok(None);
            }
            if status != ERR_SEC_SUCCESS {
                return Err(KeyStoreError::Keychain(format!(
                    "SecItemCopyMatching failed with OSStatus {status}"
                )));
            }
            let Some(owned) = CfOwned::new(result) else {
                return Ok(None);
            };
            // SAFETY: Verify CFData type ID before accessing bytes.
            unsafe {
                if CFGetTypeID(owned.as_ptr()) != CFDataGetTypeID() {
                    return Err(KeyStoreError::Keychain(
                        "SecItemCopyMatching returned non-CFData result".into(),
                    ));
                }
                let len = CFDataGetLength(owned.as_ptr()).max(0) as usize;
                let ptr = CFDataGetBytePtr(owned.as_ptr());
                if ptr.is_null() || len == 0 {
                    return Ok(Some(Vec::new()));
                }
                Ok(Some(std::slice::from_raw_parts(ptr, len).to_vec()))
            }
        }

        fn delete_account(&self, account: &str) -> Result<(), KeyStoreError> {
            let query = self.base_query(account)?;
            // SAFETY: `query` is a valid CFDictionary.
            let status = unsafe { SecItemDelete(query.as_ptr()) };
            if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
                Ok(())
            } else {
                Err(KeyStoreError::Keychain(format!(
                    "SecItemDelete failed with OSStatus {status}"
                )))
            }
        }
    }

    impl KeyStore for DataProtectionKeyStore {
        fn store_master_key(
            &self,
            volume_id: &VolumeId,
            key: &MasterKey,
        ) -> Result<(), KeyStoreError> {
            let mut recovery = key.to_recovery_key();
            let res = self.set_bytes(&volume_id.to_string(), recovery.as_bytes());
            recovery.zeroize();
            res
        }

        fn load_master_key(&self, volume_id: &VolumeId) -> Result<MasterKey, KeyStoreError> {
            let Some(mut bytes) = self.get_bytes(&volume_id.to_string())? else {
                return Err(KeyStoreError::NotFound(*volume_id));
            };
            let res = std::str::from_utf8(&bytes)
                .map_err(|_| KeyStoreError::Keychain("keychain item is not valid UTF-8".into()))
                .and_then(|s| MasterKey::from_recovery_key(s).map_err(KeyStoreError::from));
            bytes.zeroize();
            res
        }

        fn delete_master_key(&self, volume_id: &VolumeId) -> Result<(), KeyStoreError> {
            self.delete_account(&volume_id.to_string())
        }

        fn store_secret(&self, account: &str, secret: &str) -> Result<(), KeyStoreError> {
            self.set_bytes(account, secret.as_bytes())
        }

        fn load_secret(&self, account: &str) -> Result<String, KeyStoreError> {
            let Some(mut bytes) = self.get_bytes(account)? else {
                return Err(KeyStoreError::SecretNotFound(account.to_owned()));
            };
            let res = String::from_utf8(bytes.clone())
                .map_err(|_| KeyStoreError::Keychain("keychain secret is not valid UTF-8".into()));
            bytes.zeroize();
            res
        }

        fn delete_secret(&self, account: &str) -> Result<(), KeyStoreError> {
            self.delete_account(account)
        }
    }

    #[derive(Debug)]
    enum RawEntitlementProbe {
        Missing(String),
        Present {
            app_groups: Vec<String>,
            keychain_groups: Vec<String>,
        },
    }

    static RAW_ENTITLEMENT_PROBE: OnceLock<RawEntitlementProbe> = OnceLock::new();

    fn raw_entitlement_probe() -> &'static RawEntitlementProbe {
        RAW_ENTITLEMENT_PROBE.get_or_init(probe_code_signature_entitlements)
    }

    fn probe_code_signature_entitlements() -> RawEntitlementProbe {
        let mut code_raw: SecCodeRef = ptr::null();
        // SAFETY: `SecCodeCopySelf` writes an owned SecCodeRef for the current process.
        let status = unsafe { SecCodeCopySelf(0, &raw mut code_raw) };
        if status != ERR_SEC_SUCCESS {
            return RawEntitlementProbe::Missing(format!(
                "SecCodeCopySelf failed with OSStatus {status}"
            ));
        }
        let Some(code) = CfOwned::new(code_raw) else {
            return RawEntitlementProbe::Missing("SecCodeCopySelf returned null".into());
        };

        let mut info_raw: CFDictionaryRef = ptr::null();
        // SAFETY: `code` is a valid SecCodeRef.
        let info_status = unsafe {
            SecCodeCopySigningInformation(
                code.as_ptr(),
                K_SEC_CS_SIGNING_INFORMATION,
                &raw mut info_raw,
            )
        };
        if info_status != ERR_SEC_SUCCESS {
            return RawEntitlementProbe::Missing(format!(
                "SecCodeCopySigningInformation failed with OSStatus {info_status}"
            ));
        }
        let Some(info) = CfOwned::new(info_raw) else {
            return RawEntitlementProbe::Missing(
                "SecCodeCopySigningInformation returned null".into(),
            );
        };

        // SAFETY: `info` is a valid CFDictionaryRef.
        let entitlements_raw =
            unsafe { CFDictionaryGetValue(info.as_ptr(), kSecCodeInfoEntitlementsDict) };
        if entitlements_raw.is_null() {
            return RawEntitlementProbe::Missing(
                "binary has no code-signing entitlements dictionary".into(),
            );
        }
        // SAFETY: Verify entitlements object is a CFDictionary.
        if unsafe { CFGetTypeID(entitlements_raw) != CFDictionaryGetTypeID() } {
            return RawEntitlementProbe::Missing(
                "kSecCodeInfoEntitlementsDict is not a dictionary".into(),
            );
        }

        let Ok(app_groups_key) = cf_string("com.apple.security.application-groups") else {
            return RawEntitlementProbe::Missing("CFString allocation failed".into());
        };
        let Ok(keychain_groups_key) = cf_string("keychain-access-groups") else {
            return RawEntitlementProbe::Missing("CFString allocation failed".into());
        };

        // SAFETY: `entitlements_raw` is verified to be a CFDictionary.
        let app_groups = cf_array_of_strings(unsafe {
            CFDictionaryGetValue(entitlements_raw, app_groups_key.as_ptr())
        });
        let keychain_groups = cf_array_of_strings(unsafe {
            CFDictionaryGetValue(entitlements_raw, keychain_groups_key.as_ptr())
        });
        RawEntitlementProbe::Present {
            app_groups,
            keychain_groups,
        }
    }

    /// Side-effect-free macOS entitlement preflight via `SecCodeCopySelf` +
    /// `SecCodeCopySigningInformation` (ADR-0011). The code-signing probe is cached per process
    /// in a `OnceLock`; each call only re-applies the `expected_app_group_id` selection.
    pub fn has_fskit_cli_entitlements(expected_app_group_id: Option<&str>) -> EntitlementPreflight {
        let (app_groups, keychain_groups) = match raw_entitlement_probe() {
            RawEntitlementProbe::Present {
                app_groups,
                keychain_groups,
            } => (app_groups, keychain_groups),
            RawEntitlementProbe::Missing(reason) => {
                return EntitlementPreflight::MissingEntitlements(reason.clone());
            }
        };

        let selected_app_group = if let Some(expected) = expected_app_group_id {
            app_groups.iter().find(|g| g.as_str() == expected).cloned()
        } else {
            app_groups.first().cloned()
        };
        let Some(app_group_id) = selected_app_group else {
            return EntitlementPreflight::MissingEntitlements(
                "missing com.apple.security.application-groups entitlement".into(),
            );
        };

        let selected_kc_group = if let Some(expected) = expected_app_group_id {
            keychain_groups
                .iter()
                .find(|g| g.as_str() == expected)
                .or_else(|| keychain_groups.first())
                .cloned()
        } else {
            keychain_groups.first().cloned()
        };
        let Some(keychain_group) = selected_kc_group else {
            return EntitlementPreflight::MissingEntitlements(
                "missing keychain-access-groups entitlement".into(),
            );
        };

        EntitlementPreflight::Ready {
            app_group_id,
            keychain_group,
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_native::{DataProtectionKeyStore, has_fskit_cli_entitlements};

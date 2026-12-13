//! OS-specific FUSE transport implementations (`Linux /dev/fuse` and `macOS MFMount.framework`).

use std::io;
use std::path::{Path, PathBuf};

use crate::MountError;
use crate::dispatch::FuseHandler;
use crate::types::SessionConfig;

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "macos")]
pub(crate) mod macos;

/// Resolve a mountpoint to an absolute canonical path, falling back to canonicalizing the
/// parent directory when the leaf directory does not yet exist (macFUSE can create it).
pub(crate) fn resolve_mountpoint(mountpoint: &Path) -> io::Result<PathBuf> {
    match std::fs::canonicalize(mountpoint) {
        Ok(p) => Ok(p),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let parent = mountpoint
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let name = mountpoint.file_name().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid mountpoint '{}'", mountpoint.display()),
                )
            })?;
            Ok(std::fs::canonicalize(parent)?.join(name))
        }
        Err(err) => Err(err),
    }
}

/// Escape `,` and `\` in a single FUSE mount option value (`libfuse` / `MFMount` convention).
pub(crate) fn escape_mount_option_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        if ch == ',' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Pack up to 4 byte slices into a stack `[libc::iovec; 4]` array for `writev` / `MFChannelSendMessage`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn pack_iovecs(iovs: &[&[u8]]) -> ([libc::iovec; 4], usize) {
    debug_assert!(!iovs.is_empty() && iovs.len() <= 4);
    let mut c_iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 4];
    let count = iovs.len().min(4);
    for (dst, src) in c_iovs.iter_mut().zip(iovs.iter()).take(count) {
        dst.iov_base = src.as_ptr() as *mut std::ffi::c_void;
        dst.iov_len = src.len();
    }
    (c_iovs, count)
}

/// Query the host OS virtual memory page size in bytes (quarantined in `transport`).
pub(crate) fn host_page_size() -> u32 {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions and is thread-safe.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as u32 } else { 4096 }
}

/// Active background FUSE session handle owned by [`crate::MountedVolume`].
pub(crate) struct BackgroundSession {
    #[cfg(target_os = "macos")]
    inner: macos::MacOsSession,
    #[cfg(target_os = "linux")]
    inner: linux::LinuxSession,
}

/// Shared teardown handle that survives moving the joiner into `wait_or_shutdown`.
#[derive(Clone)]
pub(crate) struct TeardownHandle {
    #[cfg(target_os = "macos")]
    inner: std::sync::Arc<macos::MacOsTeardown>,
    #[cfg(target_os = "linux")]
    inner: std::sync::Arc<linux::LinuxTeardown>,
}

impl TeardownHandle {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn force_cleanup_on_drop(&self) {
        self.inner.force_cleanup_on_drop();
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    pub(crate) fn force_cleanup_on_drop(&self) {}
}

impl BackgroundSession {
    pub(crate) fn spawn<H: FuseHandler>(
        handler: H,
        mountpoint: &Path,
        config: &SessionConfig,
    ) -> Result<(Self, PathBuf, TeardownHandle), MountError> {
        #[cfg(target_os = "macos")]
        {
            let (inner, canonical_mp, teardown) =
                macos::MacOsSession::spawn(handler, mountpoint, config).map_err(|source| {
                    MountError::Mount {
                        mountpoint: mountpoint.display().to_string(),
                        source,
                    }
                })?;
            Ok((
                Self { inner },
                canonical_mp,
                TeardownHandle { inner: teardown },
            ))
        }
        #[cfg(target_os = "linux")]
        {
            let (inner, canonical_mp, teardown) =
                linux::LinuxSession::spawn(handler, mountpoint, config).map_err(|source| {
                    MountError::Mount {
                        mountpoint: mountpoint.display().to_string(),
                        source,
                    }
                })?;
            Ok((
                Self { inner },
                canonical_mp,
                TeardownHandle { inner: teardown },
            ))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (handler, config);
            Err(MountError::Mount {
                mountpoint: mountpoint.display().to_string(),
                source: io::Error::new(
                    io::ErrorKind::Unsupported,
                    "FUSE mounts are only supported on Linux and macOS",
                ),
            })
        }
    }

    /// Block until all session worker threads exit naturally (e.g., after external unmount).
    pub(crate) fn join(self) -> io::Result<()> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.join()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Ok(())
        }
    }

    /// Unmount cleanly and join worker threads (used by explicit `MountedVolume::unmount`).
    pub(crate) fn unmount_and_join(self) -> io::Result<()> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.unmount_and_join()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Ok(())
        }
    }

    /// Force-safe cleanup used by `MountedVolume::drop` (never deadlocks on `EBUSY`).
    pub(crate) fn drop_cleanup(self) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.drop_cleanup();
        }
    }

    /// Negotiated `FUSE_INIT` capability flags (for diagnostics and live E2E verification).
    pub(crate) fn negotiated_flags(&self) -> u32 {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.inner.negotiated_flags()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_option_value_escaping_escapes_commas_and_backslashes() {
        assert_eq!(escape_mount_option_value("simple"), "simple");
        assert_eq!(
            escape_mount_option_value(r"vol,with\chars"),
            r"vol\,with\\chars"
        );
    }

    #[test]
    fn resolve_mountpoint_handles_nonexistent_leaf() {
        let tmp = tempfile::tempdir().unwrap();
        let leaf = tmp.path().join("not-yet-created");
        let resolved = resolve_mountpoint(&leaf).unwrap();
        assert_eq!(
            resolved,
            std::fs::canonicalize(tmp.path())
                .unwrap()
                .join("not-yet-created")
        );
    }
}

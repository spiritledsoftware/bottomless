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

/// Spawn `n_threads` worker threads using `spawn_one`, invoking `on_failure(has_workers)` and
/// joining already-spawned workers (when `on_failure` returns `true`) if any spawn fails or panics.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn spawn_workers_with_cleanup<F, C>(
    n_threads: usize,
    mut spawn_one: F,
    on_failure: C,
) -> io::Result<Vec<std::thread::JoinHandle<()>>>
where
    F: FnMut(usize) -> io::Result<std::thread::JoinHandle<()>>,
    C: FnOnce(bool) -> bool,
{
    struct SpawnGuard<C: FnOnce(bool) -> bool> {
        workers: Vec<std::thread::JoinHandle<()>>,
        on_failure: Option<C>,
    }

    impl<C: FnOnce(bool) -> bool> Drop for SpawnGuard<C> {
        fn drop(&mut self) {
            if let Some(cleanup) = self.on_failure.take()
                && cleanup(!self.workers.is_empty())
            {
                for w in self.workers.drain(..) {
                    let _ = w.join();
                }
            }
        }
    }

    let mut guard = SpawnGuard {
        workers: Vec::with_capacity(n_threads),
        on_failure: Some(on_failure),
    };
    for idx in 0..n_threads {
        let handle = spawn_one(idx)?;
        guard.workers.push(handle);
    }
    guard.on_failure = None;
    Ok(std::mem::take(&mut guard.workers))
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};

    use super::*;

    #[test]
    fn spawn_workers_with_cleanup_joins_prior_workers_and_cleans_up_on_mid_loop_failure() {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let exited = Arc::new(AtomicUsize::new(0));
        let cleanup_calls = Arc::new(AtomicUsize::new(0));

        let stop_for_cleanup = Arc::clone(&stop);
        let cleanup_counter = Arc::clone(&cleanup_calls);
        let res = spawn_workers_with_cleanup(
            4,
            |idx| {
                if idx == 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "injected spawn failure",
                    ));
                }
                let s = Arc::clone(&stop);
                let ex = Arc::clone(&exited);
                std::thread::Builder::new()
                    .name(format!("test-worker-{idx}"))
                    .spawn(move || {
                        let (lock, cv) = &*s;
                        let mut stopped = lock.lock().unwrap();
                        while !*stopped {
                            stopped = cv.wait(stopped).unwrap();
                        }
                        ex.fetch_add(1, Ordering::SeqCst);
                    })
            },
            move |has_workers| {
                assert!(has_workers, "mid-loop failure must report spawned workers");
                cleanup_counter.fetch_add(1, Ordering::SeqCst);
                let (lock, cv) = &*stop_for_cleanup;
                *lock.lock().unwrap() = true;
                cv.notify_all();
                true
            },
        );

        let err = res.expect_err("mid-loop spawn failure must propagate error");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            exited.load(Ordering::SeqCst),
            2,
            "both already-spawned workers must be unblocked and joined before returning"
        );

        // Index-0 failure must still run cleanup (e.g. unmount mounted FUSE filesystem),
        // passing `has_workers == false` so Linux can skip waiting to join zero workers.
        let zero_cleanup = Arc::new(AtomicBool::new(false));
        let zc = Arc::clone(&zero_cleanup);
        let err0 = spawn_workers_with_cleanup(
            2,
            |_| Err(io::Error::other("first worker failed")),
            move |has_workers| {
                assert!(!has_workers, "index-0 failure has no spawned workers");
                zc.store(true, Ordering::SeqCst);
                false
            },
        )
        .unwrap_err();
        assert_eq!(err0.kind(), io::ErrorKind::Other);
        assert!(zero_cleanup.load(Ordering::SeqCst));
    }
}

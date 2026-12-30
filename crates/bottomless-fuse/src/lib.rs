//! In-house zero-external-FUSE-dependency mount adapter for Bottomless.
//!
//! Maps Linux FUSE3 (`/dev/fuse` + `fusermount3`/direct `mount(2)` + `FUSE_DEV_IOC_CLONE`)
//! and macOS macFUSE `5.5+` FSKit (`MFMount.framework` with `FUSE_DARWIN_REPLY_BUF` /
//! `FUSE_DARWIN_PAYLOAD_BUF`) calls onto [`bottomless_core::vfs::Vfs`] (ADR-0012).

pub(crate) mod dispatch;
pub mod error;
pub mod fs;
pub mod platform;
pub(crate) mod reply;
pub(crate) mod transport;
pub mod types;
pub(crate) mod wire;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use bottomless_core::clock::Clock;
pub use bottomless_core::vfs::Vfs;
pub use types::{
    FuseErrno, FuseFileAttr, FuseFileType, MountOption, RenameFlags, SessionAcl, SessionConfig,
};

use crate::error::MountError;
use crate::fs::{
    BottomlessFs, DEFAULT_COLD_READ_TIMEOUT, DEFAULT_NEGATIVE_ENTRY_TTL, DEFAULT_TTL,
    SINGLE_WRITER_DEFAULT_NEGATIVE_ENTRY_TTL, SINGLE_WRITER_DEFAULT_TTL, SpaceBudget,
};
#[cfg(not(target_os = "macos"))]
use crate::platform::build_linux_mount_options;
use crate::platform::{
    MacFuseVersion, apply_time_machine_exclusion, check_spotlight_status, unmount_path,
};
#[cfg(target_os = "macos")]
use crate::platform::{build_macos_mount_options, detect_macos_major_version, macos_session_acl};
use crate::transport::{BackgroundSession, TeardownHandle};

/// Configuration for mounting a Bottomless Volume via `bottomless-fuse`.
#[derive(Debug)]
pub struct MountConfig {
    /// Human-readable Volume name (used in `fsname` and macOS `volname`).
    pub volume_name: String,
    /// Optional local Volume data directory (used for `statvfs` headroom & macOS Time Machine exclusion).
    pub data_dir: Option<PathBuf>,
    /// Mount read-only (`ro`).
    pub read_only: bool,
    /// Optional shared Lease-fenced signal (`LeaseManager::fenced_flag()`) that dynamically
    /// transitions an active mount to read-only (`EROFS`) when another host takes over.
    pub fenced_flag: Option<Arc<AtomicBool>>,
    /// Optional explicit FUSE worker thread count (defaults to `available_parallelism().clamp(4, 16)`).
    pub worker_threads: Option<usize>,
    /// Optional caller-owned Tokio runtime handle reused for async cold `Hydrate` reads and
    /// contended blocking lock operations (`CS-08`). When `None`, `BottomlessFs` reuses an
    /// ambient multi-thread Tokio runtime if present, falling back to a dedicated Tokio runtime
    /// sized by `remote_worker_threads`.
    pub runtime_handle: Option<tokio::runtime::Handle>,
    /// Worker thread count for the fallback dedicated Tokio `remote_rt` (clamped to `2..=8`),
    /// used only when no caller or ambient multi-thread runtime handle is available.
    pub remote_worker_threads: usize,
    /// Entry cache TTL (defaults to `60s`; capped at `DARWIN_MAX_TTL` on macOS).
    pub entry_ttl: Duration,
    /// Attribute cache TTL (defaults to `60s`; capped at `DARWIN_MAX_TTL` on macOS).
    pub attr_ttl: Duration,
    /// Linux negative dentry cache TTL (defaults to `5s`; clamped to `<= entry_ttl`).
    pub negative_entry_ttl: Duration,
    /// Maximum wall time a foreground cold `Hydrate` read waits before replying `EIO`
    /// (defaults to `30s`) so slow retries cannot stall Finder/kernel locks indefinitely.
    pub cold_read_timeout: Duration,
    /// Optional custom `SpaceBudget` override (defaults to `1 PiB` virtual capacity + `statvfs` probe).
    pub space_budget: Option<SpaceBudget>,
}

impl MountConfig {
    pub fn new(volume_name: impl Into<String>) -> Self {
        let default_remote_threads = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .clamp(4, 8);
        Self {
            volume_name: volume_name.into(),
            data_dir: None,
            read_only: false,
            fenced_flag: None,
            worker_threads: None,
            runtime_handle: None,
            remote_worker_threads: default_remote_threads,
            entry_ttl: DEFAULT_TTL,
            attr_ttl: DEFAULT_TTL,
            negative_entry_ttl: DEFAULT_NEGATIVE_ENTRY_TTL,
            cold_read_timeout: DEFAULT_COLD_READ_TIMEOUT,
            space_budget: None,
        }
    }

    /// Enable single-writer positive/negative cache TTLs (`300s` positive, `30s` Linux negative).
    /// Darwin positive TTLs remain capped at `DARWIN_MAX_TTL` (`60s`) inside `BottomlessFs`.
    pub fn with_single_writer_ttls(mut self) -> Self {
        self.entry_ttl = SINGLE_WRITER_DEFAULT_TTL;
        self.attr_ttl = SINGLE_WRITER_DEFAULT_TTL;
        self.negative_entry_ttl = SINGLE_WRITER_DEFAULT_NEGATIVE_ENTRY_TTL;
        self
    }
}

/// Clamp host CPU parallelism to the `4..=16` worker thread range per `DESIGN.md` §9.
pub fn effective_worker_threads(available_parallelism: usize) -> usize {
    available_parallelism.clamp(4, 16)
}

fn default_worker_threads() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    effective_worker_threads(cpus)
}

/// Build a [`SessionConfig`] for the current target OS.
///
/// Sets `n_threads = Some(clamp(4, 16))` on both Linux and macOS and `clone_fd = true` on Linux.
/// On macOS, chooses [`SessionAcl::All`] on macOS `< 27` (`26.4+`) and [`SessionAcl::Owner`]
/// on macOS `>= 27`.
pub fn build_session_config(
    config: &MountConfig,
    macfuse_version: Option<MacFuseVersion>,
) -> SessionConfig {
    let n_threads = Some(
        config
            .worker_threads
            .map(effective_worker_threads)
            .unwrap_or_else(default_worker_threads),
    );
    let clone_fd = cfg!(target_os = "linux");

    #[cfg(target_os = "macos")]
    let (acl, mount_options) = {
        let macos_major = detect_macos_major_version().unwrap_or(26);
        let ver = macfuse_version.unwrap_or(platform::MIN_MACFUSE_VERSION);
        (
            macos_session_acl(macos_major),
            build_macos_mount_options(&config.volume_name, config.read_only, ver),
        )
    };
    #[cfg(not(target_os = "macos"))]
    let (acl, mount_options) = {
        let _ = macfuse_version;
        (
            SessionAcl::Owner,
            build_linux_mount_options(&config.volume_name, config.read_only),
        )
    };

    SessionConfig {
        n_threads,
        clone_fd,
        acl,
        mount_options,
    }
}

/// Handle to a live mounted Bottomless Volume. Dropping or calling [`MountedVolume::unmount`]
/// cleanly unmounts the filesystem and joins the background FUSE worker pool.
pub struct MountedVolume {
    session: Option<BackgroundSession>,
    teardown: TeardownHandle,
    cleaned_up: bool,
    mountpoint: PathBuf,
    negotiated_flags: u32,
    spotlight_warning: Option<String>,
    time_machine_warnings: Vec<String>,
}

impl std::fmt::Debug for MountedVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountedVolume")
            .field("mountpoint", &self.mountpoint)
            .field("mounted", &self.session.is_some())
            .field(
                "negotiated_flags",
                &format_args!("0x{:08x}", self.negotiated_flags),
            )
            .finish()
    }
}

impl MountedVolume {
    /// Path where the Volume is mounted.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Negotiated `FUSE_INIT` capability flags (`0` if `FUSE_INIT` has not completed yet).
    pub fn negotiated_flags(&self) -> u32 {
        self.session
            .as_ref()
            .map(|s| s.negotiated_flags())
            .unwrap_or(self.negotiated_flags)
    }

    /// Optional macOS Spotlight guidance if `mdutil -s` reported indexing enabled.
    pub fn spotlight_warning(&self) -> Option<&str> {
        self.spotlight_warning.as_deref()
    }

    /// Non-fatal warnings from best-effort macOS Time Machine exclusion.
    pub fn time_machine_warnings(&self) -> &[String] {
        &self.time_machine_warnings
    }

    /// Cleanly unmount the Volume and wait for the FUSE session threads to exit.
    pub fn unmount(mut self) -> std::io::Result<()> {
        if let Some(session) = self.session.take() {
            session.unmount_and_join()?;
        }
        self.cleaned_up = true;
        Ok(())
    }

    /// Wait in the foreground until either the mount session ends (e.g. via external
    /// `bottomless unmount`) or `shutdown` completes (e.g. `SIGINT`/`SIGTERM`), in which case
    /// the mountpoint is unmounted and the session thread is joined before returning.
    pub async fn wait_or_shutdown<F>(mut self, shutdown: F) -> Result<(), MountError>
    where
        F: Future<Output = Result<(), String>>,
    {
        let Some(session) = self.session.take() else {
            self.cleaned_up = true;
            return Ok(());
        };
        let mountpoint = self.mountpoint.clone();
        // Run `session.join()` on a detached std::thread (rather than tokio's blocking pool)
        // so that if unmount fails (e.g. EBUSY), returning an error does not block tokio
        // runtime shutdown indefinitely.
        let (join_tx, mut join_rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("bottomless-fuse-join".into())
            .spawn(move || {
                let _ = join_tx.send(session.join());
            })
            .map_err(MountError::Runtime)?;

        let result = tokio::select! {
            res = &mut join_rx => {
                res.map_err(|_| MountError::Unmount {
                    mountpoint: mountpoint.display().to_string(),
                    message: "mount session join thread exited unexpectedly".into(),
                })?
                .map_err(|e| MountError::Unmount {
                    mountpoint: mountpoint.display().to_string(),
                    message: format!("mount session exited with error: {e}"),
                })
            }
            sig = shutdown => {
                sig.map_err(|message| MountError::Unmount {
                    mountpoint: mountpoint.display().to_string(),
                    message,
                })?;
                let mp_for_unmount = mountpoint.clone();
                let unmount_res = tokio::task::spawn_blocking(move || unmount_path(&mp_for_unmount))
                    .await
                    .map_err(|e| MountError::Unmount {
                        mountpoint: mountpoint.display().to_string(),
                        message: format!("unmount task failed: {e}"),
                    })?;
                // Check unmount success BEFORE awaiting session exit so an EBUSY mount
                // fails fast instead of deadlocking forever on Ctrl-C / SIGTERM.
                unmount_res?;
                let join_res = join_rx
                    .await
                    .map_err(|_| MountError::Unmount {
                        mountpoint: mountpoint.display().to_string(),
                        message: "mount session join thread exited unexpectedly".into(),
                    })?;
                join_res.map_err(|e| MountError::Unmount {
                    mountpoint: mountpoint.display().to_string(),
                    message: format!("mount session exited with error: {e}"),
                })
            }
        };

        if result.is_ok() {
            self.cleaned_up = true;
        }
        result
    }
}

impl Drop for MountedVolume {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            session.drop_cleanup();
            self.cleaned_up = true;
        } else if !self.cleaned_up {
            // `wait_or_shutdown` failed (e.g., EBUSY) after taking `self.session`; force-clean
            // the mount and channel via the shared teardown handle so we never leave an
            // unserved zombie mountpoint behind on macOS.
            self.teardown.force_cleanup_on_drop();
            self.cleaned_up = true;
        }
    }
}

/// Preflight platform prerequisites, mount a [`Vfs`] at `mountpoint`, and apply macOS
/// Spotlight / Time Machine hygiene.
pub fn mount_volume(
    vfs: Arc<dyn Vfs>,
    clock: Arc<dyn Clock>,
    mountpoint: impl AsRef<Path>,
    config: MountConfig,
) -> Result<MountedVolume, MountError> {
    let mountpoint = mountpoint.as_ref().to_path_buf();

    #[cfg(target_os = "macos")]
    let macfuse_version = Some(platform::preflight_macos()?);
    #[cfg(not(target_os = "macos"))]
    let macfuse_version = None;

    let mut time_machine_warnings = Vec::new();
    if let Some(data_dir) = config.data_dir.as_deref()
        && let Err(warn) = apply_time_machine_exclusion(data_dir)
    {
        time_machine_warnings.push(warn);
    }
    // Exclude the host mountpoint directory BEFORE mounting so the local APFS directory is marked
    // excluded without writing a host-specific macOS xattr into the Volume's replicated `meta.db`
    // (or failing with `EROFS`/`EINVAL` on the mounted FSKit filesystem).
    if let Err(warn) = apply_time_machine_exclusion(&mountpoint) {
        time_machine_warnings.push(warn);
    }

    let session_cfg = build_session_config(&config, macfuse_version);
    let fs = BottomlessFs::new(vfs, clock, config)?;

    let (session, canonical_mp, teardown) =
        BackgroundSession::spawn(fs, &mountpoint, &session_cfg)?;
    let negotiated_flags = session.negotiated_flags();

    let spotlight_warning = check_spotlight_status(&canonical_mp);

    Ok(MountedVolume {
        session: Some(session),
        teardown,
        cleaned_up: false,
        mountpoint: canonical_mp,
        negotiated_flags,
        spotlight_warning,
        time_machine_warnings,
    })
}

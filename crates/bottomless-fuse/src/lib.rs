//! FUSE mount adapter for Bottomless.
//!
//! Maps Linux FUSE3 and macOS macFUSE `5.5+` FSKit (`MFMount.framework`) calls onto
//! [`bottomless_core::vfs::Vfs`] using a pinned `cberner/fuser` revision.

pub mod error;
pub mod fs;
pub mod platform;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bottomless_core::clock::Clock;
pub use bottomless_core::vfs::Vfs;
use fuser::{BackgroundSession, Config, Session, SessionACL, SessionUnmounter};

use crate::error::MountError;
use crate::fs::{BottomlessFs, DEFAULT_TTL, SpaceBudget};
#[cfg(not(target_os = "macos"))]
use crate::platform::build_linux_mount_options;
#[cfg(target_os = "macos")]
use crate::platform::build_macos_mount_options;
use crate::platform::{MacFuseVersion, apply_time_machine_exclusion, check_spotlight_status};

/// Configuration for mounting a Bottomless Volume via `fuser`.
#[derive(Debug)]
pub struct MountConfig {
    /// Human-readable Volume name (used in `fsname` and macOS `volname`).
    pub volume_name: String,
    /// Optional local Volume data directory (used for `statvfs` headroom & macOS Time Machine exclusion).
    pub data_dir: Option<PathBuf>,
    /// Mount read-only (`ro`).
    pub read_only: bool,
    /// Optional explicit FUSE worker thread count (defaults to `available_parallelism().clamp(4, 16)`).
    pub worker_threads: Option<usize>,
    /// Worker thread count for the dedicated Tokio `remote_rt` (clamped to `2..=4`).
    pub remote_worker_threads: usize,
    /// Entry cache TTL (defaults to `60s`).
    pub entry_ttl: Duration,
    /// Attribute cache TTL (defaults to `60s`).
    pub attr_ttl: Duration,
    /// Optional custom `SpaceBudget` override (defaults to `1 PiB` virtual capacity + `statvfs` probe).
    pub space_budget: Option<SpaceBudget>,
}

impl MountConfig {
    pub fn new(volume_name: impl Into<String>) -> Self {
        Self {
            volume_name: volume_name.into(),
            data_dir: None,
            read_only: false,
            worker_threads: None,
            remote_worker_threads: 2,
            entry_ttl: DEFAULT_TTL,
            attr_ttl: DEFAULT_TTL,
            space_budget: None,
        }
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

/// Build a [`fuser::Config`] for the current target OS.
///
/// Sets `n_threads = Some(clamp(4, 16))` on both Linux and macOS and `clone_fd = true` on Linux.
pub fn build_fuser_config(config: &MountConfig, macfuse_version: Option<MacFuseVersion>) -> Config {
    let mut fuser_cfg = Config::default();
    fuser_cfg.acl = SessionACL::Owner;
    fuser_cfg.n_threads = Some(
        config
            .worker_threads
            .map(effective_worker_threads)
            .unwrap_or_else(default_worker_threads),
    );
    fuser_cfg.clone_fd = cfg!(target_os = "linux");

    #[cfg(target_os = "macos")]
    {
        let ver = macfuse_version.unwrap_or(platform::MIN_MACFUSE_VERSION);
        fuser_cfg.mount_options =
            build_macos_mount_options(&config.volume_name, config.read_only, ver);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = macfuse_version;
        fuser_cfg.mount_options = build_linux_mount_options(&config.volume_name, config.read_only);
    }

    fuser_cfg
}

/// Handle to a live mounted Bottomless Volume. Dropping or calling [`MountedVolume::unmount`]
/// cleanly unmounts the filesystem and joins the `fuser` background session.
pub struct MountedVolume {
    session: Option<BackgroundSession>,
    unmounter: Option<SessionUnmounter>,
    mountpoint: PathBuf,
    spotlight_warning: Option<String>,
    time_machine_warnings: Vec<String>,
}

impl std::fmt::Debug for MountedVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountedVolume")
            .field("mountpoint", &self.mountpoint)
            .field("mounted", &self.session.is_some())
            .finish()
    }
}

impl MountedVolume {
    /// Path where the Volume is mounted.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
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
            session.umount_and_join()?;
        }
        Ok(())
    }

    /// Split into a [`SessionUnmounter`] (to trigger unmount from a signal handler) and a
    /// blocking join closure that returns once the session has ended (whether triggered by
    /// the unmounter or an external `bottomless unmount`).
    pub fn into_unmounter_and_join(
        mut self,
    ) -> (SessionUnmounter, impl FnOnce() -> std::io::Result<()>) {
        let session = self.session.take();
        let unmounter = self
            .unmounter
            .take()
            .expect("MountedVolume unmounter is always present before teardown");
        let join = move || match session {
            Some(s) => s.join(),
            None => Ok(()),
        };
        (unmounter, join)
    }
}

impl Drop for MountedVolume {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            let _ = session.umount_and_join();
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

    let fuser_cfg = build_fuser_config(&config, macfuse_version);
    let fs = BottomlessFs::new(vfs, clock, config)?;

    let mut session =
        Session::new(fs, &mountpoint, &fuser_cfg).map_err(|source| MountError::Mount {
            mountpoint: mountpoint.display().to_string(),
            source,
        })?;
    let unmounter = session.unmount_callable();
    let bg_session = session.spawn().map_err(|source| MountError::Mount {
        mountpoint: mountpoint.display().to_string(),
        source,
    })?;

    if let Err(warn) = apply_time_machine_exclusion(&mountpoint) {
        time_machine_warnings.push(warn);
    }
    let spotlight_warning = check_spotlight_status(&mountpoint);

    Ok(MountedVolume {
        session: Some(bg_session),
        unmounter: Some(unmounter),
        mountpoint,
        spotlight_warning,
        time_machine_warnings,
    })
}

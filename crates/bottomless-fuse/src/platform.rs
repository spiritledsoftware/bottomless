//! Platform-specific FUSE mount options, macOS macFUSE `5.5+` FSKit preflight,
//! Spotlight/Time Machine hygiene, and unmount helpers.

use std::fmt;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use crate::error::MountError;
use crate::types::{MountOption, SessionAcl};

/// Minimum macFUSE version required for FSKit mounts (`local`, `daemon_timeout`, `ro`).
pub const MIN_MACFUSE_VERSION: MacFuseVersion = MacFuseVersion::new(5, 5, 0);

/// First macFUSE version supporting `noappledouble` on the FSKit backend.
pub const NOAPPLEDOUBLE_MACFUSE_VERSION: MacFuseVersion = MacFuseVersion::new(5, 6, 0);

/// Default `daemon_timeout` (seconds) passed on macOS macFUSE FSKit mounts.
pub const MACOS_DAEMON_TIMEOUT_SECS: u32 = 60;

/// Standard locations where macFUSE installs `MFMount.framework`.
pub const DEFAULT_MACFUSE_FRAMEWORK_PATHS: &[&str] = &[
    "/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework",
    "/Library/Frameworks/MFMount.framework",
];

/// Standard locations where macFUSE records its `CFBundleShortVersionString`.
pub const DEFAULT_MACFUSE_PLIST_PATHS: &[&str] = &[
    "/Library/Filesystems/macfuse.fs/Contents/Info.plist",
    "/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/Resources/Info.plist",
    "/Library/Frameworks/MFMount.framework/Resources/Info.plist",
    "/Library/Frameworks/MFMount.framework/Versions/A/Resources/Info.plist",
];

const MACFUSE_SETUP_GUIDANCE: &str = "\
Install or upgrade macFUSE 5.5+ via Homebrew:\n  \
  brew install --cask macfuse\n\
Then enable the macFUSE File System Extension in:\n  \
  System Settings -> General -> Login Items & Extensions -> File System Extensions";

/// Semantic version parsed from macFUSE's `Info.plist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacFuseVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl MacFuseVersion {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parse a dotted version string such as `"5.5.0"`, `"5.6"`, or `"5.5.2-beta1"`.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let core = trimmed.split(['-', '+', ' ']).next()?;
        let mut parts = core.split('.');
        let major: u32 = parts.next()?.parse().ok()?;
        let minor: u32 = parts.next()?.parse().ok()?;
        let patch: u32 = match parts.next() {
            Some(p) if !p.is_empty() => p.parse().ok()?,
            _ => 0,
        };
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for MacFuseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Choose the [`SessionAcl`] for macOS based on the macOS major version.
///
/// On macOS `< 27` (`26.4+`), FSKit does not forward caller uid/gid (every request arrives
/// with `uid = 0`), so use [`SessionAcl::All`]; on macOS `>= 27`, use [`SessionAcl::Owner`]
/// (which also permits macFUSE's internal `uid = 0` probes).
pub const fn macos_session_acl(macos_major: u32) -> SessionAcl {
    if macos_major >= 27 {
        SessionAcl::Owner
    } else {
        SessionAcl::All
    }
}

/// Detect the host macOS major version (e.g. `26` or `27`) via `sw_vers -productVersion`,
/// falling back to `uname -r` Darwin major (`darwin_major + 1`), cached per process.
pub fn detect_macos_major_version() -> Option<u32> {
    static MACOS_MAJOR_VERSION: OnceLock<Option<u32>> = OnceLock::new();
    *MACOS_MAJOR_VERSION.get_or_init(query_macos_major_version)
}

fn query_macos_major_version() -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("sw_vers").arg("-productVersion").output()
            && out.status.success()
            && let Some(major) = String::from_utf8_lossy(&out.stdout)
                .trim()
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
        {
            return Some(major);
        }
        if let Ok(out) = Command::new("uname").arg("-r").output()
            && out.status.success()
            && let Some(darwin_major) = String::from_utf8_lossy(&out.stdout)
                .trim()
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
        {
            // macOS 26 = Darwin 25, macOS 27 = Darwin 26.
            return Some(darwin_major.saturating_add(1));
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Extract `<key>CFBundleShortVersionString</key>` (falling back to `CFBundleVersion`)
/// from an XML `Info.plist`.
pub fn parse_info_plist_version(plist_xml: &str) -> Option<MacFuseVersion> {
    extract_plist_string_value(plist_xml, "CFBundleShortVersionString")
        .or_else(|| extract_plist_string_value(plist_xml, "CFBundleVersion"))
        .and_then(|v| MacFuseVersion::parse(&v))
}

/// Extract the `<string>...</string>` value immediately following `<key>{key}</key>`.
///
/// Only whitespace is permitted between `</key>` and `<string>`, so a non-string value
/// (such as `<integer>`, `<dict>`, or a subsequent `<key>`) is never mistaken for this key's value.
fn extract_plist_string_value(plist_xml: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{key}</key>");
    let key_pos = plist_xml.find(&key_tag)?;
    let after_key = plist_xml[key_pos + key_tag.len()..].trim_start();
    let after_start = after_key.strip_prefix("<string>")?;
    let end_pos = after_start.find("</string>")?;
    Some(after_start[..end_pos].trim().to_string())
}

/// Preflight macFUSE `MFMount.framework` presence and version `>= 5.5.0` at explicit paths.
///
/// Pure-Rust and path-injectable so it can be unit-tested on both Linux and macOS.
pub fn preflight_macos_at(
    framework_paths: &[&Path],
    plist_paths: &[&Path],
) -> Result<MacFuseVersion, MountError> {
    let framework_found = framework_paths.iter().any(|p| p.exists());
    if !framework_found {
        return Err(MountError::Preflight(format!(
            "macFUSE MFMount.framework not found (checked {}).\n{MACFUSE_SETUP_GUIDANCE}",
            framework_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }

    let mut detected_version = None;
    for plist_path in plist_paths {
        if let Ok(contents) = std::fs::read_to_string(plist_path)
            && let Some(ver) = parse_info_plist_version(&contents)
        {
            detected_version = Some(ver);
            break;
        }
    }

    let version = detected_version.ok_or_else(|| {
        MountError::Preflight(format!(
            "macFUSE MFMount.framework is present, but macFUSE version could not be read from Info.plist.\n\
             Bottomless requires macFUSE >= {MIN_MACFUSE_VERSION}.\n{MACFUSE_SETUP_GUIDANCE}"
        ))
    })?;

    if version < MIN_MACFUSE_VERSION {
        return Err(MountError::Preflight(format!(
            "macFUSE {version} is too old; Bottomless requires macFUSE >= {MIN_MACFUSE_VERSION} \
             for FSKit backend support.\n{MACFUSE_SETUP_GUIDANCE}"
        )));
    }

    Ok(version)
}

/// Preflight macFUSE `5.5+` on the local macOS host.
pub fn preflight_macos() -> Result<MacFuseVersion, MountError> {
    let fw_paths: Vec<&Path> = DEFAULT_MACFUSE_FRAMEWORK_PATHS
        .iter()
        .map(Path::new)
        .collect();
    let plist_paths: Vec<&Path> = DEFAULT_MACFUSE_PLIST_PATHS.iter().map(Path::new).collect();
    preflight_macos_at(&fw_paths, &plist_paths)
}

/// Build Linux FUSE3 mount options.
pub fn build_linux_mount_options(volume_name: &str, read_only: bool) -> Vec<MountOption> {
    let mut opts = vec![
        MountOption::FSName(format!("bottomless:{volume_name}")),
        MountOption::Subtype("bottomless".to_string()),
        MountOption::DefaultPermissions,
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::NoAtime,
    ];
    if read_only {
        opts.push(MountOption::RO);
    } else {
        opts.push(MountOption::RW);
    }
    opts
}

/// Build macOS macFUSE `5.5+` FSKit mount options.
///
/// Passes `backend=fskit`, `fsname`, `volname`, `local`, `daemon_timeout=60`, and gates
/// `noappledouble` on macFUSE `>= 5.6.0`. Never passes `owners` or `sync_read`.
pub fn build_macos_mount_options(
    volume_name: &str,
    read_only: bool,
    macfuse_version: MacFuseVersion,
) -> Vec<MountOption> {
    let mut opts = vec![
        MountOption::FSName(format!("bottomless:{volume_name}")),
        MountOption::CUSTOM("backend=fskit".to_string()),
        MountOption::CUSTOM(format!("volname={volume_name}")),
        MountOption::CUSTOM("local".to_string()),
        MountOption::CUSTOM(format!("daemon_timeout={MACOS_DAEMON_TIMEOUT_SECS}")),
        MountOption::CUSTOM("negative_vncache".to_string()),
        MountOption::NoAtime,
    ];
    if macfuse_version >= NOAPPLEDOUBLE_MACFUSE_VERSION {
        opts.push(MountOption::CUSTOM("noappledouble".to_string()));
    }
    if read_only {
        opts.push(MountOption::RO);
    } else {
        opts.push(MountOption::RW);
    }
    opts
}

/// Parsed Spotlight status from `mdutil -s <mountpoint>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpotlightStatus {
    Enabled,
    Disabled,
    Unknown(String),
}

/// Parse `mdutil -s` output into a [`SpotlightStatus`].
pub fn parse_mdutil_status(output: &str) -> SpotlightStatus {
    let lower = output.to_ascii_lowercase();
    if lower.contains("indexing enabled") {
        SpotlightStatus::Enabled
    } else if lower.contains("indexing disabled")
        || lower.contains("indexing and searching disabled")
    {
        SpotlightStatus::Disabled
    } else {
        SpotlightStatus::Unknown(output.trim().to_string())
    }
}

/// Actionable guidance emitted when Spotlight indexing is enabled on a mounted Volume.
pub fn spotlight_guidance(mountpoint: &Path) -> String {
    format!(
        "Spotlight indexing appears enabled on '{}'. To avoid unwanted remote hydration scans, run:\n  \
         mdutil -i off \"{}\"",
        mountpoint.display(),
        mountpoint.display()
    )
}

/// Best-effort Spotlight check on macOS (`mdutil -s <mountpoint>`).
///
/// Returns `Some(guidance)` if Spotlight reports indexing is enabled; never fails mount.
pub fn check_spotlight_status(mountpoint: &Path) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("mdutil")
            .args(["-s"])
            .arg(mountpoint)
            .output()
            .ok()?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        match parse_mdutil_status(&combined) {
            SpotlightStatus::Enabled => Some(spotlight_guidance(mountpoint)),
            SpotlightStatus::Disabled | SpotlightStatus::Unknown(_) => None,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = mountpoint;
        None
    }
}

/// Canonical macOS Time Machine exclusion extended attribute name.
#[cfg(target_os = "macos")]
const TIME_MACHINE_EXCLUDE_XATTR: &std::ffi::CStr =
    c"com.apple.metadata:com_apple_backup_excludeItem";

/// Canonical binary plist (`bplist00`) value encoding `"com.apple.backupd"`,
/// matching what `CSBackupSetItemExcluded` and `tmutil addexclusion` write.
#[cfg(target_os = "macos")]
const TIME_MACHINE_EXCLUDE_BPLIST: &[u8] = &[
    0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0x5f, 0x10, 0x11, 0x63, 0x6f, 0x6d, 0x2e, 0x61,
    0x70, 0x70, 0x6c, 0x65, 0x2e, 0x62, 0x61, 0x63, 0x6b, 0x75, 0x70, 0x64, 0x08, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c,
];

/// Best-effort Time Machine exclusion on macOS via `com.apple.metadata:com_apple_backup_excludeItem`.
///
/// Writes the same extended attribute as `CSBackupSetItemExcluded` / `tmutil addexclusion` directly
/// with `setxattr` so mount startup does not block on `tmutil`'s `backupd` XPC timeout (~11s on
/// macOS 27 when Time Machine is unconfigured).
///
/// No-op on non-macOS hosts. Callers should log warnings rather than fail mounts.
pub fn apply_time_machine_exclusion(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("path '{}' contains interior NUL byte", path.display()))?;
        // SAFETY: `c_path` and `TIME_MACHINE_EXCLUDE_XATTR` are valid NUL-terminated C strings
        // and `TIME_MACHINE_EXCLUDE_BPLIST` is a valid static byte slice for the call duration.
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                TIME_MACHINE_EXCLUDE_XATTR.as_ptr(),
                TIME_MACHINE_EXCLUDE_BPLIST.as_ptr().cast(),
                TIME_MACHINE_EXCLUDE_BPLIST.len(),
                0,
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            Err(format!(
                "failed to set Time Machine exclusion xattr on '{}': {err}",
                path.display()
            ))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Ok(())
    }
}

/// Unmount a FUSE mountpoint using the platform's standard unmount helper.
///
/// - Linux: `fusermount3 -u`, fallback `fusermount -u`, fallback `umount`
/// - macOS: `umount`, fallback `diskutil unmount`
pub fn unmount_path(mountpoint: &Path) -> Result<(), MountError> {
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("umount", &[]), ("diskutil", &["unmount"])];

    #[cfg(not(target_os = "macos"))]
    let candidates: &[(&str, &[&str])] = &[
        ("fusermount3", &["-u", "--"]),
        ("fusermount", &["-u", "--"]),
        ("umount", &[]),
    ];

    let mut errors = Vec::new();
    for (program, args) in candidates {
        match Command::new(program).args(*args).arg(mountpoint).output() {
            Ok(out) if out.status.success() => return Ok(()),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                errors.push(format!("{program} ({}): {detail}", out.status));
            }
            Err(err) => {
                errors.push(format!("{program}: {err}"));
            }
        }
    }

    Err(MountError::Unmount {
        mountpoint: mountpoint.display().to_string(),
        message: errors.join("; "),
    })
}

/// Capacity statistics for the host filesystem backing the local cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalFsStats {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Query total and unprivileged-available local bytes on the filesystem hosting `path`.
pub fn local_fs_stats(path: &Path) -> Option<LocalFsStats> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Some(LocalFsStats {
        total_bytes: (stat.f_blocks as u64).saturating_mul(frsize),
        available_bytes: (stat.f_bavail as u64).saturating_mul(frsize),
    })
}

/// Query available local bytes for an unprivileged user on the filesystem hosting `path`.
pub fn local_available_bytes(path: &Path) -> Option<u64> {
    local_fs_stats(path).map(|s| s.available_bytes)
}

/// Check whether the current host satisfies prerequisites for live FUSE mounting.
///
/// Used by E2E integration tests to cleanly skip on hosts lacking `/dev/fuse` or macFUSE `5.5+`.
pub fn check_mount_prerequisites() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        preflight_macos().map(|_| ()).map_err(|e| e.to_string())
    }
    #[cfg(target_os = "linux")]
    {
        if !Path::new("/dev/fuse").exists() {
            return Err("/dev/fuse is not present on this host".to_string());
        }
        // Root can mount directly via `mount(2)` without `fusermount3` / `fusermount`.
        // SAFETY: `geteuid()` has no preconditions and always succeeds.
        if unsafe { libc::geteuid() } == 0 {
            return Ok(());
        }
        let has_fusermount = Command::new("fusermount3")
            .arg("--version")
            .output()
            .is_ok()
            || Command::new("fusermount").arg("--version").output().is_ok();
        if !has_fusermount {
            return Err("neither fusermount3 nor fusermount is available in PATH".to_string());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err("live FUSE mounts are only supported on Linux and macOS".to_string())
    }
}

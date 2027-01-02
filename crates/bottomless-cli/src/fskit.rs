//! macOS FSKit V3 `.appex` CLI integration (ADR-0010, ADR-0011):
//! - Unified `CFBundleExecutable` LaunchServices/Finder launch detection
//! - Weak-linked Objective-C `FSClient` helper (zero hard link to macOS 27 `FSKit.framework`)
//! - Backend selection matrix (`auto | fskit | fuse`)
//! - `mount -F -t bottomless` argument builder, Tier 1 legacy Keychain migration,
//!   Tier 2 one-shot `BootstrapServer` secret handoff, and App Group IPC socket probing
//! - `bottomless doctor` diagnostics

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bottomless_core::config::{
    AppConfig, KeyStoreConfig, MAX_FSKIT_SOCKET_PATH_BYTES, MountBackend, PlatformPaths,
    VolumeConfig, fskit_app_group_socket_path, resolve_app_group_id,
};
use bottomless_core::ipc::{FsMonitorReport, IpcClient, StatusReport};
use bottomless_core::keystore::{EnvKeyStore, KeyStore, KeyfileKeyStore, RECOVERY_KEY_ENV_VAR};
use bottomless_core::macos_sandbox::{
    BootstrapError, BootstrapSecretPayload, BootstrapServer, DEFAULT_BOOTSTRAP_TIMEOUT,
    EntitlementPreflight, has_fskit_cli_entitlements,
};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_fuse::platform::unmount_path;
#[cfg(target_os = "macos")]
use bottomless_fuse::platform::{NOAPPLEDOUBLE_MACFUSE_VERSION, preflight_macos};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::paths::prepare_mountpoint;
use crate::{READINESS_POLL_INITIAL, READINESS_POLL_MAX, ReadinessBackoff};

/// Canonical macOS application binary path for the signed FSKit host app (ADR-0011).
pub const MACOS_APP_CLI_PATH: &str = "/Applications/Bottomless.app/Contents/MacOS/bottomless";

/// Canonical FSKit extension bundle identifier suffix (`BottomlessFS.appex`).
pub const FSKIT_EXTENSION_BUNDLE_ID_SUFFIX: &str = "BottomlessFS";

/// macFUSE's FSKit filesystem extension bundle identifier.
pub const MACFUSE_FSKIT_EXTENSION_BUNDLE_ID: &str = "io.macfuse.app.fsmodule.macfuse";

/// Direct macOS System Settings deep-link URL to File System Extensions.
pub const FSKIT_EXTENSION_SETTINGS_URL: &str = "x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.fskit.fsmodule";

/// Default Homebrew Caskroom roots scanned for uninstalled macFUSE `.pkg` installers.
pub const DEFAULT_HOMEBREW_CASKROOM_PATHS: &[&str] =
    &["/opt/homebrew/Caskroom", "/usr/local/Caskroom"];

/// FSKit `FSShortName` registered by `BottomlessFS.appex`.
pub const FSKIT_SHORT_NAME: &str = "bottomless";

const FSKIT_FOREGROUND_POLL_INTERVAL: Duration = Duration::from_millis(500);
const FSKIT_UNMOUNT_WAIT_TIMEOUT: Duration = Duration::from_secs(3);

/// Host OS and macOS major version used for deterministic backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlatform {
    Linux,
    Macos { major_version: u32 },
    Other,
}

/// Registration and enablement state of an FSKit extension (`BottomlessFS.appex` or macFUSE).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum ExtensionStatus {
    Enabled { bundle_id: String },
    InstalledDisabled { bundle_id: String },
    NotInstalled,
    Unavailable(String),
}

/// Resolved concrete mount backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedBackend {
    Fskit,
    Fuse,
}

/// Outcome of backend selection, including an optional concise fallback reason for `Auto`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSelection {
    pub backend: SelectedBackend,
    pub fallback_reason: Option<String>,
}

/// Which runtime owns a live Volume IPC socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcSocketKind {
    FskitAppGroup,
    FuseDaemon,
}

/// Live IPC socket discovered for a mounted Volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveIpcSocket {
    pub path: PathBuf,
    pub kind: IpcSocketKind,
}

/// Pure specification for building `mount -F -t bottomless` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FskitMountArgsSpec {
    pub volume_name: String,
    pub data_dir: PathBuf,
    pub mountpoint: PathBuf,
    pub config_path: PathBuf,
    pub app_group_id: String,
    pub keychain_group: String,
    pub file_remote_dir: Option<PathBuf>,
    pub bootstrap_id: Option<String>,
    pub read_only: bool,
}

/// Detect whether the process was launched by macOS LaunchServices / Finder rather than an
/// interactive terminal or explicit CLI subcommand (ADR-0011).
pub fn is_launchservices_invocation(
    args: &[String],
    stdin_is_tty: bool,
    stdout_is_tty: bool,
) -> bool {
    if args.iter().skip(1).any(|arg| arg.starts_with("-psn_")) {
        return true;
    }
    args.len() <= 1 && !stdin_is_tty && !stdout_is_tty
}

/// Unified `CFBundleExecutable` LaunchServices/Finder entrypoint called at the very top of `main()`
/// before `clap` argument parsing (ADR-0011).
///
/// Returns `Some(ExitCode)` when handled as a GUI LaunchServices launch, or `None` to continue
/// normal CLI execution.
#[cfg(target_os = "macos")]
pub fn maybe_handle_macos_app_launch() -> Option<ExitCode> {
    let args: Vec<String> = std::env::args().collect();
    // SAFETY: `isatty` is always safe to call on standard file descriptors.
    let stdin_is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };
    // SAFETY: `isatty` is always safe to call on standard file descriptors.
    let stdout_is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) != 0 };
    if !is_launchservices_invocation(&args, stdin_is_tty, stdout_is_tty) {
        return None;
    }

    let status = query_fskit_extension_status(FSKIT_EXTENSION_BUNDLE_ID_SUFFIX);
    if !matches!(status, ExtensionStatus::Enabled { .. }) {
        let _ = open_fskit_extension_settings();
    }
    Some(ExitCode::SUCCESS)
}

#[cfg(not(target_os = "macos"))]
pub fn maybe_handle_macos_app_launch() -> Option<ExitCode> {
    None
}

/// Parse a macOS product version string (e.g. `"27.0.1"`, `"26.4"`) into its major version.
pub fn parse_macos_major_version(version_str: &str) -> Option<u32> {
    version_str
        .trim()
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
}

/// Detect the current host platform and (on macOS) major OS version.
pub fn detect_host_platform() -> HostPlatform {
    #[cfg(target_os = "linux")]
    {
        HostPlatform::Linux
    }
    #[cfg(target_os = "macos")]
    {
        HostPlatform::Macos {
            major_version: detect_macos_major_version().unwrap_or(0),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        HostPlatform::Other
    }
}

#[cfg(target_os = "macos")]
pub fn detect_macos_major_version() -> Option<u32> {
    static MACOS_MAJOR_VERSION: OnceLock<Option<u32>> = OnceLock::new();
    *MACOS_MAJOR_VERSION.get_or_init(query_macos_major_version)
}

#[cfg(target_os = "macos")]
fn query_macos_major_version() -> Option<u32> {
    use std::ffi::CStr;

    let name = c"kern.osproductversion";
    let mut size: libc::size_t = 0;
    // SAFETY: Querying required buffer length for a read-only sysctl string.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && size > 0 && size < 256 {
        let mut buf = vec![0u8; size];
        // SAFETY: `buf` has length `size` as reported by `sysctlbyname`.
        let rc2 = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc2 == 0
            && let Ok(cstr) = CStr::from_bytes_until_nul(&buf)
            && let Ok(s) = cstr.to_str()
            && let Some(major) = parse_macos_major_version(s)
        {
            return Some(major);
        }
    }

    let output = ProcessCommand::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_macos_major_version(&String::from_utf8_lossy(&output.stdout))
}

/// Parse `pluginkit -m -A -D -v` output for a matching extension identifier suffix.
pub fn parse_pluginkit_extension_status(output: &str, bundle_id_suffix: &str) -> ExtensionStatus {
    let mut disabled_match: Option<String> = None;

    for raw_line in output.lines() {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }
        let first_char = trimmed_end.chars().next();
        let (is_enabled, rest) = match first_char {
            Some('+') => (true, trimmed_end[1..].trim_start()),
            Some('-') | Some('!') => (false, trimmed_end[1..].trim_start()),
            _ => (false, trimmed_end.trim_start()),
        };

        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        let candidate = token.split_once('(').map_or(token, |(id, _)| id).trim();
        if candidate.is_empty() {
            continue;
        }

        let matches = candidate == bundle_id_suffix
            || candidate
                .strip_suffix(bundle_id_suffix)
                .is_some_and(|prefix| prefix.ends_with('.'));
        if !matches {
            continue;
        }

        if is_enabled {
            return ExtensionStatus::Enabled {
                bundle_id: candidate.to_owned(),
            };
        }
        if disabled_match.is_none() {
            disabled_match = Some(candidate.to_owned());
        }
    }

    match disabled_match {
        Some(bundle_id) => ExtensionStatus::InstalledDisabled { bundle_id },
        None => ExtensionStatus::NotInstalled,
    }
}

/// Query `pluginkit` directly for an FSKit extension bundle ID or suffix on macOS (works for
/// both macOS 26.4+ macFUSE FSKit extensions and macOS 27.0+ `BottomlessFS.appex`).
#[cfg(target_os = "macos")]
pub fn query_pluginkit_extension_status(bundle_id_suffix: &str) -> ExtensionStatus {
    if let Ok(output) = ProcessCommand::new("pluginkit")
        .args(["-m", "-A", "-D", "-v", "-p", "com.apple.fskit.fsmodule"])
        .output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let status = parse_pluginkit_extension_status(&stdout, bundle_id_suffix);
        if !matches!(status, ExtensionStatus::NotInstalled) {
            return status;
        }
    }

    match ProcessCommand::new("pluginkit")
        .args(["-m", "-A", "-D", "-v"])
        .output()
    {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_pluginkit_extension_status(&stdout, bundle_id_suffix)
        }
        Ok(output) => {
            ExtensionStatus::Unavailable(format!("pluginkit exited with {}", output.status))
        }
        Err(err) => ExtensionStatus::Unavailable(format!("failed to invoke pluginkit: {err}")),
    }
}

/// Query whether `BottomlessFS.appex` is registered and enabled on this host.
///
/// Uses weak-linked `dlopen` / `objc_getClass("FSClient")` (never hard-linking `FSKit.framework`
/// so the binary stays runnable on macOS 26.x) and falls back cleanly to `pluginkit -m -A -D -v`.
#[cfg(target_os = "macos")]
pub fn query_fskit_extension_status(bundle_id_suffix: &str) -> ExtensionStatus {
    if bundle_id_suffix == FSKIT_EXTENSION_BUNDLE_ID_SUFFIX
        && let Some(major) = detect_macos_major_version()
        && major < 27
    {
        return ExtensionStatus::Unavailable(format!(
            "macOS {major}.x does not support FSKit V3 (requires macOS 27.0+)"
        ));
    }

    let _ = weak_fskit::is_fsclient_available();
    query_pluginkit_extension_status(bundle_id_suffix)
}

#[cfg(not(target_os = "macos"))]
pub fn query_fskit_extension_status(_bundle_id_suffix: &str) -> ExtensionStatus {
    ExtensionStatus::Unavailable("FSKit is only available on macOS".to_string())
}

/// Open macOS System Settings directly to File System Extensions via weak-linked `FSClient`
/// (falling back to the direct `com.apple.fskit.fsmodule` `x-apple.systempreferences` deep-link).
#[cfg(target_os = "macos")]
pub fn open_fskit_extension_settings() -> Result<(), String> {
    if weak_fskit::open_extension_settings() {
        return Ok(());
    }
    let status = ProcessCommand::new("open")
        .arg(FSKIT_EXTENSION_SETTINGS_URL)
        .status()
        .map_err(|e| format!("failed to open System Settings: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`open` exited with {status}"))
    }
}

#[cfg(not(target_os = "macos"))]
pub fn open_fskit_extension_settings() -> Result<(), String> {
    Err("FSKit extension settings are only available on macOS 27.0+".to_string())
}

#[cfg(target_os = "macos")]
mod weak_fskit {
    use std::ffi::c_void;

    type Class = *const c_void;
    type Object = *mut c_void;
    type Sel = *const c_void;

    unsafe extern "C" {
        fn objc_getClass(name: *const libc::c_char) -> Class;
        fn sel_registerName(name: *const libc::c_char) -> Sel;
        fn objc_msgSend();
    }

    fn load_fskit_framework() -> bool {
        let path = c"/System/Library/Frameworks/FSKit.framework/FSKit";
        // SAFETY: `dlopen` with `RTLD_LAZY | RTLD_LOCAL` probes an optional Apple framework
        // without hard-linking it at dyld load time.
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
        !handle.is_null()
    }

    fn fsclient_class() -> Class {
        let _ = load_fskit_framework();
        // SAFETY: C string literal is NUL-terminated.
        unsafe { objc_getClass(c"FSClient".as_ptr()) }
    }

    pub fn is_fsclient_available() -> bool {
        !fsclient_class().is_null()
    }

    pub fn open_extension_settings() -> bool {
        let cls = fsclient_class();
        if cls.is_null() {
            return false;
        }
        // SAFETY: Invoking Objective-C `+sharedInstance` and `-openFileSystemExtensionsSettings`
        // after verifying selector support via `-respondsToSelector:`.
        unsafe {
            let sel_shared = sel_registerName(c"sharedInstance".as_ptr());
            let sel_responds = sel_registerName(c"respondsToSelector:".as_ptr());
            let sel_open = sel_registerName(c"openFileSystemExtensionsSettings".as_ptr());

            let msg_shared: unsafe extern "C" fn(Class, Sel) -> Object =
                std::mem::transmute(objc_msgSend as *const ());
            let client = msg_shared(cls, sel_shared);
            if client.is_null() {
                return false;
            }

            let msg_responds: unsafe extern "C" fn(Object, Sel, Sel) -> i8 =
                std::mem::transmute(objc_msgSend as *const ());
            if msg_responds(client, sel_responds, sel_open) == 0 {
                return false;
            }

            let msg_open: unsafe extern "C" fn(Object, Sel) -> i8 =
                std::mem::transmute(objc_msgSend as *const ());
            msg_open(client, sel_open) != 0
        }
    }
}

/// Resolve the requested [`MountBackend`] with precedence:
/// `--backend` CLI flag -> `vol_cfg.default_backend` -> `app_cfg.default_backend` -> `Auto`.
pub fn resolve_requested_backend(
    cli_flag: Option<MountBackend>,
    vol_default: Option<MountBackend>,
    app_default: Option<MountBackend>,
) -> MountBackend {
    cli_flag
        .or(vol_default)
        .or(app_default)
        .unwrap_or(MountBackend::Auto)
}

/// Decide the concrete mount backend (`Fskit` vs `Fuse`) from the requested backend, host OS,
/// code-signing entitlements, and FSKit extension status (ADR-0010, ADR-0011).
pub fn select_mount_backend(
    requested: MountBackend,
    platform: HostPlatform,
    entitlements: &EntitlementPreflight,
    extension: &ExtensionStatus,
) -> Result<BackendSelection, String> {
    match platform {
        HostPlatform::Linux | HostPlatform::Other => match requested {
            MountBackend::Auto | MountBackend::Fuse => Ok(BackendSelection {
                backend: SelectedBackend::Fuse,
                fallback_reason: None,
            }),
            MountBackend::Fskit => {
                Err("FSKit backend is only available on macOS 27.0+".to_string())
            }
        },
        HostPlatform::Macos { major_version } => {
            if requested == MountBackend::Fuse {
                return Ok(BackendSelection {
                    backend: SelectedBackend::Fuse,
                    fallback_reason: None,
                });
            }

            let not_ready_reason = if major_version < 27 {
                Some(format!(
                    "macOS {major_version}.x does not support FSKit V3 (requires macOS 27.0+)"
                ))
            } else {
                match entitlements {
                    EntitlementPreflight::Ready { .. } => match extension {
                        ExtensionStatus::Enabled { .. } => None,
                        ExtensionStatus::InstalledDisabled { bundle_id } => Some(format!(
                            "FSKit extension '{bundle_id}' is disabled; enable it in System Settings -> File System Extensions (or run `bottomless doctor --open-settings`)"
                        )),
                        ExtensionStatus::NotInstalled => Some(
                            "BottomlessFS.appex is not installed; install /Applications/Bottomless.app and run `bottomless doctor`"
                                .to_string(),
                        ),
                        ExtensionStatus::Unavailable(reason) => {
                            Some(format!("FSKit extension unavailable ({reason})"))
                        }
                    },
                    EntitlementPreflight::MissingEntitlements(reason) => Some(format!(
                        "CLI binary lacks FSKit entitlements ({reason}); run {MACOS_APP_CLI_PATH} or check `bottomless doctor`"
                    )),
                    EntitlementPreflight::UnsupportedPlatform => {
                        Some("FSKit entitlements unavailable on this platform".to_string())
                    }
                }
            };

            match (requested, not_ready_reason) {
                (_, None) => Ok(BackendSelection {
                    backend: SelectedBackend::Fskit,
                    fallback_reason: None,
                }),
                (MountBackend::Fskit, Some(reason)) => Err(format!(
                    "cannot mount with --backend fskit: {reason} (use --backend fuse as a fallback)"
                )),
                (MountBackend::Auto, Some(reason)) => Ok(BackendSelection {
                    backend: SelectedBackend::Fuse,
                    fallback_reason: Some(format!(
                        "FSKit unavailable ({reason}); falling back to FUSE backend"
                    )),
                }),
                (MountBackend::Fuse, _) => unreachable!(),
            }
        }
    }
}

/// Extract a local directory path from a `file://` remote URI.
pub fn extract_file_remote_dir(remote_uri: &str) -> Option<PathBuf> {
    let rest = remote_uri.strip_prefix("file://")?;
    let path_str = rest.strip_prefix("localhost").unwrap_or(rest);
    if path_str.is_empty() {
        return None;
    }
    Some(PathBuf::from(path_str))
}

/// Build the exact `mount -F -t bottomless -o ... <data_dir> <mountpoint>` argument vector.
///
/// Guarantees no secrets ever appear in `argv`: only the opaque 8-hex bootstrap ID crosses `-o`
/// (the 128-bit nonce is written to a `0600` sibling file unlinked on read, ADR-0011).
pub fn build_fskit_mount_args(spec: &FskitMountArgsSpec) -> Result<Vec<String>, String> {
    if spec.volume_name.is_empty()
        || spec.volume_name.contains(',')
        || spec.volume_name.contains('\0')
    {
        return Err(format!(
            "Volume name '{}' cannot be passed in FSKit mount options",
            spec.volume_name
        ));
    }
    if spec.app_group_id.is_empty()
        || spec.app_group_id.contains(',')
        || spec.app_group_id.contains('\0')
    {
        return Err(format!(
            "App Group identifier '{}' cannot be passed in FSKit mount options",
            spec.app_group_id
        ));
    }
    if spec.keychain_group.is_empty()
        || spec.keychain_group.contains(',')
        || spec.keychain_group.contains('\0')
    {
        return Err(format!(
            "Keychain access group '{}' cannot be passed in FSKit mount options",
            spec.keychain_group
        ));
    }

    let data_dir = spec.data_dir.to_str().ok_or_else(|| {
        format!(
            "data_dir path is not valid UTF-8: {}",
            spec.data_dir.display()
        )
    })?;
    let mountpoint = spec.mountpoint.to_str().ok_or_else(|| {
        format!(
            "mountpoint path is not valid UTF-8: {}",
            spec.mountpoint.display()
        )
    })?;

    let mut opts = Vec::with_capacity(8);
    opts.push(format!("v={}", spec.volume_name));

    if let Some(cfg_str) = spec.config_path.to_str()
        && !cfg_str.contains(',')
        && !cfg_str.contains('\0')
    {
        opts.push(format!("c={cfg_str}"));
    }

    opts.push(format!("g={}", spec.app_group_id));
    opts.push(format!("k={}", spec.keychain_group));

    if !mountpoint.contains(',') && !mountpoint.contains('\0') {
        opts.push(format!("m={mountpoint}"));
    }

    if let Some(ref remote_dir) = spec.file_remote_dir
        && let Some(remote_str) = remote_dir.to_str()
        && !remote_str.contains(',')
        && !remote_str.contains('\0')
    {
        opts.push(format!("r={remote_str}"));
    }

    if let Some(ref id) = spec.bootstrap_id {
        if id.is_empty() || id.contains(',') || id.contains('\0') {
            return Err(
                "bootstrap option token must be non-empty and must not contain commas or NUL"
                    .to_string(),
            );
        }
        opts.push(format!("b={id}"));
    }

    if spec.read_only {
        opts.push("rdonly".to_string());
    }

    Ok(vec![
        "-F".to_string(),
        "-t".to_string(),
        FSKIT_SHORT_NAME.to_string(),
        "-o".to_string(),
        opts.join(","),
        data_dir.to_string(),
        mountpoint.to_string(),
    ])
}

struct LiveIpcCandidate {
    path: PathBuf,
    kind: IpcSocketKind,
}

fn live_ipc_candidates(
    config_dir: Option<PathBuf>,
    volume: &str,
) -> Result<(Vec<LiveIpcCandidate>, EntitlementPreflight), String> {
    let paths = PlatformPaths::resolve(config_dir, None).map_err(|e| e.to_string())?;

    #[cfg(target_os = "macos")]
    let preflight = has_fskit_cli_entitlements(resolve_app_group_id(None).as_deref());
    #[cfg(not(target_os = "macos"))]
    let preflight = EntitlementPreflight::UnsupportedPlatform;

    let mut candidates = Vec::with_capacity(2);

    #[cfg(target_os = "macos")]
    if let EntitlementPreflight::Ready {
        ref app_group_id, ..
    } = preflight
        && let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty())
        && let Ok(ag_sock) = fskit_app_group_socket_path(Path::new(&home), app_group_id, volume)
        && ag_sock.exists()
    {
        candidates.push(LiveIpcCandidate {
            path: ag_sock,
            kind: IpcSocketKind::FskitAppGroup,
        });
    }

    candidates.push(LiveIpcCandidate {
        path: paths.ipc_socket_path(volume),
        kind: IpcSocketKind::FuseDaemon,
    });

    Ok((candidates, preflight))
}

fn missing_fskit_entitlement_error(
    preflight: &EntitlementPreflight,
    volume: &str,
) -> Option<String> {
    #[cfg(target_os = "macos")]
    if matches!(preflight, EntitlementPreflight::MissingEntitlements(_)) && has_active_fskit_mount()
    {
        return Some(format!(
            "Volume '{volume}' appears to be mounted via FSKit, but this CLI binary lacks App Group entitlements to reach its IPC socket; run {MACOS_APP_CLI_PATH} instead"
        ));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (preflight, volume);
    None
}

/// Probe for a live Volume IPC socket across the macOS App Group container (only when the CLI
/// carries valid FSKit entitlements, preventing TCC modals on unbundled builds) and the standard
/// `bottomless-fuse` runtime socket.
pub async fn probe_live_ipc_socket(
    config_dir: Option<PathBuf>,
    volume: &str,
) -> Result<Option<LiveIpcSocket>, String> {
    let (candidates, preflight) = live_ipc_candidates(config_dir, volume)?;
    for candidate in candidates {
        if IpcClient::is_daemon_running(&candidate.path).await {
            return Ok(Some(LiveIpcSocket {
                path: candidate.path,
                kind: candidate.kind,
            }));
        }
    }
    if let Some(err) = missing_fskit_entitlement_error(&preflight, volume) {
        return Err(err);
    }
    Ok(None)
}

/// Single-connect variant of [`probe_live_ipc_socket`] that also queries the daemon's
/// [`StatusReport`] over the same Unix stream connection instead of probing and reconnecting.
pub async fn probe_live_ipc_socket_with_status(
    config_dir: Option<PathBuf>,
    volume: &str,
) -> Result<Option<(LiveIpcSocket, StatusReport)>, String> {
    let (candidates, preflight) = live_ipc_candidates(config_dir, volume)?;
    for candidate in candidates {
        let client = IpcClient::new(&candidate.path);
        if let Ok(report) = client.status().await {
            return Ok(Some((
                LiveIpcSocket {
                    path: candidate.path,
                    kind: candidate.kind,
                },
                report,
            )));
        }
    }
    if let Some(err) = missing_fskit_entitlement_error(&preflight, volume) {
        return Err(err);
    }
    Ok(None)
}

/// Single-connect variant of [`probe_live_ipc_socket`] that queries `IpcRequest::FsMonitor`
/// over the same Unix stream connection instead of probing and reconnecting.
pub async fn probe_live_ipc_socket_with_fsmonitor(
    config_dir: Option<PathBuf>,
    volume: &str,
    since_token: Option<String>,
    prefix: Option<String>,
) -> Result<Option<(LiveIpcSocket, FsMonitorReport)>, String> {
    let (candidates, preflight) = live_ipc_candidates(config_dir, volume)?;
    for candidate in candidates {
        let client = IpcClient::new(&candidate.path);
        if let Ok(report) = client.fsmonitor(since_token.clone(), prefix.clone()).await {
            return Ok(Some((
                LiveIpcSocket {
                    path: candidate.path,
                    kind: candidate.kind,
                },
                report,
            )));
        }
    }
    if let Some(err) = missing_fskit_entitlement_error(&preflight, volume) {
        return Err(err);
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
fn has_active_fskit_mount() -> bool {
    let Ok(output) = ProcessCommand::new("/sbin/mount").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .any(|line| line.contains("(bottomless,") || line.contains("(fskit,"))
}

/// Unmount an FSKit-backed Volume from the unsandboxed CLI by querying its live `mountpoint`
/// over App Group IPC and invoking `unmount_path` directly (ADR-0011).
pub async fn unmount_fskit_volume(volume: &str, socket_path: &Path) -> Result<(), String> {
    let client = IpcClient::new(socket_path);
    let report: StatusReport = client.status().await.map_err(|e| {
        format!("failed to query FSKit Volume '{volume}' status before unmount: {e}")
    })?;
    let mountpoint = report.mountpoint.ok_or_else(|| {
        format!(
            "FSKit Volume '{volume}' did not report its mountpoint; pass the mountpoint path directly to `bottomless unmount <path>`"
        )
    })?;

    let mp = PathBuf::from(&mountpoint);
    tokio::task::spawn_blocking(move || unmount_path(&mp))
        .await
        .map_err(|e| format!("unmount task failed: {e}"))?
        .map_err(|e| e.to_string())?;

    let deadline = Instant::now() + FSKIT_UNMOUNT_WAIT_TIMEOUT;
    let mut unmount_backoff = ReadinessBackoff::new(READINESS_POLL_INITIAL, READINESS_POLL_MAX);
    while Instant::now() < deadline {
        if !IpcClient::is_daemon_running(socket_path).await {
            break;
        }
        let sleep_for = unmount_backoff
            .next_delay()
            .min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }

    println!("Unmounted Bottomless Volume '{volume}' ({mountpoint})");
    Ok(())
}

/// Mount a Volume through macOS FSKit V3 (`mount -F -t bottomless`), performing Tier 1 legacy
/// Keychain migration and Tier 2 one-shot `BootstrapServer` handoff as required (ADR-0011).
#[allow(clippy::too_many_arguments)]
pub async fn run_mount_fskit(
    volume_name: &str,
    vol_cfg: &VolumeConfig,
    config_path: &Path,
    mountpoint: &Path,
    readonly: bool,
    daemon: bool,
    passphrase_env: &str,
    startup_timeout: Duration,
    entitlements: &EntitlementPreflight,
    wait_for_shutdown: impl std::future::Future<Output = Result<(), String>>,
) -> Result<(), String> {
    let EntitlementPreflight::Ready {
        app_group_id,
        keychain_group,
    } = entitlements
    else {
        return Err(format!(
            "FSKit mount requires signed App Group and Keychain entitlements; run {MACOS_APP_CLI_PATH} or use --backend fuse"
        ));
    };

    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "unable to determine HOME directory for App Group container".to_string())?;

    prepare_mountpoint(mountpoint)?;

    let socket_path =
        fskit_app_group_socket_path(&home, app_group_id, volume_name).map_err(|e| e.to_string())?;
    if IpcClient::is_daemon_running(&socket_path).await {
        return Err(format!(
            "Volume '{volume_name}' is already mounted and listening on {}",
            socket_path.display()
        ));
    }

    // Tier 1: transparent one-time copy from legacy macOS login keychain into shared Data
    // Protection Keychain when Keychain mode is configured (preserving the legacy item for FUSE).
    #[cfg(target_os = "macos")]
    if vol_cfg.key_store == KeyStoreConfig::Keychain {
        migrate_legacy_keychain_if_needed(volume_name, vol_cfg, keychain_group)?;
    }

    // Always run one-shot BootstrapServer handoff so the sandboxed `.appex` receives the resolved
    // `VolumeConfig` JSON (even when `/sbin/mount` cannot transport `-c` via `pathOptions`) plus
    // any Tier 2 Keyfile / Env / S3 / B2 credentials without leaking secrets or nonces in `argv`.
    let app_group_dir = home
        .join("Library")
        .join("Group Containers")
        .join(app_group_id);
    let server = BootstrapServer::bind(&app_group_dir)
        .map_err(|e| format!("failed to bind FSKit bootstrap socket: {e}"))?;
    let bootstrap_id = server.bootstrap_id().to_owned();
    let nonce = server.nonce().to_owned();

    let payload = build_bootstrap_payload(
        volume_name,
        vol_cfg,
        config_path,
        mountpoint,
        readonly,
        passphrase_env,
        &nonce,
    )?;

    let spec = FskitMountArgsSpec {
        volume_name: volume_name.to_owned(),
        data_dir: vol_cfg.data_dir.clone(),
        mountpoint: mountpoint.to_path_buf(),
        config_path: config_path.to_path_buf(),
        app_group_id: app_group_id.clone(),
        keychain_group: keychain_group.clone(),
        file_remote_dir: extract_file_remote_dir(&vol_cfg.remote_uri),
        bootstrap_id: Some(bootstrap_id),
        read_only: readonly,
    };
    let mount_args = build_fskit_mount_args(&spec)?;

    let bootstrap_cancel = Arc::new(AtomicBool::new(false));
    let cancel_clone = Arc::clone(&bootstrap_cancel);
    let bootstrap_thread = std::thread::Builder::new()
        .name("bottomless-fskit-bootstrap".to_string())
        .spawn(move || {
            server.serve_once_cancellable(payload, DEFAULT_BOOTSTRAP_TIMEOUT, &cancel_clone)
        })
        .map_err(|e| format!("failed to spawn bootstrap server thread: {e}"))?;

    let mount_res = tokio::task::spawn_blocking(move || {
        ProcessCommand::new("/sbin/mount")
            .args(&mount_args)
            .output()
    })
    .await;

    let mount_output = match mount_res {
        Ok(Ok(output)) => {
            if !output.status.success() {
                bootstrap_cancel.store(true, Ordering::Release);
            }
            output
        }
        Ok(Err(e)) => {
            bootstrap_cancel.store(true, Ordering::Release);
            let _ = tokio::task::spawn_blocking(move || bootstrap_thread.join()).await;
            return Err(format!("failed to invoke /sbin/mount -F: {e}"));
        }
        Err(e) => {
            bootstrap_cancel.store(true, Ordering::Release);
            let _ = tokio::task::spawn_blocking(move || bootstrap_thread.join()).await;
            return Err(format!("mount task failed: {e}"));
        }
    };

    let bootstrap_join = tokio::task::spawn_blocking(move || bootstrap_thread.join()).await;
    let bootstrap_err = match bootstrap_join {
        Ok(Ok(Ok(()))) => None,
        Ok(Ok(Err(BootstrapError::Cancelled))) => None,
        Ok(Ok(Err(err))) => Some(err.to_string()),
        Ok(Err(_panic)) => Some("bootstrap server thread panicked".to_string()),
        Err(join_err) => Some(format!("bootstrap join task failed: {join_err}")),
    };

    if !mount_output.status.success() {
        let stderr = String::from_utf8_lossy(&mount_output.stderr)
            .trim()
            .to_string();
        let stdout = String::from_utf8_lossy(&mount_output.stdout)
            .trim()
            .to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit status {}", mount_output.status)
        };
        let bootstrap_note = bootstrap_err
            .map(|err| format!(" (bootstrap handoff: {err})"))
            .unwrap_or_default();
        return Err(format!(
            "FSKit mount failed for Volume '{volume_name}' at {}: {detail}{bootstrap_note}",
            mountpoint.display()
        ));
    }

    if let Some(err) = bootstrap_err {
        eprintln!("warning: FSKit bootstrap handoff reported an error: {err}");
    }

    // Wait for the App Group IPC socket to become responsive with exponential backoff
    // (2 ms -> 50 ms) so fast mounts settle immediately without a fixed startup delay.
    let client = IpcClient::new(&socket_path);
    let deadline = Instant::now() + startup_timeout;
    let mut ready_report: Option<StatusReport> = None;
    let mut readiness_backoff = ReadinessBackoff::new(READINESS_POLL_INITIAL, READINESS_POLL_MAX);

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Ok(Ok(report)) = tokio::time::timeout(remaining, client.status()).await {
            ready_report = Some(report);
            break;
        }
        let sleep_for = readiness_backoff
            .next_delay()
            .min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }

    let report = ready_report.ok_or_else(|| {
        format!(
            "timed out after {}s waiting for FSKit IPC socket {} to become ready",
            startup_timeout.as_secs(),
            socket_path.display()
        )
    })?;

    let mode = if report.read_only {
        "read-only"
    } else {
        "read-write"
    };

    if daemon {
        println!(
            "Mounted Bottomless Volume '{volume_name}' via FSKit ({mode}) at {}",
            mountpoint.display()
        );
        println!("  IPC Socket: {}", socket_path.display());
        return Ok(());
    }

    println!(
        "Mounted Bottomless Volume '{volume_name}' at {} (FSKit, {mode}, IPC: {}, press Ctrl-C to unmount)",
        mountpoint.display(),
        socket_path.display()
    );

    // Foreground mode: exit 0 cleanly if externally unmounted, or unmount on SIGINT/SIGTERM.
    tokio::pin!(wait_for_shutdown);
    let mut poll_interval = tokio::time::interval(FSKIT_FOREGROUND_POLL_INTERVAL);
    poll_interval.tick().await;

    loop {
        tokio::select! {
            sig_res = &mut wait_for_shutdown => {
                sig_res?;
                let mp = mountpoint.to_path_buf();
                tokio::task::spawn_blocking(move || unmount_path(&mp))
                    .await
                    .map_err(|e| format!("unmount task failed: {e}"))?
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
            _ = poll_interval.tick() => {
                if !IpcClient::is_daemon_running(&socket_path).await {
                    return Ok(());
                }
            }
        }
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn build_bootstrap_payload(
    volume_name: &str,
    vol_cfg: &VolumeConfig,
    config_path: &Path,
    mountpoint: &Path,
    readonly: bool,
    passphrase_env: &str,
    nonce: &str,
) -> Result<BootstrapSecretPayload, String> {
    let mut payload = BootstrapSecretPayload::default();
    payload.nonce = nonce.to_owned();
    payload.volume_name = Some(volume_name.to_owned());
    payload.volume_config_json = Some(
        serde_json::to_string(vol_cfg)
            .map_err(|e| format!("failed to serialize VolumeConfig for FSKit bootstrap: {e}"))?,
    );
    payload.mountpoint = Some(mountpoint.to_path_buf());
    payload.read_only = readonly;
    payload.config_path = Some(config_path.to_path_buf());

    match &vol_cfg.key_store {
        KeyStoreConfig::Keyfile { path } => {
            let passphrase = std::env::var(passphrase_env).map_err(|_| {
                format!("keyfile passphrase environment variable '{passphrase_env}' is not set")
            })?;
            if passphrase.is_empty() {
                return Err(format!(
                    "keyfile passphrase environment variable '{passphrase_env}' must not be empty"
                ));
            }
            let ks = KeyfileKeyStore::new(path.clone(), passphrase);
            let mk = ks.load_master_key(&vol_cfg.volume_id).map_err(|e| {
                format!(
                    "failed to load master key from keyfile '{}': {e}",
                    path.display()
                )
            })?;
            payload.master_key_hex = Some(encode_hex_lower(mk.as_bytes()));

            if vol_cfg.remote_uri.starts_with("gdrive://") {
                let account = OpenDalRemoteStore::resolve_gdrive_keystore_account(
                    &vol_cfg.remote_uri,
                    vol_cfg.gdrive_account.as_deref(),
                    Some(volume_name),
                );
                if let Ok(secret) = ks.load_secret(&account) {
                    payload.gdrive_creds_json = Some(secret);
                }
            }
        }
        KeyStoreConfig::Env => {
            let ks = EnvKeyStore::from_env();
            let mk = ks
                .load_master_key(&vol_cfg.volume_id)
                .map_err(|e| format!("failed to load master key from environment: {e}"))?;
            payload.master_key_hex = Some(encode_hex_lower(mk.as_bytes()));
        }
        KeyStoreConfig::Keychain => {}
    }

    if vol_cfg.remote_uri.starts_with("s3://") || vol_cfg.remote_uri.starts_with("b2://") {
        let (access_key, secret_key, session_token) = resolve_aws_credentials();
        payload.s3_access_key_id = access_key;
        payload.s3_secret_access_key = secret_key;
        payload.s3_session_token = session_token;
        payload.s3_region = std::env::var("AWS_REGION")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("AWS_DEFAULT_REGION")
                    .ok()
                    .filter(|s| !s.is_empty())
            });
        payload.s3_endpoint = std::env::var("AWS_ENDPOINT_URL")
            .ok()
            .filter(|s| !s.is_empty());
    }

    Ok(payload)
}

fn resolve_aws_credentials() -> (Option<String>, Option<String>, Option<String>) {
    let env_access = std::env::var("AWS_ACCESS_KEY_ID")
        .ok()
        .filter(|s| !s.is_empty());
    let env_secret = std::env::var("AWS_SECRET_ACCESS_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let env_token = std::env::var("AWS_SESSION_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());

    if env_access.is_some() || env_secret.is_some() {
        return (env_access, env_secret, env_token);
    }

    let profile = std::env::var("AWS_PROFILE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string());
    let creds_path = std::env::var_os("AWS_SHARED_CREDENTIALS_FILE")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".aws").join("credentials"))
        });

    let Some(path) = creds_path else {
        return (None, None, None);
    };
    let Ok(mut contents) = std::fs::read_to_string(&path) else {
        return (None, None, None);
    };

    let result = parse_aws_credentials_ini(&contents, &profile);
    contents.zeroize();
    result
}

fn parse_aws_credentials_ini(
    contents: &str,
    profile: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let target_header = format!("[{profile}]");
    let mut in_section = false;
    let mut access_key = None;
    let mut secret_key = None;
    let mut session_token = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == target_header;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match key {
                "aws_access_key_id" => access_key = Some(val.to_owned()),
                "aws_secret_access_key" => secret_key = Some(val.to_owned()),
                "aws_session_token" => session_token = Some(val.to_owned()),
                _ => {}
            }
        }
    }

    (access_key, secret_key, session_token)
}

#[cfg(target_os = "macos")]
fn migrate_legacy_keychain_if_needed(
    volume_name: &str,
    vol_cfg: &VolumeConfig,
    keychain_group: &str,
) -> Result<(), String> {
    use bottomless_core::keystore::{KeyStoreError, OsKeychainKeyStore};
    use bottomless_core::macos_sandbox::DataProtectionKeyStore;

    let dp_store = DataProtectionKeyStore::new(keychain_group);
    let legacy_store = OsKeychainKeyStore::new();

    match dp_store.load_master_key(&vol_cfg.volume_id) {
        Ok(_) => {}
        Err(KeyStoreError::NotFound(_)) => {
            if let Ok(master_key) = legacy_store.load_master_key(&vol_cfg.volume_id) {
                dp_store
                    .store_master_key(&vol_cfg.volume_id, &master_key)
                    .map_err(|e| {
                        format!("failed to copy Volume master key to Data Protection Keychain: {e}")
                    })?;
            }
        }
        Err(err) => {
            return Err(format!(
                "failed to query Data Protection Keychain for Volume '{volume_name}': {err}"
            ));
        }
    }

    if vol_cfg.remote_uri.starts_with("gdrive://") {
        let account = OpenDalRemoteStore::resolve_gdrive_keystore_account(
            &vol_cfg.remote_uri,
            vol_cfg.gdrive_account.as_deref(),
            Some(volume_name),
        );
        match dp_store.load_secret(&account) {
            Ok(mut existing) => {
                if let Ok(mut legacy) = legacy_store.load_secret(&account) {
                    let differs = existing != legacy;
                    existing.zeroize();
                    if differs {
                        let res = dp_store.store_secret(&account, &legacy);
                        legacy.zeroize();
                        res.map_err(|e| {
                            format!(
                                "failed to sync Google Drive OAuth secret '{account}' to Data Protection Keychain: {e}"
                            )
                        })?;
                    } else {
                        legacy.zeroize();
                    }
                } else {
                    existing.zeroize();
                }
            }
            Err(KeyStoreError::SecretNotFound(_)) => {
                if let Ok(mut secret) = legacy_store.load_secret(&account) {
                    let res = dp_store.store_secret(&account, &secret);
                    secret.zeroize();
                    res.map_err(|e| {
                        format!(
                            "failed to copy Google Drive OAuth secret '{account}' to Data Protection Keychain: {e}"
                        )
                    })?;
                }
            }
            Err(err) => {
                return Err(format!(
                    "failed to query Data Protection Keychain for secret '{account}': {err}"
                ));
            }
        }
    }

    Ok(())
}

/// Per-Volume non-interactive `KeyStore` check result reported by `bottomless doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeKeyStoreDiagnostic {
    pub volume: String,
    pub backend: String,
    pub ok: bool,
    pub detail: String,
}

/// Non-interactive `KeyStore` health summary reported by `bottomless doctor`.
///
/// Strictly avoids secret read/write APIs that would trigger OS Keychain or Secret Service GUI
/// prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyStoreHealth {
    pub ok: bool,
    pub os_keychain_available: bool,
    pub os_keychain_detail: String,
    pub config_path: PathBuf,
    pub config_present: bool,
    pub volumes: Vec<VolumeKeyStoreDiagnostic>,
}

/// Platform-specific FUSE diagnostics reported by `bottomless doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseDiagnostic {
    pub available: bool,
    pub summary: String,
    pub macfuse_version: Option<String>,
    pub noappledouble_ready: Option<bool>,
    pub macfuse_extension: Option<ExtensionStatus>,
    pub uninstalled_cask_pkg: Option<PathBuf>,
    pub install_hint: Option<String>,
    pub dev_fuse_exists: Option<bool>,
    pub dev_fuse_rw: Option<bool>,
    pub dev_fuse_error: Option<String>,
    pub fusermount3_path: Option<PathBuf>,
    pub fusermount_path: Option<PathBuf>,
}

/// Structured report produced by `bottomless doctor` (serialized verbatim under `--json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub platform: String,
    pub cli_binary: String,
    pub entitlements: String,
    pub fskit_extension: ExtensionStatus,
    pub app_group_ipc: String,
    pub fuse: FuseDiagnostic,
    pub keystore: KeyStoreHealth,
    pub auto_backend: String,
    pub auto_backend_reason: Option<String>,
    pub settings_deep_link: Option<String>,
    pub hints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NaturalSegment {
    Text(String),
    Number(u128),
}

fn natural_sort_key(input: &str) -> Vec<NaturalSegment> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let digits = &input[start..i];
            if let Ok(n) = digits.parse::<u128>() {
                out.push(NaturalSegment::Number(n));
            } else {
                out.push(NaturalSegment::Text(digits.to_owned()));
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_digit() {
                i += 1;
            }
            out.push(NaturalSegment::Text(input[start..i].to_ascii_lowercase()));
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct VersionSortKey {
    numeric_parts: Vec<u128>,
    is_stable: bool,
    remainder: Vec<NaturalSegment>,
}

fn cask_version_sort_key(version_dir_name: &str) -> VersionSortKey {
    let trimmed = version_dir_name.trim().trim_start_matches(['v', 'V']);
    let mut numeric_parts = Vec::new();
    let mut rest = trimmed;
    loop {
        let digit_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_end == 0 {
            break;
        }
        let Ok(num) = rest[..digit_end].parse::<u128>() else {
            break;
        };
        numeric_parts.push(num);
        rest = &rest[digit_end..];
        if let Some(after_dot) = rest.strip_prefix('.')
            && after_dot.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            rest = after_dot;
        } else {
            break;
        }
    }
    let is_stable = rest.is_empty();
    let remainder = natural_sort_key(rest);
    VersionSortKey {
        numeric_parts,
        is_stable,
        remainder,
    }
}

/// Scan Homebrew Caskroom directories for an unpacked `macFUSE *.pkg` installer left behind when
/// `brew install --cask macfuse` downloaded the cask without completing the root `.pkg` install.
pub fn find_uninstalled_macfuse_cask_pkg(caskroom_roots: &[&Path]) -> Option<PathBuf> {
    let mut candidates: Vec<(VersionSortKey, Vec<NaturalSegment>, PathBuf)> = Vec::new();
    for root in caskroom_roots {
        let macfuse_dir = root.join("macfuse");
        let Ok(versions) = std::fs::read_dir(&macfuse_dir) else {
            continue;
        };
        for ver_entry in versions.flatten() {
            let ver_path = ver_entry.path();
            if !ver_path.is_dir() {
                continue;
            }
            let ver_name = ver_entry.file_name().to_string_lossy().into_owned();
            let ver_key = cask_version_sort_key(&ver_name);
            for search_dir in [ver_path.join("Extras"), ver_path.clone()] {
                let Ok(files) = std::fs::read_dir(&search_dir) else {
                    continue;
                };
                for file in files.flatten() {
                    let path = file.path();
                    if path.is_file()
                        && let Some(name) = path.file_name().and_then(|n| n.to_str())
                        && name.to_ascii_lowercase().contains("macfuse")
                        && name.to_ascii_lowercase().ends_with(".pkg")
                    {
                        candidates.push((ver_key.clone(), natural_sort_key(name), path));
                    }
                }
            }
        }
    }
    candidates.sort();
    candidates.pop().map(|(_, _, path)| path)
}

fn find_executable_in_paths(name: &str, search_paths: &[PathBuf]) -> Option<PathBuf> {
    for dir in search_paths {
        let candidate = dir.join(name);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&candidate)
                    && meta.permissions().mode() & 0o111 != 0
                {
                    return Some(candidate);
                }
            }
            #[cfg(not(unix))]
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// Diagnose Linux `/dev/fuse` R/W permissions and `fusermount3`/`fusermount` availability at
/// injectable paths (purely testable on any OS).
pub fn diagnose_linux_fuse_at(dev_fuse: &Path, path_env: Option<&OsStr>) -> FuseDiagnostic {
    let dev_fuse_exists = dev_fuse.exists();
    let (dev_fuse_rw, dev_fuse_error) = if !dev_fuse_exists {
        (false, Some(format!("{} not found", dev_fuse.display())))
    } else {
        match OpenOptions::new().read(true).write(true).open(dev_fuse) {
            Ok(_) => (true, None),
            Err(err) => {
                let detail = match err.raw_os_error() {
                    #[cfg(unix)]
                    Some(libc::EACCES | libc::EPERM) => format!(
                        "permission denied opening {} R/W ({err}); check device permissions or `fuse` group membership",
                        dev_fuse.display()
                    ),
                    _ => format!("failed to open {} R/W: {err}", dev_fuse.display()),
                };
                (false, Some(detail))
            }
        }
    };

    let mut search_dirs: Vec<PathBuf> = path_env
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();
    for fallback in ["/usr/bin", "/bin", "/usr/local/bin"] {
        let pb = PathBuf::from(fallback);
        if !search_dirs.contains(&pb) {
            search_dirs.push(pb);
        }
    }

    let fusermount3_path = find_executable_in_paths("fusermount3", &search_dirs);
    let fusermount_path = find_executable_in_paths("fusermount", &search_dirs);

    let has_helper = fusermount3_path.is_some() || fusermount_path.is_some();
    let available = dev_fuse_exists && dev_fuse_rw && has_helper;
    let helper_summary = if let Some(ref p) = fusermount3_path {
        format!("fusermount3={}", p.display())
    } else if let Some(ref p) = fusermount_path {
        format!("fusermount={}", p.display())
    } else {
        "fusermount3/fusermount missing".to_string()
    };

    let summary = if available {
        format!("available ({} R/W, {helper_summary})", dev_fuse.display())
    } else if !dev_fuse_exists {
        format!(
            "unavailable ({} missing; {helper_summary})",
            dev_fuse.display()
        )
    } else if !dev_fuse_rw {
        format!(
            "unavailable ({}; {helper_summary})",
            dev_fuse_error.as_deref().unwrap_or("cannot open R/W")
        )
    } else {
        format!(
            "unavailable ({} R/W, but {helper_summary})",
            dev_fuse.display()
        )
    };

    let install_hint = if !available {
        Some("Install FUSE3 (`sudo apt-get install fuse3` on Debian/Ubuntu, `sudo dnf install fuse3` on Fedora) and ensure `/dev/fuse` is readable and writable.".to_string())
    } else {
        None
    };

    FuseDiagnostic {
        available,
        summary,
        macfuse_version: None,
        noappledouble_ready: None,
        macfuse_extension: None,
        uninstalled_cask_pkg: None,
        install_hint,
        dev_fuse_exists: Some(dev_fuse_exists),
        dev_fuse_rw: Some(dev_fuse_rw),
        dev_fuse_error,
        fusermount3_path,
        fusermount_path,
    }
}

fn diagnose_fuse_host() -> FuseDiagnostic {
    #[cfg(target_os = "macos")]
    {
        let macfuse_ext = query_pluginkit_extension_status(MACFUSE_FSKIT_EXTENSION_BUNDLE_ID);
        match preflight_macos() {
            Ok(ver) => {
                let noappledouble_ready = ver >= NOAPPLEDOUBLE_MACFUSE_VERSION;
                let ext_ok = matches!(macfuse_ext, ExtensionStatus::Enabled { .. });
                let ext_label = format_extension(&macfuse_ext);
                let nad_label = if noappledouble_ready {
                    "noappledouble ready"
                } else {
                    "noappledouble requires >= 5.6.0"
                };
                let summary = format!("macFUSE {ver} ({nad_label}; extension {ext_label})");
                let install_hint = match &macfuse_ext {
                    ExtensionStatus::InstalledDisabled { .. } => Some(format!(
                        "Enable macFUSE File System Extension: run `bottomless doctor --open-settings` or `open \"{FSKIT_EXTENSION_SETTINGS_URL}\"`"
                    )),
                    ExtensionStatus::NotInstalled => Some(
                        "Reinstall macFUSE 5.5+ (`brew install --cask macfuse`) and enable its File System Extension.".to_string(),
                    ),
                    _ => None,
                };
                FuseDiagnostic {
                    available: ext_ok,
                    summary,
                    macfuse_version: Some(ver.to_string()),
                    noappledouble_ready: Some(noappledouble_ready),
                    macfuse_extension: Some(macfuse_ext),
                    uninstalled_cask_pkg: None,
                    install_hint,
                    dev_fuse_exists: None,
                    dev_fuse_rw: None,
                    dev_fuse_error: None,
                    fusermount3_path: None,
                    fusermount_path: None,
                }
            }
            Err(err) => {
                let cask_roots: Vec<&Path> = DEFAULT_HOMEBREW_CASKROOM_PATHS
                    .iter()
                    .map(Path::new)
                    .collect();
                let pkg = find_uninstalled_macfuse_cask_pkg(&cask_roots);
                let (summary, install_hint) = if let Some(ref pkg_path) = pkg {
                    let cmd = format!("sudo installer -pkg \"{}\" -target /", pkg_path.display());
                    (
                        format!(
                            "not installed (uninstalled Homebrew Caskroom installer found at {})",
                            pkg_path.display()
                        ),
                        Some(format!(
                            "Complete macFUSE installation by running:\n  {cmd}"
                        )),
                    )
                } else {
                    (
                        format!("unavailable ({err})"),
                        Some("Install macFUSE 5.5+: `brew install --cask macfuse`".to_string()),
                    )
                };
                FuseDiagnostic {
                    available: false,
                    summary,
                    macfuse_version: None,
                    noappledouble_ready: None,
                    macfuse_extension: Some(macfuse_ext),
                    uninstalled_cask_pkg: pkg,
                    install_hint,
                    dev_fuse_exists: None,
                    dev_fuse_rw: None,
                    dev_fuse_error: None,
                    fusermount3_path: None,
                    fusermount_path: None,
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        diagnose_linux_fuse_at(Path::new("/dev/fuse"), std::env::var_os("PATH").as_deref())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        FuseDiagnostic {
            available: false,
            summary: "unsupported platform".to_string(),
            macfuse_version: None,
            noappledouble_ready: None,
            macfuse_extension: None,
            uninstalled_cask_pkg: None,
            install_hint: None,
            dev_fuse_exists: None,
            dev_fuse_rw: None,
            dev_fuse_error: None,
            fusermount3_path: None,
            fusermount_path: None,
        }
    }
}

/// Strictly non-interactive `KeyStore` health check.
///
/// Never invokes OS Keychain or Secret Service secret read/write APIs (zero GUI prompts).
/// Inspects platform backend availability heuristically plus each configured Volume's keyfile
/// existence/`0600` permissions or `BOTTOMLESS_RECOVERY_KEY` presence.
pub fn probe_keystore_health_noninteractive(config_dir: Option<PathBuf>) -> KeyStoreHealth {
    let config_path = PlatformPaths::resolve(config_dir, None)
        .map(|p| p.config_file())
        .unwrap_or_else(|_| PathBuf::from("config.toml"));
    let recovery_key_set = std::env::var_os(RECOVERY_KEY_ENV_VAR).is_some_and(|v| !v.is_empty());

    #[cfg(target_os = "macos")]
    let (os_ok, os_detail) = {
        let login_kc = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Library/Keychains/login.keychain-db"));
        if login_kc.as_deref().is_some_and(Path::exists) {
            (
                true,
                "macOS Keychain available (not queried non-interactively)".to_string(),
            )
        } else {
            (
                Path::new("/usr/bin/security").exists(),
                "macOS Keychain CLI present (login.keychain-db not detected; not queried non-interactively)"
                    .to_string(),
            )
        }
    };
    #[cfg(target_os = "linux")]
    let (os_ok, os_detail) = {
        let dbus_env = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        let runtime_bus = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("bus"))
            .is_some_and(|p| p.exists());
        if dbus_env || runtime_bus {
            (
                true,
                "Linux D-Bus session bus detected for Secret Service (not queried non-interactively)"
                    .to_string(),
            )
        } else {
            (
                false,
                "no D-Bus session bus detected (headless host: use `--key-store keyfile` or `--key-store env`)"
                    .to_string(),
            )
        }
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (os_ok, os_detail) = (
        false,
        "OS keychain probe unsupported on this platform".to_string(),
    );

    probe_keystore_health_with(&config_path, recovery_key_set, os_ok, os_detail)
}

/// Pure testable implementation of [`probe_keystore_health_noninteractive`].
pub fn probe_keystore_health_with(
    config_path: &Path,
    recovery_key_set: bool,
    os_keychain_available: bool,
    os_keychain_detail: String,
) -> KeyStoreHealth {
    let config_present = config_path.exists();
    let mut volumes = Vec::new();
    let mut overall_ok = true;

    if config_present {
        match AppConfig::load(config_path) {
            Ok(app_cfg) => {
                for (name, vol) in &app_cfg.volumes {
                    let diag = match &vol.key_store {
                        KeyStoreConfig::Keychain => VolumeKeyStoreDiagnostic {
                            volume: name.clone(),
                            backend: "keychain".to_string(),
                            ok: os_keychain_available,
                            detail: if os_keychain_available {
                                "OS keychain configured (secret access skipped non-interactively)"
                                    .to_string()
                            } else {
                                "OS keychain configured, but no active keychain/Secret Service session detected"
                                    .to_string()
                            },
                        },
                        KeyStoreConfig::Keyfile { path } => diagnose_keyfile(name, path),
                        KeyStoreConfig::Env => VolumeKeyStoreDiagnostic {
                            volume: name.clone(),
                            backend: "env".to_string(),
                            ok: recovery_key_set,
                            detail: if recovery_key_set {
                                format!("{RECOVERY_KEY_ENV_VAR} is set")
                            } else {
                                format!("{RECOVERY_KEY_ENV_VAR} is not set")
                            },
                        },
                    };
                    if !diag.ok {
                        overall_ok = false;
                    }
                    volumes.push(diag);
                }
            }
            Err(err) => {
                overall_ok = false;
                volumes.push(VolumeKeyStoreDiagnostic {
                    volume: "<config>".to_string(),
                    backend: "config".to_string(),
                    ok: false,
                    detail: format!("failed to load {}: {err}", config_path.display()),
                });
            }
        }
    }

    KeyStoreHealth {
        ok: overall_ok,
        os_keychain_available,
        os_keychain_detail,
        config_path: config_path.to_path_buf(),
        config_present,
        volumes,
    }
}

fn diagnose_keyfile(volume: &str, path: &Path) -> VolumeKeyStoreDiagnostic {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return VolumeKeyStoreDiagnostic {
                    volume: volume.to_owned(),
                    backend: "keyfile".to_string(),
                    ok: false,
                    detail: format!(
                        "keyfile '{}' must be a regular file (not a symlink)",
                        path.display()
                    ),
                };
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o600 {
                    return VolumeKeyStoreDiagnostic {
                        volume: volume.to_owned(),
                        backend: "keyfile".to_string(),
                        ok: false,
                        detail: format!(
                            "keyfile '{}' has overly permissive mode {:04o} (expected 0600; run `chmod 600 \"{}\"`)",
                            path.display(),
                            mode,
                            path.display()
                        ),
                    };
                }
            }
            VolumeKeyStoreDiagnostic {
                volume: volume.to_owned(),
                backend: "keyfile".to_string(),
                ok: true,
                detail: format!("keyfile '{}' present (0600)", path.display()),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => VolumeKeyStoreDiagnostic {
            volume: volume.to_owned(),
            backend: "keyfile".to_string(),
            ok: false,
            detail: format!("keyfile '{}' not found", path.display()),
        },
        Err(err) => VolumeKeyStoreDiagnostic {
            volume: volume.to_owned(),
            backend: "keyfile".to_string(),
            ok: false,
            detail: format!("failed to inspect keyfile '{}': {err}", path.display()),
        },
    }
}

/// Collect full host diagnostics for `bottomless doctor` (usable by CLI, `--json`, and `setup`).
pub fn collect_doctor_report(config_dir: Option<PathBuf>) -> DoctorReport {
    let platform = detect_host_platform();
    let expected_group = resolve_app_group_id(None);
    let entitlements = has_fskit_cli_entitlements(expected_group.as_deref());
    let extension = query_fskit_extension_status(FSKIT_EXTENSION_BUNDLE_ID_SUFFIX);
    let auto_selection =
        select_mount_backend(MountBackend::Auto, platform, &entitlements, &extension);

    let exe_display = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "<unknown>".to_string());

    let app_group_ipc = match &entitlements {
        EntitlementPreflight::Ready { app_group_id, .. } => check_app_group_sun_path(app_group_id),
        _ => {
            if let Some(ref group_id) = expected_group {
                format!("{} (unentitled binary)", check_app_group_sun_path(group_id))
            } else {
                "n/a".to_string()
            }
        }
    };

    let fuse = diagnose_fuse_host();
    let keystore = probe_keystore_health_noninteractive(config_dir);

    let (auto_backend, auto_backend_reason) = match auto_selection {
        Ok(sel) => {
            let name = match sel.backend {
                SelectedBackend::Fskit => "fskit".to_string(),
                SelectedBackend::Fuse => "fuse".to_string(),
            };
            (name, sel.fallback_reason)
        }
        Err(err) => ("unavailable".to_string(), Some(err)),
    };

    let fskit_disabled = matches!(extension, ExtensionStatus::InstalledDisabled { .. });
    let macfuse_disabled = matches!(
        fuse.macfuse_extension,
        Some(ExtensionStatus::InstalledDisabled { .. })
    );

    let mut hints = Vec::new();
    let settings_deep_link = if fskit_disabled || macfuse_disabled {
        hints.push(format!(
            "Enable disabled File System Extension(s): run `bottomless doctor --open-settings` or:\n  open \"{FSKIT_EXTENSION_SETTINGS_URL}\""
        ));
        Some(FSKIT_EXTENSION_SETTINGS_URL.to_string())
    } else {
        None
    };

    if let Some(ref hint) = fuse.install_hint
        && !hints.iter().any(|h| {
            h.contains(FSKIT_EXTENSION_SETTINGS_URL) && hint.contains(FSKIT_EXTENSION_SETTINGS_URL)
        })
    {
        hints.push(hint.clone());
    }

    for vol in &keystore.volumes {
        if !vol.ok {
            hints.push(format!("KeyStore ({}): {}", vol.volume, vol.detail));
        }
    }

    DoctorReport {
        platform: format_platform(platform),
        cli_binary: exe_display,
        entitlements: format_entitlements(&entitlements),
        fskit_extension: extension,
        app_group_ipc,
        fuse,
        keystore,
        auto_backend,
        auto_backend_reason,
        settings_deep_link,
        hints,
    }
}

/// Format a [`DoctorReport`] for human-readable terminal display.
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str("Bottomless Doctor\n");
    out.push_str(&format!("  Platform:          {}\n", report.platform));
    out.push_str(&format!("  CLI Binary:        {}\n", report.cli_binary));
    out.push_str(&format!("  Entitlements:      {}\n", report.entitlements));
    out.push_str(&format!(
        "  FSKit Extension:   {}\n",
        format_extension(&report.fskit_extension)
    ));
    out.push_str(&format!("  App Group IPC:     {}\n", report.app_group_ipc));
    out.push_str(&format!("  FUSE Fallback:     {}\n", report.fuse.summary));
    if let Some(ref macfuse_ext) = report.fuse.macfuse_extension {
        out.push_str(&format!(
            "  macFUSE FSKit Ext: {}\n",
            format_extension(macfuse_ext)
        ));
    }
    out.push_str(&format!(
        "  KeyStore:          {}\n",
        report.keystore.os_keychain_detail
    ));
    for vol in &report.keystore.volumes {
        let status = if vol.ok { "ok" } else { "WARN" };
        out.push_str(&format!(
            "    - {} [{}]: {} ({})\n",
            vol.volume, vol.backend, status, vol.detail
        ));
    }
    if let Some(ref reason) = report.auto_backend_reason {
        out.push_str(&format!(
            "  Auto Backend:      {} ({reason})\n",
            report.auto_backend
        ));
    } else {
        out.push_str(&format!("  Auto Backend:      {}\n", report.auto_backend));
    }
    if !report.hints.is_empty() {
        out.push('\n');
        out.push_str("Actionable Hints:\n");
        for hint in &report.hints {
            out.push_str(&format!("  - {hint}\n"));
        }
    }
    out
}

/// Run `bottomless doctor`: print platform, entitlement, FSKit extension, macFUSE/FUSE3,
/// non-interactive KeyStore health, and App Group `sun_path` diagnostics.
pub fn run_doctor(
    open_settings: bool,
    config_dir: Option<PathBuf>,
    json: bool,
) -> Result<(), String> {
    let report = collect_doctor_report(config_dir);

    if json {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize doctor report: {e}"))?;
        println!("{rendered}");
    } else {
        print!("{}", format_doctor_report(&report));
    }

    if open_settings {
        open_fskit_extension_settings()?;
        if !json {
            println!("Opened File System Extensions settings.");
        }
    }

    Ok(())
}

fn format_platform(platform: HostPlatform) -> String {
    match platform {
        HostPlatform::Linux => "Linux".to_string(),
        HostPlatform::Macos { major_version } if major_version > 0 => {
            format!("macOS {major_version}.x")
        }
        HostPlatform::Macos { .. } => "macOS (version unknown)".to_string(),
        HostPlatform::Other => std::env::consts::OS.to_string(),
    }
}

fn format_entitlements(entitlements: &EntitlementPreflight) -> String {
    match entitlements {
        EntitlementPreflight::Ready {
            app_group_id,
            keychain_group,
        } => format!("ready (app_group={app_group_id}, keychain_group={keychain_group})"),
        EntitlementPreflight::MissingEntitlements(reason) => format!("missing ({reason})"),
        EntitlementPreflight::UnsupportedPlatform => "n/a (non-macOS)".to_string(),
    }
}

fn format_extension(extension: &ExtensionStatus) -> String {
    match extension {
        ExtensionStatus::Enabled { bundle_id } => format!("enabled ({bundle_id})"),
        ExtensionStatus::InstalledDisabled { bundle_id } => {
            format!("installed, disabled ({bundle_id})")
        }
        ExtensionStatus::NotInstalled => "not installed".to_string(),
        ExtensionStatus::Unavailable(reason) => format!("unavailable ({reason})"),
    }
}

fn check_app_group_sun_path(app_group_id: &str) -> String {
    let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) else {
        return "unable to determine HOME".to_string();
    };
    match fskit_app_group_socket_path(Path::new(&home), app_group_id, "sample") {
        Ok(path) => {
            let len = path.as_os_str().as_encoded_bytes().len();
            format!(
                "ok ({len}/{MAX_FSKIT_SOCKET_PATH_BYTES} bytes, container group={app_group_id})"
            )
        }
        Err(err) => format!("error ({err})"),
    }
}

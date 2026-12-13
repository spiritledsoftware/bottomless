//! Self-upgrade support for `bottomless upgrade`.
//!
//! Supports:
//! - Standalone / `install.sh` binaries: resolves the latest GitHub Release tag (or an explicit
//!   `--version`), downloads the platform tarball, verifies its SHA-256 digest before extracting,
//!   extracts only `bottomless-<tag>-<target>/bin/bottomless`, smoke-tests `<staged> --version`,
//!   and atomically renames it over the executable.
//! - Homebrew installs (`.../Cellar/bottomless/...`): delegates to
//!   `brew upgrade spiritledsoftware/tap/bottomless`.
//! - Cargo installs (`$CARGO_HOME/bin/bottomless`): delegates to `cargo install` (rebuilding from
//!   the recorded local path or installing the target git tag), unless `--from-release` is passed.
//! - macOS `.app` bundles (`*.app/Contents/MacOS/bottomless`): refuses in-place replacement to
//!   avoid breaking the `.app` / `BottomlessFS.appex` code signature.
//! - Live mount detection: checks configured Volumes via IPC and prints restart instructions when
//!   running daemons remain on the previous binary.

use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use bottomless_core::config::{AppConfig, PlatformPaths};
use bottomless_core::ipc::{IpcClient, IpcRequest, StatusReport};
use flate2::read::GzDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::fskit::probe_live_ipc_socket;

pub const DEFAULT_REPO: &str = "spiritledsoftware/bottomless";
pub const DEFAULT_LATEST_URL: &str =
    "https://github.com/spiritledsoftware/bottomless/releases/latest";
pub const DEFAULT_DOWNLOAD_BASE: &str =
    "https://github.com/spiritledsoftware/bottomless/releases/download";
const DEFAULT_GIT_REPO_URL: &str = "https://github.com/spiritledsoftware/bottomless";
const HOMEBREW_FORMULA: &str = "spiritledsoftware/tap/bottomless";

const MAX_TARBALL_BYTES: usize = 128 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

static STAGE_NONCE: AtomicU64 = AtomicU64::new(0);

/// Parsed SemVer 2.0.0 version (without leading `v`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    /// Parse a version string with an optional leading `v` (e.g. `v0.1.1`, `0.1.1`, `v0.2.0-rc.1`).
    ///
    /// Rejects path separators, whitespace, and characters outside `[A-Za-z0-9.-]`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let s = trimmed.strip_prefix('v').unwrap_or(trimmed);
        if s.is_empty()
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(format!("invalid version '{raw}'"));
        }

        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => {
                if p.is_empty() || p.split('.').any(str::is_empty) {
                    return Err(format!("invalid prerelease in version '{raw}'"));
                }
                (c, Some(p.to_owned()))
            }
            None => (s, None),
        };

        let mut parts = core.split('.');
        let major_s = parts
            .next()
            .ok_or_else(|| format!("invalid version '{raw}'"))?;
        let minor_s = parts
            .next()
            .ok_or_else(|| format!("invalid version '{raw}'"))?;
        let patch_s = parts
            .next()
            .ok_or_else(|| format!("invalid version '{raw}'"))?;
        if parts.next().is_some() {
            return Err(format!(
                "invalid version '{raw}': expected major.minor.patch"
            ));
        }

        let major = parse_numeric_part(major_s, raw)?;
        let minor = parse_numeric_part(minor_s, raw)?;
        let patch = parse_numeric_part(patch_s, raw)?;
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    /// Canonical GitHub release tag with leading `v` (e.g. `v0.1.1`).
    pub fn tag(&self) -> String {
        format!("v{self}")
    }
}

fn parse_numeric_part(part: &str, full: &str) -> Result<u64, String> {
    if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
        return Err(format!("invalid numeric segment '{part}' in '{full}'"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("invalid numeric segment '{part}' in '{full}'"))
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut a_parts = a.split('.');
    let mut b_parts = b.split('.');
    loop {
        match (a_parts.next(), b_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ap), Some(bp)) => {
                let ord = match (ap.parse::<u64>(), bp.parse::<u64>()) {
                    (Ok(an), Ok(bn)) => an.cmp(&bn),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => ap.cmp(bp),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Origin recorded by `cargo install` in `$CARGO_HOME/.crates2.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CargoInstallSource {
    LocalPath(PathBuf),
    Git { url: String },
    CratesIo,
    Unknown,
}

/// How the currently executing `bottomless` binary was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallMethod {
    Standalone {
        exe_path: PathBuf,
    },
    Homebrew {
        cellar_path: PathBuf,
    },
    Cargo {
        exe_path: PathBuf,
        source: CargoInstallSource,
    },
    MacOsAppBundle {
        app_path: PathBuf,
    },
}

impl InstallMethod {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Standalone { .. } => "standalone",
            Self::Homebrew { .. } => "homebrew",
            Self::Cargo { .. } => "cargo",
            Self::MacOsAppBundle { .. } => "macos_app_bundle",
        }
    }

    pub fn exe_path(&self) -> &Path {
        match self {
            Self::Standalone { exe_path } | Self::Cargo { exe_path, .. } => exe_path,
            Self::Homebrew { cellar_path } => cellar_path,
            Self::MacOsAppBundle { app_path } => app_path,
        }
    }
}

/// Detect how `exe_path` was installed, consulting `cargo_home` (typically `$CARGO_HOME` or
/// `~/.cargo`) to inspect `.crates2.json` for Cargo installs.
pub fn detect_install_method(exe_path: &Path, cargo_home: Option<&Path>) -> InstallMethod {
    let resolved = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());

    if let Some(app_path) = find_macos_app_bundle(&resolved) {
        return InstallMethod::MacOsAppBundle { app_path };
    }

    if is_homebrew_cellar_path(&resolved) {
        return InstallMethod::Homebrew {
            cellar_path: resolved,
        };
    }

    if let Some(ch) = cargo_home {
        let cargo_bin = ch.join("bin");
        let resolved_cargo_bin = fs::canonicalize(&cargo_bin).unwrap_or(cargo_bin);
        if resolved.parent() == Some(resolved_cargo_bin.as_path()) {
            let source = parse_cargo_install_source(&ch.join(".crates2.json"))
                .unwrap_or(CargoInstallSource::Unknown);
            return InstallMethod::Cargo {
                exe_path: resolved,
                source,
            };
        }
    }

    InstallMethod::Standalone { exe_path: resolved }
}

fn find_macos_app_bundle(path: &Path) -> Option<PathBuf> {
    let comps: Vec<_> = path.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        if let Component::Normal(name) = comp
            && name.to_string_lossy().ends_with(".app")
            && matches!(comps.get(idx + 1), Some(Component::Normal(c)) if *c == "Contents")
            && matches!(comps.get(idx + 2), Some(Component::Normal(c)) if *c == "MacOS")
        {
            let mut app = PathBuf::new();
            for c in &comps[..=idx] {
                app.push(c.as_os_str());
            }
            return Some(app);
        }
    }
    None
}

fn is_homebrew_cellar_path(path: &Path) -> bool {
    let comps: Vec<_> = path.components().collect();
    for window in comps.windows(2) {
        if let [Component::Normal(a), Component::Normal(b)] = window
            && (*a == "Cellar" || *a == "Caskroom")
            && *b == "bottomless"
        {
            return true;
        }
    }
    false
}

/// Inspect `$CARGO_HOME/.crates2.json` to find how `bottomless-cli` (providing `bottomless`)
/// was installed.
pub fn parse_cargo_install_source(crates2_path: &Path) -> Option<CargoInstallSource> {
    let raw = fs::read_to_string(crates2_path).ok()?;
    parse_cargo_install_source_str(&raw)
}

pub fn parse_cargo_install_source_str(raw: &str) -> Option<CargoInstallSource> {
    let doc: serde_json::Value = serde_json::from_str(raw).ok()?;
    let installs = doc.get("installs")?.as_object()?;
    for (pkg_id, meta) in installs {
        let has_bin = meta
            .get("bins")
            .and_then(|v| v.as_array())
            .is_some_and(|bins| bins.iter().any(|b| b.as_str() == Some("bottomless")));
        if !has_bin && !pkg_id.starts_with("bottomless-cli ") {
            continue;
        }
        let open = pkg_id.find('(')?;
        let close = pkg_id.rfind(')')?;
        if close <= open + 1 {
            return Some(CargoInstallSource::Unknown);
        }
        let src = &pkg_id[open + 1..close];
        if let Some(local) = src.strip_prefix("path+file://") {
            let decoded = percent_decode_file_path(local);
            return Some(CargoInstallSource::LocalPath(PathBuf::from(decoded)));
        }
        if let Some(git_rest) = src.strip_prefix("git+") {
            // Strip Cargo's `#<commit>` or `?tag=...` suffix to recover the clean repo URL.
            let clean = git_rest
                .split('#')
                .next()
                .unwrap_or(git_rest)
                .split('?')
                .next()
                .unwrap_or(git_rest);
            return Some(CargoInstallSource::Git {
                url: clean.to_owned(),
            });
        }
        if src.starts_with("registry+") {
            return Some(CargoInstallSource::CratesIo);
        }
        return Some(CargoInstallSource::Unknown);
    }
    None
}

fn percent_decode_file_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Return the prebuilt release target triple for the current OS and CPU architecture,
/// matching `install.sh` and `.github/workflows/release.yml`.
pub fn host_release_target() -> Result<&'static str, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        (os, arch) => Err(format!(
            "no prebuilt release for {os}/{arch}; build from source with \
             `cargo install --git {DEFAULT_GIT_REPO_URL} bottomless-cli`"
        )),
    }
}

/// Parse a single-line `<sha256>  <filename>` checksum file (`.sha256`).
pub fn parse_single_sha256(content: &str) -> Result<String, String> {
    let token = content
        .lines()
        .find_map(|line| line.split_whitespace().next())
        .ok_or_else(|| "checksum file is empty".to_owned())?;
    validate_sha256_hex(token)
}

/// Parse a multi-entry `SHA256SUMS` file and extract the digest for `tarball_name`
/// (accepting bare, `*`-prefixed, or `./`-prefixed filenames, matching `install.sh`).
pub fn parse_sha256sums(content: &str, tarball_name: &str) -> Result<String, String> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            continue;
        };
        let normalized = name
            .strip_prefix('*')
            .unwrap_or(name)
            .strip_prefix("./")
            .unwrap_or(name.strip_prefix('*').unwrap_or(name));
        if normalized == tarball_name {
            return validate_sha256_hex(hash);
        }
    }
    Err(format!(
        "no SHA-256 entry for '{tarball_name}' in SHA256SUMS"
    ))
}

fn validate_sha256_hex(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("malformed SHA-256 digest '{raw}'"));
    }
    Ok(lower)
}

/// Compute lowercase SHA-256 hex digest of `data` and verify it equals `expected_hex`.
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<(), String> {
    let want = validate_sha256_hex(expected_hex)?;
    let got = hex::encode(Sha256::digest(data));
    if got != want {
        return Err(format!(
            "SHA-256 checksum mismatch: expected {want}, got {got}"
        ));
    }
    Ok(())
}

/// Extract ONLY the regular file `<pkg_name>/bin/bottomless` from a `.tar.gz` archive.
pub fn extract_binary_from_tar_gz(tarball_bytes: &[u8], pkg_name: &str) -> Result<Vec<u8>, String> {
    let expected = format!("{pkg_name}/bin/bottomless");
    let expected_dot = format!("./{expected}");
    let gz = GzDecoder::new(tarball_bytes);
    let mut archive = tar::Archive::new(gz);

    let entries = archive
        .entries()
        .map_err(|e| format!("failed to read release archive entries: {e}"))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("corrupt release archive entry: {e}"))?;
        let path_str = entry
            .path()
            .map_err(|e| format!("invalid path in release archive: {e}"))?
            .to_string_lossy()
            .into_owned();
        if path_str == expected || path_str == expected_dot {
            if !entry.header().entry_type().is_file() {
                return Err(format!(
                    "archive entry '{path_str}' is not a regular file (refusing symlink/special)"
                ));
            }
            let mut out = Vec::new();
            entry
                .take(MAX_TARBALL_BYTES as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("failed to decompress '{path_str}': {e}"))?;
            if out.len() > MAX_TARBALL_BYTES {
                return Err(format!(
                    "extracted binary exceeds safety limit ({MAX_TARBALL_BYTES} bytes)"
                ));
            }
            if out.is_empty() {
                return Err(format!("archive entry '{path_str}' is empty"));
            }
            return Ok(out);
        }
    }

    Err(format!(
        "release archive does not contain expected binary '{expected}'"
    ))
}

struct StagedFileGuard {
    path: PathBuf,
    armed: bool,
}

impl StagedFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagedFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Atomically stage `binary_bytes` beside `dest_path`, smoke-test `<staged> --version`,
/// and `rename(2)` over `dest_path` (safe on macOS code-signed binaries and avoids Linux `ETXTBSY`).
pub fn stage_verify_and_swap_binary(
    dest_path: &Path,
    binary_bytes: &[u8],
    expected_version: &SemVer,
) -> Result<String, String> {
    let parent = dest_path.parent().ok_or_else(|| {
        format!(
            "cannot determine parent directory for '{}'",
            dest_path.display()
        )
    })?;
    let nonce = STAGE_NONCE.fetch_add(1, AtomicOrdering::Relaxed);
    let stage_name = format!(".bottomless.upgrade.{}.{nonce}", std::process::id());
    let stage_path = parent.join(stage_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&stage_path)
        .map_err(|e| map_install_io_error("stage upgraded binary", &stage_path, dest_path, e))?;
    let mut guard = StagedFileGuard::new(stage_path.clone());

    file.write_all(binary_bytes).map_err(|e| {
        format!(
            "failed writing staged binary '{}': {e}",
            stage_path.display()
        )
    })?;
    file.sync_all().map_err(|e| {
        format!(
            "failed syncing staged binary '{}': {e}",
            stage_path.display()
        )
    })?;
    // Ensure executable permissions even if process umask masked mode bits in OpenOptions::mode.
    fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o755)).map_err(|e| {
        format!(
            "failed setting permissions on '{}': {e}",
            stage_path.display()
        )
    })?;
    // Drop file handle before execve so Linux never hits ETXTBSY.
    drop(file);

    let smoke = Command::new(&stage_path)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("downloaded binary failed pre-swap smoke test (`--version`): {e}"))?;
    if !smoke.status.success() {
        let stderr = String::from_utf8_lossy(&smoke.stderr);
        return Err(format!(
            "downloaded binary exited with {} during pre-swap `--version` check: {}",
            smoke.status,
            stderr.trim()
        ));
    }
    let ver_line = String::from_utf8_lossy(&smoke.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    if !ver_line.starts_with("bottomless ") {
        return Err(format!(
            "downloaded binary returned unexpected `--version` output: '{ver_line}'"
        ));
    }
    let reported = ver_line.trim_start_matches("bottomless ").trim();
    if let Ok(parsed_reported) = SemVer::parse(reported)
        && parsed_reported != *expected_version
    {
        return Err(format!(
            "downloaded binary reported version {parsed_reported}, expected {expected_version}"
        ));
    }

    fs::rename(&stage_path, dest_path)
        .map_err(|e| map_install_io_error("replace binary", &stage_path, dest_path, e))?;
    guard.disarm();
    Ok(ver_line)
}

fn map_install_io_error(
    action: &str,
    stage_path: &Path,
    dest_path: &Path,
    err: io::Error,
) -> String {
    if err.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "permission denied trying to {action} at '{}': {err}\n  \
             hint: retry with elevated privileges (e.g. `sudo bottomless upgrade`) \
             or install into a user-writable directory such as `~/.local/bin`",
            dest_path.display()
        )
    } else {
        format!(
            "failed to {action} ('{}' -> '{}'): {err}",
            stage_path.display(),
            dest_path.display()
        )
    }
}

/// Live mounted Volume detected during upgrade so the CLI can advise restarting it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveMountNotice {
    pub volume: String,
    pub mountpoint: String,
    pub restart_hint: String,
}

/// Scan configured Volumes for live running daemons via IPC sockets.
pub async fn find_live_mounts(config_dir: Option<&Path>) -> Vec<LiveMountNotice> {
    let Ok(paths) = PlatformPaths::resolve(config_dir.map(Path::to_path_buf), None) else {
        return Vec::new();
    };
    let Ok(cfg) = AppConfig::load(&paths.config_file()) else {
        return Vec::new();
    };

    let mut names: Vec<String> = cfg.volumes.keys().cloned().collect();
    names.sort();

    let mut live = Vec::new();
    for name in names {
        let Ok(Some(sock)) = probe_live_ipc_socket(config_dir.map(Path::to_path_buf), &name).await
        else {
            continue;
        };
        let client = IpcClient::new(&sock.path);
        if let Ok(val) = client.request(&IpcRequest::Status, |_| {}).await
            && let Ok(status) = serde_json::from_value::<StatusReport>(val)
        {
            let mountpoint = status
                .mountpoint
                .unwrap_or_else(|| "<mountpoint>".to_owned());
            live.push(LiveMountNotice {
                restart_hint: format_restart_hint(&name, &mountpoint),
                volume: name,
                mountpoint,
            });
        }
    }
    live
}

fn format_restart_hint(volume: &str, mountpoint: &str) -> String {
    if cfg!(target_os = "macos") {
        format!(
            "bottomless unmount {volume} && launchctl kickstart -k gui/$(id -u)/com.bottomless.mount.{volume}  \
             (or remount at '{mountpoint}'; macOS Keychain may prompt once for the updated binary)"
        )
    } else {
        format!(
            "bottomless unmount {volume} && systemctl --user restart bottomless@{volume}.service  \
             (or remount at '{mountpoint}')"
        )
    }
}

/// Options controlling [`run_upgrade`].
#[derive(Debug, Clone)]
pub struct UpgradeOptions {
    pub check_only: bool,
    pub target_version: Option<String>,
    pub force: bool,
    pub from_release: bool,
    pub json: bool,
    pub config_dir: Option<PathBuf>,
    pub exe_path_override: Option<PathBuf>,
    pub current_version_override: Option<String>,
    pub latest_url: String,
    pub download_base_url: String,
    pub cargo_home_override: Option<PathBuf>,
}

impl Default for UpgradeOptions {
    fn default() -> Self {
        Self {
            check_only: false,
            target_version: None,
            force: false,
            from_release: false,
            json: false,
            config_dir: None,
            exe_path_override: None,
            current_version_override: None,
            latest_url: DEFAULT_LATEST_URL.to_owned(),
            download_base_url: DEFAULT_DOWNLOAD_BASE.to_owned(),
            cargo_home_override: None,
        }
    }
}

/// Structured result of `bottomless upgrade`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeReport {
    pub action: String,
    pub install_method: String,
    pub current_version: String,
    pub target_version: String,
    pub target_triple: Option<String>,
    pub exe_path: String,
    pub delegated_command: Option<String>,
    pub live_mounts: Vec<LiveMountNotice>,
}

fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT)
        .user_agent(format!("bottomless/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("failed to initialize HTTP client: {e}"))
}

/// Resolve the latest stable release tag from GitHub's `/releases/latest` redirect without
/// consuming GitHub REST API rate limits.
pub async fn resolve_latest_version(
    client: &reqwest::Client,
    latest_url: &str,
) -> Result<SemVer, String> {
    let resp = client
        .get(latest_url)
        .send()
        .await
        .map_err(|e| format!("failed to resolve latest release from {latest_url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "failed to resolve latest release from {latest_url}: HTTP {}",
            resp.status()
        ));
    }
    let final_url = resp.url().as_str().trim_end_matches('/');
    let tag = final_url
        .rsplit('/')
        .next()
        .ok_or_else(|| format!("could not extract release tag from '{final_url}'"))?;
    if !tag.starts_with('v') {
        return Err(format!(
            "latest release URL '{final_url}' did not redirect to a vX.Y.Z release tag"
        ));
    }
    SemVer::parse(tag)
}

async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("failed to download {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download failed for {url}: HTTP {}", resp.status()));
    }
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "response from {url} is {cl} bytes, exceeding safety cap of {max_bytes} bytes"
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("error reading response body from {url}: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "response from {url} exceeded safety cap of {max_bytes} bytes"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_expected_sha256(
    client: &reqwest::Client,
    base_url: &str,
    tarball: &str,
) -> Result<String, String> {
    let base = base_url.trim_end_matches('/');
    let single_url = format!("{base}/{tarball}.sha256");
    if let Ok(bytes) = download_bounded(client, &single_url, MAX_CHECKSUM_BYTES).await {
        let text =
            String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {single_url}: {e}"))?;
        return parse_single_sha256(&text);
    }

    let sums_url = format!("{base}/SHA256SUMS");
    let bytes = download_bounded(client, &sums_url, MAX_CHECKSUM_BYTES)
        .await
        .map_err(|e| format!("failed to fetch checksum ({tarball}.sha256 or SHA256SUMS): {e}"))?;
    let text = String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {sums_url}: {e}"))?;
    parse_sha256sums(&text, tarball)
}

fn default_cargo_home() -> Option<PathBuf> {
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.is_empty()
    {
        return Some(PathBuf::from(ch));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo"))
}

fn build_cargo_upgrade_args(
    source: &CargoInstallSource,
    explicit_version: bool,
    target: &SemVer,
) -> Vec<String> {
    let mut args = vec!["install".to_owned()];
    if !explicit_version
        && let CargoInstallSource::LocalPath(dir) = source
        && dir.is_dir()
    {
        args.push("--path".to_owned());
        args.push(dir.display().to_string());
    } else {
        let git_url = match source {
            CargoInstallSource::Git { url } => url.as_str(),
            _ => DEFAULT_GIT_REPO_URL,
        };
        args.push("--git".to_owned());
        args.push(git_url.to_owned());
        args.push("--tag".to_owned());
        args.push(target.tag());
        args.push("bottomless-cli".to_owned());
    }
    args.push("--locked".to_owned());
    args.push("--force".to_owned());
    args
}

fn run_delegated_command(
    program: &str,
    args: &[String],
    capture_output: bool,
) -> Result<(), String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if capture_output {
        let out = cmd
            .output()
            .map_err(|e| format!("failed to execute `{program}`: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(format!(
                "`{program} {}` failed ({}): {detail}",
                args.join(" "),
                out.status
            ));
        }
    } else {
        let status = cmd
            .status()
            .map_err(|e| format!("failed to execute `{program}`: {e}"))?;
        if !status.success() {
            return Err(format!(
                "`{program} {}` exited with {status}",
                args.join(" ")
            ));
        }
    }
    Ok(())
}

/// Execute `bottomless upgrade` and return a structured [`UpgradeReport`].
pub async fn run_upgrade(opts: &UpgradeOptions) -> Result<UpgradeReport, String> {
    let current_str = opts
        .current_version_override
        .as_deref()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let current = SemVer::parse(current_str)?;

    let exe_path = match &opts.exe_path_override {
        Some(p) => p.clone(),
        None => std::env::current_exe()
            .map_err(|e| format!("failed to locate current executable: {e}"))?,
    };
    let cargo_home = opts.cargo_home_override.clone().or_else(default_cargo_home);
    let method = detect_install_method(&exe_path, cargo_home.as_deref());

    if let InstallMethod::MacOsAppBundle { ref app_path } = method {
        return Err(format!(
            "cannot self-upgrade inside signed macOS app bundle '{}': \
             replacing the inner binary invalidates the .app and BottomlessFS.appex signature.\n  \
             Update the full app bundle (or rebuild via scripts/build-macos-app.sh).",
            app_path.display()
        ));
    }

    if let InstallMethod::Homebrew { .. } = method
        && opts.from_release
    {
        return Err(format!(
            "refusing to overwrite Homebrew-managed binary at '{}' with `--from-release`.\n  \
             Run `bottomless upgrade` without `--from-release` (or `brew upgrade {HOMEBREW_FORMULA}`), \
             or uninstall the Homebrew formula first.",
            method.exe_path().display()
        ));
    }

    let client = build_http_client()?;
    let explicit_version = opts.target_version.is_some();
    let target = match &opts.target_version {
        Some(v) => SemVer::parse(v)?,
        None => resolve_latest_version(&client, &opts.latest_url).await?,
    };

    let cmp = target.cmp(&current);
    let is_up_to_date = match cmp {
        Ordering::Equal => !opts.force,
        Ordering::Less => !explicit_version && !opts.force,
        Ordering::Greater => false,
    };

    if is_up_to_date {
        return Ok(UpgradeReport {
            action: "up_to_date".to_owned(),
            install_method: method.kind_name().to_owned(),
            current_version: current.tag(),
            target_version: target.tag(),
            target_triple: host_release_target().ok().map(str::to_owned),
            exe_path: method.exe_path().display().to_string(),
            delegated_command: None,
            live_mounts: Vec::new(),
        });
    }

    let planned_delegated = match &method {
        InstallMethod::Homebrew { .. } => Some(format!("brew upgrade {HOMEBREW_FORMULA}")),
        InstallMethod::Cargo { source, .. } if !opts.from_release => {
            let args = build_cargo_upgrade_args(source, explicit_version, &target);
            Some(format!("cargo {}", args.join(" ")))
        }
        _ => None,
    };

    if opts.check_only {
        return Ok(UpgradeReport {
            action: "update_available".to_owned(),
            install_method: method.kind_name().to_owned(),
            current_version: current.tag(),
            target_version: target.tag(),
            target_triple: host_release_target().ok().map(str::to_owned),
            exe_path: method.exe_path().display().to_string(),
            delegated_command: planned_delegated,
            live_mounts: Vec::new(),
        });
    }

    match &method {
        InstallMethod::Homebrew { .. } => {
            if explicit_version && !opts.json {
                eprintln!(
                    "note: Homebrew upgrades to the latest formula version; ignoring `--version {}`",
                    target.tag()
                );
            }
            let args = vec!["upgrade".to_owned(), HOMEBREW_FORMULA.to_owned()];
            if !opts.json {
                eprintln!("Delegating to: brew {}", args.join(" "));
            }
            run_delegated_command("brew", &args, opts.json)?;
            let live_mounts = find_live_mounts(opts.config_dir.as_deref()).await;
            Ok(UpgradeReport {
                action: "delegated".to_owned(),
                install_method: method.kind_name().to_owned(),
                current_version: current.tag(),
                target_version: target.tag(),
                target_triple: host_release_target().ok().map(str::to_owned),
                exe_path: method.exe_path().display().to_string(),
                delegated_command: planned_delegated,
                live_mounts,
            })
        }
        InstallMethod::Cargo { source, .. } if !opts.from_release => {
            let args = build_cargo_upgrade_args(source, explicit_version, &target);
            if !opts.json {
                eprintln!("Delegating to: cargo {}", args.join(" "));
            }
            run_delegated_command("cargo", &args, opts.json)?;
            let live_mounts = find_live_mounts(opts.config_dir.as_deref()).await;
            Ok(UpgradeReport {
                action: "delegated".to_owned(),
                install_method: method.kind_name().to_owned(),
                current_version: current.tag(),
                target_version: target.tag(),
                target_triple: host_release_target().ok().map(str::to_owned),
                exe_path: method.exe_path().display().to_string(),
                delegated_command: planned_delegated,
                live_mounts,
            })
        }
        InstallMethod::Standalone { exe_path } | InstallMethod::Cargo { exe_path, .. } => {
            let triple = host_release_target()?;
            let tag = target.tag();
            let pkg = format!("bottomless-{tag}-{triple}");
            let tarball = format!("{pkg}.tar.gz");
            let base = format!("{}/{}", opts.download_base_url.trim_end_matches('/'), tag);
            let tarball_url = format!("{base}/{tarball}");

            if !opts.json {
                eprintln!("Downloading {tarball_url}...");
            }
            let tarball_bytes = download_bounded(&client, &tarball_url, MAX_TARBALL_BYTES).await?;
            let expected_sha = fetch_expected_sha256(&client, &base, &tarball).await?;
            verify_sha256(&tarball_bytes, &expected_sha)?;

            let binary_bytes = extract_binary_from_tar_gz(&tarball_bytes, &pkg)?;
            stage_verify_and_swap_binary(exe_path, &binary_bytes, &target)?;

            let live_mounts = find_live_mounts(opts.config_dir.as_deref()).await;
            let action = if cmp == Ordering::Less {
                "downgraded"
            } else {
                "upgraded"
            };
            Ok(UpgradeReport {
                action: action.to_owned(),
                install_method: method.kind_name().to_owned(),
                current_version: current.tag(),
                target_version: tag,
                target_triple: Some(triple.to_owned()),
                exe_path: exe_path.display().to_string(),
                delegated_command: None,
                live_mounts,
            })
        }
        InstallMethod::MacOsAppBundle { .. } => unreachable!("handled above"),
    }
}

/// Format a human-readable summary of [`UpgradeReport`].
pub fn format_upgrade_report(report: &UpgradeReport) -> String {
    let mut out = String::new();
    match report.action.as_str() {
        "up_to_date" => {
            out.push_str(&format!(
                "bottomless {} is already up to date (latest release: {})",
                report.current_version, report.target_version
            ));
        }
        "update_available" => {
            out.push_str(&format!(
                "Update available: {} -> {} ({}, {})",
                report.current_version,
                report.target_version,
                report.install_method,
                report.exe_path
            ));
            if let Some(cmd) = &report.delegated_command {
                out.push_str(&format!("\n  Would run: {cmd}"));
            }
        }
        "upgraded" => {
            out.push_str(&format!(
                "Upgraded bottomless {} -> {} at {}",
                report.current_version, report.target_version, report.exe_path
            ));
        }
        "downgraded" => {
            out.push_str(&format!(
                "Downgraded bottomless {} -> {} at {}",
                report.current_version, report.target_version, report.exe_path
            ));
        }
        "delegated" => {
            out.push_str(&format!(
                "Upgraded bottomless via {} ({} -> {})",
                report.install_method, report.current_version, report.target_version
            ));
            if let Some(cmd) = &report.delegated_command {
                out.push_str(&format!("\n  Command: {cmd}"));
            }
        }
        other => {
            out.push_str(&format!(
                "bottomless upgrade ({other}): {} -> {}",
                report.current_version, report.target_version
            ));
        }
    }

    if !report.live_mounts.is_empty() {
        out.push_str(
            "\n\nNotice: the following mounted Volumes are still running the previous binary:",
        );
        for m in &report.live_mounts {
            out.push_str(&format!(
                "\n  - {} ({})\n    restart: {}",
                m.volume, m.mountpoint, m.restart_hint
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn semver_parsing_and_ordering() {
        let v010 = SemVer::parse("v0.1.0").unwrap();
        let v011 = SemVer::parse("0.1.1").unwrap();
        let v020_rc1 = SemVer::parse("v0.2.0-rc.1").unwrap();
        let v020_rc2 = SemVer::parse("v0.2.0-rc.2").unwrap();
        let v020_rc10 = SemVer::parse("v0.2.0-rc.10").unwrap();
        let v020 = SemVer::parse("v0.2.0").unwrap();

        assert!(v010 < v011);
        assert!(v011 < v020_rc1);
        assert!(v020_rc1 < v020_rc2);
        assert!(v020_rc2 < v020_rc10);
        assert!(v020_rc10 < v020);
        assert_eq!(v011.tag(), "v0.1.1");

        // Reject invalid and path-traversal strings
        assert!(SemVer::parse("../v1.0.0").is_err());
        assert!(SemVer::parse("v1.0.0/foo").is_err());
        assert!(SemVer::parse("v01.0.0").is_err());
        assert!(SemVer::parse("v1.2").is_err());
        assert!(SemVer::parse("v1.2.3-").is_err());
        assert!(SemVer::parse("").is_err());
    }

    #[test]
    fn checksum_parsers_and_verifier() {
        let data = b"bottomless release tarball payload";
        let digest = hex::encode(Sha256::digest(data));

        let single = format!("{digest}  bottomless-v0.1.1-aarch64-apple-darwin.tar.gz\n");
        assert_eq!(parse_single_sha256(&single).unwrap(), digest);

        let sums = format!(
            "0000000000000000000000000000000000000000000000000000000000000000  other.tar.gz\n\
             {digest}  *bottomless-v0.1.1-aarch64-apple-darwin.tar.gz\n"
        );
        assert_eq!(
            parse_sha256sums(&sums, "bottomless-v0.1.1-aarch64-apple-darwin.tar.gz").unwrap(),
            digest
        );
        assert!(parse_sha256sums(&sums, "missing.tar.gz").is_err());

        verify_sha256(data, &digest).unwrap();
        assert!(
            verify_sha256(
                data,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            )
            .is_err()
        );
        assert!(verify_sha256(data, "not-hex").is_err());
    }

    #[test]
    fn detect_install_methods_and_cargo_sources() {
        let tmp = TempDir::new().unwrap();

        // 1. Standalone binary
        let standalone = tmp.path().join("local/bin/bottomless");
        fs::create_dir_all(standalone.parent().unwrap()).unwrap();
        fs::write(&standalone, b"bin").unwrap();
        assert!(matches!(
            detect_install_method(&standalone, None),
            InstallMethod::Standalone { .. }
        ));

        // 2. Homebrew Cellar (even when invoked through a symlink)
        let cellar = tmp
            .path()
            .join("opt/homebrew/Cellar/bottomless/0.1.1/bin/bottomless");
        fs::create_dir_all(cellar.parent().unwrap()).unwrap();
        fs::write(&cellar, b"bin").unwrap();
        let brew_link = tmp.path().join("opt/homebrew/bin/bottomless");
        fs::create_dir_all(brew_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&cellar, &brew_link).unwrap();
        assert!(matches!(
            detect_install_method(&brew_link, None),
            InstallMethod::Homebrew { .. }
        ));

        // 3. macOS .app bundle
        let app_bin = tmp
            .path()
            .join("Applications/Bottomless.app/Contents/MacOS/bottomless");
        fs::create_dir_all(app_bin.parent().unwrap()).unwrap();
        fs::write(&app_bin, b"bin").unwrap();
        assert!(matches!(
            detect_install_method(&app_bin, None),
            InstallMethod::MacOsAppBundle { .. }
        ));

        // 4. Cargo install with .crates2.json (local path vs git)
        let cargo_home = tmp.path().join("cargo_home");
        let cargo_bin = cargo_home.join("bin/bottomless");
        fs::create_dir_all(cargo_bin.parent().unwrap()).unwrap();
        fs::write(&cargo_bin, b"bin").unwrap();
        let local_crate = tmp.path().join("src/bottomless/crates/bottomless-cli");
        fs::create_dir_all(&local_crate).unwrap();
        let crates2 = serde_json::json!({
            "installs": {
                format!("bottomless-cli 0.1.1 (path+file://{})", local_crate.display()): {
                    "bins": ["bottomless"]
                }
            }
        });
        fs::write(cargo_home.join(".crates2.json"), crates2.to_string()).unwrap();
        match detect_install_method(&cargo_bin, Some(&cargo_home)) {
            InstallMethod::Cargo {
                source: CargoInstallSource::LocalPath(p),
                ..
            } => assert_eq!(p, local_crate),
            other => panic!("expected Cargo LocalPath, got {other:?}"),
        }

        let git_json = r#"{"installs":{"bottomless-cli 0.1.1 (git+https://github.com/spiritledsoftware/bottomless#abc123)":{"bins":["bottomless"]}}}"#;
        assert_eq!(
            parse_cargo_install_source_str(git_json),
            Some(CargoInstallSource::Git {
                url: "https://github.com/spiritledsoftware/bottomless".to_owned()
            })
        );
    }

    fn make_mock_tarball(pkg: &str, script_body: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(script_body.len() as u64);
            header.set_mode(0o755);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("{pkg}/bin/bottomless"), script_body)
                .unwrap();
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    type MockRoute = (u16, Vec<(String, String)>, Vec<u8>);

    async fn spawn_mock_release_server(
        routes: std::collections::HashMap<String, MockRoute>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = std::sync::Arc::new(routes);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some((status, headers, body)) = routes.get(path) {
                        let reason = match *status {
                            200 => "OK",
                            302 => "Found",
                            _ => "Error",
                        };
                        let mut head = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body.len()
                        );
                        for (k, v) in headers {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn end_to_end_check_upgrade_checksum_mismatch_and_downgrade_protection() {
        let triple = host_release_target().unwrap();
        let tag = "v0.2.0";
        let pkg = format!("bottomless-{tag}-{triple}");
        let tarball_name = format!("{pkg}.tar.gz");
        let new_script = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"bottomless 0.2.0\"; exit 0; fi\n";
        let tarball = make_mock_tarball(&pkg, new_script);
        let sha = hex::encode(Sha256::digest(&tarball));

        let mut routes = std::collections::HashMap::new();
        routes.insert(
            "/releases/latest".to_owned(),
            (
                302,
                vec![("Location".to_owned(), format!("/releases/tag/{tag}"))],
                Vec::new(),
            ),
        );
        routes.insert(
            format!("/releases/tag/{tag}"),
            (200, vec![], b"ok".to_vec()),
        );
        routes.insert(
            format!("/download/{tag}/{tarball_name}"),
            (200, vec![], tarball.clone()),
        );
        routes.insert(
            format!("/download/{tag}/SHA256SUMS"),
            (200, vec![], format!("{sha}  {tarball_name}\n").into_bytes()),
        );

        let (base, server) = spawn_mock_release_server(routes).await;
        let tmp = TempDir::new().unwrap();
        let exe = tmp.path().join("bottomless");
        let old_script = b"#!/bin/sh\necho \"bottomless 0.1.1\"\n";
        fs::write(&exe, old_script).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();

        let base_opts = UpgradeOptions {
            exe_path_override: Some(exe.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            latest_url: format!("{base}/releases/latest"),
            download_base_url: format!("{base}/download"),
            config_dir: Some(tmp.path().join("cfg")),
            cargo_home_override: Some(tmp.path().join("no-cargo")),
            ..Default::default()
        };

        // 1. --check reports update_available without modifying binary
        let mut check_opts = base_opts.clone();
        check_opts.check_only = true;
        let rep = run_upgrade(&check_opts).await.unwrap();
        assert_eq!(rep.action, "update_available");
        assert_eq!(rep.current_version, "v0.1.1");
        assert_eq!(rep.target_version, "v0.2.0");
        assert_eq!(fs::read(&exe).unwrap(), old_script);

        // 2. Real upgrade downloads, verifies SHA256SUMS fallback, smoke-tests, and swaps atomically
        let rep = run_upgrade(&base_opts).await.unwrap();
        assert_eq!(rep.action, "upgraded");
        assert_eq!(rep.target_version, "v0.2.0");
        assert_eq!(fs::read(&exe).unwrap(), new_script);

        // 3. Already on target version -> up_to_date no-op
        let mut up_to_date_opts = base_opts.clone();
        up_to_date_opts.current_version_override = Some("0.2.0".to_owned());
        let rep = run_upgrade(&up_to_date_opts).await.unwrap();
        assert_eq!(rep.action, "up_to_date");

        // 4. Running newer version than latest release -> up_to_date (never silently downgrades)
        let mut newer_opts = base_opts.clone();
        newer_opts.current_version_override = Some("0.3.0".to_owned());
        let rep = run_upgrade(&newer_opts).await.unwrap();
        assert_eq!(rep.action, "up_to_date");

        // 5. Explicit --version v0.2.0 from 0.3.0 -> downgrades cleanly
        let mut down_opts = newer_opts.clone();
        down_opts.target_version = Some("0.2.0".to_owned());
        let rep = run_upgrade(&down_opts).await.unwrap();
        assert_eq!(rep.action, "downgraded");

        server.abort();
    }

    #[tokio::test]
    async fn checksum_mismatch_preserves_existing_binary() {
        let triple = host_release_target().unwrap();
        let tag = "v0.2.0";
        let pkg = format!("bottomless-{tag}-{triple}");
        let tarball_name = format!("{pkg}.tar.gz");
        let tarball = make_mock_tarball(&pkg, b"#!/bin/sh\necho \"bottomless 0.2.0\"\n");

        let mut routes = std::collections::HashMap::new();
        routes.insert(
            format!("/download/{tag}/{tarball_name}"),
            (200, vec![], tarball),
        );
        routes.insert(
            format!("/download/{tag}/{tarball_name}.sha256"),
            (
                200,
                vec![],
                format!(
                    "0000000000000000000000000000000000000000000000000000000000000000  {tarball_name}\n"
                )
                .into_bytes(),
            ),
        );

        let (base, server) = spawn_mock_release_server(routes).await;
        let tmp = TempDir::new().unwrap();
        let exe = tmp.path().join("bottomless");
        let original = b"original-binary-contents";
        fs::write(&exe, original).unwrap();

        let opts = UpgradeOptions {
            target_version: Some(tag.to_owned()),
            exe_path_override: Some(exe.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            download_base_url: format!("{base}/download"),
            config_dir: Some(tmp.path().join("cfg")),
            cargo_home_override: Some(tmp.path().join("no-cargo")),
            ..Default::default()
        };
        let err = run_upgrade(&opts).await.unwrap_err();
        assert!(err.contains("SHA-256 checksum mismatch"), "got: {err}");
        assert_eq!(fs::read(&exe).unwrap(), original);
        server.abort();
    }

    #[tokio::test]
    async fn failed_smoke_test_cleans_up_staged_file_and_preserves_original() {
        let triple = host_release_target().unwrap();
        let tag = "v0.2.0";
        let pkg = format!("bottomless-{tag}-{triple}");
        let tarball_name = format!("{pkg}.tar.gz");
        // Reports mismatched version -> pre-swap smoke check must reject it!
        let bad_script = b"#!/bin/sh\necho \"bottomless 0.9.9\"\n";
        let tarball = make_mock_tarball(&pkg, bad_script);
        let sha = hex::encode(Sha256::digest(&tarball));

        let mut routes = std::collections::HashMap::new();
        routes.insert(
            format!("/download/{tag}/{tarball_name}"),
            (200, vec![], tarball),
        );
        routes.insert(
            format!("/download/{tag}/{tarball_name}.sha256"),
            (200, vec![], format!("{sha}  {tarball_name}\n").into_bytes()),
        );

        let (base, server) = spawn_mock_release_server(routes).await;
        let tmp = TempDir::new().unwrap();
        let exe = tmp.path().join("bottomless");
        let original = b"original-binary";
        fs::write(&exe, original).unwrap();

        let opts = UpgradeOptions {
            target_version: Some(tag.to_owned()),
            exe_path_override: Some(exe.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            download_base_url: format!("{base}/download"),
            config_dir: Some(tmp.path().join("cfg")),
            cargo_home_override: Some(tmp.path().join("no-cargo")),
            ..Default::default()
        };
        let err = run_upgrade(&opts).await.unwrap_err();
        assert!(
            err.contains("reported version 0.9.9, expected 0.2.0"),
            "got: {err}"
        );
        assert_eq!(fs::read(&exe).unwrap(), original);
        // No leftover `.bottomless.upgrade.*` staging files in directory.
        let leftover: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".bottomless.upgrade.")
            })
            .collect();
        assert!(leftover.is_empty(), "leftover stage files: {leftover:?}");
        server.abort();
    }

    #[tokio::test]
    async fn app_bundle_and_homebrew_from_release_refuse_and_cargo_from_release_swaps() {
        let tmp = TempDir::new().unwrap();

        // 1. macOS .app bundle refuses
        let app_bin = tmp
            .path()
            .join("Applications/Bottomless.app/Contents/MacOS/bottomless");
        fs::create_dir_all(app_bin.parent().unwrap()).unwrap();
        fs::write(&app_bin, b"orig").unwrap();
        let err = run_upgrade(&UpgradeOptions {
            target_version: Some("v0.2.0".to_owned()),
            exe_path_override: Some(app_bin),
            current_version_override: Some("0.1.1".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("signed macOS app bundle"), "got: {err}");

        // 2. Homebrew + --from-release refuses
        let cellar = tmp.path().join("Cellar/bottomless/0.1.1/bin/bottomless");
        fs::create_dir_all(cellar.parent().unwrap()).unwrap();
        fs::write(&cellar, b"orig").unwrap();
        let err = run_upgrade(&UpgradeOptions {
            target_version: Some("v0.2.0".to_owned()),
            from_release: true,
            exe_path_override: Some(cellar),
            current_version_override: Some("0.1.1".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("Homebrew-managed binary"), "got: {err}");

        // 3. Cargo install --check reports planned delegated command, and --from-release swaps directly
        let triple = host_release_target().unwrap();
        let tag = "v0.2.0";
        let pkg = format!("bottomless-{tag}-{triple}");
        let tarball_name = format!("{pkg}.tar.gz");
        let new_script = b"#!/bin/sh\necho \"bottomless 0.2.0\"\n";
        let tarball = make_mock_tarball(&pkg, new_script);
        let sha = hex::encode(Sha256::digest(&tarball));

        let mut routes = std::collections::HashMap::new();
        routes.insert(
            format!("/download/{tag}/{tarball_name}"),
            (200, vec![], tarball),
        );
        routes.insert(
            format!("/download/{tag}/{tarball_name}.sha256"),
            (200, vec![], format!("{sha}  {tarball_name}\n").into_bytes()),
        );
        let (base, server) = spawn_mock_release_server(routes).await;

        let cargo_home = tmp.path().join("cargo");
        let cargo_bin = cargo_home.join("bin/bottomless");
        fs::create_dir_all(cargo_bin.parent().unwrap()).unwrap();
        fs::write(&cargo_bin, b"old-cargo-bin").unwrap();

        let check_rep = run_upgrade(&UpgradeOptions {
            check_only: true,
            target_version: Some(tag.to_owned()),
            exe_path_override: Some(cargo_bin.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            cargo_home_override: Some(cargo_home.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(check_rep.install_method, "cargo");
        assert!(
            check_rep
                .delegated_command
                .as_deref()
                .unwrap()
                .contains("cargo install --git")
        );

        let swap_rep = run_upgrade(&UpgradeOptions {
            from_release: true,
            target_version: Some(tag.to_owned()),
            exe_path_override: Some(cargo_bin.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            cargo_home_override: Some(cargo_home),
            download_base_url: format!("{base}/download"),
            config_dir: Some(tmp.path().join("cfg")),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(swap_rep.action, "upgraded");
        assert_eq!(swap_rep.install_method, "cargo");
        assert_eq!(fs::read(&cargo_bin).unwrap(), new_script);
        server.abort();
    }
}

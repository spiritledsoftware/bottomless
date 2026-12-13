//! Self-upgrade support for `bottomless upgrade`.
//!
//! Supports:
//! - Standalone / `install.sh` binaries: resolves the latest GitHub Release tag (or an explicit
//!   `--version`), downloads the platform tarball, verifies its SHA-256 digest before extracting,
//!   extracts only `bottomless-<tag>-<target>/bin/bottomless` under a bounded decompression cap,
//!   stages via `tempfile` (`O_CREAT | O_EXCL`, `0o600` -> `fchmod 0o755`), smoke-tests
//!   `<staged> --version`, and atomically persists it over the executable.
//! - Homebrew installs (`.../Cellar/bottomless*/...` or `Caskroom/bottomless`): inspects
//!   `INSTALL_RECEIPT.json` when available and delegates to `brew upgrade` / `brew reinstall`.
//! - Cargo installs (`$CARGO_HOME/bin/bottomless`): delegates to `cargo install` (rebuilding from
//!   the recorded local path offline when no `--version` is passed, or installing the target git
//!   tag from the canonical upstream repository), unless `--from-release` is passed.
//! - macOS `.app` bundles (`*.app/Contents/MacOS/bottomless`): allows `--check`, refuses in-place
//!   replacement to avoid breaking the `.app` / `BottomlessFS.appex` code signature.
//! - Mounted Volume detection: probes configured Volumes via IPC (with bounded timeout) and prints
//!   restart instructions when running daemons remain on the previous binary.

use std::cmp::Ordering;
use std::fmt::{self, Write as FmtWrite};
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use bottomless_core::config::{AppConfig, PlatformPaths};
use bottomless_core::ipc::{IpcClient, IpcRequest, StatusReport};
use flate2::read::GzDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::fskit::probe_live_ipc_socket;
use crate::service::sanitize_launchd_label_segment;

pub const DEFAULT_LATEST_URL: &str =
    "https://github.com/spiritledsoftware/bottomless/releases/latest";
pub const DEFAULT_DOWNLOAD_BASE: &str =
    "https://github.com/spiritledsoftware/bottomless/releases/download";
const DEFAULT_GIT_REPO_URL: &str = "https://github.com/spiritledsoftware/bottomless";
const DEFAULT_HOMEBREW_FORMULA: &str = "spiritledsoftware/tap/bottomless";

const MAX_TARBALL_BYTES: usize = 128 * 1024 * 1024;
const MAX_DECOMPRESSED_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 1_024;
const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const IPC_STATUS_TIMEOUT: Duration = Duration::from_secs(2);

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
    /// Enforces SemVer 2.0.0 §9 (forbidding leading zeros on numeric prerelease identifiers so
    /// `Ord` and `Eq` are strictly consistent) and rejects path separators or whitespace.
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
                if p.is_empty() {
                    return Err(format!("invalid prerelease in version '{raw}'"));
                }
                for seg in p.split('.') {
                    if seg.is_empty() {
                        return Err(format!("invalid prerelease in version '{raw}'"));
                    }
                    // SemVer 2.0.0 §9: numeric identifiers MUST NOT include leading zeroes.
                    if seg.len() > 1
                        && seg.starts_with('0')
                        && seg.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(format!(
                            "invalid numeric prerelease identifier '{seg}' with leading zero in '{raw}'"
                        ));
                    }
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

/// Metadata extracted from a Homebrew Cellar/Caskroom install path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomebrewInstall {
    pub cellar_path: PathBuf,
    pub package_spec: String,
    pub is_cask: bool,
}

/// How the currently executing `bottomless` binary was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallMethod {
    Standalone {
        exe_path: PathBuf,
    },
    Homebrew(HomebrewInstall),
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
            Self::Homebrew(_) => "homebrew",
            Self::Cargo { .. } => "cargo",
            Self::MacOsAppBundle { .. } => "macos_app_bundle",
        }
    }

    pub fn exe_path(&self) -> &Path {
        match self {
            Self::Standalone { exe_path } | Self::Cargo { exe_path, .. } => exe_path,
            Self::Homebrew(h) => &h.cellar_path,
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

    if let Some(hb) = detect_homebrew_install(&resolved) {
        return InstallMethod::Homebrew(hb);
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

fn detect_homebrew_install(path: &Path) -> Option<HomebrewInstall> {
    let comps: Vec<_> = path.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(root) = comp else {
            continue;
        };
        let is_cask = if *root == "Cellar" {
            false
        } else if *root == "Caskroom" {
            true
        } else {
            continue;
        };
        let Some(Component::Normal(pkg_os)) = comps.get(idx + 1) else {
            continue;
        };
        let pkg = pkg_os.to_string_lossy();
        if pkg != "bottomless" && !pkg.starts_with("bottomless@") {
            continue;
        }
        // Keg path: .../(Cellar|Caskroom)/<pkg>/<version>
        let mut keg = PathBuf::new();
        for c in comps.iter().take(idx + 3) {
            keg.push(c.as_os_str());
        }
        let package_spec = if is_cask {
            pkg.into_owned()
        } else {
            resolve_homebrew_formula_spec(&keg, &pkg)
        };
        return Some(HomebrewInstall {
            cellar_path: path.to_path_buf(),
            package_spec,
            is_cask,
        });
    }
    None
}

fn resolve_homebrew_formula_spec(keg_dir: &Path, formula_name: &str) -> String {
    let receipt_path = keg_dir.join("INSTALL_RECEIPT.json");
    if let Ok(raw) = fs::read_to_string(&receipt_path)
        && let Ok(doc) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(tap) = doc
            .get("source")
            .and_then(|s| s.get("tap"))
            .and_then(|t| t.as_str())
    {
        if tap == "homebrew/core" {
            if is_safe_brew_token(formula_name) {
                return formula_name.to_owned();
            }
        } else if is_safe_brew_token(tap) && is_safe_brew_token(formula_name) {
            return format!("{tap}/{formula_name}");
        }
    }
    if formula_name != "bottomless" && is_safe_brew_token(formula_name) {
        return format!("spiritledsoftware/tap/{formula_name}");
    }
    DEFAULT_HOMEBREW_FORMULA.to_owned()
}

fn is_safe_brew_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && !token.contains("..")
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'@'))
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

    // Prefer an entry that explicitly installs the `bottomless` binary over a stale
    // `bottomless-cli ` entry with an empty `bins` list.
    let mut fallback_pkg: Option<&str> = None;
    for (pkg_id, meta) in installs {
        let has_bin = meta
            .get("bins")
            .and_then(|v| v.as_array())
            .is_some_and(|bins| bins.iter().any(|b| b.as_str() == Some("bottomless")));
        if has_bin {
            if let Some(src) = parse_cargo_pkg_id_source(pkg_id) {
                return Some(src);
            }
        } else if fallback_pkg.is_none() && pkg_id.starts_with("bottomless-cli ") {
            fallback_pkg = Some(pkg_id.as_str());
        }
    }

    fallback_pkg.and_then(parse_cargo_pkg_id_source)
}

fn parse_cargo_pkg_id_source(pkg_id: &str) -> Option<CargoInstallSource> {
    let open = pkg_id.find('(')?;
    let close = pkg_id.rfind(')')?;
    if close <= open + 1 {
        return None;
    }
    let src = &pkg_id[open + 1..close];
    if let Some(local) = src.strip_prefix("path+file://") {
        let decoded = percent_decode_file_path(local);
        let path = PathBuf::from(&decoded);
        if is_safe_local_cargo_path(&path, &decoded) {
            return Some(CargoInstallSource::LocalPath(path));
        }
        return Some(CargoInstallSource::Unknown);
    }
    if let Some(git_rest) = src.strip_prefix("git+") {
        let clean = git_rest
            .split('#')
            .next()
            .unwrap_or(git_rest)
            .split('?')
            .next()
            .unwrap_or(git_rest);
        if let Some(validated) = validate_trusted_git_url(clean) {
            return Some(CargoInstallSource::Git { url: validated });
        }
        return Some(CargoInstallSource::Unknown);
    }
    if src.starts_with("registry+") {
        return Some(CargoInstallSource::CratesIo);
    }
    Some(CargoInstallSource::Unknown)
}

fn is_safe_local_cargo_path(path: &Path, raw: &str) -> bool {
    path.is_absolute()
        && !raw.starts_with('-')
        && !raw.bytes().any(|b| b == 0 || b.is_ascii_control())
}

/// Strictly validate a git URL parsed from `.crates2.json`:
/// - Must be valid `https://` URL with no credentials (`username`/`password`), no control chars.
/// - Must point to the canonical upstream `github.com/spiritledsoftware/bottomless` repository
///   so a crafted `.crates2.json` can never inject flags, leak credentials, or run untrusted
///   `build.rs` code from a third-party repository.
fn validate_trusted_git_url(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.starts_with('-') || raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let parsed = reqwest::Url::parse(raw).ok()?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let path = parsed
        .path()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_ascii_lowercase();
    if host == "github.com" && path == "/spiritledsoftware/bottomless" {
        Some(DEFAULT_GIT_REPO_URL.to_owned())
    } else {
        None
    }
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

fn normalize_checksum_filename(name: &str) -> &str {
    let stripped = name.strip_prefix('*').unwrap_or(name);
    stripped.strip_prefix("./").unwrap_or(stripped)
}

/// Parse a single-line `<sha256>  [filename]` checksum file (`.sha256`), verifying the optional
/// filename column matches `expected_tarball` when present.
pub fn parse_single_sha256(content: &str, expected_tarball: &str) -> Result<String, String> {
    let line = content
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| "checksum file is empty".to_owned())?;
    let mut parts = line.split_whitespace();
    let hash = parts
        .next()
        .ok_or_else(|| "checksum file is empty".to_owned())?;
    if let Some(name) = parts.next() {
        let normalized = normalize_checksum_filename(name);
        if normalized != expected_tarball {
            return Err(format!(
                "checksum file is for '{normalized}', expected '{expected_tarball}'"
            ));
        }
    }
    validate_sha256_hex(hash)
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
        if normalize_checksum_filename(name) == tarball_name {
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

/// Reader adapter enforcing a hard upper bound on total decompressed bytes read from a stream
/// (mitigating gzip decompression bombs before `tar` skips or buffers preceding entries/headers).
struct BoundedReader<R> {
    inner: R,
    read_bytes: u64,
    max_bytes: u64,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            read_bytes: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        if self.read_bytes > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed release archive exceeded safety cap of {} bytes",
                    self.max_bytes
                ),
            ));
        }
        Ok(n)
    }
}

/// Extract ONLY the regular file `<pkg_name>/bin/bottomless` from a `.tar.gz` archive,
/// enforcing a hard decompressed byte cap and entry count cap.
pub fn extract_binary_from_tar_gz(tarball_bytes: &[u8], pkg_name: &str) -> Result<Vec<u8>, String> {
    extract_binary_from_tar_gz_with_limits(
        tarball_bytes,
        pkg_name,
        MAX_DECOMPRESSED_ARCHIVE_BYTES,
        MAX_ARCHIVE_ENTRIES,
    )
}

fn extract_binary_from_tar_gz_with_limits(
    tarball_bytes: &[u8],
    pkg_name: &str,
    max_decompressed_bytes: u64,
    max_entries: usize,
) -> Result<Vec<u8>, String> {
    let expected = format!("{pkg_name}/bin/bottomless");
    let expected_dot = format!("./{expected}");
    let gz = BoundedReader::new(GzDecoder::new(tarball_bytes), max_decompressed_bytes);
    let mut archive = tar::Archive::new(gz);

    let entries = archive
        .entries()
        .map_err(|e| format!("failed to read release archive entries: {e}"))?;
    for (idx, entry_res) in entries.enumerate() {
        if idx >= max_entries {
            return Err(format!(
                "release archive exceeded maximum inspected entry count ({max_entries})"
            ));
        }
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

/// Probe `<exe> --version` in a scrubbed environment and parse its reported SemVer.
fn probe_binary_version(bin_path: &Path) -> Result<(String, SemVer), String> {
    let mut cmd = Command::new(bin_path);
    cmd.arg("--version").stdin(Stdio::null());
    // Scrub credential-bearing env vars when executing a freshly downloaded binary.
    for (k, _) in std::env::vars_os() {
        let key = k.to_string_lossy();
        if key.starts_with("BOTTOMLESS_")
            || key.starts_with("AWS_")
            || key.starts_with("GOOGLE_")
            || key.starts_with("GH_")
            || key.starts_with("GITHUB_")
        {
            cmd.env_remove(&k);
        }
    }
    let output = cmd
        .output()
        .map_err(|e| format!("failed executing '{} --version': {e}", bin_path.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'{} --version' exited with {}: {}",
            bin_path.display(),
            output.status,
            stderr.trim()
        ));
    }
    let ver_line = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    let reported_token = ver_line
        .strip_prefix("bottomless ")
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or_else(|| {
            format!(
                "binary '{}' returned unexpected `--version` output: '{ver_line}'",
                bin_path.display()
            )
        })?;
    let parsed = SemVer::parse(reported_token).map_err(|e| {
        format!(
            "binary '{}' returned unparseable `--version` output '{ver_line}': {e}",
            bin_path.display()
        )
    })?;
    Ok((ver_line, parsed))
}

/// Atomically stage `binary_bytes` beside `dest_path` using a CSPRNG `tempfile` (`O_CREAT|O_EXCL`,
/// `0o600` -> FD-based `fchmod 0o755`), close the FD before `execve`, strictly smoke-test
/// `<staged> --version == expected_version`, and atomically `rename(2)` over `dest_path`.
pub fn stage_verify_and_swap_binary(
    dest_path: &Path,
    binary_bytes: &[u8],
    expected_version: &SemVer,
) -> Result<String, String> {
    let raw_parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };

    let mut staged = tempfile::Builder::new()
        .prefix(".bottomless.upgrade.")
        .tempfile_in(parent)
        .map_err(|e| map_install_io_error("stage upgraded binary", dest_path, e))?;

    staged.as_file_mut().write_all(binary_bytes).map_err(|e| {
        format!(
            "failed writing staged binary '{}': {e}",
            staged.path().display()
        )
    })?;
    staged.as_file().sync_all().map_err(|e| {
        format!(
            "failed syncing staged binary '{}': {e}",
            staged.path().display()
        )
    })?;
    #[cfg(unix)]
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o755))
        .map_err(|e| {
            format!(
                "failed setting permissions on staged binary '{}': {e}",
                staged.path().display()
            )
        })?;

    // Close the writable FD before execve so Linux never hits ETXTBSY while keeping RAII unlink.
    let temp_path = staged.into_temp_path();
    let (ver_line, parsed_reported) = probe_binary_version(&temp_path)
        .map_err(|e| format!("downloaded binary failed pre-swap smoke test: {e}"))?;
    if parsed_reported != *expected_version {
        return Err(format!(
            "downloaded binary reported version {parsed_reported}, expected {expected_version}"
        ));
    }

    temp_path
        .persist(dest_path)
        .map_err(|e| map_install_io_error("replace binary", dest_path, e.error))?;
    Ok(ver_line)
}

fn map_install_io_error(action: &str, dest_path: &Path, err: io::Error) -> String {
    if err.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "permission denied trying to {action} at '{}': {err}\n  \
             hint: retry with elevated privileges (e.g. `sudo bottomless upgrade`) \
             or install into a user-writable directory such as `~/.local/bin`",
            dest_path.display()
        )
    } else {
        format!("failed to {action} at '{}': {err}", dest_path.display())
    }
}

/// Live mounted Volume detected during upgrade so the CLI can advise restarting it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveMountNotice {
    pub volume: String,
    pub mountpoint: String,
    pub restart_hint: String,
}

/// Scan configured Volumes for live running daemons via IPC sockets (bounded timeout).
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
        let mountpoint = match tokio::time::timeout(
            IPC_STATUS_TIMEOUT,
            client.request(&IpcRequest::Status, |_| {}),
        )
        .await
        {
            Ok(Ok(val)) => serde_json::from_value::<StatusReport>(val.clone())
                .ok()
                .and_then(|s| s.mountpoint)
                .or_else(|| {
                    val.get("mountpoint")
                        .and_then(|m| m.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "<mountpoint>".to_owned()),
            _ => "<mountpoint>".to_owned(),
        };
        live.push(LiveMountNotice {
            restart_hint: format_restart_hint(&name, &mountpoint, config_dir),
            volume: name,
            mountpoint,
        });
    }
    live
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'@'))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Format OS-appropriate unmount and service restart instructions for a running mounted Volume.
pub fn format_restart_hint(volume: &str, mountpoint: &str, config_dir: Option<&Path>) -> String {
    let vol_q = shell_quote(volume);
    let mp_q = shell_quote(mountpoint);
    let cfg_flag = match config_dir {
        Some(dir) => format!(" --config-dir {}", shell_quote(&dir.display().to_string())),
        None => String::new(),
    };
    let unmount_cmd = format!("bottomless unmount {vol_q}{cfg_flag}");
    if cfg!(target_os = "macos") {
        let label_seg = sanitize_launchd_label_segment(volume);
        format!(
            "{unmount_cmd} && launchctl kickstart -k gui/$(id -u)/com.bottomless.mount.{label_seg}  \
             (or remount at {mp_q}; macOS Keychain may prompt once for the updated binary)"
        )
    } else {
        let unit_name = sanitize_launchd_label_segment(volume);
        format!(
            "{unmount_cmd} && systemctl --user restart bottomless-{unit_name}.service  \
             (or `bottomless@{vol_q}.service`, or remount at {mp_q})"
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
    pub brew_program_override: Option<PathBuf>,
    pub cargo_program_override: Option<PathBuf>,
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
            brew_program_override: None,
            cargo_program_override: None,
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
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many HTTP redirects");
        }
        let had_https = attempt.previous().iter().any(|u| u.scheme() == "https");
        if had_https && attempt.url().scheme() != "https" {
            return attempt.error("refusing insecure HTTPS-to-HTTP redirect downgrade");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT)
        .redirect(redirect_policy)
        .user_agent(format!("bottomless/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("failed to initialize HTTP client: {e}"))
}

/// Resolve the latest stable release tag from GitHub's `/releases/latest` redirect using `HEAD`
/// (avoiding downloading HTML bodies and avoiding GitHub REST API rate limits).
pub async fn resolve_latest_version(
    client: &reqwest::Client,
    latest_url: &str,
) -> Result<SemVer, String> {
    let resp = client
        .head(latest_url)
        .send()
        .await
        .map_err(|e| format!("failed to resolve latest release from {latest_url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "failed to resolve latest release from {latest_url}: HTTP {}",
            resp.status()
        ));
    }
    let tag = resp
        .url()
        .path_segments()
        .and_then(|mut segs| segs.rfind(|s| !s.is_empty()))
        .ok_or_else(|| format!("could not extract release tag from '{}'", resp.url()))?;
    if !tag.starts_with('v') {
        return Err(format!(
            "latest release URL '{}' did not redirect to a vX.Y.Z release tag",
            resp.url()
        ));
    }
    SemVer::parse(tag)
}

enum DownloadError {
    NotFound(String),
    Other(String),
}

impl DownloadError {
    fn into_message(self) -> String {
        match self {
            Self::NotFound(m) | Self::Other(m) => m,
        }
    }
}

async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, DownloadError> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| DownloadError::Other(format!("failed to download {url}: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(DownloadError::NotFound(format!(
            "download failed for {url}: HTTP 404 Not Found"
        )));
    }
    if !resp.status().is_success() {
        return Err(DownloadError::Other(format!(
            "download failed for {url}: HTTP {}",
            resp.status()
        )));
    }
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(DownloadError::Other(format!(
            "response from {url} is {cl} bytes, exceeding safety cap of {max_bytes} bytes"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| DownloadError::Other(format!("error reading response body from {url}: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DownloadError::Other(format!(
                "response from {url} exceeded safety cap of {max_bytes} bytes"
            )));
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
    match download_bounded(client, &single_url, MAX_CHECKSUM_BYTES).await {
        Ok(bytes) => {
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("invalid UTF-8 in {single_url}: {e}"))?;
            parse_single_sha256(&text, tarball)
        }
        Err(DownloadError::Other(err)) => Err(err),
        Err(DownloadError::NotFound(primary_err)) => {
            let sums_url = format!("{base}/SHA256SUMS");
            let bytes = download_bounded(client, &sums_url, MAX_CHECKSUM_BYTES)
                .await
                .map_err(|fallback_err| {
                    format!(
                        "failed to fetch checksum: {primary_err}; fallback failed: {}",
                        fallback_err.into_message()
                    )
                })?;
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("invalid UTF-8 in {sums_url}: {e}"))?;
            parse_sha256sums(&text, tarball)
        }
    }
}

fn default_cargo_home() -> Option<PathBuf> {
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.is_empty()
    {
        return Some(PathBuf::from(ch));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo"))
}

/// Best-effort read of local crate version from `<dir>/Cargo.toml` (falling back to workspace
/// `Cargo.toml` when `version.workspace = true`).
fn read_local_crate_version(crate_dir: &Path) -> Option<SemVer> {
    let raw = fs::read_to_string(crate_dir.join("Cargo.toml")).ok()?;
    if let Some(ver) = extract_toml_version_literal(&raw) {
        return SemVer::parse(&ver).ok();
    }
    if raw.contains("version.workspace") {
        let mut cur = crate_dir.parent();
        while let Some(ancestor) = cur {
            let ws_toml = ancestor.join("Cargo.toml");
            if let Ok(ws_raw) = fs::read_to_string(&ws_toml)
                && ws_raw.contains("[workspace.package]")
                && let Some(ver) = extract_toml_version_literal(&ws_raw)
            {
                return SemVer::parse(&ver).ok();
            }
            cur = ancestor.parent();
        }
    }
    None
}

fn extract_toml_version_literal(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(rhs) = rest.strip_prefix('=') {
                let val = rhs.trim().trim_matches('"');
                if !val.is_empty() && !val.starts_with('{') {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

fn build_cargo_upgrade_args(
    source: &CargoInstallSource,
    explicit_version: bool,
    target: Option<&SemVer>,
) -> Vec<String> {
    let mut args = vec!["install".to_owned()];
    if !explicit_version
        && let CargoInstallSource::LocalPath(dir) = source
        && dir.join("Cargo.toml").is_file()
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
        if let Some(tag) = target {
            args.push("--tag".to_owned());
            args.push(tag.tag());
        }
        args.push("bottomless-cli".to_owned());
    }
    args.push("--locked".to_owned());
    args.push("--force".to_owned());
    args
}

fn build_brew_upgrade_args(hb: &HomebrewInstall, force: bool) -> Vec<String> {
    let mut args = Vec::with_capacity(3);
    args.push(if force { "reinstall" } else { "upgrade" }.to_owned());
    if hb.is_cask {
        args.push("--cask".to_owned());
    }
    args.push(hb.package_spec.clone());
    args
}

fn run_delegated_command(
    program: &Path,
    args: &[String],
    capture_output: bool,
) -> Result<(), String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if capture_output {
        cmd.stdin(Stdio::null());
        let out = cmd
            .output()
            .map_err(|e| format!("failed to execute `{}`: {e}", program.display()))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(format!(
                "`{} {}` failed ({}): {detail}",
                program.display(),
                args.join(" "),
                out.status
            ));
        }
    } else {
        let status = cmd
            .status()
            .map_err(|e| format!("failed to execute `{}`: {e}", program.display()))?;
        if !status.success() {
            return Err(format!(
                "`{} {}` exited with {status}",
                program.display(),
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
    let explicit_version = opts.target_version.is_some();

    // Validate install-method constraints early (while still permitting read-only `--check` on
    // macOS `.app` bundles).
    if let InstallMethod::MacOsAppBundle { ref app_path } = method
        && !opts.check_only
    {
        return Err(format!(
            "cannot self-upgrade inside signed macOS app bundle '{}': \
             replacing the inner binary invalidates the .app and BottomlessFS.appex signature.\n  \
             Update the full app bundle (or rebuild via scripts/build-macos-app.sh).",
            app_path.display()
        ));
    }

    if let InstallMethod::Homebrew(ref hb) = method {
        if opts.from_release {
            return Err(format!(
                "refusing to overwrite Homebrew-managed binary at '{}' with `--from-release`.\n  \
                 Run `bottomless upgrade` without `--from-release` (or `brew upgrade {}`), \
                 or uninstall the Homebrew package first.",
                hb.cellar_path.display(),
                hb.package_spec
            ));
        }
        if explicit_version {
            return Err(format!(
                "Homebrew manages package versions and cannot pin `--version {}`.\n  \
                 Run `bottomless upgrade` without `--version` to upgrade to the latest tap release.",
                opts.target_version.as_deref().unwrap_or("")
            ));
        }
    }

    // Cargo LocalPath rebuilds work completely offline and never gate on GitHub `releases/latest`
    // because the local checkout may contain unreleased commits at the same or newer SemVer.
    if let InstallMethod::Cargo {
        ref exe_path,
        source: CargoInstallSource::LocalPath(ref dir),
    } = method
        && !opts.from_release
        && !explicit_version
        && dir.join("Cargo.toml").is_file()
    {
        let args =
            build_cargo_upgrade_args(&CargoInstallSource::LocalPath(dir.clone()), false, None);
        let planned_cmd = format!("cargo {}", args.join(" "));
        let local_ver = read_local_crate_version(dir).unwrap_or_else(|| current.clone());
        if opts.check_only {
            return Ok(UpgradeReport {
                action: "local_rebuild_available".to_owned(),
                install_method: method.kind_name().to_owned(),
                current_version: current.tag(),
                target_version: local_ver.tag(),
                target_triple: host_release_target().ok().map(str::to_owned),
                exe_path: exe_path.display().to_string(),
                delegated_command: Some(planned_cmd),
                live_mounts: Vec::new(),
            });
        }

        if !opts.json {
            eprintln!("Delegating to: {planned_cmd}");
        }
        let program = opts
            .cargo_program_override
            .clone()
            .unwrap_or_else(|| PathBuf::from("cargo"));
        let args_clone = args.clone();
        let capture = opts.json;
        tokio::task::spawn_blocking(move || run_delegated_command(&program, &args_clone, capture))
            .await
            .map_err(|e| format!("delegated cargo task failed: {e}"))??;

        let installed_ver = probe_binary_version(exe_path)
            .map(|(_, v)| v)
            .unwrap_or(local_ver);
        let live_mounts = find_live_mounts(opts.config_dir.as_deref()).await;
        return Ok(UpgradeReport {
            action: "delegated".to_owned(),
            install_method: method.kind_name().to_owned(),
            current_version: current.tag(),
            target_version: installed_ver.tag(),
            target_triple: host_release_target().ok().map(str::to_owned),
            exe_path: exe_path.display().to_string(),
            delegated_command: Some(planned_cmd),
            live_mounts,
        });
    }

    let client = build_http_client()?;
    let target = match &opts.target_version {
        Some(v) => SemVer::parse(v)?,
        None => resolve_latest_version(&client, &opts.latest_url).await?,
    };

    let cmp = target.cmp(&current);
    // `--force` reinstalls an identical version, but NEVER silently downgrades when running a
    // newer build than the latest GitHub release unless `--version` was explicitly passed.
    let is_up_to_date = match cmp {
        Ordering::Equal => !opts.force,
        Ordering::Less => !explicit_version,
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
        InstallMethod::Homebrew(hb) => {
            let args = build_brew_upgrade_args(hb, opts.force && cmp == Ordering::Equal);
            Some(format!("brew {}", args.join(" ")))
        }
        InstallMethod::Cargo { source, .. } if !opts.from_release => {
            let args = build_cargo_upgrade_args(source, explicit_version, Some(&target));
            Some(format!("cargo {}", args.join(" ")))
        }
        _ => None,
    };

    if opts.check_only {
        let action = match cmp {
            Ordering::Greater => "update_available",
            Ordering::Equal => "reinstall_available",
            Ordering::Less => "downgrade_available",
        };
        return Ok(UpgradeReport {
            action: action.to_owned(),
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
        InstallMethod::Homebrew(hb) => {
            let args = build_brew_upgrade_args(hb, opts.force && cmp == Ordering::Equal);
            if !opts.json {
                eprintln!("Delegating to: brew {}", args.join(" "));
            }
            let program = opts
                .brew_program_override
                .clone()
                .unwrap_or_else(|| PathBuf::from("brew"));
            let args_clone = args.clone();
            let capture = opts.json;
            tokio::task::spawn_blocking(move || {
                run_delegated_command(&program, &args_clone, capture)
            })
            .await
            .map_err(|e| format!("delegated brew task failed: {e}"))??;

            // Probe actual post-brew version (the tap may lag a freshly published GitHub Release).
            let post_ver = probe_binary_version(&exe_path)
                .map(|(_, v)| v)
                .unwrap_or_else(|_| target.clone());
            let live_mounts = find_live_mounts(opts.config_dir.as_deref()).await;
            Ok(UpgradeReport {
                action: "delegated".to_owned(),
                install_method: method.kind_name().to_owned(),
                current_version: current.tag(),
                target_version: post_ver.tag(),
                target_triple: host_release_target().ok().map(str::to_owned),
                exe_path: hb.cellar_path.display().to_string(),
                delegated_command: planned_delegated,
                live_mounts,
            })
        }
        InstallMethod::Cargo {
            exe_path: cargo_exe,
            source,
        } if !opts.from_release => {
            let args = build_cargo_upgrade_args(source, explicit_version, Some(&target));
            if !opts.json {
                eprintln!("Delegating to: cargo {}", args.join(" "));
            }
            let program = opts
                .cargo_program_override
                .clone()
                .unwrap_or_else(|| PathBuf::from("cargo"));
            let args_clone = args.clone();
            let capture = opts.json;
            tokio::task::spawn_blocking(move || {
                run_delegated_command(&program, &args_clone, capture)
            })
            .await
            .map_err(|e| format!("delegated cargo task failed: {e}"))??;

            let post_ver = probe_binary_version(cargo_exe)
                .map(|(_, v)| v)
                .unwrap_or_else(|_| target.clone());
            let live_mounts = find_live_mounts(opts.config_dir.as_deref()).await;
            Ok(UpgradeReport {
                action: "delegated".to_owned(),
                install_method: method.kind_name().to_owned(),
                current_version: current.tag(),
                target_version: post_ver.tag(),
                target_triple: host_release_target().ok().map(str::to_owned),
                exe_path: cargo_exe.display().to_string(),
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
            let tarball_bytes = download_bounded(&client, &tarball_url, MAX_TARBALL_BYTES)
                .await
                .map_err(DownloadError::into_message)?;
            let expected_sha = fetch_expected_sha256(&client, &base, &tarball).await?;
            verify_sha256(&tarball_bytes, &expected_sha)?;

            let dest = exe_path.clone();
            let target_clone = target.clone();
            let pkg_clone = pkg.clone();
            tokio::task::spawn_blocking(move || {
                let binary_bytes = extract_binary_from_tar_gz(&tarball_bytes, &pkg_clone)?;
                stage_verify_and_swap_binary(&dest, &binary_bytes, &target_clone)
            })
            .await
            .map_err(|e| format!("upgrade staging task failed: {e}"))??;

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
            let _ = write!(
                out,
                "bottomless {} is already up to date (target: {})",
                report.current_version, report.target_version
            );
        }
        "update_available" => {
            let _ = write!(
                out,
                "Update available: {} -> {} ({}, {})",
                report.current_version,
                report.target_version,
                report.install_method,
                report.exe_path
            );
            if let Some(cmd) = &report.delegated_command {
                let _ = write!(out, "\n  Would run: {cmd}");
            }
        }
        "reinstall_available" => {
            let _ = write!(
                out,
                "Reinstall planned: {} ({}, {})",
                report.target_version, report.install_method, report.exe_path
            );
            if let Some(cmd) = &report.delegated_command {
                let _ = write!(out, "\n  Would run: {cmd}");
            }
        }
        "downgrade_available" => {
            let _ = write!(
                out,
                "Downgrade planned: {} -> {} ({}, {})",
                report.current_version,
                report.target_version,
                report.install_method,
                report.exe_path
            );
            if let Some(cmd) = &report.delegated_command {
                let _ = write!(out, "\n  Would run: {cmd}");
            }
        }
        "local_rebuild_available" => {
            let _ = write!(
                out,
                "Local Cargo rebuild planned: {} -> {} ({})",
                report.current_version, report.target_version, report.exe_path
            );
            if let Some(cmd) = &report.delegated_command {
                let _ = write!(out, "\n  Would run: {cmd}");
            }
        }
        "upgraded" => {
            let _ = write!(
                out,
                "Upgraded bottomless {} -> {} at {}",
                report.current_version, report.target_version, report.exe_path
            );
        }
        "downgraded" => {
            let _ = write!(
                out,
                "Downgraded bottomless {} -> {} at {}",
                report.current_version, report.target_version, report.exe_path
            );
        }
        "delegated" => {
            let _ = write!(
                out,
                "Upgraded bottomless via {} ({} -> {})",
                report.install_method, report.current_version, report.target_version
            );
            if let Some(cmd) = &report.delegated_command {
                let _ = write!(out, "\n  Command: {cmd}");
            }
        }
        other => {
            let _ = write!(
                out,
                "bottomless upgrade ({other}): {} -> {}",
                report.current_version, report.target_version
            );
        }
    }

    if !report.live_mounts.is_empty() {
        out.push_str(
            "\n\nNotice: the following mounted Volumes are still running the previous binary:",
        );
        for m in &report.live_mounts {
            let _ = write!(
                out,
                "\n  - {} ({})\n    restart: {}",
                m.volume, m.mountpoint, m.restart_hint
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bottomless_core::config::{KeyStoreConfig, VolumeConfig};
    use bottomless_core::crypto::VolumeId;
    use bottomless_core::ipc::{
        CancellationToken, IpcHandler, IpcHandlerError, IpcServer, ProgressSender,
    };
    use bottomless_core::vfs::CasePolicy;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn semver_parsing_ordering_and_leading_zero_prerelease_rejection() {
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

        // Reject invalid, path-traversal, and SemVer 2.0.0 §9 leading-zero numeric prereleases
        assert!(SemVer::parse("../v1.0.0").is_err());
        assert!(SemVer::parse("v1.0.0/foo").is_err());
        assert!(SemVer::parse("v01.0.0").is_err());
        assert!(SemVer::parse("v1.2").is_err());
        assert!(SemVer::parse("v1.2.3-").is_err());
        assert!(SemVer::parse("v0.2.0-rc.01").is_err());
        assert!(SemVer::parse("v0.2.0-01").is_err());
        assert!(SemVer::parse("").is_err());
        // Leading zero in alphanumeric prerelease identifier is legal per SemVer 2.0.0 §9
        assert!(SemVer::parse("v0.2.0-0a").is_ok());
    }

    #[test]
    fn checksum_parsers_filename_validation_and_verifier() {
        let data = b"bottomless release tarball payload";
        let digest = hex::encode(Sha256::digest(data));
        let tarball = "bottomless-v0.1.1-aarch64-apple-darwin.tar.gz";

        let single = format!("{digest}  {tarball}\n");
        assert_eq!(parse_single_sha256(&single, tarball).unwrap(), digest);
        // Reject mismatched filename in .sha256
        assert!(parse_single_sha256(&single, "other.tar.gz").is_err());
        // Bare hash without filename still accepted
        assert_eq!(parse_single_sha256(&digest, tarball).unwrap(), digest);

        let sums = format!(
            "0000000000000000000000000000000000000000000000000000000000000000  other.tar.gz\n\
             {digest}  *./{tarball}\n"
        );
        assert_eq!(parse_sha256sums(&sums, tarball).unwrap(), digest);
        let sums_dot = format!("{digest}  ./{tarball}\n");
        assert_eq!(parse_sha256sums(&sums_dot, tarball).unwrap(), digest);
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
    fn detect_install_methods_receipts_and_cargo_url_sanitization() {
        let tmp = TempDir::new().unwrap();

        // 1. Standalone binary
        let standalone = tmp.path().join("local/bin/bottomless");
        fs::create_dir_all(standalone.parent().unwrap()).unwrap();
        fs::write(&standalone, b"bin").unwrap();
        assert!(matches!(
            detect_install_method(&standalone, None),
            InstallMethod::Standalone { .. }
        ));

        // 2. Homebrew Cellar with INSTALL_RECEIPT.json (via symlink)
        let keg = tmp.path().join("opt/homebrew/Cellar/bottomless/0.1.1");
        let cellar_bin = keg.join("bin/bottomless");
        fs::create_dir_all(cellar_bin.parent().unwrap()).unwrap();
        fs::write(&cellar_bin, b"bin").unwrap();
        fs::write(
            keg.join("INSTALL_RECEIPT.json"),
            r#"{"source":{"tap":"customorg/tap"}}"#,
        )
        .unwrap();
        let brew_link = tmp.path().join("opt/homebrew/bin/bottomless");
        fs::create_dir_all(brew_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&cellar_bin, &brew_link).unwrap();
        match detect_install_method(&brew_link, None) {
            InstallMethod::Homebrew(hb) => {
                assert!(!hb.is_cask);
                assert_eq!(hb.package_spec, "customorg/tap/bottomless");
            }
            other => panic!("expected Homebrew, got {other:?}"),
        }

        // 3. Versioned Homebrew formula (Cellar/bottomless@0.2/...) & Caskroom
        let ver_bin = tmp
            .path()
            .join("opt/homebrew/Cellar/bottomless@0.2/0.2.0/bin/bottomless");
        fs::create_dir_all(ver_bin.parent().unwrap()).unwrap();
        fs::write(&ver_bin, b"bin").unwrap();
        match detect_install_method(&ver_bin, None) {
            InstallMethod::Homebrew(hb) => {
                assert!(!hb.is_cask);
                assert_eq!(hb.package_spec, "spiritledsoftware/tap/bottomless@0.2");
            }
            other => panic!("expected versioned Homebrew, got {other:?}"),
        }

        let cask_bin = tmp
            .path()
            .join("opt/homebrew/Caskroom/bottomless/0.2.0/bottomless");
        fs::create_dir_all(cask_bin.parent().unwrap()).unwrap();
        fs::write(&cask_bin, b"bin").unwrap();
        match detect_install_method(&cask_bin, None) {
            InstallMethod::Homebrew(hb) => {
                assert!(hb.is_cask);
                assert_eq!(hb.package_spec, "bottomless");
                assert_eq!(
                    build_brew_upgrade_args(&hb, false),
                    vec!["upgrade", "--cask", "bottomless"]
                );
                assert_eq!(
                    build_brew_upgrade_args(&hb, true),
                    vec!["reinstall", "--cask", "bottomless"]
                );
            }
            other => panic!("expected Homebrew cask, got {other:?}"),
        }

        // 4. macOS .app bundle
        let app_bin = tmp
            .path()
            .join("Applications/Bottomless.app/Contents/MacOS/bottomless");
        fs::create_dir_all(app_bin.parent().unwrap()).unwrap();
        fs::write(&app_bin, b"bin").unwrap();
        assert!(matches!(
            detect_install_method(&app_bin, None),
            InstallMethod::MacOsAppBundle { .. }
        ));

        // 5. Cargo .crates2.json security validation (rejects untrusted repo, credentials, flags)
        let evil_git = r#"{"installs":{"bottomless-cli 0.1.1 (git+https://user:secret@evil.example/repo#abc)":{"bins":["bottomless"]}}}"#;
        assert_eq!(
            parse_cargo_install_source_str(evil_git),
            Some(CargoInstallSource::Unknown)
        );
        let flag_inject =
            r#"{"installs":{"bottomless-cli 0.1.1 (git+--config=foo)":{"bins":["bottomless"]}}}"#;
        assert_eq!(
            parse_cargo_install_source_str(flag_inject),
            Some(CargoInstallSource::Unknown)
        );
        let trusted_git = r#"{"installs":{"bottomless-cli 0.1.1 (git+https://github.com/spiritledsoftware/bottomless.git#abc123)":{"bins":["bottomless"]}}}"#;
        assert_eq!(
            parse_cargo_install_source_str(trusted_git),
            Some(CargoInstallSource::Git {
                url: DEFAULT_GIT_REPO_URL.to_owned()
            })
        );
        // Prefer entry with bins: ["bottomless"] over stale empty-bins entry
        let stale_and_live = r#"{"installs":{"bottomless-cli 0.0.1 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":[]},"bottomless-cli 0.2.0 (git+https://github.com/spiritledsoftware/bottomless#def)":{"bins":["bottomless"]}}}"#;
        assert_eq!(
            parse_cargo_install_source_str(stale_and_live),
            Some(CargoInstallSource::Git {
                url: DEFAULT_GIT_REPO_URL.to_owned()
            })
        );
    }

    #[test]
    fn tar_extraction_rejects_symlinks_and_decompression_bombs() {
        let pkg = "bottomless-v0.2.0-aarch64-apple-darwin";

        // 1. Symlink entry at expected binary path must be rejected
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o777);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_cksum();
            builder
                .append_link(&mut header, format!("{pkg}/bin/bottomless"), "/etc/passwd")
                .unwrap();
            builder.finish().unwrap();
        }
        let sym_tarball = gz.finish().unwrap();
        let err = extract_binary_from_tar_gz(&sym_tarball, pkg).unwrap_err();
        assert!(err.contains("not a regular file"), "got: {err}");

        // 2. BoundedReader catches oversized decompressed stream before skipping large entries
        let big_junk = vec![0u8; 256 * 1024];
        let mut gz2 = GzEncoder::new(Vec::new(), Compression::best());
        {
            let mut builder = tar::Builder::new(&mut gz2);
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(big_junk.len() as u64);
            h1.set_mode(0o644);
            h1.set_entry_type(tar::EntryType::Regular);
            h1.set_cksum();
            builder
                .append_data(&mut h1, format!("{pkg}/junk.bin"), big_junk.as_slice())
                .unwrap();
            builder.finish().unwrap();
        }
        let bomb_tarball = gz2.finish().unwrap();
        let err =
            extract_binary_from_tar_gz_with_limits(&bomb_tarball, pkg, 64 * 1024, 16).unwrap_err();
        assert!(err.contains("exceeded safety cap"), "got: {err}");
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
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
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
                            let _ = write!(head, "{k}: {v}\r\n");
                        }
                        head.push_str("\r\n");
                        let _ = stream.write_all(head.as_bytes()).await;
                        if method != "HEAD" {
                            let _ = stream.write_all(body).await;
                        }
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
    async fn end_to_end_check_upgrade_force_and_downgrade_protection() {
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
                vec![("Location".to_owned(), format!("/releases/tag/{tag}?ref=ok"))],
                Vec::new(),
            ),
        );
        routes.insert(
            format!("/releases/tag/{tag}?ref=ok"),
            (200, vec![], Vec::new()),
        );
        routes.insert(
            format!("/download/{tag}/{tarball_name}"),
            (200, vec![], tarball),
        );
        routes.insert(
            format!("/download/{tag}/SHA256SUMS"),
            (
                200,
                vec![],
                format!("{sha}  ./{tarball_name}\n").into_bytes(),
            ),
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
        assert_eq!(fs::read(&exe).unwrap(), old_script);

        // 2. Real upgrade verifies SHA256SUMS fallback (`./` prefix), smoke-tests, swaps atomically
        let rep = run_upgrade(&base_opts).await.unwrap();
        assert_eq!(rep.action, "upgraded");
        assert_eq!(rep.target_version, "v0.2.0");
        assert_eq!(fs::read(&exe).unwrap(), new_script);

        // 3. Already on target version -> up_to_date; --force reinstalls
        let mut same_opts = base_opts.clone();
        same_opts.current_version_override = Some("0.2.0".to_owned());
        assert_eq!(run_upgrade(&same_opts).await.unwrap().action, "up_to_date");

        let mut force_same = same_opts.clone();
        force_same.force = true;
        assert_eq!(run_upgrade(&force_same).await.unwrap().action, "upgraded");

        // 4. Running newer version than latest release -> NEVER silently downgrades, even with --force
        let mut newer_opts = base_opts.clone();
        newer_opts.current_version_override = Some("0.3.0".to_owned());
        newer_opts.force = true;
        assert_eq!(run_upgrade(&newer_opts).await.unwrap().action, "up_to_date");

        // 5. Explicit --version v0.2.0 from 0.3.0 -> downgrades cleanly
        let mut down_opts = newer_opts.clone();
        down_opts.target_version = Some("0.2.0".to_owned());
        assert_eq!(run_upgrade(&down_opts).await.unwrap().action, "downgraded");

        server.abort();
    }

    #[tokio::test]
    async fn checksum_mismatch_and_unparseable_smoke_test_preserve_original_and_clean_staged() {
        let triple = host_release_target().unwrap();
        let tag = "v0.2.0";
        let pkg = format!("bottomless-{tag}-{triple}");
        let tarball_name = format!("{pkg}.tar.gz");
        // Unparseable `--version` output must be rejected (never silently accepted).
        let unparseable_script = b"#!/bin/sh\necho \"bottomless garbage\"\n";
        let tarball = make_mock_tarball(&pkg, unparseable_script);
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
        // Second tag with bad checksum
        let bad_tag = "v0.2.1";
        let bad_pkg = format!("bottomless-{bad_tag}-{triple}");
        let bad_tb_name = format!("{bad_pkg}.tar.gz");
        routes.insert(
            format!("/download/{bad_tag}/{bad_tb_name}"),
            (
                200,
                vec![],
                make_mock_tarball(&bad_pkg, b"#!/bin/sh\necho \"bottomless 0.2.1\"\n"),
            ),
        );
        routes.insert(
            format!("/download/{bad_tag}/{bad_tb_name}.sha256"),
            (
                200,
                vec![],
                format!(
                    "0000000000000000000000000000000000000000000000000000000000000000  {bad_tb_name}\n"
                )
                .into_bytes(),
            ),
        );

        let (base, server) = spawn_mock_release_server(routes).await;
        let tmp = TempDir::new().unwrap();
        let exe = tmp.path().join("bottomless");
        let original = b"original-binary";
        fs::write(&exe, original).unwrap();

        // 1. Unparseable `--version` fails pre-swap smoke test & leaves zero staged files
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
        assert!(err.contains("unparseable `--version` output"), "got: {err}");
        assert_eq!(fs::read(&exe).unwrap(), original);
        let leftover: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".bottomless.upgrade.")
            })
            .collect();
        assert!(leftover.is_empty(), "leftover staged files: {leftover:?}");

        // 2. Checksum mismatch fails before extraction
        let mut bad_opts = opts;
        bad_opts.target_version = Some(bad_tag.to_owned());
        let err = run_upgrade(&bad_opts).await.unwrap_err();
        assert!(err.contains("SHA-256 checksum mismatch"), "got: {err}");
        assert_eq!(fs::read(&exe).unwrap(), original);
        server.abort();
    }

    #[tokio::test]
    async fn cargo_local_path_delegates_offline_and_homebrew_delegates_cleanly() {
        let tmp = TempDir::new().unwrap();

        // 1. Cargo LocalPath works offline (invalid latest_url never contacted!)
        let cargo_home = tmp.path().join("cargo");
        let cargo_bin = cargo_home.join("bin/bottomless");
        fs::create_dir_all(cargo_bin.parent().unwrap()).unwrap();
        fs::write(&cargo_bin, b"#!/bin/sh\necho \"bottomless 0.2.0\"\n").unwrap();
        fs::set_permissions(&cargo_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let local_crate = tmp.path().join("repo/crates/bottomless-cli");
        fs::create_dir_all(&local_crate).unwrap();
        fs::write(
            local_crate.join("Cargo.toml"),
            "[package]\nname = \"bottomless-cli\"\nversion = \"0.2.5\"\n",
        )
        .unwrap();
        let crates2 = serde_json::json!({
            "installs": {
                format!("bottomless-cli 0.2.0 (path+file://{})", local_crate.display()): {
                    "bins": ["bottomless"]
                }
            }
        });
        fs::write(cargo_home.join(".crates2.json"), crates2.to_string()).unwrap();

        // Mock `cargo` script that records argv and updates `cargo_bin` to report 0.2.5
        let cargo_log = tmp.path().join("cargo.args");
        let mock_cargo = tmp.path().join("mock-cargo");
        fs::write(
            &mock_cargo,
            format!(
                "#!/bin/sh\necho \"$@\" > \"{}\"\nprintf '#!/bin/sh\\necho \"bottomless 0.2.5\"\\n' > \"{}\"\nchmod 755 \"{}\"\n",
                cargo_log.display(),
                cargo_bin.display(),
                cargo_bin.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_cargo, fs::Permissions::from_mode(0o755)).unwrap();

        let local_opts = UpgradeOptions {
            exe_path_override: Some(cargo_bin.clone()),
            current_version_override: Some("0.2.0".to_owned()),
            cargo_home_override: Some(cargo_home),
            cargo_program_override: Some(mock_cargo),
            latest_url: "http://127.0.0.1:1/unreachable".to_owned(),
            config_dir: Some(tmp.path().join("cfg")),
            json: true,
            ..Default::default()
        };
        let mut local_check = local_opts.clone();
        local_check.check_only = true;
        let rep = run_upgrade(&local_check).await.unwrap();
        assert_eq!(rep.action, "local_rebuild_available");
        assert_eq!(rep.target_version, "v0.2.5");
        assert!(rep.delegated_command.as_deref().unwrap().contains("--path"));

        let rep = run_upgrade(&local_opts).await.unwrap();
        assert_eq!(rep.action, "delegated");
        assert_eq!(rep.target_version, "v0.2.5");
        let recorded = fs::read_to_string(&cargo_log).unwrap();
        assert!(recorded.contains("--path"), "cargo args: {recorded}");
        assert!(
            recorded.contains("--locked --force"),
            "cargo args: {recorded}"
        );

        // 2. Homebrew: rejects --version, rejects --from-release, delegates `brew upgrade` & `reinstall`
        let keg = tmp.path().join("Cellar/bottomless/0.1.1");
        let brew_bin = keg.join("bin/bottomless");
        fs::create_dir_all(brew_bin.parent().unwrap()).unwrap();
        fs::write(&brew_bin, b"#!/bin/sh\necho \"bottomless 0.2.0\"\n").unwrap();
        fs::set_permissions(&brew_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let err = run_upgrade(&UpgradeOptions {
            target_version: Some("v0.1.0".to_owned()),
            exe_path_override: Some(brew_bin.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("cannot pin `--version"), "got: {err}");

        let err = run_upgrade(&UpgradeOptions {
            from_release: true,
            exe_path_override: Some(brew_bin.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("Homebrew-managed binary"), "got: {err}");

        let mut routes = std::collections::HashMap::new();
        routes.insert(
            "/releases/latest".to_owned(),
            (
                302,
                vec![("Location".to_owned(), "/releases/tag/v0.2.0".to_owned())],
                Vec::new(),
            ),
        );
        routes.insert("/releases/tag/v0.2.0".to_owned(), (200, vec![], Vec::new()));
        let (base, server) = spawn_mock_release_server(routes).await;

        let brew_log = tmp.path().join("brew.args");
        let mock_brew = tmp.path().join("mock-brew");
        fs::write(
            &mock_brew,
            format!("#!/bin/sh\necho \"$@\" > \"{}\"\n", brew_log.display()),
        )
        .unwrap();
        fs::set_permissions(&mock_brew, fs::Permissions::from_mode(0o755)).unwrap();

        let rep = run_upgrade(&UpgradeOptions {
            exe_path_override: Some(brew_bin.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            latest_url: format!("{base}/releases/latest"),
            brew_program_override: Some(mock_brew.clone()),
            config_dir: Some(tmp.path().join("cfg")),
            json: true,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep.action, "delegated");
        assert_eq!(rep.install_method, "homebrew");
        assert_eq!(rep.target_version, "v0.2.0");
        assert_eq!(
            fs::read_to_string(&brew_log).unwrap().trim(),
            "upgrade spiritledsoftware/tap/bottomless"
        );

        // --force when equal invokes `brew reinstall`
        let rep = run_upgrade(&UpgradeOptions {
            exe_path_override: Some(brew_bin),
            current_version_override: Some("0.2.0".to_owned()),
            force: true,
            latest_url: format!("{base}/releases/latest"),
            brew_program_override: Some(mock_brew),
            config_dir: Some(tmp.path().join("cfg")),
            json: true,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep.action, "delegated");
        assert_eq!(
            fs::read_to_string(&brew_log).unwrap().trim(),
            "reinstall spiritledsoftware/tap/bottomless"
        );

        // 3. macOS .app bundle permits `--check` read-only and refuses real upgrade
        let app_bin = tmp
            .path()
            .join("Applications/Bottomless.app/Contents/MacOS/bottomless");
        fs::create_dir_all(app_bin.parent().unwrap()).unwrap();
        fs::write(&app_bin, b"orig").unwrap();
        let rep = run_upgrade(&UpgradeOptions {
            check_only: true,
            exe_path_override: Some(app_bin.clone()),
            current_version_override: Some("0.1.1".to_owned()),
            latest_url: format!("{base}/releases/latest"),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep.action, "update_available");
        assert_eq!(rep.install_method, "macos_app_bundle");

        let err = run_upgrade(&UpgradeOptions {
            exe_path_override: Some(app_bin),
            current_version_override: Some("0.1.1".to_owned()),
            latest_url: format!("{base}/releases/latest"),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.contains("signed macOS app bundle"), "got: {err}");

        server.abort();
    }

    struct MockStatusHandler {
        volume: String,
        mountpoint: String,
    }

    #[async_trait]
    impl IpcHandler for MockStatusHandler {
        async fn handle(
            &self,
            req: IpcRequest,
            _progress: ProgressSender,
            _cancel: CancellationToken,
        ) -> Result<serde_json::Value, IpcHandlerError> {
            match req {
                IpcRequest::Status => Ok(serde_json::json!({
                    "volume_name": self.volume,
                    "mountpoint": self.mountpoint,
                })),
                _ => Err(IpcHandlerError::new("unsupported", "unsupported in mock")),
            }
        }
    }

    #[tokio::test]
    async fn live_mount_detection_and_restart_hint_formatting() {
        let tmp = TempDir::new().unwrap();
        let cfg_dir = tmp.path().join("cfg with space");
        fs::create_dir_all(&cfg_dir).unwrap();
        let vol_name = "my vol";
        let paths = PlatformPaths::resolve(Some(cfg_dir.clone()), None).unwrap();

        let mut app_cfg = AppConfig::default();
        app_cfg.volumes.insert(
            vol_name.to_owned(),
            VolumeConfig {
                volume_id: VolumeId::new_v4(),
                remote_uri: "file:///tmp/unused".to_owned(),
                data_dir: tmp.path().join("data"),
                case_policy: CasePolicy::Sensitive,
                key_store: KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                default_backend: None,
            },
        );
        app_cfg.save(&paths.config_file()).unwrap();

        let sock_path = paths.ipc_socket_path(vol_name);
        let server_handle = IpcServer::bind(
            &sock_path,
            std::sync::Arc::new(MockStatusHandler {
                volume: vol_name.to_owned(),
                mountpoint: "/tmp/my mount".to_owned(),
            }),
        )
        .unwrap();

        let found = find_live_mounts(Some(&cfg_dir)).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].volume, vol_name);
        assert_eq!(found[0].mountpoint, "/tmp/my mount");
        assert!(
            found[0].restart_hint.contains("--config-dir"),
            "hint missing --config-dir: {}",
            found[0].restart_hint
        );
        assert!(
            found[0].restart_hint.contains("'my vol'"),
            "hint should shell-quote volume: {}",
            found[0].restart_hint
        );
        if cfg!(target_os = "macos") {
            assert!(
                found[0]
                    .restart_hint
                    .contains("com.bottomless.mount.my-vol"),
                "hint should sanitize launchd label: {}",
                found[0].restart_hint
            );
        }

        let report = UpgradeReport {
            action: "upgraded".to_owned(),
            install_method: "standalone".to_owned(),
            current_version: "v0.1.1".to_owned(),
            target_version: "v0.2.0".to_owned(),
            target_triple: Some("aarch64-apple-darwin".to_owned()),
            exe_path: "/usr/local/bin/bottomless".to_owned(),
            delegated_command: None,
            live_mounts: found,
        };
        let rendered = format_upgrade_report(&report);
        assert!(rendered.contains("mounted Volumes are still running"));
        assert!(rendered.contains("/tmp/my mount"));

        server_handle.shutdown().await;
    }
}

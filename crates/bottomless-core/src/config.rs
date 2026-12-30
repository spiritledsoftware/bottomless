//! Platform-correct directory resolution and secret-free `config.toml` persistence.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::VolumeId;
use crate::tls::TlsPolicy;
use crate::vfs::CasePolicy;

/// Configuration file name inside the Bottomless config directory.
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// Strict byte-length ceiling for Unix domain socket paths (below macOS's `104 B` `sun_path` limit).
pub const MAX_IPC_SOCKET_PATH_BYTES: usize = 100;

/// Strict byte-length ceiling for macOS FSKit App Group Unix domain socket paths
/// (`<= 103` bytes, leaving 1 byte for the NUL terminator in `sockaddr_un.sun_path[104]`).
pub const MAX_FSKIT_SOCKET_PATH_BYTES: usize = 103;

/// Default compact App Group ID suffix (`<TeamID>.bottomless`) per ADR-0011.
pub const DEFAULT_APP_GROUP_SUFFIX: &str = "bottomless";

/// Default maximum read-around span (`24 MiB`) matching the coalesced Pack ceiling.
pub const DEFAULT_READ_AROUND_MAX_SPAN_BYTES: u64 = 24 * 1024 * 1024;

/// Environment variable overriding the macOS App Group ID (e.g., `TEAMID.bottomless`).
pub const APP_GROUP_ID_ENV_VAR: &str = "BOTTOMLESS_APP_GROUP_ID";

/// Resolve the configured macOS App Group ID from `BOTTOMLESS_APP_GROUP_ID` or an optional
/// Apple Developer Team ID (`<TeamID>.bottomless`).
pub fn resolve_app_group_id(team_id: Option<&str>) -> Option<String> {
    if let Ok(env_val) = std::env::var(APP_GROUP_ID_ENV_VAR) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    team_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|tid| format!("{tid}.{DEFAULT_APP_GROUP_SUFFIX}"))
}

/// Compute the deterministic macOS App Group Unix domain socket path for a Volume inside an
/// already-resolved App Group container directory (ADR-0011):
/// `<container_dir>/<8-hex-blake3(volume_name)>.s`
///
/// Validates that the resulting path is valid UTF-8 and fits within macOS's `103`-byte `sun_path`
/// ceiling.
pub fn fskit_ipc_socket_path_in_container(
    container_dir: &Path,
    volume_name: &str,
) -> Result<PathBuf, ConfigError> {
    let hash = blake3::hash(volume_name.as_bytes()).to_hex();
    let short_hex = &hash.as_str()[..8];
    let candidate = container_dir.join(format!("{short_hex}.s"));
    let Some(utf8) = candidate.to_str() else {
        return Err(ConfigError::InvalidAppGroupId(
            "App Group socket path is not valid UTF-8".into(),
        ));
    };
    let len = utf8.len();
    if len > MAX_FSKIT_SOCKET_PATH_BYTES {
        return Err(ConfigError::SocketPathTooLong {
            path: candidate,
            len,
            max: MAX_FSKIT_SOCKET_PATH_BYTES,
        });
    }
    Ok(candidate)
}

/// Compute the deterministic macOS App Group Unix domain socket path for a Volume (ADR-0011):
/// `<home_dir>/Library/Group Containers/<app_group_id>/<8-hex-blake3(volume_name)>.s`
///
/// Validates that `app_group_id` is a single safe path component and that the resulting path
/// fits within macOS's `103`-byte `sun_path` ceiling.
pub fn fskit_app_group_socket_path(
    home_dir: &Path,
    app_group_id: &str,
    volume_name: &str,
) -> Result<PathBuf, ConfigError> {
    if app_group_id.is_empty()
        || app_group_id == "."
        || app_group_id == ".."
        || app_group_id.contains('/')
        || app_group_id.contains('\\')
        || app_group_id.contains('\0')
    {
        return Err(ConfigError::InvalidAppGroupId(app_group_id.to_owned()));
    }
    let container_dir = home_dir
        .join("Library")
        .join("Group Containers")
        .join(app_group_id);
    fskit_ipc_socket_path_in_container(&container_dir, volume_name)
}

/// Derive a deterministic, lowercase, filesystem-safe short identifier `<vol_short>` from a
/// Volume name for Unix domain socket filenames (guaranteed `<= 24` ASCII bytes, immune to
/// macOS APFS case collisions).
pub fn volume_short_name(name: &str) -> String {
    let is_clean_short = !name.is_empty()
        && name.len() <= 24
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if is_clean_short {
        return name.to_owned();
    }

    let hash = blake3::hash(name.as_bytes()).to_hex();
    let hash_suffix = &hash.as_str()[..8];
    let mut prefix: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(12)
        .collect();
    if prefix.is_empty() {
        prefix.push_str("vol");
    }
    format!("{prefix}-{hash_suffix}")
}

/// Errors loading or saving configuration and resolving platform paths.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("unable to determine home directory for platform paths")]
    MissingHomeDir,
    #[error("volume '{0}' already exists in configuration")]
    DuplicateVolume(String),
    #[error("invalid volume name: {0}")]
    InvalidVolumeName(String),
    #[error("invalid redirect subdirectory: {0}")]
    InvalidRedirectSubdir(String),
    #[error("invalid hydration configuration: {0}")]
    InvalidHydrationConfig(String),
    #[error("invalid macOS App Group identifier: '{0}'")]
    InvalidAppGroupId(String),
    #[error("Unix socket path '{}' is {len} bytes (exceeds {max}-byte sun_path limit)", path.display())]
    SocketPathTooLong {
        path: PathBuf,
        len: usize,
        max: usize,
    },
    #[error("failed to parse config.toml: {0}")]
    TomlDeserialize(#[from] toml::de::Error),
    #[error("failed to serialize config.toml: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validate a local Volume name used in `config.toml` and `<data_root>/volumes/<name>/`.
///
/// Rejects empty/whitespace-only names, `.`, `..`, path separators (`/` and `\`),
/// control characters (including `\0`), and leading/trailing whitespace.
pub fn validate_volume_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.trim().is_empty() {
        return Err(ConfigError::InvalidVolumeName(
            "volume name must not be empty".into(),
        ));
    }
    if name != name.trim() {
        return Err(ConfigError::InvalidVolumeName(format!(
            "volume name '{name}' must not have leading or trailing whitespace"
        )));
    }
    if name == "." || name == ".." {
        return Err(ConfigError::InvalidVolumeName(format!(
            "volume name '{name}' is a reserved path component"
        )));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(ConfigError::InvalidVolumeName(format!(
            "volume name '{name}' contains path separator characters"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(ConfigError::InvalidVolumeName(
            "volume name must not contain control characters".into(),
        ));
    }
    Ok(())
}

/// Validate and normalize a Volume-relative redirect subdirectory (`target`, `node_modules`,
/// `packages/app/node_modules`). Rejects absolute paths, `.`/`..` components, empty segments,
/// backslashes, and control characters.
pub fn validate_redirect_subdir(raw: &str) -> Result<String, ConfigError> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(ConfigError::InvalidRedirectSubdir(
            "redirect subdirectory must not be empty".into(),
        ));
    }
    if raw != raw.trim() {
        return Err(ConfigError::InvalidRedirectSubdir(format!(
            "redirect subdirectory '{raw}' must not have leading or trailing whitespace"
        )));
    }
    if raw.contains('\\') {
        return Err(ConfigError::InvalidRedirectSubdir(format!(
            "redirect subdirectory '{raw}' must use forward slashes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(ConfigError::InvalidRedirectSubdir(
            "redirect subdirectory must not contain control characters".into(),
        ));
    }
    if raw.starts_with('/') {
        return Err(ConfigError::InvalidRedirectSubdir(format!(
            "redirect subdirectory '{raw}' must be relative to the Volume mountpoint"
        )));
    }
    let mut parts = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ConfigError::InvalidRedirectSubdir(format!(
                "redirect subdirectory '{raw}' contains an invalid path component"
            )));
        }
        if segment.contains('\0') {
            return Err(ConfigError::InvalidRedirectSubdir(
                "redirect subdirectory must not contain NUL bytes".into(),
            ));
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return Err(ConfigError::InvalidRedirectSubdir(
            "redirect subdirectory must not be empty".into(),
        ));
    }
    Ok(parts.join("/"))
}

/// Resolved platform-specific base directories for Bottomless.
///
/// - macOS:
///   - config: `$XDG_CONFIG_HOME/bottomless` if set, else `~/Library/Application Support/bottomless`
///   - data: `~/Library/Application Support/bottomless/volumes/<name>/` (never `~/Library/Caches`)
///   - cache: `$XDG_CACHE_HOME/bottomless` if set, else `~/Library/Caches/bottomless`
/// - Linux / other Unix:
///   - config: `${XDG_CONFIG_HOME:-~/.config}/bottomless`
///   - data: `${XDG_DATA_HOME:-~/.local/share}/bottomless/volumes/<name>/`
///   - cache: `${XDG_CACHE_HOME:-~/.cache}/bottomless`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformPaths {
    pub config_dir: PathBuf,
    pub data_root_dir: PathBuf,
    pub cache_dir: PathBuf,
}

impl PlatformPaths {
    /// Resolve platform default directories with optional explicit overrides.
    pub fn resolve(
        config_dir_override: Option<PathBuf>,
        data_root_override: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        Self::resolve_with_cache_override(config_dir_override, data_root_override, None)
    }

    /// Resolve platform directories with an optional explicit cache directory override.
    pub fn resolve_with_cache_override(
        config_dir_override: Option<PathBuf>,
        data_root_override: Option<PathBuf>,
        cache_dir_override: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        let config_dir = match config_dir_override {
            Some(dir) => dir,
            None => default_config_dir()?,
        };
        let data_root_dir = match data_root_override {
            Some(dir) => dir,
            None => default_data_root_dir()?,
        };
        let cache_dir = match cache_dir_override {
            Some(dir) => dir,
            None => default_cache_dir()?,
        };
        Ok(Self {
            config_dir,
            data_root_dir,
            cache_dir,
        })
    }

    /// Root directory for host-local build redirection targets (`<cache_dir>/redirects`).
    pub fn redirects_root(&self) -> PathBuf {
        self.cache_dir.join("redirects")
    }

    /// Deterministic host-local target directory for a Volume subdirectory redirection:
    /// `<cache_dir>/redirects/<volume_id>/<hash12>/<subdir>`.
    pub fn redirect_target_dir(&self, volume_id: &VolumeId, normalized_subdir: &str) -> PathBuf {
        let hash = blake3::hash(normalized_subdir.as_bytes()).to_hex();
        let short = &hash.as_str()[..12];
        let mut target = self
            .redirects_root()
            .join(volume_id.as_uuid().to_string())
            .join(short);
        for segment in normalized_subdir.split('/') {
            target.push(segment);
        }
        target
    }

    /// Path to `config.toml`.
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE_NAME)
    }

    /// Resolve a Volume's local data directory (`meta.db`, `local.db`, `chunks/`, etc.),
    /// honoring a per-Volume override when provided and otherwise placing it under
    /// `<data_root>/volumes/<name>/` per DESIGN.md §10.
    pub fn volume_data_dir(&self, name: &str, per_volume_override: Option<&Path>) -> PathBuf {
        match per_volume_override {
            Some(custom) => custom.to_path_buf(),
            None => self.data_root_dir.join("volumes").join(name),
        }
    }

    /// Resolve a Volume's Unix stream socket IPC path guaranteed `< 100` bytes (`< 104 B` macOS
    /// `sun_path` limit, DESIGN.md §10):
    /// - macOS: `${TMPDIR}/bottomless/<vol_short>.sock`, falling back to
    ///   `/tmp/bottomless-<uid>/<vol_short>.sock` if `>= 100` bytes.
    /// - Linux: `${XDG_RUNTIME_DIR}/bottomless/<vol_short>.sock`, falling back to
    ///   `/tmp/bottomless-<uid>/<vol_short>.sock` if unset or `>= 100` bytes.
    pub fn ipc_socket_path(&self, volume_name: &str) -> PathBuf {
        let tmpdir = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let uid = unsafe { libc::geteuid() };
        Self::ipc_socket_path_with_env(volume_name, tmpdir.as_deref(), xdg_runtime.as_deref(), uid)
    }

    /// Deterministic helper for [`Self::ipc_socket_path`] with explicit env/uid inputs for testing.
    pub fn ipc_socket_path_with_env(
        volume_name: &str,
        tmpdir: Option<&Path>,
        xdg_runtime_dir: Option<&Path>,
        uid: u32,
    ) -> PathBuf {
        let vol_short = volume_short_name(volume_name);
        let file_name = format!("{vol_short}.sock");
        let fallback = PathBuf::from(format!("/tmp/bottomless-{uid}")).join(&file_name);

        #[cfg(target_os = "macos")]
        let primary_base = tmpdir;
        #[cfg(not(target_os = "macos"))]
        let primary_base = {
            let _ = tmpdir;
            xdg_runtime_dir
        };
        #[cfg(target_os = "macos")]
        let _ = xdg_runtime_dir;

        if let Some(base) = primary_base {
            // Never place a shared `bottomless/` directory directly in world-writable `/tmp`
            // without a `<uid>` suffix (even when `TMPDIR=/tmp` on macOS).
            let subdir = if base == Path::new("/tmp") || base == Path::new("/private/tmp") {
                format!("bottomless-{uid}")
            } else {
                "bottomless".to_owned()
            };
            let candidate = base.join(subdir).join(&file_name);
            if candidate.as_os_str().as_encoded_bytes().len() < MAX_IPC_SOCKET_PATH_BYTES {
                return candidate;
            }
        }
        fallback
    }
}

fn home_dir() -> Result<PathBuf, ConfigError> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or(ConfigError::MissingHomeDir)
}

fn default_config_dir() -> Result<PathBuf, ConfigError> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("bottomless"));
    }
    let home = home_dir()?;
    #[cfg(target_os = "macos")]
    {
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("bottomless"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(home.join(".config").join("bottomless"))
    }
}

fn default_data_root_dir() -> Result<PathBuf, ConfigError> {
    #[cfg(target_os = "macos")]
    {
        // Never use ~/Library/Caches (purgeable by macOS).
        let home = home_dir()?;
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("bottomless"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("bottomless"));
        }
        let home = home_dir()?;
        Ok(home.join(".local").join("share").join("bottomless"))
    }
}

fn default_cache_dir() -> Result<PathBuf, ConfigError> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("bottomless"));
    }
    let home = home_dir()?;
    #[cfg(target_os = "macos")]
    {
        Ok(home.join("Library").join("Caches").join("bottomless"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(home.join(".cache").join("bottomless"))
    }
}

/// Join a normalized `/`-delimited Volume-relative subdirectory onto `mountpoint`.
pub fn join_volume_subdir(mountpoint: &Path, normalized_subdir: &str) -> PathBuf {
    let mut path = mountpoint.to_path_buf();
    for segment in normalized_subdir.split('/').filter(|s| !s.is_empty()) {
        path.push(segment);
    }
    path
}

/// Whether `<mountpoint>/<subdir>` is a symlink pointing at `target`.
pub fn is_redirect_active(mountpoint: &Path, subdir: &str, target: &Path) -> bool {
    let source = join_volume_subdir(mountpoint, subdir);
    let Ok(meta) = fs::symlink_metadata(&source) else {
        return false;
    };
    meta.file_type().is_symlink()
        && fs::read_link(&source).is_ok_and(|link_target| link_target == target)
}

/// Lexically check that `subdir` stays within the Volume (no `..`, no absolute path).
pub fn subdir_is_lexically_contained(subdir: &str) -> bool {
    let mut depth = 0usize;
    for segment in Path::new(subdir).components() {
        match segment {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    depth > 0
}

/// Hydration tuning knobs persisted in `config.toml` (safe defaults match built-in behavior).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HydrationConfig {
    /// Enable adaptive same-`Pack` read-around and read-ahead escalation.
    pub adaptive_read_around: bool,
    /// Enable speculative sequential sibling prefetch in the background.
    pub sibling_prefetch: bool,
    /// Upper bound on a single adaptive read-around span in bytes.
    pub read_around_max_span_bytes: u64,
}

impl Default for HydrationConfig {
    fn default() -> Self {
        Self {
            adaptive_read_around: true,
            sibling_prefetch: true,
            read_around_max_span_bytes: DEFAULT_READ_AROUND_MAX_SPAN_BYTES,
        }
    }
}

impl HydrationConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.read_around_max_span_bytes == 0 {
            return Err(ConfigError::InvalidHydrationConfig(
                "read_around_max_span_bytes must be greater than 0".into(),
            ));
        }
        Ok(())
    }
}

/// Persisted host-local redirection entry for a Volume (`config.toml`, zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectConfig {
    /// Normalized Volume-relative subdirectory (e.g. `target` or `node_modules`).
    pub subdir: String,
    /// Host-local directory the symlink points to.
    pub target: PathBuf,
}

/// Preferred local filesystem adapter backend for mounting a Volume (ADR-0010).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MountBackend {
    #[default]
    Auto,
    Fskit,
    Fuse,
}

/// Non-secret metadata describing where a Volume's master key is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum KeyStoreConfig {
    Keychain,
    Keyfile { path: PathBuf },
    Env,
}

/// Per-Volume entry persisted in `config.toml` (contains zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeConfig {
    pub volume_id: VolumeId,
    pub remote_uri: String,
    pub data_dir: PathBuf,
    pub case_policy: CasePolicy,
    pub key_store: KeyStoreConfig,
    /// Optional S3-compatible endpoint override (non-secret, e.g. R2/B2/MinIO URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_endpoint: Option<String>,
    /// Optional S3-compatible region override (non-secret, e.g. `auto` for R2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    /// Optional `KeyStore` secret account name for Google Drive OAuth credentials
    /// (stores only the account lookup key, NEVER `refresh_token`, `client_id`, or `client_secret`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_account: Option<String>,
    /// Optional per-Volume mount backend override (`auto`, `fskit`, or `fuse`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_backend: Option<MountBackend>,
    /// Optional per-Volume outbound TLS policy (`prefer-pq` or `strict-pq`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_policy: Option<TlsPolicy>,
    /// Optional per-Volume hydration tuning overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hydration: Option<HydrationConfig>,
    /// Host-local build directory redirections for this Volume.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<RedirectConfig>,
}

/// Top-level `config.toml` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Optional global default mount backend (`auto`, `fskit`, or `fuse`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_backend: Option<MountBackend>,
    /// Optional global default outbound TLS policy (`prefer-pq` or `strict-pq`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_policy: Option<TlsPolicy>,
    /// Optional global hydration tuning defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hydration: Option<HydrationConfig>,
    #[serde(default)]
    pub volumes: BTreeMap<String, VolumeConfig>,
}

impl AppConfig {
    /// Resolve effective hydration settings for `volume` (per-Volume overrides global defaults).
    pub fn effective_hydration(&self, volume: &str) -> HydrationConfig {
        self.volumes
            .get(volume)
            .and_then(|v| v.hydration.clone())
            .or_else(|| self.hydration.clone())
            .unwrap_or_default()
    }

    /// Load `config.toml`, returning an empty config if the file does not exist yet.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(toml::from_str(&raw)?)
    }

    /// Atomically persist `config.toml` (creating parent directories if needed).
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let rendered = toml::to_string_pretty(self)?;
        let tmp_path = path.with_extension("toml.tmp");
        fs::write(&tmp_path, rendered)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }
}

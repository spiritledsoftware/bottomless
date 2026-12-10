//! Platform-correct directory resolution and secret-free `config.toml` persistence.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::VolumeId;
use crate::vfs::CasePolicy;

/// Configuration file name inside the Bottomless config directory.
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// Errors loading or saving configuration and resolving platform paths.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("unable to determine home directory for platform paths")]
    MissingHomeDir,
    #[error("volume '{0}' already exists in configuration")]
    DuplicateVolume(String),
    #[error("invalid volume name: {0}")]
    InvalidVolumeName(String),
    #[error("failed to parse config.toml: {0}")]
    TomlDeserialize(#[from] toml::de::Error),
    #[error("failed to serialize config.toml: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Resolved platform-specific base directories for Bottomless.
///
/// - macOS:
///   - config: `$XDG_CONFIG_HOME/bottomless` if set, else `~/Library/Application Support/bottomless`
///   - data: `~/Library/Application Support/bottomless/<volume_id>/` (never `~/Library/Caches`)
/// - Linux / other Unix:
///   - config: `${XDG_CONFIG_HOME:-~/.config}/bottomless`
///   - data: `${XDG_DATA_HOME:-~/.local/share}/bottomless/<volume_id>/`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformPaths {
    pub config_dir: PathBuf,
    pub data_root_dir: PathBuf,
}

impl PlatformPaths {
    /// Resolve platform default directories with optional explicit overrides.
    pub fn resolve(
        config_dir_override: Option<PathBuf>,
        data_root_override: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        let config_dir = match config_dir_override {
            Some(dir) => dir,
            None => default_config_dir()?,
        };
        let data_root_dir = match data_root_override {
            Some(dir) => dir,
            None => default_data_root_dir()?,
        };
        Ok(Self {
            config_dir,
            data_root_dir,
        })
    }

    /// Path to `config.toml`.
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE_NAME)
    }

    /// Resolve a Volume's local data directory (`meta.db`, `local.db`, `chunks/`, etc.),
    /// honoring a per-Volume override when provided.
    pub fn volume_data_dir(
        &self,
        volume_id: &VolumeId,
        per_volume_override: Option<&Path>,
    ) -> PathBuf {
        match per_volume_override {
            Some(custom) => custom.to_path_buf(),
            None => self.data_root_dir.join(volume_id.to_string()),
        }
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
}

/// Top-level `config.toml` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub volumes: BTreeMap<String, VolumeConfig>,
}

impl AppConfig {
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

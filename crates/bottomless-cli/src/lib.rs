pub mod fskit;
pub mod paths;
pub mod redirect;
pub mod service;
pub mod setup;
pub mod upgrade;

use std::path::Path;
use std::time::Duration;

use bottomless_core::config::{AppConfig, ConfigError, PlatformPaths};
use bottomless_core::tls::TlsPolicy;

/// Initial daemon / FSKit readiness probe delay (`2 ms`).
pub const READINESS_POLL_INITIAL: Duration = Duration::from_millis(2);
/// Maximum daemon / FSKit readiness probe delay (`50 ms`).
pub const READINESS_POLL_MAX: Duration = Duration::from_millis(50);

/// Exponential polling backoff for daemon and FSKit startup readiness probes (`2 ms` -> `50 ms`).
#[derive(Debug, Clone)]
pub struct ReadinessBackoff {
    next: Duration,
    max: Duration,
}

impl ReadinessBackoff {
    pub const fn new(initial: Duration, max: Duration) -> Self {
        Self { next: initial, max }
    }

    pub fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = self.next.saturating_mul(2).min(self.max);
        delay
    }
}

/// Resolve effective [`TlsPolicy`] from an explicit CLI flag, `BOTTOMLESS_TLS_POLICY` env,
/// optional per-Volume `config.toml` entry, and global `config.toml` setting.
///
/// Propagates unreadable or malformed `config.toml` errors loudly rather than silently
/// downgrading to `prefer-pq`.
pub fn resolve_cli_tls_policy(
    config_dir: Option<&Path>,
    volume_name: Option<&str>,
    explicit: Option<TlsPolicy>,
) -> Result<TlsPolicy, String> {
    let (vol_policy, app_policy) =
        match PlatformPaths::resolve(config_dir.map(Path::to_path_buf), None) {
            Ok(paths) => {
                let cfg = AppConfig::load(&paths.config_file()).map_err(|e| e.to_string())?;
                let vol = volume_name
                    .and_then(|name| cfg.volumes.get(name))
                    .and_then(|v| v.tls_policy);
                (vol, cfg.tls_policy)
            }
            Err(ConfigError::MissingHomeDir) if config_dir.is_none() => (None, None),
            Err(err) => return Err(err.to_string()),
        };
    TlsPolicy::resolve(explicit, vol_policy, app_policy).map_err(|e| e.to_string())
}

/// Format a Git `core.fsmonitor` Hook v2 NUL-delimited response payload:
/// `<new_token>\0<path1>\0<path2>\0...`, or `<new_token>\0/\0` on `trivial_rescan`.
pub fn format_fsmonitor_v2_output(token: &str, trivial_rescan: bool, paths: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(token.len() + 4 + paths.len() * 24);
    out.extend_from_slice(token.as_bytes());
    out.push(0);
    if trivial_rescan {
        out.extend_from_slice(b"/\0");
    } else {
        for path in paths {
            if !path.is_empty() {
                out.extend_from_slice(path.as_bytes());
                out.push(0);
            }
        }
    }
    out
}

/// Compute the Volume-relative subdirectory prefix for a Git working tree at `cwd`
/// inside a Volume mounted at `mountpoint`. Returns `None` when `cwd == mountpoint`
/// or `cwd` is outside `mountpoint`.
pub fn compute_fsmonitor_prefix(cwd: &Path, mountpoint: &Path) -> Option<String> {
    let rel = paths::lexical_normalize(cwd)
        .strip_prefix(paths::lexical_normalize(mountpoint))
        .ok()
        .map(Path::to_path_buf)
        .or_else(|| {
            let canon_cwd = std::fs::canonicalize(cwd).ok()?;
            let canon_mp = std::fs::canonicalize(mountpoint).ok()?;
            canon_cwd
                .strip_prefix(&canon_mp)
                .ok()
                .map(Path::to_path_buf)
        })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            parts.push(seg.to_str()?);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

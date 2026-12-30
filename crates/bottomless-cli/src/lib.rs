pub mod fskit;
pub mod paths;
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

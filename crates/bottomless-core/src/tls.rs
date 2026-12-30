//! Hardened post-quantum TLS 1.3 configuration and shared HTTP client builders.
//!
//! All outbound HTTPS clients in Bottomless (`RemoteStore`, Google Drive OAuth2 token exchange,
//! and `bottomless upgrade`) share this module so that:
//!
//! - **TLS 1.3 minimum** is strictly enforced (TLS 1.2 downgrade is disallowed).
//! - **`aws-lc-rs`** is explicitly pinned as the `rustls` `CryptoProvider` (preventing silent
//!   loss of hybrid ML-KEM key exchange if dependencies or defaults ever change to `ring`).
//! - **Default (`TlsPolicy::PreferPq`)** offers hybrid post-quantum `X25519MLKEM768` first, then
//!   `SECP256R1MLKEM768`, with classical TLS 1.3 fallback (`SECP384R1`, `X25519`, `SECP256R1`)
//!   for self-hosted S3/MinIO endpoints that do not yet support ML-KEM.
//! - **Opt-in strict mode (`TlsPolicy::StrictPq`)** restricts key exchange exclusively to hybrid
//!   post-quantum groups (`X25519MLKEM768`, `SECP256R1MLKEM768`), forbidding classical fallback.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use opendal::HttpTransporter;
use opendal_http_transport_reqwest::ReqwestTransport;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConfig, RootCertStore, version::TLS13};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Environment variable overriding the outbound HTTPS TLS key-exchange policy.
///
/// Accepts `prefer-pq` (default) or `strict-pq`. Any other non-empty value fails loud rather than
/// silently downgrading security policy.
pub const TLS_POLICY_ENV_VAR: &str = "BOTTOMLESS_TLS_POLICY";

/// Bounded request/response timeout applied only to control-plane, OAuth2, and upgrade HTTP
/// clients. Bulk Pack/snapshot transfer clients omit `read_timeout` because `reqwest` starts that
/// deadline at request dispatch (including while streaming a slow upload body) rather than per
/// socket read.
const CONTROL_PLANE_READ_TIMEOUT: Duration = Duration::from_secs(45);

/// HTTP/2 PING keepalive interval for shared outbound clients (keeps long-lived idle Pack/Drive
/// connections healthy across NATs and load balancers, and detects dead peers promptly).
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Maximum time to wait for an HTTP/2 PING acknowledgement before treating the connection as
/// broken.
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Hybrid post-quantum key-exchange groups permitted in [`TlsPolicy::StrictPq`].
pub const STRICT_PQ_KX_GROUPS: &[&dyn SupportedKxGroup] =
    &[kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768];

/// Default key-exchange groups for [`TlsPolicy::PreferPq`]: hybrid ML-KEM first, followed by
/// classical TLS 1.3 groups for compatibility with self-hosted S3/MinIO endpoints.
pub const PREFER_PQ_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP384R1,
    kx_group::X25519,
    kx_group::SECP256R1,
];

/// Outbound HTTPS TLS key-exchange policy (always TLS 1.3 minimum, `aws-lc-rs`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsPolicy {
    /// Default: TLS 1.3 minimum preferring hybrid post-quantum key exchange (`X25519MLKEM768`,
    /// `SECP256R1MLKEM768`) with classical TLS 1.3 fallback.
    #[default]
    PreferPq,
    /// Opt-in strict post-quantum mode: TLS 1.3 minimum restricted exclusively to hybrid
    /// post-quantum key-exchange groups (`X25519MLKEM768`, `SECP256R1MLKEM768`), rejecting
    /// classical-only TLS 1.3 peers.
    StrictPq,
}

impl TlsPolicy {
    /// Canonical lowercase kebab-case representation matching `config.toml`, CLI flags, and env.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreferPq => "prefer-pq",
            Self::StrictPq => "strict-pq",
        }
    }

    /// Parse `BOTTOMLESS_TLS_POLICY` from the process environment if set and non-empty.
    ///
    /// Returns an error on unrecognized values so typos never silently downgrade `strict-pq`.
    pub fn from_env() -> Result<Option<Self>, TlsError> {
        let Ok(raw) = std::env::var(TLS_POLICY_ENV_VAR) else {
            return Ok(None);
        };
        Self::parse_optional_env(&raw)
    }

    fn parse_optional_env(raw: &str) -> Result<Option<Self>, TlsError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        Self::from_str(trimmed).map(Some)
    }

    /// Pure deterministic helper for [`Self::resolve`] taking an explicit `env_raw` value.
    pub fn resolve_with_env(
        explicit: Option<Self>,
        env_raw: Option<&str>,
        volume: Option<Self>,
        app: Option<Self>,
    ) -> Result<Self, TlsError> {
        if let Some(p) = explicit {
            return Ok(p);
        }
        if let Some(raw) = env_raw
            && let Some(p) = Self::parse_optional_env(raw)?
        {
            return Ok(p);
        }
        Ok(volume.or(app).unwrap_or_default())
    }

    /// Resolve effective [`TlsPolicy`] with strict precedence:
    /// `explicit` > `BOTTOMLESS_TLS_POLICY` env > `volume` config > `app` config > `PreferPq`.
    pub fn resolve(
        explicit: Option<Self>,
        volume: Option<Self>,
        app: Option<Self>,
    ) -> Result<Self, TlsError> {
        let env_raw = std::env::var(TLS_POLICY_ENV_VAR).ok();
        Self::resolve_with_env(explicit, env_raw.as_deref(), volume, app)
    }
}

impl fmt::Display for TlsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TlsPolicy {
    type Err = TlsError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prefer-pq" => Ok(Self::PreferPq),
            "strict-pq" => Ok(Self::StrictPq),
            other => Err(TlsError::InvalidPolicy(other.to_owned())),
        }
    }
}

/// Errors constructing hardened TLS or HTTP clients.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error(
        "invalid TLS policy '{0}' (expected 'prefer-pq' or 'strict-pq' for {TLS_POLICY_ENV_VAR})"
    )]
    InvalidPolicy(String),
    #[error("failed to configure rustls TLS 1.3 client: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("failed to construct HTTP client: {0}")]
    HttpClient(#[from] reqwest::Error),
}

/// Idempotently install `aws-lc-rs` as the process-level `rustls` default [`CryptoProvider`].
///
/// Bottomless's own clients always supply an explicit provider via
/// [`ClientConfig::builder_with_provider`], so this serves as defense-in-depth for any transitive
/// caller that relies on the process default.
pub fn ensure_aws_lc_crypto_provider() {
    let _ = aws_lc_rs::default_provider().install_default();
}

/// Build an explicit `aws-lc-rs` [`CryptoProvider`] for `policy` with TLS 1.3-only cipher suites
/// (preferring 256-bit `TLS13_AES_256_GCM_SHA384` first) and explicit key-exchange groups.
pub fn crypto_provider(policy: TlsPolicy) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = match policy {
        TlsPolicy::PreferPq => PREFER_PQ_KX_GROUPS.to_vec(),
        TlsPolicy::StrictPq => STRICT_PQ_KX_GROUPS.to_vec(),
    };
    provider
}

fn finalize_client_config(mut config: ClientConfig) -> ClientConfig {
    // Match `reqwest`'s `HttpVersionPref::All` ALPN list so HTTP/2 negotiation remains active
    // when passing a preconfigured `rustls::ClientConfig` to `reqwest`.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// Build a hardened `rustls::ClientConfig` enforcing TLS 1.3 minimum, pinned `aws-lc-rs`,
/// the requested [`TlsPolicy`], and the host OS certificate trust store via
/// `rustls-platform-verifier`.
pub fn build_rustls_client_config(policy: TlsPolicy) -> Result<ClientConfig, TlsError> {
    ensure_aws_lc_crypto_provider();
    let provider = Arc::new(crypto_provider(policy));
    let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(finalize_client_config(config))
}

/// Build a hardened `rustls::ClientConfig` using an explicit [`RootCertStore`] (used for
/// deterministic integration tests against local `rustls` TLS servers).
pub fn build_rustls_client_config_with_roots(
    policy: TlsPolicy,
    roots: Arc<RootCertStore>,
) -> Result<ClientConfig, TlsError> {
    ensure_aws_lc_crypto_provider();
    let provider = Arc::new(crypto_provider(policy));
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(finalize_client_config(config))
}

/// Create a [`reqwest::ClientBuilder`] preconfigured with Bottomless's hardened TLS 1.3 +
/// `aws-lc-rs` client configuration for `policy`, bounded control-plane read timeout, and HTTP/2
/// PING keepalive.
pub fn reqwest_client_builder(policy: TlsPolicy) -> Result<reqwest::ClientBuilder, TlsError> {
    let tls_config = build_rustls_client_config(policy)?;
    Ok(reqwest_client_builder_with_tls_config(tls_config).read_timeout(CONTROL_PLANE_READ_TIMEOUT))
}

/// Create a [`reqwest::ClientBuilder`] preconfigured with an explicit [`ClientConfig`] and HTTP/2
/// PING keepalive (including while idle), without a request-wide `read_timeout` so callers can
/// choose whether bulk streaming transfers need one.
pub fn reqwest_client_builder_with_tls_config(tls_config: ClientConfig) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config)
        .http2_keep_alive_interval(Some(HTTP2_KEEP_ALIVE_INTERVAL))
        .http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
        .http2_keep_alive_while_idle(true)
}

/// Build a standard hardened [`HttpTransporter`] for control-plane HTTPS calls (such as Google
/// Drive OAuth2 token exchange), with TLS 1.3 minimum, `aws-lc-rs` ML-KEM negotiation, HTTP/2
/// PING keepalive, and a bounded read timeout.
pub fn build_http_transporter(policy: TlsPolicy) -> Result<HttpTransporter, TlsError> {
    let client = reqwest_client_builder(policy)?
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    Ok(HttpTransporter::new(ReqwestTransport::new(client)))
}

/// Build a tuned high-throughput hardened [`HttpTransporter`] for remote Pack/metadata transfers
/// (`TCP_NODELAY`, 64 idle connections/host, 4 MiB stream / 32 MiB connection HTTP/2 flow-control
/// windows, HTTP/2 PING keepalive, TLS 1.3 minimum, `aws-lc-rs`, and `policy`). Intentionally
/// omits `read_timeout`: reqwest starts that deadline at request dispatch, so it would abort slow
/// large uploads (Pack/snapshot) even while bytes are actively streaming.
pub fn build_fast_http_transporter(policy: TlsPolicy) -> Result<HttpTransporter, TlsError> {
    let tls_config = build_rustls_client_config(policy)?;
    let client = reqwest_client_builder_with_tls_config(tls_config)
        .tcp_nodelay(true)
        .pool_max_idle_per_host(64)
        .pool_idle_timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(10))
        .http2_initial_stream_window_size(4 * 1024 * 1024)
        .http2_initial_connection_window_size(32 * 1024 * 1024)
        .build()?;
    Ok(HttpTransporter::new(ReqwestTransport::new(client)))
}

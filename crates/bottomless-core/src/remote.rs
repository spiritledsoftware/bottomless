//! `RemoteStore` seam backed by Apache OpenDAL (`s3`, `b2`, `gdrive`, `fs`, and `memory`),
//! with `501` auto-latching for conditional writes and a two-lane priority HTTP rate limiter.

use std::collections::VecDeque;
use std::future::Future;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http::{Method, Request, Response, StatusCode};
use opendal::{
    Buffer, ErrorKind, HttpBody, HttpTransport, HttpTransporter, OperationContext, Operator,
    services,
};
use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::oneshot;
use url::Url;

use crate::config::VolumeConfig;
use crate::gdrive_auth::{
    GDRIVE_SCOPE, GdriveCredentials, gdrive_keystore_account, is_invalid_grant_error,
    load_gdrive_credentials,
};
use crate::keystore::KeyStore;

/// Ensure OpenDAL's global registry and default `reqwest` (`rustls`) HTTP transport are installed.
pub fn ensure_opendal_defaults() {
    static INIT: Once = Once::new();
    INIT.call_once(opendal::install_default);
}

/// Per-backend tuning profile per DESIGN.md §7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendProfile {
    pub pack_target_bytes: u64,
    pub max_hydrates: usize,
    pub max_uploads: usize,
    pub if_not_exists: bool,
}

impl BackendProfile {
    /// Profile for `file://` and `memory://` remotes (`pack_target = 8 MiB`).
    pub const LOCAL_OR_MEMORY: Self = Self {
        pack_target_bytes: 8 * 1024 * 1024,
        max_hydrates: 32,
        max_uploads: 8,
        if_not_exists: true,
    };

    /// Profile for S3-compatible remotes (AWS S3, Cloudflare R2, MinIO; `pack_target = 16 MiB`).
    pub const S3: Self = Self {
        pack_target_bytes: 16 * 1024 * 1024,
        max_hydrates: 16,
        max_uploads: 4,
        if_not_exists: true,
    };

    /// Profile for Backblaze B2 S3-compatible remotes (`pack_target = 16 MiB`, `if_not_exists = false`).
    pub const B2: Self = Self {
        pack_target_bytes: 16 * 1024 * 1024,
        max_hydrates: 16,
        max_uploads: 4,
        if_not_exists: false,
    };

    /// Profile for Google Drive remotes (`pack_target = 24 MiB`, `if_not_exists = false`).
    pub const GDRIVE: Self = Self {
        pack_target_bytes: 24 * 1024 * 1024,
        max_hydrates: 4,
        max_uploads: 2,
        if_not_exists: false,
    };
}

/// Errors returned by [`RemoteStore`] operations.
#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("remote object not found: {0}")]
    NotFound(String),
    #[error("remote object already exists: {0}")]
    AlreadyExists(String),
    #[error("remote permission denied: {0}")]
    PermissionDenied(String),
    #[error("remote rate limited: {message}")]
    RateLimited {
        message: String,
        retry_after_secs: Option<u64>,
    },
    #[error("unsupported remote URI or operation: {0}")]
    Unsupported(String),
    #[error("remote backend error: {0}")]
    Backend(String),
}

impl RemoteError {
    /// Returns `true` for transport or availability errors (timeouts, DNS/TLS resets, HTTP 5xx,
    /// HTTP 429 rate-limits) that should trip an offline circuit breaker, and `false` for semantic
    /// errors (`NotFound`, `AlreadyExists`, `PermissionDenied`, `Unsupported`).
    pub fn is_transport_or_availability(&self) -> bool {
        matches!(self, Self::RateLimited { .. } | Self::Backend(_))
    }
}

impl From<opendal::Error> for RemoteError {
    fn from(err: opendal::Error) -> Self {
        let msg = err.to_string();
        if is_invalid_grant_error(&msg) {
            return Self::PermissionDenied(format!(
                "Google Drive OAuth token expired or revoked (invalid_grant); run `bottomless auth gdrive` to re-authenticate: {msg}"
            ));
        }
        match err.kind() {
            ErrorKind::NotFound => Self::NotFound(msg),
            ErrorKind::AlreadyExists | ErrorKind::ConditionNotMatch => Self::AlreadyExists(msg),
            ErrorKind::PermissionDenied => Self::PermissionDenied(msg),
            ErrorKind::RateLimited => Self::RateLimited {
                message: msg,
                retry_after_secs: None,
            },
            ErrorKind::Unsupported => Self::Unsupported(msg),
            _ => Self::Backend(msg),
        }
    }
}

/// Priority lane for remote HTTP requests.
///
/// [`RemoteLane::Foreground`] (`Hydrate` Range-GETs and `verify_lease()` LIST/GETs) strictly
/// preempts [`RemoteLane::Background`] (`Pack`/`.bwal` PUT/DELETE uploads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteLane {
    Foreground,
    Background,
}

tokio::task_local! {
    static REMOTE_LANE: RemoteLane;
}

/// Execute `fut` with an explicit [`RemoteLane`] priority tag for [`PriorityHttpTransport`].
pub async fn with_remote_lane<F: Future>(lane: RemoteLane, fut: F) -> F::Output {
    REMOTE_LANE.scope(lane, fut).await
}

/// Execute `fut` with `default_lane` unless an outer caller has already scoped a [`RemoteLane`].
async fn with_default_remote_lane<F: Future>(default_lane: RemoteLane, fut: F) -> F::Output {
    if REMOTE_LANE.try_with(|_| ()).is_ok() {
        fut.await
    } else {
        REMOTE_LANE.scope(default_lane, fut).await
    }
}

/// Resolve the active [`RemoteLane`] for the current Tokio task, falling back to HTTP method
/// classification (`GET`/`HEAD` -> `Foreground`, mutating verbs -> `Background`).
pub fn current_remote_lane(method: &Method) -> RemoteLane {
    let default_lane = if matches!(*method, Method::GET | Method::HEAD) {
        RemoteLane::Foreground
    } else {
        RemoteLane::Background
    };
    REMOTE_LANE.try_with(|lane| *lane).unwrap_or(default_lane)
}

/// Configuration for [`PriorityHttpTransport`].
#[derive(Debug, Clone, Copy)]
pub struct PriorityLimiterConfig {
    /// Sustained token-bucket refill rate in HTTP requests per second (default `8.0` for Google Drive).
    pub requests_per_sec: f64,
    /// Maximum burst capacity in tokens (must be `>= 1.0`).
    pub burst_capacity: f64,
    /// Maximum number of retries on HTTP `429` or `403 rateLimitExceeded`.
    pub max_retries: usize,
    /// Base delay for exponential backoff when `Retry-After` is absent.
    pub base_backoff: Duration,
    /// Upper bound on retry backoff sleep.
    pub max_backoff: Duration,
}

impl PriorityLimiterConfig {
    /// Default rate limiter profile for Google Drive (`8 HTTP req/s` per DESIGN.md §7).
    pub const GDRIVE_DEFAULT: Self = Self {
        requests_per_sec: 8.0,
        burst_capacity: 8.0,
        max_retries: 4,
        base_backoff: Duration::from_millis(500),
        max_backoff: Duration::from_secs(30),
    };
}

struct SchedulerState {
    tokens: f64,
    last_refill: Instant,
    fg_waiters: VecDeque<oneshot::Sender<()>>,
    bg_waiters: VecDeque<oneshot::Sender<()>>,
    drainer_running: bool,
}

struct PriorityScheduler {
    rate_per_sec: f64,
    burst_capacity: f64,
    state: Mutex<SchedulerState>,
}

impl PriorityScheduler {
    fn new(rate_per_sec: f64, burst_capacity: f64) -> Arc<Self> {
        let rate = rate_per_sec.max(0.1);
        let burst = burst_capacity.max(1.0);
        Arc::new(Self {
            rate_per_sec: rate,
            burst_capacity: burst,
            state: Mutex::new(SchedulerState {
                tokens: burst,
                last_refill: Instant::now(),
                fg_waiters: VecDeque::new(),
                bg_waiters: VecDeque::new(),
                drainer_running: false,
            }),
        })
    }

    fn refill_locked(&self, st: &mut SchedulerState, now: Instant) {
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            st.tokens = (st.tokens + elapsed * self.rate_per_sec).min(self.burst_capacity);
            st.last_refill = now;
        }
    }

    fn time_until_next_token(&self, st: &SchedulerState) -> Duration {
        if st.tokens >= 1.0 {
            return Duration::ZERO;
        }
        let missing = 1.0 - st.tokens;
        let secs = (missing / self.rate_per_sec).max(0.001);
        Duration::from_secs_f64(secs)
    }

    async fn acquire(self: &Arc<Self>, lane: RemoteLane) {
        let rx = {
            let mut st = self.state.lock();
            self.refill_locked(&mut st, Instant::now());

            let can_take_fast = match lane {
                RemoteLane::Foreground => st.fg_waiters.is_empty() && st.tokens >= 1.0,
                RemoteLane::Background => {
                    st.fg_waiters.is_empty() && st.bg_waiters.is_empty() && st.tokens >= 1.0
                }
            };
            if can_take_fast {
                st.tokens -= 1.0;
                return;
            }

            let (tx, rx) = oneshot::channel();
            match lane {
                RemoteLane::Foreground => st.fg_waiters.push_back(tx),
                RemoteLane::Background => st.bg_waiters.push_back(tx),
            }

            if !st.drainer_running {
                st.drainer_running = true;
                let sched = Arc::clone(self);
                tokio::spawn(async move {
                    sched.drain_loop().await;
                });
            }
            rx
        };

        let _ = rx.await;
    }

    async fn drain_loop(self: Arc<Self>) {
        loop {
            let sleep_for = {
                let mut st = self.state.lock();
                self.refill_locked(&mut st, Instant::now());

                // Dispatch foreground waiters first while tokens remain.
                while st.tokens >= 1.0 {
                    if let Some(tx) = st.fg_waiters.pop_front() {
                        if tx.send(()).is_ok() {
                            st.tokens -= 1.0;
                        }
                        continue;
                    }
                    if let Some(tx) = st.bg_waiters.pop_front() {
                        if tx.send(()).is_ok() {
                            st.tokens -= 1.0;
                        }
                        continue;
                    }
                    break;
                }

                if st.fg_waiters.is_empty() && st.bg_waiters.is_empty() {
                    st.drainer_running = false;
                    return;
                }

                self.time_until_next_token(&st)
            };

            if !sleep_for.is_zero() {
                tokio::time::sleep(sleep_for).await;
            }
        }
    }
}

/// Two-lane priority HTTP rate limiter and `429`/`403 rateLimitExceeded` backoff wrapper
/// implementing OpenDAL's [`HttpTransport`] trait.
#[derive(Clone)]
pub struct PriorityHttpTransport {
    inner: HttpTransporter,
    scheduler: Arc<PriorityScheduler>,
    config: PriorityLimiterConfig,
}

impl std::fmt::Debug for PriorityHttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PriorityHttpTransport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl PriorityHttpTransport {
    /// Wrap an inner [`HttpTransporter`] with a two-lane priority token bucket and retry policy.
    pub fn new(inner: HttpTransporter, config: PriorityLimiterConfig) -> Self {
        Self {
            inner,
            scheduler: PriorityScheduler::new(config.requests_per_sec, config.burst_capacity),
            config,
        }
    }

    fn compute_backoff(&self, retry_after: Option<Duration>, attempt: usize) -> Duration {
        if let Some(ra) = retry_after {
            return ra.min(self.config.max_backoff);
        }
        let mult = 1u32.checked_shl(attempt.min(10) as u32).unwrap_or(u32::MAX);
        self.config
            .base_backoff
            .saturating_mul(mult)
            .min(self.config.max_backoff)
    }
}

fn parse_retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    let raw = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs))
}

fn is_gdrive_rate_limit_body(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.contains("rateLimitExceeded") || text.contains("userRateLimitExceeded")
}

fn clone_request(req: &Request<Buffer>) -> opendal::Result<Request<Buffer>> {
    let mut builder = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    if let Some(headers) = builder.headers_mut() {
        *headers = req.headers().clone();
    }
    builder.body(req.body().clone()).map_err(|e| {
        opendal::Error::new(ErrorKind::Unexpected, "failed to clone HTTP request").set_source(e)
    })
}

impl HttpTransport for PriorityHttpTransport {
    async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let lane = current_remote_lane(req.method());
        let mut attempt = 0usize;

        loop {
            let attempt_req = clone_request(&req)?;
            self.scheduler.acquire(lane).await;
            let resp = self.inner.fetch(attempt_req).await?;
            let status = resp.status();

            if status == StatusCode::TOO_MANY_REQUESTS && attempt < self.config.max_retries {
                let retry_after = parse_retry_after(resp.headers());
                let delay = self.compute_backoff(retry_after, attempt);
                attempt += 1;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                continue;
            }

            if status == StatusCode::FORBIDDEN {
                let (parts, mut body) = resp.into_parts();
                let buf = body.to_buffer().await?;
                let bytes = buf.to_bytes();
                if is_gdrive_rate_limit_body(&bytes) && attempt < self.config.max_retries {
                    let retry_after = parse_retry_after(&parts.headers);
                    let delay = self.compute_backoff(retry_after, attempt);
                    attempt += 1;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
                let len = bytes.len() as u64;
                let replay = Buffer::from(bytes);
                let replay_body = HttpBody::new(
                    futures::stream::iter(std::iter::once(Ok(replay))),
                    Some(len),
                );
                return Ok(Response::from_parts(parts, replay_body));
            }

            return Ok(resp);
        }
    }
}

/// Explicit configuration for S3-compatible remotes (AWS S3, Cloudflare R2, Backblaze B2, MinIO).
#[derive(Debug, Clone)]
pub struct S3StoreConfig {
    pub bucket: String,
    pub root: String,
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub session_token: Option<String>,
    pub profile: BackendProfile,
    pub allow_anonymous: bool,
    pub disable_config_load: bool,
    pub custom_transport: Option<HttpTransporter>,
}

impl S3StoreConfig {
    /// Construct a default S3 store configuration for `bucket` and optional `root` prefix.
    pub fn new(bucket: impl Into<String>, root: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into(),
            root: root.into(),
            endpoint: None,
            region: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            profile: BackendProfile::S3,
            allow_anonymous: false,
            disable_config_load: false,
            custom_transport: None,
        }
    }
}

/// Explicit configuration for Google Drive remotes backed by OpenDAL `services-gdrive`.
#[derive(Debug, Clone)]
pub struct GdriveStoreConfig {
    pub root: String,
    pub credentials: GdriveCredentials,
    pub limiter: PriorityLimiterConfig,
    pub custom_transport: Option<HttpTransporter>,
}

/// Explicit object-storage seam implemented via Apache OpenDAL.
#[async_trait]
pub trait RemoteStore: Send + Sync {
    fn profile(&self) -> BackendProfile;
    async fn create_dir(&self, path: &str) -> Result<(), RemoteError>;
    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError>;
    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError>;
    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError>;
    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError>;
    async fn exists(&self, path: &str) -> Result<bool, RemoteError>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError>;
    async fn delete(&self, path: &str) -> Result<(), RemoteError>;
}

/// [`RemoteStore`] implementation backed by an Apache OpenDAL [`Operator`].
#[derive(Clone)]
pub struct OpenDalRemoteStore {
    op: Operator,
    profile: BackendProfile,
    if_not_exists_latched_off: Arc<AtomicBool>,
}

impl std::fmt::Debug for OpenDalRemoteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenDalRemoteStore")
            .field("scheme", &self.op.info().scheme())
            .field("profile", &self.profile())
            .finish()
    }
}

fn is_http_501_not_implemented(err: &opendal::Error) -> bool {
    if err.kind() == ErrorKind::Unsupported {
        return true;
    }
    let msg = err.to_string();
    msg.contains("status: 501")
        || msg.contains("501 Not Implemented")
        || msg.contains("NotImplemented")
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn parse_s3_uri(
    uri: &str,
    default_profile: BackendProfile,
    endpoint_override: Option<&str>,
    region_override: Option<&str>,
) -> Result<S3StoreConfig, RemoteError> {
    let parsed = Url::parse(uri)
        .map_err(|e| RemoteError::Unsupported(format!("invalid S3/B2 URI '{uri}': {e}")))?;
    let bucket = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| RemoteError::Unsupported(format!("S3/B2 URI '{uri}' is missing a bucket")))?
        .to_string();
    let root = parsed.path().trim_matches('/').to_string();

    let mut query_endpoint = None;
    let mut query_region = None;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "endpoint" if !v.is_empty() => query_endpoint = Some(v.into_owned()),
            "region" if !v.is_empty() => query_region = Some(v.into_owned()),
            _ => {}
        }
    }

    let endpoint = endpoint_override
        .map(str::to_string)
        .or(query_endpoint)
        .or_else(|| env_non_empty("AWS_ENDPOINT_URL"));
    let region = region_override
        .map(str::to_string)
        .or(query_region)
        .or_else(|| env_non_empty("AWS_REGION"))
        .or_else(|| env_non_empty("AWS_DEFAULT_REGION"))
        .or_else(|| Some("us-east-1".to_string()));

    let mut cfg = S3StoreConfig::new(bucket, root);
    cfg.endpoint = endpoint;
    cfg.region = region;
    cfg.access_key_id = env_non_empty("AWS_ACCESS_KEY_ID");
    cfg.secret_access_key = env_non_empty("AWS_SECRET_ACCESS_KEY");
    cfg.session_token = env_non_empty("AWS_SESSION_TOKEN");
    cfg.profile = default_profile;
    Ok(cfg)
}

fn parse_gdrive_uri(uri: &str) -> Result<(String, Option<String>), RemoteError> {
    let parsed = Url::parse(uri)
        .map_err(|e| RemoteError::Unsupported(format!("invalid gdrive:// URI '{uri}': {e}")))?;
    let host = parsed.host_str().unwrap_or("");
    let path = parsed.path().trim_start_matches('/');
    let root = match (host.is_empty(), path.is_empty()) {
        (true, true) => "/".to_string(),
        (false, true) => format!("/{host}"),
        (true, false) => format!("/{path}"),
        (false, false) => format!("/{host}/{path}"),
    };
    let mut account = None;
    for (k, v) in parsed.query_pairs() {
        if k == "account" && !v.is_empty() {
            account = Some(v.into_owned());
        }
    }
    Ok((root, account))
}

impl OpenDalRemoteStore {
    /// Construct a `file://` remote rooted at `root` (creating `root` if missing).
    pub fn from_fs(root: &Path) -> Result<Self, RemoteError> {
        ensure_opendal_defaults();
        std::fs::create_dir_all(root)
            .map_err(|e| RemoteError::Backend(format!("failed to create remote root: {e}")))?;
        let root_str = root
            .to_str()
            .ok_or_else(|| RemoteError::Unsupported("non-UTF-8 local remote path".into()))?;
        let builder = services::Fs::default().root(root_str);
        let op = Operator::new(builder)?;
        let supports_if_not_exists = op.info().capability().write_with_if_not_exists();
        Ok(Self {
            op,
            profile: BackendProfile {
                if_not_exists: supports_if_not_exists,
                ..BackendProfile::LOCAL_OR_MEMORY
            },
            if_not_exists_latched_off: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Construct an in-memory remote store (useful for fast deterministic tests).
    pub fn in_memory() -> Result<Self, RemoteError> {
        ensure_opendal_defaults();
        let builder = services::Memory::default();
        let op = Operator::new(builder)?;
        let supports_if_not_exists = op.info().capability().write_with_if_not_exists();
        Ok(Self {
            op,
            profile: BackendProfile {
                if_not_exists: supports_if_not_exists,
                ..BackendProfile::LOCAL_OR_MEMORY
            },
            if_not_exists_latched_off: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Construct an S3-compatible remote store (AWS S3, Cloudflare R2, Backblaze B2, MinIO).
    pub fn from_s3_config(cfg: S3StoreConfig) -> Result<Self, RemoteError> {
        ensure_opendal_defaults();
        let mut builder = services::S3::default().bucket(&cfg.bucket);
        if !cfg.root.is_empty() {
            builder = builder.root(&cfg.root);
        }
        if let Some(endpoint) = &cfg.endpoint {
            builder = builder.endpoint(endpoint);
        }
        if let Some(region) = &cfg.region {
            builder = builder.region(region);
        }
        if let Some(ak) = &cfg.access_key_id {
            builder = builder.access_key_id(ak);
        }
        if let Some(sk) = &cfg.secret_access_key {
            builder = builder.secret_access_key(sk);
        }
        if let Some(st) = &cfg.session_token {
            builder = builder.session_token(st);
        }
        if cfg.disable_config_load {
            builder = builder.disable_config_load().disable_ec2_metadata();
        }
        if cfg.allow_anonymous {
            builder = builder.skip_signature();
        }

        let mut op = Operator::new(builder)?;
        if let Some(transport) = cfg.custom_transport {
            op = op.with_context(OperationContext::new().with_http_transport(transport));
        }

        let supports_if_not_exists =
            cfg.profile.if_not_exists && op.info().capability().write_with_if_not_exists();
        Ok(Self {
            op,
            profile: BackendProfile {
                if_not_exists: supports_if_not_exists,
                ..cfg.profile
            },
            if_not_exists_latched_off: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Construct a Google Drive remote store backed by OpenDAL `services-gdrive`
    /// (relying directly on OpenDAL's `GdrivePathIndex` and OAuth2 token refresh) wrapped
    /// with [`PriorityHttpTransport`] enforcing the two-lane rate limiter.
    pub fn from_gdrive_config(cfg: GdriveStoreConfig) -> Result<Self, RemoteError> {
        ensure_opendal_defaults();
        let builder = services::Gdrive::default()
            .root(&cfg.root)
            .client_id(&cfg.credentials.client_id)
            .client_secret(&cfg.credentials.client_secret)
            .refresh_token(&cfg.credentials.refresh_token)
            .scope(GDRIVE_SCOPE);

        let base_transport = cfg.custom_transport.unwrap_or_default();
        let priority_transport =
            HttpTransporter::new(PriorityHttpTransport::new(base_transport, cfg.limiter));

        let op = Operator::new(builder)?
            .with_context(OperationContext::new().with_http_transport(priority_transport));

        Ok(Self {
            op,
            profile: BackendProfile::GDRIVE,
            if_not_exists_latched_off: Arc::new(AtomicBool::new(true)),
        })
    }

    /// Construct an [`OpenDalRemoteStore`] from a remote URI (`file://`, `memory://`, `s3://`,
    /// `b2://`, or `gdrive://`).
    ///
    /// For `gdrive://`, use [`Self::from_uri_with_keystore`] or [`Self::from_config`] so OAuth
    /// credentials can be loaded from [`KeyStore`].
    pub fn from_uri(uri: &str) -> Result<Self, RemoteError> {
        Self::from_uri_with_keystore(uri, None, None, None, None)
    }

    /// Construct an [`OpenDalRemoteStore`] from a [`VolumeConfig`] and optional [`KeyStore`].
    pub fn from_config(
        vol_cfg: &VolumeConfig,
        volume_name: &str,
        keystore: Option<&dyn KeyStore>,
    ) -> Result<Self, RemoteError> {
        Self::from_uri_with_keystore(
            &vol_cfg.remote_uri,
            keystore,
            vol_cfg.s3_endpoint.as_deref(),
            vol_cfg.s3_region.as_deref(),
            vol_cfg.gdrive_account.as_deref().or(Some(volume_name)),
        )
    }

    /// Construct an [`OpenDalRemoteStore`] from a URI plus optional S3 overrides and [`KeyStore`]
    /// for Google Drive OAuth credentials.
    pub fn from_uri_with_keystore(
        uri: &str,
        keystore: Option<&dyn KeyStore>,
        s3_endpoint_override: Option<&str>,
        s3_region_override: Option<&str>,
        gdrive_profile_hint: Option<&str>,
    ) -> Result<Self, RemoteError> {
        if uri == "memory://" || uri.starts_with("memory://") {
            return Self::in_memory();
        }
        if let Some(path_str) = uri.strip_prefix("file://") {
            if path_str.is_empty() {
                return Err(RemoteError::Unsupported(
                    "file:// URI must specify a directory path".into(),
                ));
            }
            return Self::from_fs(Path::new(path_str));
        }
        if uri.starts_with("s3://") {
            let cfg = parse_s3_uri(
                uri,
                BackendProfile::S3,
                s3_endpoint_override,
                s3_region_override,
            )?;
            return Self::from_s3_config(cfg);
        }
        if uri.starts_with("b2://") {
            let cfg = parse_s3_uri(
                uri,
                BackendProfile::B2,
                s3_endpoint_override,
                s3_region_override,
            )?;
            return Self::from_s3_config(cfg);
        }
        if uri.starts_with("gdrive://") {
            let (root, query_account) = parse_gdrive_uri(uri)?;
            let ks = keystore.ok_or_else(|| {
                RemoteError::PermissionDenied(
                    "gdrive:// requires a KeyStore with OAuth credentials; run `bottomless auth gdrive` first"
                        .into(),
                )
            })?;
            let account = query_account
                .map(|a| {
                    if a.starts_with("gdrive:") {
                        a
                    } else {
                        gdrive_keystore_account(&a)
                    }
                })
                .or_else(|| {
                    gdrive_profile_hint.map(|h| {
                        if h.starts_with("gdrive:") {
                            h.to_string()
                        } else {
                            gdrive_keystore_account(h)
                        }
                    })
                })
                .unwrap_or_else(|| gdrive_keystore_account("default"));

            let credentials = load_gdrive_credentials(ks, &account).map_err(|e| {
                RemoteError::PermissionDenied(format!(
                    "failed to load Google Drive credentials for '{account}' from KeyStore (run `bottomless auth gdrive`): {e}"
                ))
            })?;
            return Self::from_gdrive_config(GdriveStoreConfig {
                root,
                credentials,
                limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
                custom_transport: None,
            });
        }
        Err(RemoteError::Unsupported(format!(
            "unsupported remote URI '{uri}' (expected s3://, b2://, gdrive://, file://, or memory://)"
        )))
    }

    /// Returns `true` if `if_not_exists` has been permanently latched off due to an HTTP `501` response.
    pub fn is_if_not_exists_latched_off(&self) -> bool {
        self.if_not_exists_latched_off.load(Ordering::Acquire)
    }
}

#[async_trait]
impl RemoteStore for OpenDalRemoteStore {
    fn profile(&self) -> BackendProfile {
        BackendProfile {
            if_not_exists: self.profile.if_not_exists
                && !self.if_not_exists_latched_off.load(Ordering::Acquire),
            ..self.profile
        }
    }

    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        let normalized = if path.ends_with('/') {
            path.to_string()
        } else {
            format!("{path}/")
        };
        with_default_remote_lane(RemoteLane::Background, self.op.create_dir(&normalized)).await?;
        Ok(())
    }

    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, self.op.write(path, data)).await?;
        Ok(())
    }

    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
        if !self.profile().if_not_exists {
            return Err(RemoteError::Unsupported(
                "backend does not support conditional if_not_exists writes".into(),
            ));
        }
        match with_default_remote_lane(RemoteLane::Background, async {
            self.op.write_with(path, data).if_not_exists(true).await
        })
        .await
        {
            Ok(_) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists
                ) =>
            {
                Ok(false)
            }
            Err(e) if is_http_501_not_implemented(&e) => {
                self.if_not_exists_latched_off
                    .store(true, Ordering::Release);
                Err(RemoteError::Unsupported(format!(
                    "backend returned 501/Unsupported for if_not_exists (latched off): {e}"
                )))
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        let buf = with_default_remote_lane(RemoteLane::Foreground, self.op.read(path)).await?;
        Ok(buf.to_vec())
    }

    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
        let buf = with_default_remote_lane(RemoteLane::Foreground, async {
            self.op.read_with(path).range(range).await
        })
        .await?;
        Ok(buf.to_vec())
    }

    async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
        Ok(with_default_remote_lane(RemoteLane::Foreground, self.op.exists(path)).await?)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        let entries =
            with_default_remote_lane(RemoteLane::Foreground, self.op.list(prefix)).await?;
        Ok(entries
            .into_iter()
            .filter(|e| e.metadata().is_file())
            .map(|e| e.path().to_string())
            .collect())
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, self.op.delete(path)).await?;
        Ok(())
    }
}

/// Optional tamper callback invoked on `get_range` responses in [`FaultInjectingRemoteStore`].
pub type RangeTamperHook = Arc<dyn Fn(&str, Range<u64>, &mut Vec<u8>) + Send + Sync>;

/// Snapshot of operation counts recorded by [`FaultInjectingRemoteStore`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RemoteCallCounts {
    pub create_dir: u64,
    pub put: u64,
    pub put_if_not_exists: u64,
    pub get: u64,
    pub get_range: u64,
    pub exists: u64,
    pub list: u64,
    pub delete: u64,
}

/// Reusable [`RemoteStore`] wrapper that records call counts and PUT payloads and supports
/// programmable fault injection and Range-GET tampering for deterministic tests.
pub struct FaultInjectingRemoteStore {
    inner: Arc<dyn RemoteStore>,
    profile_override: Mutex<Option<BackendProfile>>,
    create_dir_calls: AtomicU64,
    put_calls: AtomicU64,
    put_if_not_exists_calls: AtomicU64,
    get_calls: AtomicU64,
    get_range_calls: AtomicU64,
    exists_calls: AtomicU64,
    list_calls: AtomicU64,
    delete_calls: AtomicU64,
    recorded_puts: Mutex<Vec<(String, Vec<u8>)>>,
    fail_puts_remaining: AtomicUsize,
    fail_after_puts_remaining: AtomicUsize,
    range_tamper: Mutex<Option<RangeTamperHook>>,
}

impl std::fmt::Debug for FaultInjectingRemoteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaultInjectingRemoteStore")
            .field("counts", &self.counts())
            .finish_non_exhaustive()
    }
}

impl FaultInjectingRemoteStore {
    pub fn new(inner: Arc<dyn RemoteStore>) -> Self {
        Self {
            inner,
            profile_override: Mutex::new(None),
            create_dir_calls: AtomicU64::new(0),
            put_calls: AtomicU64::new(0),
            put_if_not_exists_calls: AtomicU64::new(0),
            get_calls: AtomicU64::new(0),
            get_range_calls: AtomicU64::new(0),
            exists_calls: AtomicU64::new(0),
            list_calls: AtomicU64::new(0),
            delete_calls: AtomicU64::new(0),
            recorded_puts: Mutex::new(Vec::new()),
            fail_puts_remaining: AtomicUsize::new(0),
            fail_after_puts_remaining: AtomicUsize::new(0),
            range_tamper: Mutex::new(None),
        }
    }

    pub fn with_profile(self, profile: BackendProfile) -> Self {
        *self.profile_override.lock() = Some(profile);
        self
    }

    pub fn set_profile(&self, profile: Option<BackendProfile>) {
        *self.profile_override.lock() = profile;
    }

    pub fn inner(&self) -> &Arc<dyn RemoteStore> {
        &self.inner
    }

    pub fn counts(&self) -> RemoteCallCounts {
        RemoteCallCounts {
            create_dir: self.create_dir_calls.load(Ordering::SeqCst),
            put: self.put_calls.load(Ordering::SeqCst),
            put_if_not_exists: self.put_if_not_exists_calls.load(Ordering::SeqCst),
            get: self.get_calls.load(Ordering::SeqCst),
            get_range: self.get_range_calls.load(Ordering::SeqCst),
            exists: self.exists_calls.load(Ordering::SeqCst),
            list: self.list_calls.load(Ordering::SeqCst),
            delete: self.delete_calls.load(Ordering::SeqCst),
        }
    }

    /// Return exact `(path, bytes)` payloads of every `put` attempt (including failed attempts).
    pub fn recorded_puts(&self) -> Vec<(String, Vec<u8>)> {
        self.recorded_puts.lock().clone()
    }

    pub fn clear_recorded_puts(&self) {
        self.recorded_puts.lock().clear();
    }

    /// Fail the next `n` `put` calls *before* writing to the inner store.
    pub fn fail_next_puts(&self, n: usize) {
        self.fail_puts_remaining.store(n, Ordering::SeqCst);
    }

    /// Forward the next `n` `put` calls to the inner store (bytes land remotely) and then
    /// return an error to simulate a crash/disconnect after upload before local SQLite commit.
    pub fn fail_after_next_puts(&self, n: usize) {
        self.fail_after_puts_remaining.store(n, Ordering::SeqCst);
    }

    /// Install or clear a tamper hook invoked on every `get_range` response.
    pub fn set_range_get_tamper(&self, hook: Option<RangeTamperHook>) {
        *self.range_tamper.lock() = hook;
    }

    fn take_fault(counter: &AtomicUsize) -> bool {
        let mut current = counter.load(Ordering::SeqCst);
        while current > 0 {
            match counter.compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(next) => current = next,
            }
        }
        false
    }
}

#[async_trait]
impl RemoteStore for FaultInjectingRemoteStore {
    fn profile(&self) -> BackendProfile {
        self.profile_override
            .lock()
            .unwrap_or_else(|| self.inner.profile())
    }

    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        self.create_dir_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.create_dir(path).await
    }

    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.recorded_puts
            .lock()
            .push((path.to_string(), data.clone()));

        if Self::take_fault(&self.fail_puts_remaining) {
            return Err(RemoteError::Backend(format!(
                "injected pre-put failure for {path}"
            )));
        }

        self.inner.put(path, data).await?;

        if Self::take_fault(&self.fail_after_puts_remaining) {
            return Err(RemoteError::Backend(format!(
                "injected post-put crash failure for {path}"
            )));
        }
        Ok(())
    }

    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
        self.put_if_not_exists_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_if_not_exists(path, data).await
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get(path).await
    }

    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        let mut bytes = self.inner.get_range(path, range.clone()).await?;
        let hook = self.range_tamper.lock().clone();
        if let Some(tamper) = hook {
            tamper(path, range, &mut bytes);
        }
        Ok(bytes)
    }

    async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
        self.exists_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.exists(path).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list(prefix).await
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(path).await
    }
}

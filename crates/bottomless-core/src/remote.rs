//! `RemoteStore` seam backed by Apache OpenDAL (`s3`, `b2`, `gdrive`, `fs`, and `memory`),
//! with `501` auto-latching for conditional writes and a two-lane priority HTTP rate limiter.

use std::collections::VecDeque;
use std::error::Error as StdError;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use http::{Method, Request, Response, StatusCode};
use lru::LruCache;
use opendal::{
    Buffer, ErrorKind, HttpBody, HttpTransport, HttpTransporter, OperationContext, Operator,
    services,
};
use parking_lot::Mutex;
use rand::RngExt;
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::{Notify, oneshot};
use tracing::Instrument;
use url::Url;
use zeroize::Zeroize;

use crate::config::VolumeConfig;
use crate::gdrive_auth::{
    GDRIVE_SCOPE, GdriveCredentials, gdrive_keystore_account, is_invalid_grant_error,
    load_gdrive_credentials,
};
pub use crate::gdrive_direct::DEFAULT_GDRIVE_PATH_CACHE_CAPACITY;
use crate::gdrive_direct::DirectGdriveClient;
use crate::keystore::KeyStore;
use crate::metrics::VolumeMetrics;
use crate::tls::{TlsPolicy, build_fast_http_transporter, ensure_aws_lc_crypto_provider};

/// Ensure OpenDAL's global registry and `aws-lc-rs` default crypto provider are installed.
pub fn ensure_opendal_defaults() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        ensure_aws_lc_crypto_provider();
        opendal::install_default();
    });
}

/// Per-backend tuning profile per DESIGN.md §7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendProfile {
    pub pack_target_bytes: u64,
    pub max_hydrates: usize,
    pub max_uploads: usize,
    pub if_not_exists: bool,
    pub max_prefetch_window: usize,
    pub max_coalesce_gap_bytes: u64,
    /// Default incremental `.bwal` shipping interval for small WAL deltas.
    pub wal_ship_interval_ns: i64,
    /// Default trailing debounce window (in milliseconds) coalescing `Pack`-commit
    /// notifications into a single `.bwal` batch.
    pub pack_commit_debounce_ms: u64,
}

impl BackendProfile {
    /// Profile for `file://` and `memory://` remotes (`pack_target = 8 MiB`).
    pub const LOCAL_OR_MEMORY: Self = Self {
        pack_target_bytes: 8 * 1024 * 1024,
        max_hydrates: 64,
        max_uploads: 16,
        if_not_exists: true,
        max_prefetch_window: 4,
        max_coalesce_gap_bytes: 256 * 1024,
        wal_ship_interval_ns: 5_000_000_000,
        pack_commit_debounce_ms: 500,
    };

    /// Profile for S3-compatible remotes (AWS S3, Cloudflare R2, MinIO; `pack_target = 16 MiB`).
    pub const S3: Self = Self {
        pack_target_bytes: 16 * 1024 * 1024,
        max_hydrates: 32,
        max_uploads: 12,
        if_not_exists: true,
        max_prefetch_window: 4,
        max_coalesce_gap_bytes: 256 * 1024,
        wal_ship_interval_ns: 5_000_000_000,
        pack_commit_debounce_ms: 1_000,
    };

    /// Profile for Backblaze B2 S3-compatible remotes (`pack_target = 16 MiB`, `if_not_exists = false`).
    pub const B2: Self = Self {
        pack_target_bytes: 16 * 1024 * 1024,
        max_hydrates: 32,
        max_uploads: 12,
        if_not_exists: false,
        max_prefetch_window: 4,
        max_coalesce_gap_bytes: 256 * 1024,
        wal_ship_interval_ns: 10_000_000_000,
        pack_commit_debounce_ms: 1_000,
    };

    /// Profile for Google Drive remotes (`pack_target = 24 MiB`, `if_not_exists = false`).
    pub const GDRIVE: Self = Self {
        pack_target_bytes: 24 * 1024 * 1024,
        max_hydrates: 16,
        max_uploads: 6,
        if_not_exists: false,
        max_prefetch_window: 8,
        max_coalesce_gap_bytes: 512 * 1024,
        wal_ship_interval_ns: 20_000_000_000,
        pack_commit_debounce_ms: 2_000,
    };
}

/// Errors returned by [`RemoteStore`] operations.
#[derive(Debug, Clone, Error)]
pub enum RemoteError {
    #[error("remote object not found: {0}")]
    NotFound(String),
    #[error("remote object already exists: {0}")]
    AlreadyExists(String),
    #[error(
        "Google Drive OAuth token expired or revoked (invalid_grant); run `bottomless auth gdrive` to re-authenticate: {0}"
    )]
    InvalidGrant(String),
    #[error("remote permission denied: {0}")]
    PermissionDenied(String),
    #[error("remote rate limited: {message}")]
    RateLimited {
        message: String,
        retry_after_secs: Option<u64>,
    },
    #[error("unsupported remote URI or operation: {0}")]
    Unsupported(String),
    #[error("permanent remote error: {0}")]
    Permanent(String),
    #[error("remote backend error: {0}")]
    Backend(String),
}

impl RemoteError {
    /// Returns `true` if this error indicates an expired or revoked OAuth `invalid_grant` token.
    pub fn is_invalid_grant(&self) -> bool {
        matches!(self, Self::InvalidGrant(_))
    }

    /// Returns `true` for transport or availability errors (timeouts, DNS/TLS resets, HTTP 5xx,
    /// HTTP 429 rate-limits) that should trip an offline circuit breaker, and `false` for semantic
    /// or permanent errors (`NotFound`, `AlreadyExists`, `InvalidGrant`, `PermissionDenied`,
    /// `Unsupported`, `Permanent`).
    pub const fn is_transport_or_availability(&self) -> bool {
        matches!(self, Self::RateLimited { .. } | Self::Backend(_))
    }
}

/// Walk `err` and its entire `StdError::source()` chain using both `Display` and `Debug`
/// (required because `reqsign-google 4.0.0` stores `oauth_error: invalid_grant` in
/// `reqsign_core::Error::context`, which `Display` omits while `Debug` prints it).
fn has_invalid_grant_in_error_chain(err: &opendal::Error) -> bool {
    if is_invalid_grant_error(&err.to_string()) {
        return true;
    }
    let debug_root = format!("{err:?}");
    if is_invalid_grant_error(&debug_root)
        || debug_root
            .to_ascii_lowercase()
            .contains("credentialinvalid")
    {
        return true;
    }
    let mut cur: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(src) = cur {
        let disp = src.to_string();
        let dbg = format!("{src:?}");
        if is_invalid_grant_error(&disp)
            || is_invalid_grant_error(&dbg)
            || dbg.to_ascii_lowercase().contains("credentialinvalid")
        {
            return true;
        }
        cur = src.source();
    }
    false
}

fn extract_retry_after_secs(msg: &str) -> Option<u64> {
    let needle = "retry_after_secs: ";
    let start = msg.find(needle)? + needle.len();
    let digits: String = msg[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().ok()
}

impl From<opendal::Error> for RemoteError {
    fn from(err: opendal::Error) -> Self {
        let msg = err.to_string();
        if has_invalid_grant_in_error_chain(&err) {
            return Self::InvalidGrant(msg);
        }
        match err.kind() {
            ErrorKind::NotFound => Self::NotFound(msg),
            ErrorKind::AlreadyExists | ErrorKind::ConditionNotMatch => Self::AlreadyExists(msg),
            ErrorKind::PermissionDenied => Self::PermissionDenied(msg),
            ErrorKind::RateLimited => Self::RateLimited {
                retry_after_secs: extract_retry_after_secs(&msg),
                message: msg,
            },
            ErrorKind::Unsupported => Self::Unsupported(msg),
            ErrorKind::ConfigInvalid
            | ErrorKind::RangeNotSatisfied
            | ErrorKind::ChecksumMismatch
            | ErrorKind::IsADirectory
            | ErrorKind::NotADirectory
            | ErrorKind::IsSameFile
            | ErrorKind::Conflict => Self::Permanent(msg),
            _ if !err.is_temporary() => Self::Permanent(msg),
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
pub(crate) async fn with_default_remote_lane<F: Future>(
    default_lane: RemoteLane,
    fut: F,
) -> F::Output {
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

/// Request cost model for [`PriorityHttpTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuotaCostModel {
    /// Every HTTP request consumes `1` token (S3, Backblaze B2, and generic HTTP remotes).
    #[default]
    Uniform,
    /// Google Drive API v3 quota-unit weighting (`5` metadata GET, `50` create/update/delete,
    /// `100` list, `200` `alt=media` Range-GET/download, `50 * N` batch).
    GdriveQuotaUnits,
}

/// Optional explicit token-bucket cost attached via `http::Request::extensions_mut()`.
///
/// Overrides the configured [`QuotaCostModel`] when present (for example, `QuotaCost::drive_batch(n)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaCost(pub u32);

impl QuotaCost {
    /// Google Drive metadata `files.get` (`5` quota units).
    pub const GDRIVE_METADATA_GET: Self = Self(5);
    /// Google Drive create, update, or delete (`50` quota units).
    pub const GDRIVE_CREATE_OR_DELETE: Self = Self(50);
    /// Google Drive `files.list` (`100` quota units).
    pub const GDRIVE_LIST: Self = Self(100);
    /// Google Drive `alt=media` Range-GET or full download (`200` quota units).
    pub const GDRIVE_MEDIA_DOWNLOAD: Self = Self(200);

    /// Google Drive batch request containing `count` sub-requests (`50 * count` quota units).
    pub const fn drive_batch(count: usize) -> Self {
        let n = if count == 0 { 1 } else { count };
        let cost = n.saturating_mul(50);
        Self(if cost > u32::MAX as usize {
            u32::MAX
        } else {
            cost as u32
        })
    }
}

fn uri_has_alt_media(uri: &http::Uri) -> bool {
    uri.query()
        .is_some_and(|q| q.split('&').any(|pair| pair == "alt=media"))
}

fn count_batch_subrequests(body: &Buffer) -> usize {
    if body.is_empty() {
        return 1;
    }
    let bytes = body.to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    let count = text
        .lines()
        .filter(|line| {
            let lower = line.trim().to_ascii_lowercase();
            lower.starts_with("content-type:") && lower.contains("application/http")
        })
        .count();
    count.max(1)
}

/// Classify the token-bucket quota-unit cost of an outbound HTTP request under `model`.
fn classify_request_quota_cost(req: &Request<Buffer>, model: QuotaCostModel) -> u32 {
    if let Some(explicit) = req.extensions().get::<QuotaCost>() {
        return explicit.0.max(1);
    }
    match model {
        QuotaCostModel::Uniform => 1,
        QuotaCostModel::GdriveQuotaUnits => {
            let uri = req.uri();
            let path = uri.path().trim_end_matches('/');

            // OAuth2 token endpoint is outside Drive API v3 quota accounting.
            if uri
                .host()
                .is_some_and(|h| h.eq_ignore_ascii_case("oauth2.googleapis.com"))
                || path.ends_with("/token")
            {
                return 1;
            }

            // Drive multipart batch endpoint (`50 * N` units).
            if path.contains("/batch/") || path.ends_with("/batch") {
                return QuotaCost::drive_batch(count_batch_subrequests(req.body())).0;
            }

            match *req.method() {
                Method::GET | Method::HEAD => {
                    if uri_has_alt_media(uri) {
                        QuotaCost::GDRIVE_MEDIA_DOWNLOAD.0
                    } else if path.ends_with("/files") || path.ends_with("/changes") {
                        QuotaCost::GDRIVE_LIST.0
                    } else {
                        QuotaCost::GDRIVE_METADATA_GET.0
                    }
                }
                Method::POST | Method::PUT | Method::PATCH | Method::DELETE => {
                    QuotaCost::GDRIVE_CREATE_OR_DELETE.0
                }
                _ => QuotaCost::GDRIVE_METADATA_GET.0,
            }
        }
    }
}

/// Structured classification of a Google Drive API error response body (`error.errors[].reason`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GdriveErrorClass {
    /// Transient per-user / per-project rate limit (`userRateLimitExceeded`, `rateLimitExceeded`,
    /// `sharingRateLimitExceeded`); triggers AIMD backoff and retry.
    RateLimit(String),
    /// Permanent quota or storage exhaustion (`dailyLimitExceeded`, `storageQuotaExceeded`);
    /// must fail fast without retry or circuit-breaker tripping.
    PermanentQuota(String),
    /// Google Drive `backendError`; triggers AIMD backoff and retries on idempotent verbs.
    BackendError,
    /// Expired or revoked OAuth2 grant (`invalid_grant`); must fail fast without retry.
    InvalidGrant,
    /// Unrecognized or non-rate-limit error body.
    Other,
}

#[derive(Debug, Deserialize)]
struct GdriveErrorEnvelope {
    error: GdriveErrorBody,
}

#[derive(Debug, Deserialize)]
struct GdriveErrorBody {
    #[serde(default)]
    errors: Vec<GdriveErrorItem>,
}

#[derive(Debug, Deserialize)]
struct GdriveErrorItem {
    #[serde(default)]
    reason: Option<String>,
}

/// Parse Google Drive JSON `error.errors[].reason` (with safe fallback for non-JSON bodies)
/// so permanent quota failures fail fast while rate-limit and backend errors trigger AIMD backoff.
pub(crate) fn classify_gdrive_error_body(bytes: &[u8]) -> GdriveErrorClass {
    let text = String::from_utf8_lossy(bytes);
    if is_invalid_grant_error(&text) {
        return GdriveErrorClass::InvalidGrant;
    }

    if let Ok(env) = serde_json::from_slice::<GdriveErrorEnvelope>(bytes)
        && !env.error.errors.is_empty()
    {
        let mut rate_limit_reason: Option<String> = None;
        let mut has_backend_error = false;
        for item in env.error.errors {
            let Some(reason) = item.reason else {
                continue;
            };
            match reason.as_str() {
                "dailyLimitExceeded" | "storageQuotaExceeded" => {
                    return GdriveErrorClass::PermanentQuota(reason);
                }
                "userRateLimitExceeded" | "rateLimitExceeded" | "sharingRateLimitExceeded" => {
                    if rate_limit_reason.is_none() {
                        rate_limit_reason = Some(reason);
                    }
                }
                "backendError" => {
                    has_backend_error = true;
                }
                _ => {}
            }
        }
        if let Some(reason) = rate_limit_reason {
            return GdriveErrorClass::RateLimit(reason);
        }
        if has_backend_error {
            return GdriveErrorClass::BackendError;
        }
        return GdriveErrorClass::Other;
    }

    // Fallback for plain-text or non-standard error payloads.
    if text.contains("dailyLimitExceeded") {
        return GdriveErrorClass::PermanentQuota("dailyLimitExceeded".to_string());
    }
    if text.contains("storageQuotaExceeded") {
        return GdriveErrorClass::PermanentQuota("storageQuotaExceeded".to_string());
    }
    if text.contains("userRateLimitExceeded") {
        return GdriveErrorClass::RateLimit("userRateLimitExceeded".to_string());
    }
    if text.contains("sharingRateLimitExceeded") {
        return GdriveErrorClass::RateLimit("sharingRateLimitExceeded".to_string());
    }
    if text.contains("rateLimitExceeded") {
        return GdriveErrorClass::RateLimit("rateLimitExceeded".to_string());
    }
    if text.contains("backendError") {
        return GdriveErrorClass::BackendError;
    }
    GdriveErrorClass::Other
}

/// Configuration for [`PriorityHttpTransport`].
#[derive(Debug, Clone, Copy)]
pub struct PriorityLimiterConfig {
    /// Sustained token-bucket refill rate in tokens (requests or Drive quota units) per second.
    pub requests_per_sec: f64,
    /// Maximum burst capacity in tokens (must be `>= 1.0`).
    pub burst_capacity: f64,
    /// Maximum number of retries on rate-limit (`429`/`403` rate-limit) or transient
    /// (`408`/`5xx`/transport) failures for retryable requests.
    pub max_retries: usize,
    /// Base delay for exponential backoff when `Retry-After` is absent.
    pub base_backoff: Duration,
    /// Upper bound on retry backoff sleep.
    pub max_backoff: Duration,
    /// Per-request token weighting model ([`QuotaCostModel::GdriveQuotaUnits`] for Google Drive,
    /// [`QuotaCostModel::Uniform`] for S3/B2).
    pub cost_model: QuotaCostModel,
    /// Time-windowed AIMD recovery growth rate per second (e.g. `0.04` = `+4%/s`).
    pub recovery_rate_per_sec: f64,
}

impl PriorityLimiterConfig {
    /// Default quota-weighted adaptive rate-limiter ceiling for Google Drive:
    /// `4,800 units/s` (`288,000 units/min`, safely below Google's `325,000 units/min/user` cap),
    /// `3,200`-unit burst (`16` concurrent `alt=media` Range-GETs), and `+4%/s` time-windowed
    /// AIMD recovery after multiplicative halving on `429`/`403` rate-limit or `backendError`.
    pub const GDRIVE_DEFAULT: Self = Self {
        requests_per_sec: 4_800.0,
        burst_capacity: 3_200.0,
        max_retries: 5,
        base_backoff: Duration::from_millis(250),
        max_backoff: Duration::from_secs(30),
        cost_model: QuotaCostModel::GdriveQuotaUnits,
        recovery_rate_per_sec: 0.04,
    };
}

struct Waiter {
    cost: f64,
    tx: oneshot::Sender<()>,
}

fn prune_closed_front(queue: &mut VecDeque<Waiter>) {
    while queue.front().is_some_and(|w| w.tx.is_closed()) {
        queue.pop_front();
    }
}

struct SchedulerState {
    tokens: f64,
    current_rate: f64,
    last_refill: Instant,
    last_recovery: Instant,
    cooldown_until: Option<Instant>,
    fg_waiters: VecDeque<Waiter>,
    bg_waiters: VecDeque<Waiter>,
    drainer_running: bool,
}

struct PriorityScheduler {
    max_rate_per_sec: f64,
    min_rate_per_sec: f64,
    burst_capacity: f64,
    recovery_rate_per_sec: f64,
    state: Mutex<SchedulerState>,
    wake: Notify,
    bg_enqueued: Notify,
}

impl PriorityScheduler {
    fn new(rate_per_sec: f64, burst_capacity: f64, recovery_rate_per_sec: f64) -> Arc<Self> {
        let max_rate = rate_per_sec.max(0.1);
        let min_rate = (max_rate * 0.05).max(1.0).min(max_rate);
        let burst = burst_capacity.max(1.0);
        let recovery_rate = recovery_rate_per_sec.clamp(0.0, 1.0);
        let now = Instant::now();
        Arc::new(Self {
            max_rate_per_sec: max_rate,
            min_rate_per_sec: min_rate,
            burst_capacity: burst,
            recovery_rate_per_sec: recovery_rate,
            state: Mutex::new(SchedulerState {
                tokens: burst,
                current_rate: max_rate,
                last_refill: now,
                last_recovery: now,
                cooldown_until: None,
                fg_waiters: VecDeque::new(),
                bg_waiters: VecDeque::new(),
                drainer_running: false,
            }),
            wake: Notify::new(),
            bg_enqueued: Notify::new(),
        })
    }

    fn bg_waiter_count(&self) -> usize {
        self.state.lock().bg_waiters.len()
    }

    fn required_tokens(&self, cost: f64) -> f64 {
        cost.max(1.0).min(self.burst_capacity)
    }

    fn on_rate_limit(&self, delay: Duration) {
        self.on_rate_limit_at(delay, Instant::now());
    }

    fn on_rate_limit_at(&self, delay: Duration, now: Instant) {
        let mut st = self.state.lock();
        let already_in_cooldown = st.cooldown_until.is_some_and(|until| now < until);
        if !already_in_cooldown {
            st.current_rate = (st.current_rate * 0.5).max(self.min_rate_per_sec);
        }
        // Drain positive tokens (preserving any negative deficit from oversized batches) so
        // cooldown expiry NEVER unleashes a burst storm.
        st.tokens = st.tokens.min(0.0);
        st.last_refill = now;
        if !delay.is_zero() {
            let target = now + delay;
            let new_until = match st.cooldown_until {
                Some(existing) if existing >= target => existing,
                _ => target,
            };
            st.cooldown_until = Some(new_until);
            st.last_recovery = new_until;
        } else {
            st.last_recovery = now;
        }
    }

    fn on_success(&self) {
        self.on_success_at(Instant::now());
    }

    fn on_success_at(&self, now: Instant) {
        let mut st = self.state.lock();
        if let Some(until) = st.cooldown_until {
            if now < until {
                st.last_recovery = until;
                return;
            }
            st.last_recovery = st.last_recovery.max(until);
        }
        if st.current_rate >= self.max_rate_per_sec || self.recovery_rate_per_sec <= 0.0 {
            st.last_recovery = now;
            return;
        }
        let elapsed = now
            .saturating_duration_since(st.last_recovery)
            .as_secs_f64()
            .min(3600.0);
        if elapsed <= 0.0 {
            return;
        }
        // Account for tokens earned at the previous rate before raising `current_rate`.
        self.refill_locked(&mut st, now);
        let growth = (1.0 + self.recovery_rate_per_sec).powf(elapsed);
        st.current_rate = (st.current_rate * growth).min(self.max_rate_per_sec);
        st.last_recovery = now;
    }

    fn refill_locked(&self, st: &mut SchedulerState, now: Instant) {
        if let Some(until) = st.cooldown_until {
            if now < until {
                // Clamp tokens <= 0 throughout cooldown so tokens never accumulate while paused.
                st.tokens = st.tokens.min(0.0);
                st.last_refill = now;
                return;
            }
            // Cooldown expired at `until`: discard cooldown window and refill only post-`until`.
            st.cooldown_until = None;
            st.tokens = st.tokens.min(0.0);
            st.last_refill = st.last_refill.max(until);
            st.last_recovery = st.last_recovery.max(until);
        }

        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            st.tokens = (st.tokens + elapsed * st.current_rate).min(self.burst_capacity);
            st.last_refill = now;
        }
    }

    fn next_required_tokens(&self, st: &SchedulerState) -> f64 {
        st.fg_waiters
            .front()
            .or_else(|| st.bg_waiters.front())
            .map(|w| self.required_tokens(w.cost))
            .unwrap_or(1.0)
    }

    fn time_until_next_dispatch(&self, st: &SchedulerState, now: Instant) -> Duration {
        if let Some(until) = st.cooldown_until {
            let cooldown_wait = until.saturating_duration_since(now);
            if !cooldown_wait.is_zero() {
                return cooldown_wait;
            }
        }
        let required = self.next_required_tokens(st);
        if st.tokens >= required {
            Duration::ZERO
        } else {
            let missing = required - st.tokens;
            let secs = (missing / st.current_rate).max(0.001);
            Duration::from_secs_f64(secs)
        }
    }

    async fn acquire(self: &Arc<Self>, lane: RemoteLane, cost: u32) {
        let cost_f = f64::from(cost.max(1));
        let required = self.required_tokens(cost_f);
        let (rx, should_wake, pushed_bg) = {
            let mut st = self.state.lock();
            let now = Instant::now();
            self.refill_locked(&mut st, now);
            prune_closed_front(&mut st.fg_waiters);
            prune_closed_front(&mut st.bg_waiters);

            let cooled_down = st.cooldown_until.is_none();
            let can_take_fast = cooled_down
                && match lane {
                    RemoteLane::Foreground => st.fg_waiters.is_empty() && st.tokens >= required,
                    RemoteLane::Background => {
                        st.fg_waiters.is_empty()
                            && st.bg_waiters.is_empty()
                            && st.tokens >= required
                    }
                };
            if can_take_fast {
                st.tokens -= cost_f;
                return;
            }

            let fg_was_empty = st.fg_waiters.is_empty();
            let (tx, rx) = oneshot::channel();
            let waiter = Waiter { cost: cost_f, tx };
            let pushed_bg = match lane {
                RemoteLane::Foreground => {
                    st.fg_waiters.push_back(waiter);
                    false
                }
                RemoteLane::Background => {
                    st.bg_waiters.push_back(waiter);
                    true
                }
            };

            let wake = st.drainer_running && lane == RemoteLane::Foreground && fg_was_empty;
            if !st.drainer_running {
                st.drainer_running = true;
                let sched = Arc::clone(self);
                tokio::spawn(async move {
                    sched.drain_loop().await;
                });
            }
            (rx, wake, pushed_bg)
        };

        if pushed_bg {
            self.bg_enqueued.notify_waiters();
        }
        if should_wake {
            self.wake.notify_one();
        }
        let _ = rx.await;
    }

    async fn drain_loop(self: Arc<Self>) {
        loop {
            let sleep_for = {
                let mut st = self.state.lock();
                let now = Instant::now();
                self.refill_locked(&mut st, now);
                prune_closed_front(&mut st.fg_waiters);
                prune_closed_front(&mut st.bg_waiters);

                // Dispatch foreground waiters strictly before background waiters while cooled down.
                if st.cooldown_until.is_none() {
                    loop {
                        prune_closed_front(&mut st.fg_waiters);
                        if let Some(front) = st.fg_waiters.front() {
                            let req = self.required_tokens(front.cost);
                            if st.tokens >= req {
                                let w = st.fg_waiters.pop_front().expect("checked front");
                                if w.tx.send(()).is_ok() {
                                    st.tokens -= w.cost;
                                }
                                continue;
                            }
                            // Wait for foreground head-of-line so cheaper background requests
                            // cannot starve heavier foreground `Hydrate` Range-GETs.
                            break;
                        }

                        prune_closed_front(&mut st.bg_waiters);
                        if let Some(front) = st.bg_waiters.front() {
                            let req = self.required_tokens(front.cost);
                            if st.tokens >= req {
                                let w = st.bg_waiters.pop_front().expect("checked front");
                                if w.tx.send(()).is_ok() {
                                    st.tokens -= w.cost;
                                }
                                continue;
                            }
                            break;
                        }
                        break;
                    }
                }

                if st.fg_waiters.is_empty() && st.bg_waiters.is_empty() {
                    st.drainer_running = false;
                    return;
                }

                self.time_until_next_dispatch(&st, now)
            };

            if !sleep_for.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(sleep_for) => {}
                    _ = self.wake.notified() => {}
                }
            }
        }
    }
}

/// Apply full jitter (`Uniform[0, cap]`) to an exponential backoff duration cap.
fn full_jitter_duration(cap: Duration) -> Duration {
    let cap_nanos = cap.as_nanos().min(u128::from(u64::MAX)) as u64;
    if cap_nanos == 0 {
        return Duration::ZERO;
    }
    Duration::from_nanos(rand::rng().random_range(0..=cap_nanos))
}

/// Compute retry backoff honoring positive `Retry-After` headers (clamped to `max`) and
/// falling back to AWS Full Jitter (`Uniform[0, min(max, base * 2^attempt)]`) when absent or zero.
pub(crate) fn compute_jittered_backoff(
    base: Duration,
    max: Duration,
    retry_after: Option<Duration>,
    attempt: usize,
) -> Duration {
    if let Some(ra) = retry_after.filter(|d| !d.is_zero()) {
        return ra.min(max);
    }
    let mult = 1u32.checked_shl(attempt.min(10) as u32).unwrap_or(u32::MAX);
    let cap = base.saturating_mul(mult).min(max);
    full_jitter_duration(cap)
}

tokio::task_local! {
    static TRANSPORT_RETRIES_EXHAUSTED: AtomicBool;
}

pub(crate) fn mark_transport_retries_exhausted() {
    let _ = TRANSPORT_RETRIES_EXHAUSTED.try_with(|flag| flag.store(true, Ordering::Relaxed));
}

/// Request extension marker instructing [`PriorityHttpTransport`] to bypass internal HTTP retries
/// and return responses/errors directly to the caller while still enforcing token-bucket pacing
/// and AIMD rate halving/cooldown on rate-limit and backend errors.
///
/// Attached to Google Drive resumable upload `PUT`s so interruptions enter the single-layer
/// `308`/`Content-Range` recovery loop instead of replaying multi-MiB payloads from byte 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BypassTransportRetries;

fn is_gdrive_resumable_upload_uri(uri: &http::Uri) -> bool {
    let path = uri.path();
    let query = uri.query().unwrap_or("");
    path.contains("/upload/drive/")
        && query
            .split('&')
            .any(|p| p == "uploadType=resumable" || p.starts_with("upload_id="))
}

/// Run `fut` while tracking whether an inner [`PriorityHttpTransport`] already exhausted its
/// HTTP retry budget (preventing retry amplification in higher layers such as `Hydrator`).
pub(crate) async fn with_retry_exhaustion_tracker<F: Future>(fut: F) -> (F::Output, bool) {
    let flag = AtomicBool::new(false);
    TRANSPORT_RETRIES_EXHAUSTED
        .scope(flag, async move {
            let out = fut.await;
            let exhausted = TRANSPORT_RETRIES_EXHAUSTED.with(|f| f.load(Ordering::Relaxed));
            (out, exhausted)
        })
        .await
}

/// Two-lane priority HTTP rate limiter and `429`/`403`/`408`/`5xx`/transport backoff wrapper
/// implementing OpenDAL's [`HttpTransport`] trait.
#[derive(Clone)]
pub struct PriorityHttpTransport {
    inner: HttpTransporter,
    scheduler: Arc<PriorityScheduler>,
    config: PriorityLimiterConfig,
    metrics: Arc<VolumeMetrics>,
}

impl fmt::Debug for PriorityHttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PriorityHttpTransport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl PriorityHttpTransport {
    /// Wrap an inner [`HttpTransporter`] with a two-lane quota-weighted priority token bucket
    /// and retry policy.
    pub fn new(inner: HttpTransporter, config: PriorityLimiterConfig) -> Self {
        Self::with_metrics(inner, config, Arc::new(VolumeMetrics::new()))
    }

    /// Wrap an inner [`HttpTransporter`] with a shared [`VolumeMetrics`] handle.
    pub fn with_metrics(
        inner: HttpTransporter,
        config: PriorityLimiterConfig,
        metrics: Arc<VolumeMetrics>,
    ) -> Self {
        Self {
            inner,
            scheduler: PriorityScheduler::new(
                config.requests_per_sec,
                config.burst_capacity,
                config.recovery_rate_per_sec,
            ),
            config,
            metrics,
        }
    }

    fn compute_backoff(&self, retry_after: Option<Duration>, attempt: usize) -> Duration {
        compute_jittered_backoff(
            self.config.base_backoff,
            self.config.max_backoff,
            retry_after,
            attempt,
        )
    }

    /// Consume one retry slot, applying AIMD rate reduction when requested and marking
    /// `TRANSPORT_RETRIES_EXHAUSTED` once retries are spent so outer layers do not amplify.
    fn try_consume_retry(
        &self,
        attempt: &mut usize,
        retry_after: Option<Duration>,
        apply_aimd: bool,
    ) -> Option<Duration> {
        let delay = self.compute_backoff(retry_after, *attempt);
        if apply_aimd {
            self.scheduler.on_rate_limit(delay);
        }
        if *attempt < self.config.max_retries {
            *attempt += 1;
            return Some(delay);
        }
        if self.config.max_retries > 0 {
            mark_transport_retries_exhausted();
        }
        None
    }

    fn request_cost(&self, req: &Request<Buffer>) -> u32 {
        classify_request_quota_cost(req, self.config.cost_model)
    }
}

/// Parse an HTTP `Retry-After` header value as either integer delta-seconds or an RFC 7231
/// IMF-fixdate (`Day, DD Mon YYYY HH:MM:SS GMT`).
pub fn parse_retry_after_header(raw: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let target_unix_secs = parse_imf_fixdate(trimmed)?;
    let now_unix_secs = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(
        target_unix_secs.saturating_sub(now_unix_secs),
    ))
}

pub(crate) fn parse_retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    let raw = headers.get(http::header::RETRY_AFTER)?.to_str().ok()?;
    parse_retry_after_header(raw, SystemTime::now())
}

/// Minimal RFC 7231 IMF-fixdate parser (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn parse_imf_fixdate(s: &str) -> Option<u64> {
    // Expected tokens after ", ": DD Mon YYYY HH:MM:SS GMT
    let (_, rest) = s.split_once(", ")?;
    let mut parts = rest.split_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let mon_str = parts.next()?;
    let year: i64 = parts.next()?.parse().ok()?;
    let hms = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") || parts.next().is_some() {
        return None;
    }
    let month: i64 = match mon_str {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let mut tparts = hms.split(':');
    let hour: i64 = tparts.next()?.parse().ok()?;
    let minute: i64 = tparts.next()?.parse().ok()?;
    let second: i64 = tparts.next()?.parse().ok()?;
    if tparts.next().is_some()
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
        || year < 1970
    {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse algorithm.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    if days_since_epoch < 0 {
        return None;
    }
    let secs = days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second;
    u64::try_from(secs).ok()
}

fn is_idempotent_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::DELETE)
}

fn is_transient_http_status(status: StatusCode) -> bool {
    status == StatusCode::REQUEST_TIMEOUT
        || (status.is_server_error() && status != StatusCode::NOT_IMPLEMENTED)
}

fn is_retryable_transport_error(err: &opendal::Error) -> bool {
    if has_invalid_grant_in_error_chain(err) {
        return false;
    }
    match err.kind() {
        ErrorKind::NotFound
        | ErrorKind::PermissionDenied
        | ErrorKind::AlreadyExists
        | ErrorKind::ConditionNotMatch
        | ErrorKind::ConfigInvalid
        | ErrorKind::Unsupported
        | ErrorKind::RangeNotSatisfied
        | ErrorKind::ChecksumMismatch
        | ErrorKind::IsADirectory
        | ErrorKind::NotADirectory
        | ErrorKind::IsSameFile
        | ErrorKind::Conflict => false,
        _ => {
            if err.is_temporary() {
                return true;
            }
            let mut cur: Option<&(dyn StdError + 'static)> = err.source();
            while let Some(src) = cur {
                if let Some(req_err) = src.downcast_ref::<reqwest::Error>()
                    && (req_err.is_timeout()
                        || req_err.is_connect()
                        || req_err.is_request()
                        || req_err.is_body()
                        || req_err.is_decode())
                {
                    return true;
                }
                cur = src.source();
            }
            false
        }
    }
}

fn replay_response(parts: http::response::Parts, bytes: Bytes) -> Response<HttpBody> {
    let len = bytes.len() as u64;
    let replay = Buffer::from(bytes);
    let replay_body = HttpBody::new(
        futures::stream::iter(std::iter::once(Ok(replay))),
        Some(len),
    );
    Response::from_parts(parts, replay_body)
}

fn clone_request(req: &Request<Buffer>) -> opendal::Result<Request<Buffer>> {
    let mut builder = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    if let Some(headers) = builder.headers_mut() {
        *headers = req.headers().clone();
    }
    if let Some(extensions) = builder.extensions_mut() {
        *extensions = req.extensions().clone();
    }
    builder.body(req.body().clone()).map_err(|e| {
        opendal::Error::new(ErrorKind::Unexpected, "failed to clone HTTP request").set_source(e)
    })
}

fn rate_limited_opendal_error(status: StatusCode, retry_after: Option<Duration>) -> opendal::Error {
    let mut err = opendal::Error::new(
        ErrorKind::RateLimited,
        format!(
            "remote HTTP rate limit exhausted (status {})",
            status.as_u16()
        ),
    )
    .set_temporary();
    if let Some(ra) = retry_after {
        err = err.with_context("retry_after_secs", ra.as_secs().to_string());
    }
    err
}

impl HttpTransport for PriorityHttpTransport {
    async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let lane = current_remote_lane(req.method());
        let cost = self.request_cost(&req);
        let bypass_retries = req.extensions().get::<BypassTransportRetries>().is_some()
            || (*req.method() == Method::PUT && is_gdrive_resumable_upload_uri(req.uri()));
        let is_idempotent = !bypass_retries && is_idempotent_method(req.method());
        let mut attempt = 0usize;

        loop {
            let attempt_req = clone_request(&req)?;
            self.scheduler.acquire(lane, cost).await;
            if self.config.cost_model == QuotaCostModel::GdriveQuotaUnits {
                self.metrics.add_drive_quota_units(u64::from(cost));
            }

            let resp = match self.inner.fetch(attempt_req).await {
                Ok(r) => r,
                Err(err) => {
                    if is_idempotent
                        && is_retryable_transport_error(&err)
                        && let Some(delay) = self.try_consume_retry(&mut attempt, None, false)
                    {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    return Err(err);
                }
            };

            let status = resp.status();

            if status == StatusCode::TOO_MANY_REQUESTS {
                let retry_after = parse_retry_after(resp.headers());
                let (parts, mut body) = resp.into_parts();
                let bytes = match body.to_buffer().await {
                    Ok(buf) => buf.to_bytes(),
                    Err(err) => {
                        self.metrics.record_rate_limit_429();
                        if bypass_retries {
                            let delay = self.compute_backoff(retry_after, attempt);
                            self.scheduler.on_rate_limit(delay);
                            return Err(err);
                        }
                        if let Some(delay) = self.try_consume_retry(&mut attempt, retry_after, true)
                        {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        return Err(err);
                    }
                };
                if matches!(
                    classify_gdrive_error_body(&bytes),
                    GdriveErrorClass::PermanentQuota(_) | GdriveErrorClass::InvalidGrant
                ) {
                    return Ok(replay_response(parts, bytes));
                }
                self.metrics.record_rate_limit_429();
                if bypass_retries {
                    let delay = self.compute_backoff(retry_after, attempt);
                    self.scheduler.on_rate_limit(delay);
                    return Ok(replay_response(parts, bytes));
                }
                if let Some(delay) = self.try_consume_retry(&mut attempt, retry_after, true) {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
                return Err(rate_limited_opendal_error(status, retry_after));
            }

            if status == StatusCode::FORBIDDEN {
                let (parts, mut body) = resp.into_parts();
                let retry_after = parse_retry_after(&parts.headers);
                let bytes = match body.to_buffer().await {
                    Ok(buf) => buf.to_bytes(),
                    Err(err) => {
                        if is_idempotent
                            && is_retryable_transport_error(&err)
                            && let Some(delay) =
                                self.try_consume_retry(&mut attempt, retry_after, false)
                        {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        return Err(err);
                    }
                };
                match classify_gdrive_error_body(&bytes) {
                    GdriveErrorClass::RateLimit(_) => {
                        self.metrics.record_rate_limit_429();
                        if bypass_retries {
                            let delay = self.compute_backoff(retry_after, attempt);
                            self.scheduler.on_rate_limit(delay);
                            return Ok(replay_response(parts, bytes));
                        }
                        if let Some(delay) = self.try_consume_retry(&mut attempt, retry_after, true)
                        {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        return Err(rate_limited_opendal_error(status, retry_after));
                    }
                    GdriveErrorClass::BackendError => {
                        if is_idempotent {
                            if let Some(delay) =
                                self.try_consume_retry(&mut attempt, retry_after, true)
                            {
                                self.metrics.record_retry_5xx();
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                                continue;
                            }
                        } else {
                            let delay = self.compute_backoff(retry_after, attempt);
                            self.scheduler.on_rate_limit(delay);
                        }
                        return Ok(replay_response(parts, bytes));
                    }
                    GdriveErrorClass::PermanentQuota(_)
                    | GdriveErrorClass::InvalidGrant
                    | GdriveErrorClass::Other => {
                        return Ok(replay_response(parts, bytes));
                    }
                }
            }

            if is_transient_http_status(status) {
                let retry_after = parse_retry_after(resp.headers());
                let (parts, mut body) = resp.into_parts();
                let bytes = match body.to_buffer().await {
                    Ok(buf) => buf.to_bytes(),
                    Err(err) => {
                        let apply_aimd = status == StatusCode::SERVICE_UNAVAILABLE;
                        if is_idempotent
                            && is_retryable_transport_error(&err)
                            && let Some(delay) =
                                self.try_consume_retry(&mut attempt, retry_after, apply_aimd)
                        {
                            self.metrics.record_retry_5xx();
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        return Err(err);
                    }
                };
                let class = classify_gdrive_error_body(&bytes);
                if matches!(
                    class,
                    GdriveErrorClass::PermanentQuota(_) | GdriveErrorClass::InvalidGrant
                ) {
                    return Ok(replay_response(parts, bytes));
                }
                let apply_aimd = status == StatusCode::SERVICE_UNAVAILABLE
                    || matches!(
                        class,
                        GdriveErrorClass::BackendError | GdriveErrorClass::RateLimit(_)
                    );
                if is_idempotent {
                    if let Some(delay) =
                        self.try_consume_retry(&mut attempt, retry_after, apply_aimd)
                    {
                        self.metrics.record_retry_5xx();
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                } else if apply_aimd {
                    let delay = self.compute_backoff(retry_after, attempt);
                    self.scheduler.on_rate_limit(delay);
                }
                return Ok(replay_response(parts, bytes));
            }

            if status.is_success() {
                self.scheduler.on_success();
            }

            return Ok(resp);
        }
    }
}

/// Explicit configuration for S3-compatible remotes (AWS S3, Cloudflare R2, Backblaze B2, MinIO).
#[derive(Clone)]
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
    pub tls_policy: TlsPolicy,
    pub custom_transport: Option<HttpTransporter>,
}

impl Drop for S3StoreConfig {
    fn drop(&mut self) {
        if let Some(sk) = &mut self.secret_access_key {
            sk.zeroize();
        }
        if let Some(st) = &mut self.session_token {
            st.zeroize();
        }
    }
}

impl fmt::Debug for S3StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StoreConfig")
            .field("bucket", &self.bucket)
            .field("root", &self.root)
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field("profile", &self.profile)
            .field("allow_anonymous", &self.allow_anonymous)
            .field("disable_config_load", &self.disable_config_load)
            .field("tls_policy", &self.tls_policy)
            .finish_non_exhaustive()
    }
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
            tls_policy: TlsPolicy::default(),
            custom_transport: None,
        }
    }
}

/// Explicit configuration for Google Drive remotes backed by [`DirectGdriveClient`].
#[derive(Debug, Clone)]
pub struct GdriveStoreConfig {
    pub root: String,
    pub credentials: GdriveCredentials,
    pub limiter: PriorityLimiterConfig,
    pub tls_policy: TlsPolicy,
    pub custom_transport: Option<HttpTransporter>,
    /// Optional path to the Volume's `local.db` SQLite database for persisting the Drive
    /// path-to-ID cache and `changes.list` page token (`PRAGMA synchronous = NORMAL`).
    pub local_db_path: Option<PathBuf>,
    /// Optional upper bound on file path entries retained in the bounded RAM LRU cache
    /// (defaults to [`DEFAULT_GDRIVE_PATH_CACHE_CAPACITY`]).
    pub path_cache_capacity: Option<usize>,
}

/// Default bounded HTTP/2 concurrency for [`RemoteStore::delete_batch`].
pub const DEFAULT_DELETE_BATCH_CONCURRENCY: usize = 8;

async fn delete_batch_one<S: RemoteStore + ?Sized>(
    store: &S,
    path: &str,
) -> Result<usize, RemoteError> {
    match store.delete(path).await {
        Ok(()) => Ok(1usize),
        Err(RemoteError::NotFound(_)) => Ok(0usize),
        Err(e) => Err(e),
    }
}

/// Remote object returned by [`RemoteStore::list_with_ids`], optionally carrying a
/// backend-native object identifier (e.g., Google Drive `fileId`) from the live listing so
/// callers such as `verify_lease_uncached()` can download the listed object directly in 1 RTT
/// without re-resolving its path or caching its existence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedObject {
    pub path: String,
    pub object_id: Option<String>,
}

/// Explicit object-storage seam implemented via Apache OpenDAL and the direct Google Drive client.
#[async_trait]
pub trait RemoteStore: Send + Sync {
    fn profile(&self) -> BackendProfile;
    async fn create_dir(&self, path: &str) -> Result<(), RemoteError>;
    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError>;
    /// Zero-copy [`Bytes`] upload (allows O(1) retry clones without copying multi-MiB Packs).
    async fn put_bytes(&self, path: &str, data: Bytes) -> Result<(), RemoteError> {
        self.put(path, data.to_vec()).await
    }
    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError>;
    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError>;
    /// Download an object directly by a backend-native `object_id` obtained from a fresh
    /// [`Self::list_with_ids`] call, falling back to [`Self::get`] on backends without IDs.
    async fn get_by_id(&self, path: &str, object_id: Option<&str>) -> Result<Vec<u8>, RemoteError> {
        let _ = object_id;
        self.get(path).await
    }
    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError>;
    async fn exists(&self, path: &str) -> Result<bool, RemoteError>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError>;
    /// List objects under `prefix`, optionally returning backend-native object IDs captured
    /// from the same live remote listing.
    async fn list_with_ids(&self, prefix: &str) -> Result<Vec<ListedObject>, RemoteError> {
        let paths = self.list(prefix).await?;
        Ok(paths
            .into_iter()
            .map(|path| ListedObject {
                path,
                object_id: None,
            })
            .collect())
    }
    async fn delete(&self, path: &str) -> Result<(), RemoteError>;

    /// Delete a batch of remote paths with bounded HTTP/2 concurrency (`buffer_unordered(8)`),
    /// treating [`RemoteError::NotFound`] as idempotent success and returning the number of
    /// deleted objects.
    ///
    /// Callers MUST verify `Lease` ownership (`LeaseManager::verify_lease_uncached`) before
    /// deleting remote objects; prefer [`crate::lease::LeaseManager::delete_batch_checked`].
    async fn delete_batch(&self, paths: &[String]) -> Result<usize, RemoteError> {
        if paths.is_empty() {
            return Ok(0);
        }
        let futs: Vec<_> = paths
            .iter()
            .map(|p| delete_batch_one(self, p.as_str()))
            .collect();
        let mut stream =
            futures::stream::iter(futs).buffer_unordered(DEFAULT_DELETE_BATCH_CONCURRENCY);

        let mut deleted = 0usize;
        while let Some(res) = stream.next().await {
            deleted += res?;
        }
        Ok(deleted)
    }

    /// Eagerly prime authentication state (e.g., Google Drive OAuth2 access token refresh)
    /// once before fanning out concurrent startup requests so parallel manifest and `Lease`
    /// verification share the warmed token without duplicate refreshes or mutex serialization.
    async fn prime_auth(&self) -> Result<(), RemoteError> {
        Ok(())
    }

    /// Optional shared [`VolumeMetrics`] handle attached to this remote store.
    fn metrics(&self) -> Option<Arc<VolumeMetrics>> {
        None
    }
}

/// High-speed direct POSIX `file://` backend avoiding OpenDAL `services::Fs` multi-hop async
/// read loops by using direct `pread` (`FileExt::read_at`) with a bounded read-only FD cache.
struct DirectFsFdCache {
    lru: LruCache<String, Arc<File>>,
    evict_gen: u64,
}

struct DirectFsBackend {
    root: PathBuf,
    root_display: String,
    fd_cache: Mutex<DirectFsFdCache>,
    tmp_seq: AtomicU64,
}

impl DirectFsBackend {
    fn new(root: &Path) -> Result<Self, RemoteError> {
        fs::create_dir_all(root)
            .map_err(|e| RemoteError::Backend(format!("failed to create remote root: {e}")))?;
        let raw = root
            .to_str()
            .ok_or_else(|| RemoteError::Unsupported("non-UTF-8 local remote path".into()))?;
        let root_display = if raw.ends_with('/') {
            raw.to_string()
        } else {
            format!("{raw}/")
        };
        Ok(Self {
            root: root.to_path_buf(),
            root_display,
            fd_cache: Mutex::new(DirectFsFdCache {
                lru: LruCache::new(NonZeroUsize::new(128).expect("128 > 0")),
                evict_gen: 0,
            }),
            tmp_seq: AtomicU64::new(1),
        })
    }

    fn resolve_path(&self, rel: &str) -> Result<PathBuf, RemoteError> {
        let trimmed = rel.trim_start_matches('/');
        if trimmed.split('/').any(|s| s == "..") {
            return Err(RemoteError::Permanent(format!(
                "path traversal rejected in file:// remote: '{rel}'"
            )));
        }
        Ok(self.root.join(trimmed))
    }

    fn evict_fd(&self, rel: &str) {
        let key = rel.trim_start_matches('/');
        let mut cache = self.fd_cache.lock();
        cache.lru.pop(key);
        cache.evict_gen = cache.evict_gen.wrapping_add(1);
    }

    fn open_cached_ro(&self, rel: &str) -> Result<Arc<File>, RemoteError> {
        let key = rel.trim_start_matches('/');
        let seen_gen = {
            let mut cache = self.fd_cache.lock();
            if let Some(f) = cache.lru.get(key) {
                return Ok(f.clone());
            }
            cache.evict_gen
        };
        let full = self.resolve_path(key)?;
        let file = match File::open(&full) {
            Ok(f) => Arc::new(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(RemoteError::NotFound(rel.to_string()));
            }
            Err(e) => {
                return Err(RemoteError::Backend(format!(
                    "open remote file {} failed: {e}",
                    full.display()
                )));
            }
        };
        // Cache immutable `.bpack` objects only if no concurrent `evict_fd` ran while opening
        // (skip mutable metadata files so overwrites stay fresh).
        if key.starts_with("packs/") && key.ends_with(".bpack") {
            let mut cache = self.fd_cache.lock();
            if cache.evict_gen == seen_gen {
                cache.lru.put(key.to_string(), file.clone());
            }
        }
        Ok(file)
    }

    fn put_sync(&self, rel: &str, data: &[u8]) -> Result<(), RemoteError> {
        let full = self.resolve_path(rel)?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                RemoteError::Backend(format!("create_dir_all {} failed: {e}", parent.display()))
            })?;
        }
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp = full.with_extension(format!("tmp.{}.{seq}", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| RemoteError::Backend(format!("create temp remote file failed: {e}")))?;
        if let Err(e) = f.write_all(data) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(RemoteError::Backend(format!(
                "write temp remote file failed: {e}"
            )));
        }
        drop(f);
        self.evict_fd(rel);
        fs::rename(&tmp, &full).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            RemoteError::Backend(format!("rename remote file {} failed: {e}", full.display()))
        })?;
        self.evict_fd(rel);
        Ok(())
    }

    fn put_if_not_exists_sync(&self, rel: &str, data: &[u8]) -> Result<bool, RemoteError> {
        let full = self.resolve_path(rel)?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                RemoteError::Backend(format!("create_dir_all {} failed: {e}", parent.display()))
            })?;
        }
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp = full.with_extension(format!("excl.{}.{seq}", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| RemoteError::Backend(format!("create temp excl file failed: {e}")))?;
        if let Err(e) = f.write_all(data) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(RemoteError::Backend(format!(
                "write temp excl file failed: {e}"
            )));
        }
        drop(f);
        match fs::hard_link(&tmp, &full) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Ok(false)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(RemoteError::Backend(format!(
                    "atomic create remote file {} failed: {e}",
                    full.display()
                )))
            }
        }
    }

    fn get_range_sync(&self, rel: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
        if range.start >= range.end {
            return Ok(Vec::new());
        }
        let file = self.open_cached_ro(rel)?;
        let len = (range.end - range.start) as usize;
        let mut buf = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            match file.read_at(&mut buf[filled..], range.start + filled as u64) {
                Ok(0) => {
                    buf.truncate(filled);
                    break;
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(RemoteError::Backend(format!(
                        "pread remote '{rel}' failed: {e}"
                    )));
                }
            }
        }
        Ok(buf)
    }

    fn get_sync(&self, rel: &str) -> Result<Vec<u8>, RemoteError> {
        let full = self.resolve_path(rel)?;
        match fs::read(&full) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(RemoteError::NotFound(rel.to_string()))
            }
            Err(e) => Err(RemoteError::Backend(format!(
                "read remote file {} failed: {e}",
                full.display()
            ))),
        }
    }

    fn list_sync(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        let trimmed = prefix.trim_matches('/');
        let dir = if trimmed.is_empty() {
            self.root.clone()
        } else {
            self.resolve_path(trimmed)?
        };
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(RemoteError::Backend(format!(
                    "read_dir {} failed: {e}",
                    dir.display()
                )));
            }
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            // Skip our own in-flight atomic temp files.
            if name.contains(".tmp.") || name.contains(".excl.") {
                continue;
            }
            if trimmed.is_empty() {
                out.push(name);
            } else {
                out.push(format!("{trimmed}/{name}"));
            }
        }
        Ok(out)
    }

    fn delete_sync(&self, rel: &str) -> Result<(), RemoteError> {
        self.evict_fd(rel);
        let full = self.resolve_path(rel)?;
        let res = match fs::remove_file(&full) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(RemoteError::Backend(format!(
                "delete remote file {} failed: {e}",
                full.display()
            ))),
        };
        self.evict_fd(rel);
        res
    }
}

#[derive(Clone)]
enum RemoteBackend {
    OpenDal(Operator),
    Gdrive(Arc<DirectGdriveClient>),
    LocalFs(Arc<DirectFsBackend>),
}

/// [`RemoteStore`] implementation backed by Apache OpenDAL (`s3`, `b2`, `memory`), direct
/// POSIX `pread` (`file://`), and our high-throughput direct Google Drive API v3 client (`gdrive`).
#[derive(Clone)]
pub struct OpenDalRemoteStore {
    backend: RemoteBackend,
    profile: BackendProfile,
    if_not_exists_latched_off: Arc<AtomicBool>,
    metrics: Arc<VolumeMetrics>,
}

impl fmt::Debug for OpenDalRemoteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match &self.backend {
            RemoteBackend::OpenDal(op) => op.info().scheme(),
            RemoteBackend::Gdrive(_) => "gdrive",
            RemoteBackend::LocalFs(_) => "fs",
        };
        f.debug_struct("OpenDalRemoteStore")
            .field("scheme", &scheme)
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

fn is_conditional_conflict(err: &opendal::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists | ErrorKind::Conflict
    ) || {
        let msg = err.to_string();
        msg.contains("status: 409") || msg.contains("ConditionalRequestConflict")
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn parse_s3_uri(
    uri: &str,
    default_profile: BackendProfile,
    is_b2: bool,
    endpoint_override: Option<&str>,
    region_override: Option<&str>,
) -> Result<S3StoreConfig, RemoteError> {
    parse_s3_uri_with_env_fallbacks(
        uri,
        default_profile,
        is_b2,
        endpoint_override,
        region_override,
        None,
        None,
    )
}

fn parse_s3_uri_with_env_fallbacks(
    uri: &str,
    default_profile: BackendProfile,
    is_b2: bool,
    endpoint_override: Option<&str>,
    region_override: Option<&str>,
    env_endpoint_fallback: Option<&str>,
    env_region_fallback: Option<&str>,
) -> Result<S3StoreConfig, RemoteError> {
    let parsed = Url::parse(uri)
        .map_err(|e| RemoteError::Unsupported(format!("invalid S3/B2 URI '{uri}': {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RemoteError::Unsupported(
            "remote URI must not embed credentials (user:pass@); supply credentials via KeyStore or environment variables"
                .into(),
        ));
    }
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

    let explicit_region = region_override
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(query_region)
        .or_else(|| {
            env_region_fallback
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| env_non_empty("AWS_REGION"))
        .or_else(|| env_non_empty("AWS_DEFAULT_REGION"));

    let mut endpoint = endpoint_override
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(query_endpoint)
        .or_else(|| {
            env_endpoint_fallback
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| env_non_empty("AWS_ENDPOINT_URL"));

    let region = if is_b2 {
        if endpoint.is_none() {
            let Some(ref reg) = explicit_region else {
                return Err(RemoteError::Unsupported(
                    "b2:// URI requires --s3-region / ?region=<b2-region> or an explicit --s3-endpoint / ?endpoint=<url>"
                        .into(),
                ));
            };
            endpoint = Some(format!("https://s3.{reg}.backblazeb2.com"));
        }
        explicit_region.or_else(|| Some("us-west-004".to_string()))
    } else {
        explicit_region.or_else(|| Some("us-east-1".to_string()))
    };

    let mut cfg = S3StoreConfig::new(bucket, root);
    cfg.endpoint = endpoint;
    cfg.region = region;
    cfg.access_key_id = env_non_empty("AWS_ACCESS_KEY_ID");
    cfg.secret_access_key = env_non_empty("AWS_SECRET_ACCESS_KEY");
    cfg.session_token = env_non_empty("AWS_SESSION_TOKEN");
    cfg.profile = default_profile;
    Ok(cfg)
}

/// Parse `gdrive://<root_path>[?account=<name>]` while preserving exact path case
/// (unlike `url::Url::parse`, which lowercases the authority/host segment) and rejecting userinfo.
fn parse_gdrive_uri(uri: &str) -> Result<(String, Option<String>), RemoteError> {
    let rest = uri
        .strip_prefix("gdrive://")
        .ok_or_else(|| RemoteError::Unsupported(format!("invalid gdrive:// URI '{uri}'")))?;
    let (raw_path, raw_query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let first_segment = raw_path.split('/').next().unwrap_or("");
    if first_segment.contains('@') {
        return Err(RemoteError::Unsupported(
            "gdrive:// URI must not embed userinfo (user:pass@); credentials belong in KeyStore"
                .into(),
        ));
    }

    let trimmed = raw_path.trim_matches('/');
    let root = if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    };

    let mut account = None;
    if let Some(query) = raw_query {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k == "account" && !v.is_empty() {
                account = Some(v.into_owned());
            }
        }
    }
    Ok((root, account))
}

impl OpenDalRemoteStore {
    /// Construct a `file://` remote rooted at `root` (creating `root` if missing), backed by
    /// direct POSIX `pread` + read-only Pack FD caching for minimal local Range-GET latency.
    pub fn from_fs(root: &Path) -> Result<Self, RemoteError> {
        ensure_opendal_defaults();
        let backend = Arc::new(DirectFsBackend::new(root)?);
        Ok(Self {
            backend: RemoteBackend::LocalFs(backend),
            profile: BackendProfile {
                if_not_exists: true,
                ..BackendProfile::LOCAL_OR_MEMORY
            },
            if_not_exists_latched_off: Arc::new(AtomicBool::new(false)),
            metrics: Arc::new(VolumeMetrics::new()),
        })
    }

    /// Construct an in-memory remote store (useful for fast deterministic tests).
    pub fn in_memory() -> Result<Self, RemoteError> {
        ensure_opendal_defaults();
        let builder = services::Memory::default();
        let op = Operator::new(builder)?;
        let supports_if_not_exists = op.info().capability().write_with_if_not_exists();
        Ok(Self {
            backend: RemoteBackend::OpenDal(op),
            profile: BackendProfile {
                if_not_exists: supports_if_not_exists,
                ..BackendProfile::LOCAL_OR_MEMORY
            },
            if_not_exists_latched_off: Arc::new(AtomicBool::new(false)),
            metrics: Arc::new(VolumeMetrics::new()),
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

        let transport = match cfg.custom_transport.clone() {
            Some(t) => t,
            None => build_fast_http_transporter(cfg.tls_policy)
                .map_err(|e| RemoteError::Backend(e.to_string()))?,
        };
        let op = Operator::new(builder)?
            .with_context(OperationContext::new().with_http_transport(transport));

        let supports_if_not_exists =
            cfg.profile.if_not_exists && op.info().capability().write_with_if_not_exists();
        Ok(Self {
            backend: RemoteBackend::OpenDal(op),
            profile: BackendProfile {
                if_not_exists: supports_if_not_exists,
                ..cfg.profile
            },
            if_not_exists_latched_off: Arc::new(AtomicBool::new(false)),
            metrics: Arc::new(VolumeMetrics::new()),
        })
    }

    /// Construct a high-throughput Google Drive remote store backed by [`DirectGdriveClient`]
    /// wrapped with [`PriorityHttpTransport`] enforcing the two-lane adaptive rate controller.
    pub fn from_gdrive_config(cfg: GdriveStoreConfig) -> Result<Self, RemoteError> {
        ensure_opendal_defaults();
        let _ = GDRIVE_SCOPE;
        let metrics = Arc::new(VolumeMetrics::new());
        let base_transport = match cfg.custom_transport {
            Some(t) => t,
            None => build_fast_http_transporter(cfg.tls_policy)
                .map_err(|e| RemoteError::Backend(e.to_string()))?,
        };
        let priority_transport = HttpTransporter::new(PriorityHttpTransport::with_metrics(
            base_transport,
            cfg.limiter,
            metrics.clone(),
        ));
        let client = Arc::new(DirectGdriveClient::new(
            &cfg.root,
            cfg.credentials,
            priority_transport,
            cfg.limiter,
            metrics.clone(),
            cfg.local_db_path,
            cfg.path_cache_capacity,
        ));

        Ok(Self {
            backend: RemoteBackend::Gdrive(client),
            profile: BackendProfile::GDRIVE,
            if_not_exists_latched_off: Arc::new(AtomicBool::new(true)),
            metrics,
        })
    }

    /// Construct an [`OpenDalRemoteStore`] from a remote URI (`file://`, `memory://`, `s3://`,
    /// `b2://`, or `gdrive://`).
    ///
    /// For `gdrive://`, use [`Self::from_uri_with_keystore`] or [`Self::from_config`] so OAuth
    /// credentials can be loaded from [`KeyStore`].
    pub fn from_uri(uri: &str) -> Result<Self, RemoteError> {
        Self::from_uri_with_keystore(uri, None, None, None, None, None)
    }

    /// Resolve the canonical `KeyStore` account key (`gdrive:<name>`) for a `gdrive://` Volume.
    ///
    /// Precedence matches [`Self::from_uri_with_keystore`]: explicit `config_account` > URI
    /// `?account=` > `volume_name` > `"default"`.
    pub fn resolve_gdrive_keystore_account(
        uri: &str,
        config_account: Option<&str>,
        volume_name: Option<&str>,
    ) -> String {
        let query_account = parse_gdrive_uri(uri).ok().and_then(|(_, acct)| acct);
        let raw_account = config_account
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(query_account)
            .or_else(|| volume_name.filter(|s| !s.is_empty()).map(str::to_string))
            .unwrap_or_else(|| "default".to_string());
        if raw_account.starts_with("gdrive:") {
            raw_account
        } else {
            gdrive_keystore_account(&raw_account)
        }
    }

    /// Construct an [`OpenDalRemoteStore`] from a [`VolumeConfig`] and optional [`KeyStore`].
    pub fn from_config(
        vol_cfg: &VolumeConfig,
        volume_name: &str,
        keystore: Option<&dyn KeyStore>,
    ) -> Result<Self, RemoteError> {
        let tls_policy = TlsPolicy::resolve(None, vol_cfg.tls_policy, None)
            .map_err(|e| RemoteError::Permanent(e.to_string()))?;
        Self::from_config_with_tls_policy(vol_cfg, volume_name, keystore, tls_policy)
    }

    /// Construct an [`OpenDalRemoteStore`] from a [`VolumeConfig`], optional [`KeyStore`], and an
    /// already-resolved [`TlsPolicy`].
    ///
    /// Only attaches `local.db` persistence when `<data_dir>/local.db` already exists as a file.
    /// Read-only / non-`VolumeLock` callers (such as `bottomless verify`) MUST use
    /// [`Self::from_config_read_only_with_tls_policy`] so they never open `local.db` writable.
    pub fn from_config_with_tls_policy(
        vol_cfg: &VolumeConfig,
        volume_name: &str,
        keystore: Option<&dyn KeyStore>,
        tls_policy: TlsPolicy,
    ) -> Result<Self, RemoteError> {
        let local_db = vol_cfg.data_dir.join("local.db");
        let local_db_path = local_db.is_file().then_some(local_db);
        Self::from_uri_with_keystore_tls_and_local_db(
            &vol_cfg.remote_uri,
            keystore,
            vol_cfg.s3_endpoint.as_deref(),
            vol_cfg.s3_region.as_deref(),
            vol_cfg.gdrive_account.as_deref(),
            Some(volume_name),
            tls_policy,
            local_db_path,
        )
    }

    /// Construct a read-only [`OpenDalRemoteStore`] from a [`VolumeConfig`], optional
    /// [`KeyStore`], and resolved [`TlsPolicy`] without opening `local.db` writable (safe for
    /// non-`VolumeLock` audit commands such as `bottomless verify`).
    pub fn from_config_read_only_with_tls_policy(
        vol_cfg: &VolumeConfig,
        volume_name: &str,
        keystore: Option<&dyn KeyStore>,
        tls_policy: TlsPolicy,
    ) -> Result<Self, RemoteError> {
        Self::from_uri_with_keystore_tls_and_local_db(
            &vol_cfg.remote_uri,
            keystore,
            vol_cfg.s3_endpoint.as_deref(),
            vol_cfg.s3_region.as_deref(),
            vol_cfg.gdrive_account.as_deref(),
            Some(volume_name),
            tls_policy,
            None,
        )
    }

    /// Resolve an [`S3StoreConfig`] from a [`VolumeConfig`] with optional bootstrapped shell
    /// credentials and `AWS_*` env fallbacks, preserving strict precedence:
    /// `vol_cfg` > URI `?region=`/`?endpoint=` > bootstrapped shell env > process env.
    pub fn resolve_s3_config_with_fallbacks(
        vol_cfg: &VolumeConfig,
        s3_access_key_id: Option<&str>,
        s3_secret_access_key: Option<&str>,
        s3_session_token: Option<&str>,
        env_region_fallback: Option<&str>,
        env_endpoint_fallback: Option<&str>,
    ) -> Result<S3StoreConfig, RemoteError> {
        let uri = &vol_cfg.remote_uri;
        let is_b2 = uri.starts_with("b2://");
        let profile = if is_b2 {
            BackendProfile::B2
        } else {
            BackendProfile::S3
        };
        let mut cfg = parse_s3_uri_with_env_fallbacks(
            uri,
            profile,
            is_b2,
            vol_cfg.s3_endpoint.as_deref(),
            vol_cfg.s3_region.as_deref(),
            env_endpoint_fallback,
            env_region_fallback,
        )?;
        if let Some(ak) = s3_access_key_id.filter(|s| !s.is_empty()) {
            cfg.access_key_id = Some(ak.to_owned());
            cfg.disable_config_load = true;
        }
        if let Some(sk) = s3_secret_access_key.filter(|s| !s.is_empty()) {
            cfg.secret_access_key = Some(sk.to_owned());
            cfg.disable_config_load = true;
        }
        if let Some(st) = s3_session_token.filter(|s| !s.is_empty()) {
            cfg.session_token = Some(st.to_owned());
        }
        cfg.tls_policy = TlsPolicy::resolve(None, vol_cfg.tls_policy, None)
            .map_err(|e| RemoteError::Permanent(e.to_string()))?;
        Ok(cfg)
    }

    /// Construct an [`OpenDalRemoteStore`] from a [`VolumeConfig`] with optional bootstrapped S3/B2
    /// credentials and shell env fallbacks (`vol_cfg` > URI `?region=`/`?endpoint=` > bootstrapped
    /// shell env) plus optional local `file://` directory override (used by the sandboxed FSKit
    /// `.appex` after bootstrap secret handoff).
    #[allow(clippy::too_many_arguments)]
    pub fn from_config_with_s3_overrides(
        vol_cfg: &VolumeConfig,
        volume_name: &str,
        keystore: Option<&dyn KeyStore>,
        s3_access_key_id: Option<&str>,
        s3_secret_access_key: Option<&str>,
        s3_session_token: Option<&str>,
        s3_region_env_fallback: Option<&str>,
        s3_endpoint_env_fallback: Option<&str>,
        file_remote_override: Option<&Path>,
    ) -> Result<Self, RemoteError> {
        if let Some(dir) = file_remote_override {
            return Self::from_fs(dir);
        }
        let uri = &vol_cfg.remote_uri;
        if uri.starts_with("s3://") || uri.starts_with("b2://") {
            let cfg = Self::resolve_s3_config_with_fallbacks(
                vol_cfg,
                s3_access_key_id,
                s3_secret_access_key,
                s3_session_token,
                s3_region_env_fallback,
                s3_endpoint_env_fallback,
            )?;
            return Self::from_s3_config(cfg);
        }

        let tls_policy = TlsPolicy::resolve(None, vol_cfg.tls_policy, None)
            .map_err(|e| RemoteError::Permanent(e.to_string()))?;
        let local_db = vol_cfg.data_dir.join("local.db");
        let local_db_path = local_db.is_file().then_some(local_db);
        Self::from_uri_with_keystore_tls_and_local_db(
            uri,
            keystore,
            vol_cfg.s3_endpoint.as_deref(),
            vol_cfg.s3_region.as_deref(),
            vol_cfg.gdrive_account.as_deref(),
            Some(volume_name),
            tls_policy,
            local_db_path,
        )
    }

    /// Construct an [`OpenDalRemoteStore`] from a URI plus optional S3 overrides and [`KeyStore`]
    /// for Google Drive OAuth credentials, resolving [`TlsPolicy`] from `BOTTOMLESS_TLS_POLICY`
    /// (defaulting to [`TlsPolicy::PreferPq`]).
    ///
    /// Account precedence for `gdrive://`: explicit `gdrive_account_override` > URI `?account=` >
    /// `gdrive_volume_fallback` > `"default"`.
    pub fn from_uri_with_keystore(
        uri: &str,
        keystore: Option<&dyn KeyStore>,
        s3_endpoint_override: Option<&str>,
        s3_region_override: Option<&str>,
        gdrive_account_override: Option<&str>,
        gdrive_volume_fallback: Option<&str>,
    ) -> Result<Self, RemoteError> {
        let tls_policy = TlsPolicy::resolve(None, None, None)
            .map_err(|e| RemoteError::Permanent(e.to_string()))?;
        Self::from_uri_with_keystore_and_tls(
            uri,
            keystore,
            s3_endpoint_override,
            s3_region_override,
            gdrive_account_override,
            gdrive_volume_fallback,
            tls_policy,
        )
    }

    /// Construct an [`OpenDalRemoteStore`] from a URI plus optional S3 overrides, [`KeyStore`],
    /// and explicit [`TlsPolicy`].
    pub fn from_uri_with_keystore_and_tls(
        uri: &str,
        keystore: Option<&dyn KeyStore>,
        s3_endpoint_override: Option<&str>,
        s3_region_override: Option<&str>,
        gdrive_account_override: Option<&str>,
        gdrive_volume_fallback: Option<&str>,
        tls_policy: TlsPolicy,
    ) -> Result<Self, RemoteError> {
        Self::from_uri_with_keystore_tls_and_local_db(
            uri,
            keystore,
            s3_endpoint_override,
            s3_region_override,
            gdrive_account_override,
            gdrive_volume_fallback,
            tls_policy,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_uri_with_keystore_tls_and_local_db(
        uri: &str,
        keystore: Option<&dyn KeyStore>,
        s3_endpoint_override: Option<&str>,
        s3_region_override: Option<&str>,
        gdrive_account_override: Option<&str>,
        gdrive_volume_fallback: Option<&str>,
        tls_policy: TlsPolicy,
        local_db_path: Option<PathBuf>,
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
            let mut cfg = parse_s3_uri(
                uri,
                BackendProfile::S3,
                false,
                s3_endpoint_override,
                s3_region_override,
            )?;
            cfg.tls_policy = tls_policy;
            return Self::from_s3_config(cfg);
        }
        if uri.starts_with("b2://") {
            let mut cfg = parse_s3_uri(
                uri,
                BackendProfile::B2,
                true,
                s3_endpoint_override,
                s3_region_override,
            )?;
            cfg.tls_policy = tls_policy;
            return Self::from_s3_config(cfg);
        }
        if uri.starts_with("gdrive://") {
            let (root, _query_account) = parse_gdrive_uri(uri)?;
            let ks = keystore.ok_or_else(|| {
                RemoteError::PermissionDenied(
                    "gdrive:// requires a KeyStore with OAuth credentials; run `bottomless auth gdrive` first"
                        .into(),
                )
            })?;
            let account = Self::resolve_gdrive_keystore_account(
                uri,
                gdrive_account_override,
                gdrive_volume_fallback,
            );

            let credentials = load_gdrive_credentials(ks, &account).map_err(|e| {
                RemoteError::PermissionDenied(format!(
                    "failed to load Google Drive credentials for '{account}' from KeyStore (run `bottomless auth gdrive`): {e}"
                ))
            })?;
            return Self::from_gdrive_config(GdriveStoreConfig {
                root,
                credentials,
                limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
                tls_policy,
                custom_transport: None,
                local_db_path,
                path_cache_capacity: None,
            });
        }
        Err(RemoteError::Unsupported(format!(
            "unsupported remote URI '{uri}' (expected s3://, b2://, gdrive://, file://, or memory://)"
        )))
    }

    /// Shared lock-free [`VolumeMetrics`] handle for this remote store.
    pub fn metrics(&self) -> Arc<VolumeMetrics> {
        self.metrics.clone()
    }

    /// Returns `true` if `if_not_exists` has been permanently latched off due to an HTTP `501` response.
    pub fn is_if_not_exists_latched_off(&self) -> bool {
        self.if_not_exists_latched_off.load(Ordering::Acquire)
    }

    /// Configured root path of the underlying backend (useful for tests/diagnostics).
    pub fn root(&self) -> String {
        match &self.backend {
            RemoteBackend::OpenDal(op) => op.info().root(),
            RemoteBackend::Gdrive(gd) => gd.root().to_string(),
            RemoteBackend::LocalFs(fs) => fs.root_display.clone(),
        }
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

    async fn prime_auth(&self) -> Result<(), RemoteError> {
        match &self.backend {
            RemoteBackend::Gdrive(gd) => gd.prime_auth().await,
            RemoteBackend::OpenDal(_) | RemoteBackend::LocalFs(_) => Ok(()),
        }
    }

    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        match &self.backend {
            RemoteBackend::OpenDal(op) => {
                let normalized = if path.ends_with('/') {
                    path.to_string()
                } else {
                    format!("{path}/")
                };
                with_default_remote_lane(RemoteLane::Background, op.create_dir(&normalized))
                    .await?;
                Ok(())
            }
            RemoteBackend::Gdrive(gd) => gd.create_dir(path).await,
            RemoteBackend::LocalFs(fs) => {
                let fs = fs.clone();
                let p = path.to_string();
                tokio::task::spawn_blocking(move || {
                    let full = fs.resolve_path(&p)?;
                    fs::create_dir_all(&full).map_err(|e| {
                        RemoteError::Backend(format!(
                            "create_dir_all {} failed: {e}",
                            full.display()
                        ))
                    })
                })
                .await
                .map_err(|e| RemoteError::Backend(format!("fs create_dir join failed: {e}")))?
            }
        }
    }

    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
        self.put_bytes(path, Bytes::from(data)).await
    }

    async fn put_bytes(&self, path: &str, data: Bytes) -> Result<(), RemoteError> {
        let span = tracing::debug_span!("remote.put", path = %path, bytes = data.len());
        async {
            let start = Instant::now();
            let res = match &self.backend {
                RemoteBackend::OpenDal(op) => with_default_remote_lane(
                    RemoteLane::Background,
                    op.write(path, Buffer::from(data)),
                )
                .await
                .map(|_| ())
                .map_err(RemoteError::from),
                RemoteBackend::Gdrive(gd) => gd.put_bytes(path, data).await,
                RemoteBackend::LocalFs(fs) => {
                    let fs = fs.clone();
                    let p = path.to_string();
                    tokio::task::spawn_blocking(move || fs.put_sync(&p, &data))
                        .await
                        .map_err(|e| RemoteError::Backend(format!("fs put join failed: {e}")))?
                }
            };
            self.metrics.record_remote_put(start.elapsed());
            res
        }
        .instrument(span)
        .await
    }

    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
        let span =
            tracing::debug_span!("remote.put_if_not_exists", path = %path, bytes = data.len());
        async {
            if !self.profile().if_not_exists {
                return Err(RemoteError::Unsupported(
                    "backend does not support conditional if_not_exists writes".into(),
                ));
            }
            let start = Instant::now();
            let res = match &self.backend {
                RemoteBackend::Gdrive(_) => Err(RemoteError::Unsupported(
                    "backend does not support conditional if_not_exists writes".into(),
                )),
                RemoteBackend::LocalFs(fs) => {
                    let fs = fs.clone();
                    let p = path.to_string();
                    tokio::task::spawn_blocking(move || fs.put_if_not_exists_sync(&p, &data))
                        .await
                        .map_err(|e| {
                            RemoteError::Backend(format!("fs put_if_not_exists join failed: {e}"))
                        })?
                }
                RemoteBackend::OpenDal(op) => {
                    match with_default_remote_lane(RemoteLane::Background, async {
                        op.write_with(path, data).if_not_exists(true).await
                    })
                    .await
                    {
                        Ok(_) => Ok(true),
                        Err(e) if is_conditional_conflict(&e) => Ok(false),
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
            };
            self.metrics.record_remote_put(start.elapsed());
            res
        }
        .instrument(span)
        .await
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        let span = tracing::debug_span!("remote.get", path = %path);
        async {
            let start = Instant::now();
            let res = match &self.backend {
                RemoteBackend::OpenDal(op) => {
                    with_default_remote_lane(RemoteLane::Foreground, op.read(path))
                        .await
                        .map(|buf| buf.to_vec())
                        .map_err(RemoteError::from)
                }
                RemoteBackend::Gdrive(gd) => gd.get(path).await,
                RemoteBackend::LocalFs(fs) => {
                    let fs = fs.clone();
                    let p = path.to_string();
                    tokio::task::spawn_blocking(move || fs.get_sync(&p))
                        .await
                        .map_err(|e| RemoteError::Backend(format!("fs get join failed: {e}")))?
                }
            };
            self.metrics.record_remote_get(start.elapsed());
            res
        }
        .instrument(span)
        .await
    }

    async fn get_by_id(&self, path: &str, object_id: Option<&str>) -> Result<Vec<u8>, RemoteError> {
        if let (RemoteBackend::Gdrive(gd), Some(file_id)) = (&self.backend, object_id) {
            let span = tracing::debug_span!("remote.get_by_id", path = %path, file_id = %file_id);
            return async {
                let start = Instant::now();
                let res = gd.download_media_by_id(file_id, None).await;
                self.metrics.record_remote_get(start.elapsed());
                res
            }
            .instrument(span)
            .await;
        }
        self.get(path).await
    }

    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
        let span = tracing::debug_span!(
            "remote.get_range",
            path = %path,
            start = range.start,
            end = range.end
        );
        async {
            let start = Instant::now();
            let res = match &self.backend {
                RemoteBackend::OpenDal(op) => {
                    with_default_remote_lane(RemoteLane::Foreground, async {
                        op.read_with(path).range(range).await
                    })
                    .await
                    .map(|buf| buf.to_vec())
                    .map_err(RemoteError::from)
                }
                RemoteBackend::Gdrive(gd) => gd.get_range(path, range).await,
                RemoteBackend::LocalFs(fs) => {
                    let fs = fs.clone();
                    let p = path.to_string();
                    tokio::task::spawn_blocking(move || fs.get_range_sync(&p, range))
                        .await
                        .map_err(|e| {
                            RemoteError::Backend(format!("fs get_range join failed: {e}"))
                        })?
                }
            };
            self.metrics.record_remote_range_get(start.elapsed());
            res
        }
        .instrument(span)
        .await
    }

    async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
        match &self.backend {
            RemoteBackend::OpenDal(op) => {
                Ok(with_default_remote_lane(RemoteLane::Foreground, op.exists(path)).await?)
            }
            RemoteBackend::Gdrive(gd) => gd.exists(path).await,
            RemoteBackend::LocalFs(fs) => {
                let fs = fs.clone();
                let p = path.to_string();
                tokio::task::spawn_blocking(move || Ok(fs.resolve_path(&p)?.exists()))
                    .await
                    .map_err(|e| RemoteError::Backend(format!("fs exists join failed: {e}")))?
            }
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        let span = tracing::debug_span!("remote.list", prefix = %prefix);
        async {
            self.metrics.record_remote_list();
            match &self.backend {
                RemoteBackend::OpenDal(op) => {
                    let entries =
                        with_default_remote_lane(RemoteLane::Foreground, op.list(prefix)).await?;
                    Ok(entries
                        .into_iter()
                        .filter(|e| e.metadata().is_file())
                        .map(|e| e.path().to_string())
                        .collect())
                }
                RemoteBackend::Gdrive(gd) => gd.list(prefix).await,
                RemoteBackend::LocalFs(fs) => {
                    let fs = fs.clone();
                    let p = prefix.to_string();
                    tokio::task::spawn_blocking(move || fs.list_sync(&p))
                        .await
                        .map_err(|e| RemoteError::Backend(format!("fs list join failed: {e}")))?
                }
            }
        }
        .instrument(span)
        .await
    }

    async fn list_with_ids(&self, prefix: &str) -> Result<Vec<ListedObject>, RemoteError> {
        if let RemoteBackend::Gdrive(gd) = &self.backend {
            let span = tracing::debug_span!("remote.list_with_ids", prefix = %prefix);
            return async {
                self.metrics.record_remote_list();
                gd.list_with_ids(prefix).await
            }
            .instrument(span)
            .await;
        }
        let paths = self.list(prefix).await?;
        Ok(paths
            .into_iter()
            .map(|path| ListedObject {
                path,
                object_id: None,
            })
            .collect())
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        let span = tracing::debug_span!("remote.delete", path = %path);
        async {
            self.metrics.record_remote_delete();
            match &self.backend {
                RemoteBackend::OpenDal(op) => {
                    with_default_remote_lane(RemoteLane::Background, op.delete(path)).await?;
                    Ok(())
                }
                RemoteBackend::Gdrive(gd) => gd.delete(path).await,
                RemoteBackend::LocalFs(fs) => {
                    let fs = fs.clone();
                    let p = path.to_string();
                    tokio::task::spawn_blocking(move || fs.delete_sync(&p))
                        .await
                        .map_err(|e| RemoteError::Backend(format!("fs delete join failed: {e}")))?
                }
            }
        }
        .instrument(span)
        .await
    }

    fn metrics(&self) -> Option<Arc<VolumeMetrics>> {
        Some(self.metrics.clone())
    }
}

/// Optional tamper callback invoked on `get_range` responses in [`FaultInjectingRemoteStore`].
pub type RangeTamperHook = Arc<dyn Fn(&str, Range<u64>, &mut Vec<u8>) + Send + Sync>;

/// Optional fault-injection callback invoked before `get_range` in [`FaultInjectingRemoteStore`].
pub type RangeFaultHook = Arc<dyn Fn(&str, Range<u64>) -> Option<RemoteError> + Send + Sync>;

/// Optional async callback invoked before `get_range` in [`FaultInjectingRemoteStore`]
/// (e.g., for deterministic background release gates in concurrency tests).
pub type RangeAsyncHook = Arc<
    dyn Fn(&str, Range<u64>, RemoteLane) -> futures::future::BoxFuture<'static, ()> + Send + Sync,
>;

/// Recorded remote operation and its active [`RemoteLane`] captured by [`FaultInjectingRemoteStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRemoteOp {
    pub op: &'static str,
    pub path: String,
    pub lane: RemoteLane,
}

/// Shared log of `(path, lane)` entries recorded immediately after [`PriorityHttpTransport`]
/// token acquisition in [`FaultInjectingRemoteStore::set_get_range_priority_limiter`].
pub type PriorityDispatchLog = Arc<Mutex<Vec<(String, RemoteLane)>>>;

#[derive(Clone)]
struct DispatchRecordingTransport {
    dispatched: PriorityDispatchLog,
}

impl HttpTransport for DispatchRecordingTransport {
    async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let lane = current_remote_lane(req.method());
        let path = req.uri().path().trim_start_matches('/').to_string();
        self.dispatched.lock().push((path, lane));
        let body = HttpBody::new(
            futures::stream::iter(std::iter::once(Ok(Buffer::new()))),
            Some(0),
        );
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(body)
            .unwrap())
    }
}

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

/// Reusable [`RemoteStore`] wrapper that records call counts, active [`RemoteLane`]s, and PUT
/// payloads and supports programmable fault injection, deterministic async gates,
/// [`PriorityHttpTransport`] pacing, and Range-GET tampering for tests.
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
    record_ops: AtomicBool,
    recorded_ops: Mutex<Vec<RecordedRemoteOp>>,
    recorded_puts: Mutex<Vec<(String, Vec<u8>)>>,
    fail_puts_remaining: AtomicUsize,
    fail_after_puts_remaining: AtomicUsize,
    put_fault_queue: Mutex<VecDeque<RemoteError>>,
    range_tamper: Mutex<Option<RangeTamperHook>>,
    range_fault_hook: Mutex<Option<RangeFaultHook>>,
    range_fault_queue: Mutex<VecDeque<RemoteError>>,
    range_get_delay: Mutex<Option<Duration>>,
    range_async_hook: Mutex<Option<RangeAsyncHook>>,
    range_priority_limiter: Mutex<Option<Arc<PriorityHttpTransport>>>,
    active_bg_get_range: AtomicUsize,
    peak_bg_get_range: AtomicUsize,
}

impl fmt::Debug for FaultInjectingRemoteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
            record_ops: AtomicBool::new(false),
            recorded_ops: Mutex::new(Vec::new()),
            recorded_puts: Mutex::new(Vec::new()),
            fail_puts_remaining: AtomicUsize::new(0),
            fail_after_puts_remaining: AtomicUsize::new(0),
            put_fault_queue: Mutex::new(VecDeque::new()),
            range_tamper: Mutex::new(None),
            range_fault_hook: Mutex::new(None),
            range_fault_queue: Mutex::new(VecDeque::new()),
            range_get_delay: Mutex::new(None),
            range_async_hook: Mutex::new(None),
            range_priority_limiter: Mutex::new(None),
            active_bg_get_range: AtomicUsize::new(0),
            peak_bg_get_range: AtomicUsize::new(0),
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

    /// Enqueue a sequence of [`RemoteError`]s to return on subsequent `put` / `put_bytes` calls.
    pub fn queue_put_errors(&self, errors: impl IntoIterator<Item = RemoteError>) {
        self.put_fault_queue.lock().extend(errors);
    }

    /// Clear any queued `put` / `put_bytes` errors.
    pub fn clear_put_errors(&self) {
        self.put_fault_queue.lock().clear();
    }

    /// Install or clear a tamper hook invoked on every `get_range` response.
    pub fn set_range_get_tamper(&self, hook: Option<RangeTamperHook>) {
        *self.range_tamper.lock() = hook;
    }

    /// Install or clear a programmable fault hook invoked before `get_range`.
    pub fn set_get_range_fault(&self, hook: Option<RangeFaultHook>) {
        *self.range_fault_hook.lock() = hook;
    }

    /// Enqueue a sequence of [`RemoteError`]s to return on subsequent `get_range` calls.
    pub fn queue_get_range_errors(&self, errors: impl IntoIterator<Item = RemoteError>) {
        self.range_fault_queue.lock().extend(errors);
    }

    /// Clear any queued `get_range` errors.
    pub fn clear_get_range_errors(&self) {
        self.range_fault_queue.lock().clear();
    }

    /// Inject an optional artificial delay on `get_range` calls (useful for singleflight tests).
    pub fn set_get_range_delay(&self, delay: Option<Duration>) {
        *self.range_get_delay.lock() = delay;
    }

    /// Enable or disable recording `(op, path, lane)` on remote operations.
    pub fn enable_op_recording(&self, enabled: bool) {
        self.record_ops.store(enabled, Ordering::Release);
    }

    /// Return all recorded `(op, path, lane)` entries since the last clear.
    pub fn recorded_ops(&self) -> Vec<RecordedRemoteOp> {
        self.recorded_ops.lock().clone()
    }

    /// Clear recorded `(op, path, lane)` entries.
    pub fn clear_recorded_ops(&self) {
        self.recorded_ops.lock().clear();
    }

    /// Install or clear an async callback invoked before `get_range` executes.
    pub fn set_get_range_async_hook(&self, hook: Option<RangeAsyncHook>) {
        *self.range_async_hook.lock() = hook;
    }

    /// Pace `get_range` calls through a real [`PriorityHttpTransport`] configured with `config`,
    /// returning a shared dispatch log `(path, lane)` recorded immediately after token acquisition.
    pub fn set_get_range_priority_limiter(
        &self,
        config: Option<PriorityLimiterConfig>,
    ) -> Option<PriorityDispatchLog> {
        match config {
            Some(cfg) => {
                let dispatched = Arc::new(Mutex::new(Vec::new()));
                let transport = Arc::new(PriorityHttpTransport::new(
                    HttpTransporter::new(DispatchRecordingTransport {
                        dispatched: dispatched.clone(),
                    }),
                    cfg,
                ));
                *self.range_priority_limiter.lock() = Some(transport);
                Some(dispatched)
            }
            None => {
                *self.range_priority_limiter.lock() = None;
                None
            }
        }
    }

    /// Deterministically wait until at least `min_waiters` background requests are queued inside
    /// the active [`PriorityHttpTransport`] attached via [`Self::set_get_range_priority_limiter`].
    pub async fn wait_for_bg_limiter_waiters(&self, min_waiters: usize) {
        let Some(limiter) = self.range_priority_limiter.lock().clone() else {
            return;
        };
        loop {
            let notified = limiter.scheduler.bg_enqueued.notified();
            if limiter.scheduler.bg_waiter_count() >= min_waiters {
                return;
            }
            notified.await;
        }
    }

    /// Current number of active `RemoteLane::Background` `get_range` calls in flight.
    pub fn active_bg_get_range(&self) -> usize {
        self.active_bg_get_range.load(Ordering::SeqCst)
    }

    /// Peak concurrent `RemoteLane::Background` `get_range` calls observed since last reset.
    pub fn peak_bg_get_range(&self) -> usize {
        self.peak_bg_get_range.load(Ordering::SeqCst)
    }

    fn maybe_record_op(&self, op: &'static str, path: &str, method: &Method) {
        if self.record_ops.load(Ordering::Acquire) {
            self.recorded_ops.lock().push(RecordedRemoteOp {
                op,
                path: path.to_string(),
                lane: current_remote_lane(method),
            });
        }
    }

    /// Reset all recorded operation counters to zero.
    pub fn reset_counts(&self) {
        self.create_dir_calls.store(0, Ordering::SeqCst);
        self.put_calls.store(0, Ordering::SeqCst);
        self.put_if_not_exists_calls.store(0, Ordering::SeqCst);
        self.get_calls.store(0, Ordering::SeqCst);
        self.get_range_calls.store(0, Ordering::SeqCst);
        self.exists_calls.store(0, Ordering::SeqCst);
        self.list_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
        self.peak_bg_get_range.store(0, Ordering::SeqCst);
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

    fn metrics(&self) -> Option<Arc<VolumeMetrics>> {
        self.inner.metrics()
    }

    async fn prime_auth(&self) -> Result<(), RemoteError> {
        self.inner.prime_auth().await
    }

    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        self.create_dir_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.create_dir(path).await
    }

    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
        self.put_bytes(path, Bytes::from(data)).await
    }

    async fn put_bytes(&self, path: &str, data: Bytes) -> Result<(), RemoteError> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.maybe_record_op("put", path, &Method::PUT);
        self.recorded_puts
            .lock()
            .push((path.to_string(), data.to_vec()));

        if let Some(err) = self.put_fault_queue.lock().pop_front() {
            return Err(err);
        }

        if Self::take_fault(&self.fail_puts_remaining) {
            return Err(RemoteError::Backend(format!(
                "injected pre-put failure for {path}"
            )));
        }

        self.inner.put_bytes(path, data).await?;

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
        self.maybe_record_op("get", path, &Method::GET);
        self.inner.get(path).await
    }

    async fn get_by_id(&self, path: &str, object_id: Option<&str>) -> Result<Vec<u8>, RemoteError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.maybe_record_op("get", path, &Method::GET);
        self.inner.get_by_id(path, object_id).await
    }

    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        let lane = current_remote_lane(&Method::GET);
        self.maybe_record_op("get_range", path, &Method::GET);

        struct ActiveBgGuard<'a>(&'a AtomicUsize);
        impl Drop for ActiveBgGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _bg_guard = if lane == RemoteLane::Background {
            let prev = self.active_bg_get_range.fetch_add(1, Ordering::SeqCst);
            self.peak_bg_get_range.fetch_max(prev + 1, Ordering::SeqCst);
            Some(ActiveBgGuard(&self.active_bg_get_range))
        } else {
            None
        };

        let async_hook = self.range_async_hook.lock().clone();
        if let Some(hook) = async_hook {
            hook(path, range.clone(), lane).await;
        }
        let limiter = self.range_priority_limiter.lock().clone();
        if let Some(transport) = limiter {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("https://fault-injecting.local/{path}"))
                .body(Buffer::new())
                .map_err(|e| RemoteError::Backend(format!("build pacing req failed: {e}")))?;
            transport.fetch(req).await.map_err(RemoteError::from)?;
        }
        let delay = *self.range_get_delay.lock();
        if let Some(d) = delay
            && !d.is_zero()
        {
            tokio::time::sleep(d).await;
        }
        if let Some(err) = self.range_fault_queue.lock().pop_front() {
            return Err(err);
        }
        let fault_hook = self.range_fault_hook.lock().clone();
        if let Some(hook) = fault_hook
            && let Some(err) = hook(path, range.clone())
        {
            return Err(err);
        }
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
        self.maybe_record_op("list", prefix, &Method::GET);
        self.inner.list(prefix).await
    }

    async fn list_with_ids(&self, prefix: &str) -> Result<Vec<ListedObject>, RemoteError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.maybe_record_op("list", prefix, &Method::GET);
        self.inner.list_with_ids(prefix).await
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.maybe_record_op("delete", path, &Method::DELETE);
        self.inner.delete(path).await
    }
}

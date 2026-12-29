use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use bottomless_core::circuit_breaker::BreakerState;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::gdrive_auth::GdriveCredentials;
use bottomless_core::hydrate::HydrateError;
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, GdriveErrorClass, GdriveStoreConfig,
    OpenDalRemoteStore, PriorityHttpTransport, PriorityLimiterConfig, QuotaCost, QuotaCostModel,
    RemoteError, RemoteLane, RemoteStore, classify_gdrive_error_body, classify_request_quota_cost,
    parse_retry_after_header, with_remote_lane,
};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::tls::TlsPolicy;
use bottomless_core::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use http::{Method, Request, Response, StatusCode};
use opendal::{Buffer, ErrorKind, HttpBody, HttpTransport, HttpTransporter};
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tempfile::tempdir;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Scripted in-process HttpTransport seam for PriorityHttpTransport / Drive tests
// ---------------------------------------------------------------------------

type RecordedRequest = (Method, String, http::HeaderMap, Instant);
type TransportResponder =
    Box<dyn FnMut(Request<Buffer>) -> opendal::Result<Response<HttpBody>> + Send + Sync>;

#[derive(Clone)]
struct ScriptedHttpTransport {
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    responder: Arc<Mutex<TransportResponder>>,
}

impl std::fmt::Debug for ScriptedHttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptedHttpTransport")
            .finish_non_exhaustive()
    }
}

impl ScriptedHttpTransport {
    fn new<F>(f: F) -> Self
    where
        F: FnMut(Request<Buffer>) -> opendal::Result<Response<HttpBody>> + Send + Sync + 'static,
    {
        Self {
            recorded: Arc::new(Mutex::new(Vec::new())),
            responder: Arc::new(Mutex::new(Box::new(f))),
        }
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.recorded.lock().clone()
    }

    fn clear_recorded(&self) {
        self.recorded.lock().clear();
    }
}

impl HttpTransport for ScriptedHttpTransport {
    async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        self.recorded.lock().push((
            req.method().clone(),
            req.uri().to_string(),
            req.headers().clone(),
            Instant::now(),
        ));
        let mut guard = self.responder.lock();
        (guard)(req)
    }
}

fn json_response(status: StatusCode, body: &str, retry_after: Option<&str>) -> Response<HttpBody> {
    let bytes = Bytes::from(body.to_owned());
    let len = bytes.len() as u64;
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json");
    if let Some(ra) = retry_after {
        builder = builder.header(RETRY_AFTER, ra);
    }
    let body = HttpBody::new(
        futures::stream::iter(std::iter::once(Ok(Buffer::from(bytes)))),
        Some(len),
    );
    builder.body(body).unwrap()
}

fn bytes_response(status: StatusCode, data: Vec<u8>) -> Response<HttpBody> {
    let len = data.len() as u64;
    let body = HttpBody::new(
        futures::stream::iter(std::iter::once(Ok(Buffer::from(Bytes::from(data))))),
        Some(len),
    );
    Response::builder().status(status).body(body).unwrap()
}

fn test_gdrive_credentials() -> GdriveCredentials {
    GdriveCredentials {
        client_id: "test-client-id".to_string(),
        client_secret: "test-client-secret".to_string(),
        refresh_token: "test-refresh-token".to_string(),
    }
}

// ---------------------------------------------------------------------------
// 1. Quota-unit weighting, pacing under ceiling, oversized batch, ADR-0002 identity header
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_quota_unit_weighting_pacing_oversized_batch_and_identity_encoding() {
    // Verify Google Drive quota-unit classification vs Uniform S3/B2 classification.
    let meta_get = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files/file123?fields=id,trashed")
        .body(Buffer::new())
        .unwrap();
    let list_req = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files?q=trashed%3Dfalse")
        .body(Buffer::new())
        .unwrap();
    let media_req = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files/file123?alt=media&supportsAllDrives=true")
        .body(Buffer::new())
        .unwrap();
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart")
        .body(Buffer::new())
        .unwrap();
    let delete_req = Request::builder()
        .method(Method::DELETE)
        .uri("https://www.googleapis.com/drive/v3/files/file123?supportsAllDrives=true")
        .body(Buffer::new())
        .unwrap();
    let batch_body = "--b\r\nContent-Type: application/http\r\n\r\nDELETE /drive/v3/files/1\r\n--b\r\nContent-Type: application/http\r\n\r\nDELETE /drive/v3/files/2\r\n--b\r\nContent-Type: application/http\r\n\r\nDELETE /drive/v3/files/3\r\n--b--";
    let batch_req = Request::builder()
        .method(Method::POST)
        .uri("https://www.googleapis.com/batch/drive/v3")
        .body(Buffer::from(Bytes::from_static(batch_body.as_bytes())))
        .unwrap();
    let tagged_batch = Request::builder()
        .method(Method::POST)
        .uri("https://www.googleapis.com/batch/drive/v3")
        .extension(QuotaCost::drive_batch(7))
        .body(Buffer::new())
        .unwrap();

    assert_eq!(
        classify_request_quota_cost(&meta_get, QuotaCostModel::GdriveQuotaUnits),
        5
    );
    assert_eq!(
        classify_request_quota_cost(&create_req, QuotaCostModel::GdriveQuotaUnits),
        50
    );
    assert_eq!(
        classify_request_quota_cost(&delete_req, QuotaCostModel::GdriveQuotaUnits),
        50
    );
    assert_eq!(
        classify_request_quota_cost(&list_req, QuotaCostModel::GdriveQuotaUnits),
        100
    );
    assert_eq!(
        classify_request_quota_cost(&media_req, QuotaCostModel::GdriveQuotaUnits),
        200
    );
    assert_eq!(
        classify_request_quota_cost(&batch_req, QuotaCostModel::GdriveQuotaUnits),
        150
    );
    assert_eq!(
        classify_request_quota_cost(&tagged_batch, QuotaCostModel::GdriveQuotaUnits),
        350
    );
    // Non-Drive S3/B2 uniform model charges 1 unit regardless of Drive path/query.
    assert_eq!(
        classify_request_quota_cost(&media_req, QuotaCostModel::Uniform),
        1
    );
    assert_eq!(
        classify_request_quota_cost(&list_req, QuotaCostModel::Uniform),
        1
    );

    // Pacing test: 1,000 units/s ceiling, 200-unit burst (= 1 media Range-GET immediately).
    // Sending 4 concurrent `alt=media` GETs (800 units total; 600 units beyond initial burst)
    // must take >= ~550 ms (600 / 1000 = 600 ms minus minor timer jitter).
    let inner =
        ScriptedHttpTransport::new(|_req| Ok(bytes_response(StatusCode::OK, b"ok".to_vec())));
    let limiter = PriorityHttpTransport::new(
        HttpTransporter::new(inner.clone()),
        PriorityLimiterConfig {
            requests_per_sec: 1_000.0,
            burst_capacity: 200.0,
            max_retries: 2,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            cost_model: QuotaCostModel::GdriveQuotaUnits,
            recovery_rate_per_sec: 0.04,
        },
    );

    let start = Instant::now();
    let mut handles = Vec::new();
    for i in 0..4 {
        let transport = limiter.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "https://www.googleapis.com/drive/v3/files/pack{i}?alt=media"
                ))
                .body(Buffer::new())
                .unwrap();
            transport.fetch(req).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(500),
        "4 concurrent 200-unit media GETs at 1000 units/s (burst 200) must pace >=500ms, got {elapsed:?}"
    );

    // Oversized batch (500 units > 200-unit burst) must NOT deadlock, and must leave a deficit
    // that paces the following 200-unit media GET.
    let batch_start = Instant::now();
    let big_batch = Request::builder()
        .method(Method::POST)
        .uri("https://www.googleapis.com/batch/drive/v3")
        .extension(QuotaCost::drive_batch(10)) // 500 units
        .body(Buffer::new())
        .unwrap();
    limiter.fetch(big_batch).await.unwrap();
    // Follow-up 200-unit request must pay back the 300-unit deficit + its own 200 units = 500ms.
    let followup = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files/after_batch?alt=media")
        .body(Buffer::new())
        .unwrap();
    limiter.fetch(followup).await.unwrap();
    let batch_elapsed = batch_start.elapsed();
    assert!(
        batch_elapsed >= Duration::from_millis(450),
        "oversized batch deficit must pace follow-up request, got {batch_elapsed:?}"
    );

    // Real DirectGdriveClient + OpenDalRemoteStore seam: verify `Accept-Encoding: identity`
    // is ALWAYS sent on encrypted `alt=media` Range-GETs (ADR-0002).
    let drive_transport = ScriptedHttpTransport::new(|req| {
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-1","expires_in":3600}"#,
                None,
            ));
        }
        if uri.contains("alt=media") {
            return Ok(bytes_response(StatusCode::PARTIAL_CONTENT, vec![0xAA; 16]));
        }
        if uri.contains("drive/v3/files?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"files":[{"id":"id-1","name":"p.bpack","mimeType":"application/octet-stream"}]}"#,
                None,
            ));
        }
        Ok(json_response(StatusCode::OK, r#"{"id":"id-1"}"#, None))
    });
    let store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/".to_string(),
        credentials: test_gdrive_credentials(),
        limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(drive_transport.clone())),
    })
    .unwrap();

    let got = store.get_range("packs/p.bpack", 0..16).await.unwrap();
    assert_eq!(got, vec![0xAA; 16]);
    let media_calls: Vec<_> = drive_transport
        .recorded()
        .into_iter()
        .filter(|(_, uri, _, _)| uri.contains("alt=media"))
        .collect();
    assert_eq!(media_calls.len(), 1);
    assert_eq!(
        media_calls[0]
            .2
            .get(ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("identity"),
        "ADR-0002 requires Accept-Encoding: identity on encrypted alt=media Range-GETs"
    );
}

// ---------------------------------------------------------------------------
// 2. Post-cooldown token drain, time-windowed AIMD recovery, and full jitter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn post_cooldown_token_drain_time_windowed_aimd_and_full_jitter_backoff() {
    // Part A: Full jitter bounds and explicit Retry-After preservation.
    let dummy_inner =
        ScriptedHttpTransport::new(|_| Ok(bytes_response(StatusCode::OK, Vec::new())));
    let jitter_transport = PriorityHttpTransport::new(
        HttpTransporter::new(dummy_inner),
        PriorityLimiterConfig {
            requests_per_sec: 4_800.0,
            burst_capacity: 3_200.0,
            max_retries: 5,
            base_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(5),
            cost_model: QuotaCostModel::GdriveQuotaUnits,
            recovery_rate_per_sec: 0.04,
        },
    );

    // Explicit Retry-After is preserved (clamped to max_backoff).
    assert_eq!(
        jitter_transport.compute_backoff(Some(Duration::from_secs(3)), 0),
        Duration::from_secs(3)
    );
    assert_eq!(
        jitter_transport.compute_backoff(Some(Duration::from_secs(90)), 0),
        Duration::from_secs(5)
    );

    // Without Retry-After, full jitter must stay within [0, cap] and vary across draws.
    let cap_attempt_2 = Duration::from_millis(800); // 200ms * 2^2
    let mut samples = Vec::with_capacity(64);
    for _ in 0..64 {
        let d = jitter_transport.compute_backoff(None, 2);
        assert!(
            d <= cap_attempt_2,
            "full jitter backoff {d:?} exceeded cap {cap_attempt_2:?}"
        );
        samples.push(d);
    }
    let min_s = samples.iter().copied().min().unwrap();
    let max_s = samples.iter().copied().max().unwrap();
    assert!(
        max_s > min_s,
        "full jitter must produce varied delays rather than a fixed deterministic sleep"
    );
    assert!(
        min_s < cap_attempt_2 / 2,
        "full jitter draws should span lower half of [0, cap], min was {min_s:?}"
    );

    // Part B: Post-cooldown token drain (zero burst storm on cooldown expiry) + AIMD halving.
    // Start at 2,000 units/s, burst 1,600 (8 media GETs). First request returns 429 with
    // Retry-After: 1s -> halves rate to 1,000 units/s, drains tokens <= 0 across cooldown.
    // 4 queued concurrent 200-unit requests MUST NOT burst simultaneously at t=1.0s;
    // instead they must pace across ~800ms (4 * 200 / 1000) after cooldown expiry.
    let first_429 = Arc::new(AtomicUsize::new(0));
    let first_429_cb = first_429.clone();
    let scripted = ScriptedHttpTransport::new(move |_req| {
        if first_429_cb.fetch_add(1, Ordering::SeqCst) == 0 {
            return Ok(json_response(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"error":{"code":429,"errors":[{"reason":"rateLimitExceeded"}]}}"#,
                Some("1"),
            ));
        }
        Ok(bytes_response(StatusCode::OK, b"ok".to_vec()))
    });

    let limiter = PriorityHttpTransport::new(
        HttpTransporter::new(scripted.clone()),
        PriorityLimiterConfig {
            requests_per_sec: 2_000.0,
            burst_capacity: 1_600.0,
            max_retries: 2,
            base_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(5),
            cost_model: QuotaCostModel::GdriveQuotaUnits,
            recovery_rate_per_sec: 0.04,
        },
    );

    // Trigger 429 on request #1 in background so cooldown starts.
    let trigger_transport = limiter.clone();
    let trigger_task = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://www.googleapis.com/drive/v3/files/trigger?alt=media")
            .body(Buffer::new())
            .unwrap();
        trigger_transport.fetch(req).await.unwrap();
    });

    // Wait until the 429 has been processed and cooldown is active.
    for _ in 0..50 {
        if first_429.load(Ordering::SeqCst) >= 1 && limiter.current_rate() < 2_000.0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        (limiter.current_rate() - 1_000.0).abs() < 1.0,
        "429 must halve current_rate from 2000 to 1000, got {}",
        limiter.current_rate()
    );
    assert!(
        limiter.available_tokens() <= 0.0,
        "tokens must stay <= 0 during cooldown, got {}",
        limiter.available_tokens()
    );

    // Mid-cooldown check: tokens must STILL be <= 0.0 (never accumulating during cooldown!).
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        limiter.available_tokens() <= 0.0,
        "tokens must remain <= 0 mid-cooldown, got {}",
        limiter.available_tokens()
    );

    // Enqueue 4 concurrent 200-unit media GETs during cooldown.
    let mut waiters = Vec::new();
    for i in 0..4 {
        let t = limiter.clone();
        waiters.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "https://www.googleapis.com/drive/v3/files/queued_{i}?alt=media"
                ))
                .body(Buffer::new())
                .unwrap();
            t.fetch(req).await.unwrap();
        }));
    }

    trigger_task.await.unwrap();
    for w in waiters {
        w.await.unwrap();
    }

    // Inspect timestamps of the 5 post-cooldown 200 OK dispatches (4 queued + 1 retry).
    let recs = scripted.recorded();
    assert_eq!(
        recs.len(),
        6,
        "expected 1 initial 429 + 5 post-cooldown OKs"
    );
    let post_cooldown_times: Vec<Instant> = recs[1..].iter().map(|r| r.3).collect();
    let post_span = post_cooldown_times
        .last()
        .unwrap()
        .saturating_duration_since(post_cooldown_times[0]);
    // 5 dispatches of 200 units at ~1,000 units/s starting from 0 tokens -> 4 inter-arrival gaps
    // of ~200ms each = ~800ms total span (a burst storm would have span ~0-20ms!).
    assert!(
        post_span >= Duration::from_millis(550),
        "post-cooldown dispatches must be paced without burst storm (expected >=550ms span, got {post_span:?})"
    );

    // Part C: Time-windowed AIMD recovery (+4%/s) vs old per-response oscillation.
    // Send 15 rapid 5-unit metadata GETs right away: rate must NOT spike by 15*0.5 or jump to max;
    // then wait 400ms and send one more 200 OK: rate must grow smoothly by ~1.5-3%.
    let rate_before_burst = limiter.current_rate();
    for i in 0..15 {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://www.googleapis.com/drive/v3/files/meta_{i}?fields=id"
            ))
            .body(Buffer::new())
            .unwrap();
        limiter.fetch(req).await.unwrap();
    }
    let rate_after_rapid_burst = limiter.current_rate();
    assert!(
        rate_after_rapid_burst < rate_before_burst * 1.02,
        "rapid burst of 15 responses must not spike rate via per-response increments: before={rate_before_burst}, after={rate_after_rapid_burst}"
    );

    tokio::time::sleep(Duration::from_millis(400)).await;
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files/meta_after?fields=id")
        .body(Buffer::new())
        .unwrap();
    limiter.fetch(req).await.unwrap();
    let rate_after_window = limiter.current_rate();
    assert!(
        rate_after_window > rate_after_rapid_burst * 1.01
            && rate_after_window < rate_after_rapid_burst * 1.05,
        "time-windowed +4%/s recovery over ~400ms should grow ~1.6%, got before={rate_after_rapid_burst}, after={rate_after_window}"
    );
}

// ---------------------------------------------------------------------------
// 3. Transient 408/5xx/transport retries vs fail-fast & structured Drive errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn transient_408_5xx_transport_retries_vs_fail_fast_and_structured_gdrive_errors() {
    // Verify structured JSON `errors[].reason` classification priority.
    assert_eq!(
        classify_gdrive_error_body(
            br#"{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"dailyLimitExceeded"}]}}"#
        ),
        GdriveErrorClass::PermanentQuota("dailyLimitExceeded".into())
    );
    assert_eq!(
        classify_gdrive_error_body(
            br#"{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"storageQuotaExceeded"}]}}"#
        ),
        GdriveErrorClass::PermanentQuota("storageQuotaExceeded".into())
    );
    assert_eq!(
        classify_gdrive_error_body(
            br#"{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"userRateLimitExceeded"}]}}"#
        ),
        GdriveErrorClass::RateLimit("userRateLimitExceeded".into())
    );
    assert_eq!(
        classify_gdrive_error_body(
            br#"{"error":{"code":500,"errors":[{"domain":"global","reason":"backendError"}]}}"#
        ),
        GdriveErrorClass::BackendError
    );
    // Multi-reason array: permanent quota overrides rate-limit so we fail fast.
    assert_eq!(
        classify_gdrive_error_body(
            br#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"},{"reason":"dailyLimitExceeded"}]}}"#
        ),
        GdriveErrorClass::PermanentQuota("dailyLimitExceeded".into())
    );

    // Verify IMF-fixdate Retry-After header parsing alongside delta-seconds.
    let now = UNIX_EPOCH + Duration::from_secs(1_798_550_400); // 2026-12-29 13:20:00 GMT
    assert_eq!(
        parse_retry_after_header("Tue, 29 Dec 2026 13:20:45 GMT", now),
        Some(Duration::from_secs(45))
    );
    assert_eq!(
        parse_retry_after_header("17", now),
        Some(Duration::from_secs(17))
    );

    // Part A: Idempotent GET / HEAD / DELETE retry on 408, 500/502/503/backendError, and temporary
    // transport failures; non-idempotent POST does NOT retry 503/transport, but DOES retry 403
    // userRateLimitExceeded; 501 Not Implemented never retries.
    let scripted_results: Arc<Mutex<VecDeque<opendal::Result<Response<HttpBody>>>>> =
        Arc::new(Mutex::new(VecDeque::new()));
    let queue_clone = scripted_results.clone();
    let inner = ScriptedHttpTransport::new(move |_req| {
        queue_clone
            .lock()
            .pop_front()
            .unwrap_or_else(|| Ok(bytes_response(StatusCode::OK, b"fallback-ok".to_vec())))
    });

    let transport = PriorityHttpTransport::new(
        HttpTransporter::new(inner.clone()),
        PriorityLimiterConfig {
            requests_per_sec: 4_800.0,
            burst_capacity: 3_200.0,
            max_retries: 4,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            cost_model: QuotaCostModel::GdriveQuotaUnits,
            recovery_rate_per_sec: 0.04,
        },
    );

    // GET retries 408 -> 503 backendError -> temporary transport error -> 200 OK (4 attempts).
    {
        let mut q = scripted_results.lock();
        q.push_back(Ok(json_response(
            StatusCode::REQUEST_TIMEOUT,
            "timeout",
            None,
        )));
        q.push_back(Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
            None,
        )));
        q.push_back(Err(opendal::Error::new(
            ErrorKind::Unexpected,
            "connection reset",
        )
        .set_temporary()));
        q.push_back(Ok(bytes_response(StatusCode::OK, b"recovered".to_vec())));
    }
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files/f1?alt=media")
        .body(Buffer::new())
        .unwrap();
    let resp = transport.fetch(get_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(inner.recorded().len(), 4);
    assert!(
        transport.current_rate() < 4_800.0,
        "503/backendError must trigger AIMD rate reduction"
    );

    // HEAD retries 502 -> 200 OK.
    inner.clear_recorded();
    {
        let mut q = scripted_results.lock();
        q.push_back(Ok(bytes_response(StatusCode::BAD_GATEWAY, Vec::new())));
        q.push_back(Ok(bytes_response(StatusCode::OK, Vec::new())));
    }
    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri("https://www.googleapis.com/drive/v3/files/f1")
        .body(Buffer::new())
        .unwrap();
    assert_eq!(
        transport.fetch(head_req).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(inner.recorded().len(), 2);

    // DELETE retries 500 -> 204 No Content.
    inner.clear_recorded();
    {
        let mut q = scripted_results.lock();
        q.push_back(Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"error":{"code":500,"errors":[{"reason":"backendError"}]}}"#,
            None,
        )));
        q.push_back(Ok(bytes_response(StatusCode::NO_CONTENT, Vec::new())));
    }
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("https://www.googleapis.com/drive/v3/files/f1")
        .body(Buffer::new())
        .unwrap();
    assert_eq!(
        transport.fetch(del_req).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(inner.recorded().len(), 2);

    // Non-idempotent POST must NOT retry 503 (prevents duplicate Drive files on upload).
    inner.clear_recorded();
    scripted_results.lock().push_back(Ok(json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
        None,
    )));
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart")
        .body(Buffer::from(Bytes::from_static(b"payload")))
        .unwrap();
    assert_eq!(
        transport.fetch(post_req).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(inner.recorded().len(), 1, "POST must not retry 503");

    // Non-idempotent POST DOES retry 403 userRateLimitExceeded (rejected before side effects).
    inner.clear_recorded();
    {
        let mut q = scripted_results.lock();
        q.push_back(Ok(json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#,
            None,
        )));
        q.push_back(Ok(json_response(
            StatusCode::OK,
            r#"{"id":"new-id"}"#,
            None,
        )));
    }
    let post_rl = Request::builder()
        .method(Method::POST)
        .uri("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart")
        .body(Buffer::from(Bytes::from_static(b"payload")))
        .unwrap();
    assert_eq!(
        transport.fetch(post_rl).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(inner.recorded().len(), 2);

    // 501 Not Implemented must NEVER retry even on GET.
    inner.clear_recorded();
    scripted_results
        .lock()
        .push_back(Ok(bytes_response(StatusCode::NOT_IMPLEMENTED, Vec::new())));
    let get_501 = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files/f1")
        .body(Buffer::new())
        .unwrap();
    assert_eq!(
        transport.fetch(get_501).await.unwrap().status(),
        StatusCode::NOT_IMPLEMENTED
    );
    assert_eq!(inner.recorded().len(), 1);

    // Part B: End-to-end through OpenDalRemoteStore::from_gdrive_config (DirectGdriveClient +
    // PriorityHttpTransport): permanent quota errors fail fast (0 retries -> RemoteError::Permanent),
    // invalid_grant fails fast (0 retries -> RemoteError::InvalidGrant), and Retry-After is
    // preserved in RemoteError::RateLimited.
    let drive_queue: Arc<Mutex<VecDeque<Response<HttpBody>>>> =
        Arc::new(Mutex::new(VecDeque::new()));
    let dq = drive_queue.clone();
    let drive_calls = Arc::new(AtomicUsize::new(0));
    let dc = drive_calls.clone();
    let drive_inner = ScriptedHttpTransport::new(move |req| {
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-e2e","expires_in":3600}"#,
                None,
            ));
        }
        dc.fetch_add(1, Ordering::SeqCst);
        Ok(dq
            .lock()
            .pop_front()
            .unwrap_or_else(|| json_response(StatusCode::OK, r#"{"files":[]}"#, None)))
    });

    let gdrive_store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/".to_string(),
        credentials: test_gdrive_credentials(),
        limiter: PriorityLimiterConfig {
            requests_per_sec: 4_800.0,
            burst_capacity: 3_200.0,
            max_retries: 3,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            cost_model: QuotaCostModel::GdriveQuotaUnits,
            recovery_rate_per_sec: 0.04,
        },
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(drive_inner)),
    })
    .unwrap();

    // 1) dailyLimitExceeded (403) -> RemoteError::Permanent, 0 retries (1 API call).
    drive_calls.store(0, Ordering::SeqCst);
    drive_queue.lock().push_back(json_response(
        StatusCode::FORBIDDEN,
        r#"{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"dailyLimitExceeded"}]}}"#,
        Some("60"),
    ));
    let err = gdrive_store.list("").await.unwrap_err();
    assert!(
        matches!(err, RemoteError::Permanent(ref m) if m.contains("dailyLimitExceeded")),
        "expected RemoteError::Permanent(dailyLimitExceeded), got {err:?}"
    );
    assert_eq!(drive_calls.load(Ordering::SeqCst), 1);

    // 2) storageQuotaExceeded (even on 429) -> RemoteError::Permanent, 0 retries (1 API call).
    drive_calls.store(0, Ordering::SeqCst);
    drive_queue.lock().push_back(json_response(
        StatusCode::TOO_MANY_REQUESTS,
        r#"{"error":{"code":429,"errors":[{"domain":"usageLimits","reason":"storageQuotaExceeded"}]}}"#,
        Some("120"),
    ));
    let err = gdrive_store.list("").await.unwrap_err();
    assert!(
        matches!(err, RemoteError::Permanent(ref m) if m.contains("storageQuotaExceeded")),
        "expected RemoteError::Permanent(storageQuotaExceeded), got {err:?}"
    );
    assert_eq!(drive_calls.load(Ordering::SeqCst), 1);

    // 3) invalid_grant -> RemoteError::InvalidGrant, 0 retries.
    drive_calls.store(0, Ordering::SeqCst);
    drive_queue.lock().push_back(json_response(
        StatusCode::FORBIDDEN,
        r#"{"error":"invalid_grant","error_description":"Token has been revoked."}"#,
        None,
    ));
    let err = gdrive_store.list("").await.unwrap_err();
    assert!(
        matches!(err, RemoteError::InvalidGrant(_)),
        "expected RemoteError::InvalidGrant, got {err:?}"
    );
    assert_eq!(drive_calls.load(Ordering::SeqCst), 1);

    // 4) Exhausted 403 rateLimitExceeded preserves Retry-After in RemoteError::RateLimited.
    drive_calls.store(0, Ordering::SeqCst);
    for _ in 0..4 {
        drive_queue.lock().push_back(json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"rateLimitExceeded"}]}}"#,
            Some("42"),
        ));
    }
    let err = with_remote_lane(RemoteLane::Foreground, gdrive_store.list(""))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RemoteError::RateLimited {
                retry_after_secs: Some(42),
                ..
            }
        ),
        "expected RemoteError::RateLimited with retry_after_secs=Some(42), got {err:?}"
    );
    assert_eq!(drive_calls.load(Ordering::SeqCst), 4); // 1 initial + 3 retries

    // 5) Direct 429 with max_retries=0 preserves Retry-After through map_http_error / transport.
    let zero_retry_inner = ScriptedHttpTransport::new(|req| {
        if req
            .uri()
            .to_string()
            .contains("oauth2.googleapis.com/token")
        {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-z","expires_in":3600}"#,
                None,
            ));
        }
        Ok(json_response(
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":{"code":429,"errors":[{"reason":"userRateLimitExceeded"}]}}"#,
            Some("19"),
        ))
    });
    let zero_retry_store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/".to_string(),
        credentials: test_gdrive_credentials(),
        limiter: PriorityLimiterConfig {
            max_retries: 0,
            ..PriorityLimiterConfig::GDRIVE_DEFAULT
        },
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(zero_retry_inner)),
    })
    .unwrap();
    let err = zero_retry_store.list("").await.unwrap_err();
    assert!(
        matches!(
            err,
            RemoteError::RateLimited {
                retry_after_secs: Some(19),
                ..
            }
        ),
        "expected retry_after_secs=Some(19), got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. Hydrator transient 5xx/transport retry boundary vs permanent/AEAD errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hydrator_retries_transient_backend_errors_and_fails_fast_on_permanent_and_aead() {
    let tmp = tempdir().unwrap();
    let vol_id = VolumeId::from_uuid(Uuid::from_bytes([0x86; 16]));
    let master = MasterKey::from_bytes([0x86; 32]);
    let keys = VolumeKeys::derive(&master, &vol_id);
    let clock = Arc::new(ManualClock::new(1_000_000_000_000));

    init_meta_db(
        &tmp.path().join("meta.db"),
        vol_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    init_local_db(&tmp.path().join("local.db"), Uuid::new_v4(), clock.now_ns()).unwrap();

    let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let remote = Arc::new(FaultInjectingRemoteStore::new(inner).with_profile(BackendProfile::S3));
    let space_cfg = SpaceManagerConfig {
        cache_max_bytes: 64 * 1024 * 1024,
        host_free_floor_bytes: 5 * 1024 * 1024 * 1024,
        host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
    };
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys,
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            space_cfg,
        )
        .unwrap(),
    );
    let packer = Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig {
            host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
            ..PackerConfig::default()
        },
    );

    let mut rng = StdRng::seed_from_u64(86);
    let mut payload = vec![0u8; 64 * 1024];
    rng.fill_bytes(&mut payload);

    let (attr, open) = vfs
        .create(
            ROOT_INODE,
            b"retry_boundary.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    vfs.write(open.fh, 0, &payload).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();
    packer.flush().await.unwrap();

    let chunk_id = vfs.meta_store().read_extents(attr.inode).unwrap()[0]
        .chunk_id
        .unwrap();
    let evictor = vfs.evictor().unwrap();
    let hydrator = vfs.hydrator().unwrap();

    // 1. Two transient Backend(503/reset) errors followed by success: retries and succeeds cleanly,
    //    keeping CircuitBreaker Closed with 0 failures!
    evictor.evict_inode(attr.inode).unwrap();
    remote.reset_counts();
    remote.queue_get_range_errors([
        RemoteError::Backend("503 Service Unavailable".into()),
        RemoteError::Backend("connection reset by peer".into()),
    ]);
    hydrator.hydrate_chunk(chunk_id).await.unwrap();
    assert_eq!(remote.counts().get_range, 3);
    assert_eq!(hydrator.circuit_breaker().state(), BreakerState::Closed);
    assert_eq!(
        hydrator.circuit_breaker().consecutive_transport_failures(),
        0
    );

    // 2. Permanent quota error (`dailyLimitExceeded`): fails fast in 1 attempt (0 retries),
    //    preserves RemoteError::Permanent, never trips CircuitBreaker.
    evictor.evict_inode(attr.inode).unwrap();
    remote.reset_counts();
    remote.queue_get_range_errors([RemoteError::Permanent(
        "drive media GET (403, reason=dailyLimitExceeded)".into(),
    )]);
    let err = hydrator.hydrate_chunk(chunk_id).await.unwrap_err();
    assert!(
        matches!(err, HydrateError::Remote(RemoteError::Permanent(_))),
        "expected Permanent, got {err:?}"
    );
    assert_eq!(remote.counts().get_range, 1);
    assert_eq!(
        hydrator.circuit_breaker().consecutive_transport_failures(),
        0
    );

    // 3. InvalidGrant: fails fast in 1 attempt (0 retries), preserves InvalidGrant, records auth_error.
    remote.reset_counts();
    remote.queue_get_range_errors([RemoteError::InvalidGrant("revoked".into())]);
    let err = hydrator.hydrate_chunk(chunk_id).await.unwrap_err();
    assert!(matches!(
        err,
        HydrateError::Remote(RemoteError::InvalidGrant(_))
    ));
    assert_eq!(remote.counts().get_range, 1);
    assert!(hydrator.auth_error_slot().read().is_some());
    assert_eq!(
        hydrator.circuit_breaker().consecutive_transport_failures(),
        0
    );

    // 4. NotFound: fails fast in 1 attempt (0 retries), preserves NotFound.
    remote.reset_counts();
    remote.queue_get_range_errors([RemoteError::NotFound("missing pack".into())]);
    let err = hydrator.hydrate_chunk(chunk_id).await.unwrap_err();
    assert!(matches!(
        err,
        HydrateError::Remote(RemoteError::NotFound(_))
    ));
    assert_eq!(remote.counts().get_range, 1);

    // 5. ADR-0002 AEAD ciphertext tamper: fails fast in 1 attempt (0 retries) with Integrity,
    //    never trips CircuitBreaker!
    remote.reset_counts();
    remote.set_range_get_tamper(Some(Arc::new(|_, _, bytes| {
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xFF;
        }
    })));
    let err = hydrator.hydrate_chunk(chunk_id).await.unwrap_err();
    assert!(
        matches!(err, HydrateError::Integrity(_)),
        "AEAD failure must surface as HydrateError::Integrity, got {err:?}"
    );
    assert_eq!(
        remote.counts().get_range,
        1,
        "AEAD integrity failures must NEVER be retried"
    );
    assert_eq!(
        hydrator.circuit_breaker().consecutive_transport_failures(),
        0
    );
    remote.set_range_get_tamper(None);
}

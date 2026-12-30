use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bottomless_core::circuit_breaker::BreakerState;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db, open_local_db};
use bottomless_core::gdrive_auth::GdriveCredentials;
use bottomless_core::hydrate::HydrateError;
use bottomless_core::lease::{LeaseError, LeaseManager};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::manifest::LeaseRecord;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, GdriveStoreConfig, OpenDalRemoteStore,
    PriorityHttpTransport, PriorityLimiterConfig, QuotaCostModel, RemoteError, RemoteLane,
    RemoteStore, with_remote_lane,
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
// 1. Quota-unit pacing, oversized compact-header batch non-deadlock, ADR-0002 identity header
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_quota_unit_pacing_oversized_batch_and_identity_encoding() {
    // 1,000 units/s ceiling, 200-unit burst (= 1 `alt=media` Range-GET immediately).
    // 4 concurrent `alt=media` GETs (800 units; 600 beyond burst) must pace >= ~500 ms.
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

    // Oversized multipart batch with compact RFC 9110 `Content-Type:application/http` (no OWS,
    // 10 sub-requests = 500 units > 200-unit burst) must NOT deadlock and must leave a 300-unit
    // deficit that paces the following 200-unit media GET (~500ms total).
    let mut compact_batch = String::new();
    for i in 0..10 {
        compact_batch.push_str(&format!(
            "--b\r\nContent-Type:application/http\r\n\r\nDELETE /drive/v3/files/{i}\r\n"
        ));
    }
    compact_batch.push_str("--b--");

    let batch_start = Instant::now();
    let big_batch = Request::builder()
        .method(Method::POST)
        .uri("https://www.googleapis.com/batch/drive/v3")
        .body(Buffer::from(Bytes::from(compact_batch)))
        .unwrap();
    limiter.fetch(big_batch).await.unwrap();
    let followup = Request::builder()
        .method(Method::GET)
        .uri("https://www.googleapis.com/drive/v3/files/after_batch?alt=media")
        .body(Buffer::new())
        .unwrap();
    limiter.fetch(followup).await.unwrap();
    let batch_elapsed = batch_start.elapsed();
    assert!(
        batch_elapsed >= Duration::from_millis(450),
        "oversized compact-header batch deficit must pace follow-up request, got {batch_elapsed:?}"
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
        local_db_path: None,
        path_cache_capacity: None,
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
// 2. Post-cooldown token drain (no burst storm) and zero Retry-After fallback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn post_cooldown_token_drain_prevents_burst_storm_and_zero_retry_after_backs_off() {
    // Start at 2,000 units/s, burst 1,600 (8 media GETs). First request gets 429 with
    // Retry-After: 1s -> halves rate to 1,000 units/s and drains tokens <= 0 across cooldown.
    // 4 concurrent queued 200-unit requests MUST pace smoothly after cooldown expiry rather than
    // bursting simultaneously.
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

    let trigger_transport = limiter.clone();
    let trigger_task = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://www.googleapis.com/drive/v3/files/trigger?alt=media")
            .body(Buffer::new())
            .unwrap();
        trigger_transport.fetch(req).await.unwrap();
    });

    // Wait for the initial 429 to land and start the 1s cooldown before enqueuing waiters.
    for _ in 0..50 {
        if first_429.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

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

    let recs = scripted.recorded();
    assert_eq!(
        recs.len(),
        6,
        "expected 1 initial 429 + 5 post-cooldown OKs"
    );
    let post_span = recs.last().unwrap().3.saturating_duration_since(recs[1].3);
    // 5 dispatches of 200 units at ~1,000 units/s starting from 0 tokens -> ~800ms span.
    assert!(
        post_span >= Duration::from_millis(550),
        "post-cooldown dispatches must be paced without burst storm (expected >=550ms span, got {post_span:?})"
    );

    // Retry-After: 0 (or past IMF-fixdate) must fall back to full-jitter backoff instead of
    // spinning in a 0 ms tight loop.
    let zero_ra_attempts = Arc::new(AtomicUsize::new(0));
    let zero_ra_cb = zero_ra_attempts.clone();
    let zero_ra_inner = ScriptedHttpTransport::new(move |_req| {
        if zero_ra_cb.fetch_add(1, Ordering::SeqCst) < 5 {
            return Ok(json_response(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"error":{"code":429,"errors":[{"reason":"rateLimitExceeded"}]}}"#,
                Some("0"),
            ));
        }
        Ok(bytes_response(StatusCode::OK, b"ok".to_vec()))
    });
    let zero_ra_limiter = PriorityHttpTransport::new(
        HttpTransporter::new(zero_ra_inner),
        PriorityLimiterConfig {
            requests_per_sec: 100_000.0,
            burst_capacity: 100_000.0,
            max_retries: 5,
            base_backoff: Duration::from_millis(40),
            max_backoff: Duration::from_millis(400),
            cost_model: QuotaCostModel::Uniform,
            recovery_rate_per_sec: 0.04,
        },
    );
    let zero_start = Instant::now();
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.invalid/item")
        .body(Buffer::new())
        .unwrap();
    zero_ra_limiter.fetch(req).await.unwrap();
    assert_eq!(zero_ra_attempts.load(Ordering::SeqCst), 6);
    assert!(
        zero_start.elapsed() >= Duration::from_millis(15),
        "Retry-After: 0 must fall back to jittered backoff rather than 0ms spin, got {:?}",
        zero_start.elapsed()
    );
}

// ---------------------------------------------------------------------------
// 3. Transient 408/5xx/transport retries, non-idempotent POST/PUT safety, and Drive errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_transient_retries_non_idempotent_safety_and_error_classification() {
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

    // Idempotent GET retries 408 -> 503 backendError -> temporary transport error -> 200 OK.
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
    assert_eq!(
        transport.fetch(get_req).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(inner.recorded().len(), 4);

    // Idempotent HEAD and DELETE retry 502 / 500 cleanly.
    inner.clear_recorded();
    {
        let mut q = scripted_results.lock();
        q.push_back(Ok(bytes_response(StatusCode::BAD_GATEWAY, Vec::new())));
        q.push_back(Ok(bytes_response(StatusCode::OK, Vec::new())));
        q.push_back(Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"error":{"code":500,"errors":[{"reason":"backendError"}]}}"#,
            None,
        )));
        q.push_back(Ok(bytes_response(StatusCode::NO_CONTENT, Vec::new())));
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
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("https://www.googleapis.com/drive/v3/files/f1")
        .body(Buffer::new())
        .unwrap();
    assert_eq!(
        transport.fetch(del_req).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(inner.recorded().len(), 4);

    // Non-idempotent POST and PUT must NOT retry 503 (prevents duplicate Drive objects).
    for method in [Method::POST, Method::PUT] {
        inner.clear_recorded();
        scripted_results.lock().push_back(Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
            None,
        )));
        let req = Request::builder()
            .method(method.clone())
            .uri("https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable")
            .body(Buffer::from(Bytes::from_static(b"payload")))
            .unwrap();
        assert_eq!(
            transport.fetch(req).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(inner.recorded().len(), 1, "{method} must not retry 503");
    }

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

    // 501 Not Implemented never retries even on GET.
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

    // End-to-end through OpenDalRemoteStore::from_gdrive_config (DirectGdriveClient +
    // PriorityHttpTransport): fail-fast permanent/4xx/501/invalid_grant errors and Retry-After
    // preservation through both PriorityHttpTransport and DirectGdriveClient::map_http_error.
    let drive_queue: Arc<Mutex<VecDeque<Response<HttpBody>>>> =
        Arc::new(Mutex::new(VecDeque::new()));
    let dq = drive_queue.clone();
    let drive_calls = Arc::new(AtomicUsize::new(0));
    let dc = drive_calls.clone();
    let drive_inner = ScriptedHttpTransport::new(move |req| {
        if req
            .uri()
            .to_string()
            .contains("oauth2.googleapis.com/token")
        {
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
            max_retries: 2,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            cost_model: QuotaCostModel::GdriveQuotaUnits,
            recovery_rate_per_sec: 0.04,
        },
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(drive_inner)),
        local_db_path: None,
        path_cache_capacity: None,
    })
    .unwrap();

    // 1) dailyLimitExceeded (403) & storageQuotaExceeded (429) -> RemoteError::Permanent, 0 retries.
    for (status, body) in [
        (
            StatusCode::FORBIDDEN,
            r#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"},{"reason":"dailyLimitExceeded"}]}}"#,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":{"code":429,"errors":[{"domain":"usageLimits","reason":"storageQuotaExceeded"}]}}"#,
        ),
    ] {
        drive_calls.store(0, Ordering::SeqCst);
        drive_queue
            .lock()
            .push_back(json_response(status, body, Some("60")));
        let err = gdrive_store.list("").await.unwrap_err();
        assert!(
            matches!(err, RemoteError::Permanent(_)),
            "expected RemoteError::Permanent for {status}, got {err:?}"
        );
        assert_eq!(drive_calls.load(Ordering::SeqCst), 1);
    }

    // 2) Non-transient 400 Bad Request -> RemoteError::Permanent (0 retries),
    //    501 Not Implemented -> RemoteError::Unsupported (0 retries),
    //    invalid_grant -> RemoteError::InvalidGrant (0 retries).
    drive_calls.store(0, Ordering::SeqCst);
    drive_queue.lock().push_back(json_response(
        StatusCode::BAD_REQUEST,
        r#"{"error":{"code":400,"message":"Invalid query"}}"#,
        None,
    ));
    assert!(matches!(
        gdrive_store.list("").await.unwrap_err(),
        RemoteError::Permanent(_)
    ));
    assert_eq!(drive_calls.load(Ordering::SeqCst), 1);

    drive_calls.store(0, Ordering::SeqCst);
    drive_queue.lock().push_back(json_response(
        StatusCode::NOT_IMPLEMENTED,
        r#"{"error":{"code":501,"message":"Not implemented"}}"#,
        None,
    ));
    assert!(matches!(
        gdrive_store.list("").await.unwrap_err(),
        RemoteError::Unsupported(_)
    ));
    assert_eq!(drive_calls.load(Ordering::SeqCst), 1);

    drive_calls.store(0, Ordering::SeqCst);
    drive_queue.lock().push_back(json_response(
        StatusCode::FORBIDDEN,
        r#"{"error":"invalid_grant","error_description":"Token has been revoked."}"#,
        None,
    ));
    assert!(matches!(
        gdrive_store.list("").await.unwrap_err(),
        RemoteError::InvalidGrant(_)
    ));
    assert_eq!(drive_calls.load(Ordering::SeqCst), 1);

    // 3) Exhausted 403 rateLimitExceeded preserves Retry-After via PriorityHttpTransport.
    drive_calls.store(0, Ordering::SeqCst);
    for _ in 0..3 {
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
        "expected retry_after_secs=Some(42), got {err:?}"
    );
    assert_eq!(drive_calls.load(Ordering::SeqCst), 3);

    // 4) Exhausted 503 carrying `rateLimitExceeded` + `Retry-After` reaches
    //    DirectGdriveClient::map_http_error directly and preserves `retry_after_secs`.
    drive_calls.store(0, Ordering::SeqCst);
    for _ in 0..3 {
        drive_queue.lock().push_back(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":{"code":503,"errors":[{"domain":"usageLimits","reason":"rateLimitExceeded"}]}}"#,
            Some("23"),
        ));
    }
    let err = gdrive_store.list("").await.unwrap_err();
    assert!(
        matches!(
            err,
            RemoteError::RateLimited {
                retry_after_secs: Some(23),
                ..
            }
        ),
        "map_http_error must preserve Retry-After=23 on replayed rateLimitExceeded, got {err:?}"
    );
    assert_eq!(drive_calls.load(Ordering::SeqCst), 3);
}

// ---------------------------------------------------------------------------
// 4. Hydrator transient retry boundary, anti-amplification, permanent & AEAD fail-fast
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hydrator_retries_transient_errors_avoids_amplification_and_fails_fast_on_permanent_and_aead()
 {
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
            keys.clone(),
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            space_cfg.clone(),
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

    // 1. Two transient Backend(503/reset) errors followed by success recover transparently.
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

    // 2. Permanent quota, InvalidGrant, NotFound, and ADR-0002 AEAD tamper all fail fast in
    //    1 attempt (0 retries) without tripping CircuitBreaker.
    evictor.evict_inode(attr.inode).unwrap();
    remote.reset_counts();
    remote.queue_get_range_errors([RemoteError::Permanent(
        "drive media GET (403, reason=dailyLimitExceeded)".into(),
    )]);
    assert!(matches!(
        hydrator.hydrate_chunk(chunk_id).await.unwrap_err(),
        HydrateError::Remote(RemoteError::Permanent(_))
    ));
    assert_eq!(remote.counts().get_range, 1);

    remote.reset_counts();
    remote.queue_get_range_errors([RemoteError::InvalidGrant("revoked".into())]);
    assert!(matches!(
        hydrator.hydrate_chunk(chunk_id).await.unwrap_err(),
        HydrateError::Remote(RemoteError::InvalidGrant(_))
    ));
    assert_eq!(remote.counts().get_range, 1);
    assert!(hydrator.auth_error_slot().read().is_some());

    remote.reset_counts();
    remote.queue_get_range_errors([RemoteError::NotFound("missing pack".into())]);
    assert!(matches!(
        hydrator.hydrate_chunk(chunk_id).await.unwrap_err(),
        HydrateError::Remote(RemoteError::NotFound(_))
    ));
    assert_eq!(remote.counts().get_range, 1);

    remote.reset_counts();
    remote.set_range_get_tamper(Some(Arc::new(|_, _, bytes| {
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xFF;
        }
    })));
    assert!(matches!(
        hydrator.hydrate_chunk(chunk_id).await.unwrap_err(),
        HydrateError::Integrity(_)
    ));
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

    // 3. Anti-amplification across real Hydrator -> OpenDalRemoteStore::from_gdrive_config ->
    //    DirectGdriveClient -> PriorityHttpTransport: when transport exhausts max_retries=2
    //    (3 HTTP attempts) on 503, Hydrator must NOT multiply retries into 3x3 = 9 attempts.
    let media_503_attempts = Arc::new(AtomicUsize::new(0));
    let attempts_cb = media_503_attempts.clone();
    let failing_drive = ScriptedHttpTransport::new(move |req| {
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-amp","expires_in":3600}"#,
                None,
            ));
        }
        if uri.contains("alt=media") {
            attempts_cb.fetch_add(1, Ordering::SeqCst);
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
                None,
            ));
        }
        if uri.contains("drive/v3/files?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"files":[{"id":"pack-id-1","name":"pack","mimeType":"application/octet-stream"}]}"#,
                None,
            ));
        }
        Ok(json_response(StatusCode::OK, r#"{"id":"pack-id-1"}"#, None))
    });
    let gdrive_remote: Arc<dyn RemoteStore> = Arc::new(
        OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig {
                requests_per_sec: 4_800.0,
                burst_capacity: 3_200.0,
                max_retries: 2,
                base_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(20),
                cost_model: QuotaCostModel::GdriveQuotaUnits,
                recovery_rate_per_sec: 0.04,
            },
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(failing_drive)),
            local_db_path: None,
            path_cache_capacity: None,
        })
        .unwrap(),
    );

    drop(packer);
    drop(vfs);
    let vfs_gdrive = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys,
            clock,
            DEFAULT_SEAL_DEBOUNCE_NS,
            gdrive_remote,
            space_cfg,
        )
        .unwrap(),
    );
    let gdrive_hydrator = vfs_gdrive.hydrator().unwrap();
    let err = gdrive_hydrator.hydrate_chunk(chunk_id).await.unwrap_err();
    assert!(matches!(err, HydrateError::Remote(RemoteError::Backend(_))));
    assert_eq!(
        media_503_attempts.load(Ordering::SeqCst),
        3,
        "Hydrator must not amplify exhausted PriorityHttpTransport 5xx retries (expected 1 + 2 = 3 attempts)"
    );
}

// ---------------------------------------------------------------------------
// 5. Resumable 308/Content-Range recovery, pre-generated IDs, dropped-200,
//    404/409 session re-init, fallback, and zero Packer retry amplification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_resumable_recovery_pregen_ids_308_dropped_200_404_409_and_no_amplification() {
    use http::header::{CONTENT_RANGE, LOCATION, RANGE};
    use std::collections::HashMap;

    const PAYLOAD_LEN: usize = 5 * 1024 * 1024 + 512 * 1024; // 5.5 MiB (> 5 MiB multipart cap)
    let mut payload_vec = vec![0u8; PAYLOAD_LEN];
    for (i, b) in payload_vec.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31)) ^ (i >> 8)) as u8;
    }
    let payload = Bytes::from(payload_vec);

    #[derive(Default)]
    struct MockDriveState {
        generate_ids_calls: usize,
        init_ids_seen: Vec<Option<String>>,
        put_data_calls: Vec<(String, Option<String>, usize)>, // (session_uri, content_range, body_len)
        probe_calls: Vec<(String, Option<String>)>,           // (session_uri, content_range)
        media_get_uris: Vec<String>,
        files: HashMap<String, Vec<u8>>,
        // Scenario controls:
        scenario: u8,
        scenario_step: usize,
        session_seq: usize,
        active_session_buf: Vec<u8>,
        active_session_id: String,
    }

    let state = Arc::new(Mutex::new(MockDriveState::default()));
    let st = state.clone();

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        let headers = req.headers().clone();
        let body = req.into_body().to_bytes();

        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-resumable","expires_in":3600}"#,
                None,
            ));
        }

        let mut s = st.lock();

        // files.generateIds
        if method == Method::GET && uri.contains("/files/generateIds") {
            s.generate_ids_calls += 1;
            if s.scenario == 5 {
                return Ok(json_response(
                    StatusCode::NOT_IMPLEMENTED,
                    r#"{"error":{"code":501,"message":"not supported"}}"#,
                    None,
                ));
            }
            return Ok(json_response(
                StatusCode::OK,
                r#"{"ids":["pregen-1","pregen-2","pregen-3","pregen-4","pregen-5"]}"#,
                None,
            ));
        }

        // Folder lookup/creation (`packs`)
        if method == Method::GET && uri.contains("/drive/v3/files?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"files":[{"id":"packs-folder","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                None,
            ));
        }

        // Verify pre-generated file metadata on 409 conflict
        if method == Method::GET && uri.contains("fields=id,name,parents,size,trashed") {
            let id = uri
                .split("/files/")
                .nth(1)
                .and_then(|rest| rest.split('?').next())
                .unwrap_or("")
                .to_string();
            let size = s.files.get(&id).map(|v| v.len()).unwrap_or(0);
            return Ok(json_response(
                StatusCode::OK,
                &format!(
                    r#"{{"id":"{id}","name":"000001_s4.bpack","parents":["packs-folder"],"size":"{size}","trashed":false}}"#
                ),
                None,
            ));
        }

        // alt=media Range-GET (verifies path_cache captured file ID without files.list)
        if method == Method::GET && uri.contains("alt=media") {
            s.media_get_uris.push(uri.clone());
            return Ok(bytes_response(StatusCode::PARTIAL_CONTENT, vec![0x42; 16]));
        }

        // Resumable session initiate (`POST /upload/drive/v3/files?uploadType=resumable...`)
        if method == Method::POST && uri.contains("uploadType=resumable") {
            let meta: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let req_id = meta.get("id").and_then(|v| v.as_str()).map(str::to_string);
            s.init_ids_seen.push(req_id.clone());

            // Scenario 4, second init -> 409 Conflict (already finalized under same pregen ID)
            if s.scenario == 4 && s.scenario_step == 2 {
                s.scenario_step += 1;
                return Ok(json_response(
                    StatusCode::CONFLICT,
                    r#"{"error":{"code":409,"message":"File ID already exists"}}"#,
                    None,
                ));
            }

            s.session_seq += 1;
            let assigned_id = req_id.unwrap_or_else(|| format!("server-id-{}", s.session_seq));
            s.active_session_id = assigned_id;
            s.active_session_buf.clear();
            let loc = format!(
                "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=sess-{}",
                s.session_seq
            );
            let resp_body = HttpBody::new(
                futures::stream::iter(std::iter::once(Ok(Buffer::new()))),
                Some(0),
            );
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(LOCATION, loc)
                .body(resp_body)
                .unwrap());
        }

        // Resumable PUT (data upload or 0-byte `bytes */total` status probe)
        if method == Method::PUT && uri.contains("upload_id=") {
            let cr = headers
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let is_probe =
                body.is_empty() && cr.as_deref().is_some_and(|v| v.starts_with("bytes */"));

            if is_probe {
                s.probe_calls.push((uri.clone(), cr));
                match s.scenario {
                    1 => {
                        // Scenario 1: report unaligned committed byte `600_000` (next=600_001 ->
                        // client must align down to 512 KiB = 524_288).
                        let resp_body = HttpBody::new(
                            futures::stream::iter(std::iter::once(Ok(Buffer::new()))),
                            Some(0),
                        );
                        return Ok(Response::builder()
                            .status(StatusCode::from_u16(308).unwrap())
                            .header(RANGE, "bytes=0-600000")
                            .body(resp_body)
                            .unwrap());
                    }
                    2 => {
                        // Scenario 2: dropped-200 recovery -> probe confirms 200 OK with ID + size!
                        let id = s.active_session_id.clone();
                        let size = s.files.get(&id).map(|v| v.len()).unwrap_or(0);
                        return Ok(json_response(
                            StatusCode::OK,
                            &format!(r#"{{"id":"{id}","size":"{size}"}}"#),
                            None,
                        ));
                    }
                    3 => {
                        // Scenario 3: 404 expired session -> client re-inits with same pregen ID.
                        s.scenario_step += 1;
                        return Ok(json_response(
                            StatusCode::NOT_FOUND,
                            r#"{"error":{"code":404,"message":"session expired"}}"#,
                            None,
                        ));
                    }
                    4 => {
                        // Scenario 4: 410 expired session after server actually committed file.
                        s.scenario_step += 1;
                        return Ok(json_response(
                            StatusCode::GONE,
                            r#"{"error":{"code":410,"message":"session gone"}}"#,
                            None,
                        ));
                    }
                    6 => {
                        // Scenario 6: persistent 503 to test retry exhaustion + Packer anti-amplification.
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
                            None,
                        ));
                    }
                    _ => {}
                }
            } else {
                s.put_data_calls.push((uri.clone(), cr.clone(), body.len()));
                match s.scenario {
                    1 => {
                        if s.scenario_step == 0 {
                            s.scenario_step = 1;
                            // Commit first 600_001 bytes, then interrupt with 429!
                            s.active_session_buf.extend_from_slice(&body[..600_001]);
                            return Ok(json_response(
                                StatusCode::TOO_MANY_REQUESTS,
                                r#"{"error":{"code":429,"errors":[{"reason":"rateLimitExceeded"}]}}"#,
                                None,
                            ));
                        }
                        // Resumed PUT from 524_288: stitch into active buffer and finalize!
                        assert_eq!(
                            cr.as_deref(),
                            Some(&format!("bytes 524288-{}/{PAYLOAD_LEN}", PAYLOAD_LEN - 1) as &str)
                        );
                        s.active_session_buf.truncate(524_288);
                        s.active_session_buf.extend_from_slice(&body);
                        let id = s.active_session_id.clone();
                        let committed = s.active_session_buf.clone();
                        let size = committed.len();
                        s.files.insert(id.clone(), committed);
                        return Ok(json_response(
                            StatusCode::OK,
                            &format!(r#"{{"id":"{id}","size":"{size}"}}"#),
                            None,
                        ));
                    }
                    2 => {
                        // Server receives full payload and finalizes, then connection drops before 200!
                        let id = s.active_session_id.clone();
                        s.files.insert(id, body.to_vec());
                        return Err(opendal::Error::new(
                            ErrorKind::Unexpected,
                            "connection reset while reading 200 OK",
                        )
                        .set_temporary());
                    }
                    3 => {
                        if s.scenario_step == 0 {
                            s.scenario_step = 1;
                            return Ok(json_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
                                None,
                            ));
                        }
                        let id = s.active_session_id.clone();
                        let size = body.len();
                        s.files.insert(id.clone(), body.to_vec());
                        return Ok(json_response(
                            StatusCode::OK,
                            &format!(r#"{{"id":"{id}","size":"{size}"}}"#),
                            None,
                        ));
                    }
                    4 => {
                        if s.scenario_step == 0 {
                            s.scenario_step = 1;
                            // Server secretly finalized file right before transport error!
                            let id = s.active_session_id.clone();
                            s.files.insert(id, body.to_vec());
                            return Err(opendal::Error::new(
                                ErrorKind::Unexpected,
                                "socket closed",
                            )
                            .set_temporary());
                        }
                    }
                    5 => {
                        let id = s.active_session_id.clone();
                        let size = body.len();
                        s.files.insert(id.clone(), body.to_vec());
                        return Ok(json_response(
                            StatusCode::OK,
                            &format!(r#"{{"id":"{id}","size":"{size}"}}"#),
                            None,
                        ));
                    }
                    6 => {
                        return Ok(json_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            r#"{"error":{"code":429,"errors":[{"reason":"rateLimitExceeded"}]}}"#,
                            None,
                        ));
                    }
                    _ => {}
                }
            }
        }

        panic!("unexpected Drive request: {method} {uri}");
    });

    let gdrive_store = Arc::new(
        OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig {
                requests_per_sec: 100_000.0,
                burst_capacity: 100_000.0,
                max_retries: 3,
                base_backoff: Duration::from_millis(2),
                max_backoff: Duration::from_millis(10),
                cost_model: QuotaCostModel::GdriveQuotaUnits,
                recovery_rate_per_sec: 0.04,
            },
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport)),
            local_db_path: None,
            path_cache_capacity: None,
        })
        .unwrap(),
    );

    // Scenario 1: 429 during full PUT -> ZERO full-body transport replay, 1 probe -> 308 ->
    // resume from 256 KiB-aligned offset 524_288 -> bit-exact payload on server.
    state.lock().scenario = 1;
    gdrive_store
        .put_bytes("packs/000001_s1.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        assert_eq!(s.generate_ids_calls, 1);
        assert_eq!(s.init_ids_seen, vec![Some("pregen-1".to_string())]);
        assert_eq!(
            s.put_data_calls.len(),
            2,
            "expected exactly 1 initial PUT + 1 offset-resumed PUT (zero blind 429 replay)"
        );
        assert_eq!(s.put_data_calls[0].2, PAYLOAD_LEN);
        assert_eq!(
            s.put_data_calls[0].1.as_deref(),
            Some(&format!("bytes 0-{}/{PAYLOAD_LEN}", PAYLOAD_LEN - 1) as &str),
            "initial resumable PUT at offset 0 must include Content-Range"
        );
        assert_eq!(s.put_data_calls[1].2, PAYLOAD_LEN - 524_288);
        assert_eq!(s.probe_calls.len(), 1);
        assert_eq!(
            s.probe_calls[0].1.as_deref(),
            Some(&format!("bytes */{PAYLOAD_LEN}") as &str)
        );
        assert_eq!(
            s.files.get("pregen-1").unwrap().as_slice(),
            payload.as_ref()
        );
    }

    // Scenario 2: dropped-200 transport reset -> 0-byte probe gets 200 OK -> zero re-upload,
    // zero duplicate, consumes pregen-2 from pool with 0 extra generateIds calls, and caches ID!
    {
        let mut s = state.lock();
        s.scenario = 2;
        s.scenario_step = 0;
        s.init_ids_seen.clear();
        s.put_data_calls.clear();
        s.probe_calls.clear();
    }
    gdrive_store
        .put_bytes("packs/000001_s2.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        assert_eq!(
            s.generate_ids_calls, 1,
            "must reuse pooled pre-generated IDs"
        );
        assert_eq!(s.init_ids_seen, vec![Some("pregen-2".to_string())]);
        assert_eq!(
            s.put_data_calls.len(),
            1,
            "dropped-200 recovery must NOT re-upload payload bytes"
        );
        assert_eq!(s.probe_calls.len(), 1);
    }
    let _ = gdrive_store
        .get_range("packs/000001_s2.bpack", 0..16)
        .await
        .unwrap();
    assert!(
        state
            .lock()
            .media_get_uris
            .iter()
            .any(|u| u.contains("/files/pregen-2?alt=media")),
        "path_cache must record file ID from dropped-200 probe"
    );

    // Scenario 3: 503 on PUT -> probe gets 404 expired session -> re-init with SAME pregen-3 ID!
    {
        let mut s = state.lock();
        s.scenario = 3;
        s.scenario_step = 0;
        s.init_ids_seen.clear();
        s.put_data_calls.clear();
        s.probe_calls.clear();
    }
    gdrive_store
        .put_bytes("packs/000001_s3.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        assert_eq!(
            s.init_ids_seen,
            vec![Some("pregen-3".to_string()), Some("pregen-3".to_string())],
            "404 session re-init MUST reuse the exact same pre-generated file ID"
        );
        assert_eq!(s.probe_calls.len(), 1);
        assert_eq!(
            s.files.get("pregen-3").unwrap().as_slice(),
            payload.as_ref()
        );
    }

    // Scenario 4: dropped PUT that actually committed -> probe gets 410 -> re-init with SAME
    // pregen-4 gets 409 Conflict -> client verifies metadata size/trashed and returns Ok (0 dup)!
    {
        let mut s = state.lock();
        s.scenario = 4;
        s.scenario_step = 0;
        s.init_ids_seen.clear();
        s.put_data_calls.clear();
        s.probe_calls.clear();
    }
    gdrive_store
        .put_bytes("packs/000001_s4.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        assert_eq!(
            s.init_ids_seen,
            vec![Some("pregen-4".to_string()), Some("pregen-4".to_string())],
        );
        assert_eq!(
            s.put_data_calls.len(),
            1,
            "409 conflict verification must complete without re-uploading payload"
        );
    }

    // Scenario 5: clean fallback when `files.generateIds` returns 501 (latched off after 1 try).
    {
        let mut s = state.lock();
        s.scenario = 5;
        s.scenario_step = 0;
        s.init_ids_seen.clear();
        s.put_data_calls.clear();
    }
    // Consume the last pooled ID (`pregen-5`) first, then next two uploads hit 501 -> latch off.
    gdrive_store
        .put_bytes("packs/000001_s5a.bpack", payload.clone())
        .await
        .unwrap();
    gdrive_store
        .put_bytes("packs/000001_s5b.bpack", payload.clone())
        .await
        .unwrap();
    gdrive_store
        .put_bytes("packs/000001_s5c.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        assert_eq!(
            s.generate_ids_calls, 2,
            "generateIds must be latched off after 501 fallback"
        );
        assert_eq!(
            s.init_ids_seen,
            vec![Some("pregen-5".to_string()), None, None],
        );
    }

    // Scenario 6: Persistent 429/503 exhausts single-layer resumable recovery (`max_retries = 3`),
    // and Packer MUST NOT amplify retries (`1` initial data PUT + `3` 0-byte probes, NOT `4x`!).
    {
        let mut s = state.lock();
        s.scenario = 6;
        s.scenario_step = 0;
        s.init_ids_seen.clear();
        s.put_data_calls.clear();
        s.probe_calls.clear();
    }
    let tmp = tempdir().unwrap();
    let vol_id = VolumeId::from_uuid(Uuid::from_bytes([0x93; 16]));
    let master = MasterKey::from_bytes([0x93; 32]);
    let keys = VolumeKeys::derive(&master, &vol_id);
    let clock = Arc::new(ManualClock::new(2_000_000_000_000));
    init_meta_db(
        &tmp.path().join("meta.db"),
        vol_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    init_local_db(&tmp.path().join("local.db"), Uuid::new_v4(), clock.now_ns()).unwrap();
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys,
            clock,
            DEFAULT_SEAL_DEBOUNCE_NS,
            gdrive_store.clone(),
            SpaceManagerConfig {
                cache_max_bytes: 128 * 1024 * 1024,
                host_free_floor_bytes: 5 * 1024 * 1024 * 1024,
                host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
            },
        )
        .unwrap(),
    );
    // Write incompressible > 5 MiB payload so the encoded `.bpack` takes the resumable PUT path.
    let mut rng = StdRng::seed_from_u64(93);
    let mut big_incompressible = vec![0u8; 5 * 1024 * 1024 + 512 * 1024];
    rng.fill_bytes(&mut big_incompressible);
    let (_attr, open) = vfs
        .create(
            ROOT_INODE,
            b"big_resumable.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    vfs.write(open.fh, 0, &big_incompressible).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let packer = Packer::new(
        vfs,
        gdrive_store,
        PackerConfig {
            max_upload_retries: 3,
            retry_base_backoff: Duration::from_millis(2),
            host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
            ..PackerConfig::default()
        },
    );
    let err = packer.flush().await.unwrap_err();
    assert!(
        matches!(
            err,
            bottomless_core::packer::PackerError::Remote(
                RemoteError::Backend(_) | RemoteError::RateLimited { .. }
            )
        ),
        "expected exhausted Backend/RateLimited error, got {err:?}"
    );
    {
        let s = state.lock();
        assert_eq!(
            s.put_data_calls.len(),
            1,
            "exhausted resumable recovery must NOT be amplified by Packer into multiple full-body PUTs"
        );
        assert_eq!(
            s.probe_calls.len(),
            3,
            "expected exactly max_retries=3 0-byte status probes"
        );
    }
}

#[tokio::test]
async fn gdrive_resumable_negative_409_strict_2xx_308_no_range_401_refresh_and_shared_drive() {
    use http::header::{AUTHORIZATION, CONTENT_RANGE, LOCATION};

    const PAYLOAD_LEN: usize = 5 * 1024 * 1024 + 256 * 1024; // 5.25 MiB (> 5 MiB multipart cap)
    let payload = Bytes::from(vec![0x5Au8; PAYLOAD_LEN]);

    #[derive(Clone, Copy)]
    enum Mode {
        ConflictMissingSize,
        ConflictWrongSize,
        ConflictTrashed,
        ConflictWrongName,
        ConflictWrongParent,
        Upload409TransientNotFoundThenProbe200,
        Resume308WithoutRangeHeader,
        Ok200EmptyBody,
        Ok200NonJsonHtml,
        Ok200MismatchedSize,
        MidUpload401Refresh,
        SharedDrive400Fallback,
    }

    struct NegState {
        mode: Mode,
        step: usize,
        token_fetches: usize,
        generate_ids_calls: usize,
        init_ids_seen: Vec<Option<String>>,
        init_auth_headers: Vec<Option<String>>,
        put_content_ranges: Vec<Option<String>>,
        probe_count: usize,
        active_id: String,
        session_seq: usize,
    }

    let state = Arc::new(Mutex::new(NegState {
        mode: Mode::ConflictMissingSize,
        step: 0,
        token_fetches: 0,
        generate_ids_calls: 0,
        init_ids_seen: Vec::new(),
        init_auth_headers: Vec::new(),
        put_content_ranges: Vec::new(),
        probe_count: 0,
        active_id: String::new(),
        session_seq: 0,
    }));
    let st = state.clone();

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        let headers = req.headers().clone();
        let body = req.into_body().to_bytes();

        let mut s = st.lock();

        if uri.contains("oauth2.googleapis.com/token") {
            s.token_fetches += 1;
            let tok = format!("tok-{}", s.token_fetches);
            return Ok(json_response(
                StatusCode::OK,
                &format!(r#"{{"access_token":"{tok}","expires_in":3600}}"#),
                None,
            ));
        }

        if method == Method::GET && uri.contains("/files/generateIds") {
            s.generate_ids_calls += 1;
            return Ok(json_response(
                StatusCode::OK,
                r#"{"ids":["ng-1","ng-2","ng-3","ng-4","ng-5","ng-6","ng-7","ng-8","ng-9","ng-10","ng-11","ng-12"]}"#,
                None,
            ));
        }

        if method == Method::GET && uri.contains("/drive/v3/files?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"files":[{"id":"packs-folder","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                None,
            ));
        }

        if method == Method::GET && uri.contains("fields=id,name,parents,size,trashed") {
            let id = uri
                .split("/files/")
                .nth(1)
                .and_then(|r| r.split('?').next())
                .unwrap_or("")
                .to_string();
            return match s.mode {
                Mode::ConflictMissingSize => Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"id":"{id}","name":"neg.bpack","parents":["packs-folder"],"trashed":false}}"#
                    ),
                    None,
                )),
                Mode::ConflictWrongSize => Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"id":"{id}","name":"neg.bpack","parents":["packs-folder"],"size":"123","trashed":false}}"#
                    ),
                    None,
                )),
                Mode::ConflictTrashed => Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"id":"{id}","name":"neg.bpack","parents":["packs-folder"],"size":"{PAYLOAD_LEN}","trashed":true}}"#
                    ),
                    None,
                )),
                Mode::ConflictWrongName => Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"id":"{id}","name":"other.bpack","parents":["packs-folder"],"size":"{PAYLOAD_LEN}","trashed":false}}"#
                    ),
                    None,
                )),
                Mode::ConflictWrongParent => Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"id":"{id}","name":"neg.bpack","parents":["wrong-folder"],"size":"{PAYLOAD_LEN}","trashed":false}}"#
                    ),
                    None,
                )),
                Mode::Upload409TransientNotFoundThenProbe200 => Ok(json_response(
                    StatusCode::NOT_FOUND,
                    r#"{"error":{"code":404,"message":"not yet finalized"}}"#,
                    None,
                )),
                _ => panic!("unexpected pregen verify GET"),
            };
        }

        if method == Method::POST && uri.contains("uploadType=resumable") {
            let meta: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let req_id = meta.get("id").and_then(|v| v.as_str()).map(str::to_string);
            s.init_ids_seen.push(req_id.clone());
            s.init_auth_headers.push(
                headers
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
            );

            match s.mode {
                Mode::ConflictMissingSize
                | Mode::ConflictWrongSize
                | Mode::ConflictTrashed
                | Mode::ConflictWrongName
                | Mode::ConflictWrongParent => {
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        r#"{"error":{"code":409,"message":"already exists"}}"#,
                        None,
                    ));
                }
                Mode::SharedDrive400Fallback if req_id.is_some() => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        r#"{"error":{"code":400,"message":"Pre-generated IDs not supported on Shared Drives"}}"#,
                        None,
                    ));
                }
                _ => {}
            }

            s.session_seq += 1;
            s.active_id = req_id.unwrap_or_else(|| format!("sd-server-{}", s.session_seq));
            let loc = format!(
                "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=neg-{}",
                s.session_seq
            );
            let resp_body = HttpBody::new(
                futures::stream::iter(std::iter::once(Ok(Buffer::new()))),
                Some(0),
            );
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(LOCATION, loc)
                .body(resp_body)
                .unwrap());
        }

        if method == Method::PUT && uri.contains("upload_id=") {
            let cr = headers
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let is_probe =
                body.is_empty() && cr.as_deref().is_some_and(|v| v.starts_with("bytes */"));

            if is_probe {
                s.probe_count += 1;
                return match s.mode {
                    Mode::Upload409TransientNotFoundThenProbe200 => {
                        let id = s.active_id.clone();
                        Ok(json_response(
                            StatusCode::OK,
                            &format!(r#"{{"id":"{id}","size":"{PAYLOAD_LEN}"}}"#),
                            None,
                        ))
                    }
                    Mode::Resume308WithoutRangeHeader => {
                        let resp_body = HttpBody::new(
                            futures::stream::iter(std::iter::once(Ok(Buffer::new()))),
                            Some(0),
                        );
                        Ok(Response::builder()
                            .status(StatusCode::from_u16(308).unwrap())
                            .body(resp_body)
                            .unwrap())
                    }
                    _ => panic!("unexpected probe"),
                };
            }

            s.put_content_ranges.push(cr);
            let id = s.active_id.clone();
            return match s.mode {
                Mode::Upload409TransientNotFoundThenProbe200 => Ok(json_response(
                    StatusCode::CONFLICT,
                    r#"{"error":{"code":409,"message":"scotty in-flight lock"}}"#,
                    None,
                )),
                Mode::Resume308WithoutRangeHeader => {
                    if s.step == 0 {
                        s.step = 1;
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
                            None,
                        ));
                    }
                    Ok(json_response(
                        StatusCode::OK,
                        &format!(r#"{{"id":"{id}","size":"{PAYLOAD_LEN}"}}"#),
                        None,
                    ))
                }
                Mode::Ok200EmptyBody => Ok(bytes_response(StatusCode::OK, Vec::new())),
                Mode::Ok200NonJsonHtml => Ok(bytes_response(
                    StatusCode::OK,
                    b"<html>captive portal</html>".to_vec(),
                )),
                Mode::Ok200MismatchedSize => Ok(json_response(
                    StatusCode::OK,
                    &format!(r#"{{"id":"{id}","size":"999"}}"#),
                    None,
                )),
                Mode::MidUpload401Refresh => {
                    if s.step == 0 {
                        s.step = 1;
                        return Ok(json_response(
                            StatusCode::UNAUTHORIZED,
                            r#"{"error":{"code":401,"message":"Invalid Credentials"}}"#,
                            None,
                        ));
                    }
                    Ok(json_response(
                        StatusCode::OK,
                        &format!(r#"{{"id":"{id}","size":"{PAYLOAD_LEN}"}}"#),
                        None,
                    ))
                }
                Mode::SharedDrive400Fallback => Ok(json_response(
                    StatusCode::OK,
                    &format!(r#"{{"id":"{id}","size":"{PAYLOAD_LEN}"}}"#),
                    None,
                )),
                _ => panic!("unexpected PUT"),
            };
        }

        panic!("unexpected request: {method} {uri}");
    });

    let store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/".to_string(),
        credentials: test_gdrive_credentials(),
        limiter: PriorityLimiterConfig {
            requests_per_sec: 100_000.0,
            burst_capacity: 100_000.0,
            max_retries: 3,
            base_backoff: Duration::from_millis(2),
            max_backoff: Duration::from_millis(10),
            cost_model: QuotaCostModel::GdriveQuotaUnits,
            recovery_rate_per_sec: 0.04,
        },
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(transport)),
        local_db_path: None,
        path_cache_capacity: None,
    })
    .unwrap();

    // (a1) Strict 409 verification: missing size, wrong size, trashed, wrong name, wrong parent -> AlreadyExists.
    for mode in [
        Mode::ConflictMissingSize,
        Mode::ConflictWrongSize,
        Mode::ConflictTrashed,
        Mode::ConflictWrongName,
        Mode::ConflictWrongParent,
    ] {
        state.lock().mode = mode;
        let err = store
            .put_bytes("packs/neg.bpack", payload.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(err, RemoteError::AlreadyExists(_)),
            "strict 409 verification must reject mismatched/missing metadata with AlreadyExists, got {err:?}"
        );
    }

    // (a2) Upload 409 with 404 lookup (Scotty in-flight lock) -> retries via Probe -> 200 OK.
    {
        let mut s = state.lock();
        s.mode = Mode::Upload409TransientNotFoundThenProbe200;
        s.step = 0;
        s.probe_count = 0;
    }
    store
        .put_bytes("packs/neg_409_transient.bpack", payload.clone())
        .await
        .unwrap();
    assert_eq!(state.lock().probe_count, 1);

    // (b) 308 with no Range header resumes from offset 0 (`Content-Range: bytes 0-<last>/<total>`).
    {
        let mut s = state.lock();
        s.mode = Mode::Resume308WithoutRangeHeader;
        s.step = 0;
        s.probe_count = 0;
        s.put_content_ranges.clear();
    }
    store
        .put_bytes("packs/neg_308_no_range.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        let expected_cr = format!("bytes 0-{}/{PAYLOAD_LEN}", PAYLOAD_LEN - 1);
        assert_eq!(s.probe_count, 1);
        assert_eq!(
            s.put_content_ranges,
            vec![Some(expected_cr.clone()), Some(expected_cr)]
        );
    }

    // (c) 200 OK empty body, non-JSON HTML, or mismatched size MUST fail even when pregen_id is present!
    for mode in [
        Mode::Ok200EmptyBody,
        Mode::Ok200NonJsonHtml,
        Mode::Ok200MismatchedSize,
    ] {
        state.lock().mode = mode;
        let err = store
            .put_bytes("packs/neg_bad_200.bpack", payload.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(err, RemoteError::Backend(_)),
            "malformed/mismatched 200 OK must fail with Backend even with pregen_id, got {err:?}"
        );
    }

    // (d) Mid-upload 401 refreshes OAuth token, re-inits reusing SAME pregen_id, and completes.
    {
        let mut s = state.lock();
        s.mode = Mode::MidUpload401Refresh;
        s.step = 0;
        s.init_ids_seen.clear();
        s.init_auth_headers.clear();
    }
    let tokens_before = state.lock().token_fetches;
    store
        .put_bytes("packs/neg_401.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        assert_eq!(s.token_fetches, tokens_before + 1);
        assert_eq!(s.init_ids_seen.len(), 2);
        assert!(s.init_ids_seen[0].is_some());
        assert_eq!(
            s.init_ids_seen[0], s.init_ids_seen[1],
            "401 re-init must reuse the exact same pregen_id"
        );
        assert_ne!(
            s.init_auth_headers[0], s.init_auth_headers[1],
            "401 re-init must use freshly refreshed Bearer token"
        );
    }

    // (e) Shared Drive 400 on pregen_id retries once with pregen_id=None, latches off
    //     generateIds, clears pool, and subsequent upload sends pregen_id=None directly.
    {
        let mut s = state.lock();
        s.mode = Mode::SharedDrive400Fallback;
        s.step = 0;
        s.init_ids_seen.clear();
    }
    let gen_calls_before = state.lock().generate_ids_calls;
    store
        .put_bytes("packs/neg_sd_1.bpack", payload.clone())
        .await
        .unwrap();
    store
        .put_bytes("packs/neg_sd_2.bpack", payload.clone())
        .await
        .unwrap();
    {
        let s = state.lock();
        assert_eq!(
            s.generate_ids_calls, gen_calls_before,
            "Shared Drive fallback must latch off generateIds"
        );
        assert_eq!(s.init_ids_seen.len(), 3);
        assert!(s.init_ids_seen[0].is_some());
        assert_eq!(s.init_ids_seen[1], None);
        assert_eq!(s.init_ids_seen[2], None);
    }
}

// ---------------------------------------------------------------------------
// 7. Cached Google Drive ID deletion (duplicate IDs, 404, miss/ambiguity fallback, Lease bypass)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_list_caches_duplicate_ids_delete_consumes_without_list_and_bypasses_lease_cache() {
    #[derive(Default)]
    struct DriveDeleteState {
        deleted_ids: Vec<String>,
        list_queries: Vec<String>,
    }

    let state = Arc::new(Mutex::new(DriveDeleteState::default()));
    let state_cb = Arc::clone(&state);

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();

        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-del","expires_in":3600}"#,
                None,
            ));
        }

        if method == Method::DELETE {
            let path = req.uri().path();
            let id = path.rsplit('/').next().unwrap_or_default().to_string();
            state_cb.lock().deleted_ids.push(id.clone());
            if id == "gone-404-id" {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    r#"{"error":{"code":404,"message":"File not found"}}"#,
                    None,
                ));
            }
            return Ok(bytes_response(StatusCode::NO_CONTENT, Vec::new()));
        }

        if method == Method::POST && uri.contains("upload/drive/v3/files") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"id":"put-only-id-2"}"#,
                None,
            ));
        }

        if method == Method::GET && uri.contains("drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            let mut page_token = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                } else if k == "pageToken" {
                    page_token = v.into_owned();
                }
            }
            state_cb.lock().list_queries.push(q_param.clone());

            // Folder lookups
            if q_param.contains("name = 'wal'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-wal","name":"wal","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'meta'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-meta","name":"meta","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'leases'") && q_param.contains("'folder-meta' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-leases","name":"leases","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }

            // Paginated listing of `wal/` with duplicate IDs across pages + folder/file ambiguity.
            if q_param == "'folder-wal' in parents and trashed = false" {
                if page_token.is_empty() {
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{
                            "nextPageToken": "page-2",
                            "files": [
                                {"id":"dup-id-1","name":"0000000001.bwal","mimeType":"application/octet-stream"},
                                {"id":"gone-404-id","name":"0000000002.bwal","mimeType":"application/octet-stream"},
                                {"id":"ambig-folder-id","name":"ambig.bwal","mimeType":"application/vnd.google-apps.folder"}
                            ]
                        }"#,
                        None,
                    ));
                }
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{
                        "files": [
                            {"id":"dup-id-2","name":"0000000001.bwal","mimeType":"application/octet-stream"},
                            {"id":"ambig-file-id","name":"ambig.bwal","mimeType":"application/octet-stream"}
                        ]
                    }"#,
                    None,
                ));
            }

            if q_param.contains("name = 'packs'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'put_only.bpack'")
                && q_param.contains("'folder-packs' in parents")
            {
                // Drive holds both an earlier retry duplicate and the newly uploaded ID.
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"put-only-id-1","name":"put_only.bpack","mimeType":"application/octet-stream"},{"id":"put-only-id-2","name":"put_only.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }

            // Listing of `meta/leases/`
            if q_param == "'folder-leases' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"lease-id-1","name":"000001_test.json.enc","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }

            // Cache-miss / ambiguity / lease live lookups
            if q_param.contains("name = '0000000001.bwal'")
                && q_param.contains("'folder-wal' in parents")
            {
                // Already deleted on the first cached pass -> 0 matches.
                return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
            }
            if q_param.contains("name = 'uncached.bwal'")
                && q_param.contains("'folder-wal' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"uncached-id-1","name":"uncached.bwal","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'ambig.bwal'")
                && q_param.contains("'folder-wal' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"ambig-file-id","name":"ambig.bwal","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = '000001_test.json.enc'")
                && q_param.contains("'folder-leases' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"lease-id-1","name":"000001_test.json.enc","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }

            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }

        panic!("unexpected Drive request: {method} {uri}");
    });

    let store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/".to_string(),
        credentials: test_gdrive_credentials(),
        limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(transport.clone())),
        local_db_path: None,
        path_cache_capacity: None,
    })
    .unwrap();

    // 1. `list("wal/")` populates both duplicate IDs for `0000000001.bwal` across pages.
    let listed = store.list("wal/").await.unwrap();
    assert_eq!(listed.len(), 3);
    assert!(listed.contains(&"wal/0000000001.bwal".to_string()));
    assert!(listed.contains(&"wal/0000000002.bwal".to_string()));
    assert!(listed.contains(&"wal/ambig.bwal".to_string()));

    // 2. Deleting `wal/0000000001.bwal` consumes BOTH cached duplicate IDs with ZERO `files.list` calls.
    state.lock().list_queries.clear();
    state.lock().deleted_ids.clear();
    store.delete("wal/0000000001.bwal").await.unwrap();
    {
        let st = state.lock();
        assert!(
            st.list_queries.is_empty(),
            "cached delete must issue 0 files.list calls, got {:?}",
            st.list_queries
        );
        assert_eq!(
            st.deleted_ids,
            vec!["dup-id-1".to_string(), "dup-id-2".to_string()],
            "cached delete must delete all duplicate Drive file IDs sharing the path"
        );
    }

    // 3. Deleting `wal/0000000002.bwal` consumes cached ID and treats HTTP 404 as idempotent success.
    state.lock().list_queries.clear();
    state.lock().deleted_ids.clear();
    store.delete("wal/0000000002.bwal").await.unwrap();
    {
        let st = state.lock();
        assert!(st.list_queries.is_empty());
        assert_eq!(st.deleted_ids, vec!["gone-404-id".to_string()]);
    }

    // 4. Re-deleting `wal/0000000001.bwal` proves the entry was evicted (falls back to live lookup).
    state.lock().list_queries.clear();
    state.lock().deleted_ids.clear();
    store.delete("wal/0000000001.bwal").await.unwrap();
    {
        let st = state.lock();
        assert_eq!(
            st.list_queries.len(),
            1,
            "evicted path must fall back to live Drive lookup on subsequent delete"
        );
        assert!(st.deleted_ids.is_empty());
    }

    // 5. Cache miss (`wal/uncached.bwal`) and folder+file ambiguity (`wal/ambig.bwal`) fall back to
    //    live lookup and delete ONLY the file (never the folder!).
    state.lock().list_queries.clear();
    state.lock().deleted_ids.clear();
    store.delete("wal/uncached.bwal").await.unwrap();
    store.delete("wal/ambig.bwal").await.unwrap();
    {
        let st = state.lock();
        assert_eq!(st.list_queries.len(), 2);
        assert_eq!(
            st.deleted_ids,
            vec!["uncached-id-1".to_string(), "ambig-file-id".to_string()]
        );
    }

    // 6. ADR-0001/0007 + #138 guardrail: `meta/leases/*` files MUST NEVER use `path_cache`,
    //    while immutable ancestor folder `meta/leases` IS cached to avoid redundant folder walks.
    let leases = store.list("meta/leases/").await.unwrap();
    assert_eq!(leases, vec!["meta/leases/000001_test.json.enc".to_string()]);
    state.lock().list_queries.clear();
    state.lock().deleted_ids.clear();
    store
        .delete("meta/leases/000001_test.json.enc")
        .await
        .unwrap();
    {
        let st = state.lock();
        assert!(
            st.list_queries
                .iter()
                .any(|q| q.contains("name = '000001_test.json.enc'")),
            "meta/leases/* delete must bypass file cache and query Drive live; queries={:?}",
            st.list_queries
        );
        assert!(
            !st.list_queries
                .iter()
                .any(|q| q.contains("name = 'leases'")),
            "meta/leases ancestor folder ID should be reused from path_cache; queries={:?}",
            st.list_queries
        );
        assert_eq!(st.deleted_ids, vec!["lease-id-1".to_string()]);
    }

    // 7. Single-ID `put_bytes()` onto a cache miss MUST set `complete_for_delete = false` so
    //    subsequent `delete()` (e.g. PackGc Step 6 without a preceding `list()`) runs a live
    //    `files.list` lookup and deletes any hidden earlier retry duplicate too!
    store
        .put_bytes("packs/put_only.bpack", Bytes::from_static(b"pack-bytes"))
        .await
        .unwrap();
    state.lock().list_queries.clear();
    state.lock().deleted_ids.clear();
    store.delete("packs/put_only.bpack").await.unwrap();
    {
        let st = state.lock();
        assert!(
            st.list_queries
                .iter()
                .any(|q| q.contains("name = 'put_only.bpack'")),
            "put_bytes-only cache entry must fall back to live files.list on delete; queries={:?}",
            st.list_queries
        );
        assert_eq!(
            st.deleted_ids,
            vec!["put-only-id-1".to_string(), "put-only-id-2".to_string()],
            "live fallback must delete both hidden retry duplicate and newly uploaded ID"
        );
    }

    // 8. Concurrent `list()` overlapping with `put_bytes()` MUST detect `put_generation` /
    //    `in_flight_puts` overlap, union IDs, and set `complete_for_delete = false` so `delete()`
    //    runs a live `files.list` and deletes both the listed and concurrently uploaded IDs.
    {
        use tokio::sync::Notify;

        #[derive(Clone)]
        struct OverlapTransport {
            list_entered: Arc<Notify>,
            list_release: Arc<Notify>,
            list_queries: Arc<Mutex<Vec<String>>>,
            deleted_ids: Arc<Mutex<Vec<String>>>,
        }

        impl std::fmt::Debug for OverlapTransport {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("OverlapTransport").finish_non_exhaustive()
            }
        }

        impl HttpTransport for OverlapTransport {
            async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
                let method = req.method().clone();
                let uri = req.uri().to_string();
                if uri.contains("oauth2.googleapis.com/token") {
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{"access_token":"tok-ov","expires_in":3600}"#,
                        None,
                    ));
                }
                if method == Method::POST && uri.contains("upload/drive/v3/files") {
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{"id":"race-put-id"}"#,
                        None,
                    ));
                }
                if method == Method::DELETE {
                    let id = req
                        .uri()
                        .path()
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    self.deleted_ids.lock().push(id);
                    return Ok(bytes_response(StatusCode::NO_CONTENT, Vec::new()));
                }
                let query = req.uri().query().unwrap_or("");
                let mut q_param = String::new();
                for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                    if k == "q" {
                        q_param = v.into_owned();
                    }
                }
                self.list_queries.lock().push(q_param.clone());
                if q_param.contains("name = 'packs'")
                    && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
                {
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                        None,
                    ));
                }
                if q_param == "'folder-packs' in parents and trashed = false" {
                    // Pause mid-`list()` so `put_bytes()` overlaps completely.
                    self.list_entered.notify_waiters();
                    self.list_release.notified().await;
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{"files":[{"id":"race-list-id","name":"race.bpack","mimeType":"application/octet-stream"}]}"#,
                        None,
                    ));
                }
                if q_param.contains("name = 'race.bpack'") {
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{"files":[{"id":"race-list-id","name":"race.bpack","mimeType":"application/octet-stream"},{"id":"race-put-id","name":"race.bpack","mimeType":"application/octet-stream"}]}"#,
                        None,
                    ));
                }
                Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None))
            }
        }

        let ov = OverlapTransport {
            list_entered: Arc::new(Notify::new()),
            list_release: Arc::new(Notify::new()),
            list_queries: Arc::new(Mutex::new(Vec::new())),
            deleted_ids: Arc::new(Mutex::new(Vec::new())),
        };
        let ov_store = Arc::new(
            OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
                root: "/".to_string(),
                credentials: test_gdrive_credentials(),
                limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
                tls_policy: TlsPolicy::PreferPq,
                custom_transport: Some(HttpTransporter::new(ov.clone())),
                local_db_path: None,
                path_cache_capacity: None,
            })
            .unwrap(),
        );

        let list_entered = ov.list_entered.notified();
        let list_task = {
            let s = ov_store.clone();
            tokio::spawn(async move { s.list("packs/").await })
        };
        list_entered.await;

        // Upload completes while `list("packs/")` is in flight -> bumps `put_generation`.
        ov_store
            .put_bytes("packs/race.bpack", Bytes::from_static(b"raced"))
            .await
            .unwrap();
        ov.list_release.notify_waiters();
        let listed_race = list_task.await.unwrap().unwrap();
        assert_eq!(listed_race, vec!["packs/race.bpack".to_string()]);

        ov.list_queries.lock().clear();
        ov.deleted_ids.lock().clear();
        ov_store.delete("packs/race.bpack").await.unwrap();
        assert!(
            ov.list_queries
                .lock()
                .iter()
                .any(|q| q.contains("name = 'race.bpack'")),
            "list overlapping put_bytes must set complete_for_delete = false and trigger live lookup"
        );
        assert_eq!(
            *ov.deleted_ids.lock(),
            vec!["race-list-id".to_string(), "race-put-id".to_string()]
        );
    }

    // 9. When `path_cache` holds `complete_for_delete: true` (populated via `list()`), a subsequent
    //    `put_bytes()` that fails (e.g. HTTP 500 after server-side persistence of a duplicate) MUST
    //    have downgraded `complete_for_delete = false` at entry so `delete()` falls back to
    //    `files.list` and deletes both the original and failed-PUT duplicate IDs.
    {
        #[derive(Default)]
        struct FailedPutState {
            list_queries: Vec<String>,
            deleted_ids: Vec<String>,
        }
        let fp_state = Arc::new(Mutex::new(FailedPutState::default()));
        let fp_cb = Arc::clone(&fp_state);

        let fp_transport = ScriptedHttpTransport::new(move |req| {
            let method = req.method().clone();
            let uri = req.uri().to_string();
            if uri.contains("oauth2.googleapis.com/token") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"access_token":"tok-fp","expires_in":3600}"#,
                    None,
                ));
            }
            if method == Method::POST && uri.contains("upload/drive/v3/files") {
                // Simulate server persisting a duplicate before returning HTTP 500.
                return Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    r#"{"error":{"code":500,"message":"internal error after commit"}}"#,
                    None,
                ));
            }
            if method == Method::DELETE {
                let id = req
                    .uri()
                    .path()
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string();
                fp_cb.lock().deleted_ids.push(id);
                return Ok(bytes_response(StatusCode::NO_CONTENT, Vec::new()));
            }
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            fp_cb.lock().list_queries.push(q_param.clone());
            if q_param.contains("name = 'packs'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param == "'folder-packs' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"orig-id-1","name":"dup_after_err.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'dup_after_err.bpack'") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"orig-id-1","name":"dup_after_err.bpack","mimeType":"application/octet-stream"},{"id":"failed-put-dup-id","name":"dup_after_err.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None))
        });

        let fp_store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig {
                max_retries: 0,
                ..PriorityLimiterConfig::GDRIVE_DEFAULT
            },
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(fp_transport)),
            local_db_path: None,
            path_cache_capacity: None,
        })
        .unwrap();

        // Populate `path_cache` with `complete_for_delete: true`.
        let listed_fp = fp_store.list("packs/").await.unwrap();
        assert_eq!(listed_fp, vec!["packs/dup_after_err.bpack".to_string()]);

        // Subsequent `put_bytes()` fails after server-side persistence -> must downgrade cache entry.
        let put_err = fp_store
            .put_bytes(
                "packs/dup_after_err.bpack",
                Bytes::from_static(b"failed-dup"),
            )
            .await
            .unwrap_err();
        assert!(matches!(put_err, RemoteError::Backend(_)));

        fp_state.lock().list_queries.clear();
        fp_state.lock().deleted_ids.clear();
        fp_store.delete("packs/dup_after_err.bpack").await.unwrap();
        let st = fp_state.lock();
        assert!(
            st.list_queries
                .iter()
                .any(|q| q.contains("name = 'dup_after_err.bpack'")),
            "failed put_bytes must downgrade complete_for_delete so delete falls back to files.list; queries={:?}",
            st.list_queries
        );
        assert_eq!(
            st.deleted_ids,
            vec!["orig-id-1".to_string(), "failed-put-dup-id".to_string()]
        );
    }
}

// ---------------------------------------------------------------------------
// 10. Bounded RAM LRU eviction & folder retention (CS-03)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_path_cache_ram_lru_bounds_and_folder_retention() {
    #[derive(Default)]
    struct State {
        next_id: usize,
        list_queries: Vec<String>,
        media_ids: Vec<String>,
        file_ids: std::collections::HashMap<String, String>,
    }

    let state = Arc::new(Mutex::new(State::default()));
    let state_cb = Arc::clone(&state);

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-lru","expires_in":3600}"#,
                None,
            ));
        }
        if method == Method::POST && uri.contains("upload/drive/v3/files") {
            let body = req.into_body().to_bytes();
            let text = String::from_utf8_lossy(&body);
            let name = text
                .split("\"name\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .unwrap_or("unknown")
                .to_string();
            let mut st = state_cb.lock();
            st.next_id += 1;
            let id = format!("id-{name}-{}", st.next_id);
            st.file_ids.insert(name, id.clone());
            return Ok(json_response(
                StatusCode::OK,
                &format!(r#"{{"id":"{id}"}}"#),
                None,
            ));
        }
        if method == Method::GET && uri.contains("alt=media") {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            state_cb.lock().media_ids.push(id.clone());
            return Ok(bytes_response(
                StatusCode::PARTIAL_CONTENT,
                format!("data:{id}").into_bytes(),
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            let mut st = state_cb.lock();
            st.list_queries.push(q_param.clone());
            if q_param.contains("name = 'packs'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            for (name, id) in &st.file_ids {
                if q_param.contains(&format!("name = '{name}'")) {
                    return Ok(json_response(
                        StatusCode::OK,
                        &format!(
                            r#"{{"files":[{{"id":"{id}","name":"{name}","mimeType":"application/octet-stream"}}]}}"#
                        ),
                        None,
                    ));
                }
            }
            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }
        panic!("unexpected Drive request: {method} {uri}");
    });

    let store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/".to_string(),
        credentials: test_gdrive_credentials(),
        limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(transport)),
        local_db_path: None,
        path_cache_capacity: Some(3),
    })
    .unwrap();

    // Populate 3 Packs into a capacity-3 RAM LRU: order (LRU -> MRU) = p1, p2, p3.
    for name in ["p1.bpack", "p2.bpack", "p3.bpack"] {
        store
            .put_bytes(&format!("packs/{name}"), Bytes::from_static(b"pack-data"))
            .await
            .unwrap();
    }

    // Touch `p1` via Range-GET -> 0 files.list calls and promotes `p1` to MRU; `p2` is now LRU.
    state.lock().list_queries.clear();
    let _ = store.get_range("packs/p1.bpack", 0..8).await.unwrap();
    assert!(
        state.lock().list_queries.is_empty(),
        "in-cache p1 read must issue 0 files.list calls"
    );

    // Insert `p4` -> capacity-3 LRU MUST evict `p2` while retaining `p1`, `p3`, `p4` AND folder `packs`.
    store
        .put_bytes("packs/p4.bpack", Bytes::from_static(b"pack-data"))
        .await
        .unwrap();

    state.lock().list_queries.clear();
    for retained in ["p1.bpack", "p3.bpack", "p4.bpack"] {
        let _ = store
            .get_range(&format!("packs/{retained}"), 0..8)
            .await
            .unwrap();
    }
    assert!(
        state.lock().list_queries.is_empty(),
        "retained MRU entries p1/p3/p4 must hit RAM LRU with 0 files.list calls, got {:?}",
        state.lock().list_queries
    );

    // Reading evicted `p2` MUST issue a live `files.list` for `p2.bpack`, while folder `packs`
    // remains retained in the separate folder LRU (zero folder lookup queries).
    let _ = store.get_range("packs/p2.bpack", 0..8).await.unwrap();
    let queries = state.lock().list_queries.clone();
    assert_eq!(
        queries.len(),
        1,
        "evicted p2 must trigger exactly 1 files.list (for p2 only, not parent folder); got {queries:?}"
    );
    assert!(
        queries[0].contains("name = 'p2.bpack'"),
        "expected p2.bpack lookup, got {:?}",
        queries[0]
    );
}

// ---------------------------------------------------------------------------
// 11. Persistent local.db path cache, paginated changes.list delta sync,
//     410 recovery, transient error safety, scope isolation & delete safety
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_persistent_path_cache_reopen_changes_sync_and_invalidation() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Phase {
        Initial,
        ReopenDeltaSync,
        OtherScope,
        ExpiredToken410,
        Transient503,
    }

    struct State {
        phase: Phase,
        list_queries: Vec<String>,
        changes_queries: Vec<String>,
        start_token_calls: usize,
        media_ids: Vec<String>,
        deleted_ids: Vec<String>,
    }

    let state = Arc::new(Mutex::new(State {
        phase: Phase::Initial,
        list_queries: Vec::new(),
        changes_queries: Vec::new(),
        start_token_calls: 0,
        media_ids: Vec::new(),
        deleted_ids: Vec::new(),
    }));
    let state_cb = Arc::clone(&state);

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-persist","expires_in":3600}"#,
                None,
            ));
        }

        let phase = state_cb.lock().phase;

        if method == Method::GET && uri.contains("/drive/v3/files/root?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"id":"0AF-mydrive-root"}"#,
                None,
            ));
        }

        if method == Method::GET && uri.contains("/drive/v3/changes/startPageToken") {
            let mut st = state_cb.lock();
            st.start_token_calls += 1;
            let tok = match st.phase {
                Phase::Initial => "tok-1",
                Phase::OtherScope => "tok-vol-b",
                Phase::ExpiredToken410 => "tok-fresh",
                _ => "tok-other",
            };
            return Ok(json_response(
                StatusCode::OK,
                &format!(r#"{{"startPageToken":"{tok}"}}"#),
                None,
            ));
        }

        if method == Method::GET && uri.contains("/drive/v3/changes?") {
            let query = req.uri().query().unwrap_or("");
            let mut page_token = String::new();
            let mut spaces = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "pageToken" {
                    page_token = v.into_owned();
                } else if k == "spaces" {
                    spaces = v.into_owned();
                }
            }
            assert_eq!(spaces, "drive", "changes.list must include spaces=drive");
            state_cb.lock().changes_queries.push(page_token.clone());

            match phase {
                Phase::ReopenDeltaSync => {
                    if page_token == "tok-1" {
                        // Page 1: unchanged own-session p1 (must STAY cached!), removed p2,
                        // and trashed folder `meta/epochs/000001` (must invalidate subtree!).
                        return Ok(json_response(
                            StatusCode::OK,
                            r#"{
                                "nextPageToken": "delta-page-2",
                                "changes": [
                                    {
                                        "fileId": "id-p1",
                                        "removed": false,
                                        "file": {
                                            "id": "id-p1",
                                            "name": "p1.bpack",
                                            "parents": ["folder-packs"],
                                            "trashed": false,
                                            "mimeType": "application/octet-stream"
                                        }
                                    },
                                    {
                                        "fileId": "id-p2",
                                        "removed": true
                                    },
                                    {
                                        "fileId": "folder-ep1",
                                        "removed": false,
                                        "file": {
                                            "id": "folder-ep1",
                                            "name": "000001",
                                            "parents": ["folder-epochs"],
                                            "trashed": true,
                                            "mimeType": "application/vnd.google-apps.folder"
                                        }
                                    }
                                ]
                            }"#,
                            None,
                        ));
                    }
                    if page_token == "delta-page-2" {
                        // Page 2: renamed p3 (`p3.bpack` -> `p3_moved.bpack`) and colliding
                        // replacement `id-p5-replacement` created under `folder-packs`.
                        return Ok(json_response(
                            StatusCode::OK,
                            r#"{
                                "newStartPageToken": "tok-2",
                                "changes": [
                                    {
                                        "fileId": "id-p3",
                                        "removed": false,
                                        "file": {
                                            "id": "id-p3",
                                            "name": "p3_moved.bpack",
                                            "parents": ["folder-packs"],
                                            "trashed": false,
                                            "mimeType": "application/octet-stream"
                                        }
                                    },
                                    {
                                        "fileId": "id-p5-replacement",
                                        "removed": false,
                                        "file": {
                                            "id": "id-p5-replacement",
                                            "name": "p5_collide.bpack",
                                            "parents": ["folder-packs"],
                                            "trashed": false,
                                            "mimeType": "application/octet-stream"
                                        }
                                    }
                                ]
                            }"#,
                            None,
                        ));
                    }
                    panic!("unexpected changes.list pageToken '{page_token}'");
                }
                Phase::ExpiredToken410 => {
                    return Ok(json_response(
                        StatusCode::GONE,
                        r#"{"error":{"code":410,"message":"Start page token is no longer valid"}}"#,
                        None,
                    ));
                }
                Phase::Transient503 => {
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"error":{"code":503,"errors":[{"reason":"backendError"}]}}"#,
                        None,
                    ));
                }
                _ => panic!("unexpected changes.list in phase"),
            }
        }

        if method == Method::DELETE {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            state_cb.lock().deleted_ids.push(id);
            return Ok(bytes_response(StatusCode::NO_CONTENT, Vec::new()));
        }

        if method == Method::GET && uri.contains("alt=media") {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            state_cb.lock().media_ids.push(id.clone());
            return Ok(bytes_response(
                StatusCode::PARTIAL_CONTENT,
                format!("payload:{id}").into_bytes(),
            ));
        }

        if method == Method::GET && uri.contains("/drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            state_cb.lock().list_queries.push(q_param.clone());

            // Root & folder lookups
            if q_param.contains("name = 'vol-a'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-vol-a","name":"vol-a","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'vol-b'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-vol-b","name":"vol-b","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'packs'") && q_param.contains("'folder-vol-a' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'packs'") && q_param.contains("'folder-vol-b' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs-b","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'meta'") && q_param.contains("'folder-vol-a' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-meta","name":"meta","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'epochs'") && q_param.contains("'folder-meta' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-epochs","name":"epochs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = '000001'") && q_param.contains("'folder-epochs' in parents")
            {
                if phase == Phase::Initial {
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{"files":[{"id":"folder-ep1","name":"000001","mimeType":"application/vnd.google-apps.folder"}]}"#,
                        None,
                    ));
                }
                return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
            }

            // Full listings during Initial phase to populate `local.db`
            if q_param == "'folder-packs' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[
                        {"id":"id-p1","name":"p1.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p2","name":"p2.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p3","name":"p3.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p4","name":"p4_dup.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p5-old","name":"p5_collide.bpack","mimeType":"application/octet-stream"}
                    ]}"#,
                    None,
                ));
            }
            if q_param == "'folder-ep1' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-bwal-1","name":"0000000001.bwal","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }

            // Individual live lookups on misses/invalidations/delete fallback
            if q_param.contains("name = 'p1.bpack'")
                && q_param.contains("'folder-packs-b' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-p1-vol-b","name":"p1.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'p1.bpack'")
                && q_param.contains("'folder-packs' in parents")
            {
                let id = match phase {
                    Phase::ExpiredToken410 => "id-p1-v2",
                    Phase::Transient503 => "id-p1-v3",
                    _ => "id-p1",
                };
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{id}","name":"p1.bpack","mimeType":"application/octet-stream"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param.contains("name = 'p5_collide.bpack'") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-p5-replacement","name":"p5_collide.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'p4_dup.bpack'") {
                // External duplicate added while Volume was closed.
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[
                        {"id":"id-p4","name":"p4_dup.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p4-ext-dup","name":"p4_dup.bpack","mimeType":"application/octet-stream"}
                    ]}"#,
                    None,
                ));
            }

            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }

        panic!("unexpected Drive request: {method} {uri}");
    });

    let tmp = tempdir().unwrap();
    let local_db_path = tmp.path().join("local.db");
    // Initialize real `local.db` via `init_local_db` to verify schema + `local_state` coexistence.
    let _init_conn = init_local_db(&local_db_path, Uuid::new_v4(), 1_000).unwrap();
    drop(_init_conn);

    // Phase 1: Initial open seeds `startPageToken = "tok-1"` and persists folders & files.
    {
        let store1 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();

        let packs = store1.list("packs/").await.unwrap();
        assert_eq!(packs.len(), 5);
        let bwals = store1.list("meta/epochs/000001/").await.unwrap();
        assert_eq!(
            bwals,
            vec!["meta/epochs/000001/0000000001.bwal".to_string()]
        );
        assert_eq!(state.lock().start_token_calls, 1);
    }

    // Phase 2: Reopen runs 2-page `changes.list`, keeps unchanged `p1`, invalidates removed `p2`,
    // renamed `p3`, colliding `p5_collide`, and trashed folder subtree `meta/epochs/000001/*`.
    {
        let mut st = state.lock();
        st.phase = Phase::ReopenDeltaSync;
        st.list_queries.clear();
        st.changes_queries.clear();
        st.media_ids.clear();
        st.deleted_ids.clear();
    }
    {
        let store2 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();

        // Cold Pack Range-GET on unchanged `p1.bpack` -> 0 `files.list` RTTs!
        let p1_bytes = store2.get_range("packs/p1.bpack", 0..16).await.unwrap();
        assert_eq!(p1_bytes, b"payload:id-p1");
        {
            let st = state.lock();
            assert_eq!(
                st.changes_queries,
                vec!["tok-1".to_string(), "delta-page-2".to_string()],
                "reopen must paginate changes.list until newStartPageToken"
            );
            assert!(
                st.list_queries.is_empty(),
                "cold Pack Range-GET after reopen must issue 0 files.list calls; got {:?}",
                st.list_queries
            );
        }

        // Removed `p2` and renamed `p3` must have been invalidated -> live files.list -> NotFound.
        assert!(matches!(
            store2.get_range("packs/p2.bpack", 0..8).await,
            Err(RemoteError::NotFound(_))
        ));
        assert!(matches!(
            store2.get_range("packs/p3.bpack", 0..8).await,
            Err(RemoteError::NotFound(_))
        ));

        // Colliding replacement `p5_collide.bpack` must have been invalidated -> resolves `id-p5-replacement`.
        let p5_bytes = store2
            .get_range("packs/p5_collide.bpack", 0..32)
            .await
            .unwrap();
        assert_eq!(p5_bytes, b"payload:id-p5-replacement");

        // Trashed parent folder `meta/epochs/000001` must have invalidated its child `.bwal` too.
        state.lock().list_queries.clear();
        assert!(matches!(
            store2
                .get_range("meta/epochs/000001/0000000001.bwal", 0..8)
                .await,
            Err(RemoteError::NotFound(_))
        ));
        assert!(
            state
                .lock()
                .list_queries
                .iter()
                .any(|q| q.contains("name = '000001'")),
            "trashed folder invalidation must evict subtree so child re-resolves parent live; queries={:?}",
            state.lock().list_queries
        );

        // T3 #100 reload safety: `p4_dup.bpack` was persisted from a complete `list()` in store1,
        // but reloaded entries MUST have `complete_for_delete = false` so `delete()` runs live
        // `files.list` and removes BOTH `id-p4` and the external duplicate `id-p4-ext-dup`.
        state.lock().list_queries.clear();
        state.lock().deleted_ids.clear();
        store2.delete("packs/p4_dup.bpack").await.unwrap();
        {
            let st = state.lock();
            assert!(
                st.list_queries
                    .iter()
                    .any(|q| q.contains("name = 'p4_dup.bpack'")),
                "reloaded entry must force complete_for_delete=false on delete; queries={:?}",
                st.list_queries
            );
            assert_eq!(
                st.deleted_ids,
                vec!["id-p4".to_string(), "id-p4-ext-dup".to_string()]
            );
        }
    }

    // Phase 3: Scope isolation — `/vol-b` sharing the same `local.db` MUST NOT read `/vol-a`'s IDs.
    {
        let mut st = state.lock();
        st.phase = Phase::OtherScope;
        st.list_queries.clear();
        st.media_ids.clear();
    }
    {
        let store_b = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/vol-b".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();

        let b_bytes = store_b.get_range("packs/p1.bpack", 0..32).await.unwrap();
        assert_eq!(
            b_bytes, b"payload:id-p1-vol-b",
            "different Drive root scopes must never collide in local.db"
        );
    }

    // Phase 4: HTTP 410 Gone from `changes.list` clears stale `/vol-a` cache, re-seeds
    // `startPageToken = "tok-fresh"`, and falls back cleanly to on-demand `files.list`.
    {
        let mut st = state.lock();
        st.phase = Phase::ExpiredToken410;
        st.list_queries.clear();
        st.changes_queries.clear();
        st.media_ids.clear();
    }
    {
        let store3 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();

        let bytes = store3.get_range("packs/p1.bpack", 0..32).await.unwrap();
        assert_eq!(
            bytes, b"payload:id-p1-v2",
            "410 recovery must clear stale persisted id-p1 and re-resolve id-p1-v2 live"
        );
        assert_eq!(state.lock().changes_queries, vec!["tok-2".to_string()]);
        assert!(
            state
                .lock()
                .list_queries
                .iter()
                .any(|q| q.contains("name = 'p1.bpack'")),
            "410 recovery must fall back to live files.list"
        );

        let conn = open_local_db(&local_db_path).unwrap();
        let saved_tok: String = conn
            .query_row(
                "SELECT page_token FROM gdrive_change_state WHERE scope = '/vol-a/'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(saved_tok, "tok-fresh");
    }

    // Phase 5: Transient 503 during startup `changes.list` MUST bypass unverified persisted rows
    // rather than serving stale `id-p1-v2` without delta sync.
    {
        let mut st = state.lock();
        st.phase = Phase::Transient503;
        st.list_queries.clear();
        st.changes_queries.clear();
        st.media_ids.clear();
    }
    {
        let store4 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig {
                max_retries: 0,
                ..PriorityLimiterConfig::GDRIVE_DEFAULT
            },
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport)),
            local_db_path: Some(local_db_path),
            path_cache_capacity: Some(16),
        })
        .unwrap();

        let bytes = store4.get_range("packs/p1.bpack", 0..32).await.unwrap();
        assert_eq!(
            bytes, b"payload:id-p1-v3",
            "transient changes.list failure must bypass unverified persisted id-p1-v2 and resolve live"
        );
        assert!(
            !state.lock().media_ids.iter().any(|id| id == "id-p1-v2"),
            "must never download unverified stale id-p1-v2 when changes.list failed"
        );
    }
}

// ---------------------------------------------------------------------------
// 12. Live-Lease bypass (`ADR-0001`/`0007`) with poisoned persistent local.db
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_verify_lease_uncached_bypasses_persistent_cache_and_changes_list() {
    let tmp = tempdir().unwrap();
    let volume_id = VolumeId::new_v4();
    let master_key = MasterKey::generate();
    let keys = VolumeKeys::derive(&master_key, &volume_id);
    let clock = Arc::new(ManualClock::new(10_000));
    let holder_a = Uuid::new_v4();
    let holder_b = Uuid::new_v4();

    let local_db_path = tmp.path().join("local.db");
    let conn = init_local_db(&local_db_path, holder_a, clock.now_ns()).unwrap();

    // Poison `local.db` with stale `meta`, `meta/leases`, and `meta/leases/*` cache entries
    // plus a persisted `changes.list` token.
    let lease_a = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id: holder_a,
        acquired_at_ns: 10_000,
    };
    let (lease_a_path, lease_a_ct) = lease_a.encrypt(&keys).unwrap();
    let lease_a_name = lease_a_path.rsplit('/').next().unwrap().to_string();

    let lease_b = LeaseRecord {
        volume_id,
        epoch: 2,
        holder_id: holder_b,
        acquired_at_ns: 11_000,
    };
    let (lease_b_path, lease_b_ct) = lease_b.encrypt(&keys).unwrap();
    let lease_b_name = lease_b_path.rsplit('/').next().unwrap().to_string();

    conn.execute_batch(&format!(
        "INSERT INTO gdrive_change_state (scope, page_token, updated_at_ns)
             VALUES ('/', 'tok-poisoned', 10000);
         INSERT INTO gdrive_path_cache (scope, rel_path, file_id, is_folder, updated_at_ns)
             VALUES ('/', 'meta', 'poisoned-meta-folder', 1, 10000),
                    ('/', 'meta/leases', 'poisoned-leases-folder', 1, 10000),
                    ('/', '{lease_a_path}', 'poisoned-lease-a-id', 0, 10000);"
    ))
    .unwrap();
    drop(conn);

    #[derive(Default)]
    struct LeaseTransportState {
        list_queries: Vec<String>,
        changes_called: usize,
        media_ids: Vec<String>,
        active_leases_folder: String,
        stale_404_folder: Option<String>,
        stale_empty_folder: Option<String>,
        duplicate_leases_folders: bool,
    }

    let t_state = Arc::new(Mutex::new(LeaseTransportState {
        active_leases_folder: "live-leases-folder".to_string(),
        ..LeaseTransportState::default()
    }));
    let t_cb = Arc::clone(&t_state);
    let lease_a_name_cb = lease_a_name.clone();
    let lease_b_name_cb = lease_b_name.clone();
    let lease_a_ct_cb = lease_a_ct.clone();
    let lease_b_ct_cb = lease_b_ct.clone();

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-lease","expires_in":3600}"#,
                None,
            ));
        }
        if uri.contains("/drive/v3/changes") {
            t_cb.lock().changes_called += 1;
            panic!("verify_lease_uncached must NEVER invoke changes.list / startPageToken: {uri}");
        }
        if method == Method::GET && uri.contains("alt=media") {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            assert!(
                !id.starts_with("poisoned-"),
                "verify_lease_uncached must never read poisoned cached Lease file_id '{id}'"
            );
            t_cb.lock().media_ids.push(id.clone());
            if id == "live-lease-b-id" || id == "dup-lease-b-id" {
                return Ok(bytes_response(StatusCode::OK, lease_b_ct_cb.clone()));
            }
            if id == "live-lease-a-id" || id == "dup-lease-a-id" {
                return Ok(bytes_response(StatusCode::OK, lease_a_ct_cb.clone()));
            }
            return Ok(bytes_response(StatusCode::NOT_FOUND, Vec::new()));
        }
        if method == Method::GET && uri.contains("/drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            assert!(
                !q_param.contains("poisoned-"),
                "unsynced local.db must NEVER be trusted for Lease ancestor folders: {q_param}"
            );
            let (active_folder, stale_404, stale_empty, dup_folders) = {
                let mut st = t_cb.lock();
                st.list_queries.push(q_param.clone());
                (
                    st.active_leases_folder.clone(),
                    st.stale_404_folder.clone(),
                    st.stale_empty_folder.clone(),
                    st.duplicate_leases_folders,
                )
            };

            if let Some(ref f404) = stale_404
                && q_param.contains(&format!("'{f404}' in parents"))
            {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    r#"{"error":{"code":404,"message":"File not found"}}"#,
                    None,
                ));
            }
            if let Some(ref fempty) = stale_empty
                && q_param.contains(&format!("'{fempty}' in parents"))
            {
                return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
            }
            if q_param.contains("name = 'meta'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"live-meta-folder","name":"meta","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'leases'")
                && q_param.contains("'live-meta-folder' in parents")
            {
                if dup_folders {
                    return Ok(json_response(
                        StatusCode::OK,
                        r#"{"files":[
                            {"id":"dup-leases-1","name":"leases","mimeType":"application/vnd.google-apps.folder"},
                            {"id":"dup-leases-2","name":"leases","mimeType":"application/vnd.google-apps.folder"}
                        ]}"#,
                        None,
                    ));
                }
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{active_folder}","name":"leases","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param == "'dup-leases-1' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"dup-lease-a-id","name":"{lease_a_name_cb}","mimeType":"application/octet-stream"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param == "'dup-leases-2' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"dup-lease-b-id","name":"{lease_b_name_cb}","mimeType":"application/octet-stream"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param == format!("'{active_folder}' in parents and trashed = false") {
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[
                            {{"id":"live-lease-a-id","name":"{lease_a_name_cb}","mimeType":"application/octet-stream"}},
                            {{"id":"live-lease-b-id","name":"{lease_b_name_cb}","mimeType":"application/octet-stream"}}
                        ]}}"#
                    ),
                    None,
                ));
            }
            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }

        panic!("unexpected Drive request: {method} {uri}");
    });

    let remote: Arc<dyn RemoteStore> = Arc::new(
        OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport)),
            local_db_path: Some(local_db_path),
            path_cache_capacity: Some(16),
        })
        .unwrap(),
    );

    // 1. Unsynced poisoned `local.db` MUST NOT be trusted: resolves live from `"root"` (never
    //    querying `poisoned-*`), never calls `changes.list`, downloads `live-lease-b-id` directly
    //    by listed ID, and fences holder A.
    let lease_mgr =
        LeaseManager::open(tmp.path(), remote.clone(), volume_id, keys.clone(), clock).unwrap();
    let err = lease_mgr
        .verify_lease_uncached()
        .await
        .expect_err("epoch-2 holder B must fence epoch-1 holder A");
    match err {
        LeaseError::Fenced {
            local_epoch,
            winner_epoch,
            winner_holder,
        } => {
            assert_eq!(local_epoch, 1);
            assert_eq!(winner_epoch, 2);
            assert_eq!(winner_holder, holder_b);
        }
        other => panic!("expected LeaseError::Fenced, got {other:?}"),
    }

    {
        let st = t_state.lock();
        assert_eq!(st.changes_called, 0);
        assert!(
            st.list_queries
                .iter()
                .any(|q| q == "'live-leases-folder' in parents and trashed = false"),
            "verify_lease_uncached must resolve live meta/leases/; queries={:?}",
            st.list_queries
        );
        assert!(
            !st.list_queries
                .iter()
                .any(|q| q.contains(&format!("name = '{lease_b_name}'"))),
            "winning Lease object must download directly by listed fileId with 0 name lookup RTTs; queries={:?}",
            st.list_queries
        );
        assert_eq!(st.media_ids, vec!["live-lease-b-id".to_string()]);
    }

    // 2. Subsequent live verification reuses unambiguous RAM-cached `live-leases-folder` ID and
    //    executes in <= 2 RTTs total: 1 live `files.list` + 1 direct `GET /files/{id}?alt=media`.
    {
        let mut st = t_state.lock();
        st.list_queries.clear();
        st.media_ids.clear();
    }
    let winner = bottomless_core::lease::fetch_winning_lease(remote.as_ref(), volume_id, &keys)
        .await
        .unwrap();
    assert_eq!(winner.epoch, 2);
    assert_eq!(winner.holder_id, holder_b);
    {
        let st = t_state.lock();
        assert_eq!(
            st.list_queries,
            vec!["'live-leases-folder' in parents and trashed = false".to_string()],
            "warm cached meta/leases folder must run exactly 1 live files.list (0 ancestor walks)"
        );
        assert_eq!(
            st.media_ids,
            vec!["live-lease-b-id".to_string()],
            "warm verify must run exactly 1 direct media GET by listed fileId"
        );
    }

    // 3. Stale cached folder returning 404 self-heals from `"root"` to `live-leases-folder-v2`.
    {
        let mut st = t_state.lock();
        st.stale_404_folder = Some("live-leases-folder".to_string());
        st.active_leases_folder = "live-leases-folder-v2".to_string();
        st.list_queries.clear();
        st.media_ids.clear();
    }
    let w404 = bottomless_core::lease::fetch_winning_lease(remote.as_ref(), volume_id, &keys)
        .await
        .unwrap();
    assert_eq!(w404.epoch, 2);
    assert!(
        t_state
            .lock()
            .list_queries
            .iter()
            .any(|q| q == "'live-leases-folder-v2' in parents and trashed = false"),
        "404 stale folder ID must self-heal to live-leases-folder-v2"
    );

    // 4. Stale cached folder returning empty `200 {"files":[]}` self-heals to `live-leases-folder-v3`.
    {
        let mut st = t_state.lock();
        st.stale_404_folder = None;
        st.stale_empty_folder = Some("live-leases-folder-v2".to_string());
        st.active_leases_folder = "live-leases-folder-v3".to_string();
        st.list_queries.clear();
        st.media_ids.clear();
    }
    let wempty = bottomless_core::lease::fetch_winning_lease(remote.as_ref(), volume_id, &keys)
        .await
        .unwrap();
    assert_eq!(wempty.epoch, 2);
    assert!(
        t_state
            .lock()
            .list_queries
            .iter()
            .any(|q| q == "'live-leases-folder-v3' in parents and trashed = false"),
        "empty 200 stale folder ID must self-heal to live-leases-folder-v3"
    );

    // 5. Duplicate sibling `leases` folders (`dup-leases-1` with epoch 1, `dup-leases-2` with
    //    epoch 2): MUST enumerate ALL duplicate folders, discover epoch 2, and MUST NOT cache
    //    a single folder ID while duplicates exist.
    {
        let mut st = t_state.lock();
        st.stale_empty_folder = Some("live-leases-folder-v3".to_string());
        st.duplicate_leases_folders = true;
        st.list_queries.clear();
        st.media_ids.clear();
    }
    let wdup = bottomless_core::lease::fetch_winning_lease(remote.as_ref(), volume_id, &keys)
        .await
        .unwrap();
    assert_eq!(wdup.epoch, 2);
    assert_eq!(wdup.holder_id, holder_b);
    {
        let st = t_state.lock();
        assert!(
            st.list_queries
                .iter()
                .any(|q| q == "'dup-leases-1' in parents and trashed = false")
                && st
                    .list_queries
                    .iter()
                    .any(|q| q == "'dup-leases-2' in parents and trashed = false"),
            "duplicate sibling leases folders must both be listed; queries={:?}",
            st.list_queries
        );
        assert_eq!(st.media_ids, vec!["dup-lease-b-id".to_string()]);
    }
    // Second call under duplicate folders must NOT have cached a single ID.
    {
        let mut st = t_state.lock();
        st.list_queries.clear();
        st.media_ids.clear();
    }
    let wdup2 = bottomless_core::lease::fetch_winning_lease(remote.as_ref(), volume_id, &keys)
        .await
        .unwrap();
    assert_eq!(wdup2.epoch, 2);
    assert!(
        t_state
            .lock()
            .list_queries
            .iter()
            .any(|q| q == "'dup-leases-2' in parents and trashed = false"),
        "ambiguous duplicate leases folders must never cache a single folder ID"
    );
}

// ---------------------------------------------------------------------------
// 12b. Cold mount delta-validated L2 reuse, trashed manifest/folder eviction,
//      empty-changes preload skip, and AEAD-encrypted OAuth2 token cache
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_cold_mount_manifest_fast_path_empty_changes_and_encrypted_token_cache() {
    let tmp = tempdir().unwrap();
    let volume_id = VolumeId::new_v4();
    let master_key = MasterKey::generate();
    let keys = VolumeKeys::derive(&master_key, &volume_id);
    let holder_id = Uuid::new_v4();
    let local_db_path = tmp.path().join("local.db");
    let _init = init_local_db(&local_db_path, holder_id, 10_000).unwrap();
    drop(_init);

    let manifest = bottomless_core::manifest::VolumeManifest::new(
        volume_id,
        bottomless_core::vfs::CasePolicy::Sensitive,
        10_000,
        &keys,
    );
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let lease = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id,
        acquired_at_ns: 10_000,
    };
    let (lease_path_str, lease_ct) = lease.encrypt(&keys).unwrap();
    let lease_name = lease_path_str.rsplit('/').next().unwrap().to_string();

    #[derive(Default)]
    struct State {
        token_requests: usize,
        root_get_requests: usize,
        changes_requests: usize,
        changes_response_override: Option<String>,
        list_queries: Vec<String>,
        media_ids: Vec<String>,
        manifest_id: String,
        leases_folder_id: String,
        reject_token: Option<String>,
        next_token: String,
        next_expires_in: u64,
    }

    let state = Arc::new(Mutex::new(State {
        manifest_id: "id-vol-v1".to_string(),
        leases_folder_id: "folder-leases".to_string(),
        next_token: "ya29.secret-persistent-token-alpha".to_string(),
        next_expires_in: 3600,
        ..State::default()
    }));
    let st_cb = Arc::clone(&state);
    let manifest_bytes_cb = manifest_bytes.clone();
    let lease_name_cb = lease_name.clone();
    let lease_ct_cb = lease_ct.clone();

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            let mut st = st_cb.lock();
            st.token_requests += 1;
            let body = format!(
                r#"{{"access_token":"{}","expires_in":{}}}"#,
                st.next_token, st.next_expires_in
            );
            return Ok(json_response(StatusCode::OK, &body, None));
        }
        // Optional 401 simulation for revoked persisted token.
        if let Some(auth) = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let rejected = st_cb.lock().reject_token.clone();
            if let Some(bad) = rejected
                && auth == format!("Bearer {bad}")
            {
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":{"code":401,"message":"Invalid Credentials"}}"#,
                    None,
                ));
            }
        }
        if method == Method::GET && uri.contains("/drive/v3/files/root?") {
            st_cb.lock().root_get_requests += 1;
            return Ok(json_response(
                StatusCode::OK,
                r#"{"id":"0AF-cold-root"}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/changes/startPageToken") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"startPageToken":"tok-cold-1"}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/changes?") {
            let mut st = st_cb.lock();
            st.changes_requests += 1;
            let body = st.changes_response_override.take().unwrap_or_else(|| {
                r#"{"newStartPageToken":"tok-cold-2","changes":[]}"#.to_string()
            });
            return Ok(json_response(StatusCode::OK, &body, None));
        }
        if method == Method::GET && uri.contains("alt=media") {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            let mut st = st_cb.lock();
            st.media_ids.push(id.clone());
            // Simulate Drive's real behavior: trashed `id-vol-v1` would STILL return 200 OK if
            // queried directly without delta invalidation!
            if id == "id-vol-v1" || id == st.manifest_id {
                return Ok(bytes_response(StatusCode::OK, manifest_bytes_cb.clone()));
            }
            if id == "id-lease-1" || id == "id-lease-2" {
                return Ok(bytes_response(StatusCode::OK, lease_ct_cb.clone()));
            }
            if id == "id-pack-1" {
                return Ok(bytes_response(
                    StatusCode::PARTIAL_CONTENT,
                    b"pack-bytes".to_vec(),
                ));
            }
            return Ok(bytes_response(StatusCode::NOT_FOUND, Vec::new()));
        }
        if method == Method::GET && uri.contains("/drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            let mut st = st_cb.lock();
            st.list_queries.push(q_param.clone());
            if q_param.contains("name = 'bottomless'") && q_param.contains("'root' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-bottomless","name":"bottomless","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'vol1'")
                && q_param.contains("'folder-bottomless' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-vol1","name":"vol1","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'meta'") && q_param.contains("'folder-vol1' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-meta","name":"meta","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'leases'") && q_param.contains("'folder-meta' in parents") {
                let lid = st.leases_folder_id.clone();
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{lid}","name":"leases","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param.contains("name = 'packs'") && q_param.contains("'folder-vol1' in parents") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param == format!("'{}' in parents and trashed = false", st.leases_folder_id) {
                let file_id = if st.leases_folder_id == "folder-leases-v2" {
                    "id-lease-2"
                } else {
                    "id-lease-1"
                };
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{file_id}","name":"{lease_name_cb}","mimeType":"application/octet-stream"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param.contains("name = 'volume.json'")
                && q_param.contains("'folder-meta' in parents")
            {
                let mid = st.manifest_id.clone();
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{mid}","name":"volume.json","mimeType":"application/octet-stream"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param == "'folder-packs' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-pack-1","name":"p1.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }
        panic!("unexpected Drive request: {method} {uri}");
    });

    // Session 1: warm `local.db` path cache (`meta`, `meta/leases`, `meta/volume.json`,
    // `packs/p1.bpack`) and persist AEAD-encrypted OAuth2 access token.
    {
        let s1 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/bottomless/vol1".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        s1.prime_auth().await.unwrap();
        assert_eq!(s1.get("meta/volume.json").await.unwrap(), manifest_bytes);
        let w = bottomless_core::lease::fetch_winning_lease(&s1, volume_id, &keys)
            .await
            .unwrap();
        assert_eq!(w.epoch, 1);
        assert_eq!(s1.list("packs/").await.unwrap(), vec!["packs/p1.bpack"]);
        assert_eq!(state.lock().token_requests, 1);
    }

    // Security invariant: raw `local.db` (+ WAL) on disk MUST NOT contain plaintext access token.
    for suffix in ["local.db", "local.db-wal"] {
        let p = tmp.path().join(suffix);
        if let Ok(raw) = std::fs::read(&p) {
            assert!(
                !raw.windows(b"ya29.secret-persistent-token-alpha".len())
                    .any(|w| w == b"ya29.secret-persistent-token-alpha"),
                "{suffix} must never contain plaintext OAuth2 access token"
            );
        }
    }

    // Session 2 (warm cold-mount):
    // - `prime_auth()` reuses persisted encrypted token (0 OAuth RTTs), skips `files.get("root")`,
    //   and runs 1-RTT empty `changes.list` (skipping full SQLite preload) validating L2 rows.
    // - Parallel `get("meta/volume.json")` (1 RTT) + `fetch_winning_lease()` (2 RTTs) +
    //   `get_range("packs/p1.bpack")` (1 RTT) all hit validated L2 with 0 ancestor folder walks!
    {
        let mut st = state.lock();
        st.token_requests = 0;
        st.root_get_requests = 0;
        st.changes_requests = 0;
        st.list_queries.clear();
        st.media_ids.clear();
    }
    {
        let s2 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/bottomless/vol1".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();

        s2.prime_auth().await.unwrap();
        let (manifest_res, lease_res) = tokio::join!(
            s2.get("meta/volume.json"),
            bottomless_core::lease::fetch_winning_lease(&s2, volume_id, &keys),
        );
        assert_eq!(manifest_res.unwrap(), manifest_bytes);
        assert_eq!(lease_res.unwrap().epoch, 1);
        let pack = s2.get_range("packs/p1.bpack", 0..10).await.unwrap();
        assert_eq!(pack, b"pack-bytes");

        {
            let st = state.lock();
            assert_eq!(
                st.token_requests, 0,
                "warm mount must reuse unexpired persisted access token with 0 OAuth RTTs"
            );
            assert_eq!(
                st.root_get_requests, 0,
                "warm mount must reuse persisted opaque My Drive root ID with 0 /files/root calls"
            );
            assert_eq!(
                st.changes_requests, 1,
                "warm cold mount runs 1-RTT delta sync validating both manifest and Lease folders"
            );
            assert_eq!(
                st.list_queries,
                vec!["'folder-leases' in parents and trashed = false".to_string()],
                "cold mount + L2 pack read must execute only 1 live files.list (for meta/leases/); got {:?}",
                st.list_queries
            );
            assert_eq!(
                st.media_ids.len(),
                3,
                "cold mount + pack read must execute 3 media GETs (volume.json, Lease, pack); got {:?}",
                st.media_ids
            );
        }
    }

    // Session 3: trashed `id-vol-v1` (which would still return 200 OK on `alt=media`!) and
    // trashed `folder-leases` are BOTH evicted by `prime_auth()`'s `changes.list`, AND revoked
    // persisted token (401) refreshes cleanly!
    {
        let mut st = state.lock();
        st.manifest_id = "id-vol-v2".to_string();
        st.leases_folder_id = "folder-leases-v2".to_string();
        st.changes_response_override = Some(
            r#"{
                "newStartPageToken": "tok-cold-3",
                "changes": [
                    {
                        "fileId": "id-vol-v1",
                        "removed": false,
                        "file": {
                            "id": "id-vol-v1",
                            "name": "volume.json",
                            "parents": ["folder-meta"],
                            "trashed": true,
                            "mimeType": "application/octet-stream"
                        }
                    },
                    {
                        "fileId": "folder-leases",
                        "removed": false,
                        "file": {
                            "id": "folder-leases",
                            "name": "leases",
                            "parents": ["folder-meta"],
                            "trashed": true,
                            "mimeType": "application/vnd.google-apps.folder"
                        }
                    }
                ]
            }"#
            .to_string(),
        );
        st.reject_token = Some("ya29.secret-persistent-token-alpha".to_string());
        st.next_token = "ya29.refreshed-token-beta".to_string();
        st.next_expires_in = 60; // < 120s safety margin: must NOT be reused on Session 4!
        st.token_requests = 0;
        st.media_ids.clear();
        st.list_queries.clear();
    }
    {
        let s3 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/bottomless/vol1".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        s3.prime_auth().await.unwrap();
        let (got, lease_w) = tokio::join!(
            s3.get("meta/volume.json"),
            bottomless_core::lease::fetch_winning_lease(&s3, volume_id, &keys),
        );
        assert_eq!(got.unwrap(), manifest_bytes);
        assert_eq!(lease_w.unwrap().epoch, 1);
        let st = state.lock();
        assert_eq!(
            st.token_requests, 1,
            "401 on revoked persisted token must trigger 1 refresh"
        );
        assert!(
            !st.media_ids.iter().any(|id| id == "id-vol-v1"),
            "trashed id-vol-v1 must be evicted by changes.list before manifest read; got {:?}",
            st.media_ids
        );
        assert!(
            st.media_ids.iter().any(|id| id == "id-vol-v2"),
            "manifest read must resolve live to id-vol-v2; got {:?}",
            st.media_ids
        );
        assert!(
            st.media_ids.iter().any(|id| id == "id-lease-2"),
            "trashed folder-leases must be evicted and re-resolved to folder-leases-v2; got {:?}",
            st.media_ids
        );
    }

    // Session 4: short-lived (< 120s margin) token from Session 3 was not persisted for reuse,
    // so Session 4 must refresh once rather than reusing it.
    {
        let mut st = state.lock();
        st.reject_token = None;
        st.next_token = "ya29.refreshed-token-gamma".to_string();
        st.next_expires_in = 3600;
        st.token_requests = 0;
    }
    {
        let s4 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/bottomless/vol1".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport)),
            local_db_path: Some(local_db_path),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        s4.prime_auth().await.unwrap();
        assert_eq!(
            state.lock().token_requests,
            1,
            "token with < 120s remaining must not be reused across restarts"
        );
    }
}

// ---------------------------------------------------------------------------
// 13. Opaque My Drive root ID retention & root-level name collision invalidation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_root_mydrive_opaque_id_retention_and_collision_invalidation() {
    #[derive(Default)]
    struct State {
        reopened: bool,
        list_queries: Vec<String>,
        media_ids: Vec<String>,
        root_get_calls: usize,
    }

    let state = Arc::new(Mutex::new(State::default()));
    let state_cb = Arc::clone(&state);

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-mydrive","expires_in":3600}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/files/root?") {
            state_cb.lock().root_get_calls += 1;
            return Ok(json_response(
                StatusCode::OK,
                r#"{"id":"0AF-opaque-mydrive-root"}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/changes/startPageToken") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"startPageToken":"tok-md-1"}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/changes?") {
            // Google Drive API v3 returns the opaque My Drive root ID in `file.parents`,
            // NEVER literal `"root"`.
            // - `folder-packs` is unchanged under `0AF-opaque-mydrive-root` -> MUST BE RETAINED.
            // - `folder-meta-v2` collides by name `"meta"` under `0AF-opaque-mydrive-root` ->
            //   MUST INVALIDATE `"meta"` and its child `"meta/volume.json"`.
            return Ok(json_response(
                StatusCode::OK,
                r#"{
                    "newStartPageToken": "tok-md-2",
                    "changes": [
                        {
                            "fileId": "folder-packs",
                            "removed": false,
                            "file": {
                                "id": "folder-packs",
                                "name": "packs",
                                "parents": ["0AF-opaque-mydrive-root"],
                                "trashed": false,
                                "mimeType": "application/vnd.google-apps.folder"
                            }
                        },
                        {
                            "fileId": "folder-meta-v2",
                            "removed": false,
                            "file": {
                                "id": "folder-meta-v2",
                                "name": "meta",
                                "parents": ["0AF-opaque-mydrive-root"],
                                "trashed": false,
                                "mimeType": "application/vnd.google-apps.folder"
                            }
                        }
                    ]
                }"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("alt=media") {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            state_cb.lock().media_ids.push(id.clone());
            return Ok(bytes_response(
                StatusCode::OK,
                format!("body:{id}").into_bytes(),
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            let reopened = state_cb.lock().reopened;
            state_cb.lock().list_queries.push(q_param.clone());

            if q_param.contains("name = 'packs'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param == "'folder-packs' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-p1","name":"p1.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'meta'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                let folder_id = if reopened {
                    "folder-meta-v2"
                } else {
                    "folder-meta-v1"
                };
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{folder_id}","name":"meta","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param == "'folder-meta-v1' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-vol-v1","name":"volume.json","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'volume.json'")
                && q_param.contains("'folder-meta-v2' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-vol-v2","name":"volume.json","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }

        panic!("unexpected Drive request: {method} {uri}");
    });

    let tmp = tempdir().unwrap();
    let local_db_path = tmp.path().join("local.db");
    let _init = init_local_db(&local_db_path, Uuid::new_v4(), 1_000).unwrap();
    drop(_init);

    // Session 1: populate `packs/p1.bpack` and `meta/volume.json` under `root = "/"`.
    {
        let store1 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        assert_eq!(store1.list("packs/").await.unwrap(), vec!["packs/p1.bpack"]);
        assert_eq!(
            store1.list("meta/").await.unwrap(),
            vec!["meta/volume.json"]
        );
        assert_eq!(
            state.lock().root_get_calls,
            1,
            "initial seed must resolve canonical opaque My Drive root ID once"
        );
    }

    // Session 2: reopen — opaque My Drive root ID is persisted (0 extra `/files/root` RTTs),
    // `packs/p1.bpack` stays cached (0 `files.list`), and colliding `meta` invalidates subtree.
    {
        let mut st = state.lock();
        st.reopened = true;
        st.list_queries.clear();
        st.media_ids.clear();
        st.root_get_calls = 0;
    }
    {
        let store2 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport)),
            local_db_path: Some(local_db_path),
            path_cache_capacity: Some(16),
        })
        .unwrap();

        let p1 = store2.get_range("packs/p1.bpack", 0..16).await.unwrap();
        assert_eq!(p1, b"body:id-p1");
        {
            let st = state.lock();
            assert_eq!(
                st.root_get_calls, 0,
                "reopen must reuse persisted opaque My Drive root ID with 0 /files/root calls"
            );
            assert!(
                st.list_queries.is_empty(),
                "unchanged top-level folder under opaque My Drive root ID must stay cached; got {:?}",
                st.list_queries
            );
        }

        // Colliding root-level `meta` folder must have invalidated `meta` and `meta/volume.json`.
        let vol = store2.get("meta/volume.json").await.unwrap();
        assert_eq!(vol, b"body:id-vol-v2");
        assert!(
            state
                .lock()
                .list_queries
                .iter()
                .any(|q| q.contains("name = 'meta'")),
            "root-level name collision must invalidate cached meta folder; got {:?}",
            state.lock().list_queries
        );
    }
}

// ---------------------------------------------------------------------------
// 14. Root ancestor move, rename, and trash invalidation across scopes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_root_ancestor_move_rename_and_trash_wipes_scope() {
    #[derive(Clone, Copy)]
    enum Scenario {
        SeedSingle,
        MoveSingleRoot,
        SeedMulti,
        RenameMultiAncestor,
        TrashMultiAncestor,
    }

    struct State {
        scenario: Scenario,
        list_queries: Vec<String>,
        media_ids: Vec<String>,
    }

    let state = Arc::new(Mutex::new(State {
        scenario: Scenario::SeedSingle,
        list_queries: Vec::new(),
        media_ids: Vec::new(),
    }));
    let state_cb = Arc::clone(&state);

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-anc","expires_in":3600}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/files/root?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"id":"0AF-mydrive"}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/changes/startPageToken") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"startPageToken":"tok-anc-1"}"#,
                None,
            ));
        }
        let scenario = state_cb.lock().scenario;
        if method == Method::GET && uri.contains("/drive/v3/changes?") {
            let body = match scenario {
                Scenario::MoveSingleRoot => {
                    // `/vol-a` moved out of My Drive root into `folder-archive`.
                    r#"{
                        "newStartPageToken": "tok-anc-2",
                        "changes": [{
                            "fileId": "folder-vol-a-v1",
                            "removed": false,
                            "file": {
                                "id": "folder-vol-a-v1",
                                "name": "vol-a",
                                "parents": ["folder-archive"],
                                "trashed": false,
                                "mimeType": "application/vnd.google-apps.folder"
                            }
                        }]
                    }"#
                }
                Scenario::RenameMultiAncestor => {
                    // Intermediate ancestor `bottomless` renamed to `bottomless_old`.
                    r#"{
                        "newStartPageToken": "tok-anc-3",
                        "changes": [{
                            "fileId": "folder-bottomless-v1",
                            "removed": false,
                            "file": {
                                "id": "folder-bottomless-v1",
                                "name": "bottomless_old",
                                "parents": ["0AF-mydrive"],
                                "trashed": false,
                                "mimeType": "application/vnd.google-apps.folder"
                            }
                        }]
                    }"#
                }
                Scenario::TrashMultiAncestor => {
                    // Intermediate ancestor `bottomless` trashed.
                    r#"{
                        "newStartPageToken": "tok-anc-4",
                        "changes": [{
                            "fileId": "folder-bottomless-v2",
                            "removed": false,
                            "file": {
                                "id": "folder-bottomless-v2",
                                "name": "bottomless",
                                "parents": ["0AF-mydrive"],
                                "trashed": true,
                                "mimeType": "application/vnd.google-apps.folder"
                            }
                        }]
                    }"#
                }
                _ => r#"{"newStartPageToken":"tok-noop","changes":[]}"#,
            };
            return Ok(json_response(StatusCode::OK, body, None));
        }
        if method == Method::GET && uri.contains("alt=media") {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            state_cb.lock().media_ids.push(id.clone());
            return Ok(bytes_response(
                StatusCode::PARTIAL_CONTENT,
                format!("pack:{id}").into_bytes(),
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            state_cb.lock().list_queries.push(q_param.clone());

            // Single-segment root `/vol-a`
            if q_param.contains("name = 'vol-a'") && q_param.contains("'root' in parents") {
                let id = match scenario {
                    Scenario::SeedSingle => "folder-vol-a-v1",
                    _ => "folder-vol-a-v2",
                };
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{id}","name":"vol-a","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                    ),
                    None,
                ));
            }
            if q_param.contains("name = 'packs'")
                && q_param.contains("'folder-vol-a-v1' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs-s1","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param == "'folder-packs-s1' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-single-v1","name":"p1.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'packs'")
                && q_param.contains("'folder-vol-a-v2' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs-s2","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'p1.bpack'")
                && q_param.contains("'folder-packs-s2' in parents")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"id-single-v2","name":"p1.bpack","mimeType":"application/octet-stream"}]}"#,
                    None,
                ));
            }

            // Multi-segment root `/bottomless/vol-a`
            if q_param.contains("name = 'bottomless'") && q_param.contains("'root' in parents") {
                let id = match scenario {
                    Scenario::SeedMulti => "folder-bottomless-v1",
                    Scenario::RenameMultiAncestor => "folder-bottomless-v2",
                    Scenario::TrashMultiAncestor => "folder-bottomless-v3",
                    _ => "folder-bottomless-v1",
                };
                return Ok(json_response(
                    StatusCode::OK,
                    &format!(
                        r#"{{"files":[{{"id":"{id}","name":"bottomless","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                    ),
                    None,
                ));
            }
            for (ver, b_id, v_id, p_id, f_id) in [
                (
                    1,
                    "folder-bottomless-v1",
                    "folder-mvol-v1",
                    "folder-mpacks-v1",
                    "id-multi-v1",
                ),
                (
                    2,
                    "folder-bottomless-v2",
                    "folder-mvol-v2",
                    "folder-mpacks-v2",
                    "id-multi-v2",
                ),
                (
                    3,
                    "folder-bottomless-v3",
                    "folder-mvol-v3",
                    "folder-mpacks-v3",
                    "id-multi-v3",
                ),
            ] {
                let _ = ver;
                if q_param.contains("name = 'vol-a'")
                    && q_param.contains(&format!("'{b_id}' in parents"))
                {
                    return Ok(json_response(
                        StatusCode::OK,
                        &format!(
                            r#"{{"files":[{{"id":"{v_id}","name":"vol-a","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                        ),
                        None,
                    ));
                }
                if q_param.contains("name = 'packs'")
                    && q_param.contains(&format!("'{v_id}' in parents"))
                {
                    return Ok(json_response(
                        StatusCode::OK,
                        &format!(
                            r#"{{"files":[{{"id":"{p_id}","name":"packs","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                        ),
                        None,
                    ));
                }
                if q_param == format!("'{p_id}' in parents and trashed = false")
                    || (q_param.contains("name = 'p1.bpack'")
                        && q_param.contains(&format!("'{p_id}' in parents")))
                {
                    return Ok(json_response(
                        StatusCode::OK,
                        &format!(
                            r#"{{"files":[{{"id":"{f_id}","name":"p1.bpack","mimeType":"application/octet-stream"}}]}}"#
                        ),
                        None,
                    ));
                }
            }

            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }

        panic!("unexpected Drive request: {method} {uri}");
    });

    let tmp = tempdir().unwrap();
    let local_db_path = tmp.path().join("local.db");
    let _init = init_local_db(&local_db_path, Uuid::new_v4(), 1_000).unwrap();
    drop(_init);

    // 1. Single-segment `/vol-a` moved to `/archive/vol-a` -> entire scope wiped & re-resolved.
    {
        let s1 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        assert_eq!(s1.list("packs/").await.unwrap(), vec!["packs/p1.bpack"]);
    }
    state.lock().scenario = Scenario::MoveSingleRoot;
    state.lock().list_queries.clear();
    {
        let s2 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        let bytes = s2.get_range("packs/p1.bpack", 0..32).await.unwrap();
        assert_eq!(
            bytes, b"pack:id-single-v2",
            "moving /vol-a out of My Drive root must wipe scope and re-resolve live"
        );
    }

    // 2. Multi-segment `/bottomless/vol-a`: rename intermediate ancestor `bottomless` -> wipe.
    state.lock().scenario = Scenario::SeedMulti;
    {
        let m1 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/bottomless/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        assert_eq!(m1.list("packs/").await.unwrap(), vec!["packs/p1.bpack"]);
    }
    state.lock().scenario = Scenario::RenameMultiAncestor;
    {
        let m2 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/bottomless/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport.clone())),
            local_db_path: Some(local_db_path.clone()),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        let bytes = m2.get_range("packs/p1.bpack", 0..32).await.unwrap();
        assert_eq!(
            bytes, b"pack:id-multi-v2",
            "renaming intermediate ancestor 'bottomless' must wipe scope and re-resolve live"
        );
    }

    // 3. Multi-segment `/bottomless/vol-a`: trash intermediate ancestor `bottomless` -> wipe.
    state.lock().scenario = Scenario::TrashMultiAncestor;
    {
        let m3 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/bottomless/vol-a".to_string(),
            credentials: test_gdrive_credentials(),
            limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
            tls_policy: TlsPolicy::PreferPq,
            custom_transport: Some(HttpTransporter::new(transport)),
            local_db_path: Some(local_db_path),
            path_cache_capacity: Some(16),
        })
        .unwrap();
        let bytes = m3.get_range("packs/p1.bpack", 0..32).await.unwrap();
        assert_eq!(
            bytes, b"pack:id-multi-v3",
            "trashing intermediate ancestor 'bottomless' must wipe scope and re-resolve live"
        );
    }
}

// ---------------------------------------------------------------------------
// 15. RAM LRU eviction falls back to L2 local.db (0-RTT Range-GET) while
//     delete() still forces live files.list (`complete_for_delete = false`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_ram_lru_eviction_l2_local_db_hit_and_delete_live_fallback() {
    #[derive(Default)]
    struct State {
        list_queries: Vec<String>,
        media_ids: Vec<String>,
        deleted_ids: Vec<String>,
    }

    let state = Arc::new(Mutex::new(State::default()));
    let state_cb = Arc::clone(&state);

    let transport = ScriptedHttpTransport::new(move |req| {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"access_token":"tok-l2","expires_in":3600}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/files/root?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"id":"0AF-l2-root"}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/changes/startPageToken") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"startPageToken":"tok-l2-1"}"#,
                None,
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/changes?") {
            return Ok(json_response(
                StatusCode::OK,
                r#"{"newStartPageToken":"tok-l2-2","changes":[]}"#,
                None,
            ));
        }
        if method == Method::DELETE {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            state_cb.lock().deleted_ids.push(id);
            return Ok(bytes_response(StatusCode::NO_CONTENT, Vec::new()));
        }
        if method == Method::GET && uri.contains("alt=media") {
            let id = req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            state_cb.lock().media_ids.push(id.clone());
            return Ok(bytes_response(
                StatusCode::PARTIAL_CONTENT,
                format!("l2:{id}").into_bytes(),
            ));
        }
        if method == Method::GET && uri.contains("/drive/v3/files?") {
            let query = req.uri().query().unwrap_or("");
            let mut q_param = String::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "q" {
                    q_param = v.into_owned();
                }
            }
            state_cb.lock().list_queries.push(q_param.clone());
            if q_param.contains("name = 'packs'")
                && q_param.contains("mimeType = 'application/vnd.google-apps.folder'")
            {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[{"id":"folder-packs","name":"packs","mimeType":"application/vnd.google-apps.folder"}]}"#,
                    None,
                ));
            }
            if q_param == "'folder-packs' in parents and trashed = false" {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[
                        {"id":"id-p1","name":"p1.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p2","name":"p2.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p3","name":"p3.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p4","name":"p4.bpack","mimeType":"application/octet-stream"}
                    ]}"#,
                    None,
                ));
            }
            if q_param.contains("name = 'p1.bpack'") {
                return Ok(json_response(
                    StatusCode::OK,
                    r#"{"files":[
                        {"id":"id-p1","name":"p1.bpack","mimeType":"application/octet-stream"},
                        {"id":"id-p1-ext-dup","name":"p1.bpack","mimeType":"application/octet-stream"}
                    ]}"#,
                    None,
                ));
            }
            return Ok(json_response(StatusCode::OK, r#"{"files":[]}"#, None));
        }
        panic!("unexpected Drive request: {method} {uri}");
    });

    let tmp = tempdir().unwrap();
    let local_db_path = tmp.path().join("local.db");
    let _init = init_local_db(&local_db_path, Uuid::new_v4(), 1_000).unwrap();
    drop(_init);

    // Populate 4 Packs into a capacity-2 RAM LRU + `local.db`.
    // RAM LRU can hold at most 2 entries; all 4 persist in `local.db`.
    let store = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/".to_string(),
        credentials: test_gdrive_credentials(),
        limiter: PriorityLimiterConfig::GDRIVE_DEFAULT,
        tls_policy: TlsPolicy::PreferPq,
        custom_transport: Some(HttpTransporter::new(transport)),
        local_db_path: Some(local_db_path),
        path_cache_capacity: Some(2),
    })
    .unwrap();

    let listed = store.list("packs/").await.unwrap();
    assert_eq!(listed.len(), 4);

    // Read all 4 Packs (at least 2 were evicted from the capacity-2 RAM LRU):
    // EVERY read MUST hit L1 RAM or L2 `local.db` with ZERO `files.list` RTTs!
    state.lock().list_queries.clear();
    state.lock().media_ids.clear();
    for (name, expected_id) in [
        ("packs/p1.bpack", "id-p1"),
        ("packs/p2.bpack", "id-p2"),
        ("packs/p3.bpack", "id-p3"),
        ("packs/p4.bpack", "id-p4"),
        // Re-read p1 after p3/p4 evicted p1 from RAM LRU again -> L2 `local.db` hit!
        ("packs/p1.bpack", "id-p1"),
    ] {
        let got = store.get_range(name, 0..16).await.unwrap();
        assert_eq!(got, format!("l2:{expected_id}").into_bytes());
    }
    assert!(
        state.lock().list_queries.is_empty(),
        "RAM-evicted entries must fall back to L2 local.db with 0 files.list RTTs; got {:?}",
        state.lock().list_queries
    );

    // Deleting `packs/p1.bpack` (just promoted from L2 `local.db`, so `complete_for_delete = false`)
    // MUST still fall back to live `files.list` and delete both `id-p1` and `id-p1-ext-dup`.
    state.lock().list_queries.clear();
    state.lock().deleted_ids.clear();
    store.delete("packs/p1.bpack").await.unwrap();
    let st = state.lock();
    assert!(
        st.list_queries
            .iter()
            .any(|q| q.contains("name = 'p1.bpack'")),
        "L2-promoted entry must have complete_for_delete=false and run live files.list on delete; got {:?}",
        st.list_queries
    );
    assert_eq!(
        st.deleted_ids,
        vec!["id-p1".to_string(), "id-p1-ext-dup".to_string()]
    );
}

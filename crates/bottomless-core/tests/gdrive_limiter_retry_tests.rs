use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bottomless_core::circuit_breaker::BreakerState;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::gdrive_auth::GdriveCredentials;
use bottomless_core::hydrate::HydrateError;
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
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

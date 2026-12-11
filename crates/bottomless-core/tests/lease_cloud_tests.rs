use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::{AppConfig, KeyStoreConfig, VolumeConfig};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::gdrive_auth::{
    GDRIVE_SCOPE, GdriveAuthError, GdriveCredentials, LoopbackRedirectListener, PkceChallenge,
    build_authorization_url, delete_gdrive_credentials, exchange_authorization_code_default,
    gdrive_keystore_account, is_invalid_grant_error, load_gdrive_credentials,
    store_gdrive_credentials,
};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore, KeyfileKeyStore};
use bottomless_core::lease::{
    LeaseError, LeaseManager, acquire_next_epoch, epoch_prefix, lease_claim_path,
    read_local_lease_state, select_lease_winner,
};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::manifest::LeaseRecord;
use bottomless_core::packer::{Packer, PackerConfig, PackerError};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, GdriveStoreConfig, OpenDalRemoteStore,
    PriorityHttpTransport, PriorityLimiterConfig, RemoteError, RemoteLane, RemoteStore,
    S3StoreConfig, ensure_opendal_defaults, parse_retry_after_header, with_remote_lane,
};
use bottomless_core::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use opendal::{Buffer, HttpBody, HttpTransport, HttpTransporter};
use parking_lot::Mutex;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// In-process HTTP mock S3 server (path-style /{bucket}/{key})
// ---------------------------------------------------------------------------

struct MockS3State {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    reject_conditional_with_501: AtomicBool,
    reject_conditional_with_409: AtomicBool,
    put_requests: AtomicUsize,
}

struct MockS3Server {
    endpoint: String,
    state: Arc<MockS3State>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockS3Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(MockS3State {
            objects: Mutex::new(BTreeMap::new()),
            reject_conditional_with_501: AtomicBool::new(false),
            reject_conditional_with_409: AtomicBool::new(false),
            put_requests: AtomicUsize::new(0),
        });
        let server_state = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&server_state);
                tokio::spawn(async move {
                    let _ = handle_mock_s3_connection(&mut stream, st).await;
                });
            }
        });

        Self {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            state,
            handle,
        }
    }

    fn set_501_conditional(&self, enabled: bool) {
        self.state
            .reject_conditional_with_501
            .store(enabled, Ordering::SeqCst);
    }

    fn set_409_conditional(&self, enabled: bool) {
        self.state
            .reject_conditional_with_409
            .store(enabled, Ordering::SeqCst);
    }

    fn put_request_count(&self) -> usize {
        self.state.put_requests.load(Ordering::SeqCst)
    }

    fn s3_store(&self, bucket: &str, root: &str) -> OpenDalRemoteStore {
        let mut cfg = S3StoreConfig::new(bucket, root);
        cfg.endpoint = Some(self.endpoint.clone());
        cfg.region = Some("us-east-1".to_string());
        cfg.access_key_id = Some("test-access-key".to_string());
        cfg.secret_access_key = Some("test-secret-key".to_string());
        cfg.disable_config_load = true;
        OpenDalRemoteStore::from_s3_config(cfg).unwrap()
    }
}

async fn handle_mock_s3_connection(
    stream: &mut tokio::net::TcpStream,
    state: Arc<MockS3State>,
) -> std::io::Result<()> {
    // Handle HTTP/1.1 keep-alive connections cleanly across multiple requests.
    loop {
        let mut header_buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Ok(());
            }
            header_buf.push(byte[0]);
            if header_buf.len() >= 4 && &header_buf[header_buf.len() - 4..] == b"\r\n\r\n" {
                break;
            }
        }

        let header_str = String::from_utf8_lossy(&header_buf);
        let mut lines = header_str.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut req_parts = request_line.split_whitespace();
        let method = req_parts.next().unwrap_or("");
        let target = req_parts.next().unwrap_or("/");

        let mut content_length: usize = 0;
        let mut is_chunked = false;
        let mut if_none_match: Option<String> = None;
        let mut range_header: Option<String> = None;

        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k_low = k.trim().to_ascii_lowercase();
                let v_trim = v.trim();
                match k_low.as_str() {
                    "content-length" => content_length = v_trim.parse().unwrap_or(0),
                    "transfer-encoding" => {
                        if v_trim.to_ascii_lowercase().contains("chunked") {
                            is_chunked = true;
                        }
                    }
                    "if-none-match" => if_none_match = Some(v_trim.to_string()),
                    "range" => range_header = Some(v_trim.to_string()),
                    _ => {}
                }
            }
        }

        let body = if is_chunked {
            read_chunked_body(stream).await?
        } else if content_length > 0 {
            let mut body = vec![0u8; content_length];
            stream.read_exact(&mut body).await?;
            body
        } else {
            Vec::new()
        };

        let full_url = format!("http://127.0.0.1{target}");
        let parsed = url::Url::parse(&full_url).unwrap();
        let path_trimmed = parsed.path().trim_start_matches('/');
        let (bucket, key) = match path_trimmed.split_once('/') {
            Some((b, k)) => (b.to_string(), percent_decode(k)),
            None => (path_trimmed.to_string(), String::new()),
        };

        let is_list_v2 = method == "GET"
            && key.is_empty()
            && parsed
                .query_pairs()
                .any(|(k, v)| k == "list-type" && v == "2");

        let (status, content_type, extra_headers, resp_body): (&str, &str, Vec<String>, Vec<u8>) =
            if is_list_v2 {
                let prefix = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "prefix")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let delimiter = parsed
                    .query_pairs()
                    .find(|(k, _)| k == "delimiter")
                    .map(|(_, v)| v.into_owned());

                let objs = state.objects.lock();
                let mut xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
                );
                xml.push_str(&format!(
                    "<Name>{bucket}</Name><Prefix>{prefix}</Prefix><IsTruncated>false</IsTruncated>"
                ));
                let mut common_prefixes = std::collections::BTreeSet::new();
                for (k, v) in objs.iter() {
                    if !k.starts_with(&prefix) {
                        continue;
                    }
                    let rest = &k[prefix.len()..];
                    if let Some(ref delim) = delimiter
                        && !delim.is_empty()
                        && let Some(pos) = rest.find(delim.as_str())
                    {
                        let cp = format!("{prefix}{}", &rest[..pos + delim.len()]);
                        common_prefixes.insert(cp);
                        continue;
                    }
                    xml.push_str(&format!(
                    "<Contents><Key>{k}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>{}</Size><ETag>\"deadbeef\"</ETag></Contents>",
                    v.len()
                ));
                }
                for cp in common_prefixes {
                    xml.push_str(&format!(
                        "<CommonPrefixes><Prefix>{cp}</Prefix></CommonPrefixes>"
                    ));
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", "application/xml", vec![], xml.into_bytes())
            } else {
                match method {
                    "PUT" => {
                        state.put_requests.fetch_add(1, Ordering::SeqCst);
                        if if_none_match.as_deref() == Some("*") {
                            if state.reject_conditional_with_501.load(Ordering::SeqCst) {
                                let err_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NotImplemented</Code><Message>If-None-Match is not implemented</Message></Error>".to_vec();
                                ("501 Not Implemented", "application/xml", vec![], err_xml)
                            } else if state.reject_conditional_with_409.load(Ordering::SeqCst) {
                                let err_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>ConditionalRequestConflict</Code><Message>A conflicting operation occurred</Message></Error>".to_vec();
                                ("409 Conflict", "application/xml", vec![], err_xml)
                            } else {
                                let mut objs = state.objects.lock();
                                if let std::collections::btree_map::Entry::Vacant(e) =
                                    objs.entry(key)
                                {
                                    e.insert(body);
                                    (
                                        "200 OK",
                                        "application/octet-stream",
                                        vec!["ETag: \"ok\"".to_string()],
                                        vec![],
                                    )
                                } else {
                                    let err_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>PreconditionFailed</Code><Message>Object already exists</Message></Error>".to_vec();
                                    (
                                        "412 Precondition Failed",
                                        "application/xml",
                                        vec![],
                                        err_xml,
                                    )
                                }
                            }
                        } else {
                            state.objects.lock().insert(key, body);
                            (
                                "200 OK",
                                "application/octet-stream",
                                vec!["ETag: \"ok\"".to_string()],
                                vec![],
                            )
                        }
                    }
                    "GET" => {
                        let objs = state.objects.lock();
                        if let Some(data) = objs.get(&key) {
                            if let Some(range) = range_header
                                && let Some(spec) = range.strip_prefix("bytes=")
                            {
                                let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", ""));
                                let start: usize = s_str.parse().unwrap_or(0);
                                let end_incl: usize = if e_str.is_empty() {
                                    data.len().saturating_sub(1)
                                } else {
                                    e_str
                                        .parse::<usize>()
                                        .unwrap_or(data.len().saturating_sub(1))
                                        .min(data.len().saturating_sub(1))
                                };
                                let slice = if start <= end_incl && start < data.len() {
                                    data[start..=end_incl].to_vec()
                                } else {
                                    vec![]
                                };
                                let cr = format!(
                                    "Content-Range: bytes {start}-{end_incl}/{}",
                                    data.len()
                                );
                                (
                                    "206 Partial Content",
                                    "application/octet-stream",
                                    vec![cr],
                                    slice,
                                )
                            } else {
                                (
                                    "200 OK",
                                    "application/octet-stream",
                                    vec!["ETag: \"ok\"".to_string()],
                                    data.clone(),
                                )
                            }
                        } else {
                            let err_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code><Message>Not found</Message></Error>".to_vec();
                            ("404 Not Found", "application/xml", vec![], err_xml)
                        }
                    }
                    "HEAD" => {
                        let objs = state.objects.lock();
                        if let Some(data) = objs.get(&key) {
                            (
                                "200 OK",
                                "application/octet-stream",
                                vec![
                                    format!("Content-Length: {}", data.len()),
                                    "ETag: \"ok\"".to_string(),
                                ],
                                vec![],
                            )
                        } else {
                            ("404 Not Found", "application/xml", vec![], vec![])
                        }
                    }
                    "DELETE" => {
                        state.objects.lock().remove(&key);
                        ("204 No Content", "application/octet-stream", vec![], vec![])
                    }
                    _ => ("405 Method Not Allowed", "text/plain", vec![], vec![]),
                }
            };

        let mut head = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n");
        if method != "HEAD" {
            head.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
        }
        for h in extra_headers {
            head.push_str(&h);
            head.push_str("\r\n");
        }
        head.push_str("Connection: keep-alive\r\n\r\n");
        stream.write_all(head.as_bytes()).await?;
        if method != "HEAD" && !resp_body.is_empty() {
            stream.write_all(&resp_body).await?;
        }
    }
}

async fn read_chunked_body(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            stream.read_exact(&mut b).await?;
            line.push(b[0]);
            if line.len() >= 2 && &line[line.len() - 2..] == b"\r\n" {
                break;
            }
        }
        let size_hex = String::from_utf8_lossy(&line[..line.len() - 2]);
        let size = usize::from_str_radix(size_hex.trim(), 16).unwrap_or(0);
        if size == 0 {
            let mut crlf = [0u8; 2];
            let _ = stream.read_exact(&mut crlf).await;
            break;
        }
        let mut chunk = vec![0u8; size];
        stream.read_exact(&mut chunk).await?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
    }
    Ok(out)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// 1. Real OpenDAL services-s3 E2E tests (PUT, Range-GET, LIST, DELETE, 501 latch)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s3_mock_server_crud_range_get_if_not_exists_and_501_latch() {
    let server = MockS3Server::start().await;
    let store = server.s3_store("test-bucket", "vol-prefix");

    assert_eq!(store.profile().pack_target_bytes, 16 * 1024 * 1024);
    assert!(store.profile().if_not_exists);

    let payload = b"0123456789abcdefghijklmnopqrstuvwxyz".to_vec();
    store
        .put("packs/000001_abc.bpack", payload.clone())
        .await
        .unwrap();
    assert!(store.exists("packs/000001_abc.bpack").await.unwrap());
    assert_eq!(store.get("packs/000001_abc.bpack").await.unwrap(), payload);

    // Range-GET
    let slice = store
        .get_range("packs/000001_abc.bpack", 10..20)
        .await
        .unwrap();
    assert_eq!(slice, b"abcdefghij");

    // LIST
    let listed = store.list("packs/").await.unwrap();
    assert_eq!(listed, vec!["packs/000001_abc.bpack".to_string()]);

    // Conditional if_not_exists: first succeeds, second returns Ok(false) on 412.
    assert!(
        store
            .put_if_not_exists("meta/leases/000001.claim", b"holder-a".to_vec())
            .await
            .unwrap()
    );
    assert!(
        !store
            .put_if_not_exists("meta/leases/000001.claim", b"holder-b".to_vec())
            .await
            .unwrap()
    );

    // DELETE
    store.delete("packs/000001_abc.bpack").await.unwrap();
    assert!(!store.exists("packs/000001_abc.bpack").await.unwrap());

    // 501 auto-latch on a fresh store instance
    server.set_501_conditional(true);
    let b2_like_store = server.s3_store("test-bucket", "vol-501");
    assert!(b2_like_store.profile().if_not_exists);
    assert!(!b2_like_store.is_if_not_exists_latched_off());

    let puts_before = server.put_request_count();
    let err = b2_like_store
        .put_if_not_exists("meta/leases/000002.claim", b"holder".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err, RemoteError::Unsupported(_)));
    assert!(!err.is_transport_or_availability());
    assert_eq!(server.put_request_count(), puts_before + 1);
    assert!(b2_like_store.is_if_not_exists_latched_off());
    assert!(!b2_like_store.profile().if_not_exists);

    // Subsequent call must fail locally without hitting the server again.
    let err2 = b2_like_store
        .put_if_not_exists("meta/leases/000003.claim", b"holder".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err2, RemoteError::Unsupported(_)));
    assert_eq!(server.put_request_count(), puts_before + 1);
}

#[test]
fn b2_uri_profile_and_remote_error_classification() {
    let store = OpenDalRemoteStore::from_uri(
        "b2://my-b2-bucket/prefix?endpoint=http://127.0.0.1:9000&region=us-west-004",
    )
    .unwrap();
    assert_eq!(store.profile(), BackendProfile::B2);
    assert!(!store.profile().if_not_exists);

    assert!(RemoteError::Backend("timeout".into()).is_transport_or_availability());
    assert!(
        RemoteError::RateLimited {
            message: "429".into(),
            retry_after_secs: Some(2),
        }
        .is_transport_or_availability()
    );
    assert!(!RemoteError::NotFound("x".into()).is_transport_or_availability());
    assert!(!RemoteError::AlreadyExists("x".into()).is_transport_or_availability());
    assert!(!RemoteError::PermissionDenied("x".into()).is_transport_or_availability());
    assert!(!RemoteError::Unsupported("x".into()).is_transport_or_availability());
}

// ---------------------------------------------------------------------------
// 2. Two-lane priority HTTP rate limiter tests
// ---------------------------------------------------------------------------

struct RecordingMockTransport {
    order: Arc<Mutex<Vec<String>>>,
}

impl HttpTransport for RecordingMockTransport {
    async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let label = req.uri().path().to_string();
        self.order.lock().push(label);
        let body = HttpBody::new(
            futures::stream::iter(std::iter::once(Ok(Buffer::from(b"ok".as_slice())))),
            Some(2),
        );
        Ok(Response::builder()
            .status(StatusCode::OK)
            .body(body)
            .unwrap())
    }
}

#[tokio::test]
async fn priority_http_transport_foreground_preempts_queued_background_under_8_rps() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let inner = HttpTransporter::new(RecordingMockTransport {
        order: Arc::clone(&order),
    });
    // 8 req/s with burst_capacity = 1.0 so queueing happens immediately after the first token.
    let transport = HttpTransporter::new(PriorityHttpTransport::new(
        inner,
        PriorityLimiterConfig {
            requests_per_sec: 8.0,
            burst_capacity: 1.0,
            max_retries: 2,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
        },
    ));

    // Consume the single initial burst token.
    let init_req = Request::builder()
        .method(Method::PUT)
        .uri("http://mock.local/init")
        .body(Buffer::new())
        .unwrap();
    with_remote_lane(RemoteLane::Background, transport.send(init_req))
        .await
        .unwrap();

    // Queue 4 background uploads.
    let mut bg_handles = Vec::new();
    for i in 0..4 {
        let t = transport.clone();
        bg_handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::PUT)
                .uri(format!("http://mock.local/bg-{i}"))
                .body(Buffer::new())
                .unwrap();
            with_remote_lane(RemoteLane::Background, t.send(req))
                .await
                .unwrap();
        }));
    }

    // Yield briefly so background tasks enqueue on bg_waiters while the next token recharges (~125ms).
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Now issue 2 foreground Hydrate/verify_lease requests.
    let mut fg_handles = Vec::new();
    for i in 0..2 {
        let t = transport.clone();
        fg_handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("http://mock.local/fg-{i}"))
                .body(Buffer::new())
                .unwrap();
            with_remote_lane(RemoteLane::Foreground, t.send(req))
                .await
                .unwrap();
        }));
    }

    for h in fg_handles {
        h.await.unwrap();
    }
    for h in bg_handles {
        h.await.unwrap();
    }

    let recorded = order.lock().clone();
    assert_eq!(recorded.len(), 7);
    assert_eq!(recorded[0], "/init");
    // Both foreground requests must preempt ALL queued background uploads.
    assert!(
        recorded[1].starts_with("/fg-"),
        "expected fg first, got {recorded:?}"
    );
    assert!(
        recorded[2].starts_with("/fg-"),
        "expected fg second, got {recorded:?}"
    );
    assert!(recorded[3..].iter().all(|s| s.starts_with("/bg-")));
}

struct RateLimitMockTransport {
    attempts: Arc<AtomicUsize>,
    mode: &'static str,
}

impl HttpTransport for RateLimitMockTransport {
    async fn fetch(&self, _req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            "429_then_403_ratelimit_then_200" => match n {
                0 => {
                    let body = HttpBody::new(
                        futures::stream::iter(std::iter::once(Ok(Buffer::from(
                            b"rate limited".as_slice(),
                        )))),
                        Some(12),
                    );
                    Ok(Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header(http::header::RETRY_AFTER, HeaderValue::from_static("0"))
                        .body(body)
                        .unwrap())
                }
                1 => {
                    let payload = br#"{"error":{"errors":[{"reason":"rateLimitExceeded"}]}}"#;
                    let body = HttpBody::new(
                        futures::stream::iter(std::iter::once(Ok(Buffer::from(
                            payload.as_slice(),
                        )))),
                        Some(payload.len() as u64),
                    );
                    Ok(Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(body)
                        .unwrap())
                }
                _ => {
                    let body = HttpBody::new(
                        futures::stream::iter(std::iter::once(Ok(Buffer::from(
                            b"success".as_slice(),
                        )))),
                        Some(7),
                    );
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(body)
                        .unwrap())
                }
            },
            "403_access_denied" => {
                let payload = br#"{"error":{"errors":[{"reason":"accessDenied"}]}}"#;
                let body = HttpBody::new(
                    futures::stream::iter(std::iter::once(Ok(Buffer::from(payload.as_slice())))),
                    Some(payload.len() as u64),
                );
                Ok(Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(body)
                    .unwrap())
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn priority_http_transport_retries_429_and_403_ratelimit_but_not_403_access_denied() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let inner = HttpTransporter::new(RateLimitMockTransport {
        attempts: Arc::clone(&attempts),
        mode: "429_then_403_ratelimit_then_200",
    });
    let transport = HttpTransporter::new(PriorityHttpTransport::new(
        inner,
        PriorityLimiterConfig {
            requests_per_sec: 100.0,
            burst_capacity: 10.0,
            max_retries: 4,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(50),
        },
    ));

    let req = Request::builder()
        .method(Method::GET)
        .uri("http://mock.local/drive/file")
        .body(Buffer::new())
        .unwrap();
    let resp = transport.send(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().to_bytes().as_ref(), b"success");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // Non-rate-limit 403 must NOT be retried and must preserve its body verbatim.
    let denied_attempts = Arc::new(AtomicUsize::new(0));
    let denied_inner = HttpTransporter::new(RateLimitMockTransport {
        attempts: Arc::clone(&denied_attempts),
        mode: "403_access_denied",
    });
    let denied_transport = HttpTransporter::new(PriorityHttpTransport::new(
        denied_inner,
        PriorityLimiterConfig::GDRIVE_DEFAULT,
    ));
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("http://mock.local/drive/forbidden")
        .body(Buffer::new())
        .unwrap();
    let resp2 = denied_transport.send(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&resp2.into_body().to_bytes()).contains("accessDenied"));
    assert_eq!(denied_attempts.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// 3. Universal Lease fencing tests
// ---------------------------------------------------------------------------

#[test]
fn deterministic_winner_highest_epoch_then_lexicographically_smallest_holder() {
    let vid = VolumeId::new_v4();
    let h_small = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
    let h_large = Uuid::parse_str("ffffffff-ffff-4fff-8fff-ffffffffffff").unwrap();

    let records = vec![
        LeaseRecord {
            volume_id: vid,
            epoch: 1,
            holder_id: h_small,
            acquired_at_ns: 100,
        },
        LeaseRecord {
            volume_id: vid,
            epoch: 2,
            holder_id: h_large,
            acquired_at_ns: 200,
        },
        LeaseRecord {
            volume_id: vid,
            epoch: 2,
            holder_id: h_small,
            acquired_at_ns: 250,
        },
    ];
    let winner = select_lease_winner(&records).unwrap();
    assert_eq!(winner.epoch, 2);
    assert_eq!(winner.holder_id, h_small);
    assert_eq!(
        epoch_prefix(2, h_small),
        format!("meta/epochs/000002_{h_small}/")
    );
}

struct SyncedFirstListStore {
    inner: Arc<dyn RemoteStore>,
    list_barrier: Arc<tokio::sync::Barrier>,
    synced_once: AtomicBool,
}

#[async_trait::async_trait]
impl RemoteStore for SyncedFirstListStore {
    fn profile(&self) -> BackendProfile {
        self.inner.profile()
    }
    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        self.inner.create_dir(path).await
    }
    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
        self.inner.put(path, data).await
    }
    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
        self.inner.put_if_not_exists(path, data).await
    }
    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        self.inner.get(path).await
    }
    async fn get_range(
        &self,
        path: &str,
        range: std::ops::Range<u64>,
    ) -> Result<Vec<u8>, RemoteError> {
        self.inner.get_range(path, range).await
    }
    async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
        self.inner.exists(path).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        let res = self.inner.list(prefix).await;
        if !self.synced_once.load(Ordering::SeqCst) {
            let leader = self.list_barrier.wait().await.is_leader();
            if leader {
                self.synced_once.store(true, Ordering::SeqCst);
            }
        }
        res
    }
    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.inner.delete(path).await
    }
}

#[tokio::test]
async fn lease_concurrent_same_epoch_race_on_b2_settle_window_deterministic_winner() {
    let base = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let b2_store: Arc<dyn RemoteStore> =
        Arc::new(FaultInjectingRemoteStore::new(base).with_profile(BackendProfile::B2));
    let clock = Arc::new(ManualClock::new(1_000_000));

    let volume_id = VolumeId::new_v4();
    let keys = VolumeKeys::derive(&MasterKey::generate(), &volume_id);

    // Seed epoch 1 before synchronizing the two racers.
    let init_rec = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id: Uuid::new_v4(),
        acquired_at_ns: clock.now_ns(),
    };
    let (p, b) = init_rec.encrypt(&keys).unwrap();
    b2_store.put(&p, b).await.unwrap();

    // Synchronize the initial `list` so both hosts deterministically observe epoch 1 and race for epoch 2.
    let remote = Arc::new(SyncedFirstListStore {
        inner: b2_store,
        list_barrier: Arc::new(tokio::sync::Barrier::new(2)),
        synced_once: AtomicBool::new(false),
    });

    let holder_small = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
    let holder_large = Uuid::parse_str("99999999-9999-4999-8999-999999999999").unwrap();

    let settle = Duration::from_millis(120);
    let r1 = Arc::clone(&remote);
    let k1 = keys.clone();
    let c1 = Arc::clone(&clock);
    let t1 = tokio::spawn(async move {
        acquire_next_epoch(
            r1.as_ref(),
            volume_id,
            &k1,
            holder_small,
            c1.as_ref(),
            settle,
        )
        .await
    });

    let r2 = Arc::clone(&remote);
    let k2 = keys.clone();
    let c2 = Arc::clone(&clock);
    let t2 = tokio::spawn(async move {
        acquire_next_epoch(
            r2.as_ref(),
            volume_id,
            &k2,
            holder_large,
            c2.as_ref(),
            settle,
        )
        .await
    });

    let res1 = t1.await.unwrap();
    let res2 = t2.await.unwrap();

    let won = res1.expect("lexicographically smallest holder must win same-epoch race");
    assert_eq!(won.epoch, 2);
    assert_eq!(won.holder_id, holder_small);

    match res2 {
        Err(LeaseError::Contention {
            epoch,
            winner_holder,
        }) => {
            assert_eq!(epoch, 2);
            assert_eq!(winner_holder, Some(holder_small));
        }
        other => panic!("expected LeaseError::Contention for loser, got {other:?}"),
    }
}

#[tokio::test]
async fn lease_acquire_501_claim_fallback_succeeds_via_settle_window() {
    let server = MockS3Server::start().await;
    server.set_501_conditional(true);
    let store = server.s3_store("lease-bucket", "vol-501-lease");

    let volume_id = VolumeId::new_v4();
    let keys = VolumeKeys::derive(&MasterKey::generate(), &volume_id);
    let clock = ManualClock::new(5_000_000);

    // Seed epoch 1
    let init_rec = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id: Uuid::new_v4(),
        acquired_at_ns: clock.now_ns(),
    };
    let (p, b) = init_rec.encrypt(&keys).unwrap();
    store.put(&p, b).await.unwrap();

    assert!(store.profile().if_not_exists);
    let holder2 = Uuid::new_v4();
    let acquired = acquire_next_epoch(
        &store,
        volume_id,
        &keys,
        holder2,
        &clock,
        Duration::from_millis(20),
    )
    .await
    .expect("501 on .claim must seamlessly fall through to settle-window protocol");

    assert_eq!(acquired.epoch, 2);
    assert_eq!(acquired.holder_id, holder2);
    assert!(store.is_if_not_exists_latched_off());
    assert!(!store.profile().if_not_exists);
}

#[tokio::test]
async fn lease_offline_takeover_fences_original_host_and_persists_local_db() {
    let tmp = TempDir::new().unwrap();
    let remote = Arc::new(FaultInjectingRemoteStore::new(Arc::new(
        OpenDalRemoteStore::in_memory().unwrap(),
    )));
    let keystore = InMemoryKeyStore::new();
    let clock = Arc::new(ManualClock::new(10_000_000_000));

    let init = init_volume(
        InitOptions {
            name: "work".to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(tmp.path().join("cfg")),
            data_dir: Some(tmp.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = keystore.load_master_key(&init.volume_id).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);

    // Host A opens LeaseManager (epoch 1) and verifies while online.
    let manager_a = LeaseManager::open(
        &init.data_dir,
        remote.clone(),
        init.volume_id,
        keys.clone(),
        clock.clone(),
    )
    .unwrap();
    let fenced_flag = manager_a.fenced_flag();
    assert!(!manager_a.is_fenced());
    assert!(!fenced_flag.load(Ordering::Acquire));

    manager_a.verify_lease_for_upload().await.unwrap();
    let counts_after_first = remote.counts();
    assert_eq!(counts_after_first.list, 1);

    // Within 30s TTL: verify_lease_for_upload() must NOT hit remote.
    clock.advance_ns(15 * 1_000_000_000);
    manager_a.verify_lease_for_upload().await.unwrap();
    assert_eq!(remote.counts().list, 1);

    // verify_lease_uncached() ALWAYS hits remote and updates lease_verified_at_ns.
    manager_a.verify_lease_uncached().await.unwrap();
    assert_eq!(remote.counts().list, 2);
    let st = read_local_lease_state(&init.data_dir.join("local.db")).unwrap();
    assert_eq!(st.lease_verified_at_ns, clock.now_ns());
    assert!(!st.lease_fenced);

    // Advance past 30s TTL: verify_lease_for_upload() must re-list remote.
    clock.advance_ns(31 * 1_000_000_000);
    manager_a.verify_lease_for_upload().await.unwrap();
    assert_eq!(remote.counts().list, 3);

    // Host A goes offline; Host B forcibly takes over with epoch 2.
    let holder_b = Uuid::new_v4();
    let host_b_lease = acquire_next_epoch(
        remote.as_ref(),
        init.volume_id,
        &keys,
        holder_b,
        clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(host_b_lease.epoch, 2);

    // Host B writes under its isolated epoch 2 prefix.
    let epoch2_wal = format!(
        "{}wal/000000000001/0000000001.bwal",
        epoch_prefix(2, holder_b)
    );
    remote
        .put(&epoch2_wal, b"epoch-2-wal".to_vec())
        .await
        .unwrap();

    // Host A reconnects and runs uncached verify_lease() before uploading.
    let puts_before_fence = remote.counts().put;
    let fence_err = manager_a.verify_lease_uncached().await.unwrap_err();
    match fence_err {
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

    assert!(manager_a.is_fenced());
    assert!(fenced_flag.load(Ordering::Acquire));
    let persisted = read_local_lease_state(&init.data_dir.join("local.db")).unwrap();
    assert!(persisted.lease_fenced);

    // Subsequent upload checks immediately refuse without touching remote.
    let lists_before = remote.counts().list;
    assert!(matches!(
        manager_a.verify_lease_for_upload().await,
        Err(LeaseError::Fenced { .. })
    ));
    assert_eq!(remote.counts().list, lists_before);
    assert_eq!(remote.counts().put, puts_before_fence);

    // Verify Host B's epoch-2 data is untouched.
    assert_eq!(remote.get(&epoch2_wal).await.unwrap(), b"epoch-2-wal");
}

// ---------------------------------------------------------------------------
// 4. OAuth2 PKCE, token exchange, invalid_grant, and secret-free config tests
// ---------------------------------------------------------------------------

#[test]
fn pkce_s256_matches_rfc7636_vector_and_builds_auth_url() {
    // RFC 7636 Appendix B test vector.
    let pkce = PkceChallenge::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert_eq!(pkce.method(), "S256");
    assert_eq!(
        pkce.challenge(),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    let url = build_authorization_url(
        "https://accounts.google.com/o/oauth2/v2/auth",
        "my-client-id.apps.googleusercontent.com",
        "http://127.0.0.1:41234/callback",
        &pkce,
        "csrf-state-123",
    )
    .unwrap();
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains("access_type=offline"));
    assert!(url.contains("prompt=consent"));
    assert!(url.contains("state=csrf-state-123"));
    assert!(url.contains("drive.file"));
    assert_eq!(GDRIVE_SCOPE, "https://www.googleapis.com/auth/drive.file");
}

#[tokio::test]
async fn oauth_loopback_listener_and_token_exchange_and_invalid_grant() {
    ensure_opendal_defaults();

    // 1. Test LoopbackRedirectListener happy path.
    let listener = LoopbackRedirectListener::bind().await.unwrap();
    let redirect_uri = listener.redirect_uri().to_string();
    let wait_task = tokio::spawn(async move { listener.wait_for_code("expected-state").await });

    let callback_url = format!("{redirect_uri}?code=auth-code-xyz&state=expected-state");
    let transport = HttpTransporter::default();
    let cb_req = Request::builder()
        .method(Method::GET)
        .uri(&callback_url)
        .body(Buffer::new())
        .unwrap();
    let cb_resp = transport.send(cb_req).await.unwrap();
    assert_eq!(cb_resp.status(), StatusCode::OK);
    let received_code = wait_task.await.unwrap().unwrap();
    assert_eq!(received_code, "auth-code-xyz");

    // 2. Test LoopbackRedirectListener rejects mismatched state.
    let listener2 = LoopbackRedirectListener::bind().await.unwrap();
    let redirect_uri2 = listener2.redirect_uri().to_string();
    let wait_task2 = tokio::spawn(async move { listener2.wait_for_code("expected-state").await });
    let bad_cb_req = Request::builder()
        .method(Method::GET)
        .uri(format!("{redirect_uri2}?code=abc&state=wrong-state"))
        .body(Buffer::new())
        .unwrap();
    let bad_resp = transport.send(bad_cb_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    assert!(matches!(
        wait_task2.await.unwrap(),
        Err(GdriveAuthError::StateMismatch)
    ));

    // 3. Test token exchange + invalid_grant detection against local mock token server.
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_endpoint = format!("http://127.0.0.1:{token_port}/token");

    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = token_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let (status, json) = if req_text.contains("code=revoked-code") {
                (
                    "400 Bad Request",
                    r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#,
                )
            } else {
                (
                    "200 OK",
                    r#"{"access_token":"ya29.test","refresh_token":"1//0g-test-refresh","expires_in":3600}"#,
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        }
    });

    let pkce = PkceChallenge::generate();
    let ok_res = exchange_authorization_code_default(
        &token_endpoint,
        "cid-123",
        "csec-456",
        "auth-code-xyz",
        &redirect_uri,
        pkce.verifier(),
    )
    .await
    .unwrap();
    assert_eq!(ok_res.refresh_token, "1//0g-test-refresh");
    assert_eq!(ok_res.access_token, "ya29.test");

    let revoked_err = exchange_authorization_code_default(
        &token_endpoint,
        "cid-123",
        "csec-456",
        "revoked-code",
        &redirect_uri,
        pkce.verifier(),
    )
    .await
    .unwrap_err();
    assert!(matches!(revoked_err, GdriveAuthError::InvalidGrant(_)));
    assert!(revoked_err.to_string().contains("bottomless auth gdrive"));
    assert!(is_invalid_grant_error(&revoked_err.to_string()));

    server_task.await.unwrap();
}

#[test]
fn keystore_gdrive_credentials_roundtrip_and_zero_secrets_in_config_toml() {
    let tmp = TempDir::new().unwrap();
    let creds = GdriveCredentials {
        client_id: "super-secret-client-id.apps.googleusercontent.com".to_string(),
        client_secret: "GOCSPX-super-secret-client-secret".to_string(),
        refresh_token: "1//0g-super-secret-refresh-token".to_string(),
    };
    let account = gdrive_keystore_account("photos");

    // InMemoryKeyStore round-trip
    let mem_ks = InMemoryKeyStore::new();
    store_gdrive_credentials(&mem_ks, &account, &creds).unwrap();
    assert_eq!(load_gdrive_credentials(&mem_ks, &account).unwrap(), creds);
    delete_gdrive_credentials(&mem_ks, &account).unwrap();
    assert!(load_gdrive_credentials(&mem_ks, &account).is_err());

    // KeyfileKeyStore encrypted 0600 sidecar round-trip
    let keyfile_path = tmp.path().join("photos.key.json");
    let kf_ks = KeyfileKeyStore::new(keyfile_path.clone(), "strong-test-passphrase");
    store_gdrive_credentials(&kf_ks, &account, &creds).unwrap();
    assert_eq!(load_gdrive_credentials(&kf_ks, &account).unwrap(), creds);

    // Verify encrypted secrets file on disk contains no plaintext secrets and has 0600 perms on Unix.
    let secrets_path = tmp.path().join("photos.key.json.secrets");
    let raw_secrets = std::fs::read_to_string(&secrets_path).unwrap();
    assert!(!raw_secrets.contains(&creds.refresh_token));
    assert!(!raw_secrets.contains(&creds.client_secret));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secrets_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify config.toml persists zero OAuth secrets.
    let config_path = tmp.path().join("config.toml");
    let mut app_cfg = AppConfig::default();
    app_cfg.volumes.insert(
        "photos".to_string(),
        VolumeConfig {
            volume_id: VolumeId::new_v4(),
            remote_uri: "gdrive:///bottomless-photos".to_string(),
            data_dir: tmp.path().join("data"),
            case_policy: CasePolicy::Sensitive,
            key_store: KeyStoreConfig::Keyfile { path: keyfile_path },
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: Some(account.clone()),
            default_backend: None,
        },
    );
    app_cfg.save(&config_path).unwrap();
    let config_raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(!config_raw.contains(&creds.refresh_token));
    assert!(!config_raw.contains(&creds.client_secret));
    assert!(!config_raw.contains(&creds.client_id));
    assert!(config_raw.contains("gdrive:photos"));

    // Verify OpenDalRemoteStore::from_config constructs a Google Drive operator with GDRIVE profile.
    let vol_cfg = app_cfg.volumes.get("photos").unwrap();
    let gdrive_store =
        OpenDalRemoteStore::from_config(vol_cfg, "photos", Some(&kf_ks as &dyn KeyStore)).unwrap();
    assert_eq!(gdrive_store.profile(), BackendProfile::GDRIVE);
    assert!(!gdrive_store.profile().if_not_exists);
}

// ---------------------------------------------------------------------------
// 5. Cycle 1 review hardening tests
// ---------------------------------------------------------------------------

struct GdriveMockTransport {
    mode: &'static str,
}

impl HttpTransport for GdriveMockTransport {
    async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let uri = req.uri().to_string();
        if uri.contains("oauth2.googleapis.com/token") {
            return match self.mode {
                "invalid_grant" => {
                    let payload = br#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#;
                    let body = HttpBody::new(
                        futures::stream::iter(std::iter::once(Ok(Buffer::from(
                            payload.as_slice(),
                        )))),
                        Some(payload.len() as u64),
                    );
                    Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .header(
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        )
                        .body(body)
                        .unwrap())
                }
                _ => {
                    let payload = br#"{"access_token":"ya29.mock","expires_in":3600}"#;
                    let body = HttpBody::new(
                        futures::stream::iter(std::iter::once(Ok(Buffer::from(
                            payload.as_slice(),
                        )))),
                        Some(payload.len() as u64),
                    );
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        )
                        .body(body)
                        .unwrap())
                }
            };
        }

        match self.mode {
            "429_retry_after_1" => {
                let payload = b"Too Many Requests";
                let body = HttpBody::new(
                    futures::stream::iter(std::iter::once(Ok(Buffer::from(payload.as_slice())))),
                    Some(payload.len() as u64),
                );
                Ok(Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header(http::header::RETRY_AFTER, HeaderValue::from_static("1"))
                    .body(body)
                    .unwrap())
            }
            "403_rate_limit_exceeded" => {
                let payload =
                    br#"{"error":{"code":403,"errors":[{"reason":"rateLimitExceeded"}]}}"#;
                let body = HttpBody::new(
                    futures::stream::iter(std::iter::once(Ok(Buffer::from(payload.as_slice())))),
                    Some(payload.len() as u64),
                );
                Ok(Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(body)
                    .unwrap())
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn gdrive_store_detects_invalid_grant_and_exhausted_rate_limits() {
    let creds = GdriveCredentials {
        client_id: "cid".to_string(),
        client_secret: "csec".to_string(),
        refresh_token: "revoked-refresh".to_string(),
    };

    // 1. OAuth2 400 invalid_grant through real OpenDAL services-gdrive + reqsign-google 4.0.0
    let store_revoked = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/BottomlessTest".to_string(),
        credentials: creds.clone(),
        limiter: PriorityLimiterConfig {
            requests_per_sec: 100.0,
            burst_capacity: 10.0,
            max_retries: 1,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        },
        custom_transport: Some(HttpTransporter::new(GdriveMockTransport {
            mode: "invalid_grant",
        })),
    })
    .unwrap();
    let err = store_revoked.list("meta/leases/").await.unwrap_err();
    assert!(
        err.is_invalid_grant(),
        "expected RemoteError::InvalidGrant, got {err:?}"
    );
    assert!(
        !err.is_transport_or_availability(),
        "invalid_grant must NOT be treated as offline/transport error"
    );
    assert!(err.to_string().contains("bottomless auth gdrive"));

    // 2. 429 Retry-After: 1 respects real non-zero delay and maps to RemoteError::RateLimited
    let store_429 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/BottomlessTest".to_string(),
        credentials: creds.clone(),
        limiter: PriorityLimiterConfig {
            requests_per_sec: 100.0,
            burst_capacity: 10.0,
            max_retries: 1,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_secs(2),
        },
        custom_transport: Some(HttpTransporter::new(GdriveMockTransport {
            mode: "429_retry_after_1",
        })),
    })
    .unwrap();
    let started = Instant::now();
    let err_429 = store_429.get("meta/volume.json").await.unwrap_err();
    assert!(
        started.elapsed() >= Duration::from_millis(850),
        "Retry-After: 1 must actually sleep ~1s before retrying (elapsed {:?})",
        started.elapsed()
    );
    assert!(
        matches!(
            err_429,
            RemoteError::RateLimited {
                retry_after_secs: Some(1),
                ..
            }
        ),
        "expected RateLimited with retry_after_secs=1, got {err_429:?}"
    );
    assert!(err_429.is_transport_or_availability());

    // 3. 403 rateLimitExceeded after retries exhausted -> RemoteError::RateLimited (not PermissionDenied)
    let store_403 = OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
        root: "/BottomlessTest".to_string(),
        credentials: creds,
        limiter: PriorityLimiterConfig {
            requests_per_sec: 100.0,
            burst_capacity: 10.0,
            max_retries: 1,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        },
        custom_transport: Some(HttpTransporter::new(GdriveMockTransport {
            mode: "403_rate_limit_exceeded",
        })),
    })
    .unwrap();
    let err_403 = store_403.get("meta/volume.json").await.unwrap_err();
    assert!(
        matches!(err_403, RemoteError::RateLimited { .. }),
        "expected RateLimited on exhausted 403 rateLimitExceeded, got {err_403:?}"
    );
}

#[tokio::test]
async fn offline_vfs_packer_fenced_on_reconnect_zero_cross_epoch_puts_and_edits_readable() {
    let tmp = TempDir::new().unwrap();
    let remote = Arc::new(FaultInjectingRemoteStore::new(Arc::new(
        OpenDalRemoteStore::in_memory().unwrap(),
    )));
    let keystore = InMemoryKeyStore::new();
    let clock = Arc::new(ManualClock::new(20_000_000_000));

    let init = init_volume(
        InitOptions {
            name: "offline-vol".to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(tmp.path().join("cfg")),
            data_dir: Some(tmp.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = keystore.load_master_key(&init.volume_id).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);

    // Host A opens LocalVfs and writes a > 4 KiB offline file.
    let vfs =
        Arc::new(LocalVfs::open_with_keys(&init.data_dir, keys.clone(), clock.clone()).unwrap());
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let (attr, opened) = vfs
        .create(
            ROOT_INODE,
            b"offline-edit.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let offline_payload = vec![0xABu8; 64 * 1024];
    vfs.write(opened.fh, 0, &offline_payload).unwrap();
    vfs.release(opened.fh).unwrap();
    vfs.flush_all_staged().unwrap();

    // Host B takes over with epoch 2 while Host A is offline.
    let holder_b = Uuid::new_v4();
    let b_lease = acquire_next_epoch(
        remote.as_ref(),
        init.volume_id,
        &keys,
        holder_b,
        clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(b_lease.epoch, 2);

    // Host A reconnects and runs Packer wired with LeaseManager.
    let lease_manager = Arc::new(
        LeaseManager::open(
            &init.data_dir,
            remote.clone(),
            init.volume_id,
            keys.clone(),
            clock.clone(),
        )
        .unwrap(),
    );
    let fenced_flag = lease_manager.fenced_flag();
    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default())
        .with_lease_manager(Arc::clone(&lease_manager));

    let puts_before = remote.counts().put;
    clock.advance_ns(120 * 1_000_000_000);
    let tick_err = packer.tick().await.unwrap_err();
    assert!(matches!(tick_err, PackerError::LeaseFenced));

    let flush_err = packer.flush().await.unwrap_err();
    assert!(matches!(flush_err, PackerError::LeaseFenced));

    // Zero cross-epoch Pack PUTs occurred.
    assert_eq!(remote.counts().put, puts_before);
    assert!(lease_manager.is_fenced());
    assert!(fenced_flag.load(Ordering::Acquire));
    assert!(
        read_local_lease_state(&init.data_dir.join("local.db"))
            .unwrap()
            .lease_fenced
    );

    // delete_batch_checked also refuses with LeaseError::Fenced and 0 deletes.
    let deletes_before = remote.counts().delete;
    assert!(matches!(
        lease_manager
            .delete_batch_checked(&["packs/000002_test.bpack"])
            .await,
        Err(LeaseError::Fenced { .. })
    ));
    assert_eq!(remote.counts().delete, deletes_before);

    // Host A's local offline edits remain completely readable!
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    let read_back = vfs.read(ro.fh, 0, offline_payload.len() as u32).unwrap();
    vfs.release(ro.fh).unwrap();
    assert_eq!(read_back, offline_payload);
}

#[tokio::test]
async fn lease_recovers_from_orphaned_claim_and_handles_s3_409_conflict() {
    let server = MockS3Server::start().await;
    let store = server.s3_store("claim-bucket", "vol-claim");
    let volume_id = VolumeId::new_v4();
    let keys = VolumeKeys::derive(&MasterKey::generate(), &volume_id);
    let clock = ManualClock::new(100_000);

    // Seed epoch 1 record AND an orphaned epoch 2 `.claim` (simulating crash before .json.enc write).
    let rec1 = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id: Uuid::new_v4(),
        acquired_at_ns: clock.now_ns(),
    };
    let (p1, b1) = rec1.encrypt(&keys).unwrap();
    store.put(&p1, b1).await.unwrap();
    store
        .put(&lease_claim_path(2), b"crashed-holder".to_vec())
        .await
        .unwrap();

    // acquire_next_epoch must advance past the orphaned epoch 2 .claim to epoch 3!
    let holder3 = Uuid::new_v4();
    let acquired = acquire_next_epoch(&store, volume_id, &keys, holder3, &clock, Duration::ZERO)
        .await
        .expect("orphaned .claim must not deadlock acquire_next_epoch");
    assert_eq!(acquired.epoch, 3);
    assert_eq!(acquired.holder_id, holder3);

    // Mock S3 409 ConditionalRequestConflict -> put_if_not_exists returns Ok(false) (Contention).
    server.set_409_conditional(true);
    let won = store
        .put_if_not_exists("meta/leases/000004.claim", b"racer".to_vec())
        .await
        .unwrap();
    assert!(!won, "S3 409 Conflict must map to Ok(false)");
}

#[tokio::test]
async fn loopback_listener_ignores_favicon_and_empty_preconnect_before_callback() {
    ensure_opendal_defaults();
    let listener = LoopbackRedirectListener::bind().await.unwrap();
    let redirect_uri = listener.redirect_uri().to_string();
    let base_addr = redirect_uri
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/callback")
        .unwrap()
        .to_string();

    let wait_task = tokio::spawn(async move {
        listener
            .wait_for_code_with_timeout("state-ok", Duration::from_secs(5))
            .await
    });

    // 1. Empty speculative preconnect (connect + immediate drop).
    let preconnect = tokio::net::TcpStream::connect(&base_addr).await.unwrap();
    drop(preconnect);

    // 2. Browser /favicon.ico probe -> receives 404 and listener keeps waiting.
    let transport = HttpTransporter::default();
    let fav_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{base_addr}/favicon.ico"))
        .body(Buffer::new())
        .unwrap();
    let fav_resp = transport.send(fav_req).await.unwrap();
    assert_eq!(fav_resp.status(), StatusCode::NOT_FOUND);

    // 3. Real /callback arrives and succeeds.
    let cb_req = Request::builder()
        .method(Method::GET)
        .uri(format!("{redirect_uri}?code=final-code&state=state-ok"))
        .body(Buffer::new())
        .unwrap();
    let cb_resp = transport.send(cb_req).await.unwrap();
    assert_eq!(cb_resp.status(), StatusCode::OK);

    assert_eq!(wait_task.await.unwrap().unwrap(), "final-code");
}

#[test]
fn uri_validation_b2_default_endpoint_gdrive_case_and_retry_after_http_date() {
    // Reject embedded userinfo in s3://, b2://, gdrive://
    assert!(OpenDalRemoteStore::from_uri("s3://user:pass@bucket/prefix").is_err());
    assert!(
        OpenDalRemoteStore::from_uri("b2://user:pass@bucket/prefix?region=us-west-004").is_err()
    );
    let ks = InMemoryKeyStore::new();
    let creds = GdriveCredentials {
        client_id: "cid".into(),
        client_secret: "csec".into(),
        refresh_token: "rtok".into(),
    };
    store_gdrive_credentials(&ks, &gdrive_keystore_account("default"), &creds).unwrap();
    assert!(
        OpenDalRemoteStore::from_uri_with_keystore(
            "gdrive://user:pass@MyFolder",
            Some(&ks),
            None,
            None,
            None,
            None,
        )
        .is_err()
    );

    // b2:// with region defaults endpoint to https://s3.<region>.backblazeb2.com
    let b2_ok = OpenDalRemoteStore::from_uri("b2://my-bucket/sub?region=us-west-004").unwrap();
    assert_eq!(b2_ok.profile(), BackendProfile::B2);

    // gdrive:// preserves case of leading folder segment
    let gd = OpenDalRemoteStore::from_uri_with_keystore(
        "gdrive://MyMixedCaseFolder/SubDir",
        Some(&ks),
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(gd.root(), "/MyMixedCaseFolder/SubDir/");

    // Retry-After HTTP-date parsing
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000); // Tue, 14 Nov 2023 22:13:20 GMT
    let parsed = parse_retry_after_header("Tue, 14 Nov 2023 22:13:25 GMT", now);
    assert_eq!(parsed, Some(Duration::from_secs(5)));
    assert_eq!(
        parse_retry_after_header("12", now),
        Some(Duration::from_secs(12))
    );
}

#[derive(Default)]
struct InMemoryDriveState {
    next_id: u64,
    /// `id -> (parent_id, name, mime_type, data)`
    files: std::collections::HashMap<String, (String, String, String, Vec<u8>)>,
    /// `upload_session_id -> (parent_id, name)`
    resumable: std::collections::HashMap<String, (String, String)>,
    http_requests: usize,
}

struct MockGdriveV3Transport {
    state: Arc<Mutex<InMemoryDriveState>>,
}

impl MockGdriveV3Transport {
    fn json_resp(status: StatusCode, body: String) -> Response<HttpBody> {
        let len = body.len() as u64;
        let http_body = HttpBody::new(
            futures::stream::iter(std::iter::once(Ok(Buffer::from(body.into_bytes())))),
            Some(len),
        );
        Response::builder()
            .status(status)
            .header(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )
            .body(http_body)
            .unwrap()
    }
}

impl HttpTransport for MockGdriveV3Transport {
    async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let method = req.method().clone();
        let uri = req.uri().to_string();
        let headers = req.headers().clone();
        let body = req.into_body().to_bytes();

        if uri.contains("oauth2.googleapis.com/token") {
            return Ok(Self::json_resp(
                StatusCode::OK,
                r#"{"access_token":"ya29.direct-test","expires_in":3600}"#.to_string(),
            ));
        }

        let mut st = self.state.lock();
        st.http_requests += 1;

        // Resumable upload PUT (new file or PATCH overwrite)
        if method == Method::PUT && uri.contains("mock-resumable/") {
            let sid = uri.rsplit('/').next().unwrap().to_string();
            let (parent, name) = st.resumable.remove(&sid).unwrap();
            if let Some(patch_id) = name.strip_prefix("__patch__:") {
                if let Some(entry) = st.files.get_mut(patch_id) {
                    entry.3 = body.to_vec();
                    return Ok(Self::json_resp(
                        StatusCode::OK,
                        format!(r#"{{"id":"{patch_id}"}}"#),
                    ));
                }
                return Ok(Self::json_resp(StatusCode::NOT_FOUND, "{}".to_string()));
            }
            st.next_id += 1;
            let id = format!("f{}", st.next_id);
            st.files.insert(
                id.clone(),
                (
                    parent,
                    name,
                    "application/octet-stream".to_string(),
                    body.to_vec(),
                ),
            );
            return Ok(Self::json_resp(
                StatusCode::OK,
                format!(r#"{{"id":"{id}"}}"#),
            ));
        }

        // Resumable upload initiate
        if method == Method::POST && uri.contains("uploadType=resumable") {
            let meta: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let name = meta["name"].as_str().unwrap().to_string();
            let parent = meta["parents"][0].as_str().unwrap().to_string();
            st.next_id += 1;
            let sid = format!("sess{}", st.next_id);
            st.resumable.insert(sid.clone(), (parent, name));
            let http_body = HttpBody::new(
                futures::stream::iter(std::iter::once(Ok(Buffer::new()))),
                Some(0),
            );
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(
                    http::header::LOCATION,
                    HeaderValue::from_str(&format!(
                        "https://www.googleapis.com/upload/drive/v3/mock-resumable/{sid}"
                    ))
                    .unwrap(),
                )
                .body(http_body)
                .unwrap());
        }

        // Multipart upload POST (1 RTT)
        if method == Method::POST && uri.contains("uploadType=multipart") {
            let ct = headers
                .get(http::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap();
            let boundary = ct.split("boundary=").nth(1).unwrap();
            let marker = format!("--{boundary}").into_bytes();
            let mut parts = Vec::new();
            let mut pos = 0usize;
            while let Some(idx) = body[pos..].windows(marker.len()).position(|w| w == marker) {
                let start = pos + idx + marker.len();
                if body[start..].starts_with(b"--") {
                    break;
                }
                let next = body[start..]
                    .windows(marker.len())
                    .position(|w| w == marker)
                    .map(|n| start + n)
                    .unwrap_or(body.len());
                parts.push(&body[start..next]);
                pos = next;
            }
            let meta_part = parts[0];
            let meta_body_start = meta_part.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let meta_bytes = &meta_part[meta_body_start..meta_part.len() - 2];
            let meta: serde_json::Value = serde_json::from_slice(meta_bytes).unwrap();
            let name = meta["name"].as_str().unwrap().to_string();
            let parent = meta["parents"][0].as_str().unwrap().to_string();

            let data_part = parts[1];
            let data_body_start = data_part.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let data_bytes = &data_part[data_body_start..data_part.len() - 2];

            st.next_id += 1;
            let id = format!("f{}", st.next_id);
            st.files.insert(
                id.clone(),
                (
                    parent,
                    name,
                    "application/octet-stream".to_string(),
                    data_bytes.to_vec(),
                ),
            );
            return Ok(Self::json_resp(
                StatusCode::OK,
                format!(r#"{{"id":"{id}"}}"#),
            ));
        }

        // Media or Resumable PATCH overwrite
        if method == Method::PATCH && uri.contains("upload/drive/v3/files/") {
            let after = uri.split("upload/drive/v3/files/").nth(1).unwrap();
            let id = after.split('?').next().unwrap();
            if uri.contains("uploadType=resumable") {
                if !st.files.contains_key(id) {
                    return Ok(Self::json_resp(StatusCode::NOT_FOUND, "{}".to_string()));
                }
                st.next_id += 1;
                let sid = format!("psess{}", st.next_id);
                st.resumable
                    .insert(sid.clone(), (String::new(), format!("__patch__:{id}")));
                let http_body = HttpBody::new(
                    futures::stream::iter(std::iter::once(Ok(Buffer::new()))),
                    Some(0),
                );
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        http::header::LOCATION,
                        HeaderValue::from_str(&format!(
                            "https://www.googleapis.com/upload/drive/v3/mock-resumable/{sid}"
                        ))
                        .unwrap(),
                    )
                    .body(http_body)
                    .unwrap());
            }
            if let Some(entry) = st.files.get_mut(id) {
                entry.3 = body.to_vec();
                return Ok(Self::json_resp(
                    StatusCode::OK,
                    format!(r#"{{"id":"{id}"}}"#),
                ));
            }
            return Ok(Self::json_resp(StatusCode::NOT_FOUND, "{}".to_string()));
        }

        // Create folder POST
        if method == Method::POST && uri.contains("drive/v3/files") {
            let meta: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let name = meta["name"].as_str().unwrap().to_string();
            let mime = meta["mimeType"].as_str().unwrap().to_string();
            let parent = meta["parents"][0].as_str().unwrap().to_string();
            st.next_id += 1;
            let id = format!("d{}", st.next_id);
            st.files
                .insert(id.clone(), (parent, name, mime, Vec::new()));
            return Ok(Self::json_resp(
                StatusCode::OK,
                format!(r#"{{"id":"{id}"}}"#),
            ));
        }

        // DELETE file
        if method == Method::DELETE && uri.contains("drive/v3/files/") {
            let after = uri.split("drive/v3/files/").nth(1).unwrap();
            let id = after.split('?').next().unwrap();
            st.files.remove(id);
            return Ok(Self::json_resp(StatusCode::NO_CONTENT, String::new()));
        }

        // Media GET or metadata GET for specific file ID
        if method == Method::GET && uri.contains("drive/v3/files/") {
            let after = uri.split("drive/v3/files/").nth(1).unwrap();
            let id = after.split('?').next().unwrap();
            let Some((_, name, mime, data)) = st.files.get(id) else {
                return Ok(Self::json_resp(StatusCode::NOT_FOUND, "{}".to_string()));
            };
            if uri.contains("alt=media") {
                let slice = if let Some(range_hdr) = headers.get(http::header::RANGE) {
                    let s = range_hdr.to_str().unwrap().strip_prefix("bytes=").unwrap();
                    let (a, b) = s.split_once('-').unwrap();
                    let start: usize = a.parse().unwrap();
                    let end: usize = b.parse().unwrap();
                    data[start..=end.min(data.len().saturating_sub(1))].to_vec()
                } else {
                    data.clone()
                };
                let len = slice.len() as u64;
                let http_body = HttpBody::new(
                    futures::stream::iter(std::iter::once(Ok(Buffer::from(slice)))),
                    Some(len),
                );
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(http_body)
                    .unwrap());
            }
            return Ok(Self::json_resp(
                StatusCode::OK,
                serde_json::json!({"id": id, "name": name, "mimeType": mime, "trashed": false})
                    .to_string(),
            ));
        }

        // files.list GET
        if method == Method::GET && uri.contains("drive/v3/files?") {
            let parsed = url::Url::parse(&uri).unwrap();
            let q = parsed
                .query_pairs()
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            // Extract '<parent>' in parents and optional name = '<name>'
            let parent_id = q
                .split(" in parents")
                .next()
                .unwrap()
                .rsplit('\'')
                .nth(1)
                .unwrap();
            let filter_name = q
                .strip_prefix("name = '")
                .and_then(|s| s.split('\'').next());
            let folders_only = q.contains("mimeType = 'application/vnd.google-apps.folder'");
            let files_only = q.contains("mimeType != 'application/vnd.google-apps.folder'");

            let mut out = Vec::new();
            for (id, (p, n, mime, _)) in &st.files {
                if p != parent_id {
                    continue;
                }
                if let Some(target_n) = filter_name
                    && n != target_n
                {
                    continue;
                }
                let is_folder = mime == "application/vnd.google-apps.folder";
                if folders_only && !is_folder {
                    continue;
                }
                if files_only && is_folder {
                    continue;
                }
                out.push(serde_json::json!({"id": id, "name": n, "mimeType": mime}));
            }
            return Ok(Self::json_resp(
                StatusCode::OK,
                serde_json::json!({"files": out}).to_string(),
            ));
        }

        unreachable!("unexpected mock gdrive request: {method} {uri}");
    }
}

#[tokio::test]
async fn direct_gdrive_client_uses_1rtt_multipart_2rtt_resumable_and_persistent_id_cache() {
    let state = Arc::new(Mutex::new(InMemoryDriveState::default()));
    let make_store = || {
        OpenDalRemoteStore::from_gdrive_config(GdriveStoreConfig {
            root: "/Bottomless/vol".to_string(),
            credentials: GdriveCredentials {
                client_id: "cid".into(),
                client_secret: "csec".into(),
                refresh_token: "rtok".into(),
            },
            limiter: PriorityLimiterConfig {
                requests_per_sec: 500.0,
                burst_capacity: 100.0,
                max_retries: 2,
                base_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(20),
            },
            custom_transport: Some(HttpTransporter::new(MockGdriveV3Transport {
                state: Arc::clone(&state),
            })),
        })
        .unwrap()
    };

    let store = make_store();
    // Pre-create `packs/` folder once.
    store.create_dir("packs/").await.unwrap();

    // 1. Immutable Pack <= 5 MiB uses EXACTLY 1 HTTP request (multipart/related, 0 lookup RTTs).
    let reqs_before = state.lock().http_requests;
    let small_pack = vec![0xABu8; 256 * 1024];
    store
        .put(
            "packs/000001_01950000000070008000000000000001.bpack",
            small_pack.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        state.lock().http_requests - reqs_before,
        1,
        "immutable Pack <= 5 MiB must upload in exactly 1 HTTP request"
    );

    // 2. Immutable Pack > 5 MiB uses EXACTLY 2 HTTP requests (initiate + single full-body PUT).
    let reqs_before = state.lock().http_requests;
    let big_pack: Vec<u8> = (0..(6 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    store
        .put(
            "packs/000001_01950000000070008000000000000002.bpack",
            big_pack.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        state.lock().http_requests - reqs_before,
        2,
        "immutable Pack > 5 MiB must upload in exactly 2 HTTP requests (no 4 MiB chunk slicing)"
    );

    // 3. Cached Range-GET uses EXACTLY 1 HTTP request.
    let reqs_before = state.lock().http_requests;
    let slice = store
        .get_range(
            "packs/000001_01950000000070008000000000000002.bpack",
            1024..2048,
        )
        .await
        .unwrap();
    assert_eq!(slice, &big_pack[1024..2048]);
    assert_eq!(state.lock().http_requests - reqs_before, 1);

    // 4. Fresh client listing `packs/` populates its ID cache so subsequent Range-GET is 1 RTT.
    let fresh_store = make_store();
    let mut listed = fresh_store.list("packs/").await.unwrap();
    listed.sort();
    assert_eq!(
        listed,
        vec![
            "packs/000001_01950000000070008000000000000001.bpack",
            "packs/000001_01950000000070008000000000000002.bpack",
        ]
    );
    let reqs_before = state.lock().http_requests;
    let slice2 = fresh_store
        .get_range("packs/000001_01950000000070008000000000000001.bpack", 0..64)
        .await
        .unwrap();
    assert_eq!(slice2, &small_pack[0..64]);
    assert_eq!(state.lock().http_requests - reqs_before, 1);

    // 5. Mutable overwrite uses PATCH (and resumable PATCH for > 5 MiB), re-resolving stale IDs
    // without creating duplicate files; delete cleans up and exists reflects deletion.
    store.put("meta/volume.json", b"v1".to_vec()).await.unwrap();
    store.put("meta/volume.json", b"v2".to_vec()).await.unwrap();
    assert_eq!(store.get("meta/volume.json").await.unwrap(), b"v2");

    // Simulate another client replacing `meta/volume.json` under a brand-new Drive file ID so
    // `store`'s cached ID becomes stale (404 on first PATCH): `put` must re-resolve and PATCH
    // the new ID rather than POSTing a duplicate file!
    {
        let mut st = state.lock();
        let old_id = st
            .files
            .iter()
            .find_map(|(id, (_, name, _, _))| (name == "volume.json").then(|| id.clone()))
            .unwrap();
        let (parent, name, mime, _) = st.files.remove(&old_id).unwrap();
        st.files.insert(
            "f_replaced".to_string(),
            (parent, name, mime, b"v2".to_vec()),
        );
    }
    let big_mutable = vec![0x5Au8; 5 * 1024 * 1024 + 128];
    store
        .put("meta/volume.json", big_mutable.clone())
        .await
        .unwrap();
    assert_eq!(store.get("meta/volume.json").await.unwrap(), big_mutable);
    let vol_json_count = state
        .lock()
        .files
        .values()
        .filter(|(_, name, _, _)| name == "volume.json")
        .count();
    assert_eq!(
        vol_json_count, 1,
        "stale-ID 404 on mutable PATCH must re-resolve and overwrite in place without duplicates"
    );

    // 6. Immutable `.db.zst.enc` snapshots also upload in 1 RTT (<= 5 MiB) without files.list.
    store
        .create_dir("meta/epochs/000001_h1/snapshots/")
        .await
        .unwrap();
    let reqs_before = state.lock().http_requests;
    store
        .put(
            "meta/epochs/000001_h1/snapshots/000000000001.db.zst.enc",
            vec![0x77u8; 64 * 1024],
        )
        .await
        .unwrap();
    assert_eq!(
        state.lock().http_requests - reqs_before,
        1,
        "immutable .db.zst.enc snapshot <= 5 MiB must upload in 1 HTTP request"
    );

    assert!(store.exists("meta/volume.json").await.unwrap());
    store.delete("meta/volume.json").await.unwrap();
    assert!(!store.exists("meta/volume.json").await.unwrap());
}

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore};
use bottomless_core::lease::{
    LeaseError, LeaseManager, acquire_next_epoch, epoch_prefix, fetch_winning_lease,
    lease_claim_path, persist_fence_if_superseded, read_local_lease_state,
    read_local_lease_state_readonly,
};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::manifest::{LeaseRecord, MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::packer::{Packer, PackerConfig, PackerError};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError, RemoteStore,
    S3StoreConfig,
};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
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
// Universal Lease fencing tests
// ---------------------------------------------------------------------------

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
            tls_policy: None,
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
            tls_policy: None,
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
async fn lease_verify_singleflight_coalescing_invalidation_generation_debounce_and_fencing() {
    use async_trait::async_trait;
    use std::ops::Range;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    /// Deterministic `RemoteStore` wrapper that counts `list()` calls and can pause a specific
    /// `list()` invocation mid-flight to test concurrent singleflight and generation invalidation.
    struct BarrierListRemote {
        inner: Arc<dyn RemoteStore>,
        list_calls: AtomicUsize,
        pause_on_list_call: AtomicUsize, // 1-indexed call number to pause, or 0 for none
        list_entered: Arc<Notify>,
        list_release: Arc<Notify>,
    }

    #[async_trait]
    impl RemoteStore for BarrierListRemote {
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
        async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
            self.inner.get_range(path, range).await
        }
        async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
            self.inner.exists(path).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
            let call_num = self.list_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let entries = self.inner.list(prefix).await?;
            if self.pause_on_list_call.load(Ordering::SeqCst) == call_num {
                self.list_entered.notify_one();
                self.list_release.notified().await;
            }
            Ok(entries)
        }
        async fn delete(&self, path: &str) -> Result<(), RemoteError> {
            self.inner.delete(path).await
        }
    }

    let tmp = TempDir::new().unwrap();
    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let list_entered = Arc::new(Notify::new());
    let list_release = Arc::new(Notify::new());
    let remote = Arc::new(BarrierListRemote {
        inner: mem,
        list_calls: AtomicUsize::new(0),
        pause_on_list_call: AtomicUsize::new(0),
        list_entered: list_entered.clone(),
        list_release: list_release.clone(),
    });
    let keystore = InMemoryKeyStore::new();
    let initial_ns = 100_000_000_000i64;
    let clock = Arc::new(ManualClock::new(initial_ns));

    let init = init_volume(
        InitOptions {
            name: "singleflight-vol".to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(tmp.path().join("cfg")),
            data_dir: Some(tmp.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = keystore.load_master_key(&init.volume_id).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);
    let manager = Arc::new(
        LeaseManager::open(
            &init.data_dir,
            remote.clone(),
            init.volume_id,
            keys.clone(),
            clock.clone(),
        )
        .unwrap(),
    );

    // 1. Concurrent 8-way retry wave after startup coalesces into ONE live `meta/leases/` LIST!
    remote.list_calls.store(0, Ordering::SeqCst);
    remote.pause_on_list_call.store(1, Ordering::SeqCst);
    let first_verify_ns = initial_ns + 1_000_000_000;
    clock.set_ns(first_verify_ns);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let m = manager.clone();
        handles.push(tokio::spawn(
            async move { m.verify_lease_for_upload().await },
        ));
    }
    list_entered.notified().await;
    // Let the remaining 7 callers pile up behind `verify_lock`.
    tokio::time::sleep(Duration::from_millis(20)).await;
    list_release.notify_waiters();
    for h in handles {
        h.await.unwrap().unwrap();
    }
    assert_eq!(
        remote.list_calls.load(Ordering::SeqCst),
        1,
        "8 concurrent verify_lease_for_upload callers must coalesce into 1 live LIST"
    );
    assert_eq!(
        read_local_lease_state(&init.data_dir.join("local.db"))
            .unwrap()
            .lease_verified_at_ns,
        first_verify_ns,
        "first verify must immediately persist lease_verified_at_ns"
    );

    // 2. Redundant `FULL`-synced timestamp persistence debounced when advanced `< 5s`,
    //    then persists once advanced `>= 5s`.
    remote.pause_on_list_call.store(0, Ordering::SeqCst);
    clock.advance_ns(2 * 1_000_000_000); // +2s (< 5s)
    manager.invalidate_verify_cache();
    manager.verify_lease_for_upload().await.unwrap();
    assert_eq!(remote.list_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        read_local_lease_state(&init.data_dir.join("local.db"))
            .unwrap()
            .lease_verified_at_ns,
        first_verify_ns,
        "verify advancing < 5s must skip redundant FULL-synced local.db timestamp write"
    );

    clock.advance_ns(3 * 1_000_000_000); // +5s total (>= 5s)
    let persisted_second_ns = clock.now_ns();
    manager.invalidate_verify_cache();
    manager.verify_lease_for_upload().await.unwrap();
    assert_eq!(remote.list_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        read_local_lease_state(&init.data_dir.join("local.db"))
            .unwrap()
            .lease_verified_at_ns,
        persisted_second_ns,
        "verify advancing >= 5s must persist updated lease_verified_at_ns"
    );

    // 3. Mid-flight `invalidate_verify_cache()` generation bump MUST force a fresh live listing
    //    even while an earlier generation's listing is in flight, and fencing MUST persist
    //    `lease_fenced = 1` immediately even within `< 5s`!
    clock.advance_ns(1_000_000_000); // +1s (< 5s debounce window)
    manager.invalidate_verify_cache();
    remote.pause_on_list_call.store(4, Ordering::SeqCst);

    let leader = {
        let m = manager.clone();
        tokio::spawn(async move { m.verify_lease_for_upload().await })
    };
    list_entered.notified().await;

    // While `leader`'s listing (which already snapshotted epoch 1) is paused in flight,
    // Host B takes over epoch 2 on remote AND `invalidate_verify_cache()` bumps generation!
    let holder_b = Uuid::new_v4();
    let rec2 = LeaseRecord {
        volume_id: init.volume_id,
        epoch: 2,
        holder_id: holder_b,
        acquired_at_ns: clock.now_ns(),
    };
    let (p2, b2) = rec2.encrypt(&keys).unwrap();
    remote.inner.put(&p2, b2).await.unwrap();
    manager.invalidate_verify_cache();

    let follower = {
        let m = manager.clone();
        tokio::spawn(async move { m.verify_lease_for_upload().await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    list_release.notify_waiters();

    // Leader started before takeover and saw epoch 1 -> Ok(()), but MUST NOT cache for new gen.
    leader.await.unwrap().unwrap();
    // Follower arrived after invalidation -> MUST run fresh listing (#5), detect epoch 2 fence,
    // and durably persist `lease_fenced = 1` immediately!
    let follower_err = follower.await.unwrap().unwrap_err();
    assert!(
        matches!(
            follower_err,
            LeaseError::Fenced {
                local_epoch: 1,
                winner_epoch: 2,
                winner_holder,
            } if winner_holder == holder_b
        ),
        "expected LeaseError::Fenced for post-invalidation caller, got {follower_err:?}"
    );
    assert_eq!(
        remote.list_calls.load(Ordering::SeqCst),
        5,
        "mid-flight invalidate_verify_cache must force a fresh live meta/leases/ listing"
    );
    assert!(manager.is_fenced());
    assert!(
        read_local_lease_state(&init.data_dir.join("local.db"))
            .unwrap()
            .lease_fenced,
        "fencing must durably persist lease_fenced = 1 immediately regardless of < 5s debounce"
    );
}

#[tokio::test]
async fn delete_batch_checked_runs_bounded_concurrently_and_halts_between_chunks_when_fenced() {
    use bottomless_core::lease::DEFAULT_DELETE_VERIFY_STRIDE;
    use bottomless_core::remote::DEFAULT_DELETE_BATCH_CONCURRENCY;
    use std::sync::atomic::AtomicUsize;

    struct MidBatchFenceRemote {
        inner: Arc<OpenDalRemoteStore>,
        lease_list_calls: AtomicUsize,
        fence_on_list_call: AtomicUsize,
        fence_payload: Mutex<Option<(String, Vec<u8>)>>,
        in_flight_deletes: AtomicUsize,
        max_in_flight_deletes: AtomicUsize,
        deleted_paths: Mutex<Vec<String>>,
        delete_delay: Duration,
    }

    #[async_trait::async_trait]
    impl RemoteStore for MidBatchFenceRemote {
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
            if prefix.starts_with("meta/leases") {
                let n = self.lease_list_calls.fetch_add(1, Ordering::SeqCst) + 1;
                let trigger = self.fence_on_list_call.load(Ordering::SeqCst);
                if trigger > 0 && n == trigger {
                    let payload = self.fence_payload.lock().take();
                    if let Some((lease_path, bytes)) = payload {
                        self.inner.put(&lease_path, bytes).await?;
                    }
                }
            }
            self.inner.list(prefix).await
        }
        async fn delete(&self, path: &str) -> Result<(), RemoteError> {
            let cur = self.in_flight_deletes.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight_deletes.fetch_max(cur, Ordering::SeqCst);
            if !self.delete_delay.is_zero() {
                tokio::time::sleep(self.delete_delay).await;
            }
            self.deleted_paths.lock().push(path.to_string());
            let exists = self.inner.exists(path).await?;
            let res = if exists {
                self.inner.delete(path).await
            } else {
                Err(RemoteError::NotFound(path.to_string()))
            };
            self.in_flight_deletes.fetch_sub(1, Ordering::SeqCst);
            res
        }
    }

    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let ks = InMemoryKeyStore::new();
    let init = init_volume(
        InitOptions {
            name: "batch-del-fence".to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(tmp.path().join("cfg")),
            data_dir: Some(tmp.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        inner.as_ref(),
        Some(&ks),
        clock.as_ref(),
    )
    .await
    .unwrap();
    let keys = VolumeKeys::derive(
        &ks.load_master_key(&init.volume_id).unwrap(),
        &init.volume_id,
    );

    // Part A: Happy path across 2 chunks (70 paths = 68 existing + 2 NotFound) runs concurrently
    // (bounded <= 8) and verifies Lease strictly before each 64-item chunk (2 listings total).
    let mut happy_paths = Vec::new();
    for i in 0..70usize {
        let p = format!("packs/happy_{i:03}.bpack");
        if i != 5 && i != 66 {
            inner.put(&p, vec![i as u8; 16]).await.unwrap();
        }
        happy_paths.push(p);
    }

    let remote_a = Arc::new(MidBatchFenceRemote {
        inner: inner.clone(),
        lease_list_calls: AtomicUsize::new(0),
        fence_on_list_call: AtomicUsize::new(0),
        fence_payload: Mutex::new(None),
        in_flight_deletes: AtomicUsize::new(0),
        max_in_flight_deletes: AtomicUsize::new(0),
        deleted_paths: Mutex::new(Vec::new()),
        delete_delay: Duration::from_millis(5),
    });
    let mgr_a = LeaseManager::open(
        &init.data_dir,
        remote_a.clone(),
        init.volume_id,
        keys.clone(),
        clock.clone(),
    )
    .unwrap();

    let happy_refs: Vec<&str> = happy_paths.iter().map(String::as_str).collect();
    let deleted_a = mgr_a.delete_batch_checked(&happy_refs).await.unwrap();
    assert_eq!(
        deleted_a, 68,
        "NotFound entries must be idempotent and excluded from deleted count"
    );
    assert_eq!(
        remote_a.lease_list_calls.load(Ordering::SeqCst),
        2,
        "70-path sweep across 64-path strides must run 2 uncached Lease checks"
    );
    let max_conc_a = remote_a.max_in_flight_deletes.load(Ordering::SeqCst);
    assert!(
        (2..=DEFAULT_DELETE_BATCH_CONCURRENCY).contains(&max_conc_a),
        "expected bounded concurrent deletes in 2..={DEFAULT_DELETE_BATCH_CONCURRENCY}, got {max_conc_a}"
    );
    for p in &happy_paths {
        assert!(!inner.exists(p).await.unwrap());
    }

    // Direct `RemoteStore::delete_batch` smoke check (bounded concurrency + NotFound idempotency).
    let direct_paths: Vec<String> = (0..12usize)
        .map(|i| format!("packs/direct_{i:02}.bpack"))
        .collect();
    for (i, p) in direct_paths.iter().enumerate() {
        if i != 3 {
            inner.put(p, vec![0x11; 8]).await.unwrap();
        }
    }
    assert_eq!(remote_a.delete_batch(&direct_paths).await.unwrap(), 11);

    // Part B: Mid-sweep Lease takeover between stride 1 (0..64) and stride 2 (64..100) MUST halt
    // immediately with LeaseError::Fenced and issue ZERO deletes for stride 2!
    let mut fenced_paths = Vec::new();
    for i in 0..100usize {
        let p = format!("packs/fence_{i:03}.bpack");
        inner.put(&p, vec![0xAB; 16]).await.unwrap();
        fenced_paths.push(p);
    }

    let holder_b = Uuid::new_v4();
    let takeover = LeaseRecord {
        volume_id: init.volume_id,
        epoch: 2,
        holder_id: holder_b,
        acquired_at_ns: clock.now_ns(),
    };
    let (takeover_path, takeover_bytes) = takeover.encrypt(&keys).unwrap();

    let remote_b = Arc::new(MidBatchFenceRemote {
        inner: inner.clone(),
        lease_list_calls: AtomicUsize::new(0),
        fence_on_list_call: AtomicUsize::new(2), // fence on chunk 2's pre-delete Lease check
        fence_payload: Mutex::new(Some((takeover_path, takeover_bytes))),
        in_flight_deletes: AtomicUsize::new(0),
        max_in_flight_deletes: AtomicUsize::new(0),
        deleted_paths: Mutex::new(Vec::new()),
        delete_delay: Duration::from_millis(5),
    });
    let mgr_b = LeaseManager::open(
        &init.data_dir,
        remote_b.clone(),
        init.volume_id,
        keys.clone(),
        clock.clone(),
    )
    .unwrap();

    let fenced_refs: Vec<&str> = fenced_paths.iter().map(String::as_str).collect();
    let err = mgr_b.delete_batch_checked(&fenced_refs).await.unwrap_err();
    assert!(
        matches!(
            err,
            LeaseError::Fenced {
                local_epoch: 1,
                winner_epoch: 2,
                winner_holder,
            } if winner_holder == holder_b
        ),
        "expected LeaseError::Fenced between chunks, got {err:?}"
    );
    assert_eq!(remote_b.lease_list_calls.load(Ordering::SeqCst), 2);
    let max_conc_b = remote_b.max_in_flight_deletes.load(Ordering::SeqCst);
    assert!(
        (2..=DEFAULT_DELETE_BATCH_CONCURRENCY).contains(&max_conc_b),
        "chunk 1 deletes must execute with bounded concurrency, got {max_conc_b}"
    );
    let issued = remote_b.deleted_paths.lock().clone();
    assert_eq!(
        issued.len(),
        DEFAULT_DELETE_VERIFY_STRIDE,
        "must stop immediately after stride 1 with zero stride-2 deletes"
    );
    for (idx, p) in fenced_paths.iter().enumerate() {
        if idx < DEFAULT_DELETE_VERIFY_STRIDE {
            assert!(
                !inner.exists(p).await.unwrap(),
                "stride-1 path {p} should be deleted"
            );
        } else {
            assert!(
                inner.exists(p).await.unwrap(),
                "stride-2 path {p} must NOT be deleted after mid-batch Lease fencing"
            );
        }
    }
    assert!(mgr_b.is_fenced());
    assert!(
        read_local_lease_state(&init.data_dir.join("local.db"))
            .unwrap()
            .lease_fenced
    );

    // Part C & D: Mid-stride `is_fenced()` check inside a <= 64-path stride:
    //   - Part C (32 paths): flipping `fenced_flag` while the initial 8 deletes are in flight
    //     MUST halt immediately without launching the remaining 24 queued deletes.
    //   - Part D (4 paths, <= 8): flipping `fenced_flag` before the final delete returns MUST
    //     return `Err(LeaseError::Fenced)` rather than `Ok` (protecting PackGc Step 6).
    let tmp_mid = TempDir::new().unwrap();
    let inner_mid = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let ks_mid = InMemoryKeyStore::new();
    let init_mid = init_volume(
        InitOptions {
            name: "mid-stride-fence".to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(tmp_mid.path().join("cfg")),
            data_dir: Some(tmp_mid.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        inner_mid.as_ref(),
        Some(&ks_mid),
        clock.as_ref(),
    )
    .await
    .unwrap();
    let keys_mid = VolumeKeys::derive(
        &ks_mid.load_master_key(&init_mid.volume_id).unwrap(),
        &init_mid.volume_id,
    );

    struct SlotFenceRemote {
        inner: Arc<OpenDalRemoteStore>,
        flag_slot: Arc<Mutex<Option<Arc<AtomicBool>>>>,
        flipped: AtomicBool,
        deletes_started: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl RemoteStore for SlotFenceRemote {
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
            self.inner.list(prefix).await
        }
        async fn delete(&self, path: &str) -> Result<(), RemoteError> {
            self.deletes_started.fetch_add(1, Ordering::SeqCst);
            if !self.flipped.swap(true, Ordering::SeqCst) {
                let flag = self.flag_slot.lock().clone();
                if let Some(flag) = flag {
                    flag.store(true, Ordering::Release);
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.inner.delete(path).await
        }
    }

    // Part C: 32 paths inside a single 64-path stride -> halts with <= 8 deletes launched!
    let mut sub_paths = Vec::new();
    for i in 0..32usize {
        let p = format!("packs/sub_{i:02}.bpack");
        inner_mid.put(&p, vec![0xCD; 8]).await.unwrap();
        sub_paths.push(p);
    }
    let slot_c: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let slot_remote_c = Arc::new(SlotFenceRemote {
        inner: inner_mid.clone(),
        flag_slot: slot_c.clone(),
        flipped: AtomicBool::new(false),
        deletes_started: AtomicUsize::new(0),
    });
    let mgr_c = LeaseManager::open(
        &init_mid.data_dir,
        slot_remote_c.clone(),
        init_mid.volume_id,
        keys_mid.clone(),
        clock.clone(),
    )
    .unwrap();
    *slot_c.lock() = Some(mgr_c.fenced_flag());

    let sub_refs: Vec<&str> = sub_paths.iter().map(String::as_str).collect();
    let err_c = mgr_c.delete_batch_checked(&sub_refs).await.unwrap_err();
    assert!(matches!(err_c, LeaseError::Fenced { .. }));
    let started_c = slot_remote_c.deletes_started.load(Ordering::SeqCst);
    assert!(
        started_c <= DEFAULT_DELETE_BATCH_CONCURRENCY,
        "mid-stride fencing must halt without launching queued deletes (started {started_c} > {DEFAULT_DELETE_BATCH_CONCURRENCY})"
    );

    // Part D: Small 4-path batch where fence flips during delete MUST return Err(Fenced), never Ok.
    let small_paths: Vec<String> = (0..4usize)
        .map(|i| format!("packs/small_{i:02}.bpack"))
        .collect();
    for p in &small_paths {
        inner_mid.put(p, vec![0xEF; 8]).await.unwrap();
    }
    let slot_d: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let slot_remote_d = Arc::new(SlotFenceRemote {
        inner: inner_mid.clone(),
        flag_slot: slot_d.clone(),
        flipped: AtomicBool::new(false),
        deletes_started: AtomicUsize::new(0),
    });
    let mgr_d = LeaseManager::open(
        &init_mid.data_dir,
        slot_remote_d.clone(),
        init_mid.volume_id,
        keys_mid.clone(),
        clock.clone(),
    )
    .unwrap();
    *slot_d.lock() = Some(mgr_d.fenced_flag());
    let small_refs: Vec<&str> = small_paths.iter().map(String::as_str).collect();
    let err_d = mgr_d.delete_batch_checked(&small_refs).await.unwrap_err();
    assert!(
        matches!(err_d, LeaseError::Fenced { .. }),
        "<=64-path batch must re-check is_fenced() before returning Ok, got {err_d:?}"
    );
}

#[tokio::test]
async fn parallel_cold_start_success_and_deferred_verified_at_flush() {
    let tmp = TempDir::new().unwrap();
    let remote = Arc::new(OpenDalRemoteStore::from_fs(&tmp.path().join("remote")).unwrap());
    let keystore = InMemoryKeyStore::new();
    let initial_ns = 1_700_100_000_000_000_000i64;
    let clock = Arc::new(ManualClock::new(initial_ns));

    let init = init_volume(
        InitOptions {
            name: "parallel-ok".into(),
            remote_uri: format!("file://{}", tmp.path().join("remote").display()),
            config_dir: Some(tmp.path().join("cfg")),
            data_dir: Some(tmp.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = keystore.load_master_key(&init.volume_id).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);

    // 1. Parallel cold-start: prime_auth once, then overlap manifest verify, live Lease scan,
    //    and LocalVfs::open_with_runtime via tokio::join! with zero throwaway local.db opens.
    let first_verify_ns = initial_ns + 10_000_000_000;
    clock.set_ns(first_verify_ns);

    remote.prime_auth().await.unwrap();
    let data_dir_open = init.data_dir.clone();
    let keys_open = keys.clone();
    let clock_open = clock.clone();
    let remote_open = remote.clone();

    let (manifest_res, winner_res, vfs_join) = tokio::join!(
        async {
            let raw = remote.get(MANIFEST_REMOTE_PATH).await?;
            let manifest: VolumeManifest = serde_json::from_slice(&raw).unwrap();
            manifest.verify(&keys).unwrap();
            Ok::<(), RemoteError>(())
        },
        fetch_winning_lease(remote.as_ref(), init.volume_id, &keys),
        tokio::task::spawn_blocking(move || {
            LocalVfs::open_with_runtime(
                &data_dir_open,
                keys_open,
                clock_open,
                DEFAULT_SEAL_DEBOUNCE_NS,
                remote_open,
                SpaceManagerConfig::for_data_dir(&data_dir_open),
            )
        }),
    );
    manifest_res.unwrap();
    let winner = winner_res.unwrap();
    let vfs = Arc::new(vfs_join.unwrap().unwrap());

    let lm = LeaseManager::from_local_cache(
        vfs.local_cache(),
        remote.clone(),
        init.volume_id,
        keys.clone(),
        clock.clone(),
    )
    .unwrap();
    lm.apply_live_verify_winner(winner).await.unwrap();
    assert!(!lm.is_fenced());

    let persisted = read_local_lease_state_readonly(&init.data_dir.join("local.db")).unwrap();
    assert_eq!(persisted.lease_verified_at_ns, first_verify_ns);
    assert!(!persisted.lease_fenced);

    drop(lm);
    drop(vfs);

    // 2. Deferred verified_at path (used by standalone `gc` strictly before LocalVfs open):
    //    verify_lease_uncached() succeeds without opening local.db for write, then
    //    attach_local_cache() flushes the deferred timestamp through the open LocalCache.
    let deferred_verify_ns = first_verify_ns + 20_000_000_000;
    clock.set_ns(deferred_verify_ns);
    let ro_state = read_local_lease_state_readonly(&init.data_dir.join("local.db")).unwrap();
    let lm_deferred = LeaseManager::from_local_state_deferred(
        &init.data_dir,
        ro_state,
        remote.clone(),
        init.volume_id,
        keys.clone(),
        clock.clone(),
    );
    lm_deferred.verify_lease_uncached().await.unwrap();

    // Still unchanged on disk before LocalCache attaches (no throwaway local.db write-open).
    let before_attach = read_local_lease_state_readonly(&init.data_dir.join("local.db")).unwrap();
    assert_eq!(before_attach.lease_verified_at_ns, first_verify_ns);

    let vfs2 = Arc::new(
        LocalVfs::open_with_runtime(
            &init.data_dir,
            keys,
            clock,
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote,
            SpaceManagerConfig::for_data_dir(&init.data_dir),
        )
        .unwrap(),
    );
    lm_deferred.attach_local_cache(vfs2.local_cache());

    let after_attach = read_local_lease_state_readonly(&init.data_dir.join("local.db")).unwrap();
    assert_eq!(after_attach.lease_verified_at_ns, deferred_verify_ns);
    assert!(!after_attach.lease_fenced);
}

#[tokio::test]
async fn parallel_cold_start_fencing_persists_durably_immediately() {
    let tmp = TempDir::new().unwrap();
    let remote = Arc::new(OpenDalRemoteStore::from_fs(&tmp.path().join("remote")).unwrap());
    let keystore = InMemoryKeyStore::new();
    let clock = Arc::new(ManualClock::new(1_700_200_000_000_000_000));

    let init = init_volume(
        InitOptions {
            name: "parallel-fence".into(),
            remote_uri: format!("file://{}", tmp.path().join("remote").display()),
            config_dir: Some(tmp.path().join("cfg")),
            data_dir: Some(tmp.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = keystore.load_master_key(&init.volume_id).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);

    // Host B supersedes epoch 1 with epoch 2.
    let holder_b = Uuid::new_v4();
    let winner_b = acquire_next_epoch(
        remote.as_ref(),
        init.volume_id,
        &keys,
        holder_b,
        clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(winner_b.epoch, 2);

    // Case A: Deferred manager (run_gc pre-open check) MUST persist lease_fenced = 1 immediately
    //         even without LocalCache attached.
    let ro_state = read_local_lease_state_readonly(&init.data_dir.join("local.db")).unwrap();
    assert!(!ro_state.lease_fenced);
    let lm_deferred = LeaseManager::from_local_state_deferred(
        &init.data_dir,
        ro_state,
        remote.clone(),
        init.volume_id,
        keys.clone(),
        clock.clone(),
    );
    let err = lm_deferred.verify_lease_uncached().await.unwrap_err();
    assert!(matches!(
        err,
        LeaseError::Fenced {
            local_epoch: 1,
            winner_epoch: 2,
            winner_holder
        } if winner_holder == holder_b
    ));
    assert!(lm_deferred.is_fenced());
    assert!(
        read_local_lease_state_readonly(&init.data_dir.join("local.db"))
            .unwrap()
            .lease_fenced,
        "deferred LeaseManager MUST durably persist lease_fenced = 1 immediately"
    );

    // Case B: Parallel cold-start with LocalVfs::open_with_runtime + apply_live_verify_winner
    //         on a second Volume dir (simulating Host A mounting after Host B took over).
    let init2 = init_volume(
        InitOptions {
            name: "parallel-fence-2".into(),
            remote_uri: format!("file://{}", tmp.path().join("remote2").display()),
            config_dir: Some(tmp.path().join("cfg2")),
            data_dir: Some(tmp.path().join("data2")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        &OpenDalRemoteStore::from_fs(&tmp.path().join("remote2")).unwrap(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();
    let remote2 = Arc::new(OpenDalRemoteStore::from_fs(&tmp.path().join("remote2")).unwrap());
    let mk2 = keystore.load_master_key(&init2.volume_id).unwrap();
    let keys2 = VolumeKeys::derive(&mk2, &init2.volume_id);
    let holder_b2 = Uuid::new_v4();
    acquire_next_epoch(
        remote2.as_ref(),
        init2.volume_id,
        &keys2,
        holder_b2,
        clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();

    let data_dir2 = init2.data_dir.clone();
    let keys2_open = keys2.clone();
    let clock2_open = clock.clone();
    let remote2_open = remote2.clone();
    let (winner2_res, vfs2_join) = tokio::join!(
        fetch_winning_lease(remote2.as_ref(), init2.volume_id, &keys2),
        tokio::task::spawn_blocking(move || {
            LocalVfs::open_with_runtime(
                &data_dir2,
                keys2_open,
                clock2_open,
                DEFAULT_SEAL_DEBOUNCE_NS,
                remote2_open,
                SpaceManagerConfig::for_data_dir(&data_dir2),
            )
        }),
    );
    let winner2 = winner2_res.unwrap();
    let vfs2 = Arc::new(vfs2_join.unwrap().unwrap());
    let lm2 = LeaseManager::from_local_cache(
        vfs2.local_cache(),
        remote2,
        init2.volume_id,
        keys2,
        clock.clone(),
    )
    .unwrap();
    let fenced_err = lm2.apply_live_verify_winner(winner2).await.unwrap_err();
    assert!(matches!(
        fenced_err,
        LeaseError::Fenced {
            local_epoch: 1,
            winner_epoch: 2,
            winner_holder
        } if winner_holder == holder_b2
    ));
    assert!(lm2.is_fenced());
    assert!(
        read_local_lease_state_readonly(&init2.data_dir.join("local.db"))
            .unwrap()
            .lease_fenced,
        "parallel startup apply_live_verify_winner MUST persist lease_fenced = 1 durably"
    );
    drop(lm2);
    drop(vfs2);

    // Case C: Fallback persist_fence_if_superseded (when LocalVfs::open_with_runtime fails
    //         while fetch_winning_lease observed a superseded epoch).
    let init3 = init_volume(
        InitOptions {
            name: "parallel-fence-3".into(),
            remote_uri: format!("file://{}", tmp.path().join("remote3").display()),
            config_dir: Some(tmp.path().join("cfg3")),
            data_dir: Some(tmp.path().join("data3")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        &OpenDalRemoteStore::from_fs(&tmp.path().join("remote3")).unwrap(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();
    let matching_winner = LeaseRecord {
        volume_id: init3.volume_id,
        epoch: 1,
        holder_id: init3.holder_id,
        acquired_at_ns: clock.now_ns(),
    };
    assert!(
        !persist_fence_if_superseded(&init3.data_dir, &matching_winner)
            .await
            .unwrap(),
        "matching winner must not fence local host"
    );
    assert!(
        !read_local_lease_state_readonly(&init3.data_dir.join("local.db"))
            .unwrap()
            .lease_fenced,
        "matching winner must leave lease_fenced == false"
    );

    let superseded_winner = LeaseRecord {
        volume_id: init3.volume_id,
        epoch: 2,
        holder_id: Uuid::new_v4(),
        acquired_at_ns: clock.now_ns(),
    };
    assert!(
        persist_fence_if_superseded(&init3.data_dir, &superseded_winner)
            .await
            .unwrap()
    );
    assert!(
        read_local_lease_state_readonly(&init3.data_dir.join("local.db"))
            .unwrap()
            .lease_fenced,
        "persist_fence_if_superseded MUST durably persist lease_fenced = 1"
    );
}

#[tokio::test]
async fn parallel_cold_start_wrong_key_leaves_surviving_work_file_intact() {
    let tmp = TempDir::new().unwrap();
    let remote_dir = tmp.path().join("remote");
    let remote = Arc::new(OpenDalRemoteStore::from_fs(&remote_dir).unwrap());
    let keystore = InMemoryKeyStore::new();
    let clock = Arc::new(ManualClock::new(1_700_300_000_000_000_000));

    let init = init_volume(
        InitOptions {
            name: "wrong-key-work".into(),
            remote_uri: format!("file://{}", remote_dir.display()),
            config_dir: Some(tmp.path().join("cfg")),
            data_dir: Some(tmp.path().join("data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let right_master = keystore.load_master_key(&init.volume_id).unwrap();
    let right_keys = VolumeKeys::derive(&right_master, &init.volume_id);
    let wrong_keys = VolumeKeys::derive(&MasterKey::from_bytes([0xAB; 32]), &init.volume_id);

    // 1. Write a >4 KiB staged file and drop LocalVfs while handle is still open to simulate a
    //    crash leaving a surviving `work/<inode>.dat` file on disk.
    let payload: Vec<u8> = (0..(64 * 1024usize)).map(|i| (i % 251) as u8).collect();
    let staged_inode = {
        let vfs = LocalVfs::open_with_runtime(
            &init.data_dir,
            right_keys.clone(),
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            SpaceManagerConfig::for_data_dir(&init.data_dir),
        )
        .unwrap();
        let (attr, open_res) = vfs
            .create(
                ROOT_INODE,
                b"staged.bin",
                0o644,
                OpenFlags::WRITE,
                PrincipalId { uid: 0, gid: 0 },
            )
            .unwrap();
        let written = vfs.write(open_res.fh, 0, &payload).unwrap();
        assert_eq!(written as usize, payload.len());
        attr.inode
    };

    let work_file = init
        .data_dir
        .join("work")
        .join(format!("{}.dat", staged_inode.0));
    assert!(
        work_file.exists(),
        "simulated crash must leave surviving work/<inode>.dat on disk"
    );

    // 2. Parallel cold-start with WRONG keys: deferred-recovery VFS open overlaps with manifest
    //    MAC verification; manifest verification fails, so run_startup_recovery() is NOT called.
    let data_dir_wrong = init.data_dir.clone();
    let wrong_keys_open = wrong_keys.clone();
    let clock_wrong = clock.clone();
    let remote_wrong = remote.clone();
    let (manifest_err, vfs_wrong_join) = tokio::join!(
        async {
            let raw = remote.get(MANIFEST_REMOTE_PATH).await.unwrap();
            let manifest: VolumeManifest = serde_json::from_slice(&raw).unwrap();
            manifest.verify(&wrong_keys)
        },
        tokio::task::spawn_blocking(move || {
            LocalVfs::open_with_runtime_deferred_recovery(
                &data_dir_wrong,
                wrong_keys_open,
                clock_wrong,
                DEFAULT_SEAL_DEBOUNCE_NS,
                remote_wrong,
                SpaceManagerConfig::for_data_dir(&data_dir_wrong),
            )
        }),
    );
    assert!(
        manifest_err.is_err(),
        "manifest MAC verification must reject wrong VolumeKeys"
    );
    let vfs_wrong = vfs_wrong_join.unwrap().unwrap();
    drop(vfs_wrong);

    // Surviving work file MUST still be intact on disk (never sealed/unlinked under wrong keys).
    assert!(
        work_file.exists(),
        "wrong-key parallel cold-start must leave work/<inode>.dat intact"
    );

    // 3. Subsequent cold-start with the RIGHT keys verifies manifest, runs deferred startup
    //    recovery, reads back the exact payload, and flushes cleanly without ChunkDigestMismatch.
    let raw = remote.get(MANIFEST_REMOTE_PATH).await.unwrap();
    let manifest: VolumeManifest = serde_json::from_slice(&raw).unwrap();
    manifest.verify(&right_keys).unwrap();

    let vfs_right = Arc::new(
        LocalVfs::open_with_runtime_deferred_recovery(
            &init.data_dir,
            right_keys.clone(),
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            SpaceManagerConfig::for_data_dir(&init.data_dir),
        )
        .unwrap(),
    );
    vfs_right.run_startup_recovery().unwrap();
    assert!(
        !work_file.exists(),
        "right-key recovery must seal and clean up surviving work/<inode>.dat"
    );

    let open_res = vfs_right.open(staged_inode, OpenFlags::READ).unwrap();
    let mut read_back = Vec::new();
    let mut offset = 0u64;
    while (offset as usize) < payload.len() {
        let bytes = vfs_right.read(open_res.fh, offset, 32 * 1024).unwrap();
        if bytes.is_empty() {
            break;
        }
        offset += bytes.len() as u64;
        read_back.extend_from_slice(&bytes);
    }
    vfs_right.release(open_res.fh).unwrap();
    assert_eq!(read_back, payload);

    let lm = Arc::new(
        LeaseManager::from_local_cache(
            vfs_right.local_cache(),
            remote.clone(),
            init.volume_id,
            right_keys,
            clock,
        )
        .unwrap(),
    );
    let packer = Packer::new(
        vfs_right,
        remote,
        PackerConfig::for_data_dir(&init.data_dir),
    )
    .with_lease_manager(lm);
    let summary = packer.flush().await.unwrap();
    assert!(
        summary.packs_uploaded >= 1,
        "recovered Chunk must pack and upload cleanly under right keys"
    );
}

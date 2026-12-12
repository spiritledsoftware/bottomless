use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bottomless_core::clock::SystemClock;
use bottomless_core::config::{KeyStoreConfig, PlatformPaths};
use bottomless_core::crypto::VolumeKeys;
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore, RECOVERY_KEY_ENV_VAR};
use bottomless_core::lease::LeaseManager;
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{OpenDalRemoteStore, RemoteStore, S3StoreConfig};
use bottomless_core::replicator::{Replicator, ReplicatorConfig};
use bottomless_core::restore::{RestoreOptions, restore_volume};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::verify::verify_volume;
use bottomless_core::vfs::{CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use bottomless_fuse::platform::check_mount_prerequisites;
use parking_lot::Mutex;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn bottomless_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottomless")
}

/// Create a short-path temporary directory so Unix IPC socket paths stay well under the
/// 104-byte `sun_path` limit on macOS.
fn short_tempdir() -> TempDir {
    #[cfg(unix)]
    {
        tempfile::Builder::new()
            .prefix("bl21-")
            .tempdir_in("/tmp")
            .expect("create short tempdir in /tmp")
    }
    #[cfg(not(unix))]
    {
        tempfile::Builder::new()
            .prefix("bl21-")
            .tempdir()
            .expect("create tempdir")
    }
}

/// Create a short-path per-test runtime directory (mode `0700` on Unix) so `TMPDIR` and
/// `XDG_RUNTIME_DIR` isolate each test's Unix IPC sockets and stay well under the 104-byte
/// `sun_path` limit.
fn create_runtime_dir(base: &Path) -> PathBuf {
    let rt = base.join("rt");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&rt)
            .expect("create isolated runtime dir");
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&rt).expect("create isolated runtime dir");
    }
    rt
}

fn test_ipc_socket_path(runtime_dir: &Path, volume: &str) -> PathBuf {
    // SAFETY: `geteuid` is always safe to call and has no preconditions.
    #[cfg(unix)]
    let uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let uid = 0u32;
    let sock =
        PlatformPaths::ipc_socket_path_with_env(volume, Some(runtime_dir), Some(runtime_dir), uid);
    assert!(
        sock.as_os_str().as_encoded_bytes().len() < 100,
        "isolated IPC socket path must stay < 100 bytes: {}",
        sock.display()
    );
    sock
}

fn wait_for_socket_gone(socket_path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while socket_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn extract_recovery_key(stdout: &str) -> String {
    stdout
        .split_whitespace()
        .find(|tok| tok.starts_with("bkey1"))
        .map(ToOwned::to_owned)
        .expect("CLI output must print a bkey1... recovery key")
}

// ---------------------------------------------------------------------------
// Lightweight in-process HTTP mock S3 server (path-style /{bucket}/{key})
// ---------------------------------------------------------------------------

struct MockS3State {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
}

struct MockS3Server {
    endpoint: String,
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
            handle,
        }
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
                    "<Name>{}</Name><Prefix>{}</Prefix><IsTruncated>false</IsTruncated>",
                    xml_escape(&bucket),
                    xml_escape(&prefix)
                ));
                let mut common_prefixes = BTreeSet::new();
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
                        "<Contents><Key>{}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>{}</Size><ETag>\"deadbeef\"</ETag></Contents>",
                        xml_escape(k),
                        v.len()
                    ));
                }
                for cp in common_prefixes {
                    xml.push_str(&format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        xml_escape(&cp)
                    ));
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", "application/xml", vec![], xml.into_bytes())
            } else {
                match method {
                    "PUT" => {
                        if if_none_match.as_deref() == Some("*") {
                            let mut objs = state.objects.lock();
                            if let std::collections::btree_map::Entry::Vacant(e) = objs.entry(key) {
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
            && let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// ---------------------------------------------------------------------------
// 1. CLI tests: `bottomless service template` and `bottomless mount --daemon`
// ---------------------------------------------------------------------------

#[test]
fn cli_service_template_renders_launchd_and_systemd() {
    let tmp = short_tempdir();
    let plist_out = tmp.path().join("com.bottomless.mount.dev.plist");
    let cfg_dir = tmp.path().join("cfg & dir");

    let mac_out = Command::new(bottomless_bin())
        .args([
            "service",
            "template",
            "--platform",
            "macos",
            "--volume",
            "dev",
            "--mountpoint",
            "/Users/dev/Volumes/a & b",
            "--binary",
            "/usr/local/bin/bottomless",
            "--log-file",
            "/Users/dev/Library/Logs/dev.log",
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--output",
            plist_out.to_str().unwrap(),
        ])
        .output()
        .expect("run bottomless service template macos");
    assert!(
        mac_out.status.success(),
        "service template macos failed: {}",
        String::from_utf8_lossy(&mac_out.stderr)
    );

    let plist = fs::read_to_string(&plist_out).unwrap();
    assert!(plist.contains("<key>Label</key>\n    <string>com.bottomless.mount.dev</string>"));
    assert!(plist.contains("<string>/Users/dev/Volumes/a &amp; b</string>"));
    assert!(plist.contains("<key>ProcessType</key>\n    <string>Interactive</string>"));
    assert!(plist.contains("<key>RunAtLoad</key>"));
    assert!(plist.contains("<key>KeepAlive</key>"));
    assert!(!plist.contains("bkey1"));

    let linux_out = Command::new(bottomless_bin())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("BOTTOMLESS_CONFIG_DIR")
        .args([
            "service",
            "template",
            "--platform",
            "linux",
            "--volume",
            "dev 100%",
            "--mountpoint",
            "/home/dev/mnt/work dir",
            "--binary",
            "/usr/local/bin/bottomless",
            "--log-file",
            "/home/dev/.local/share/bottomless/dev.log",
            "--readonly",
        ])
        .output()
        .expect("run bottomless service template linux");
    assert!(
        linux_out.status.success(),
        "service template linux failed: {}",
        String::from_utf8_lossy(&linux_out.stderr)
    );

    let unit = String::from_utf8_lossy(&linux_out.stdout);
    assert!(unit.contains("ExecStart=/usr/local/bin/bottomless mount \"dev 100%%\" \"/home/dev/mnt/work dir\" --readonly"));
    assert!(unit.contains("ExecStop=-/usr/local/bin/bottomless unmount \"dev 100%%\""));
    assert!(unit.contains("UMask=0077"));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("RestartSec=5"));
    assert!(unit.contains("WantedBy=default.target"));
    assert!(!unit.contains("bkey1"));
}

#[test]
fn cli_mount_daemon_early_exit_reports_log_tail_and_sets_0600_log_perms() {
    let tmp = short_tempdir();
    let rt_dir = create_runtime_dir(tmp.path());
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    let keyfile = tmp.path().join("dev-early.key.json");
    let log_dir = tmp.path().join("logs");
    let log_file = log_dir.join("daemon.log");

    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "dev-early",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "keyfile",
            "--keyfile",
            keyfile.to_str().unwrap(),
        ])
        .env("TMPDIR", &rt_dir)
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .env("BOTTOMLESS_KEYFILE_PASSPHRASE", "daemon-test-pass")
        .output()
        .expect("run bottomless init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Launch `--daemon` WITHOUT the keyfile passphrase so the detached child fails early
    // during startup; verify parent detects early exit, prints log tail, and created 0700/0600 log.
    let daemon_out = Command::new(bottomless_bin())
        .args([
            "mount",
            "dev-early",
            "--mountpoint",
            mountpoint.to_str().unwrap(),
            "--daemon",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--log-file",
            log_file.to_str().unwrap(),
        ])
        .env("TMPDIR", &rt_dir)
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .env_remove("BOTTOMLESS_KEYFILE_PASSPHRASE")
        .output()
        .expect("run bottomless mount --daemon");

    assert!(
        !daemon_out.status.success(),
        "expected --daemon to fail when keyfile passphrase is missing"
    );
    let stderr = String::from_utf8_lossy(&daemon_out.stderr);
    assert!(
        stderr.contains("exited early") && stderr.contains("BOTTOMLESS_KEYFILE_PASSPHRASE"),
        "expected early-exit log tail in stderr, got: {stderr}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&log_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&log_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "daemon log dir must be 0700");
        assert_eq!(file_mode, 0o600, "daemon log file must be 0600");
    }
}

// ---------------------------------------------------------------------------
// 2. Always-running cross-platform non-FUSE full-lifecycle test (file:// + mock s3://)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum TestBackend {
    File,
    MockS3,
}

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    while out.len() < len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn vfs_write_file(vfs: &LocalVfs, parent: InodeId, name: &[u8], data: &[u8]) -> InodeId {
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let (attr, open_res) = vfs
        .create(
            parent,
            name,
            0o644,
            OpenFlags(OpenFlags::READ.bits() | OpenFlags::WRITE.bits() | OpenFlags::CREATE.bits()),
            owner,
        )
        .expect("vfs create");
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + 64 * 1024).min(data.len());
        let written = vfs
            .write(open_res.fh, offset as u64, &data[offset..end])
            .expect("vfs write") as usize;
        offset += written;
    }
    vfs.fsync(open_res.fh, false).expect("vfs fsync");
    vfs.release(open_res.fh).expect("vfs release");
    attr.inode
}

fn vfs_read_all(vfs: &LocalVfs, inode: InodeId, expected_len: usize) -> Vec<u8> {
    let open_res = vfs.open(inode, OpenFlags::READ).expect("vfs open");
    let mut out = Vec::with_capacity(expected_len);
    let mut offset = 0u64;
    loop {
        let chunk = vfs.read(open_res.fh, offset, 64 * 1024).expect("vfs read");
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        out.extend_from_slice(&chunk);
    }
    vfs.release(open_res.fh).expect("vfs release");
    out
}

async fn run_core_full_lifecycle(backend: TestBackend) {
    let tmp = short_tempdir();
    let config_dir = tmp.path().join("cfg1");
    let data_dir = tmp.path().join("data1");
    let clock = Arc::new(SystemClock::new());
    let keystore = InMemoryKeyStore::new();

    let (_mock_s3, remote_uri, remote): (Option<MockS3Server>, String, Arc<dyn RemoteStore>) =
        match backend {
            TestBackend::File => {
                let remote_dir = tmp.path().join("remote");
                let uri = format!("file://{}", remote_dir.display());
                let store = OpenDalRemoteStore::from_uri(&uri).unwrap();
                (None, uri, Arc::new(store))
            }
            TestBackend::MockS3 => {
                let srv = MockS3Server::start().await;
                let store = srv.s3_store("e2e-bucket", "vol-prefix");
                (
                    Some(srv),
                    "s3://e2e-bucket/vol-prefix".to_string(),
                    Arc::new(store),
                )
            }
        };

    let init_res = init_volume(
        InitOptions {
            name: "dev".to_string(),
            remote_uri: remote_uri.clone(),
            config_dir: Some(config_dir.clone()),
            data_dir: Some(data_dir.clone()),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .expect("init_volume");

    let master_key = keystore
        .load_master_key(&init_res.volume_id)
        .expect("load master key");
    let keys = VolumeKeys::derive(&master_key, &init_res.volume_id);

    let lease_mgr = Arc::new(
        LeaseManager::open(
            &data_dir,
            remote.clone(),
            init_res.volume_id,
            keys.clone(),
            clock.clone(),
        )
        .expect("open LeaseManager"),
    );

    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &data_dir,
            keys.clone(),
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            SpaceManagerConfig::for_data_dir(&data_dir),
        )
        .expect("open LocalVfs"),
    );
    vfs.attach_remote_runtime(tokio::runtime::Handle::current());

    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        remote.clone(),
        lease_mgr.clone(),
        ReplicatorConfig::default(),
    ));
    let packer = Arc::new(
        Packer::new(
            vfs.clone(),
            remote.clone(),
            PackerConfig::for_data_dir(&data_dir),
        )
        .with_lease_manager(lease_mgr.clone())
        .with_pack_commit_notify(replicator.pack_commit_notifier()),
    );

    // Populate inline (<= 4 KiB) and multi-Chunk (> 4 KiB) files.
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let src_dir = vfs
        .mkdir(ROOT_INODE, b"src", 0o755, owner)
        .expect("mkdir src");
    let files: Vec<(&[u8], Vec<u8>)> = vec![
        (
            b"Cargo.toml",
            b"[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2024\"\n".to_vec(),
        ),
        (
            b"lib.rs",
            b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n".to_vec(),
        ),
        (b"asset_32k.bin", deterministic_bytes(0x1111, 32 * 1024)),
        (b"asset_640k.bin", deterministic_bytes(0x2222, 640 * 1024)),
    ];

    let mut expected_hashes: BTreeMap<String, ([u8; 32], usize)> = BTreeMap::new();
    let mut inodes: BTreeMap<String, InodeId> = BTreeMap::new();
    for (name, data) in &files {
        let ino = vfs_write_file(&vfs, src_dir.inode, name, data);
        let key = String::from_utf8_lossy(name).into_owned();
        expected_hashes.insert(key.clone(), (*blake3::hash(data).as_bytes(), data.len()));
        inodes.insert(key, ino);
    }

    // Flush Dirty Chunks into remote Packs and replicate metadata WAL/snapshots.
    packer.flush().await.expect("packer flush");
    replicator.flush().await.expect("replicator flush");

    // Evict all clean unpinned Chunks from Local Cache.
    let evictor = vfs.evictor().expect("evictor present");
    let evict_stats = evictor.evict_to_target(0).expect("evict to 0");
    assert!(
        evict_stats.chunks_evicted > 0,
        "must evict at least one Chunk"
    );
    let space = vfs.space_manager().expect("space_manager present");
    assert_eq!(
        space.clean_unpinned_bytes(),
        0,
        "Local Cache clean_unpinned_bytes must be 0 after evict_to_target(0)"
    );

    // Cold Hydrate every file through LocalVfs and assert byte-for-byte BLAKE3 match.
    for (name, (expected_hash, expected_len)) in &expected_hashes {
        let ino = inodes[name];
        let vfs_clone = vfs.clone();
        let len = *expected_len;
        let bytes = tokio::task::spawn_blocking(move || vfs_read_all(&vfs_clone, ino, len))
            .await
            .unwrap();
        assert_eq!(bytes.len(), *expected_len, "length mismatch for {name}");
        assert_eq!(
            blake3::hash(&bytes).as_bytes(),
            expected_hash,
            "cold Hydrate hash mismatch for {name}"
        );
    }

    // Full remote integrity verification.
    let report = verify_volume(&data_dir, remote.as_ref(), init_res.volume_id, &keys, true)
        .await
        .expect("verify_volume --full");
    assert!(report.ok, "verify_volume failed: {:?}", report.errors);
    assert!(report.chunks_verified > 0, "must verify at least one Chunk");

    // Shut down local state and wipe data_dir completely.
    drop(packer);
    drop(replicator);
    drop(vfs);
    drop(lease_mgr);
    fs::remove_dir_all(&data_dir).expect("wipe local data_dir");

    // Restore from remote storage into a brand-new data_dir.
    let config_dir2 = tmp.path().join("cfg2");
    let data_dir2 = tmp.path().join("data2");
    let restore_res = restore_volume(
        RestoreOptions {
            name: "dev-restored".to_string(),
            remote_uri,
            recovery_key: Some(zeroize::Zeroizing::new(init_res.recovery_key.clone())),
            config_dir: Some(config_dir2),
            data_dir: Some(data_dir2.clone()),
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            settle_window: std::time::Duration::ZERO,
            allow_partial_wal: false,
        },
        remote.as_ref(),
        None,
        clock.as_ref(),
    )
    .await
    .expect("restore_volume");
    assert_eq!(restore_res.volume_id, init_res.volume_id);
    assert!(restore_res.new_epoch >= 2);

    // Reopen restored LocalVfs and verify byte-for-byte cold Hydrate of every file.
    let restored_vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &data_dir2,
            keys,
            clock,
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            SpaceManagerConfig::for_data_dir(&data_dir2),
        )
        .expect("open restored LocalVfs"),
    );
    restored_vfs.attach_remote_runtime(tokio::runtime::Handle::current());

    let restored_src = restored_vfs
        .lookup(ROOT_INODE, b"src")
        .expect("lookup restored src");
    for (name, (expected_hash, expected_len)) in &expected_hashes {
        let attr = restored_vfs
            .lookup(restored_src.inode, name.as_bytes())
            .expect("lookup restored file");
        let vfs_clone = restored_vfs.clone();
        let len = *expected_len;
        let bytes = tokio::task::spawn_blocking(move || vfs_read_all(&vfs_clone, attr.inode, len))
            .await
            .unwrap();
        assert_eq!(bytes.len(), *expected_len);
        assert_eq!(
            blake3::hash(&bytes).as_bytes(),
            expected_hash,
            "restored hash mismatch for {name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_full_lifecycle_file_remote() {
    run_core_full_lifecycle(TestBackend::File).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_full_lifecycle_mock_s3_remote() {
    run_core_full_lifecycle(TestBackend::MockS3).await;
}

// ---------------------------------------------------------------------------
// 3. Mounted full-lifecycle Developer E2E suite (file:// and mock s3://)
// ---------------------------------------------------------------------------

struct DaemonMountGuard {
    volume: String,
    config_dir: PathBuf,
    mountpoint: PathBuf,
    runtime_dir: PathBuf,
    socket_path: PathBuf,
    unmounted: bool,
}

impl DaemonMountGuard {
    fn new(
        volume: impl Into<String>,
        config_dir: PathBuf,
        mountpoint: PathBuf,
        runtime_dir: PathBuf,
    ) -> Self {
        let volume = volume.into();
        let socket_path = test_ipc_socket_path(&runtime_dir, &volume);
        Self {
            volume,
            config_dir,
            mountpoint,
            runtime_dir,
            socket_path,
            unmounted: false,
        }
    }

    async fn unmount_async(&mut self) -> Result<(), String> {
        if self.unmounted {
            return Ok(());
        }
        let volume = self.volume.clone();
        let config_dir = self.config_dir.clone();
        let runtime_dir = self.runtime_dir.clone();
        let socket_path = self.socket_path.clone();
        let res = tokio::task::spawn_blocking(move || {
            let out = Command::new(bottomless_bin())
                .args([
                    "unmount",
                    &volume,
                    "--config-dir",
                    config_dir.to_str().unwrap(),
                ])
                .env("TMPDIR", &runtime_dir)
                .env("XDG_RUNTIME_DIR", &runtime_dir)
                .output()
                .map_err(|e| format!("failed to run bottomless unmount: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "bottomless unmount '{volume}' failed: stdout={}, stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            wait_for_socket_gone(&socket_path);
            Ok(())
        })
        .await
        .map_err(|e| format!("unmount task panicked: {e}"))?;
        if res.is_ok() {
            self.unmounted = true;
        }
        res
    }
}

impl Drop for DaemonMountGuard {
    fn drop(&mut self) {
        if !self.unmounted {
            let _ = Command::new(bottomless_bin())
                .args([
                    "unmount",
                    &self.volume,
                    "--config-dir",
                    self.config_dir.to_str().unwrap(),
                ])
                .env("TMPDIR", &self.runtime_dir)
                .env("XDG_RUNTIME_DIR", &self.runtime_dir)
                .output();
            let _ = bottomless_fuse::platform::unmount_path(&self.mountpoint);
            wait_for_socket_gone(&self.socket_path);
            self.unmounted = true;
        }
    }
}

fn run_cmd(program: &str, args: &[&str], cwd: Option<&Path>, envs: &[(&str, &str)]) -> String {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {program} {args:?}: {e}"));
    assert!(
        out.status.success(),
        "command failed: {program} {args:?}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn run_cmd_async(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
) -> String {
    let program = program.to_string();
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let cwd = cwd.map(Path::to_path_buf);
    let envs: Vec<(String, String)> = envs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let env_refs: Vec<(&str, &str)> =
            envs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        run_cmd(&program, &arg_refs, cwd.as_deref(), &env_refs)
    })
    .await
    .expect("spawn_blocking command task panicked")
}

const GIT_ISOLATED_ENV: [(&str, &str); 6] = [
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_AUTHOR_NAME", "Bottomless E2E"),
    ("GIT_AUTHOR_EMAIL", "e2e@bottomless.local"),
    ("GIT_COMMITTER_NAME", "Bottomless E2E"),
    ("GIT_COMMITTER_EMAIL", "e2e@bottomless.local"),
];

fn seed_git_rust_project(seed_dir: &Path) {
    fs::create_dir_all(seed_dir.join("src")).unwrap();
    fs::create_dir_all(seed_dir.join("assets")).unwrap();

    fs::write(
        seed_dir.join("Cargo.toml"),
        r#"[package]
name = "e2e_sample"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();

    fs::write(
        seed_dir.join("src/lib.rs"),
        r#"pub fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, &b| acc.wrapping_mul(31).wrapping_add(u64::from(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_deterministic() {
        assert_eq!(checksum(b"bottomless"), checksum(b"bottomless"));
        assert_ne!(checksum(b"bottomless"), 0);
    }
}
"#,
    )
    .unwrap();

    // > 16 KiB asset so both Inline Payload (<= 4 KiB) and Chunked (> 4 KiB) files are exercised.
    fs::write(
        seed_dir.join("assets/seed_32k.bin"),
        deterministic_bytes(0xfeed_face, 32 * 1024),
    )
    .unwrap();

    run_cmd(
        "git",
        &["init", "-b", "main"],
        Some(seed_dir),
        &GIT_ISOLATED_ENV,
    );
    run_cmd("git", &["add", "-A"], Some(seed_dir), &GIT_ISOLATED_ENV);
    run_cmd(
        "git",
        &["commit", "-m", "initial seed"],
        Some(seed_dir),
        &GIT_ISOLATED_ENV,
    );
}

fn hash_tracked_files(project_dir: &Path) -> BTreeMap<String, [u8; 32]> {
    let list = run_cmd("git", &["ls-files"], Some(project_dir), &GIT_ISOLATED_ENV);
    let mut map = BTreeMap::new();
    for rel in list.lines().filter(|l| !l.trim().is_empty()) {
        let bytes = fs::read(project_dir.join(rel))
            .unwrap_or_else(|e| panic!("failed to read tracked file {rel}: {e}"));
        map.insert(rel.to_string(), *blake3::hash(&bytes).as_bytes());
    }
    assert!(!map.is_empty(), "expected tracked files in project");
    map
}

async fn hash_tracked_files_async(project_dir: &Path) -> BTreeMap<String, [u8; 32]> {
    let dir = project_dir.to_path_buf();
    tokio::task::spawn_blocking(move || hash_tracked_files(&dir))
        .await
        .expect("hash_tracked_files task panicked")
}

async fn run_mounted_developer_e2e(backend: TestBackend) {
    if let Err(reason) = check_mount_prerequisites() {
        eprintln!("skipping mounted developer E2E test: {reason}");
        return;
    }

    let tmp = short_tempdir();
    let rt_dir = create_runtime_dir(tmp.path());
    let seed_dir = tmp.path().join("seed");
    let seed_clone = seed_dir.clone();
    tokio::task::spawn_blocking(move || seed_git_rust_project(&seed_clone))
        .await
        .unwrap();

    let config_dir = tmp.path().join("cfg1");
    let data_dir = tmp.path().join("data1");
    let mountpoint = tmp.path().join("mnt1");
    let log_file = tmp.path().join("daemon1.log");

    let (vol_name, restored_vol_name, _mock_s3, remote_uri, s3_endpoint): (
        &str,
        &str,
        Option<MockS3Server>,
        String,
        Option<String>,
    ) = match backend {
        TestBackend::File => {
            let remote_dir = tmp.path().join("remote");
            (
                "dev-file",
                "dev-file-restored",
                None,
                format!("file://{}", remote_dir.display()),
                None,
            )
        }
        TestBackend::MockS3 => {
            let srv = MockS3Server::start().await;
            let ep = srv.endpoint.clone();
            (
                "dev-s3",
                "dev-s3-restored",
                Some(srv),
                "s3://e2e-bucket/dev-vol".to_string(),
                Some(ep),
            )
        }
    };

    let rt_dir_str = rt_dir.to_str().unwrap().to_string();
    let mut base_envs: Vec<(&str, &str)> = vec![
        ("TMPDIR", rt_dir_str.as_str()),
        ("XDG_RUNTIME_DIR", rt_dir_str.as_str()),
        ("AWS_ACCESS_KEY_ID", "test-access-key"),
        ("AWS_SECRET_ACCESS_KEY", "test-secret-key"),
        ("AWS_EC2_METADATA_DISABLED", "true"),
    ];

    // 1. Initialize Volume with `--key-store env`.
    let mut init_args = vec![
        "init",
        "--name",
        vol_name,
        "--remote",
        remote_uri.as_str(),
        "--config-dir",
        config_dir.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--key-store",
        "env",
    ];
    if let Some(ref ep) = s3_endpoint {
        init_args.extend(["--s3-endpoint", ep.as_str(), "--s3-region", "us-east-1"]);
    }
    let init_stdout = run_cmd_async(bottomless_bin(), &init_args, None, &base_envs).await;
    let recovery_key = extract_recovery_key(&init_stdout);
    base_envs.push((RECOVERY_KEY_ENV_VAR, recovery_key.as_str()));

    // 2. Mount via `bottomless mount --daemon`.
    let mount_out = run_cmd_async(
        bottomless_bin(),
        &[
            "mount",
            vol_name,
            "--mountpoint",
            mountpoint.to_str().unwrap(),
            "--daemon",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--log-file",
            log_file.to_str().unwrap(),
        ],
        None,
        &base_envs,
    )
    .await;
    assert!(
        mount_out.contains("as daemon"),
        "expected daemon mount confirmation, got: {mount_out}"
    );
    let mut guard = DaemonMountGuard::new(
        vol_name,
        config_dir.clone(),
        mountpoint.clone(),
        rt_dir.clone(),
    );

    // 3. Git clone, branch, edit/add inline + chunked files, commit, cargo build & test.
    let work_dir = mountpoint.join("workspace");
    run_cmd_async(
        "git",
        &[
            "clone",
            seed_dir.to_str().unwrap(),
            work_dir.to_str().unwrap(),
        ],
        None,
        &GIT_ISOLATED_ENV,
    )
    .await;
    run_cmd_async("git", &["status"], Some(&work_dir), &GIT_ISOLATED_ENV).await;
    run_cmd_async(
        "git",
        &["checkout", "-b", "dev"],
        Some(&work_dir),
        &GIT_ISOLATED_ENV,
    )
    .await;

    let work_dir_write = work_dir.clone();
    tokio::task::spawn_blocking(move || {
        fs::write(
            work_dir_write.join("src/lib.rs"),
            r#"pub fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(1u64, |acc, &b| acc.wrapping_mul(33).wrapping_add(u64::from(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_deterministic() {
        assert_eq!(checksum(b"bottomless-v1"), checksum(b"bottomless-v1"));
        assert_ne!(checksum(b"bottomless-v1"), 0);
    }
}
"#,
        )
        .unwrap();
        fs::write(
            work_dir_write.join("assets/dev_24k.bin"),
            deterministic_bytes(0xcafe_babe, 24 * 1024),
        )
        .unwrap();
    })
    .await
    .unwrap();

    run_cmd_async("git", &["add", "-A"], Some(&work_dir), &GIT_ISOLATED_ENV).await;
    run_cmd_async(
        "git",
        &["commit", "-m", "dev edits"],
        Some(&work_dir),
        &GIT_ISOLATED_ENV,
    )
    .await;

    let target_dir = work_dir.join("target");
    let cargo_env = [("CARGO_TARGET_DIR", target_dir.to_str().unwrap())];
    run_cmd_async(
        "cargo",
        &["build", "--offline"],
        Some(&work_dir),
        &cargo_env,
    )
    .await;
    run_cmd_async("cargo", &["test", "--offline"], Some(&work_dir), &cargo_env).await;

    // 4. Record BLAKE3 hashes of every tracked file.
    let expected_hashes = hash_tracked_files_async(&work_dir).await;

    // 5. Flush -> Evict to 0 -> assert clean_unpinned_bytes == 0 -> unmount + remount (drops kernel
    // FUSE `FOPEN_KEEP_CACHE`) -> cold Hydrate -> assert clean_unpinned_bytes > 0 -> verify --full -> unmount.
    run_cmd_async(
        bottomless_bin(),
        &[
            "flush",
            vol_name,
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ],
        None,
        &base_envs,
    )
    .await;
    run_cmd_async(
        bottomless_bin(),
        &[
            "evict",
            vol_name,
            "--target-bytes",
            "0",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ],
        None,
        &base_envs,
    )
    .await;
    let status_raw = run_cmd_async(
        bottomless_bin(),
        &[
            "status",
            vol_name,
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ],
        None,
        &base_envs,
    )
    .await;
    let status_json: serde_json::Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(
        status_json["cache"]["clean_unpinned_bytes"].as_u64(),
        Some(0),
        "expected cache.clean_unpinned_bytes == 0 after evict --target-bytes 0: {status_raw}"
    );

    // Unmount and remount so the OS FUSE page cache (`FOPEN_KEEP_CACHE`) is guaranteed cold
    // before exercising remote `Hydrate`.
    guard
        .unmount_async()
        .await
        .expect("unmount before cold Hydrate remount");

    let log_file_cold = tmp.path().join("daemon1-cold.log");
    run_cmd_async(
        bottomless_bin(),
        &[
            "mount",
            vol_name,
            "--mountpoint",
            mountpoint.to_str().unwrap(),
            "--daemon",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--log-file",
            log_file_cold.to_str().unwrap(),
        ],
        None,
        &base_envs,
    )
    .await;
    let mut guard_cold = DaemonMountGuard::new(
        vol_name,
        config_dir.clone(),
        mountpoint.clone(),
        rt_dir.clone(),
    );

    // Cold Hydrate reads + git integrity checks.
    let cold_hashes = hash_tracked_files_async(&work_dir).await;
    assert_eq!(cold_hashes, expected_hashes, "cold Hydrate hashes mismatch");
    run_cmd_async("git", &["status"], Some(&work_dir), &GIT_ISOLATED_ENV).await;
    run_cmd_async(
        "git",
        &["fsck", "--full"],
        Some(&work_dir),
        &GIT_ISOLATED_ENV,
    )
    .await;

    let post_hydrate_raw = run_cmd_async(
        bottomless_bin(),
        &[
            "status",
            vol_name,
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ],
        None,
        &base_envs,
    )
    .await;
    let post_hydrate_json: serde_json::Value = serde_json::from_str(&post_hydrate_raw).unwrap();
    assert!(
        post_hydrate_json["cache"]["clean_unpinned_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "expected cache.clean_unpinned_bytes > 0 after cold Hydrate reads: {post_hydrate_raw}"
    );

    let verify_raw = run_cmd_async(
        bottomless_bin(),
        &[
            "verify",
            vol_name,
            "--full",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ],
        None,
        &base_envs,
    )
    .await;
    let verify_json: serde_json::Value = serde_json::from_str(&verify_raw).unwrap();
    assert_eq!(
        verify_json["ok"].as_bool(),
        Some(true),
        "verify --full failed: {verify_raw}"
    );
    assert!(
        verify_json["chunks_verified"].as_u64().unwrap_or(0) > 0,
        "expected chunks_verified > 0: {verify_raw}"
    );

    guard_cold
        .unmount_async()
        .await
        .expect("unmount original Volume");

    // 6. Wipe local data_dir -> restore -> remount --daemon -> git fsck --full + byte-for-byte hash match.
    fs::remove_dir_all(&data_dir).expect("wipe local data_dir");

    let config_dir2 = tmp.path().join("cfg2");
    let data_dir2 = tmp.path().join("data2");
    let mountpoint2 = tmp.path().join("mnt2");
    let log_file2 = tmp.path().join("daemon2.log");

    let mut restore_args = vec![
        "restore",
        "--name",
        restored_vol_name,
        "--remote",
        remote_uri.as_str(),
        "--config-dir",
        config_dir2.to_str().unwrap(),
        "--data-dir",
        data_dir2.to_str().unwrap(),
        "--key-store",
        "env",
    ];
    if let Some(ref ep) = s3_endpoint {
        restore_args.extend(["--s3-endpoint", ep.as_str(), "--s3-region", "us-east-1"]);
    }
    run_cmd_async(bottomless_bin(), &restore_args, None, &base_envs).await;

    run_cmd_async(
        bottomless_bin(),
        &[
            "mount",
            restored_vol_name,
            "--mountpoint",
            mountpoint2.to_str().unwrap(),
            "--daemon",
            "--config-dir",
            config_dir2.to_str().unwrap(),
            "--log-file",
            log_file2.to_str().unwrap(),
        ],
        None,
        &base_envs,
    )
    .await;
    let mut guard2 = DaemonMountGuard::new(
        restored_vol_name,
        config_dir2,
        mountpoint2.clone(),
        rt_dir.clone(),
    );

    let restored_work_dir = mountpoint2.join("workspace");
    run_cmd_async(
        "git",
        &["fsck", "--full"],
        Some(&restored_work_dir),
        &GIT_ISOLATED_ENV,
    )
    .await;
    let restored_hashes = hash_tracked_files_async(&restored_work_dir).await;
    assert_eq!(
        restored_hashes, expected_hashes,
        "restored Volume tracked files do not match original BLAKE3 hashes"
    );

    guard2
        .unmount_async()
        .await
        .expect("unmount restored Volume");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mounted_developer_e2e_file_remote() {
    run_mounted_developer_e2e(TestBackend::File).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mounted_developer_e2e_mock_s3_remote() {
    run_mounted_developer_e2e(TestBackend::MockS3).await;
}

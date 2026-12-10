use std::process::Command;

use bottomless_core::config::AppConfig;
use bottomless_core::crypto::MasterKey;
use bottomless_core::db::{open_local_db, open_meta_db, query_persist_wal};
use bottomless_core::keystore::{KeyStore, KeyfileKeyStore};
use tempfile::tempdir;

fn bottomless_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottomless")
}

fn extract_recovery_key(stdout: &str) -> String {
    stdout
        .split_whitespace()
        .find(|tok| tok.starts_with("bkey1"))
        .map(|s| s.to_string())
        .expect("CLI output must print a bkey1... recovery key")
}

#[test]
fn cli_init_with_file_remote_and_keyfile() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let keyfile = tmp.path().join("dev.key.json");
    let passphrase = "test-passphrase-for-cli";

    let output = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "dev",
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
        .env("BOTTOMLESS_KEYFILE_PASSPHRASE", passphrase)
        .output()
        .expect("failed to execute bottomless binary");

    assert!(
        output.status.success(),
        "bottomless init failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let recovery_key = extract_recovery_key(&stdout);
    let printed_master = MasterKey::from_recovery_key(&recovery_key).unwrap();

    // Verify config.toml has zero secrets
    let config_path = config_dir.join("config.toml");
    let config_raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(!config_raw.contains(&recovery_key));
    assert!(!config_raw.contains(passphrase));
    let app_cfg = AppConfig::load(&config_path).unwrap();
    let vol_cfg = app_cfg
        .volumes
        .get("dev")
        .expect("volume 'dev' in config.toml");

    // Verify keyfile decrypts to the printed recovery key
    let kf_store = KeyfileKeyStore::new(keyfile, passphrase);
    let loaded = kf_store.load_master_key(&vol_cfg.volume_id).unwrap();
    assert_eq!(loaded.as_bytes(), printed_master.as_bytes());

    // Verify remote artifacts
    assert!(remote_dir.join("meta/volume.json").is_file());
    assert!(remote_dir.join("meta/leases").is_dir());
    assert!(remote_dir.join("meta/epochs").is_dir());
    assert!(remote_dir.join("packs").is_dir());

    // Verify meta.db and local.db
    let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    assert!(query_persist_wal(&meta_conn).unwrap());
    let marker_count: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM dentries WHERE name = '.metadata_never_index'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(marker_count, 1);

    let local_conn = open_local_db(&data_dir.join("local.db")).unwrap();
    let lease_epoch: i64 = local_conn
        .query_row(
            "SELECT lease_epoch FROM local_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(lease_epoch, 1);
}

#[test]
fn cli_init_allow_spotlight_and_env_keystore() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");

    let output = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "spotlight-ok",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "env",
            "--allow-spotlight",
        ])
        .output()
        .expect("failed to execute bottomless binary");

    assert!(
        output.status.success(),
        "bottomless init failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let recovery_key = extract_recovery_key(&stdout);
    assert!(MasterKey::from_recovery_key(&recovery_key).is_ok());

    let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    let marker_count: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM dentries WHERE name = '.metadata_never_index'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(marker_count, 0);
}

#[test]
fn cli_mount_unknown_volume_returns_clear_error() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let mountpoint = tmp.path().join("mnt");

    let output = Command::new(bottomless_bin())
        .args([
            "mount",
            "nonexistent",
            mountpoint.to_str().unwrap(),
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute bottomless binary");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("volume 'nonexistent' not found"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn cli_unmount_non_mountpoint_returns_error() {
    let tmp = tempdir().unwrap();
    let not_mounted = tmp.path().join("not-a-mount");
    std::fs::create_dir_all(&not_mounted).unwrap();

    let output = Command::new(bottomless_bin())
        .args(["unmount", not_mounted.to_str().unwrap()])
        .output()
        .expect("failed to execute bottomless binary");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to unmount"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn cli_mount_and_unmount_e2e() {
    if let Err(reason) = bottomless_fuse::platform::check_mount_prerequisites() {
        eprintln!("skipping CLI mount/unmount E2E test: {reason}");
        return;
    }

    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::symlink;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    fs::create_dir_all(&mountpoint).unwrap();

    // 1. Initialize Volume via CLI
    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "cli-e2e",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "env",
        ])
        .output()
        .expect("failed to run bottomless init");
    assert!(
        init_out.status.success(),
        "bottomless init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));

    // 2. Spawn foreground `bottomless mount` with a Drop guard so panics never leak the child
    struct MountChildGuard {
        child: Option<std::process::Child>,
        mountpoint: std::path::PathBuf,
    }
    impl Drop for MountChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = Command::new(bottomless_bin())
                    .args(["unmount", self.mountpoint.to_str().unwrap()])
                    .output();
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mount_child = Command::new(bottomless_bin())
        .args([
            "mount",
            "cli-e2e",
            mountpoint.to_str().unwrap(),
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn bottomless mount");
    let mut guard = MountChildGuard {
        child: Some(mount_child),
        mountpoint: mountpoint.clone(),
    };

    // Wait until `.metadata_never_index` seeded by `init` becomes visible inside the mount
    let marker = mountpoint.join(".metadata_never_index");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() {
        if let Some(status) = guard.child.as_mut().unwrap().try_wait().unwrap() {
            let out = guard.child.take().unwrap().wait_with_output().unwrap();
            panic!(
                "bottomless mount exited early ({status}): stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for bottomless mount at {}",
            mountpoint.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // 3. POSIX ops, symlink, hardlink, flock
    let file = mountpoint.join("hello.txt");
    fs::write(&file, b"cli-e2e-data").unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "cli-e2e-data");
    let hard = mountpoint.join("hello-hard.txt");
    fs::hard_link(&file, &hard).unwrap();
    let sym = mountpoint.join("hello-sym.txt");
    symlink("hello.txt", &sym).unwrap();
    assert_eq!(fs::read_link(&sym).unwrap(), Path::new("hello.txt"));

    let f1 = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file)
        .unwrap();
    let f2 = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(f1.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        unsafe { libc::flock(f2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
    drop(f2);
    drop(f1);

    // 4. Git init + 2 commits (exercising O_APPEND on .git/logs/HEAD) + status
    let repo_dir = mountpoint.join("repo");
    fs::create_dir(&repo_dir).unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "Bottomless Test")
            .env("GIT_AUTHOR_EMAIL", "test@bottomless.local")
            .env("GIT_COMMITTER_NAME", "Bottomless Test")
            .env("GIT_COMMITTER_EMAIL", "test@bottomless.local")
            .output()
            .expect("git failed to spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    // Empty template avoids copying Git's >4 KiB sample hooks before #14 adds chunked files.
    run_git(&["init", "-q", "--template="]);
    fs::write(repo_dir.join("a.txt"), b"v1\n").unwrap();
    run_git(&["add", "a.txt"]);
    run_git(&["commit", "-q", "-m", "first"]);
    fs::write(repo_dir.join("a.txt"), b"v2\n").unwrap();
    run_git(&["add", "a.txt"]);
    run_git(&["commit", "-q", "-m", "second"]);
    assert!(run_git(&["status", "--porcelain"]).trim().is_empty());
    assert_eq!(run_git(&["log", "--oneline"]).lines().count(), 2);

    // 5. Unmount via `bottomless unmount` and confirm foreground `bottomless mount` exits 0
    let unmount_out = Command::new(bottomless_bin())
        .args(["unmount", mountpoint.to_str().unwrap()])
        .output()
        .expect("failed to execute bottomless unmount");
    assert!(
        unmount_out.status.success(),
        "bottomless unmount failed: {}",
        String::from_utf8_lossy(&unmount_out.stderr)
    );

    let mount_out = guard
        .child
        .take()
        .unwrap()
        .wait_with_output()
        .expect("failed waiting for bottomless mount exit");
    assert!(
        mount_out.status.success(),
        "bottomless mount did not exit cleanly: {}",
        String::from_utf8_lossy(&mount_out.stderr)
    );
}

#[test]
fn cli_flush_packs_and_uploads_dirty_chunks() {
    use std::sync::Arc;

    use bottomless_core::bpack::{decode_chunk_record, decode_pack_footer};
    use bottomless_core::clock::SystemClock;
    use bottomless_core::crypto::VolumeKeys;
    use bottomless_core::local_vfs::LocalVfs;
    use bottomless_core::vfs::{OpenFlags, PrincipalId, ROOT_INODE, Vfs};

    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");

    // 1. Initialize Volume via CLI (`--key-store env`)
    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "flush-test",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "env",
        ])
        .output()
        .expect("failed to run bottomless init");
    assert!(
        init_out.status.success(),
        "bottomless init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));
    let master_key = MasterKey::from_recovery_key(&recovery_key).unwrap();

    let app_cfg = AppConfig::load(&config_dir.join("config.toml")).unwrap();
    let vol_cfg = app_cfg.volumes.get("flush-test").unwrap();
    let keys = VolumeKeys::derive(&master_key, &vol_cfg.volume_id);

    // 2. Write a >4 KiB file (256 KiB compressible payload) via LocalVfs and seal it
    let payload: Vec<u8> = b"bottomless-cli-flush-payload-0123456789\n"
        .iter()
        .copied()
        .cycle()
        .take(256 * 1024)
        .collect();
    {
        let vfs = LocalVfs::open_with_keys(&data_dir, keys.clone(), Arc::new(SystemClock::new()))
            .unwrap();
        let (attr, open_res) = vfs
            .create(
                ROOT_INODE,
                b"big.bin",
                0o644,
                OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
                PrincipalId { uid: 0, gid: 0 },
            )
            .unwrap();
        vfs.write(open_res.fh, 0, &payload).unwrap();
        vfs.release(open_res.fh).unwrap();
        vfs.seal_all_now().unwrap();
        assert_eq!(vfs.getattr(attr.inode).unwrap().size, payload.len() as u64);
    }

    // Confirm there is at least 1 Dirty Chunk in meta.db before `bottomless flush`
    {
        let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
        let dirty_before: i64 = meta_conn
            .query_row(
                "SELECT COUNT(*) FROM chunks WHERE pack_id IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(dirty_before >= 1, "expected dirty chunks before flush");
    }

    // 3. Run `bottomless flush flush-test`
    let flush_out = Command::new(bottomless_bin())
        .args([
            "flush",
            "flush-test",
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless flush");
    assert!(
        flush_out.status.success(),
        "bottomless flush failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&flush_out.stdout),
        String::from_utf8_lossy(&flush_out.stderr)
    );

    // 4. Verify remote `.bpack` exists under `packs/` and decodes cleanly back to `payload`
    let pack_files: Vec<_> = std::fs::read_dir(remote_dir.join("packs"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "bpack"))
        .collect();
    assert_eq!(
        pack_files.len(),
        1,
        "expected 1 remote .bpack, found {pack_files:?}"
    );
    let pack_bytes = std::fs::read(&pack_files[0]).unwrap();
    let index = decode_pack_footer(&keys, &pack_bytes).unwrap();
    assert!(!index.entries.is_empty());
    let mut reconstructed = Vec::new();
    for entry in &index.entries {
        let start = entry.pack_offset as usize;
        let end = start + entry.pack_enc_len as usize;
        let pt = decode_chunk_record(
            &keys,
            index.pack_id,
            entry.chunk_id,
            entry.pack_offset,
            &pack_bytes[start..end],
        )
        .unwrap();
        reconstructed.extend_from_slice(&pt);
    }
    assert_eq!(reconstructed.len(), payload.len());

    // 5. Verify 0 Dirty Chunks remain in both `meta.db` and `local.db`
    let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    let dirty_meta: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM chunks WHERE pack_id IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dirty_meta, 0);

    let pending_inodes: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM inodes WHERE has_pending = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_inodes, 0);

    let local_conn = open_local_db(&data_dir.join("local.db")).unwrap();
    let dirty_local: i64 = local_conn
        .query_row(
            "SELECT COUNT(*) FROM local_chunks WHERE state = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dirty_local, 0);
}

#[test]
fn cli_auth_gdrive_pkce_stores_credentials_in_keyfile_and_prints_affinity_guidance() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::Stdio;

    use bottomless_core::gdrive_auth::{gdrive_keystore_account, load_gdrive_credentials};

    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let keyfile = tmp.path().join("gdrive.key.json");
    let passphrase = "cli-gdrive-test-passphrase";

    // Start a local mock OAuth2 token endpoint.
    let token_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_endpoint = format!("http://127.0.0.1:{token_port}/token");
    let token_server = std::thread::spawn(move || {
        let (mut stream, _) = token_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        let json = r#"{"access_token":"ya29.cli-test","refresh_token":"1//0g-cli-refresh","expires_in":3600}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let mut child = Command::new(bottomless_bin())
        .args([
            "auth",
            "gdrive",
            "--client-id",
            "cli-client-id.apps.googleusercontent.com",
            "--client-secret",
            "cli-client-secret-xyz",
            "--volume",
            "drive-vol",
            "--key-store",
            "keyfile",
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--no-browser",
            "--token-endpoint",
            &token_endpoint,
        ])
        .env("BOTTOMLESS_KEYFILE_PASSPHRASE", passphrase)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn bottomless auth gdrive");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut captured = String::new();
    let mut auth_url = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        captured.push_str(&line);
        let trimmed = line.trim();
        if trimmed.starts_with("https://accounts.google.com/") {
            auth_url = Some(trimmed.to_string());
            break;
        }
    }

    let auth_url = auth_url.expect("CLI must print Google OAuth2 authorization URL");
    assert!(auth_url.contains("code_challenge_method=S256"));
    assert!(auth_url.contains("drive.file"));

    // Extract redirect_uri and state from the printed authorization URL and simulate browser callback.
    let extract_param = |url: &str, name: &str| -> String {
        let query = url.split_once('?').unwrap().1;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == name
            {
                return v
                    .replace("%3A", ":")
                    .replace("%2F", "/")
                    .replace("%3a", ":")
                    .replace("%2f", "/");
            }
        }
        panic!("missing query param '{name}' in {url}");
    };
    let redirect_uri = extract_param(&auth_url, "redirect_uri");
    let state = extract_param(&auth_url, "state");
    let host_port = redirect_uri
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/callback")
        .unwrap();

    let mut cb_stream = TcpStream::connect(host_port).unwrap();
    let cb_req = format!(
        "GET /callback?code=cli-auth-code&state={state} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    );
    cb_stream.write_all(cb_req.as_bytes()).unwrap();
    let mut cb_resp = String::new();
    let _ = cb_stream.read_to_string(&mut cb_resp);
    assert!(
        cb_resp.contains("200 OK"),
        "unexpected callback response: {cb_resp}"
    );

    // Read remaining stdout and wait for CLI exit.
    let _ = reader.read_to_string(&mut captured);
    let status = child.wait().unwrap();
    token_server.join().unwrap();

    assert!(
        status.success(),
        "bottomless auth gdrive failed; stdout={captured}"
    );
    assert!(
        captured.contains("drive.file") && captured.contains("client_id"),
        "stdout must include drive.file client_id affinity guidance: {captured}"
    );

    // Verify encrypted KeyStore credentials round-trip cleanly.
    let kf_store = KeyfileKeyStore::new(keyfile, passphrase);
    let creds = load_gdrive_credentials(&kf_store, &gdrive_keystore_account("drive-vol")).unwrap();
    assert_eq!(creds.client_id, "cli-client-id.apps.googleusercontent.com");
    assert_eq!(creds.client_secret, "cli-client-secret-xyz");
    assert_eq!(creds.refresh_token, "1//0g-cli-refresh");
}

#[tokio::test]
async fn cli_live_ipc_status_pin_unpin_evict_hydrate_flush_unmount() {
    use std::sync::Arc;

    use bottomless_core::clock::{Clock, ManualClock};
    use bottomless_core::config::PlatformPaths;
    use bottomless_core::crypto::{VolumeId, VolumeKeys};
    use bottomless_core::db::{init_local_db, init_meta_db};
    use bottomless_core::ipc::{IpcServer, StatusReport, VolumeIpcHandler};
    use bottomless_core::local_vfs::LocalVfs;
    use bottomless_core::packer::{Packer, PackerConfig};
    use bottomless_core::remote::OpenDalRemoteStore;
    use bottomless_core::space_manager::SpaceManagerConfig;
    use bottomless_core::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};

    // Use a short directory under `/tmp` so `<dir>/bottomless/ipc-vol.sock` stays well below 100 B.
    let runtime_dir = tempfile::Builder::new()
        .prefix("bl-")
        .tempdir_in("/tmp")
        .unwrap();
    let data_dir = tempdir().unwrap();
    let config_dir = tempdir().unwrap();

    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let master = MasterKey::from_bytes([0x55; 32]);
    let keys = VolumeKeys::derive(&master, &volume_id);
    init_meta_db(
        &data_dir.path().join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    init_local_db(
        &data_dir.path().join("local.db"),
        *VolumeId::new_v4().as_uuid(),
        clock.now_ns(),
    )
    .unwrap();

    let remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            data_dir.path(),
            keys,
            clock,
            0,
            remote.clone(),
            SpaceManagerConfig::default(),
        )
        .unwrap(),
    );
    vfs.hydrator()
        .unwrap()
        .set_runtime_handle(tokio::runtime::Handle::current());

    // Create a chunked file.
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let (_attr, open) = vfs
        .create(ROOT_INODE, b"doc.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    let payload = vec![0xABu8; 200 * 1024];
    vfs.write(open.fh, 0, &payload).unwrap();
    vfs.fsync(open.fh, false).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let packer = Arc::new(Packer::new(vfs.clone(), remote, PackerConfig::default()));
    let prop = vfs.pin_propagator();
    let (unmount_tx, mut unmount_rx) =
        tokio::sync::mpsc::unbounded_channel::<tokio::sync::oneshot::Sender<Result<(), String>>>();
    let unmount_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let unmount_called_bg = unmount_called.clone();
    tokio::spawn(async move {
        if let Some(reply) = unmount_rx.recv().await {
            unmount_called_bg.store(true, std::sync::atomic::Ordering::Release);
            let _ = reply.send(Ok(()));
        }
    });

    let uid = unsafe { libc::geteuid() };
    let sock_path = PlatformPaths::ipc_socket_path_with_env(
        "ipc-vol",
        Some(runtime_dir.path()),
        Some(runtime_dir.path()),
        uid,
    );
    let handler = Arc::new(VolumeIpcHandler::new(
        "ipc-vol",
        Some(data_dir.path().join("mnt")),
        false,
        vfs.clone(),
        prop,
        Some(packer),
        None,
        Some(unmount_tx),
    ));
    let server = IpcServer::bind(&sock_path, handler).unwrap();

    let rt_path = runtime_dir.path().to_path_buf();
    let cfg_path = config_dir.path().to_path_buf();
    let run_cli_owned = move |args: Vec<&'static str>| {
        Command::new(bottomless_bin())
            .args(&args)
            .env("TMPDIR", &rt_path)
            .env("XDG_RUNTIME_DIR", &rt_path)
            .env("BOTTOMLESS_CONFIG_DIR", &cfg_path)
            .output()
            .expect("failed to run bottomless CLI")
    };

    // 1. `bottomless flush ipc-vol` routes over live IPC
    let runner = run_cli_owned.clone();
    let out_flush = tokio::task::spawn_blocking(move || runner(vec!["flush", "ipc-vol"]))
        .await
        .unwrap();
    assert!(
        out_flush.status.success(),
        "flush failed: {}",
        String::from_utf8_lossy(&out_flush.stderr)
    );
    assert!(String::from_utf8_lossy(&out_flush.stdout).contains("via live daemon"));

    // 2. `bottomless status ipc-vol --json`
    let runner = run_cli_owned.clone();
    let out_status =
        tokio::task::spawn_blocking(move || runner(vec!["status", "ipc-vol", "--json"]))
            .await
            .unwrap();
    assert!(
        out_status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&out_status.stderr)
    );
    let status: StatusReport = serde_json::from_slice(&out_status.stdout).unwrap();
    assert_eq!(status.volume_name, "ipc-vol");
    assert_eq!(status.circuit_breaker.state, "closed");
    assert!(status.cache.clean_unpinned_bytes >= 200 * 1024);

    // 3. `bottomless evict ipc-vol /doc.bin`
    let runner = run_cli_owned.clone();
    let out_evict =
        tokio::task::spawn_blocking(move || runner(vec!["evict", "ipc-vol", "/doc.bin"]))
            .await
            .unwrap();
    assert!(
        out_evict.status.success(),
        "evict failed: {}",
        String::from_utf8_lossy(&out_evict.stderr)
    );
    let runner = run_cli_owned.clone();
    let out_status2 =
        tokio::task::spawn_blocking(move || runner(vec!["status", "ipc-vol", "--json"]))
            .await
            .unwrap();
    let status2: StatusReport = serde_json::from_slice(&out_status2.stdout).unwrap();
    assert_eq!(status2.cache.clean_unpinned_bytes, 0);

    // 4. `bottomless hydrate ipc-vol /doc.bin`
    let runner = run_cli_owned.clone();
    let out_hydrate =
        tokio::task::spawn_blocking(move || runner(vec!["hydrate", "ipc-vol", "/doc.bin"]))
            .await
            .unwrap();
    assert!(
        out_hydrate.status.success(),
        "hydrate failed: {}",
        String::from_utf8_lossy(&out_hydrate.stderr)
    );

    // 5. `bottomless pin ipc-vol /doc.bin` and `bottomless unpin ipc-vol /doc.bin`
    let runner = run_cli_owned.clone();
    let out_pin = tokio::task::spawn_blocking(move || runner(vec!["pin", "ipc-vol", "/doc.bin"]))
        .await
        .unwrap();
    assert!(
        out_pin.status.success(),
        "pin failed: {}",
        String::from_utf8_lossy(&out_pin.stderr)
    );
    let runner = run_cli_owned.clone();
    let out_status3 =
        tokio::task::spawn_blocking(move || runner(vec!["status", "ipc-vol", "--json"]))
            .await
            .unwrap();
    let status3: StatusReport = serde_json::from_slice(&out_status3.stdout).unwrap();
    assert_eq!(status3.pins.direct_pins, 1);
    assert!(status3.cache.clean_pinned_bytes >= 200 * 1024);

    let runner = run_cli_owned.clone();
    let out_unpin =
        tokio::task::spawn_blocking(move || runner(vec!["unpin", "ipc-vol", "/doc.bin"]))
            .await
            .unwrap();
    assert!(
        out_unpin.status.success(),
        "unpin failed: {}",
        String::from_utf8_lossy(&out_unpin.stderr)
    );
    let runner = run_cli_owned.clone();
    let out_status4 =
        tokio::task::spawn_blocking(move || runner(vec!["status", "ipc-vol", "--json"]))
            .await
            .unwrap();
    let status4: StatusReport = serde_json::from_slice(&out_status4.stdout).unwrap();
    assert_eq!(status4.pins.direct_pins, 0);
    assert_eq!(status4.cache.clean_pinned_bytes, 0);

    // 6. `bottomless unmount ipc-vol` triggers live daemon unmount via IPC
    let runner = run_cli_owned.clone();
    let out_unmount = tokio::task::spawn_blocking(move || runner(vec!["unmount", "ipc-vol"]))
        .await
        .unwrap();
    assert!(
        out_unmount.status.success(),
        "unmount failed: {}",
        String::from_utf8_lossy(&out_unmount.stderr)
    );
    assert!(unmount_called.load(std::sync::atomic::Ordering::Acquire));

    server.shutdown().await;
}

#[test]
fn cli_live_mounted_volume_ipc_e2e() {
    if let Err(reason) = bottomless_fuse::platform::check_mount_prerequisites() {
        eprintln!("skipping live mounted CLI IPC E2E test: {reason}");
        return;
    }

    use std::fs;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use bottomless_core::config::PlatformPaths;
    use bottomless_core::ipc::StatusReport;

    let runtime_dir = tempfile::Builder::new()
        .prefix("bl-")
        .tempdir_in("/tmp")
        .unwrap();
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    fs::create_dir_all(&mountpoint).unwrap();

    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "live-ipc",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "env",
        ])
        .output()
        .expect("failed to run bottomless init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));

    struct MountGuard {
        child: Option<std::process::Child>,
        mountpoint: std::path::PathBuf,
    }
    impl Drop for MountGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = Command::new(bottomless_bin())
                    .args(["unmount", self.mountpoint.to_str().unwrap()])
                    .output();
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let child = Command::new(bottomless_bin())
        .args([
            "mount",
            "live-ipc",
            mountpoint.to_str().unwrap(),
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .env("TMPDIR", runtime_dir.path())
        .env("XDG_RUNTIME_DIR", runtime_dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn bottomless mount");
    let mut guard = MountGuard {
        child: Some(child),
        mountpoint: mountpoint.clone(),
    };

    let uid = unsafe { libc::geteuid() };
    let sock_path = PlatformPaths::ipc_socket_path_with_env(
        "live-ipc",
        Some(runtime_dir.path()),
        Some(runtime_dir.path()),
        uid,
    );

    // Wait for IPC socket to appear (bound strictly after mount_volume succeeds).
    let deadline = Instant::now() + Duration::from_secs(15);
    while !sock_path.exists() {
        if let Some(status) = guard.child.as_mut().unwrap().try_wait().unwrap() {
            panic!("bottomless mount exited early with {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for IPC socket"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let run_cli = |args: &[&str]| {
        Command::new(bottomless_bin())
            .args(args)
            .env("TMPDIR", runtime_dir.path())
            .env("XDG_RUNTIME_DIR", runtime_dir.path())
            .env("BOTTOMLESS_CONFIG_DIR", &config_dir)
            .output()
            .expect("failed to run bottomless CLI")
    };

    // Write a 200 KiB chunked file through the live FUSE mountpoint.
    let payload = vec![0xCDu8; 200 * 1024];
    fs::write(mountpoint.join("live.bin"), &payload).unwrap();

    // Flush via live daemon IPC, then verify status -> evict -> hydrate -> pin -> unpin -> unmount!
    let flush_out = run_cli(&["flush", "live-ipc"]);
    assert!(
        flush_out.status.success(),
        "flush failed: {}",
        String::from_utf8_lossy(&flush_out.stderr)
    );
    assert!(String::from_utf8_lossy(&flush_out.stdout).contains("via live daemon"));

    let st1: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert!(st1.cache.clean_unpinned_bytes >= 200 * 1024);

    assert!(
        run_cli(&["evict", "live-ipc", "/live.bin"])
            .status
            .success()
    );
    let st2: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert_eq!(st2.cache.clean_unpinned_bytes, 0);

    assert!(
        run_cli(&["hydrate", "live-ipc", "/live.bin"])
            .status
            .success()
    );
    assert!(run_cli(&["pin", "live-ipc", "/live.bin"]).status.success());
    let st3: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert_eq!(st3.pins.direct_pins, 1);
    assert!(st3.cache.clean_pinned_bytes >= 200 * 1024);

    assert!(
        run_cli(&["unpin", "live-ipc", "/live.bin"])
            .status
            .success()
    );
    let st4: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert_eq!(st4.pins.direct_pins, 0);

    // Unmount by Volume name via live IPC!
    let unmount_out = run_cli(&["unmount", "live-ipc"]);
    assert!(
        unmount_out.status.success(),
        "unmount via IPC failed: {}",
        String::from_utf8_lossy(&unmount_out.stderr)
    );

    let exit = guard.child.take().unwrap().wait().unwrap();
    assert!(exit.success(), "mount daemon exited with {exit}");
}

#[test]
fn cli_flush_and_restore_e2e() {
    use std::sync::Arc;

    use bottomless_core::clock::SystemClock;
    use bottomless_core::crypto::VolumeKeys;
    use bottomless_core::local_vfs::LocalVfs;
    use bottomless_core::vfs::{OpenFlags, PrincipalId, ROOT_INODE, Vfs};

    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config1_dir = tmp.path().join("config1");
    let data1_dir = tmp.path().join("data1");

    // 1. Initialize Volume via CLI
    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "src-vol",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config1_dir.to_str().unwrap(),
            "--data-dir",
            data1_dir.to_str().unwrap(),
            "--key-store",
            "env",
        ])
        .output()
        .expect("failed to execute bottomless init");
    assert!(
        init_out.status.success(),
        "bottomless init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));
    let master = MasterKey::from_recovery_key(&recovery_key).unwrap();
    let app_cfg1 = AppConfig::load(&config1_dir.join("config.toml")).unwrap();
    let vol_id = app_cfg1.volumes["src-vol"].volume_id;
    let keys = VolumeKeys::derive(&master, &vol_id);

    // 2. Write an inline file and a > 4 KiB chunked file, then flush (Pack + baseline snapshot)
    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data1_dir, keys.clone(), clock, 0).unwrap();
        let owner = PrincipalId {
            uid: 1000,
            gid: 1000,
        };
        let rw = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);

        let (_a1, h1) = vfs
            .create(ROOT_INODE, b"hello.txt", 0o644, rw, owner)
            .unwrap();
        vfs.write(h1.fh, 0, b"hello-cli-restore").unwrap();
        vfs.release(h1.fh).unwrap();

        let (_a2, h2) = vfs
            .create(ROOT_INODE, b"big.bin", 0o644, rw, owner)
            .unwrap();
        vfs.write(h2.fh, 0, &vec![0xABu8; 16 * 1024]).unwrap();
        vfs.release(h2.fh).unwrap();
        vfs.flush_all_staged().unwrap();
    }

    let flush1 = Command::new(bottomless_bin())
        .args([
            "flush",
            "src-vol",
            "--config-dir",
            config1_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless flush #1");
    assert!(
        flush1.status.success(),
        "bottomless flush #1 failed: {}",
        String::from_utf8_lossy(&flush1.stderr)
    );

    // 3. Write another file so flush #2 ships an incremental `.bwal`
    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data1_dir, keys.clone(), clock, 0).unwrap();
        let owner = PrincipalId {
            uid: 1000,
            gid: 1000,
        };
        let rw = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);
        let (_a3, h3) = vfs
            .create(ROOT_INODE, b"wal-note.txt", 0o644, rw, owner)
            .unwrap();
        vfs.write(h3.fh, 0, b"shipped-via-bwal").unwrap();
        vfs.release(h3.fh).unwrap();
    }

    let flush2 = Command::new(bottomless_bin())
        .args([
            "flush",
            "src-vol",
            "--config-dir",
            config1_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless flush #2");
    assert!(
        flush2.status.success(),
        "bottomless flush #2 failed: {}",
        String::from_utf8_lossy(&flush2.stderr)
    );

    // 4. Wipe local state and restore onto a brand-new host dir via `bottomless restore`
    std::fs::remove_dir_all(&data1_dir).unwrap();
    let config2_dir = tmp.path().join("config2");
    let data2_dir = tmp.path().join("data2");

    let restore_out = Command::new(bottomless_bin())
        .args([
            "restore",
            "--name",
            "restored-vol",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config2_dir.to_str().unwrap(),
            "--data-dir",
            data2_dir.to_str().unwrap(),
            "--key-store",
            "env",
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless restore");
    assert!(
        restore_out.status.success(),
        "bottomless restore failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr)
    );

    let stdout = String::from_utf8_lossy(&restore_out.stdout);
    assert!(stdout.contains("Restored Bottomless Volume 'restored-vol'"));
    assert!(stdout.contains("Lease Epoch:      2"));
    assert!(stdout.contains("1 .bwal replayed"));

    // Verify restored config.toml, local.db epoch 2, and all 3 files in restored meta.db
    let app_cfg2 = AppConfig::load(&config2_dir.join("config.toml")).unwrap();
    assert_eq!(app_cfg2.volumes["restored-vol"].volume_id, vol_id);

    let local_conn = open_local_db(&data2_dir.join("local.db")).unwrap();
    let epoch: i64 = local_conn
        .query_row(
            "SELECT lease_epoch FROM local_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(epoch, 2);

    let restored_vfs =
        LocalVfs::open_with_keys(&data2_dir, keys, Arc::new(SystemClock::new())).unwrap();
    let h_attr = restored_vfs.lookup(ROOT_INODE, b"hello.txt").unwrap();
    assert_eq!(h_attr.size, b"hello-cli-restore".len() as u64);
    let b_attr = restored_vfs.lookup(ROOT_INODE, b"big.bin").unwrap();
    assert_eq!(b_attr.size, 16 * 1024);
    let w_attr = restored_vfs.lookup(ROOT_INODE, b"wal-note.txt").unwrap();
    assert_eq!(w_attr.size, b"shipped-via-bwal".len() as u64);
}

#[test]
fn cli_gc_and_verify_full_e2e_and_tamper_failure() {
    use bottomless_core::clock::SystemClock;
    use bottomless_core::crypto::VolumeKeys;
    use bottomless_core::local_vfs::LocalVfs;
    use bottomless_core::vfs::{OpenFlags, PrincipalId, ROOT_INODE, Vfs};
    use std::sync::Arc;

    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let remote_dir = tmp.path().join("remote");

    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "gc-cli-vol",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "env",
            "--allow-spotlight",
        ])
        .output()
        .expect("failed to execute bottomless init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));
    let app_cfg = AppConfig::load(&config_dir.join("config.toml")).unwrap();
    let vol_id = app_cfg.volumes["gc-cli-vol"].volume_id;
    let master_key = MasterKey::from_recovery_key(&recovery_key).unwrap();
    let keys = VolumeKeys::derive(&master_key, &vol_id);

    // Write two chunked files, flush, then unlink one so Pack has live_chunks=1 (and create a second empty pack).
    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data_dir, keys.clone(), clock, 0).unwrap();
        let owner = PrincipalId {
            uid: 1000,
            gid: 1000,
        };
        let rw = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);
        let (_a, h1) = vfs
            .create(ROOT_INODE, b"keep.bin", 0o644, rw, owner)
            .unwrap();
        vfs.write(h1.fh, 0, &vec![0x5Au8; 16 * 1024]).unwrap();
        vfs.release(h1.fh).unwrap();
        vfs.flush_all_staged().unwrap();
    }

    let flush1 = Command::new(bottomless_bin())
        .args([
            "flush",
            "gc-cli-vol",
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless flush #1");
    assert!(
        flush1.status.success(),
        "flush #1 failed: {}",
        String::from_utf8_lossy(&flush1.stderr)
    );

    // Write + flush + unlink a second file so its Pack has `live_chunks == 0`.
    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data_dir, keys.clone(), clock, 0).unwrap();
        let owner = PrincipalId {
            uid: 1000,
            gid: 1000,
        };
        let rw = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);
        let (_a, h2) = vfs
            .create(ROOT_INODE, b"ephemeral.bin", 0o644, rw, owner)
            .unwrap();
        vfs.write(h2.fh, 0, &vec![0xA5u8; 16 * 1024]).unwrap();
        vfs.release(h2.fh).unwrap();
        vfs.flush_all_staged().unwrap();
    }

    let flush2 = Command::new(bottomless_bin())
        .args([
            "flush",
            "gc-cli-vol",
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless flush #2");
    assert!(flush2.status.success());

    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data_dir, keys, clock, 0).unwrap();
        vfs.unlink(ROOT_INODE, b"ephemeral.bin").unwrap();
    }

    // 1. Run `bottomless gc gc-cli-vol --json` -> drains the empty Pack cleanly.
    let gc_out = Command::new(bottomless_bin())
        .args([
            "gc",
            "gc-cli-vol",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless gc");
    assert!(
        gc_out.status.success(),
        "bottomless gc failed: {}",
        String::from_utf8_lossy(&gc_out.stderr)
    );
    let gc_json: serde_json::Value =
        serde_json::from_slice(&gc_out.stdout).expect("gc --json output must be valid JSON");
    assert_eq!(gc_json["packs_empty_drained"], 1);
    assert_eq!(gc_json["packs_grace_stamped"], 1);

    // 2. Run `bottomless verify gc-cli-vol --full --json` -> passes with exit 0.
    let verify_ok = Command::new(bottomless_bin())
        .args([
            "verify",
            "gc-cli-vol",
            "--full",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless verify --full");
    assert!(
        verify_ok.status.success(),
        "bottomless verify --full failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("verify --json must be valid JSON");
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["manifest_ok"], true);
    assert_eq!(verify_json["lease_ok"], true);
    assert_eq!(verify_json["chunks_verified"], 1);
    assert_eq!(verify_json["bytes_verified"], 16 * 1024);

    // 3. Tamper every remote `.bpack` file and verify `bottomless verify --full` exits non-zero!
    let packs_dir = remote_dir.join("packs");
    for entry in std::fs::read_dir(&packs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("bpack") {
            let mut bytes = std::fs::read(&p).unwrap();
            if bytes.len() > 80 {
                bytes[70] ^= 0xFF;
                std::fs::write(&p, bytes).unwrap();
            }
        }
    }

    let verify_fail = Command::new(bottomless_bin())
        .args([
            "verify",
            "gc-cli-vol",
            "--full",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless verify --full (tampered)");
    assert!(
        !verify_fail.status.success(),
        "bottomless verify --full must exit non-zero on tampered Pack"
    );
    let fail_json: serde_json::Value = serde_json::from_slice(&verify_fail.stdout)
        .expect("tampered verify --json must still print JSON");
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["corrupt_chunks"].as_array().unwrap().len(), 1);
}

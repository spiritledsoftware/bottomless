use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tempfile::TempDir;

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::{
    ConfigError, KeyStoreConfig, MAX_FSKIT_SOCKET_PATH_BYTES, fskit_app_group_socket_path,
};
use bottomless_core::crypto::{MasterKey, VolumeKeys};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::ipc::{
    CancellationToken, IpcHandler, IpcRequest, KernelCacheCallbacks, ProgressSender,
    VolumeIpcHandler,
};
use bottomless_core::keystore::InMemoryKeyStore;
use bottomless_core::lease::LeaseManager;
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::macos_sandbox::{
    BootstrapClient, BootstrapError, BootstrapSecretPayload, BootstrapServer,
};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{
    CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, ReadIntoOutcome, SetAttr, Vfs,
    VfsError,
};

struct TestVolume {
    _tmp: TempDir,
    data_dir: std::path::PathBuf,
    remote: Arc<OpenDalRemoteStore>,
    keys: VolumeKeys,
    volume_id: bottomless_core::crypto::VolumeId,
    clock: Arc<ManualClock>,
}

async fn create_test_volume(case_policy: CasePolicy) -> TestVolume {
    let tmp = TempDir::new().unwrap();
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();
    let data_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");

    let remote = Arc::new(OpenDalRemoteStore::from_fs(&remote_dir).unwrap());
    let ks = InMemoryKeyStore::new();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));

    let init = init_volume(
        InitOptions {
            name: "fskit-test".into(),
            remote_uri: format!("file://{}", remote_dir.display()),
            config_dir: Some(config_dir),
            data_dir: Some(data_dir.clone()),
            case_policy,
            allow_spotlight: false,
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
        },
        remote.as_ref(),
        Some(&ks),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);

    TestVolume {
        _tmp: tmp,
        data_dir,
        remote,
        keys,
        volume_id: init.volume_id,
        clock,
    }
}

fn open_vfs(tv: &TestVolume) -> Arc<LocalVfs> {
    Arc::new(
        LocalVfs::open_with_runtime(
            &tv.data_dir,
            tv.keys.clone(),
            tv.clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            tv.remote.clone(),
            SpaceManagerConfig::for_data_dir(&tv.data_dir),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn try_read_inline_into_covers_inline_staged_chunked_and_evicted() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // 1. Inline Payload read into caller buffer
    let (inline_attr, inline_open) = vfs
        .create(
            ROOT_INODE,
            b"small.txt",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let small_payload = b"hello inline zero-copy";
    vfs.write(inline_open.fh, 0, small_payload).unwrap();
    let mut buf = [0u8; 64];
    let res = vfs
        .try_read_inline_into(inline_open.fh, 0, &mut buf)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(small_payload.len()));
    assert_eq!(&buf[..small_payload.len()], small_payload);
    vfs.release(inline_open.fh).unwrap();
    let _ = inline_attr;

    // 2. Staged (> 4 KiB) read into caller buffer
    let (big_attr, big_open) = vfs
        .create(
            ROOT_INODE,
            b"large.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let large_payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
    vfs.write(big_open.fh, 0, &large_payload).unwrap();
    let mut staged_buf = vec![0xAAu8; large_payload.len()];
    let res = vfs
        .try_read_inline_into(big_open.fh, 0, &mut staged_buf)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(large_payload.len()));
    assert_eq!(staged_buf, large_payload);
    vfs.release(big_open.fh).unwrap();

    // 3. Seal + Pack to remote so Chunks become clean, then verify chunked Local Cache hit
    let lease = Arc::new(
        LeaseManager::open(
            &tv.data_dir,
            tv.remote.clone(),
            tv.volume_id,
            tv.keys.clone(),
            tv.clock.clone(),
        )
        .unwrap(),
    );
    let packer = Packer::new(
        vfs.clone(),
        tv.remote.clone(),
        PackerConfig::for_data_dir(&tv.data_dir),
    )
    .with_lease_manager(lease);
    packer.flush().await.unwrap();

    let ro = vfs.open(big_attr.inode, OpenFlags::READ).unwrap();
    let mut chunk_buf = vec![0u8; large_payload.len()];
    let res = vfs.try_read_inline_into(ro.fh, 0, &mut chunk_buf).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(large_payload.len()));
    assert_eq!(chunk_buf, large_payload);

    // 4. Evict Chunks from Local Cache and verify NeedsHydrate
    let evictor = vfs.evictor().unwrap();
    let extents = vfs.meta_store().read_extents(big_attr.inode).unwrap();
    for ext in &extents {
        if let Some(cid) = ext.chunk_id {
            evictor.evict_chunk(cid).unwrap();
        }
    }
    let res = vfs.try_read_inline_into(ro.fh, 0, &mut chunk_buf).unwrap();
    match res {
        ReadIntoOutcome::NeedsHydrate(missing) => assert!(!missing.is_empty()),
        ReadIntoOutcome::Ready(_) => panic!("expected NeedsHydrate after eviction"),
    }
    vfs.release(ro.fh).unwrap();
}

#[tokio::test]
async fn lookup_with_name_returns_canonical_spelling_on_case_insensitive_volume() {
    let tv = create_test_volume(CasePolicy::Insensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (created, open_res) = vfs
        .create(
            ROOT_INODE,
            b"ReadMe.MD",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.release(open_res.fh).unwrap();

    let (attr, canonical) = vfs.lookup_with_name(ROOT_INODE, b"readme.md").unwrap();
    assert_eq!(attr.inode, created.inode);
    assert_eq!(canonical, "ReadMe.MD");

    let (attr2, canonical2) = vfs.lookup_with_name(ROOT_INODE, b"README.MD").unwrap();
    assert_eq!(attr2.inode, created.inode);
    assert_eq!(canonical2, "ReadMe.MD");
}

#[tokio::test]
async fn write_with_options_preserve_mtime_preserves_explicit_setattr_mtime() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Inline file: setattr(mtime = T_explicit) then write_with_options(preserve_mtime = true)
    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"preserve.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let explicit_mtime = 1_600_000_000_000_000_000i64;
    vfs.setattr(
        attr.inode,
        SetAttr {
            mtime_ns: Some(explicit_mtime),
            ..Default::default()
        },
    )
    .unwrap();

    tv.clock.advance_ns(60_000_000_000);
    let (written, after_inline) = vfs
        .write_with_options(open_res.fh, 0, b"inline-bytes", true)
        .unwrap();
    assert_eq!(written, 12);
    assert_eq!(after_inline.size, 12);
    assert_eq!(after_inline.mtime_ns, explicit_mtime);

    // Transition to staged (> 4 KiB) with preserve_mtime = true
    tv.clock.advance_ns(60_000_000_000);
    let big = vec![0x5Au8; 8192];
    let (written2, after_staged) = vfs.write_with_options(open_res.fh, 0, &big, true).unwrap();
    assert_eq!(written2, 8192);
    assert_eq!(after_staged.size, 8192);
    assert_eq!(after_staged.mtime_ns, explicit_mtime);

    // Subsequent staged write with preserve_mtime = true still keeps explicit_mtime
    tv.clock.advance_ns(60_000_000_000);
    let (written3, after_staged2) = vfs
        .write_with_options(open_res.fh, 8192, b"tail", true)
        .unwrap();
    assert_eq!(written3, 4);
    assert_eq!(after_staged2.size, 8196);
    assert_eq!(after_staged2.mtime_ns, explicit_mtime);

    // Non-preserving write updates mtime_ns to current clock
    let expected_now = tv.clock.now_ns();
    let (_, after_normal) = vfs
        .write_with_options(open_res.fh, 8196, b"!", false)
        .unwrap();
    assert_eq!(after_normal.mtime_ns, expected_now);
    vfs.release(open_res.fh).unwrap();
}

#[tokio::test]
async fn downgrade_handle_readonly_keeps_open_unlinked_file_readable_and_blocks_writes() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (_, open_res) = vfs
        .create(
            ROOT_INODE,
            b"ephemeral.dat",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, b"still readable after unlink")
        .unwrap();
    vfs.unlink(ROOT_INODE, b"ephemeral.dat").unwrap();

    // Downgrade to read-only (simulating Lease fencing on open-unlinked file)
    vfs.downgrade_handle_readonly(open_res.fh).unwrap();

    // Reads must still succeed
    let expected = b"still readable after unlink";
    let mut buf = [0u8; 64];
    let res = vfs.try_read_inline_into(open_res.fh, 0, &mut buf).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(expected.len()));
    assert_eq!(&buf[..expected.len()], expected);

    // Writes must fail with BadFileHandle
    let write_err = vfs.write(open_res.fh, 0, b"nope").unwrap_err();
    assert!(matches!(write_err, VfsError::BadFileHandle));

    vfs.release(open_res.fh).unwrap();
}

#[tokio::test]
async fn seal_idle_staged_seals_open_writable_file_and_restages_cleanly() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (_, open_res) = vfs
        .create(
            ROOT_INODE,
            b"deferred.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let first_chunk = vec![0x11u8; 8192];
    vfs.write(open_res.fh, 0, &first_chunk).unwrap();

    // Not idle yet -> 0 sealed
    assert_eq!(vfs.seal_idle_staged(10_000_000_000).unwrap(), 0);

    // Advance clock past idle threshold while writable handle is STILL open
    tv.clock.advance_ns(12_000_000_000);
    assert_eq!(vfs.seal_idle_staged(10_000_000_000).unwrap(), 1);

    // Subsequent write on the same open handle re-stages cleanly
    let tail = b"appended-after-seal";
    vfs.write(open_res.fh, 8192, tail).unwrap();
    let mut read_back = vec![0u8; 8192 + tail.len()];
    let res = vfs
        .try_read_inline_into(open_res.fh, 0, &mut read_back)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(read_back.len()));
    assert_eq!(&read_back[..8192], first_chunk.as_slice());
    assert_eq!(&read_back[8192..], tail);

    vfs.release(open_res.fh).unwrap();
}

struct RecordingKernelCache {
    push_count: AtomicUsize,
    push_happened: AtomicBool,
    invalidated: Mutex<Vec<InodeId>>,
}

impl RecordingKernelCache {
    fn new() -> Self {
        Self {
            push_count: AtomicUsize::new(0),
            push_happened: AtomicBool::new(false),
            invalidated: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl KernelCacheCallbacks for RecordingKernelCache {
    async fn push_all_dirty(&self, _cancel: CancellationToken) -> Result<(), String> {
        self.push_count.fetch_add(1, Ordering::SeqCst);
        self.push_happened.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn invalidate_inodes(&self, inodes: Vec<InodeId>) -> Result<(), String> {
        self.invalidated.lock().extend(inodes);
        Ok(())
    }
}

#[tokio::test]
async fn ipc_handler_invokes_kernel_cache_callbacks_on_flush_and_path_evict() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"cached.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let data = vec![0x42u8; 16 * 1024];
    vfs.write(open_res.fh, 0, &data).unwrap();
    vfs.release(open_res.fh).unwrap();

    let lease = Arc::new(
        LeaseManager::open(
            &tv.data_dir,
            tv.remote.clone(),
            tv.volume_id,
            tv.keys.clone(),
            tv.clock.clone(),
        )
        .unwrap(),
    );
    let packer = Arc::new(
        Packer::new(
            vfs.clone(),
            tv.remote.clone(),
            PackerConfig::for_data_dir(&tv.data_dir),
        )
        .with_lease_manager(lease.clone()),
    );
    let cb = Arc::new(RecordingKernelCache::new());
    let handler = VolumeIpcHandler::new(
        "fskit-test",
        None,
        false,
        vfs.clone(),
        vfs.pin_propagator(),
        Some(packer),
        Some(lease),
        None,
    )
    .with_kernel_cache(cb.clone());

    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let progress = ProgressSender::new(tx);
    let cancel = CancellationToken::new();

    // Flush must call push_all_dirty BEFORE packing
    let _ = handler
        .handle(IpcRequest::Flush, progress.clone(), cancel.clone())
        .await
        .unwrap();
    assert_eq!(cb.push_count.load(Ordering::SeqCst), 1);

    // Path-scoped Evict must call invalidate_inodes for the evicted file inode
    let _ = handler
        .handle(
            IpcRequest::Evict {
                path: Some("/cached.bin".into()),
                target_bytes: None,
            },
            progress,
            cancel,
        )
        .await
        .unwrap();
    let inv = cb.invalidated.lock().clone();
    assert!(inv.contains(&attr.inode));
}

#[test]
fn fskit_app_group_socket_path_validates_length_and_rejects_over_103_bytes() {
    let ok =
        fskit_app_group_socket_path(Path::new("/Users/alice"), "ABC1234567.bottomless", "work")
            .unwrap();
    let ok_str = ok.to_str().unwrap();
    assert!(ok_str.len() <= MAX_FSKIT_SOCKET_PATH_BYTES);
    assert!(ok_str.ends_with(".s"));

    // Construct a home directory long enough to exceed 103 bytes
    let long_user = "a".repeat(60);
    let long_home = format!("/Users/{long_user}");
    let err = fskit_app_group_socket_path(Path::new(&long_home), "ABC1234567.bottomless", "work")
        .unwrap_err();
    assert!(matches!(err, ConfigError::SocketPathTooLong { .. }));
}

#[test]
fn bootstrap_server_and_client_round_trip_wrong_nonce_and_drop_cleanup() {
    let tmp = TempDir::new().unwrap();

    // 1. Successful round-trip + socket cleanup on Drop
    let server = BootstrapServer::bind(tmp.path()).unwrap();
    let sock_path = server.socket_path().to_path_buf();
    let nonce = server.nonce().to_owned();
    assert!(sock_path.exists());

    let expected = BootstrapSecretPayload {
        nonce: nonce.clone(),
        master_key_hex: Some("ab".repeat(32)),
        gdrive_creds_json: Some(r#"{"refresh_token":"tok"}"#.into()),
        s3_access_key_id: Some("AKIAEXAMPLE".into()),
        s3_secret_access_key: Some("secret-key".into()),
        s3_session_token: None,
        volume_name: Some("work".into()),
        mountpoint: Some(tmp.path().join("mnt")),
        read_only: false,
        config_path: Some(tmp.path().join("config.toml")),
    };
    let expected_clone = expected.clone();
    let handle = std::thread::spawn(move || {
        server
            .serve_once(expected_clone, Duration::from_secs(5))
            .unwrap();
    });

    let received = BootstrapClient::exchange(&sock_path, &nonce).unwrap();
    handle.join().unwrap();
    assert_eq!(received, expected);
    assert!(!sock_path.exists(), "socket must be unlinked on Drop");

    // 2. Wrong nonce rejected and socket cleaned up
    let server2 = BootstrapServer::bind(tmp.path()).unwrap();
    let sock_path2 = server2.socket_path().to_path_buf();
    let handle2 = std::thread::spawn(move || {
        server2.serve_once(BootstrapSecretPayload::default(), Duration::from_secs(5))
    });

    let client_res = BootstrapClient::exchange(&sock_path2, "00000000000000000000000000000000");
    assert!(client_res.is_err());
    let server_res = handle2.join().unwrap();
    assert!(matches!(server_res, Err(BootstrapError::InvalidNonce)));
    assert!(
        !sock_path2.exists(),
        "socket must be unlinked on error Drop"
    );
}

#[tokio::test]
async fn trim_memory_runs_cleanly_without_corrupting_subsequent_io() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"trim-me.txt",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, b"before trim").unwrap();
    vfs.trim_memory(false);
    vfs.trim_memory(true);

    let mut buf = [0u8; 32];
    let res = vfs.try_read_inline_into(open_res.fh, 0, &mut buf).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(11));
    assert_eq!(&buf[..11], b"before trim");

    vfs.write(open_res.fh, 11, b" and after").unwrap();
    let res2 = vfs.try_read_inline_into(open_res.fh, 0, &mut buf).unwrap();
    assert_eq!(res2, ReadIntoOutcome::Ready(21));
    assert_eq!(&buf[..21], b"before trim and after");

    let looked_up = vfs.lookup(ROOT_INODE, b"trim-me.txt").unwrap();
    assert_eq!(looked_up.inode, attr.inode);
    vfs.release(open_res.fh).unwrap();
}

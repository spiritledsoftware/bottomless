use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::{MAX_IPC_SOCKET_PATH_BYTES, PlatformPaths, volume_short_name};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::ipc::{
    CancellationToken, EvictReport, FlushReport, HydrateReport, IpcClient, IpcError, IpcHandler,
    IpcHandlerError, IpcRequest, IpcServer, PinReport, ProgressSender, StatusReport, UnmountReport,
    UnpinReport, VolumeIpcHandler,
};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{
    CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, Vfs, VfsError,
};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use uuid::Uuid;

const OWNER: PrincipalId = PrincipalId {
    uid: 1000,
    gid: 1000,
};

fn setup_volume(
    data_dir: &Path,
    space_cfg: SpaceManagerConfig,
) -> (Arc<LocalVfs>, Arc<OpenDalRemoteStore>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let master = MasterKey::from_bytes([0x42; 32]);
    let keys = VolumeKeys::derive(&master, &volume_id);

    init_meta_db(
        &data_dir.join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    init_local_db(&data_dir.join("local.db"), Uuid::new_v4(), clock.now_ns()).unwrap();

    let remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            data_dir,
            keys,
            clock.clone(),
            0, // immediate sealing
            remote.clone(),
            space_cfg,
        )
        .unwrap(),
    );
    (vfs, remote, clock)
}

fn write_chunked_file(
    vfs: &LocalVfs,
    parent: InodeId,
    name: &str,
    seed: u8,
    len: usize,
) -> InodeId {
    let (attr, open) = vfs
        .create(parent, name.as_bytes(), 0o644, OpenFlags::WRITE, OWNER)
        .unwrap();
    let inode = attr.inode;
    let mut data = vec![0u8; len];
    for (i, b) in data.iter_mut().enumerate() {
        *b = seed.wrapping_add((i % 251) as u8);
    }
    vfs.write(open.fh, 0, &data).unwrap();
    vfs.fsync(open.fh, false).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();
    inode
}

#[tokio::test]
async fn hardlink_farm_pin_refcounting_across_pinned_and_unpinned_dirs() {
    let tmp = tempdir().unwrap();
    let (vfs, remote, _clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    let meta = vfs.meta_store();
    let prop = vfs.pin_propagator();

    let u1 = vfs.mkdir(ROOT_INODE, b"u1", 0o755, OWNER).unwrap().inode;
    let p1 = vfs.mkdir(ROOT_INODE, b"p1", 0o755, OWNER).unwrap().inode;
    let p2 = vfs.mkdir(ROOT_INODE, b"p2", 0o755, OWNER).unwrap().inode;

    // Pin p1 and p2 first.
    prop.pin_path("/p1").unwrap();
    prop.pin_path("/p2").unwrap();
    assert_eq!(meta.get_inode_pin_count(p1).unwrap(), 1);
    assert_eq!(meta.get_inode_pin_count(p2).unwrap(), 1);

    // Create a chunked file in unpinned u1 and pack it so it has committed `file_extents`.
    let file_inode = write_chunked_file(&vfs, u1, "shared.bin", 7, 256 * 1024);
    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default());
    let flush = packer.flush().await.unwrap();
    assert!(flush.chunks_packed >= 1);

    let extents = meta.read_extents(file_inode).unwrap();
    let chunk_id = extents[0].chunk_id.expect("chunked extent");
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 0);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(0));

    // Hardlink into pinned p1: pin_count 0 -> 1, chunks.pinned_refcount 0 -> 1.
    vfs.link(file_inode, p1, b"link_p1").unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 1);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    // Second hardlink into pinned p2: pin_count 1 -> 2, chunks.pinned_refcount STAYS 1!
    vfs.link(file_inode, p2, b"link_p2").unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 2);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    // Direct pin on the file: pin_count 2 -> 3, chunks.pinned_refcount STAYS 1!
    prop.pin_inode(file_inode, "/u1/shared.bin").unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 3);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    // Unpin p1: pin_count 3 -> 2, chunks.pinned_refcount STAYS 1!
    prop.unpin_path("/p1").unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 2);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    // Unlink from pinned p2: pin_count 2 -> 1, chunks.pinned_refcount STAYS 1!
    vfs.unlink(p2, b"link_p2").unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 1);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    // Remove direct pin: pin_count 1 -> 0, chunks.pinned_refcount 1 -> 0!
    prop.unpin_inode(file_inode).unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 0);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(0));

    // Same-directory double hardlink test: two links in p2, then unpin p2.
    vfs.link(file_inode, p2, b"dup_a").unwrap();
    vfs.link(file_inode, p2, b"dup_b").unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 2);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    prop.unpin_path("/p2").unwrap();
    assert_eq!(meta.get_inode_pin_count(file_inode).unwrap(), 0);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(0));
}

#[tokio::test]
async fn rename_preserves_direct_pins_and_propagates_parent_deltas() {
    let tmp = tempdir().unwrap();
    let (vfs, remote, _clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    let meta = vfs.meta_store();
    let prop = vfs.pin_propagator();

    let pinned_parent = vfs
        .mkdir(ROOT_INODE, b"pinned_parent", 0o755, OWNER)
        .unwrap()
        .inode;
    let unpinned_parent = vfs
        .mkdir(ROOT_INODE, b"unpinned_parent", 0o755, OWNER)
        .unwrap()
        .inode;
    prop.pin_path("/pinned_parent").unwrap();

    // Create a directly pinned directory inside pinned_parent (pin_count = 1 parent + 1 direct = 2).
    let direct_dir = vfs
        .mkdir(pinned_parent, b"direct_dir", 0o755, OWNER)
        .unwrap()
        .inode;
    let child_file = write_chunked_file(&vfs, direct_dir, "keep.bin", 11, 200 * 1024);
    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default());
    packer.flush().await.unwrap();
    let keep_chunk = meta.read_extents(child_file).unwrap()[0].chunk_id.unwrap();

    prop.pin_inode(direct_dir, "/pinned_parent/direct_dir")
        .unwrap();
    assert_eq!(meta.get_inode_pin_count(direct_dir).unwrap(), 2);
    assert_eq!(meta.get_inode_pin_count(child_file).unwrap(), 2);
    assert_eq!(
        meta.get_chunk_pinned_refcount(&keep_chunk).unwrap(),
        Some(1)
    );

    // Move directly pinned directory into unpinned_parent: direct pin MUST survive (pin_count = 1)!
    vfs.rename(pinned_parent, b"direct_dir", unpinned_parent, b"direct_dir")
        .unwrap();
    assert!(meta.is_directly_pinned(direct_dir).unwrap());
    assert_eq!(meta.get_inode_pin_count(direct_dir).unwrap(), 1);
    assert_eq!(meta.get_inode_pin_count(child_file).unwrap(), 1);
    assert_eq!(
        meta.get_chunk_pinned_refcount(&keep_chunk).unwrap(),
        Some(1)
    );

    // Move an unpinned subtree into pinned_parent and back out.
    let sub = vfs
        .mkdir(unpinned_parent, b"sub", 0o755, OWNER)
        .unwrap()
        .inode;
    let moved_file = write_chunked_file(&vfs, sub, "data.bin", 23, 200 * 1024);
    packer.flush().await.unwrap();
    let moved_chunk = meta.read_extents(moved_file).unwrap()[0].chunk_id.unwrap();
    assert_eq!(meta.get_inode_pin_count(moved_file).unwrap(), 0);
    assert_eq!(
        meta.get_chunk_pinned_refcount(&moved_chunk).unwrap(),
        Some(0)
    );

    vfs.rename(unpinned_parent, b"sub", pinned_parent, b"sub")
        .unwrap();
    assert_eq!(meta.get_inode_pin_count(sub).unwrap(), 1);
    assert_eq!(meta.get_inode_pin_count(moved_file).unwrap(), 1);
    assert_eq!(
        meta.get_chunk_pinned_refcount(&moved_chunk).unwrap(),
        Some(1)
    );

    vfs.rename(pinned_parent, b"sub", unpinned_parent, b"sub")
        .unwrap();
    assert_eq!(meta.get_inode_pin_count(sub).unwrap(), 0);
    assert_eq!(meta.get_inode_pin_count(moved_file).unwrap(), 0);
    assert_eq!(
        meta.get_chunk_pinned_refcount(&moved_chunk).unwrap(),
        Some(0)
    );
}

#[tokio::test]
async fn large_subtree_async_pin_propagation_pauses_evictor_and_hydrates_evicted_chunks() {
    let tmp = tempdir().unwrap();
    let (vfs, remote, _clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    vfs.hydrator()
        .unwrap()
        .set_runtime_handle(tokio::runtime::Handle::current());
    let meta = vfs.meta_store();
    let evictor = vfs.evictor().unwrap();
    let prop = vfs.pin_propagator();

    // Build a directory with 2,100 files (> 1,024 inline threshold and > 2,000 batch size)
    // including a chunked file that we pack and evict before pinning.
    let big_dir = vfs.mkdir(ROOT_INODE, b"big", 0o755, OWNER).unwrap().inode;
    let evicted_file = write_chunked_file(&vfs, big_dir, "evicted.bin", 55, 200 * 1024);
    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default());
    packer.flush().await.unwrap();

    let evicted_chunk = meta.read_extents(evicted_file).unwrap()[0]
        .chunk_id
        .unwrap();
    let evict_summary = evictor.evict_inode(evicted_file).unwrap();
    assert_eq!(evict_summary.chunks_evicted, 1);
    assert!(!vfs.local_cache().is_chunk_cached(&evicted_chunk));

    let mut last_inline_inode = evicted_file;
    for i in 0..2_100 {
        let name = format!("f_{i:04}");
        let (attr, open) = vfs
            .create(big_dir, name.as_bytes(), 0o644, OpenFlags::WRITE, OWNER)
            .unwrap();
        last_inline_inode = attr.inode;
        vfs.release(open.fh).unwrap();
    }

    let gen_before = vfs.local_cache().pin_sync_gen().unwrap();

    // Pin `/big`: > 1,024 descendants -> commits in O(1) via `pending_pin_propagations` and pauses Evictor!
    let pin_res = prop.pin_path("/big").unwrap();
    assert!(pin_res.pending_propagation);
    assert!(!pin_res.propagated_inline);
    assert_eq!(meta.count_pending_pin_propagations().unwrap(), 1);
    assert!(evictor.is_paused_for_pin_propagation());

    // Batch 1 (2,000 inodes): still has more pending, Evictor stays paused!
    let batch1 = prop.drain_batch().unwrap();
    assert_eq!(batch1.inodes_updated, 2_000);
    assert!(batch1.has_more_pending);
    assert!(evictor.is_paused_for_pin_propagation());

    // Batch 2 (remaining 101 inodes): completes, Evictor unpauses!
    let batch2 = prop.drain_batch().unwrap();
    assert_eq!(batch2.inodes_updated, 101);
    assert!(!batch2.has_more_pending);
    assert!(!evictor.is_paused_for_pin_propagation());
    assert_eq!(meta.count_pending_pin_propagations().unwrap(), 0);
    assert_eq!(meta.get_inode_pin_count(evicted_file).unwrap(), 1);
    assert_eq!(meta.get_inode_pin_count(last_inline_inode).unwrap(), 1);
    assert_eq!(
        meta.get_chunk_pinned_refcount(&evicted_chunk).unwrap(),
        Some(1)
    );
    assert!(vfs.local_cache().pin_sync_gen().unwrap() > gen_before);

    // Newly pinned evicted chunk should be hydrated in the background automatically!
    let mut hydrated = false;
    for _ in 0..50 {
        if vfs.local_cache().is_chunk_cached(&evicted_chunk) {
            hydrated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        hydrated,
        "evicted newly-pinned chunk must be hydrated in the background"
    );

    // Unpin `/big` -> also queues pending propagation and drains cleanly.
    let unpin_res = prop.unpin_path("/big").unwrap();
    assert!(unpin_res.pending_propagation);
    let drain_unpin = prop.drain_all().unwrap();
    assert_eq!(drain_unpin.inodes_updated, 2_101);
    assert!(!drain_unpin.has_more_pending);
    assert_eq!(meta.get_inode_pin_count(evicted_file).unwrap(), 0);
    assert_eq!(meta.get_inode_pin_count(last_inline_inode).unwrap(), 0);
    assert_eq!(
        meta.get_chunk_pinned_refcount(&evicted_chunk).unwrap(),
        Some(0)
    );

    // Cross-pin `rename()` of `/big` into a pinned directory also queues pending propagation and pauses Evictor!
    let pinned_dst = vfs
        .mkdir(ROOT_INODE, b"pinned_dst", 0o755, OWNER)
        .unwrap()
        .inode;
    prop.pin_path("/pinned_dst").unwrap();
    vfs.rename(ROOT_INODE, b"big", pinned_dst, b"big").unwrap();
    assert_eq!(meta.count_pending_pin_propagations().unwrap(), 1);
    assert!(evictor.is_paused_for_pin_propagation());
    prop.drain_all().unwrap();
    assert!(!evictor.is_paused_for_pin_propagation());
    assert_eq!(meta.get_inode_pin_count(last_inline_inode).unwrap(), 1);
}

#[tokio::test]
async fn pin_budget_admission_rejects_with_enospc() {
    let tmp = tempdir().unwrap();
    let host_free = Arc::new(std::sync::atomic::AtomicU64::new(10 * 1024 * 1024));
    let host_free_cb = host_free.clone();

    let space_cfg = SpaceManagerConfig {
        cache_max_bytes: 150 * 1024, // 150 KiB cap
        host_free_floor_bytes: 1024 * 1024,
        host_free_bytes_override: Some(Arc::new(move || host_free_cb.load(Ordering::Relaxed))),
    };

    // Write & pack a 200 KiB file first with generous cap, then reopen with tight cap.
    let (vfs_init, remote, clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    let file_inode = write_chunked_file(&vfs_init, ROOT_INODE, "large.bin", 9, 200 * 1024);
    let packer = Packer::new(vfs_init.clone(), remote.clone(), PackerConfig::default());
    packer.flush().await.unwrap();
    let keys: VolumeKeys = (**vfs_init.keys()).clone();
    drop(packer);
    drop(vfs_init);

    // Reopen with tight cache_max_bytes (150 KiB < 200 KiB file): pin must fail with NoSpace!
    let vfs_tight = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys.clone(),
            clock.clone(),
            0,
            remote.clone(),
            space_cfg,
        )
        .unwrap(),
    );
    let prop_tight = vfs_tight.pin_propagator();
    let err = prop_tight.pin_path("/large.bin").unwrap_err();
    assert!(matches!(err, VfsError::NoSpace));
    assert!(
        !vfs_tight
            .meta_store()
            .is_directly_pinned(file_inode)
            .unwrap()
    );
    assert_eq!(
        vfs_tight
            .meta_store()
            .get_inode_pin_count(file_inode)
            .unwrap(),
        0
    );
    drop(vfs_tight);

    // Now test host_free_floor_bytes guard on an evicted file:
    let host_free2 = Arc::new(std::sync::atomic::AtomicU64::new(1_100_000)); // only ~50 KiB above 1 MiB floor
    let host_free2_cb = host_free2.clone();
    let space_cfg2 = SpaceManagerConfig {
        cache_max_bytes: 10 * 1024 * 1024,
        host_free_floor_bytes: 1_048_576, // 1 MiB floor
        host_free_bytes_override: Some(Arc::new(move || host_free2_cb.load(Ordering::Relaxed))),
    };
    let vfs_floor = Arc::new(
        LocalVfs::open_with_runtime(tmp.path(), keys, clock, 0, remote, space_cfg2).unwrap(),
    );
    // Evict the 200 KiB file so pinning requires 200 KiB of host free space (> 50 KiB headroom).
    vfs_floor
        .evictor()
        .unwrap()
        .evict_inode(file_inode)
        .unwrap();
    let err2 = vfs_floor
        .pin_propagator()
        .pin_path("/large.bin")
        .unwrap_err();
    assert!(matches!(err2, VfsError::NoSpace));
}

#[test]
fn ipc_socket_path_enforces_sun_path_limit_and_fallback() {
    let long_dir = Path::new(
        "/var/folders/xx/very_long_macos_tmpdir_segment_that_easily_exceeds_one_hundred_bytes/T",
    );
    let long_vol = "my-super-long-volume-name-with-special.chars.and.extra.length.1234567890";
    let short = volume_short_name(long_vol);
    assert!(short.len() <= 24);
    assert_eq!(short, volume_short_name(long_vol));

    let sock =
        PlatformPaths::ipc_socket_path_with_env(long_vol, Some(long_dir), Some(long_dir), 501);
    let sock_str = sock.to_string_lossy();
    assert!(
        sock_str.len() < MAX_IPC_SOCKET_PATH_BYTES,
        "socket path must be < 100 bytes, got {}: {sock_str}",
        sock_str.len()
    );
    assert!(
        sock_str.starts_with("/tmp/bottomless-501/"),
        "expected /tmp/bottomless-<uid>/ fallback, got: {sock_str}"
    );
}

struct SlowCancelHandler {
    started: Arc<Notify>,
    observed_cancel: Arc<AtomicBool>,
}

#[async_trait]
impl IpcHandler for SlowCancelHandler {
    async fn handle(
        &self,
        _req: IpcRequest,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        progress.send("hydrate", 1, 10, 1024, 10240, Some("starting".into()));
        self.started.notify_one();
        cancel.cancelled().await;
        self.observed_cancel.store(true, Ordering::Release);
        Err(IpcHandlerError::new("ECANCELED", "cancelled"))
    }
}

#[tokio::test]
async fn ipc_permissions_stale_cleanup_peer_uid_and_disconnect_cancellation() {
    let tmp = tempfile::Builder::new()
        .prefix("bl-")
        .tempdir_in("/tmp")
        .unwrap();
    let sock_dir = tmp.path().join("sockdir");
    let sock_path = sock_dir.join("test.sock");

    // 1. Stale socket cleanup + 0700 dir + 0600 socket permissions.
    fs::create_dir_all(&sock_dir).unwrap();
    fs::write(&sock_path, b"stale").unwrap();

    let started = Arc::new(Notify::new());
    let observed_cancel = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(SlowCancelHandler {
        started: started.clone(),
        observed_cancel: observed_cancel.clone(),
    });
    let server = IpcServer::bind(&sock_path, handler).unwrap();

    let dir_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "IPC socket parent dir must be 0700");
    assert_eq!(sock_mode, 0o600, "IPC socket file must be 0600");

    // 2. Streaming progress + client-disconnect cancellation.
    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    stream
        .write_all(b"{\"op\":\"hydrate\",\"path\":\"/\"}\n")
        .await
        .unwrap();
    stream.flush().await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line).await.unwrap();
    assert!(n > 0);
    assert!(first_line.contains("\"type\":\"progress\""));

    // Disconnect client mid-operation.
    drop(reader);

    // Server handler must observe cancellation promptly!
    let mut cancelled = false;
    for _ in 0..50 {
        if observed_cancel.load(Ordering::Acquire) {
            cancelled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(cancelled, "server handler must cancel on client disconnect");
    server.shutdown().await;
    assert!(
        !sock_path.exists(),
        "socket file must be removed on shutdown"
    );

    // 3. Peer UID enforcement: mismatched expected UID rejects connection immediately.
    let wrong_uid = unsafe { libc::geteuid() }.wrapping_add(1);
    let handler2 = Arc::new(SlowCancelHandler {
        started: Arc::new(Notify::new()),
        observed_cancel: Arc::new(AtomicBool::new(false)),
    });
    let server2 = IpcServer::bind_with_expected_uid(&sock_path, handler2, wrong_uid).unwrap();
    let client = IpcClient::new(&sock_path);
    let err = client
        .request(&IpcRequest::Status, |_| {})
        .await
        .unwrap_err();
    assert!(
        matches!(err, IpcError::ConnectionClosed | IpcError::Io(_)),
        "mismatched peer UID must close connection, got: {err:?}"
    );
    server2.shutdown().await;
}

#[tokio::test]
async fn live_volume_ipc_end_to_end_status_pin_unpin_evict_hydrate_flush_unmount() {
    let tmp = tempfile::Builder::new()
        .prefix("bl-")
        .tempdir_in("/tmp")
        .unwrap();
    let data_dir = tmp.path().join("vol");
    fs::create_dir_all(&data_dir).unwrap();
    let (vfs, remote, _clock) = setup_volume(&data_dir, SpaceManagerConfig::default());
    vfs.hydrator()
        .unwrap()
        .set_runtime_handle(tokio::runtime::Handle::current());

    let file_inode = write_chunked_file(&vfs, ROOT_INODE, "hello.bin", 33, 200 * 1024);
    let packer = Arc::new(Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig::default(),
    ));
    let prop = vfs.pin_propagator();
    let (unmount_tx, unmount_rx) = tokio::sync::watch::channel(false);

    let handler = Arc::new(VolumeIpcHandler::new(
        "e2e-vol",
        Some(tmp.path().join("mnt")),
        false,
        vfs.clone(),
        prop,
        Some(packer),
        None,
        Some(unmount_tx),
    ));
    handler.set_auth_error(Some("invalid_grant: token revoked".into()));

    let sock_path = tmp.path().join("e2e.sock");
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);

    // 1. Flush over live IPC
    let mut progress_count = 0usize;
    let flush_val = client
        .request(&IpcRequest::Flush, |_| progress_count += 1)
        .await
        .unwrap();
    let flush: FlushReport = serde_json::from_value(flush_val).unwrap();
    assert!(flush.packs_uploaded >= 1);
    assert!(progress_count >= 1);

    // 2. Status over live IPC
    let status_val = client.request(&IpcRequest::Status, |_| {}).await.unwrap();
    let status: StatusReport = serde_json::from_value(status_val).unwrap();
    assert_eq!(status.volume_name, "e2e-vol");
    assert_eq!(status.circuit_breaker.state, "closed");
    assert_eq!(
        status.auth_error.as_deref(),
        Some("invalid_grant: token revoked")
    );

    // 3. Evict by path
    let evict_val = client
        .request(
            &IpcRequest::Evict {
                path: Some("/hello.bin".into()),
                target_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap();
    let evict: EvictReport = serde_json::from_value(evict_val).unwrap();
    assert_eq!(evict.chunks_evicted, 1);

    // 4. Hydrate by path (with progress streaming)
    let mut hydrate_progress = 0usize;
    let hydrate_val = client
        .request(
            &IpcRequest::Hydrate {
                path: "/hello.bin".into(),
            },
            |_| hydrate_progress += 1,
        )
        .await
        .unwrap();
    let hydrate: HydrateReport = serde_json::from_value(hydrate_val).unwrap();
    assert_eq!(hydrate.inode, file_inode.0);
    assert_eq!(hydrate.chunks_hydrated, 1);
    assert!(hydrate_progress >= 2);

    // 5. Pin & Unpin by path
    let pin_val = client
        .request(
            &IpcRequest::Pin {
                path: "/hello.bin".into(),
            },
            |_| {},
        )
        .await
        .unwrap();
    let pin: PinReport = serde_json::from_value(pin_val).unwrap();
    assert!(!pin.already_pinned);
    assert_eq!(pin.chunks_newly_pinned, 1);

    let unpin_val = client
        .request(
            &IpcRequest::Unpin {
                path: "/hello.bin".into(),
            },
            |_| {},
        )
        .await
        .unwrap();
    let unpin: UnpinReport = serde_json::from_value(unpin_val).unwrap();
    assert!(unpin.was_pinned);
    assert_eq!(unpin.chunks_unpinned, 1);

    // 6. Unmount over live IPC triggers shutdown watch channel
    assert!(!*unmount_rx.borrow());
    let unmount_val = client.request(&IpcRequest::Unmount, |_| {}).await.unwrap();
    let unmount: UnmountReport = serde_json::from_value(unmount_val).unwrap();
    assert!(unmount.initiated);
    assert!(*unmount_rx.borrow());

    server.shutdown().await;
}

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::RedirectConfig;
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db, open_meta_db};
use bottomless_core::hydrate::HydrateSettings;
use bottomless_core::ipc::{
    CancellationToken, IpcClient, IpcError, IpcHandler, IpcHandlerError, IpcRequest, IpcServer,
    ProgressSender, StatusReport, VolumeIpcHandler,
};
use bottomless_core::lease::{LEASE_REMOTE_PREFIX, LeaseManager};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::macos_sandbox::{
    BootstrapClient, BootstrapError, BootstrapSecretPayload, BootstrapServer,
};
use bottomless_core::manifest::LeaseRecord;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteStore};
use bottomless_core::replicator::{Replicator, ReplicatorConfig, ReplicatorError};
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

/// Assert the exact DESIGN.md §3.1 invariant for EVERY inode in `meta.db`:
/// `inodes.pin_count == is_directly_pinned(inode) + SUM_{dentry -> inode} parent.pin_count`.
fn assert_exact_pin_invariant(data_dir: &Path) {
    let conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    let pending: i64 = conn
        .query_row("SELECT COUNT(*) FROM pending_pin_propagations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(pending, 0, "all pending_pin_propagations must be drained");

    let mut stmt = conn
        .prepare(
            "SELECT i.inode, i.pin_count,
                    (EXISTS(SELECT 1 FROM pins p WHERE p.inode = i.inode)) +
                    COALESCE((SELECT SUM(p_in.pin_count)
                              FROM dentries d
                              JOIN inodes p_in ON p_in.inode = d.parent_inode
                              WHERE d.child_inode = i.inode), 0) AS expected
             FROM inodes i
             WHERE i.nlink > 0",
        )
        .unwrap();
    let mut rows = stmt.query([]).unwrap();
    while let Some(r) = rows.next().unwrap() {
        let inode: i64 = r.get(0).unwrap();
        let actual: i64 = r.get(1).unwrap();
        let expected: i64 = r.get(2).unwrap();
        assert_eq!(
            actual, expected,
            "pin_count invariant violated for inode {inode}: actual={actual}, expected={expected}"
        );
    }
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

    prop.pin_path("/p1").unwrap();
    prop.pin_path("/p2").unwrap();
    assert_eq!(meta.get_inode_pin_count(p1).unwrap(), 1);
    assert_eq!(meta.get_inode_pin_count(p2).unwrap(), 1);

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
    assert_exact_pin_invariant(tmp.path());
}

#[tokio::test]
async fn shared_chunk_release_unpin_sync_and_same_op_overwrite_move() {
    let tmp = tempdir().unwrap();
    let (vfs, remote, _clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    let meta = vfs.meta_store();
    let sm = vfs.space_manager().unwrap();
    let prop = vfs.pin_propagator();

    // Two distinct files with identical content -> single deduplicated packed Chunk.
    let f1 = write_chunked_file(&vfs, ROOT_INODE, "dup1.bin", 77, 200 * 1024);
    let f2 = write_chunked_file(&vfs, ROOT_INODE, "dup2.bin", 77, 200 * 1024);
    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default());
    packer.flush().await.unwrap();

    let cid1 = meta.read_extents(f1).unwrap()[0].chunk_id.unwrap();
    let cid2 = meta.read_extents(f2).unwrap()[0].chunk_id.unwrap();
    assert_eq!(cid1, cid2, "identical content must deduplicate to 1 Chunk");

    // Pin f1 only -> chunk becomes pinned in `local_chunks` and `SpaceManager`.
    prop.pin_path("/dup1.bin").unwrap();
    assert_eq!(meta.get_chunk_pinned_refcount(&cid1).unwrap(), Some(1));
    assert!(sm.clean_pinned_bytes() >= 200 * 1024);

    // Unlink f1 while f2 still holds the shared chunk -> `release_chunk_refs` must sync
    // `local_chunks.is_pinned = 0` and move bytes back to `clean_unpinned_bytes`!
    vfs.unlink(ROOT_INODE, b"dup1.bin").unwrap();
    assert_eq!(meta.get_chunk_pinned_refcount(&cid1).unwrap(), Some(0));
    assert_eq!(sm.clean_pinned_bytes(), 0);
    assert!(sm.clean_unpinned_bytes() >= 200 * 1024);

    // Same-op overwrite+move: create f3 (same chunk) in unpinned dir, pin both f2 (in pinned dir)
    // and move f3 over f2 in the pinned dir -> chunk must remain `is_pinned = 1`!
    let pdir = vfs.mkdir(ROOT_INODE, b"pdir", 0o755, OWNER).unwrap().inode;
    let udir = vfs.mkdir(ROOT_INODE, b"udir", 0o755, OWNER).unwrap().inode;
    prop.pin_path("/pdir").unwrap();
    vfs.rename(ROOT_INODE, b"dup2.bin", pdir, b"target.bin")
        .unwrap();
    let _f3 = write_chunked_file(&vfs, udir, "src.bin", 77, 200 * 1024);
    packer.flush().await.unwrap();
    assert_eq!(meta.get_chunk_pinned_refcount(&cid1).unwrap(), Some(1));
    assert!(sm.clean_pinned_bytes() >= 200 * 1024);

    // Overwrite pinned `pdir/target.bin` with unpinned `udir/src.bin` (which moves INTO `pdir`):
    // `dst` releases pinned ref (`1 -> 0`), then `src` acquires pinned ref (`0 -> 1`) in the SAME op.
    vfs.rename(udir, b"src.bin", pdir, b"target.bin").unwrap();
    assert_eq!(meta.get_chunk_pinned_refcount(&cid1).unwrap(), Some(1));
    assert!(
        sm.clean_pinned_bytes() >= 200 * 1024,
        "ChunkPinSync deduplication must keep chunk pinned after same-op overwrite+move"
    );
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
    assert_exact_pin_invariant(tmp.path());
}

#[tokio::test]
async fn multilevel_tree_crash_restart_mid_drain_and_concurrent_mutations_preserve_invariant() {
    let tmp = tempdir().unwrap();
    let (vfs, remote, clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    let keys: VolumeKeys = (**vfs.keys()).clone();

    let tree = vfs.mkdir(ROOT_INODE, b"tree", 0o755, OWNER).unwrap().inode;
    let sub_a = vfs.mkdir(tree, b"sub_a", 0o755, OWNER).unwrap().inode;
    let sub_b = vfs.mkdir(tree, b"sub_b", 0o755, OWNER).unwrap().inode;
    let outside = vfs
        .mkdir(ROOT_INODE, b"outside", 0o755, OWNER)
        .unwrap()
        .inode;

    // Create 2,050 direct children under `tree` + nested files under `sub_a` and `sub_b`.
    for i in 0..2_050 {
        let name = format!("n_{i:04}");
        let (_, open) = vfs
            .create(tree, name.as_bytes(), 0o644, OpenFlags::WRITE, OWNER)
            .unwrap();
        vfs.release(open.fh).unwrap();
    }
    for i in 0..50 {
        let name = format!("a_{i:02}");
        let (_, open) = vfs
            .create(sub_a, name.as_bytes(), 0o644, OpenFlags::WRITE, OWNER)
            .unwrap();
        vfs.release(open.fh).unwrap();
        let name_b = format!("b_{i:02}");
        let (_, open_b) = vfs
            .create(sub_b, name_b.as_bytes(), 0o644, OpenFlags::WRITE, OWNER)
            .unwrap();
        vfs.release(open_b.fh).unwrap();
    }

    // Pin `/tree` -> enqueues `(tree, +1, last_cookie=0, max_cookie=...)`.
    let prop = vfs.pin_propagator();
    let pin_res = prop.pin_path("/tree").unwrap();
    assert!(pin_res.pending_propagation);

    // Drain batch 1 (2,000 inodes), leaving 52 direct children of `tree` + `sub_a` + `sub_b` pending!
    let b1 = prop.drain_batch().unwrap();
    assert_eq!(b1.inodes_updated, 2_000);
    assert!(b1.has_more_pending);

    // Perform concurrent mutations MID-DRAIN:
    // 1. Create a brand new file inside `tree` (gets fresh `cookie > max_cookie`, inherits `pin_count = 1`).
    let (_, open_new) = vfs
        .create(tree, b"mid_create", 0o644, OpenFlags::WRITE, OWNER)
        .unwrap();
    vfs.release(open_new.fh).unwrap();
    // 2. Same-directory rename of an UNVISITED tail file `n_2045` -> `n_2045_renamed`!
    vfs.rename(tree, b"n_2045", tree, b"n_2045_renamed")
        .unwrap();
    // 3. Cross-directory rename of an UNVISITED tail file `n_2046` out to `outside`!
    vfs.rename(tree, b"n_2046", outside, b"moved_out").unwrap();
    // 4. Cross-directory rename of an ALREADY-VISITED head file `n_0001` out to `outside`!
    vfs.rename(tree, b"n_0001", outside, b"moved_head").unwrap();
    // 5. Unlink an unvisited file `n_2047` and a visited file `n_0002`!
    vfs.unlink(tree, b"n_2047").unwrap();
    vfs.unlink(tree, b"n_0002").unwrap();

    // Simulate CRASH & RESTART mid-drain by dropping `LocalVfs` completely!
    drop(prop);
    drop(vfs);

    let vfs2 = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys,
            clock,
            0,
            remote,
            SpaceManagerConfig::default(),
        )
        .unwrap(),
    );
    // On restart, Evictor must start paused while positive pending propagations remain.
    assert!(vfs2.evictor().unwrap().is_paused_for_pin_propagation());

    // Resume draining from durable `(last_cookie, max_cookie)` cursor!
    let prop2 = vfs2.pin_propagator();
    prop2.drain_all().unwrap();
    assert!(!vfs2.evictor().unwrap().is_paused_for_pin_propagation());

    drop(prop2);
    drop(vfs2);

    // Every single surviving inode MUST satisfy the exact DESIGN.md §3.1 invariant!
    assert_exact_pin_invariant(tmp.path());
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

    // Test host_free_floor_bytes guard on an evicted file:
    let host_free2 = Arc::new(std::sync::atomic::AtomicU64::new(1_100_000));
    let host_free2_cb = host_free2.clone();
    let space_cfg2 = SpaceManagerConfig {
        cache_max_bytes: 10 * 1024 * 1024,
        host_free_floor_bytes: 1_048_576, // 1 MiB floor
        host_free_bytes_override: Some(Arc::new(move || host_free2_cb.load(Ordering::Relaxed))),
    };
    let vfs_floor = Arc::new(
        LocalVfs::open_with_runtime(tmp.path(), keys, clock, 0, remote, space_cfg2).unwrap(),
    );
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

struct SlowCancelHandler {
    started: Arc<Notify>,
    observed_cancel: Arc<AtomicBool>,
}

#[async_trait]
impl IpcHandler for SlowCancelHandler {
    async fn handle(
        &self,
        req: IpcRequest,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        if matches!(req, IpcRequest::Status) {
            return Ok(serde_json::json!({"ok": true}));
        }
        progress.send("hydrate", 1, 10, 1024, 10240, Some("starting".into()));
        self.started.notify_one();
        cancel.cancelled().await;
        self.observed_cancel.store(true, Ordering::Release);
        Err(IpcHandlerError::new("ECANCELED", "cancelled"))
    }
}

#[tokio::test]
async fn ipc_permissions_stale_cleanup_peer_uid_half_close_and_disconnect_cancellation() {
    let tmp = tempfile::Builder::new()
        .prefix("bl-")
        .tempdir_in("/tmp")
        .unwrap();
    let sock_dir = tmp.path().join("sockdir");
    let sock_path = sock_dir.join("test.sock");
    fs::create_dir_all(&sock_dir).unwrap();

    // 1. Non-socket regular file at `socket_path` MUST be rejected with UnsafePath (never unlinked).
    fs::write(&sock_path, b"not-a-socket").unwrap();
    let started = Arc::new(Notify::new());
    let observed_cancel = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(SlowCancelHandler {
        started: started.clone(),
        observed_cancel: observed_cancel.clone(),
    });
    let err = IpcServer::bind(&sock_path, handler.clone()).unwrap_err();
    assert!(matches!(err, IpcError::UnsafePath { .. }));
    fs::remove_file(&sock_path).unwrap();

    // 2. Real stale Unix socket (ECONNREFUSED) IS cleaned up, with 0700 dir + 0600 socket perms.
    {
        let _stale = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    }
    let server = IpcServer::bind(&sock_path, handler).unwrap();

    let dir_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "IPC socket parent dir must be 0700");
    assert_eq!(sock_mode, 0o600, "IPC socket file must be 0600");

    // 3. Half-close (`SHUT_WR`) completes normally without cancelling (e.g. `echo ... | nc -U`).
    {
        let mut s = UnixStream::connect(&sock_path).await.unwrap();
        s.write_all(b"{\"op\":\"status\"}\n").await.unwrap();
        s.shutdown().await.unwrap();
        let mut r = BufReader::new(s);
        let mut resp = String::new();
        r.read_line(&mut resp).await.unwrap();
        assert!(resp.contains("\"type\":\"ok\""));
    }

    // 4. Streaming progress + full client-disconnect cancellation.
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

    // Drop entire socket mid-operation -> server must cancel promptly!
    drop(reader);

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

    // 5. Peer UID enforcement: mismatched expected UID rejects connection immediately.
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

#[test]
fn bootstrap_server_and_client_round_trip_wrong_nonce_and_drop_cleanup() {
    let tmp = tempdir().unwrap();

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
        s3_region: Some("us-west-2".into()),
        s3_endpoint: None,
        volume_name: Some("work".into()),
        volume_config_json: None,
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
async fn ipc_status_reports_live_volume_metrics_across_remote_cache_and_ipc() {
    let tmp = tempdir().unwrap();
    let mut cfg = SpaceManagerConfig::for_data_dir(tmp.path());
    cfg.cache_max_bytes = 64 * 1024 * 1024;
    cfg.host_free_floor_bytes = 0;

    let (vfs, remote, clock) = setup_volume(tmp.path(), cfg);
    let packer = Arc::new(Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig::default(),
    ));

    // Create a file larger than the 4 KiB Inline Payload limit so it produces a Chunk & Pack.
    let (file_attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"metrics.bin",
            0o644,
            OpenFlags(OpenFlags::READ.bits() | OpenFlags::WRITE.bits() | OpenFlags::CREATE.bits()),
            OWNER,
        )
        .unwrap();
    let payload = vec![0x5Au8; 16 * 1024];
    vfs.write(open_res.fh, 0, &payload).unwrap();
    vfs.release(open_res.fh).unwrap();

    // Trigger a HotCache miss (uncached negative lookup) plus repeated hits via lookup + getattr.
    let _ = vfs.lookup(ROOT_INODE, b"absent-metrics-probe.bin");
    let _ = vfs.lookup(ROOT_INODE, b"metrics.bin").unwrap();
    let _ = vfs.lookup(ROOT_INODE, b"metrics.bin").unwrap();
    let _ = vfs.getattr(file_attr.inode).unwrap();
    let _ = vfs.getattr(file_attr.inode).unwrap();

    // Advance past seal debounce and flush into remote Pack (increments remote_put_count).
    clock.advance_ns(5_000_000_000);
    let flush_res = packer.flush().await.unwrap();
    assert!(flush_res.packs_uploaded >= 1);

    // Evict Clean Chunks from Local Cache and read back to exercise remote Range-GET + RAM cache.
    let evictor = vfs.evictor().unwrap();
    let evict_res = evictor.evict_to_target(0).unwrap();
    assert!(evict_res.chunks_evicted >= 1);

    let read_open = vfs.open(file_attr.inode, OpenFlags::READ).unwrap();
    let vfs_r1 = vfs.clone();
    let first_read = tokio::task::spawn_blocking(move || vfs_r1.read(read_open.fh, 0, 16 * 1024))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_read.len(), payload.len());
    let vfs_r2 = vfs.clone();
    let second_read = tokio::task::spawn_blocking(move || vfs_r2.read(read_open.fh, 0, 16 * 1024))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second_read, payload);
    vfs.release(read_open.fh).unwrap();

    // Query StatusReport over the real Unix stream IPC socket.
    let sock_dir = tempdir().unwrap();
    let sock_path = sock_dir.path().join("metrics.sock");
    let handler = Arc::new(VolumeIpcHandler::new(
        "metrics-vol",
        None,
        false,
        vfs.clone(),
        vfs.pin_propagator(),
        Some(packer),
        None,
        None,
    ));
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);

    let data = client
        .request(&IpcRequest::Status, |_| {})
        .await
        .expect("IPC status must succeed");
    let report: StatusReport = serde_json::from_value(data).expect("parse StatusReport");
    let m = report
        .metrics
        .expect("StatusReport must include live VolumeMetricsSnapshot");

    assert!(
        m.remote_put_count >= 1,
        "expected remote_put_count >= 1, got {}",
        m.remote_put_count
    );
    assert!(
        m.remote_put_ms.count >= 1,
        "expected remote_put_ms histogram count >= 1, got {}",
        m.remote_put_ms.count
    );
    assert!(
        m.remote_range_get_count >= 1,
        "expected remote_range_get_count >= 1, got {}",
        m.remote_range_get_count
    );
    assert!(
        m.remote_range_get_ms.count >= 1,
        "expected remote_range_get_ms histogram count >= 1, got {}",
        m.remote_range_get_ms.count
    );
    assert!(
        m.hot_cache_hits >= 1,
        "expected hot_cache_hits >= 1, got {}",
        m.hot_cache_hits
    );
    assert!(
        m.hot_cache_misses >= 1,
        "expected hot_cache_misses >= 1, got {}",
        m.hot_cache_misses
    );
    assert!(
        m.ram_cache_hits >= 1,
        "expected ram_cache_hits >= 1, got {}",
        m.ram_cache_hits
    );
    assert!(
        m.ram_cache_misses >= 1,
        "expected ram_cache_misses >= 1, got {}",
        m.ram_cache_misses
    );

    server.shutdown().await;
}

#[tokio::test]
async fn ipc_status_reports_live_local_state_lease_parity() {
    let dir = tempdir().unwrap();
    let (vfs, _remote, clock) = setup_volume(dir.path(), SpaceManagerConfig::default());

    let local_db_path = dir.path().join("local.db");
    let expected_initial = bottomless_core::lease::read_local_lease_state(&local_db_path).unwrap();

    let sock_dir = tempdir().unwrap();
    let sock_path = sock_dir.path().join("status-reuse.sock");
    let handler = Arc::new(VolumeIpcHandler::new(
        "status-reuse-vol",
        None,
        false,
        vfs.clone(),
        vfs.pin_propagator(),
        None,
        None,
        None,
    ));
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);

    // 1. Initial Status matches local.db and LocalCache::read_local_lease_state exactly.
    assert!(IpcClient::is_daemon_running(&sock_path).await);
    let report: StatusReport = client.status().await.unwrap();
    let from_cache = vfs.local_cache().read_local_lease_state().unwrap();
    assert_eq!(from_cache, expected_initial);
    assert_eq!(report.lease.epoch, expected_initial.lease_epoch);
    assert_eq!(
        report.lease.holder_id,
        expected_initial.lease_holder_id.to_string()
    );
    assert_eq!(
        report.lease.verified_at_ns,
        expected_initial.lease_verified_at_ns
    );
    assert_eq!(report.lease.fenced, expected_initial.lease_fenced);

    // 2. Update local_state in local.db and verify Status observes the updated WAL state
    //    through LocalCache's persistent `local_state_db` handle.
    let updated_verified_ns = clock.now_ns() + 42_000_000_000;
    {
        let conn = bottomless_core::db::open_local_db(&local_db_path).unwrap();
        conn.execute(
            "UPDATE local_state
             SET lease_epoch = 7, lease_verified_at_ns = ?1, lease_fenced = 1
             WHERE id = 1",
            [updated_verified_ns],
        )
        .unwrap();
    }

    let expected_updated = bottomless_core::lease::read_local_lease_state(&local_db_path).unwrap();
    let updated: StatusReport = client.status().await.unwrap();
    assert_eq!(updated.lease.epoch, expected_updated.lease_epoch);
    assert_eq!(updated.lease.epoch, 7);
    assert_eq!(
        updated.lease.holder_id,
        expected_updated.lease_holder_id.to_string()
    );
    assert_eq!(
        updated.lease.verified_at_ns,
        expected_updated.lease_verified_at_ns
    );
    assert_eq!(updated.lease.verified_at_ns, updated_verified_ns);
    assert_eq!(updated.lease.fenced, expected_updated.lease_fenced);
    assert!(updated.lease.fenced);

    server.shutdown().await;
    assert!(
        !IpcClient::is_daemon_running(&sock_path).await,
        "shutdown must stop accepting and unlink the socket"
    );
}

/// OPT-33: Verify `LocalCache::sync_chunk_pin_states` returns `newly_pinned_uncached` directly
/// from `local.db`, `filter_uncached_chunks_db` accurately partitions cached vs evicted chunks,
/// and `PinPropagator::pin_inode` triggers background hydration only for the uncached chunks.
#[tokio::test]
async fn pin_sync_returns_newly_pinned_uncached_and_hydrates_evicted_chunks() {
    let dir = tempdir().unwrap();
    let (vfs, remote, _clock) = setup_volume(
        dir.path(),
        SpaceManagerConfig {
            cache_max_bytes: 64 * 1024 * 1024,
            host_free_floor_bytes: 0,
            host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
        },
    );
    vfs.hydrator()
        .unwrap()
        .set_runtime_handle(tokio::runtime::Handle::current());

    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default());
    let sub_dir = vfs.mkdir(ROOT_INODE, b"pin_dir", 0o755, OWNER).unwrap();
    let cached_ino = write_chunked_file(&vfs, sub_dir.inode, "cached.bin", 0x11, 256 * 1024);
    let evicted_ino = write_chunked_file(&vfs, sub_dir.inode, "evicted.bin", 0x22, 256 * 1024);
    packer.flush().await.unwrap();

    let cached_cids: Vec<_> = vfs
        .meta_store()
        .read_extents(cached_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    let evicted_cids: Vec<_> = vfs
        .meta_store()
        .read_extents(evicted_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(!cached_cids.is_empty() && !evicted_cids.is_empty());

    let lc = vfs.local_cache();
    for cid in &evicted_cids {
        assert!(lc.evict_clean_chunk(cid).unwrap().is_some());
    }

    // `filter_uncached_chunks_db` must return exactly the evicted chunks without touching disk.
    let mut mixed = cached_cids.clone();
    mixed.extend_from_slice(&evicted_cids);
    let uncached = lc.filter_uncached_chunks_db(&mixed).unwrap();
    assert_eq!(uncached, evicted_cids);

    // Direct `sync_chunk_pin_states` must report only uncached newly-pinned chunks and keep
    // SpaceManager's clean_pinned_bytes accurate for cached chunks.
    let sync_out = lc.sync_chunk_pin_states(&mixed, &[]).unwrap();
    assert_eq!(sync_out.newly_pinned_uncached, evicted_cids);
    assert!(vfs.space_manager().unwrap().snapshot().clean_pinned_bytes > 0);
    // Reset direct test pin state before exercising PinPropagator end-to-end.
    let _ = lc.sync_chunk_pin_states(&[], &mixed).unwrap();

    // Pinning the parent directory via PinPropagator must queue only evicted_cids for hydration
    // and materialize them via the writer-thread hook without redundant stat(2) passes.
    let pin_res = vfs
        .pin_propagator()
        .pin_inode(sub_dir.inode, "/pin_dir")
        .unwrap();
    assert_eq!(pin_res.chunks_queued_hydrate, evicted_cids.len());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while evicted_cids.iter().any(|c| !lc.is_chunk_cached(c)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pinned evicted chunks to hydrate"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_exact_pin_invariant(dir.path());
    assert!(lc.filter_uncached_chunks_db(&mixed).unwrap().is_empty());
}

#[tokio::test]
async fn ipc_flush_coalesces_lease_check_and_preserves_fencing_safety() {
    let dir = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let master = MasterKey::from_bytes([0x55; 32]);
    let keys = VolumeKeys::derive(&master, &volume_id);
    let holder_id = Uuid::new_v4();

    init_meta_db(
        &dir.path().join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    init_local_db(&dir.path().join("local.db"), holder_id, clock.now_ns()).unwrap();

    let inner_remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(inner_remote));
    fault_remote.enable_op_recording(true);

    let lease_epoch1 = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id,
        acquired_at_ns: clock.now_ns(),
    };
    let (lease_path1, lease_ct1) = lease_epoch1.encrypt(&keys).unwrap();
    fault_remote.put(&lease_path1, lease_ct1).await.unwrap();

    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            dir.path(),
            keys.clone(),
            clock.clone(),
            0,
            fault_remote.clone(),
            SpaceManagerConfig::default(),
        )
        .unwrap(),
    );
    let lease_manager = Arc::new(
        LeaseManager::from_local_cache(
            vfs.local_cache(),
            fault_remote.clone(),
            volume_id,
            keys.clone(),
            clock.clone(),
        )
        .unwrap(),
    );
    let packer = Arc::new(
        Packer::new(vfs.clone(), fault_remote.clone(), PackerConfig::default())
            .with_lease_manager(lease_manager.clone()),
    );
    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        fault_remote.clone(),
        lease_manager.clone(),
        ReplicatorConfig::default(),
    ));

    let sock_dir = tempdir().unwrap();
    let sock_path = sock_dir.path().join("flush-coalesce.sock");
    let handler = Arc::new(
        VolumeIpcHandler::new(
            "flush-coalesce-vol",
            None,
            false,
            vfs.clone(),
            vfs.pin_propagator(),
            Some(packer.clone()),
            Some(lease_manager.clone()),
            None,
        )
        .with_replicator(replicator.clone()),
    );
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);

    let count_lease_lists = |remote: &FaultInjectingRemoteStore| -> usize {
        remote
            .recorded_ops()
            .into_iter()
            .filter(|op| op.op == "list" && op.path == LEASE_REMOTE_PREFIX)
            .count()
    };

    // 1. First IPC flush (Pack upload + initial full `.bsnap` snapshot): must execute
    //    EXACTLY ONE live `meta/leases/` listing shared across Packer and Replicator.
    write_chunked_file(&vfs, ROOT_INODE, "a.bin", 1, 128 * 1024);
    fault_remote.clear_recorded_ops();
    client.request(&IpcRequest::Flush, |_| {}).await.unwrap();
    assert_eq!(
        count_lease_lists(&fault_remote),
        1,
        "IPC flush (Pack + initial snapshot) must coalesce to 1 live Lease verification"
    );

    // 2. Second IPC flush (Pack upload + incremental `.bwal`): must also execute EXACTLY ONE
    //    live `meta/leases/` listing shared across Packer and Replicator.
    write_chunked_file(&vfs, ROOT_INODE, "b.bin", 2, 128 * 1024);
    fault_remote.clear_recorded_ops();
    client.request(&IpcRequest::Flush, |_| {}).await.unwrap();
    assert_eq!(
        count_lease_lists(&fault_remote),
        1,
        "IPC flush (Pack + incremental .bwal) must coalesce to 1 live Lease verification"
    );

    // 3. Fencing safety: if `invalidate_verify_cache()` bumped `verify_generation` (e.g.
    //    transport retry) OR the token expired (`Packer` took >= TTL), Replicator MUST re-verify
    //    live and halt with LeaseFenced when another host has taken epoch 2.
    write_chunked_file(&vfs, ROOT_INODE, "c.bin", 3, 128 * 1024);
    let never = AtomicBool::new(false);
    let (_, tok_invalidated) = packer
        .flush_cancellable_with_lease_token(&never, |_, _| {})
        .await
        .unwrap();
    assert!(tok_invalidated.is_some());
    lease_manager.invalidate_verify_cache();
    fault_remote.clear_recorded_ops();
    replicator
        .flush_with_lease_token(tok_invalidated)
        .await
        .unwrap();
    assert_eq!(
        count_lease_lists(&fault_remote),
        1,
        "invalidated flush token must force a fresh live meta/leases/ listing"
    );

    write_chunked_file(&vfs, ROOT_INODE, "d.bin", 4, 128 * 1024);
    let (_, tok) = packer
        .flush_cancellable_with_lease_token(&never, |_, _| {})
        .await
        .unwrap();
    assert!(tok.is_some());

    // Simulate another host acquiring epoch 2 AND Packer taking longer than TTL (31s).
    let lease_epoch2 = LeaseRecord {
        volume_id,
        epoch: 2,
        holder_id: Uuid::new_v4(),
        acquired_at_ns: clock.now_ns() + 1_000_000_000,
    };
    let (lease_path2, lease_ct2) = lease_epoch2.encrypt(&keys).unwrap();
    fault_remote.put(&lease_path2, lease_ct2).await.unwrap();
    clock.advance_ns(31_000_000_000);

    let err = replicator
        .flush_with_lease_token(tok)
        .await
        .expect_err("expired flush token must re-verify live and detect epoch-2 fencing");
    assert!(matches!(err, ReplicatorError::LeaseFenced));
    assert!(lease_manager.is_fenced());

    // Subsequent IPC flush must fail immediately with EROFS.
    let ipc_err = client
        .request(&IpcRequest::Flush, |_| {})
        .await
        .expect_err("fenced volume must reject IPC flush with EROFS");
    assert!(matches!(ipc_err, IpcError::Remote { ref code, .. } if code == "EROFS"));

    server.shutdown().await;
}

#[tokio::test]
async fn pin_admission_drains_outside_lock_without_budget_overcommit() {
    let tmp = tempdir().unwrap();
    let (vfs_init, remote, clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());

    // Create a >1,024-child directory so pinning it enqueues a pending propagation.
    let big_dir = vfs_init
        .mkdir(ROOT_INODE, b"big_dir", 0o755, OWNER)
        .unwrap()
        .inode;
    for i in 0..1_050 {
        let name = format!("f_{i:04}");
        let (_, open) = vfs_init
            .create(big_dir, name.as_bytes(), 0o644, OpenFlags::WRITE, OWNER)
            .unwrap();
        vfs_init.release(open.fh).unwrap();
    }

    // Create two 128 KiB files; tight budget (180 KiB) fits at most one of them.
    let _ino_a = write_chunked_file(&vfs_init, ROOT_INODE, "file_a.bin", 0xA1, 128 * 1024);
    let _ino_b = write_chunked_file(&vfs_init, ROOT_INODE, "file_b.bin", 0xB2, 128 * 1024);
    let packer = Packer::new(vfs_init.clone(), remote.clone(), PackerConfig::default());
    packer.flush().await.unwrap();
    let keys: VolumeKeys = (**vfs_init.keys()).clone();
    drop(packer);
    drop(vfs_init);

    let tight_cfg = SpaceManagerConfig {
        cache_max_bytes: 180 * 1024,
        host_free_floor_bytes: 0,
        host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
    };
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(tmp.path(), keys, clock, 0, remote, tight_cfg).unwrap(),
    );
    let prop = vfs.pin_propagator();

    // Enqueue pending propagation without draining yet.
    let dir_res = prop.pin_path("/big_dir").unwrap();
    assert!(dir_res.pending_propagation);
    assert!(vfs.meta_store().count_pending_pin_propagations().unwrap() > 0);

    // Concurrently pin file_a and file_b while pending_pin_propagations > 0:
    // both drain outside `pin_admission_lock`, then serialize budget admission so at most one fits.
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let prop_a = prop.clone();
    let b_a = barrier.clone();
    let t_a = std::thread::spawn(move || {
        b_a.wait();
        prop_a.pin_path("/file_a.bin")
    });
    let prop_b = prop.clone();
    let b_b = barrier.clone();
    let t_b = std::thread::spawn(move || {
        b_b.wait();
        prop_b.pin_path("/file_b.bin")
    });

    let res_a = t_a.join().unwrap();
    let res_b = t_b.join().unwrap();
    let ok_count = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
    let nospace_count = usize::from(matches!(res_a, Err(VfsError::NoSpace)))
        + usize::from(matches!(res_b, Err(VfsError::NoSpace)));
    assert_eq!(
        ok_count, 1,
        "exactly one concurrent pin must fit budget (a={res_a:?}, b={res_b:?})"
    );
    assert_eq!(
        nospace_count, 1,
        "second concurrent pin must fail with NoSpace (a={res_a:?}, b={res_b:?})"
    );
    assert_eq!(
        vfs.meta_store().count_pending_pin_propagations().unwrap(),
        0
    );

    drop(prop);
    drop(vfs);
    assert_exact_pin_invariant(tmp.path());
}

#[tokio::test]
async fn ipc_fsmonitor_roundtrip_prefix_overflow_and_restart() {
    let tmp = tempdir().unwrap();
    let (vfs, _remote, _clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    let prop = vfs.pin_propagator();
    let sock_dir = tempdir().unwrap();
    let sock_path = sock_dir.path().join("fsm.sock");

    let handler = Arc::new(VolumeIpcHandler::new(
        "fsm-vol",
        None,
        true, // read-only Volumes must still serve read-only fsmonitor queries
        vfs.clone(),
        prop,
        None,
        None,
        None,
    ));
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);

    // Initial empty token -> trivial_rescan = true with live token.
    let first = client.fsmonitor(None, None).await.unwrap();
    assert!(first.trivial_rescan);
    assert!(first.paths.is_empty());

    // Mutate inside nested `proj/` and outside `proj/`.
    let proj = vfs.mkdir(ROOT_INODE, b"proj", 0o755, OWNER).unwrap().inode;
    write_chunked_file(&vfs, proj, "data.bin", 7, 16 * 1024);
    let (_a, h) = vfs
        .create(ROOT_INODE, b"other.txt", 0o644, OpenFlags::WRITE, OWNER)
        .unwrap();
    vfs.release(h.fh).unwrap();

    let inc = client
        .fsmonitor(Some(first.token.clone()), Some("proj".into()))
        .await
        .unwrap();
    assert!(!inc.trivial_rescan);
    assert!(inc.paths.contains(&"data.bin".to_owned()));
    assert!(!inc.paths.iter().any(|p| p.contains("other.txt")));

    // Ring overflow -> trivial_rescan = true.
    vfs.meta_store().set_fsmonitor_ring_capacity(2);
    for i in 0..5 {
        let name = format!("k{i}.txt");
        let (_a, fh) = vfs
            .create(proj, name.as_bytes(), 0o644, OpenFlags::WRITE, OWNER)
            .unwrap();
        vfs.release(fh.fh).unwrap();
    }
    let overflow = client
        .fsmonitor(Some(inc.token.clone()), Some("proj".into()))
        .await
        .unwrap();
    assert!(overflow.trivial_rescan);
    assert!(overflow.paths.is_empty());

    // Simulated daemon restart: new Volume instance with fresh session_id on same socket path.
    server.shutdown().await;
    drop(vfs);

    let tmp2 = tempdir().unwrap();
    let (vfs2, _remote2, _clock2) = setup_volume(tmp2.path(), SpaceManagerConfig::default());
    let handler2 = Arc::new(VolumeIpcHandler::new(
        "fsm-vol",
        None,
        false,
        vfs2.clone(),
        vfs2.pin_propagator(),
        None,
        None,
        None,
    ));
    let server2 = IpcServer::bind(&sock_path, handler2).unwrap();
    let restarted = client
        .fsmonitor(Some(overflow.token.clone()), None)
        .await
        .unwrap();
    assert!(restarted.trivial_rescan);
    assert!(restarted.paths.is_empty());
    assert_ne!(restarted.token, overflow.token);

    server2.shutdown().await;
}

#[tokio::test]
async fn ipc_status_reports_hydration_settings_and_redirects() {
    let tmp = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let keys = VolumeKeys::derive(&MasterKey::from_bytes([0x24; 32]), &volume_id);
    init_meta_db(
        &tmp.path().join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    init_local_db(&tmp.path().join("local.db"), Uuid::new_v4(), clock.now_ns()).unwrap();
    let remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let hydration = HydrateSettings {
        adaptive_read_around: false,
        sibling_prefetch: true,
        read_around_max_span_bytes: 3 * 1024 * 1024,
    };
    let vfs = Arc::new(
        LocalVfs::open_with_runtime_with_hydration(
            tmp.path(),
            keys,
            clock,
            0,
            remote,
            SpaceManagerConfig::for_data_dir(tmp.path()),
            hydration,
        )
        .unwrap(),
    );

    let mountpoint = tmp.path().join("mnt");
    let target = tmp.path().join("host-target");
    fs::create_dir_all(&mountpoint).unwrap();
    fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&target, mountpoint.join("target")).unwrap();
    let redirects = vec![
        RedirectConfig {
            subdir: "target".into(),
            target: target.clone(),
        },
        RedirectConfig {
            subdir: "node_modules".into(),
            target: target.clone(),
        },
    ];

    let sock_dir = tempdir().unwrap();
    let sock_path = sock_dir.path().join("status-redirect.sock");
    let handler = Arc::new(
        VolumeIpcHandler::new(
            "redirect-vol",
            Some(mountpoint.clone()),
            false,
            vfs.clone(),
            vfs.pin_propagator(),
            None,
            None,
            None,
        )
        .with_redirects(redirects),
    );
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);
    let report = client.status().await.unwrap();

    assert_eq!(
        report.hydration,
        bottomless_core::ipc::HydrationStatus {
            adaptive_read_around: false,
            sibling_prefetch: true,
            read_around_max_span_bytes: 3 * 1024 * 1024,
        }
    );
    assert_eq!(report.redirects.len(), 2);
    assert_eq!(report.redirects[0].subdir, "target");
    assert!(report.redirects[0].active);
    assert_eq!(
        report.redirects[0].source,
        mountpoint.join("target").display().to_string()
    );
    assert_eq!(report.redirects[1].subdir, "node_modules");
    assert!(!report.redirects[1].active);

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["hydration"]["adaptive_read_around"], false);
    assert_eq!(json["hydration"]["sibling_prefetch"], true);
    assert_eq!(
        json["hydration"]["read_around_max_span_bytes"],
        3 * 1024 * 1024
    );
    assert_eq!(json["redirects"][0]["subdir"], "target");
    assert_eq!(json["redirects"][0]["active"], true);
    assert_eq!(json["redirects"][1]["active"], false);

    server.shutdown().await;
}

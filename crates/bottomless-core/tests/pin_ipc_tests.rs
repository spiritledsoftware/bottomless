use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bottomless_core::circuit_breaker::{BreakerState, CircuitBreaker};
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::{MAX_IPC_SOCKET_PATH_BYTES, PlatformPaths, volume_short_name};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db, open_meta_db};
use bottomless_core::ipc::{
    CancellationToken, EvictReport, FlushReport, HydrateReport, IpcClient, IpcError, IpcHandler,
    IpcHandlerError, IpcMessage, IpcRequest, IpcServer, PinReport, ProgressSender, StatusReport,
    UnmountReport, UnpinReport, VolumeIpcHandler,
};
use bottomless_core::lease::{LeaseManager, acquire_next_epoch};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::manifest::LeaseRecord;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError, RemoteStore,
};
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
async fn pending_file_extents_pin_refcount_and_idempotency() {
    let tmp = tempdir().unwrap();
    let (vfs, _remote, _clock) = setup_volume(tmp.path(), SpaceManagerConfig::default());
    let meta = vfs.meta_store();
    let prop = vfs.pin_propagator();

    // Sealed but NOT packed -> extents live in `pending_file_extents`.
    let inode = write_chunked_file(&vfs, ROOT_INODE, "pending.bin", 19, 200 * 1024);
    let extents = meta.read_extents(inode).unwrap();
    let chunk_id = extents[0].chunk_id.expect("pending chunk");
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(0));

    // First pin transitions `pending_file_extents` chunk `0 -> 1`.
    let r1 = prop.pin_path("/pending.bin").unwrap();
    assert!(!r1.already_pinned);
    assert_eq!(r1.chunks_newly_pinned, 1);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    // Second pin is idempotent (`already_pinned = true`, refcount unchanged).
    let r2 = prop.pin_path("/pending.bin").unwrap();
    assert!(r2.already_pinned);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(1));

    // First unpin transitions `1 -> 0`.
    let u1 = prop.unpin_path("/pending.bin").unwrap();
    assert!(u1.was_pinned);
    assert_eq!(u1.chunks_unpinned, 1);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(0));

    // Second unpin is idempotent (`was_pinned = false`).
    let u2 = prop.unpin_path("/pending.bin").unwrap();
    assert!(!u2.was_pinned);
    assert_eq!(meta.get_chunk_pinned_refcount(&chunk_id).unwrap(), Some(0));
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

    // Batch 1 (2,000 inodes): still has more pending, Evictor stays paused, hydrate is deferred!
    let batch1 = prop.drain_batch().unwrap();
    assert_eq!(batch1.inodes_updated, 2_000);
    assert!(batch1.has_more_pending);
    assert!(evictor.is_paused_for_pin_propagation());

    // Batch 2 (remaining 101 inodes): completes, Evictor unpauses, deferred hydrate flushes!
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

    // Newly pinned evicted chunk must be hydrated in the background automatically!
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

#[test]
fn ipc_socket_path_enforces_sun_path_limit_case_safety_and_uid_tmp() {
    let long_dir = Path::new(
        "/var/folders/xx/very_long_macos_tmpdir_segment_that_easily_exceeds_one_hundred_bytes/T",
    );
    let long_vol = "My-Super-Long-Volume-Name-With-Special.Chars.1234567890";
    let short = volume_short_name(long_vol);
    assert!(short.len() <= 24);
    assert_eq!(short, short.to_ascii_lowercase());
    assert_eq!(short, volume_short_name(long_vol));
    // Distinct case names do not collide on case-insensitive macOS APFS!
    assert_ne!(volume_short_name("MyVol"), volume_short_name("myvol"));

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

    // Even if TMPDIR=/tmp, shared /tmp must still include `<uid>`!
    let sock_tmp = PlatformPaths::ipc_socket_path_with_env(
        "dev",
        Some(Path::new("/tmp")),
        Some(Path::new("/tmp")),
        501,
    );
    assert!(
        sock_tmp
            .to_string_lossy()
            .starts_with("/tmp/bottomless-501/"),
        "shared /tmp must include uid: {}",
        sock_tmp.display()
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

#[tokio::test]
async fn readonly_fenced_erofs_invalid_grant_and_offline_breaker_status() {
    let tmp = tempfile::Builder::new()
        .prefix("bl-")
        .tempdir_in("/tmp")
        .unwrap();
    let data_dir = tmp.path().join("vol");
    fs::create_dir_all(&data_dir).unwrap();

    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let master = MasterKey::from_bytes([0x99; 32]);
    let keys = VolumeKeys::derive(&master, &volume_id);
    let holder1 = Uuid::new_v4();
    init_meta_db(
        &data_dir.join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    init_local_db(&data_dir.join("local.db"), holder1, clock.now_ns()).unwrap();

    let inner_remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(inner_remote.clone()));

    // Seed epoch 1 lease on remote.
    let lease1 = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id: holder1,
        acquired_at_ns: clock.now_ns(),
    };
    let (l1_path, l1_enc) = lease1.encrypt(&keys).unwrap();
    inner_remote.put(&l1_path, l1_enc).await.unwrap();

    let lease_manager = Arc::new(
        LeaseManager::open(
            &data_dir,
            fault_remote.clone(),
            volume_id,
            keys.clone(),
            clock.clone(),
        )
        .unwrap(),
    );

    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &data_dir,
            keys.clone(),
            clock.clone(),
            0,
            fault_remote.clone(),
            SpaceManagerConfig::default(),
        )
        .unwrap(),
    );
    vfs.hydrator()
        .unwrap()
        .set_runtime_handle(tokio::runtime::Handle::current());

    // Create, pack, and evict a chunked file.
    let file_inode = write_chunked_file(&vfs, ROOT_INODE, "auth.bin", 41, 200 * 1024);
    let packer = Arc::new(
        Packer::new(vfs.clone(), fault_remote.clone(), PackerConfig::default())
            .with_lease_manager(lease_manager.clone())
            .with_circuit_breaker(vfs.hydrator().unwrap().circuit_breaker().clone())
            .with_auth_error(vfs.hydrator().unwrap().auth_error_slot()),
    );
    packer.flush().await.unwrap();
    vfs.evictor().unwrap().evict_inode(file_inode).unwrap();

    let handler = Arc::new(VolumeIpcHandler::new(
        "sec-vol",
        None,
        false,
        vfs.clone(),
        vfs.pin_propagator(),
        Some(packer),
        Some(lease_manager.clone()),
        None,
    ));
    let sock_path = tmp.path().join("sec.sock");
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);

    // 1. Inject Google Drive `InvalidGrant` on Hydrate -> must be preserved and surfaced in `status`!
    fault_remote.queue_get_range_errors([RemoteError::InvalidGrant("token revoked".into())]);
    let _ = client
        .request(
            &IpcRequest::Hydrate {
                path: "/auth.bin".into(),
            },
            |_| {},
        )
        .await;
    let status: StatusReport =
        serde_json::from_value(client.request(&IpcRequest::Status, |_| {}).await.unwrap()).unwrap();
    assert!(
        status
            .auth_error
            .as_deref()
            .is_some_and(|e| e.contains("token revoked")),
        "status must surface InvalidGrant from Hydrator: {:?}",
        status.auth_error
    );

    // 2. Trip CircuitBreaker with 3 transport failures -> `status` reports `"open"`.
    let hyd = vfs.hydrator().unwrap();
    let cb = hyd.circuit_breaker();
    for _ in 0..3 {
        cb.record_external_remote_error(&RemoteError::RateLimited {
            message: "offline".into(),
            retry_after_secs: None,
        });
    }
    let status_offline: StatusReport =
        serde_json::from_value(client.request(&IpcRequest::Status, |_| {}).await.unwrap()).unwrap();
    assert_eq!(status_offline.circuit_breaker.state, "open");

    // 3. Another host takes epoch 2 Lease -> local LeaseManager fences -> `pin`/`unpin` return EROFS
    //    and `status` reports `lease.fenced == true`!
    let _lease2 = acquire_next_epoch(
        inner_remote.as_ref(),
        volume_id,
        &keys,
        Uuid::new_v4(),
        clock.as_ref(),
        Duration::from_millis(1),
    )
    .await
    .unwrap();
    assert!(lease_manager.verify_lease_uncached().await.is_err());
    assert!(lease_manager.is_fenced());

    let pin_err = client
        .request(
            &IpcRequest::Pin {
                path: "/auth.bin".into(),
            },
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(
        matches!(pin_err, IpcError::Remote { ref code, .. } if code == "EROFS"),
        "fenced Volume must reject pin with EROFS, got: {pin_err:?}"
    );
    let unpin_err = client
        .request(
            &IpcRequest::Unpin {
                path: "/auth.bin".into(),
            },
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(
        matches!(unpin_err, IpcError::Remote { ref code, .. } if code == "EROFS"),
        "fenced Volume must reject unpin with EROFS, got: {unpin_err:?}"
    );

    let status_fenced: StatusReport =
        serde_json::from_value(client.request(&IpcRequest::Status, |_| {}).await.unwrap()).unwrap();
    assert!(status_fenced.lease.fenced);
    assert!(status_fenced.read_only);

    server.shutdown().await;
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
    let (unmount_tx, mut unmount_rx) =
        tokio::sync::mpsc::unbounded_channel::<tokio::sync::oneshot::Sender<Result<(), String>>>();
    let unmount_called = Arc::new(AtomicBool::new(false));
    let unmount_called_bg = unmount_called.clone();
    tokio::spawn(async move {
        if let Some(reply) = unmount_rx.recv().await {
            unmount_called_bg.store(true, Ordering::Release);
            let _ = reply.send(Ok(()));
        }
    });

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
    assert!(status.cache.clean_unpinned_bytes >= 200 * 1024);
    assert_eq!(
        status.auth_error.as_deref(),
        Some("invalid_grant: token revoked")
    );

    // 3. Evict rejects conflicting path + target_bytes AND neither specified (`EINVAL`).
    let both_err = client
        .request(
            &IpcRequest::Evict {
                path: Some("/hello.bin".into()),
                target_bytes: Some(0),
            },
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(both_err, IpcError::Remote { ref code, .. } if code == "EINVAL"));
    let neither_err = client
        .request(
            &IpcRequest::Evict {
                path: None,
                target_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(neither_err, IpcError::Remote { ref code, .. } if code == "EINVAL"));

    // 4. Evict by path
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

    // 5. Hydrate by path (with progress streaming)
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

    // 6. Pin & Unpin by path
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

    // 7. Unmount over live IPC waits for completion reply
    let unmount_val = client.request(&IpcRequest::Unmount, |_| {}).await.unwrap();
    let unmount: UnmountReport = serde_json::from_value(unmount_val).unwrap();
    assert!(unmount.initiated);
    assert!(unmount_called.load(Ordering::Acquire));

    server.shutdown().await;
}

#[derive(Clone)]
enum ListFaultMode {
    None,
    InvalidGrant(String),
    Backend(String),
}

struct ListFaultRemoteStore {
    inner: OpenDalRemoteStore,
    list_error: parking_lot::Mutex<ListFaultMode>,
}

#[async_trait]
impl RemoteStore for ListFaultRemoteStore {
    fn profile(&self) -> bottomless_core::remote::BackendProfile {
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
        let mode = self.list_error.lock().clone();
        match mode {
            ListFaultMode::None => self.inner.list(prefix).await,
            ListFaultMode::InvalidGrant(msg) => Err(RemoteError::InvalidGrant(msg)),
            ListFaultMode::Backend(msg) => Err(RemoteError::Backend(msg)),
        }
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.inner.delete(path).await
    }
}

#[tokio::test]
async fn packer_lease_verify_invalid_grant_and_transport_error_update_auth_and_breaker() {
    let dir = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let master = MasterKey::from_bytes([0x42; 32]);
    let keys = VolumeKeys::derive(&master, &volume_id);

    init_meta_db(
        &dir.path().join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    let holder_id = Uuid::new_v4();
    init_local_db(&dir.path().join("local.db"), holder_id, clock.now_ns()).unwrap();

    let inner_remote = OpenDalRemoteStore::in_memory().unwrap();
    let lease1 = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id,
        acquired_at_ns: clock.now_ns(),
    };
    let (l1_path, l1_enc) = lease1.encrypt(&keys).unwrap();
    inner_remote.put(&l1_path, l1_enc).await.unwrap();

    let remote = Arc::new(ListFaultRemoteStore {
        inner: inner_remote,
        list_error: parking_lot::Mutex::new(ListFaultMode::None),
    });
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            dir.path(),
            keys.clone(),
            clock.clone(),
            0,
            remote.clone(),
            SpaceManagerConfig {
                cache_max_bytes: 10 * 1024 * 1024,
                host_free_floor_bytes: 0,
                ..SpaceManagerConfig::default()
            },
        )
        .unwrap(),
    );

    let lease_mgr = Arc::new(
        LeaseManager::open(dir.path(), remote.clone(), volume_id, keys, clock.clone()).unwrap(),
    );
    let cb = Arc::new(CircuitBreaker::new(clock.clone()));
    let auth_error = Arc::new(parking_lot::RwLock::new(None));

    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default())
        .with_lease_manager(lease_mgr)
        .with_circuit_breaker(cb.clone())
        .with_auth_error(auth_error.clone());

    write_chunked_file(&vfs, ROOT_INODE, "lease-check.bin", 0xAB, 200 * 1024);

    // 1. Inject `InvalidGrant` on lease verification `list`: surfaces in `auth_error` without
    // tripping the transport-only `CircuitBreaker`.
    *remote.list_error.lock() = ListFaultMode::InvalidGrant("oauth revoked".into());
    let err = packer.flush().await.unwrap_err();
    assert!(err.to_string().contains("oauth revoked"));
    assert_eq!(
        auth_error.read().as_deref(),
        Some("invalid_grant: oauth revoked")
    );
    assert_eq!(cb.state(), BreakerState::Closed);

    // 2. Inject transport errors on lease verification `list`: trips `CircuitBreaker` to `Open`.
    *remote.list_error.lock() = ListFaultMode::Backend("503 unavailable".into());
    for _ in 0..3 {
        let _ = packer.flush().await;
    }
    assert!(matches!(cb.state(), BreakerState::Open { .. }));

    // 3. Recovery clears `auth_error` and closes `CircuitBreaker`.
    *remote.list_error.lock() = ListFaultMode::None;
    let summary = packer.flush().await.unwrap();
    assert!(summary.packs_uploaded >= 1);
    assert!(auth_error.read().is_none());
    assert_eq!(cb.state(), BreakerState::Closed);
}

struct SlowHalfCloseHandler {
    saw_cancel: Arc<AtomicBool>,
}

#[async_trait]
impl IpcHandler for SlowHalfCloseHandler {
    async fn handle(
        &self,
        _req: IpcRequest,
        _progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if cancel.is_cancelled() {
            self.saw_cancel.store(true, Ordering::Release);
            return Err(IpcHandlerError::new("ECANCELED", "unexpected cancel"));
        }
        Ok(serde_json::json!({ "completed": true }))
    }
}

#[tokio::test]
async fn ipc_half_close_shut_wr_survives_over_50ms_without_cancelling() {
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let sock_path = sock_dir.path().join("halfclose.sock");
    let saw_cancel = Arc::new(AtomicBool::new(false));
    let server = IpcServer::bind(
        &sock_path,
        Arc::new(SlowHalfCloseHandler {
            saw_cancel: saw_cancel.clone(),
        }),
    )
    .unwrap();

    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    stream.write_all(b"{\"op\":\"status\"}\n").await.unwrap();
    stream.flush().await.unwrap();
    // Half-close write side (`SHUT_WR`), like `echo '{"op":"status"}' | nc -U ...`.
    stream.shutdown().await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert!(n > 0);
    let msg: IpcMessage = serde_json::from_str(line.trim()).unwrap();
    match msg {
        IpcMessage::Ok { data } => {
            assert_eq!(data["completed"], serde_json::json!(true));
        }
        other => panic!("expected Ok frame after SHUT_WR half-close, got {other:?}"),
    }
    assert!(!saw_cancel.load(Ordering::Acquire));

    server.shutdown().await;
}

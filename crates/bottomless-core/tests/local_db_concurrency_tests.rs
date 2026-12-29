//! Concurrency tests verifying that `local.db` transactions use `IMMEDIATE` locking,
//! `LeaseManager` persistence never causes `SQLITE_BUSY_SNAPSHOT` against `LocalCache`,
//! and `meta.db` / `local.db` / `SpaceManager` / `Evictor` stay strictly consistent under
//! concurrent `Pin`, `Unpin`, `Packer::flush`, and `LeaseManager` writes.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bottomless_core::clock::{Clock, SystemClock};
use bottomless_core::crypto::{ChunkId, MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db, open_local_db};
use bottomless_core::lease::LeaseManager;
use bottomless_core::local_cache::LocalCache;
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::manifest::LeaseRecord;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{OpenDalRemoteStore, RemoteStore};
use bottomless_core::replicator::{Replicator, ReplicatorConfig};
use bottomless_core::space_manager::{SpaceManager, SpaceManagerConfig};
use bottomless_core::vfs::{CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use rusqlite::params;
use tempfile::TempDir;
use uuid::Uuid;

const OWNER: PrincipalId = PrincipalId {
    uid: 1000,
    gid: 1000,
};

fn test_keys(volume_id: &VolumeId) -> VolumeKeys {
    let master = MasterKey::from_bytes([0x47u8; 32]);
    VolumeKeys::derive(&master, volume_id)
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
        .expect("create file");
    let data: Vec<u8> = (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 7)) as u8))
        .collect();
    let written = vfs.write(open.fh, 0, &data).expect("write file");
    assert_eq!(written as usize, data.len());
    vfs.fsync(open.fh, false).expect("fsync file");
    vfs.release(open.fh).expect("release file");
    attr.inode
}

/// Directly reproduces issue #47's `SQLITE_BUSY_SNAPSHOT` failure when `LocalCache` uses
/// `DEFERRED` read-then-write transactions while a second connection (like `LeaseManager`)
/// commits writes to `local_state` concurrently.
#[test]
fn local_cache_sync_pin_states_no_busy_snapshot_with_concurrent_writer() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().to_path_buf();
    let clock = SystemClock::new();
    let now_ns = clock.now_ns();
    init_local_db(&data_dir.join("local.db"), Uuid::new_v4(), now_ns).unwrap();

    let local_cache = Arc::new(LocalCache::open(&data_dir, now_ns).unwrap());

    // Populate 32 Clean chunks in local_cache so sync_chunk_pin_states / sync_chunk_states
    // perform read-then-write SELECT -> UPDATE loops.
    let mut chunk_ids = Vec::new();
    for i in 0u8..32 {
        let data = vec![i; 4096];
        let cid = ChunkId::from_bytes([i; 32]);
        local_cache
            .write_clean_chunk(cid, &data, false, now_ns)
            .unwrap();
        chunk_ids.push(cid);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = stop.clone();
    let db_path = data_dir.join("local.db");

    // Simulate a second SQLite connection writing `local_state` continuously in a tight loop
    // (mirroring `LeaseManager::persist_verified_at` / external writer).
    let writer = std::thread::spawn(move || {
        let conn = open_local_db(&db_path).expect("open second local.db conn");
        let _ = conn.execute_batch("PRAGMA synchronous = NORMAL;");
        let mut tick = 1i64;
        while !stop_writer.load(Ordering::Relaxed) {
            let _ = conn.execute(
                "UPDATE local_state SET lease_verified_at_ns = ?1 WHERE id = 1",
                params![tick],
            );
            tick += 1;
        }
    });

    // Hammer LocalCache's read-then-write transactions; with DEFERRED transactions this
    // triggers `SQLITE_BUSY_SNAPSHOT` ("database is locked") almost immediately.
    let mut first_err: Option<String> = None;
    for iter in 0..400 {
        let res = if iter % 2 == 0 {
            local_cache
                .sync_chunk_pin_states(&chunk_ids, &[])
                .map(|_| ())
        } else {
            local_cache
                .sync_chunk_pin_states(&[], &chunk_ids)
                .map(|_| ())
        };
        if let Err(e) = res {
            first_err = Some(format!("sync_chunk_pin_states iter {iter} failed: {e}"));
            break;
        }
        if let Err(e) = local_cache.sync_chunk_states(&chunk_ids[..4], &chunk_ids[4..8], now_ns) {
            first_err = Some(format!("sync_chunk_states iter {iter} failed: {e}"));
            break;
        }
        if let Err(e) = local_cache.sync_chunk_states(&[], &chunk_ids[..4], now_ns) {
            first_err = Some(format!("sync_chunk_states restore iter {iter} failed: {e}"));
            break;
        }
    }

    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();

    if let Some(err) = first_err {
        panic!("expected zero local.db busy/snapshot errors, got: {err}");
    }
}

/// Concurrent `Pin`/`Unpin`, `Packer::flush`, and `LeaseManager::verify_lease_uncached` must
/// never drift `local_chunks.is_pinned` from `meta.db`'s `chunks.pinned_refcount > 0`, never
/// drift `SpaceManager` counters from `local.db`, and never allow `Evictor` to evict a Pinned
/// Chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_pin_unpin_packer_flush_and_lease_verify_preserves_consistency() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().to_path_buf();
    let volume_id = VolumeId::new_v4();
    let keys = test_keys(&volume_id);
    let holder1 = Uuid::new_v4();
    let clock = Arc::new(SystemClock::new());
    let now_ns = clock.now_ns();

    init_meta_db(
        &data_dir.join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        now_ns,
        false,
    )
    .unwrap();
    init_local_db(&data_dir.join("local.db"), holder1, now_ns).unwrap();

    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let lease1 = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id: holder1,
        acquired_at_ns: now_ns,
    };
    let (l1_path, l1_enc) = lease1.encrypt(&keys).unwrap();
    remote.put(&l1_path, l1_enc).await.unwrap();

    let lease_manager = Arc::new(
        LeaseManager::open(
            &data_dir,
            remote.clone(),
            volume_id,
            keys.clone(),
            clock.clone(),
        )
        .unwrap()
        .with_verify_cache_ttl(Duration::ZERO),
    );
    // Also create a second, deliberately unattached LeaseManager to exercise the standalone
    // `IMMEDIATE` + retry fallback path concurrently against `LocalCache`.
    let standalone_lease_manager = Arc::new(
        LeaseManager::open(
            &data_dir,
            remote.clone(),
            volume_id,
            keys.clone(),
            clock.clone(),
        )
        .unwrap()
        .with_verify_cache_ttl(Duration::ZERO),
    );

    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &data_dir,
            keys.clone(),
            clock.clone(),
            0,
            remote.clone(),
            SpaceManagerConfig {
                cache_max_bytes: 16 * 1024 * 1024,
                host_free_floor_bytes: 0,
                host_free_bytes_override: None,
            },
        )
        .unwrap(),
    );
    vfs.hydrator()
        .unwrap()
        .set_runtime_handle(tokio::runtime::Handle::current());

    let packer = Arc::new(
        Packer::new(vfs.clone(), remote.clone(), PackerConfig::default())
            .with_lease_manager(lease_manager.clone()),
    );
    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        remote.clone(),
        lease_manager.clone(),
        ReplicatorConfig::default(),
    ));

    // Seed initial files and pack them so we have Clean chunks ready to pin/unpin.
    let mut inodes = Vec::new();
    for i in 0u8..8 {
        let ino = write_chunked_file(
            &vfs,
            ROOT_INODE,
            &format!("seed-{i}.bin"),
            i + 1,
            160 * 1024,
        );
        inodes.push(ino);
    }
    packer.flush().await.unwrap();

    // Keep the first 4 seed files permanently Pinned throughout the concurrent eviction storm,
    // while toggling Pin/Unpin on the remaining 4 seed files concurrently.
    let prop = vfs.pin_propagator();
    let pinned_inodes = &inodes[..4];
    let toggle_inodes = inodes[4..].to_vec();
    let mut permanently_pinned_chunks = Vec::new();
    for &ino in pinned_inodes {
        prop.pin_inode(ino, "").expect("initial pin_inode");
        for ext in vfs.meta_store().read_extents(ino).unwrap() {
            if let Some(cid) = ext.chunk_id {
                permanently_pinned_chunks.push(cid);
            }
        }
    }
    assert!(!permanently_pinned_chunks.is_empty());

    // Concurrently hammer Pin/Unpin, Packer::flush (with new files), Replicator::flush,
    // LeaseManager::verify_lease_uncached (attached + standalone), and Evictor::evict_to_target(0).
    let stop = Arc::new(AtomicBool::new(false));

    let lm_task = {
        let lm = lease_manager.clone();
        let standalone_lm = standalone_lease_manager.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut tick = 0usize;
            while !stop.load(Ordering::Relaxed) {
                if tick.is_multiple_of(2) {
                    lm.verify_lease_uncached()
                        .await
                        .expect("attached verify_lease_uncached");
                } else {
                    standalone_lm
                        .verify_lease_uncached()
                        .await
                        .expect("standalone verify_lease_uncached");
                }
                tick += 1;
            }
        })
    };

    let repl_task = {
        let replicator = replicator.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let _ = replicator.flush().await.expect("replicator flush");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };

    let pack_task = {
        let vfs = vfs.clone();
        let packer = packer.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            for round in 0u8..12 {
                let name = format!("pack-{round}.bin");
                let vfs_c = vfs.clone();
                let _ino = tokio::task::spawn_blocking(move || {
                    write_chunked_file(
                        &vfs_c,
                        ROOT_INODE,
                        &name,
                        round.wrapping_add(100),
                        128 * 1024,
                    )
                })
                .await
                .unwrap();
                packer.flush().await.expect("packer flush");
            }
            stop.store(true, Ordering::Relaxed);
        })
    };

    let pin_task = {
        let prop = vfs.pin_propagator();
        let inodes = toggle_inodes.clone();
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || {
            let mut round = 0usize;
            while !stop.load(Ordering::Relaxed) || round < 20 {
                for &ino in &inodes {
                    let _ = prop.pin_inode(ino, "").expect("pin_inode");
                }
                for &ino in &inodes {
                    let _ = prop.unpin_inode(ino).expect("unpin_inode");
                }
                round += 1;
                if round >= 60 {
                    break;
                }
            }
        })
    };

    let evict_task = {
        let evictor = vfs.evictor().unwrap();
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = evictor
                    .evict_to_target(0)
                    .expect("concurrent evict_to_target");
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };

    pack_task.await.unwrap();
    stop.store(true, Ordering::Relaxed);
    pin_task.await.unwrap();
    evict_task.await.unwrap();
    lm_task.await.unwrap();
    repl_task.await.unwrap();

    // Ensure toggle_inodes end unpinned while pinned_inodes remain pinned.
    let unpinned_inodes = &inodes[4..];
    packer.flush().await.expect("final packer flush");

    // Allow any detached `spawn_background_pin_hydrate` tasks launched during the
    // `pin_task` + `evict_task` storm to finish committing to `local.db` before snapshotting
    // `local_chunks` vs `SpaceManager` (wait until `local_chunk_byte_totals()` is stable).
    let mut prev_totals = vfs.local_cache().local_chunk_byte_totals().unwrap();
    let mut stable_reads = 0usize;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let cur_totals = vfs.local_cache().local_chunk_byte_totals().unwrap();
        if cur_totals == prev_totals {
            stable_reads += 1;
            if stable_reads >= 3 {
                break;
            }
        } else {
            prev_totals = cur_totals;
            stable_reads = 0;
        }
    }

    // 0. Every permanently pinned chunk must have survived the concurrent eviction storm.
    for cid in &permanently_pinned_chunks {
        assert!(
            vfs.local_cache().is_chunk_cached(cid),
            "permanently pinned chunk {} was evicted during concurrent evict_to_target(0)!",
            cid.to_hex()
        );
    }

    // 1. Verify zero post-commit hook errors and exact `meta.db` <-> `local.db` `is_pinned` and `state` parity.
    assert_eq!(
        vfs.local_cache_hook_errors(),
        0,
        "expected zero local.db post-commit hook errors"
    );
    let meta_states = vfs.meta_store().chunk_pack_states().unwrap();
    let local_conn = open_local_db(&data_dir.join("local.db")).unwrap();
    let mut stmt = local_conn
        .prepare("SELECT chunk_id, state, is_pinned FROM local_chunks")
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            let blob: Vec<u8> = r.get(0)?;
            let state: i64 = r.get(1)?;
            let is_pinned: i64 = r.get(2)?;
            Ok((blob, state, is_pinned != 0))
        })
        .unwrap();

    let mut checked = 0usize;
    let mut pinned_chunks = Vec::new();
    for row in rows {
        let (blob, state, local_pinned) = row.unwrap();
        let cid = ChunkId::from_bytes(blob.try_into().unwrap());
        let meta_state = meta_states
            .get(&cid)
            .expect("cached chunk must exist in meta.db");
        assert_eq!(
            local_pinned,
            meta_state.is_pinned,
            "local_chunks.is_pinned drifted from meta.db for chunk {}",
            cid.to_hex()
        );
        assert_eq!(
            state == 0,
            meta_state.is_packed,
            "local_chunks.state drifted from meta.db for chunk {}",
            cid.to_hex()
        );
        if local_pinned {
            pinned_chunks.push(cid);
        }
        checked += 1;
    }
    assert!(checked > 0, "expected cached chunks in local.db");
    assert!(!pinned_chunks.is_empty(), "expected pinned chunks");

    // 2. Verify SpaceManager counters match `local_chunks` in `local.db` EXACTLY.
    let (db_clean_unpinned, db_clean_pinned, db_dirty) =
        vfs.local_cache().local_chunk_byte_totals().unwrap();
    let sm = vfs.space_manager().unwrap();
    assert_eq!(
        sm.clean_unpinned_bytes(),
        db_clean_unpinned,
        "SpaceManager clean_unpinned_bytes drifted from local.db"
    );
    assert_eq!(
        sm.clean_pinned_bytes(),
        db_clean_pinned,
        "SpaceManager clean_pinned_bytes drifted from local.db"
    );
    assert_eq!(
        sm.dirty_bytes(),
        db_dirty,
        "SpaceManager dirty_bytes drifted from local.db"
    );

    // 3. Verify final `Evictor::evict_to_target(0)` evicts any remaining unpinned Clean Chunks
    //    while evicting ZERO Pinned Chunks, and keeps `SpaceManager` counters exact.
    let evictor = vfs.evictor().unwrap();
    let _ = evictor.evict_to_target(0).expect("evict_to_target(0)");
    for &ino in unpinned_inodes {
        for ext in vfs.meta_store().read_extents(ino).unwrap() {
            if let Some(cid) = ext.chunk_id
                && !pinned_chunks.contains(&cid)
            {
                assert!(
                    !vfs.local_cache().is_chunk_cached(&cid),
                    "unpinned chunk {} should have been evicted by evict_to_target(0)",
                    cid.to_hex()
                );
            }
        }
    }
    for cid in &pinned_chunks {
        assert!(
            vfs.local_cache().is_chunk_cached(cid),
            "pinned chunk {} must remain cached on disk after evict_to_target(0)",
            cid.to_hex()
        );
        assert_eq!(
            evictor.evict_chunk(*cid).unwrap(),
            None,
            "Evictor must not evict pinned chunk {}",
            cid.to_hex()
        );
    }

    let (post_unpinned, post_pinned, post_dirty) =
        vfs.local_cache().local_chunk_byte_totals().unwrap();
    assert_eq!(sm.clean_unpinned_bytes(), post_unpinned);
    assert_eq!(sm.clean_pinned_bytes(), post_pinned);
    assert_eq!(sm.dirty_bytes(), post_dirty);
    assert_eq!(post_unpinned, 0);
}

/// When a `MetaStore` post-commit hook fails permanently and marks `LocalCache` desynced,
/// `Evictor` must stay strictly fail-closed across ALL eviction entrypoints (`evict_chunk`,
/// `evict_inode`, `evict_to_target`, `run_async_pass`) until remount runs mount-time
/// `reconcile_with_meta` and restores normal eviction + exact `SpaceManager` totals.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desynced_local_cache_blocks_eviction_and_reconciles_on_remount() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().to_path_buf();
    let volume_id = VolumeId::new_v4();
    let keys = test_keys(&volume_id);
    let holder1 = Uuid::new_v4();
    let clock = Arc::new(SystemClock::new());
    let now_ns = clock.now_ns();

    init_meta_db(
        &data_dir.join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        now_ns,
        false,
    )
    .unwrap();
    init_local_db(&data_dir.join("local.db"), holder1, now_ns).unwrap();

    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    // Sized so two 160 KiB files (~320 KiB) fit (< 98%) while crossing the 90% async eviction
    // watermark (~306 KiB), ensuring `run_async_pass()` would evict unless blocked by desync.
    let space_cfg = SpaceManagerConfig {
        cache_max_bytes: 340 * 1024,
        host_free_floor_bytes: 0,
        host_free_bytes_override: None,
    };
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &data_dir,
            keys.clone(),
            clock.clone(),
            0,
            remote.clone(),
            space_cfg.clone(),
        )
        .unwrap(),
    );
    vfs.hydrator()
        .unwrap()
        .set_runtime_handle(tokio::runtime::Handle::current());

    let packer = Packer::new(vfs.clone(), remote.clone(), PackerConfig::default());
    let pinned_ino = write_chunked_file(&vfs, ROOT_INODE, "pinned.bin", 11, 160 * 1024);
    let unpinned_ino = write_chunked_file(&vfs, ROOT_INODE, "unpinned.bin", 22, 160 * 1024);
    packer.flush().await.unwrap();

    // Pin `pinned.bin` in meta.db (and local.db).
    vfs.pin_propagator()
        .pin_inode(pinned_ino, "/pinned.bin")
        .unwrap();
    let pinned_cids: Vec<ChunkId> = vfs
        .meta_store()
        .read_extents(pinned_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(!pinned_cids.is_empty());

    // Simulate a permanent post-commit hook failure: `local_chunks.is_pinned` is stale (0)
    // while `meta.db` has `pinned_refcount = 1`, and `LocalCache` is marked desynced.
    {
        let conn = open_local_db(&data_dir.join("local.db")).unwrap();
        conn.execute("UPDATE local_chunks SET is_pinned = 0", [])
            .unwrap();
    }
    vfs.local_cache().mark_desynced();
    assert!(vfs.local_cache().is_desynced());

    let evictor = vfs.evictor().unwrap();
    assert!(
        vfs.space_manager().unwrap().needs_async_eviction(),
        "test setup must cross 90% async eviction watermark"
    );
    // 1. ALL Evictor entrypoints MUST stay fail-closed while desynced.
    for &cid in &pinned_cids {
        assert_eq!(evictor.evict_chunk(cid).unwrap(), None);
        assert!(vfs.local_cache().is_chunk_cached(&cid));
    }
    assert_eq!(evictor.evict_inode(pinned_ino).unwrap().chunks_evicted, 0);
    assert_eq!(evictor.evict_to_target(0).unwrap().chunks_evicted, 0);
    assert_eq!(evictor.run_async_pass().unwrap().chunks_evicted, 0);
    assert!(vfs.local_cache().is_desynced());
    for &cid in &pinned_cids {
        assert!(vfs.local_cache().is_chunk_cached(&cid));
    }

    // 2. Remount runs mount-time `reconcile_with_meta`, repairing `local_chunks.is_pinned`
    //    and `SpaceManager` totals from authoritative `meta.db` state, and restores eviction.
    drop(evictor);
    drop(packer);
    drop(vfs);

    let vfs2 = Arc::new(
        LocalVfs::open_with_runtime(&data_dir, keys, clock, 0, remote, space_cfg).unwrap(),
    );
    assert!(!vfs2.local_cache().is_desynced());

    let evictor2 = vfs2.evictor().unwrap();
    let summary = evictor2.evict_to_target(0).unwrap();
    assert!(summary.chunks_evicted > 0);
    for &cid in &pinned_cids {
        assert!(
            vfs2.local_cache().is_chunk_cached(&cid),
            "pinned chunk {} must survive remount reconcile + eviction",
            cid.to_hex()
        );
    }
    for ext in vfs2.meta_store().read_extents(unpinned_ino).unwrap() {
        if let Some(cid) = ext.chunk_id {
            assert!(!vfs2.local_cache().is_chunk_cached(&cid));
        }
    }

    let (db_unpinned, db_pinned, db_dirty) = vfs2.local_cache().local_chunk_byte_totals().unwrap();
    let sm2 = vfs2.space_manager().unwrap();
    assert_eq!(sm2.clean_unpinned_bytes(), db_unpinned);
    assert_eq!(sm2.clean_pinned_bytes(), db_pinned);
    assert_eq!(sm2.dirty_bytes(), db_dirty);
    assert_eq!(db_unpinned, 0);
    assert!(db_pinned > 0);
}

fn setup_local_cache() -> (TempDir, Arc<LocalCache>, Arc<SpaceManager>, i64) {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().to_path_buf();
    let clock = Arc::new(SystemClock::new());
    let now_ns = clock.now_ns();
    init_local_db(&data_dir.join("local.db"), Uuid::new_v4(), now_ns).unwrap();
    let local_cache = Arc::new(LocalCache::open(&data_dir, now_ns).unwrap());
    let sm = Arc::new(
        SpaceManager::from_local_cache(
            &local_cache,
            clock,
            SpaceManagerConfig {
                cache_max_bytes: 64 * 1024 * 1024,
                host_free_floor_bytes: 0,
                host_free_bytes_override: None,
            },
        )
        .unwrap(),
    );
    local_cache.attach_space_manager(sm.clone());
    (dir, local_cache, sm, now_ns)
}

fn count_tmp_entries(data_dir: &Path) -> usize {
    fs::read_dir(data_dir.join("tmp"))
        .unwrap()
        .flatten()
        .count()
}

fn collect_on_disk_chunk_ids(data_dir: &Path) -> HashSet<ChunkId> {
    let mut out = HashSet::new();
    let chunks_dir = data_dir.join("chunks");
    if let Ok(buckets) = fs::read_dir(&chunks_dir) {
        for bucket in buckets.flatten() {
            let bp = bucket.path();
            if !bp.is_dir() {
                continue;
            }
            if let Ok(files) = fs::read_dir(&bp) {
                for entry in files.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let bytes = hex::decode(&name).expect("valid chunk hex filename");
                    let arr: [u8; 32] = bytes.try_into().expect("32-byte chunk id");
                    out.insert(ChunkId::from_bytes(arr));
                }
            }
        }
    }
    out
}

fn collect_db_chunk_ids(data_dir: &Path) -> HashSet<ChunkId> {
    let conn = open_local_db(&data_dir.join("local.db")).unwrap();
    let mut stmt = conn.prepare("SELECT chunk_id FROM local_chunks").unwrap();
    let mut rows = stmt.query([]).unwrap();
    let mut out = HashSet::new();
    while let Some(r) = rows.next().unwrap() {
        let raw_id: Vec<u8> = r.get(0).unwrap();
        let arr: [u8; 32] = raw_id.try_into().unwrap();
        out.insert(ChunkId::from_bytes(arr));
    }
    out
}

#[test]
fn concurrent_hydration_pin_sync_and_eviction_preserves_disk_db_and_space_invariants() {
    let (dir, local_cache, sm, now_ns) = setup_local_cache();
    let stop = Arc::new(AtomicBool::new(false));

    let all_chunks: Vec<(ChunkId, Arc<[u8]>)> = (0u8..48)
        .map(|i| {
            let cid = ChunkId::from_bytes([i.wrapping_add(1); 32]);
            let data: Arc<[u8]> = Arc::from(vec![i; 4096]);
            (cid, data)
        })
        .collect();

    // Thread 1: continuously bump `pin_sync_gen` via `sync_chunk_pin_states`.
    let pin_thread = {
        let lc = local_cache.clone();
        let stop = stop.clone();
        let cids: Vec<ChunkId> = all_chunks.iter().map(|(c, _)| *c).collect();
        std::thread::spawn(move || {
            let mut tick = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let slice = &cids[(tick % 6) * 8..((tick % 6) + 1) * 8];
                if tick.is_multiple_of(2) {
                    lc.sync_chunk_pin_states(slice, &[]).unwrap();
                } else {
                    lc.sync_chunk_pin_states(&[], slice).unwrap();
                }
                tick += 1;
            }
        })
    };

    // Thread 2: continuously evict Clean, unpinned Chunks.
    let evict_thread = {
        let lc = local_cache.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let candidates = lc.list_eviction_candidates(16).unwrap();
                for (cid, _) in candidates {
                    let _ = lc.evict_clean_chunk(&cid).unwrap();
                }
                std::thread::yield_now();
            }
        })
    };

    // Thread 3: hammer single `write_clean_chunk_if_pin_gen_matches` with racing gens.
    let single_writer = {
        let lc = local_cache.clone();
        let chunks = all_chunks[..24].to_vec();
        std::thread::spawn(move || {
            for round in 0..120usize {
                let (cid, data) = &chunks[round % chunks.len()];
                let observed_gen = lc.pin_sync_gen().unwrap();
                let target_gen = if round.is_multiple_of(3) {
                    // Deliberately pass a stale gen on every 3rd call to exercise aborts.
                    observed_gen.saturating_sub(1)
                } else {
                    observed_gen
                };
                let _ = lc
                    .write_clean_chunk_if_pin_gen_matches(
                        *cid,
                        data,
                        round.is_multiple_of(4),
                        target_gen,
                        now_ns + round as i64,
                    )
                    .unwrap();
            }
        })
    };

    // Thread 4: hammer batched `write_clean_chunks_batch_if_pin_gen_matches` (both small & parallel).
    let batch_writer = {
        let lc = local_cache.clone();
        let chunks = all_chunks[24..].to_vec();
        std::thread::spawn(move || {
            for round in 0..80usize {
                let batch_len = if round.is_multiple_of(2) { 10 } else { 4 };
                let start = (round * 3) % (chunks.len() - batch_len);
                let batch: Vec<(ChunkId, Arc<[u8]>, bool)> = chunks[start..start + batch_len]
                    .iter()
                    .enumerate()
                    .map(|(idx, (cid, data))| (*cid, data.clone(), (round + idx).is_multiple_of(3)))
                    .collect();
                let observed_gen = lc.pin_sync_gen().unwrap();
                let target_gen = if round.is_multiple_of(3) {
                    observed_gen.saturating_sub(1)
                } else {
                    observed_gen
                };
                let _ = lc
                    .write_clean_chunks_batch_if_pin_gen_matches(
                        &batch,
                        Some(target_gen),
                        now_ns + round as i64,
                    )
                    .unwrap();
            }
        })
    };

    single_writer.join().unwrap();
    batch_writer.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    pin_thread.join().unwrap();
    evict_thread.join().unwrap();

    // Verify invariants once all concurrent writers/evictors have stopped:
    // 1. Every finalized Chunk file on disk has a matching `local_chunks` row (and vice versa).
    let on_disk = collect_on_disk_chunk_ids(dir.path());
    let in_db = collect_db_chunk_ids(dir.path());
    assert_eq!(
        on_disk, in_db,
        "on-disk Chunk files and local_chunks rows must match exactly (no untracked orphans)"
    );

    // 2. No leaked temp files in tmp/.
    assert_eq!(count_tmp_entries(dir.path()), 0, "tmp/ must be empty");

    // 3. SpaceManager counters match local.db totals exactly.
    let (clean_unpinned, clean_pinned, dirty) = local_cache.local_chunk_byte_totals().unwrap();
    assert_eq!(sm.clean_unpinned_bytes(), clean_unpinned);
    assert_eq!(sm.clean_pinned_bytes(), clean_pinned);
    assert_eq!(sm.dirty_bytes(), dirty);
}

/// Concurrent `local_state` (`PRAGMA synchronous = FULL` on `local_state_db`) and `local_chunks`
/// (`PRAGMA synchronous = NORMAL` on `local_db`) writes must produce zero `SQLITE_BUSY` errors
/// and durably persist all `local_state` mutations across close + reopen.
#[test]
fn concurrent_local_state_full_and_local_chunks_normal_zero_busy_and_durable() {
    use bottomless_core::local_cache::ChunkSyncMode;

    let (dir, local_cache, sm, now_ns) = setup_local_cache();
    let stop = Arc::new(AtomicBool::new(false));

    let chunk_pool: Vec<(ChunkId, Vec<u8>)> = (0u8..64)
        .map(|i| {
            let cid = ChunkId::from_bytes([i.wrapping_add(0x40); 32]);
            (cid, vec![i; 4096])
        })
        .collect();

    // Thread 1: hammer `local_state` (`synchronous = FULL`) replication + lease durability writes.
    let state_writer = {
        let lc = local_cache.clone();
        std::thread::spawn(move || {
            for seq in 1u64..=120 {
                lc.set_needs_full_snapshot(seq % 2 == 1)
                    .expect("set_needs_full_snapshot");
                lc.advance_bwal_progress(seq, (seq * 3) as u32, 0x1111, 0x2222)
                    .expect("advance_bwal_progress");
                lc.set_lease_verified_at(now_ns + seq as i64)
                    .expect("set_lease_verified_at");
                if seq % 20 == 0 {
                    lc.reset_wal_progress_keep_needs_snapshot(now_ns + seq as i64)
                        .expect("reset_wal_progress_keep_needs_snapshot");
                    lc.complete_snapshot(seq / 20).expect("complete_snapshot");
                }
            }
            // Final deterministic durable state to verify across reopen.
            lc.reset_wal_progress_keep_needs_snapshot(now_ns + 999_000)
                .expect("final reset_wal_progress");
            lc.advance_bwal_progress(77, 42, 0xAAAA, 0xBBBB)
                .expect("final advance_bwal_progress");
            lc.set_lease_fenced().expect("final set_lease_fenced");
        })
    };

    // Thread 2: hammer `local_chunks` (`synchronous = NORMAL`) dirty/clean writes & active_write_files.
    let chunks_writer = {
        let lc = local_cache.clone();
        let stop = stop.clone();
        let pool = chunk_pool.clone();
        std::thread::spawn(move || {
            let mut round = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let idx = round % 32;
                let (cid, data) = &pool[idx];
                lc.write_dirty_chunks_batch(
                    &[(*cid, data.as_slice())],
                    ChunkSyncMode::Barrier,
                    now_ns + round as i64,
                )
                .expect("write_dirty_chunks_batch");
                lc.sync_chunk_states(&[], &[*cid], now_ns + round as i64)
                    .expect("sync_chunk_states");
                lc.upsert_active_write_file(
                    InodeId(100 + (idx as u64)),
                    &LocalCache::work_rel_path(InodeId(100 + (idx as u64))),
                    now_ns + round as i64,
                    None,
                )
                .expect("upsert_active_write_file");
                lc.remove_active_write_file(InodeId(100 + (idx as u64)))
                    .expect("remove_active_write_file");
                round += 1;
            }
        })
    };

    // Thread 3: hammer batched eviction + pin sync + `local_state` reads concurrently.
    let evict_and_read = {
        let lc = local_cache.clone();
        let stop = stop.clone();
        let pool = chunk_pool.clone();
        std::thread::spawn(move || {
            let mut round = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let _ = lc.replication_state().expect("replication_state");
                let _ = lc.is_lease_fenced().expect("is_lease_fenced");
                let cands = lc
                    .list_eviction_candidates_after(None, 64)
                    .expect("list_evict");
                let ids: Vec<ChunkId> = cands.into_iter().map(|c| c.chunk_id).collect();
                if !ids.is_empty() {
                    let _ = lc
                        .evict_clean_chunks_batch(&ids, None, || false)
                        .expect("evict_clean_chunks_batch");
                }
                let (cid, data) = &pool[32 + (round % 32)];
                let _ = lc
                    .write_clean_chunk(*cid, data, false, now_ns + round as i64)
                    .expect("write_clean_chunk");
                round += 1;
            }
        })
    };

    state_writer.join().expect("state_writer panicked");
    stop.store(true, Ordering::Relaxed);
    chunks_writer.join().expect("chunks_writer panicked");
    evict_and_read.join().expect("evict_and_read panicked");

    // Verify SpaceManager parity before closing.
    let (db_unpinned, db_pinned, db_dirty) = local_cache.local_chunk_byte_totals().unwrap();
    assert_eq!(sm.clean_unpinned_bytes(), db_unpinned);
    assert_eq!(sm.clean_pinned_bytes(), db_pinned);
    assert_eq!(sm.dirty_bytes(), db_dirty);

    // Drop and reopen `LocalCache` to verify clean shutdown (no leaked locks) and durable
    // `local_state` persistence across reopen.
    drop(sm);
    drop(local_cache);

    let reopened = LocalCache::open(dir.path(), now_ns + 1_000_000).unwrap();
    let repl = reopened.replication_state().unwrap();
    assert!(repl.needs_full_snapshot);
    assert_eq!(repl.active_snap_gen, 6);
    assert_eq!(repl.last_shipped_bwal_seq, 77);
    assert_eq!(repl.last_shipped_frame, 42);
    assert_eq!(repl.last_shipped_wal_salt1, 0xAAAA);
    assert_eq!(repl.last_shipped_wal_salt2, 0xBBBB);
    assert_eq!(repl.last_checkpoint_ts_ns, now_ns + 999_000);
    assert!(reopened.is_lease_fenced().unwrap());
}

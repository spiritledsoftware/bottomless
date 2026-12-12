//! Concurrency tests verifying that `local.db` transactions use `IMMEDIATE` locking,
//! `LeaseManager` persistence never causes `SQLITE_BUSY_SNAPSHOT` against `LocalCache`,
//! and `meta.db` / `local.db` / `SpaceManager` / `Evictor` stay strictly consistent under
//! concurrent `Pin`, `Unpin`, `Packer::flush`, and `LeaseManager` writes.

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
use bottomless_core::space_manager::SpaceManagerConfig;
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

    // Concurrently hammer Pin/Unpin, Packer::flush (with new files), and LeaseManager::verify_lease_uncached.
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
        let inodes = inodes.clone();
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

    pack_task.await.unwrap();
    stop.store(true, Ordering::Relaxed);
    pin_task.await.unwrap();
    lm_task.await.unwrap();
    repl_task.await.unwrap();

    // Pin half the seed files at the end and leave the other half unpinned.
    let prop = vfs.pin_propagator();
    let pinned_inodes = &inodes[..4];
    let unpinned_inodes = &inodes[4..];
    for &ino in pinned_inodes {
        prop.pin_inode(ino, "").expect("final pin_inode");
    }
    packer.flush().await.expect("final packer flush");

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

    // 3. Verify `Evictor::evict_to_target(0)` evicts unpinned Clean Chunks while evicting
    //    ZERO Pinned Chunks, and keeps `SpaceManager` counters exact.
    let evictor = vfs.evictor().unwrap();
    let evict_summary = evictor.evict_to_target(0).expect("evict_to_target(0)");
    assert!(
        evict_summary.chunks_evicted > 0,
        "expected unpinned Clean Chunks to be evicted"
    );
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
/// `Evictor` must refuse manual eviction of Pinned Chunks until `reconcile_with_meta`
/// repairs `local_chunks` and `SpaceManager` counters from authoritative `meta.db` state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desynced_local_cache_blocks_eviction_and_reconciles_from_meta() {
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
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &data_dir,
            keys,
            clock,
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

    let packer = Packer::new(vfs.clone(), remote, PackerConfig::default());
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
    // 1. Direct manual eviction MUST refuse while desynced, protecting the Pinned Chunk!
    for &cid in &pinned_cids {
        assert_eq!(evictor.evict_chunk(cid).unwrap(), None);
        assert!(vfs.local_cache().is_chunk_cached(&cid));
    }
    assert_eq!(evictor.evict_inode(pinned_ino).unwrap().chunks_evicted, 0);

    // 2. `evict_to_target(0)` reconciles `local_chunks` + `SpaceManager` from `meta.db`,
    //    clears `desynced`, evicts ONLY `unpinned.bin`, and keeps all Pinned Chunks intact.
    let summary = evictor.evict_to_target(0).unwrap();
    assert!(!vfs.local_cache().is_desynced());
    assert!(summary.chunks_evicted > 0);
    for &cid in &pinned_cids {
        assert!(
            vfs.local_cache().is_chunk_cached(&cid),
            "pinned chunk {} must survive desync recovery + eviction",
            cid.to_hex()
        );
    }
    for ext in vfs.meta_store().read_extents(unpinned_ino).unwrap() {
        if let Some(cid) = ext.chunk_id {
            assert!(!vfs.local_cache().is_chunk_cached(&cid));
        }
    }

    let (db_unpinned, db_pinned, db_dirty) = vfs.local_cache().local_chunk_byte_totals().unwrap();
    let sm = vfs.space_manager().unwrap();
    assert_eq!(sm.clean_unpinned_bytes(), db_unpinned);
    assert_eq!(sm.clean_pinned_bytes(), db_pinned);
    assert_eq!(sm.dirty_bytes(), db_dirty);
    assert_eq!(db_unpinned, 0);
    assert!(db_pinned > 0);
}

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bottomless_core::bpack::{PackId, encode_pack, pack_remote_path};
use bottomless_core::circuit_breaker::CircuitBreaker;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::{VolumeId, VolumeKeys};
use bottomless_core::db::{open_local_db, open_meta_db};
use bottomless_core::gc::{
    DEFAULT_GC_GRACE_NS, DEFAULT_GC_MIN_PACK_AGE_NS, GcConfig, GcError, GcStepPoint, PackGc,
};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::ipc::{IpcClient, IpcRequest, IpcServer, VolumeIpcHandler};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore};
use bottomless_core::lease::{LEASE_REMOTE_PREFIX, LeaseManager, acquire_next_epoch};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::manifest::{MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::meta_store::{
    PACK_STATE_ACTIVE, PACK_STATE_COMPACTING, PACK_STATE_DRAINING_GRACE,
};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError, RemoteStore,
};
use bottomless_core::replicator::{
    Replicator, ReplicatorConfig, SnapshotManifest, snapshot_manifest_path, snapshots_prefix,
};
use bottomless_core::restore::{RestoreOptions, restore_volume};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::verify::verify_volume;
use bottomless_core::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};
use tempfile::tempdir;
use uuid::Uuid;

struct TestEnv {
    _tmp: tempfile::TempDir,
    data_dir: std::path::PathBuf,
    volume_id: VolumeId,
    recovery_key: String,
    keys: VolumeKeys,
    clock: Arc<ManualClock>,
    remote: Arc<FaultInjectingRemoteStore>,
}

async fn setup_env(name: &str) -> TestEnv {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let remote = Arc::new(FaultInjectingRemoteStore::new(inner));
    let keystore = InMemoryKeyStore::new();

    let init_res = init_volume(
        InitOptions {
            name: name.to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(config_dir),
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
    .unwrap();

    let master_key = keystore.load_master_key(&init_res.volume_id).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init_res.volume_id);

    TestEnv {
        _tmp: tmp,
        data_dir,
        volume_id: init_res.volume_id,
        recovery_key: init_res.recovery_key,
        keys,
        clock,
        remote,
    }
}

type TestServices = (
    Arc<LocalVfs>,
    Arc<LeaseManager>,
    Arc<Packer>,
    Arc<Replicator>,
    Arc<PackGc>,
);

fn open_services(env: &TestEnv) -> TestServices {
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &env.data_dir,
            env.keys.clone(),
            env.clock.clone(),
            0,
            env.remote.clone(),
            SpaceManagerConfig::for_data_dir(&env.data_dir),
        )
        .unwrap(),
    );
    let lease_manager = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            env.remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap()
        .with_settle_window(Duration::ZERO),
    );
    let packer = Arc::new(
        Packer::new(
            vfs.clone(),
            env.remote.clone(),
            PackerConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_lease_manager(lease_manager.clone()),
    );
    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        env.remote.clone(),
        lease_manager.clone(),
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));
    let pack_gc = Arc::new(PackGc::new(
        vfs.clone(),
        env.remote.clone(),
        lease_manager.clone(),
        replicator.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));
    (vfs, lease_manager, packer, replicator, pack_gc)
}

fn write_chunked_file(vfs: &LocalVfs, name: &str, fill: u8, len: usize) -> Vec<u8> {
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let rw = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);
    let (_attr, handle) = vfs
        .create(ROOT_INODE, name.as_bytes(), 0o644, rw, owner)
        .unwrap();
    let mut data = vec![0u8; len];
    for (i, b) in data.iter_mut().enumerate() {
        *b = fill.wrapping_add((i.wrapping_mul(31) ^ (i >> 7)) as u8);
    }
    vfs.write(handle.fh, 0, &data).unwrap();
    vfs.release(handle.fh).unwrap();
    data
}

#[tokio::test]
async fn candidate_selection_empty_sparse_and_small_packs() {
    let env = setup_env("gc-candidates").await;
    // Set pack_target = 1 MiB so small-pack threshold (25%) is 256 KiB.
    env.remote.set_profile(Some(BackendProfile {
        pack_target_bytes: 1024 * 1024,
        ..BackendProfile::LOCAL_OR_MEMORY
    }));

    let (vfs, _lm, packer, _rep, pack_gc) = open_services(&env);

    // 1. Pack 1: single file -> later unlinked so `live_chunks == 0` (immediately eligible, < 24h).
    write_chunked_file(&vfs, "empty_me.bin", 1, 64 * 1024);
    packer.flush().await.unwrap();
    vfs.unlink(ROOT_INODE, b"empty_me.bin").unwrap();

    let r1 = pack_gc.run(false).await.unwrap();
    assert_eq!(r1.packs_empty_drained, 1);
    assert_eq!(r1.packs_compacted, 0);
    assert_eq!(r1.new_packs_created, 0);

    // 2. Pack 2: 3 files (64 KiB each = 192 KiB total); unlink 2 -> 64/192 = 33% (< 50% live).
    write_chunked_file(&vfs, "sparse_keep.bin", 2, 64 * 1024);
    write_chunked_file(&vfs, "sparse_drop1.bin", 3, 64 * 1024);
    write_chunked_file(&vfs, "sparse_drop2.bin", 4, 64 * 1024);
    packer.flush().await.unwrap();
    vfs.unlink(ROOT_INODE, b"sparse_drop1.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"sparse_drop2.bin").unwrap();

    // Still < 24h old: MUST NOT be selected.
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS - 1_000);
    let r2 = pack_gc.run(false).await.unwrap();
    assert_eq!(r2.packs_compacted, 0);

    // Advance past 24h: sparse Pack IS selected and repacked into P_new.
    env.clock.advance_ns(2_000);
    let r3 = pack_gc.run(false).await.unwrap();
    assert_eq!(r3.packs_compacted, 1);
    assert_eq!(r3.new_packs_created, 1);
    assert_eq!(r3.chunks_migrated, 1);

    // 3. Small Packs (< 25% of 1 MiB = 256 KiB): 3 small Packs aged >= 24h MUST NOT coalesce.
    // Note: P_new from step 2 is also 64 KiB (< 256 KiB), so make its payload >= 256 KiB?
    // Actually P_new is 64 KiB (1 small pack), so adding 2 more gives 3 small packs (< 4).
    for i in 0..2 {
        write_chunked_file(&vfs, &format!("small_{i}.bin"), 10 + i as u8, 32 * 1024);
        packer.flush().await.unwrap();
    }
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 1_000);
    let r4 = pack_gc.run(false).await.unwrap();
    assert_eq!(
        r4.packs_compacted, 0,
        "3 small packs (< 4) must not coalesce"
    );

    // Add a 4th small Pack and age it >= 24h -> all 4 coalesce into 1 P_new!
    write_chunked_file(&vfs, "small_3.bin", 13, 32 * 1024);
    packer.flush().await.unwrap();
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 1_000);
    let r5 = pack_gc.run(false).await.unwrap();
    assert_eq!(r5.packs_compacted, 4);
    assert_eq!(r5.new_packs_created, 1);
    assert_eq!(r5.chunks_migrated, 4);
}

#[tokio::test]
async fn repack_zero_local_cache_lru_pollution() {
    let env = setup_env("gc-zero-lru").await;
    let (vfs, _lm, packer, _rep, pack_gc) = open_services(&env);

    // Create 4 files in one Pack: keep A (evicted) and B (cached), unlink C and D (< 50% live).
    let data_a = write_chunked_file(&vfs, "evicted_a.bin", 21, 64 * 1024);
    let data_b = write_chunked_file(&vfs, "cached_b.bin", 22, 64 * 1024);
    write_chunked_file(&vfs, "drop_c.bin", 23, 128 * 1024);
    write_chunked_file(&vfs, "drop_d.bin", 24, 128 * 1024);
    packer.flush().await.unwrap();

    vfs.unlink(ROOT_INODE, b"drop_c.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"drop_d.bin").unwrap();

    let attr_a = vfs.lookup(ROOT_INODE, b"evicted_a.bin").unwrap();
    let attr_b = vfs.lookup(ROOT_INODE, b"cached_b.bin").unwrap();
    let cid_a = vfs.meta_store().read_extents(attr_a.inode).unwrap()[0]
        .chunk_id
        .unwrap();
    let cid_b = vfs.meta_store().read_extents(attr_b.inode).unwrap()[0]
        .chunk_id
        .unwrap();

    // Evict chunk A from Local Cache so Step 2 must download it from remote P_old.
    let evicted = vfs.local_cache().evict_clean_chunk(&cid_a).unwrap();
    assert!(evicted.is_some());
    assert!(!vfs.local_cache().is_chunk_cached(&cid_a));

    // Flush access times and record chunk B's exact `last_access_ns` in `local.db`.
    vfs.local_cache()
        .flush_access_times(env.clock.now_ns())
        .unwrap();
    let local_conn = open_local_db(&env.data_dir.join("local.db")).unwrap();
    let before_access_b: i64 = local_conn
        .query_row(
            "SELECT last_access_ns FROM local_chunks WHERE chunk_id = ?1",
            [cid_b.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();

    // Advance clock > 24h and run GC compaction.
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 10_000);
    let report = pack_gc.run(false).await.unwrap();
    assert_eq!(report.packs_compacted, 1);
    assert_eq!(report.new_packs_created, 1);
    assert_eq!(report.chunks_migrated, 2);

    // Flush any pending access times and assert:
    // 1. Evicted chunk A was NOT inserted into Local Cache or `local_chunks`.
    // 2. Cached chunk B's `last_access_ns` was NOT bumped.
    vfs.local_cache()
        .flush_access_times(env.clock.now_ns())
        .unwrap();
    assert!(
        !vfs.local_cache().is_chunk_cached(&cid_a),
        "GC repack must never insert evicted chunks into Local Cache"
    );
    assert!(
        !vfs.local_cache().chunk_path(&cid_a).exists(),
        "GC repack must never write evicted chunk files to Local Cache disk"
    );
    let after_access_b: i64 = local_conn
        .query_row(
            "SELECT last_access_ns FROM local_chunks WHERE chunk_id = ?1",
            [cid_b.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        before_access_b, after_access_b,
        "GC repack must never bump cached chunk LRU last_access_ns"
    );

    // Verify both A (cold hydrate from P_new) and B read back exact bytes.
    let ro = OpenFlags::READ;
    let fh_a = vfs.open(attr_a.inode, ro).unwrap().fh;
    let read_a = vfs.read_async(fh_a, 0, data_a.len() as u32).await.unwrap();
    vfs.release(fh_a).unwrap();
    assert_eq!(read_a, data_a);

    let fh_b = vfs.open(attr_b.inode, ro).unwrap().fh;
    let read_b = vfs.read_async(fh_b, 0, data_b.len() as u32).await.unwrap();
    vfs.release(fh_b).unwrap();
    assert_eq!(read_b, data_b);
}

#[tokio::test]
async fn crash_injection_every_gc_transition() {
    let env = setup_env("gc-crash-matrix").await;
    let (vfs, lm, packer, rep, _) = open_services(&env);

    // Create a sparse Pack (< 50% live) and age it >= 24h.
    let kept = write_chunked_file(&vfs, "keep.bin", 31, 64 * 1024);
    write_chunked_file(&vfs, "drop1.bin", 32, 128 * 1024);
    write_chunked_file(&vfs, "drop2.bin", 33, 128 * 1024);
    packer.flush().await.unwrap();
    rep.flush().await.unwrap();
    vfs.unlink(ROOT_INODE, b"drop1.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"drop2.bin").unwrap();

    let p_old = vfs.meta_store().list_packs().unwrap()[0];
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 1_000);

    // 1. Crash at BeforeCutover: P_old must roll back to Active (state = 0).
    let fail_before_cutover = Arc::new(
        PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_step_hook(Arc::new(|pt| {
            if pt == GcStepPoint::BeforeCutover {
                Err(GcError::InjectedFault(pt))
            } else {
                Ok(())
            }
        })),
    );
    let err = fail_before_cutover.run(false).await.unwrap_err();
    assert!(matches!(
        err,
        GcError::InjectedFault(GcStepPoint::BeforeCutover)
    ));
    let packs = vfs.meta_store().list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].pack_id, p_old.pack_id);
    assert_eq!(packs[0].state, PACK_STATE_ACTIVE);

    // 2. Crash at AfterCutoverBeforeWalFlush (3->4): P_old is DrainingGrace with grace_until_ns = NULL.
    let fail_3_to_4 = Arc::new(
        PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_step_hook(Arc::new(|pt| {
            if pt == GcStepPoint::AfterCutoverBeforeWalFlush {
                Err(GcError::InjectedFault(pt))
            } else {
                Ok(())
            }
        })),
    );
    let err = fail_3_to_4.run(false).await.unwrap_err();
    assert!(matches!(
        err,
        GcError::InjectedFault(GcStepPoint::AfterCutoverBeforeWalFlush)
    ));
    let draining = vfs
        .meta_store()
        .list_packs_by_state(PACK_STATE_DRAINING_GRACE)
        .unwrap();
    assert_eq!(draining.len(), 1);
    assert_eq!(draining[0].pack_id, p_old.pack_id);
    assert!(draining[0].cutover_commit_ns.is_some());
    assert!(draining[0].grace_until_ns.is_none());

    // 3. Resume and crash at AfterWalFlushBeforeGraceStamp (4->5): WAL flushed, grace still NULL.
    let fail_4_to_5 = Arc::new(
        PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_step_hook(Arc::new(|pt| {
            if pt == GcStepPoint::AfterWalFlushBeforeGraceStamp {
                Err(GcError::InjectedFault(pt))
            } else {
                Ok(())
            }
        })),
    );
    let err = fail_4_to_5.run(false).await.unwrap_err();
    assert!(matches!(
        err,
        GcError::InjectedFault(GcStepPoint::AfterWalFlushBeforeGraceStamp)
    ));
    let draining = vfs
        .meta_store()
        .list_packs_by_state(PACK_STATE_DRAINING_GRACE)
        .unwrap();
    assert_eq!(draining.len(), 1);
    assert!(draining[0].grace_until_ns.is_none());

    // 4. Resume and crash at AfterGraceStampBeforeDelete (5->6): grace_until_ns is now stamped!
    let fail_5_to_6 = Arc::new(
        PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_step_hook(Arc::new(|pt| {
            if pt == GcStepPoint::AfterGraceStampBeforeDelete {
                Err(GcError::InjectedFault(pt))
            } else {
                Ok(())
            }
        })),
    );
    let err = fail_5_to_6.run(false).await.unwrap_err();
    assert!(matches!(
        err,
        GcError::InjectedFault(GcStepPoint::AfterGraceStampBeforeDelete)
    ));
    let draining = vfs
        .meta_store()
        .list_packs_by_state(PACK_STATE_DRAINING_GRACE)
        .unwrap();
    assert_eq!(draining.len(), 1);
    assert!(draining[0].grace_until_ns.is_some());

    // 5. Advance past grace + take 2 snapshots so all retained snapshots post-date cutover,
    //    crash at BeforeRemoteDelete, then run clean GC to complete Step 6 deletion.
    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 10_000);
    rep.force_snapshot().await.unwrap();
    env.clock.advance_ns(1_000);
    rep.force_snapshot().await.unwrap();

    let fail_before_del = Arc::new(
        PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_step_hook(Arc::new(|pt| {
            if pt == GcStepPoint::BeforeRemoteDelete {
                Err(GcError::InjectedFault(pt))
            } else {
                Ok(())
            }
        })),
    );
    let err = fail_before_del.run(false).await.unwrap_err();
    assert!(matches!(
        err,
        GcError::InjectedFault(GcStepPoint::BeforeRemoteDelete)
    ));
    assert!(
        env.remote
            .exists(&pack_remote_path(p_old.created_epoch, p_old.pack_id))
            .await
            .unwrap()
    );

    // Clean recovery completes Step 6 deletion.
    let clean_gc = PackGc::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        rep.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    );
    let final_rep = clean_gc.run(false).await.unwrap();
    assert_eq!(final_rep.packs_deleted, 1);
    assert!(
        !env.remote
            .exists(&pack_remote_path(p_old.created_epoch, p_old.pack_id))
            .await
            .unwrap()
    );
    assert!(
        vfs.meta_store()
            .list_packs_by_state(PACK_STATE_DRAINING_GRACE)
            .unwrap()
            .is_empty()
    );

    // Verify kept file integrity via full verify.
    let verify = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        true,
    )
    .await
    .unwrap();
    assert!(verify.ok, "verify failed: {:?}", verify.errors);
    assert_eq!(verify.chunks_verified, 1);
    assert_eq!(verify.bytes_verified, kept.len() as u64);
}

#[tokio::test]
async fn concurrent_unlink_during_step2_repack() {
    let env = setup_env("gc-concurrent-unlink").await;
    let (vfs, lm, packer, rep, _) = open_services(&env);

    // 4 files in 1 Pack: unlink 2 before GC (< 50% live), unlink a 3rd DURING Step 2 (BeforeCutover).
    let keep_data = write_chunked_file(&vfs, "stay.bin", 41, 64 * 1024);
    write_chunked_file(&vfs, "race_unlink.bin", 42, 64 * 1024);
    write_chunked_file(&vfs, "dead1.bin", 43, 128 * 1024);
    write_chunked_file(&vfs, "dead2.bin", 44, 128 * 1024);
    packer.flush().await.unwrap();

    vfs.unlink(ROOT_INODE, b"dead1.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"dead2.bin").unwrap();
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 1_000);

    let vfs_hook = vfs.clone();
    let did_unlink = Arc::new(AtomicBool::new(false));
    let did_unlink_clone = did_unlink.clone();
    let pack_gc = PackGc::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        rep.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    )
    .with_step_hook(Arc::new(move |pt| {
        if pt == GcStepPoint::BeforeCutover && !did_unlink_clone.swap(true, Ordering::SeqCst) {
            vfs_hook.unlink(ROOT_INODE, b"race_unlink.bin").unwrap();
        }
        Ok(())
    }));

    let report = pack_gc.run(false).await.unwrap();
    assert!(did_unlink.load(Ordering::SeqCst));
    assert_eq!(report.packs_compacted, 1);
    assert_eq!(report.new_packs_created, 1);
    // Only `stay.bin` survived the concurrent unlink; P_new must reflect exact 1 chunk / 64 KiB!
    assert_eq!(report.chunks_migrated, 1);
    assert_eq!(report.bytes_migrated, keep_data.len() as u64);

    let active = vfs
        .meta_store()
        .list_packs_by_state(PACK_STATE_ACTIVE)
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].live_chunks, 1);
    assert_eq!(active[0].live_raw_bytes, keep_data.len() as u64);

    let verify = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        true,
    )
    .await
    .unwrap();
    assert!(verify.ok, "verify failed: {:?}", verify.errors);
    assert_eq!(verify.chunks_verified, 1);
}

#[tokio::test]
async fn concurrent_restore_from_older_retained_snapshot_barrier() {
    let env = setup_env("gc-snap-barrier").await;
    let (vfs, lm, packer, rep, pack_gc) = open_services(&env);

    // 1. Write 3 files -> Pack P_old, take retained Snapshot S1.
    let keep_data = write_chunked_file(&vfs, "keep.bin", 51, 64 * 1024);
    let drop1_data = write_chunked_file(&vfs, "drop1.bin", 52, 128 * 1024);
    let drop2_data = write_chunked_file(&vfs, "drop2.bin", 53, 128 * 1024);
    packer.flush().await.unwrap();
    rep.force_snapshot().await.unwrap(); // Snapshot S1 (pre-cutover)

    let p_old = vfs.meta_store().list_packs().unwrap()[0];
    let p_old_path = pack_remote_path(p_old.created_epoch, p_old.pack_id);

    // 2. Unlink drop1/drop2, advance >= 24h, run GC (Steps 1-5: P_old -> DrainingGrace).
    vfs.unlink(ROOT_INODE, b"drop1.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"drop2.bin").unwrap();
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 1_000);
    let r1 = pack_gc.run(false).await.unwrap();
    assert_eq!(r1.packs_compacted, 1);
    assert_eq!(r1.packs_grace_stamped, 1);
    assert_eq!(r1.packs_deleted, 0);

    // 3. Advance past 24h grace WITHOUT taking another snapshot yet: Step 4's `rep.flush()`
    //    already created post-cutover Snapshot S2 (since 24h >= 6h snapshot interval), so the
    //    retained set is `{S1 (pre-cutover), S2 (post-cutover)}`. Step 6 MUST defer deletion!
    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 10_000);

    let r2 = pack_gc.run(false).await.unwrap();
    assert_eq!(r2.packs_deleted, 0);
    assert_eq!(r2.packs_deferred_by_snapshot_barrier, 1);
    assert!(
        env.remote.exists(&p_old_path).await.unwrap(),
        "P_old must NOT be deleted while pre-cutover snapshot S1 is still retained"
    );

    // 3b. Actually restore from the older retained pre-cutover snapshot S1 while P_old is in
    //     DrainingGrace after 24h grace expired: copy all remote objects EXCEPT S2 into a
    //     snapshot-isolated remote store so `restore_volume` restores S1 directly and verify
    //     100% of S1's bytes (keep.bin, drop1.bin, drop2.bin) read cleanly from P_old!
    let s1_remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let manifest_bytes = env.remote.get(MANIFEST_REMOTE_PATH).await.unwrap();
    s1_remote
        .put(MANIFEST_REMOTE_PATH, manifest_bytes)
        .await
        .unwrap();
    let snap_dir = snapshots_prefix(lm.local_epoch(), lm.local_holder_id());
    for prefix in [LEASE_REMOTE_PREFIX, snap_dir.as_str(), "packs/"] {
        for path in env.remote.list(prefix).await.unwrap() {
            let canonical = path.trim_start_matches('/');
            if canonical.ends_with('/')
                || canonical.contains("00000002.")
                || canonical.contains("/00000002/")
            {
                continue;
            }
            let bytes = env.remote.get(canonical).await.unwrap();
            s1_remote.put(canonical, bytes).await.unwrap();
        }
    }
    let s1_tmp = tempdir().unwrap();
    let s1_data = s1_tmp.path().join("data");
    let mut s1_opts =
        RestoreOptions::new("restored-s1", "memory://").with_recovery_key(&env.recovery_key);
    s1_opts.config_dir = Some(s1_tmp.path().join("config"));
    s1_opts.data_dir = Some(s1_data.clone());
    s1_opts.key_store_config = KeyStoreConfig::Env;
    s1_opts.settle_window = Duration::ZERO;
    let s1_restored = restore_volume(s1_opts, s1_remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(s1_restored.source_snap_gen, 1);

    let vfs_s1 = LocalVfs::open_with_runtime(
        &s1_data,
        env.keys.clone(),
        env.clock.clone(),
        0,
        s1_remote.clone(),
        SpaceManagerConfig::for_data_dir(&s1_data),
    )
    .unwrap();
    for (name, expected) in [
        (b"keep.bin".as_slice(), &keep_data),
        (b"drop1.bin".as_slice(), &drop1_data),
        (b"drop2.bin".as_slice(), &drop2_data),
    ] {
        let attr = vfs_s1.lookup(ROOT_INODE, name).unwrap();
        let fh = vfs_s1.open(attr.inode, OpenFlags::READ).unwrap().fh;
        let got = vfs_s1
            .read_async(fh, 0, expected.len() as u32)
            .await
            .unwrap();
        vfs_s1.release(fh).unwrap();
        assert_eq!(&got, expected, "S1 restore bytes mismatch for {name:?}");
    }
    drop(vfs_s1);

    // 4. Take a second post-cutover snapshot S3 (pruning S1 so retained set = {S2, S3},
    //    all strictly post-dating cutover_commit_ns). Now Step 6 MUST delete P_old!
    env.clock.advance_ns(5_000);
    rep.force_snapshot().await.unwrap(); // S3 (prunes S1)

    let list_before = env.remote.counts().list;
    let r3 = pack_gc.run(false).await.unwrap();
    assert_eq!(r3.packs_deleted, 1);
    assert_eq!(r3.packs_deferred_by_snapshot_barrier, 0);
    assert!(
        !env.remote.exists(&p_old_path).await.unwrap(),
        "P_old must be deleted once all retained snapshots post-date cutover and grace expired"
    );
    assert!(
        env.remote.counts().list > list_before,
        "Step 6 must run uncached verify_lease() (LIST meta/leases/) before DELETE"
    );

    // 5. Verify a fresh `restore_volume` onto a second host reads `keep.bin` cleanly from P_new.
    let restore_tmp = tempdir().unwrap();
    let restore_cfg = restore_tmp.path().join("config");
    let restore_data = restore_tmp.path().join("data");
    let mut opts =
        RestoreOptions::new("restored-gc", "memory://").with_recovery_key(&env.recovery_key);
    opts.config_dir = Some(restore_cfg);
    opts.data_dir = Some(restore_data.clone());
    opts.key_store_config = KeyStoreConfig::Env;
    opts.settle_window = Duration::ZERO;

    let restored = restore_volume(opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(restored.new_epoch, 2);

    let vfs2 = LocalVfs::open_with_runtime(
        &restore_data,
        env.keys.clone(),
        env.clock.clone(),
        0,
        env.remote.clone(),
        SpaceManagerConfig::for_data_dir(&restore_data),
    )
    .unwrap();
    let attr = vfs2.lookup(ROOT_INODE, b"keep.bin").unwrap();
    let fh = vfs2.open(attr.inode, OpenFlags::READ).unwrap().fh;
    let bytes = vfs2
        .read_async(fh, 0, keep_data.len() as u32)
        .await
        .unwrap();
    vfs2.release(fh).unwrap();
    assert_eq!(bytes, keep_data);
}

#[tokio::test]
async fn fenced_host_gc_and_epoch_safe_orphan_sweep() {
    let env = setup_env("gc-fenced-orphan").await;
    let (vfs, _lm, packer, rep, pack_gc) = open_services(&env);

    // Create a file and flush at epoch 1.
    write_chunked_file(&vfs, "alive.bin", 61, 64 * 1024);
    packer.flush().await.unwrap();
    rep.force_snapshot().await.unwrap();

    let t0 = env.clock.now_ns();

    // Plant 4 extra remote `.bpack` objects directly:
    // A: epoch 1, unreferenced, > 24h old -> SHOULD BE SWEPT by an active epoch >= 1 host.
    let orphan_old_id = PackId::new_v7_at_ns(t0);
    let orphan_old_path = pack_remote_path(1, orphan_old_id);
    // B: epoch 1, unreferenced, < 24h old -> MUST BE PRESERVED.
    let orphan_young_id = PackId::new_v7_at_ns(t0 + DEFAULT_GC_MIN_PACK_AGE_NS);
    let orphan_young_path = pack_remote_path(1, orphan_young_id);
    // C: epoch 2 (> host A's epoch 1), > 24h old -> MUST NEVER BE DELETED by epoch 1 host.
    let newer_epoch_id = PackId::new_v7_at_ns(t0);
    let newer_epoch_path = pack_remote_path(2, newer_epoch_id);

    let dummy_chunk = vec![7u8; 8192];
    let dummy_cid = env.keys.chunk_id(&dummy_chunk);
    for (pid, path) in [
        (orphan_old_id, &orphan_old_path),
        (orphan_young_id, &orphan_young_path),
        (newer_epoch_id, &newer_epoch_path),
    ] {
        let enc = encode_pack(&env.keys, pid, &[(dummy_cid, &dummy_chunk)]).unwrap();
        env.remote.put(path, enc.bytes).await.unwrap();
    }

    // Advance clock by 25h so orphan_old_id and newer_epoch_id are > 24h old, while
    // orphan_young_id is only 1h old (< 24h).
    env.clock
        .advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 3600 * 1_000_000_000);

    // 1. Active epoch 1 host runs orphan sweep:
    //    - deletes ONLY `orphan_old_path`
    //    - preserves `orphan_young_path`, `newer_epoch_path`, and the live Pack!
    let sweep_rep = pack_gc.run(true).await.unwrap();
    assert_eq!(sweep_rep.orphans_swept, 1);
    assert_eq!(sweep_rep.orphans_skipped_newer_epoch, 1);
    assert_eq!(sweep_rep.orphans_skipped_too_young, 1);
    assert!(sweep_rep.orphans_skipped_referenced >= 1);
    assert!(!env.remote.exists(&orphan_old_path).await.unwrap());
    assert!(env.remote.exists(&orphan_young_path).await.unwrap());
    assert!(env.remote.exists(&newer_epoch_path).await.unwrap());

    // 2. Host B acquires epoch 2 (fencing Host A at epoch 1) and uploads another orphan at epoch 1.
    let host_b = Uuid::new_v4();
    let lease_b = acquire_next_epoch(
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        host_b,
        env.clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(lease_b.epoch, 2);

    let fenced_orphan_id = PackId::new_v7_at_ns(t0);
    let fenced_orphan_path = pack_remote_path(1, fenced_orphan_id);
    let enc = encode_pack(&env.keys, fenced_orphan_id, &[(dummy_cid, &dummy_chunk)]).unwrap();
    env.remote
        .put(&fenced_orphan_path, enc.bytes)
        .await
        .unwrap();

    // Host A tries GC + orphan sweep: MUST fail with LeaseFenced and issue ZERO remote DELETEs!
    let deletes_before = env.remote.counts().delete;
    let err = pack_gc.run(true).await.unwrap_err();
    assert!(matches!(err, GcError::LeaseFenced));
    assert_eq!(
        env.remote.counts().delete,
        deletes_before,
        "fenced host must issue ZERO remote DELETE calls"
    );
    assert!(env.remote.exists(&fenced_orphan_path).await.unwrap());
    assert!(env.remote.exists(&newer_epoch_path).await.unwrap());
}

#[tokio::test]
async fn background_gc_skips_offline_and_busy_and_ipc_gc_works() {
    let env = setup_env("gc-bg-ipc").await;
    let (vfs, lm, packer, rep, _) = open_services(&env);

    let cb = Arc::new(CircuitBreaker::new(env.clock.clone()));
    let pack_gc = Arc::new(
        PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                idle_threshold_ns: 60_000_000_000,
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_circuit_breaker(cb.clone()),
    );

    // Trip circuit breaker Open (3 consecutive transport failures) -> background tick skips work.
    for _ in 0..3 {
        cb.record_external_remote_error(&RemoteError::Backend("offline".into()));
    }
    assert!(pack_gc.tick_background().await.unwrap().is_none());

    // Recover circuit breaker, record recent write activity -> background tick skips while busy.
    cb.record_external_success();
    vfs.note_activity();
    assert!(pack_gc.tick_background().await.unwrap().is_none());

    // Advance past idle threshold -> background tick runs!
    env.clock.advance_ns(120_000_000_000);
    assert!(pack_gc.tick_background().await.unwrap().is_some());

    // Wire IPC server and verify `IpcRequest::Gc` succeeds over Unix socket.
    let sock_dir = tempdir().unwrap();
    let sock_path = sock_dir.path().join("gc.sock");
    let handler = Arc::new(
        VolumeIpcHandler::new(
            "gc-bg-ipc",
            None,
            false,
            vfs.clone(),
            vfs.pin_propagator(),
            Some(packer.clone()),
            Some(lm.clone()),
            None,
        )
        .with_replicator(rep.clone())
        .with_pack_gc(pack_gc.clone()),
    );
    let server = IpcServer::bind(&sock_path, handler).unwrap();
    let client = IpcClient::new(&sock_path);
    let progress_count = Arc::new(AtomicUsize::new(0));
    let pc = progress_count.clone();
    let val = client
        .request(
            &IpcRequest::Gc {
                sweep_orphans: false,
            },
            move |_| {
                pc.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .unwrap();
    assert!(progress_count.load(Ordering::SeqCst) >= 2);
    assert_eq!(val["packs_compacted"], 0);
    server.shutdown().await;
}

#[tokio::test]
async fn verify_volume_clean_tampered_manifest_missing_pack_and_corrupt_chunk() {
    let env = setup_env("verify-audit").await;
    let (vfs, _lm, packer, _rep, _gc) = open_services(&env);

    let payload = write_chunked_file(&vfs, "data.bin", 77, 128 * 1024);
    packer.flush().await.unwrap();

    // 1. Clean verify (both HEAD-only and --full).
    let r_head = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(r_head.ok, "HEAD verify failed: {:?}", r_head.errors);
    assert!(r_head.manifest_ok);
    assert!(r_head.lease_ok);
    assert!(!r_head.lease_fenced);
    assert_eq!(r_head.packs_checked, 1);
    assert_eq!(r_head.chunks_verified, 0);

    let r_full = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        true,
    )
    .await
    .unwrap();
    assert!(r_full.ok, "--full verify failed: {:?}", r_full.errors);
    assert_eq!(r_full.packs_checked, 1);
    assert_eq!(r_full.chunks_verified, 1);
    assert_eq!(r_full.bytes_verified, payload.len() as u64);

    // 2. Tamper a byte inside the `.bpack` Chunk ciphertext -> HEAD passes, `--full` catches it!
    let pack = vfs.meta_store().list_packs().unwrap()[0];
    let pack_path = pack_remote_path(pack.created_epoch, pack.pack_id);
    let orig_pack_bytes = env.remote.get(&pack_path).await.unwrap();
    let mut tampered_pack = orig_pack_bytes.clone();
    // Flip a byte inside the first chunk record (past the 32 B header + 32 B record header).
    tampered_pack[70] ^= 0xFF;
    env.remote.put(&pack_path, tampered_pack).await.unwrap();

    let r_head_tampered = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(r_head_tampered.ok);

    let r_full_tampered = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        true,
    )
    .await
    .unwrap();
    assert!(!r_full_tampered.ok);
    assert_eq!(r_full_tampered.corrupt_chunks.len(), 1);

    // 3. Delete the remote Pack -> HEAD verify catches missing Pack!
    env.remote.delete(&pack_path).await.unwrap();
    let r_missing = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(!r_missing.ok);
    assert_eq!(r_missing.missing_packs, vec![pack_path.clone()]);

    // Restore pack bytes for next test.
    env.remote.put(&pack_path, orig_pack_bytes).await.unwrap();

    // 4. Tamper `meta/volume.json` MAC -> verify catches manifest MAC mismatch!
    let orig_manifest_bytes = env.remote.get(MANIFEST_REMOTE_PATH).await.unwrap();
    let mut manifest: VolumeManifest = serde_json::from_slice(&orig_manifest_bytes).unwrap();
    manifest.case_policy = CasePolicy::Insensitive; // invalidates key_check_tag MAC
    env.remote
        .put(MANIFEST_REMOTE_PATH, serde_json::to_vec(&manifest).unwrap())
        .await
        .unwrap();

    let r_bad_mac = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(!r_bad_mac.ok);
    assert!(!r_bad_mac.manifest_ok);
    assert!(r_bad_mac.manifest_error.is_some());
}

/// Wrapper `RemoteStore` that injects a higher-epoch `Lease` on the N-th `list("meta/leases/")`
/// call to deterministically test pre-`DELETE` uncached `verify_lease()` fencing inside
/// `sweep_orphans`.
struct FencingOnNthLeaseListStore {
    inner: Arc<FaultInjectingRemoteStore>,
    volume_id: VolumeId,
    keys: VolumeKeys,
    clock: Arc<ManualClock>,
    target_lease_list_call: usize,
    lease_list_calls: AtomicUsize,
    fenced: AtomicBool,
}

#[async_trait::async_trait]
impl RemoteStore for FencingOnNthLeaseListStore {
    fn profile(&self) -> BackendProfile {
        self.inner.profile()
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
        if prefix == LEASE_REMOTE_PREFIX {
            let n = self.lease_list_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.target_lease_list_call && !self.fenced.swap(true, Ordering::SeqCst) {
                acquire_next_epoch(
                    self.inner.as_ref(),
                    self.volume_id,
                    &self.keys,
                    Uuid::new_v4(),
                    self.clock.as_ref(),
                    Duration::ZERO,
                )
                .await
                .unwrap();
            }
        }
        self.inner.list(prefix).await
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.inner.delete(path).await
    }

    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        self.inner.create_dir(path).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fencing_at_step6_before_remote_delete_and_before_orphan_delete_halts_with_zero_deletes() {
    // Part A: Fence at `GcStepPoint::BeforeRemoteDelete` in Step 6.
    {
        let env = setup_env("gc-fence-step6").await;
        let (vfs, lm, packer, rep, _) = open_services(&env);

        write_chunked_file(&vfs, "keep.bin", 81, 64 * 1024);
        write_chunked_file(&vfs, "drop1.bin", 82, 128 * 1024);
        write_chunked_file(&vfs, "drop2.bin", 83, 128 * 1024);
        packer.flush().await.unwrap();
        vfs.unlink(ROOT_INODE, b"drop1.bin").unwrap();
        vfs.unlink(ROOT_INODE, b"drop2.bin").unwrap();

        let p_old = vfs.meta_store().list_packs().unwrap()[0];
        let p_old_path = pack_remote_path(p_old.created_epoch, p_old.pack_id);

        env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 1_000);
        let gc_base = PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        );
        let r1 = gc_base.run(false).await.unwrap();
        assert_eq!(r1.packs_compacted, 1);

        // Expire grace and take 2 post-cutover snapshots so Step 6 reaches `BeforeRemoteDelete`.
        env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 10_000);
        rep.force_snapshot().await.unwrap();
        env.clock.advance_ns(1_000);
        rep.force_snapshot().await.unwrap();

        let remote_for_hook = env.remote.clone();
        let keys_for_hook = env.keys.clone();
        let clock_for_hook = env.clock.clone();
        let vol_id = env.volume_id;
        let fenced_gc = PackGc::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        )
        .with_step_hook(Arc::new(move |pt| {
            if pt == GcStepPoint::BeforeRemoteDelete {
                let r = remote_for_hook.clone();
                let k = keys_for_hook.clone();
                let c = clock_for_hook.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async move {
                        acquire_next_epoch(
                            r.as_ref(),
                            vol_id,
                            &k,
                            Uuid::new_v4(),
                            c.as_ref(),
                            Duration::ZERO,
                        )
                        .await
                        .unwrap();
                    })
                });
            }
            Ok(())
        }));

        let deletes_before = env.remote.counts().delete;
        let err = fenced_gc.run(false).await.unwrap_err();
        assert!(matches!(err, GcError::LeaseFenced));
        assert_eq!(
            env.remote.counts().delete,
            deletes_before,
            "Step 6 fencing at BeforeRemoteDelete must issue ZERO remote DELETEs"
        );
        assert!(env.remote.exists(&p_old_path).await.unwrap());
    }

    // Part B: Fence right before `sweep_orphans`'s `delete_batch_checked`.
    {
        let env = setup_env("gc-fence-orphan-del").await;
        let (vfs, _lm, packer, rep, _gc) = open_services(&env);

        write_chunked_file(&vfs, "alive.bin", 84, 64 * 1024);
        packer.flush().await.unwrap();
        rep.force_snapshot().await.unwrap();

        let t0 = env.clock.now_ns();
        let orphan_id = PackId::new_v7_at_ns(t0);
        let orphan_path = pack_remote_path(1, orphan_id);
        let dummy_chunk = vec![9u8; 8192];
        let dummy_cid = env.keys.chunk_id(&dummy_chunk);
        let enc = encode_pack(&env.keys, orphan_id, &[(dummy_cid, &dummy_chunk)]).unwrap();
        env.remote.put(&orphan_path, enc.bytes).await.unwrap();

        env.clock
            .advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 3600 * 1_000_000_000);

        // Call #1: Step 1 `verify_lease_uncached`,
        // Call #2: `sweep_orphans` entry `verify_lease_uncached`,
        // Call #3: `sweep_orphans` `list_retained_snapshots`,
        // Call #4: `delete_batch_checked` pre-DELETE `verify_lease_uncached` -> fence HERE!
        let wrapped_remote = Arc::new(FencingOnNthLeaseListStore {
            inner: env.remote.clone(),
            volume_id: env.volume_id,
            keys: env.keys.clone(),
            clock: env.clock.clone(),
            target_lease_list_call: 4,
            lease_list_calls: AtomicUsize::new(0),
            fenced: AtomicBool::new(false),
        });
        let lm_wrapped = Arc::new(
            LeaseManager::open(
                &env.data_dir,
                wrapped_remote.clone(),
                env.volume_id,
                env.keys.clone(),
                env.clock.clone(),
            )
            .unwrap()
            .with_settle_window(Duration::ZERO),
        );
        let gc_wrapped = PackGc::new(
            vfs.clone(),
            wrapped_remote.clone(),
            lm_wrapped,
            rep.clone(),
            GcConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        );

        let deletes_before = env.remote.counts().delete;
        let err = gc_wrapped.run(true).await.unwrap_err();
        assert!(matches!(err, GcError::LeaseFenced));
        assert!(wrapped_remote.fenced.load(Ordering::SeqCst));
        assert_eq!(
            env.remote.counts().delete,
            deletes_before,
            "orphan sweep fencing right before delete_batch_checked must issue ZERO remote DELETEs"
        );
        assert!(env.remote.exists(&orphan_path).await.unwrap());
    }
}

#[tokio::test]
async fn orphan_sweep_preserves_bwal_only_packs_and_corrupt_snapshot_aborts_with_zero_deletes() {
    let env = setup_env("gc-bwal-corrupt").await;
    let (vfs, lm, packer, rep, pack_gc) = open_services(&env);

    // 1. Create file 1 -> snapshot S1.
    write_chunked_file(&vfs, "base.bin", 91, 64 * 1024);
    packer.flush().await.unwrap();
    rep.force_snapshot().await.unwrap(); // S1 (gen 1)

    // 2. Create file 2 -> Pack P_bwal, ship `.bwal` ONLY (no new snapshot!).
    write_chunked_file(&vfs, "bwal_only.bin", 92, 64 * 1024);
    packer.flush().await.unwrap();
    rep.flush().await.unwrap();

    let packs = vfs.meta_store().list_packs().unwrap();
    assert_eq!(packs.len(), 2);
    let p_bwal = packs[1];
    let p_bwal_path = pack_remote_path(p_bwal.created_epoch, p_bwal.pack_id);

    // Remove `p_bwal` from local `meta.db` (simulating a Pack only referenced in S1's `.bwal`
    // chain, not in S1's `.bsnap` and not in local `meta.db`), then age > 24h.
    {
        let meta_conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        meta_conn
            .execute(
                "DELETE FROM chunks WHERE pack_id = ?1",
                [p_bwal.pack_id.as_bytes().as_slice()],
            )
            .unwrap();
        meta_conn
            .execute(
                "DELETE FROM packs WHERE pack_id = ?1",
                [p_bwal.pack_id.as_bytes().as_slice()],
            )
            .unwrap();
    }
    env.clock
        .advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 3600 * 1_000_000_000);

    // `sweep_orphans` MUST replay S1's `.bwal`, see `p_bwal`, and preserve it!
    let sweep_rep = pack_gc.run(true).await.unwrap();
    assert_eq!(sweep_rep.orphans_swept, 0);
    assert!(
        env.remote.exists(&p_bwal_path).await.unwrap(),
        "Pack referenced only by a retained snapshot's .bwal MUST NOT be swept"
    );

    // 3. Plant an aged unreferenced orphan AND corrupt S1's retained snapshot manifest:
    //    BOTH Step 6 and `sweep_orphans` must abort conservatively with `RetainedSnapshotError`
    //    and ZERO remote `DELETE`s!
    let orphan_id = PackId::new_v7_at_ns(env.clock.now_ns() - DEFAULT_GC_MIN_PACK_AGE_NS - 10_000);
    let orphan_path = pack_remote_path(1, orphan_id);
    let dummy_chunk = vec![3u8; 4096];
    let dummy_cid = env.keys.chunk_id(&dummy_chunk);
    let enc = encode_pack(&env.keys, orphan_id, &[(dummy_cid, &dummy_chunk)]).unwrap();
    env.remote.put(&orphan_path, enc.bytes).await.unwrap();

    // Tamper S1's `.manifest.json.enc`.
    let snap_prefix = snapshots_prefix(lm.local_epoch(), lm.local_holder_id());
    let snap_paths = env.remote.list(&snap_prefix).await.unwrap();
    assert!(!snap_paths.is_empty());
    let s1_manifest_path = snapshot_manifest_path(lm.local_epoch(), lm.local_holder_id(), 1);
    let mut bad_manifest = env.remote.get(&s1_manifest_path).await.unwrap();
    bad_manifest[0] ^= 0xFF;
    env.remote
        .put(&s1_manifest_path, bad_manifest)
        .await
        .unwrap();

    // Test orphan sweep aborts conservatively with 0 DELETEs.
    let deletes_before = env.remote.counts().delete;
    let err = pack_gc.run(true).await.unwrap_err();
    assert!(
        matches!(err, GcError::RetainedSnapshotError(_)),
        "expected RetainedSnapshotError on tampered manifest, got {err:?}"
    );
    assert_eq!(env.remote.counts().delete, deletes_before);
    assert!(env.remote.exists(&orphan_path).await.unwrap());

    // Also mark base pack as grace-expired `DrainingGrace` and verify Step 6 aborts with 0 DELETEs.
    let p_base = packs[0];
    {
        let meta_conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        meta_conn
            .execute(
                "UPDATE packs
                 SET state = ?1, cutover_commit_ns = 1, grace_until_ns = 1, live_chunks = 0, live_raw_bytes = 0
                 WHERE pack_id = ?2",
                rusqlite::params![PACK_STATE_DRAINING_GRACE, p_base.pack_id.as_bytes().as_slice()],
            )
            .unwrap();
    }
    let deletes_before_s6 = env.remote.counts().delete;
    let err_s6 = pack_gc.run(false).await.unwrap_err();
    assert!(
        matches!(err_s6, GcError::RetainedSnapshotError(_)),
        "Step 6 must abort conservatively on tampered retained manifest, got {err_s6:?}"
    );
    assert_eq!(env.remote.counts().delete, deletes_before_s6);
}

#[tokio::test]
async fn hard_crash_step0_recovers_compacting_state_in_meta_db() {
    let env = setup_env("gc-step0-recovery").await;
    let (vfs, _lm, packer, _rep, pack_gc) = open_services(&env);

    write_chunked_file(&vfs, "steady.bin", 101, 64 * 1024);
    packer.flush().await.unwrap();
    let p = vfs.meta_store().list_packs().unwrap()[0];

    // Simulate a hard crash leaving `state = 1 (Compacting)` and `cutover_commit_ns = NULL`
    // directly in `meta.db`.
    vfs.meta_store()
        .mark_packs_compacting(vec![p.pack_id])
        .unwrap();
    assert_eq!(
        vfs.meta_store()
            .list_packs_by_state(PACK_STATE_COMPACTING)
            .unwrap()
            .len(),
        1
    );

    // Running GC recovers `Compacting` back to `Active` in Step 0 (pack is < 24h and 100% live,
    // so it stays `Active`).
    let rep = pack_gc.run(false).await.unwrap();
    assert_eq!(rep.packs_compacted, 0);
    assert!(
        vfs.meta_store()
            .list_packs_by_state(PACK_STATE_COMPACTING)
            .unwrap()
            .is_empty()
    );
    let active = vfs
        .meta_store()
        .list_packs_by_state(PACK_STATE_ACTIVE)
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].pack_id, p.pack_id);
}

#[tokio::test]
async fn verify_volume_fails_on_fenced_lease_and_pending_extents_and_zero_refcount() {
    let env = setup_env("verify-invariants").await;
    let (vfs, _lm, packer, _rep, _gc) = open_services(&env);

    write_chunked_file(&vfs, "good.bin", 111, 64 * 1024);
    packer.flush().await.unwrap();

    // 1. Insert a dangling `pending_file_extents` row referencing a non-existent chunk -> fails!
    let attr = vfs.lookup(ROOT_INODE, b"good.bin").unwrap();
    let fake_cid = [0xABu8; 32];
    {
        let conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        conn.execute(
            "INSERT INTO pending_file_extents (inode, pending_generation, logical_offset, length, chunk_id, chunk_offset)
             VALUES (?1, 1, 0, 4096, ?2, 0)",
            rusqlite::params![attr.inode.0 as i64, fake_cid.as_slice()],
        )
        .unwrap();
    }
    let r_pending = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(
        !r_pending.ok,
        "dangling pending_file_extents must fail verify"
    );
    assert!(
        r_pending
            .errors
            .iter()
            .any(|e| e.contains("pending_file_extents")),
        "expected pending_file_extents error, got {:?}",
        r_pending.errors
    );

    // Clean up pending_file_extents row, then corrupt `chunks.refcount = 0` for the live extent.
    let cid = vfs.meta_store().read_extents(attr.inode).unwrap()[0]
        .chunk_id
        .unwrap();
    {
        let conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        conn.execute("DELETE FROM pending_file_extents", [])
            .unwrap();
        conn.execute(
            "UPDATE chunks SET refcount = 0 WHERE chunk_id = ?1",
            [cid.as_bytes().as_slice()],
        )
        .unwrap();
    }
    let r_ref0 = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(
        !r_ref0.ok,
        "file_extents pointing to refcount <= 0 must fail verify"
    );
    assert_eq!(r_ref0.dangling_extents, 1);

    // Restore refcount = 1, then fence the Lease from Host B -> verify MUST fail with lease_ok=false!
    {
        let conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        conn.execute(
            "UPDATE chunks SET refcount = 1 WHERE chunk_id = ?1",
            [cid.as_bytes().as_slice()],
        )
        .unwrap();
    }
    acquire_next_epoch(
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        Uuid::new_v4(),
        env.clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();

    let r_fenced = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(!r_fenced.ok, "fenced Lease must fail verify_volume");
    assert!(!r_fenced.lease_ok, "fenced Lease must set lease_ok = false");
    assert!(r_fenced.lease_fenced);
    assert!(r_fenced.lease_error.is_some());
    assert!(!r_fenced.errors.is_empty());
}

#[tokio::test]
async fn ipc_gc_returns_erofs_on_readonly_or_fenced_and_rolls_back_compacting_on_cancel() {
    let env = setup_env("gc-ipc-erofs-cancel").await;
    let (vfs, lm, packer, rep, pack_gc) = open_services(&env);

    // 1. Read-only mount handler returns `EROFS` for `IpcRequest::Gc`.
    {
        let sock_dir = tempdir().unwrap();
        let sock_path = sock_dir.path().join("ro.sock");
        let ro_handler = Arc::new(
            VolumeIpcHandler::new(
                "gc-ipc-erofs-cancel",
                None,
                true,
                vfs.clone(),
                vfs.pin_propagator(),
                None,
                Some(lm.clone()),
                None,
            )
            .with_pack_gc(pack_gc.clone()),
        );
        let server = IpcServer::bind(&sock_path, ro_handler).unwrap();
        let client = IpcClient::new(&sock_path);
        let err = client
            .request(
                &IpcRequest::Gc {
                    sweep_orphans: false,
                },
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("EROFS"),
            "read-only mount must return EROFS, got: {err}"
        );
        server.shutdown().await;
    }

    // 2. Cancellation during Step 2 repack rolls back `state = 1 (Compacting)` to `Active`!
    write_chunked_file(&vfs, "keep_cancel.bin", 121, 64 * 1024);
    write_chunked_file(&vfs, "drop_cancel1.bin", 122, 128 * 1024);
    write_chunked_file(&vfs, "drop_cancel2.bin", 123, 128 * 1024);
    packer.flush().await.unwrap();
    vfs.unlink(ROOT_INODE, b"drop_cancel1.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"drop_cancel2.bin").unwrap();

    // Evict the surviving chunk so Step 2 must perform a remote `get_range`, giving us a clean
    // async window to trigger cancellation while the Pack is in `state = 1 (Compacting)`.
    let attr = vfs.lookup(ROOT_INODE, b"keep_cancel.bin").unwrap();
    let cid = vfs.meta_store().read_extents(attr.inode).unwrap()[0]
        .chunk_id
        .unwrap();
    vfs.local_cache().evict_clean_chunk(&cid).unwrap();
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 1_000);
    env.remote
        .set_get_range_delay(Some(Duration::from_millis(80)));

    let sock_dir2 = tempdir().unwrap();
    let sock_path2 = sock_dir2.path().join("rw.sock");
    let rw_handler = Arc::new(
        VolumeIpcHandler::new(
            "gc-ipc-erofs-cancel",
            None,
            false,
            vfs.clone(),
            vfs.pin_propagator(),
            Some(packer.clone()),
            Some(lm.clone()),
            None,
        )
        .with_replicator(rep.clone())
        .with_pack_gc(pack_gc.clone()),
    );
    let server2 = IpcServer::bind(&sock_path2, rw_handler).unwrap();

    // Send `IpcRequest::Gc` over raw Unix socket and disconnect mid-Step 2 (while `get_range`
    // is sleeping 80ms) to trigger `CancellationToken::cancel()`.
    {
        use tokio::io::AsyncWriteExt;
        let mut stream = tokio::net::UnixStream::connect(&sock_path2).await.unwrap();
        let req_line = format!(
            "{}\n",
            serde_json::to_string(&IpcRequest::Gc {
                sweep_orphans: false,
            })
            .unwrap()
        );
        stream.write_all(req_line.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(stream);
    }

    // Wait for the in-flight `get_range` + rollback to complete.
    let mut rolled_back = false;
    for _ in 0..40 {
        if vfs
            .meta_store()
            .list_packs_by_state(PACK_STATE_COMPACTING)
            .unwrap()
            .is_empty()
            && vfs
                .meta_store()
                .list_packs_by_state(PACK_STATE_ACTIVE)
                .unwrap()
                .len()
                == 1
        {
            rolled_back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    env.remote.set_get_range_delay(None);
    assert!(
        rolled_back,
        "IPC disconnect cancellation must roll back Compacting Packs to Active"
    );

    // 3. Fenced mount returns `EROFS` for `IpcRequest::Gc`.
    acquire_next_epoch(
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        Uuid::new_v4(),
        env.clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();
    let client2 = IpcClient::new(&sock_path2);
    let fenced_err = client2
        .request(
            &IpcRequest::Gc {
                sweep_orphans: false,
            },
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(
        fenced_err.to_string().contains("EROFS"),
        "fenced mount must return EROFS, got: {fenced_err}"
    );
    server2.shutdown().await;
}

#[tokio::test]
async fn backward_clock_step_after_snapshot_reopen_preserves_step6_barrier() {
    let env = setup_env("gc-backward-clock-reopen").await;
    let p_old_id;
    let p_old_path;
    let s1_created_at_ns;

    {
        let (vfs, lm, packer, rep, _pack_gc) = open_services(&env);
        write_chunked_file(&vfs, "keep.bin", 131, 64 * 1024);
        write_chunked_file(&vfs, "drop1.bin", 132, 128 * 1024);
        write_chunked_file(&vfs, "drop2.bin", 133, 128 * 1024);
        packer.flush().await.unwrap();

        let packs = vfs.meta_store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        p_old_id = packs[0].pack_id;
        p_old_path = pack_remote_path(packs[0].created_epoch, p_old_id);

        vfs.unlink(ROOT_INODE, b"drop1.bin").unwrap();
        vfs.unlink(ROOT_INODE, b"drop2.bin").unwrap();

        // Advance past min pack age and take snapshot S1 at T_s1.
        env.clock
            .advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 2_000_000_000);
        let s1_sum = rep.force_snapshot().await.unwrap();
        let s1_gen = s1_sum.snapshot_uploaded.expect("S1 uploaded");
        let s1_manifest_path =
            snapshot_manifest_path(lm.local_epoch(), lm.local_holder_id(), s1_gen);
        let s1_raw = env.remote.get(&s1_manifest_path).await.unwrap();
        let s1_manifest = SnapshotManifest::decrypt(&s1_manifest_path, &s1_raw, &env.keys).unwrap();
        s1_created_at_ns = s1_manifest.created_at_ns;

        assert_eq!(
            vfs.local_cache().last_checkpoint_ts_ns().unwrap(),
            s1_created_at_ns,
            "local.db must persist last_checkpoint_ts_ns for S1"
        );
    }

    // Close & reopen with ManualClock stepped backward below S1.created_at_ns (while P_old is
    // still older than DEFAULT_GC_MIN_PACK_AGE_NS).
    env.clock.set_ns(s1_created_at_ns - 500_000_000);
    let (vfs, _lm, _packer, rep, pack_gc) = open_services(&env);

    // Run GC cutover on P_old; persisted `last_checkpoint_ts_ns` floor MUST guarantee
    // `P_old.cutover_commit_ns > S1.created_at_ns`.
    let r1 = pack_gc.run(false).await.unwrap();
    assert_eq!(r1.packs_compacted, 1);
    assert_eq!(r1.packs_deleted, 0);

    let draining = vfs
        .meta_store()
        .list_packs_by_state(PACK_STATE_DRAINING_GRACE)
        .unwrap();
    let p_old_row = draining
        .iter()
        .find(|p| p.pack_id == p_old_id)
        .expect("P_old must be in DrainingGrace");
    let cutover_ns = p_old_row.cutover_commit_ns.expect("cutover_commit_ns set");
    assert!(
        cutover_ns > s1_created_at_ns,
        "cutover_commit_ns ({cutover_ns}) must strictly exceed S1.created_at_ns ({s1_created_at_ns}) even after reopen + backward clock step"
    );

    // Advance past 24h grace; Step 6 MUST still defer deletion of P_old because S1 is retained
    // and S1.created_at_ns < cutover_commit_ns.
    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 2_000_000_000);
    let r2 = pack_gc.run(false).await.unwrap();
    assert_eq!(r2.packs_deleted, 0);
    assert!(
        r2.packs_deferred_by_snapshot_barrier >= 1,
        "Step 6 must defer P_old until S1 is pruned"
    );
    assert!(
        env.remote.exists(&p_old_path).await.unwrap(),
        "P_old must remain remotely while S1 is retained"
    );

    // Take S2 and S3 so S1 is pruned (retain_snapshots = 2), unblocking Step 6 deletion.
    rep.force_snapshot().await.unwrap();
    rep.force_snapshot().await.unwrap();

    let r3 = pack_gc.run(false).await.unwrap();
    assert_eq!(r3.packs_deleted, 1);
    assert!(
        !env.remote.exists(&p_old_path).await.unwrap(),
        "P_old must be deleted once S1 is pruned"
    );
}

#[tokio::test]
async fn restore_and_prune_older_epoch_snapshots_unblocks_step6_pack_deletion() {
    let env = setup_env("gc-restore-prune-older-epoch").await;
    let keep_data;
    let p_old_id;
    let p_old_path;
    let e1_s1_manifest_path;

    // 1. Host A (epoch 1): create P_old and epoch-1 snapshot E1_S1 referencing P_old.
    {
        let (vfs_a, lm_a, packer_a, rep_a, _gc_a) = open_services(&env);
        keep_data = write_chunked_file(&vfs_a, "keep.bin", 141, 64 * 1024);
        write_chunked_file(&vfs_a, "drop1.bin", 142, 128 * 1024);
        write_chunked_file(&vfs_a, "drop2.bin", 143, 128 * 1024);
        packer_a.flush().await.unwrap();

        let packs = vfs_a.meta_store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        p_old_id = packs[0].pack_id;
        p_old_path = pack_remote_path(packs[0].created_epoch, p_old_id);

        let e1_sum = rep_a.force_snapshot().await.unwrap();
        assert_eq!(e1_sum.snapshot_uploaded, Some(1));
        e1_s1_manifest_path = snapshot_manifest_path(lm_a.local_epoch(), lm_a.local_holder_id(), 1);
    }

    // 2. Host B: `restore_volume` into epoch 2 (uploads baseline snapshot E2_S1).
    let tmp_b = tempdir().unwrap();
    let data_b = tmp_b.path().join("data");
    let mut opts_b = RestoreOptions::new("gc-restore-prune-older-epoch", "memory://")
        .with_recovery_key(&env.recovery_key);
    opts_b.config_dir = Some(tmp_b.path().join("config"));
    opts_b.data_dir = Some(data_b.clone());
    opts_b.key_store_config = KeyStoreConfig::Env;
    opts_b.settle_window = Duration::ZERO;
    let restore_res = restore_volume(opts_b, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(restore_res.new_epoch, 2);
    assert_eq!(restore_res.baseline_snap_gen, 1);
    let e2_s1_manifest_path = snapshot_manifest_path(2, restore_res.new_holder_id, 1);
    assert!(env.remote.exists(&e1_s1_manifest_path).await.unwrap());
    assert!(env.remote.exists(&e2_s1_manifest_path).await.unwrap());

    // 3. Open Host B services, make P_old sparse, age it, and compact it in epoch 2.
    let vfs_b = Arc::new(
        LocalVfs::open_with_runtime(
            &data_b,
            env.keys.clone(),
            env.clock.clone(),
            0,
            env.remote.clone(),
            SpaceManagerConfig::for_data_dir(&data_b),
        )
        .unwrap(),
    );
    let lm_b = Arc::new(
        LeaseManager::open(
            &data_b,
            env.remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap()
        .with_settle_window(Duration::ZERO),
    );
    let rep_b = Arc::new(Replicator::new(
        vfs_b.clone(),
        env.remote.clone(),
        lm_b.clone(),
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));
    let pack_gc_b = Arc::new(PackGc::new(
        vfs_b.clone(),
        env.remote.clone(),
        lm_b.clone(),
        rep_b.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));

    vfs_b.unlink(ROOT_INODE, b"drop1.bin").unwrap();
    vfs_b.unlink(ROOT_INODE, b"drop2.bin").unwrap();
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 10_000);

    let r_compact = pack_gc_b.run(false).await.unwrap();
    assert_eq!(r_compact.packs_compacted, 1);
    assert_eq!(r_compact.packs_deleted, 0);

    // 4. Take two snapshots in epoch 2 (`E2_S2` + `E2_S3`, noting Step 4's flush may already
    // have uploaded `E2_S2` on the 6h interval) so `Replicator::prune_old_snapshots` prunes
    // both `E1_S1` and `E2_S1`.
    let snap_a = rep_b.force_snapshot().await.unwrap();
    assert!(snap_a.snapshot_uploaded.is_some());
    let snap_b = rep_b.force_snapshot().await.unwrap();
    assert!(snap_b.snapshot_uploaded.is_some());
    assert!(
        !env.remote.exists(&e1_s1_manifest_path).await.unwrap(),
        "epoch-1 snapshot E1_S1 must be pruned once epoch 2 has >= 2 complete snapshots"
    );
    assert!(
        !env.remote.exists(&e2_s1_manifest_path).await.unwrap(),
        "baseline epoch-2 snapshot E2_S1 must be pruned once superseded by 2 newer snapshots"
    );

    // 5. Advance 24h grace and run Step 6: P_old MUST now be cleanly deleted.
    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 10_000);
    let r_delete = pack_gc_b.run(false).await.unwrap();
    assert_eq!(r_delete.packs_deleted, 1);
    assert!(
        !env.remote.exists(&p_old_path).await.unwrap(),
        "P_old must be deleted once E1_S1 and E2_S1 are pruned"
    );

    // 6. Verify epoch 2 remains 100% verifiable (deep check) and `keep.bin` reads cleanly.
    let verify = verify_volume(&data_b, env.remote.as_ref(), env.volume_id, &env.keys, true)
        .await
        .unwrap();
    assert!(
        verify.ok,
        "epoch 2 must remain 100% verifiable after P_old deletion, errors: {:?}",
        verify.errors
    );
    assert!(verify.errors.is_empty());

    let attr = vfs_b.lookup(ROOT_INODE, b"keep.bin").unwrap();
    let fh = vfs_b.open(attr.inode, OpenFlags::READ).unwrap();
    let read_back = vfs_b
        .read_async(fh.fh, 0, keep_data.len() as u32)
        .await
        .unwrap();
    vfs_b.release(fh.fh).unwrap();
    assert_eq!(read_back, keep_data);
}

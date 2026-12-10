use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bottomless_core::bpack::{PackId, encode_pack, pack_remote_path};
use bottomless_core::circuit_breaker::CircuitBreaker;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::{VolumeId, VolumeKeys};
use bottomless_core::db::open_local_db;
use bottomless_core::gc::{
    DEFAULT_GC_GRACE_NS, DEFAULT_GC_MIN_PACK_AGE_NS, GcConfig, GcError, GcStepPoint, PackGc,
};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::ipc::{IpcClient, IpcRequest, IpcServer, VolumeIpcHandler};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore};
use bottomless_core::lease::{LeaseManager, acquire_next_epoch};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::manifest::{MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::meta_store::{PACK_STATE_ACTIVE, PACK_STATE_DRAINING_GRACE};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError, RemoteStore,
};
use bottomless_core::replicator::{Replicator, ReplicatorConfig};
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

    // Create 4 files in one Pack: keep A (evicted) and B (cached), drop C and D (< 50% live).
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

    // Evict chunk A from Local Cache so Step 2 must fetch it from remote P_old.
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
    let (vfs, _lm, packer, rep, pack_gc) = open_services(&env);

    // 1. Write 3 files -> Pack P_old, take retained Snapshot S1.
    let keep_data = write_chunked_file(&vfs, "keep.bin", 51, 64 * 1024);
    write_chunked_file(&vfs, "drop1.bin", 52, 128 * 1024);
    write_chunked_file(&vfs, "drop2.bin", 53, 128 * 1024);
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

    // 3. Advance past 24h grace and take only 1 new snapshot S2 (so S1 is STILL retained because
    //    default retention keeps 2 snapshots!). Step 6 MUST defer deletion of P_old!
    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 10_000);
    rep.force_snapshot().await.unwrap(); // S2 (retained set = {S1, S2})

    let r2 = pack_gc.run(false).await.unwrap();
    assert_eq!(r2.packs_deleted, 0);
    assert_eq!(r2.packs_deferred_by_snapshot_barrier, 1);
    assert!(
        env.remote.exists(&p_old_path).await.unwrap(),
        "P_old must NOT be deleted while pre-cutover snapshot S1 is still retained"
    );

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

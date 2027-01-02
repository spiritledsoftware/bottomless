use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bottomless_core::bpack::{PackId, encode_pack, pack_remote_path};
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::{VolumeId, VolumeKeys};
use bottomless_core::db::{open_local_db, open_meta_db};
use bottomless_core::gc::{
    DEFAULT_GC_GRACE_NS, DEFAULT_GC_MIN_PACK_AGE_NS, GcConfig, GcError, GcStepPoint, PackGc,
};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore};
use bottomless_core::lease::{LEASE_REMOTE_PREFIX, LeaseManager, acquire_next_epoch};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::manifest::{MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::meta_store::{PACK_STATE_ACTIVE, PACK_STATE_DRAINING_GRACE};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError, RemoteStore,
};
use bottomless_core::replicator::{
    Replicator, ReplicatorConfig, SnapshotManifest, bwal_remote_path, decode_bwal, encode_bwal,
    parse_sqlite_wal, snapshot_data_path, snapshot_manifest_path, snapshots_prefix,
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
            tls_policy: None,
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

struct PackListModeStore {
    inner: Arc<FaultInjectingRemoteStore>,
    unsupported_packs_list: bool,
    fail_packs_list_backend: bool,
    fail_get_pack_path: Option<String>,
    prefix_leading_slash: bool,
}

#[async_trait::async_trait]
impl RemoteStore for PackListModeStore {
    fn profile(&self) -> BackendProfile {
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
        if self.fail_get_pack_path.as_deref() == Some(path) {
            return Err(RemoteError::Backend(
                "injected transient get failure".into(),
            ));
        }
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
        if prefix == "packs/" && self.unsupported_packs_list {
            return Err(RemoteError::Unsupported("packs list unsupported".into()));
        }
        if prefix == "packs/" && self.fail_packs_list_backend {
            return Err(RemoteError::Backend(
                "injected transient packs list failure".into(),
            ));
        }
        let mut paths = self.inner.list(prefix).await?;
        if prefix == "packs/" && self.prefix_leading_slash {
            for p in &mut paths {
                if !p.starts_with('/') {
                    p.insert(0, '/');
                }
            }
        }
        Ok(paths)
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.inner.delete(path).await
    }
}

#[tokio::test]
async fn verify_volume_single_list_metadata_and_concurrent_full_missing_corrupt_packs() {
    let env = setup_env("verify-single-list-full").await;
    let (vfs, _lm, packer, _rep, _gc) = open_services(&env);

    // Create 5 distinct Packs (> 2 threshold for single-list metadata verify).
    let mut total_bytes = 0u64;
    for i in 0..5u8 {
        let data = write_chunked_file(&vfs, &format!("pack_{i}.bin"), 100 + i, 64 * 1024);
        total_bytes += data.len() as u64;
        packer.flush().await.unwrap();
    }

    let mut packs = vfs.meta_store().list_packs().unwrap();
    packs.sort_by_key(|p| p.pack_id);
    assert_eq!(packs.len(), 5);

    // 1. Metadata verify with > 2 Packs uses a single `list("packs/")` and ZERO `exists()` calls,
    //    even when the backend returns leading-slash `/packs/...` paths.
    let leading_slash_store = PackListModeStore {
        inner: env.remote.clone(),
        unsupported_packs_list: false,
        fail_packs_list_backend: false,
        fail_get_pack_path: None,
        prefix_leading_slash: true,
    };
    let counts_before = env.remote.counts();
    let r_meta = verify_volume(
        &env.data_dir,
        &leading_slash_store,
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    let counts_after = env.remote.counts();
    assert!(r_meta.ok, "metadata verify failed: {:?}", r_meta.errors);
    assert_eq!(r_meta.packs_checked, 5);
    assert_eq!(
        counts_after.exists - counts_before.exists,
        0,
        "metadata verify with > 2 Packs must not call exists()"
    );
    assert_eq!(
        counts_after.list - counts_before.list,
        2,
        "metadata verify must issue 1 lease list + 1 packs/ list"
    );

    // 2. When `list("packs/")` returns Unsupported, metadata verify falls back to `exists()`.
    let unsupported_store = PackListModeStore {
        inner: env.remote.clone(),
        unsupported_packs_list: true,
        fail_packs_list_backend: false,
        fail_get_pack_path: None,
        prefix_leading_slash: false,
    };
    let exists_before_fb = env.remote.counts().exists;
    let r_fb = verify_volume(
        &env.data_dir,
        &unsupported_store,
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(r_fb.ok, "fallback verify failed: {:?}", r_fb.errors);
    assert_eq!(r_fb.packs_checked, 5);
    assert_eq!(env.remote.counts().exists - exists_before_fb, 5);

    // 3. Transient `RemoteError::Backend` on `list("packs/")` (metadata mode) and `get()`
    //    (`--full` mode) must record only in `errors` without polluting `missing_packs`,
    //    `corrupt_packs`, or `packs_checked`.
    let list_backend_err_store = PackListModeStore {
        inner: env.remote.clone(),
        unsupported_packs_list: false,
        fail_packs_list_backend: true,
        fail_get_pack_path: None,
        prefix_leading_slash: false,
    };
    let r_list_err = verify_volume(
        &env.data_dir,
        &list_backend_err_store,
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(!r_list_err.ok);
    assert!(!r_list_err.errors.is_empty());
    assert!(r_list_err.missing_packs.is_empty());
    assert!(r_list_err.corrupt_packs.is_empty());
    assert_eq!(r_list_err.packs_checked, 0);

    let failed_get_path = pack_remote_path(packs[2].created_epoch, packs[2].pack_id);
    let get_backend_err_store = PackListModeStore {
        inner: env.remote.clone(),
        unsupported_packs_list: false,
        fail_packs_list_backend: false,
        fail_get_pack_path: Some(failed_get_path),
        prefix_leading_slash: false,
    };
    let r_get_err = verify_volume(
        &env.data_dir,
        &get_backend_err_store,
        env.volume_id,
        &env.keys,
        true,
    )
    .await
    .unwrap();
    assert!(!r_get_err.ok);
    assert!(!r_get_err.errors.is_empty());
    assert!(r_get_err.missing_packs.is_empty());
    assert!(r_get_err.corrupt_packs.is_empty());
    assert_eq!(r_get_err.packs_checked, 4);
    assert_eq!(r_get_err.chunks_verified, 4);

    // 4. Full verify on clean Packs skips `exists()` and verifies all 5 Packs concurrently.
    let exists_before_full = env.remote.counts().exists;
    let r_full_ok = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        true,
    )
    .await
    .unwrap();
    assert!(r_full_ok.ok, "full verify failed: {:?}", r_full_ok.errors);
    assert_eq!(r_full_ok.packs_checked, 5);
    assert_eq!(r_full_ok.chunks_verified, 5);
    assert_eq!(r_full_ok.bytes_verified, total_bytes);
    assert_eq!(
        env.remote.counts().exists - exists_before_full,
        0,
        "--full verify must skip exists()"
    );

    // 5. Delete Pack #1 remotely, corrupt a Chunk byte in Pack #3, and corrupt Pack #4's
    //    `.bpack` header/footer:
    //    - metadata verify detects the missing Pack via single `list("packs/")`
    //    - `--full` verify skips `exists()`, classifies Pack #1 as missing (`NotFound`),
    //      detects Pack #3's corrupt Chunk, populates `corrupt_packs` for Pack #4, and verifies
    //      the 2 intact Packs.
    let missing_path = pack_remote_path(packs[1].created_epoch, packs[1].pack_id);
    env.remote.delete(&missing_path).await.unwrap();

    let corrupt_chunk_path = pack_remote_path(packs[3].created_epoch, packs[3].pack_id);
    let mut tampered_chunk = env.remote.get(&corrupt_chunk_path).await.unwrap();
    tampered_chunk[70] ^= 0xFF;
    env.remote
        .put(&corrupt_chunk_path, tampered_chunk)
        .await
        .unwrap();

    let corrupt_header_path = pack_remote_path(packs[4].created_epoch, packs[4].pack_id);
    let mut tampered_header = env.remote.get(&corrupt_header_path).await.unwrap();
    tampered_header[0] ^= 0xFF;
    env.remote
        .put(&corrupt_header_path, tampered_header)
        .await
        .unwrap();

    let exists_before_meta_err = env.remote.counts().exists;
    let r_meta_err = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(!r_meta_err.ok);
    assert_eq!(r_meta_err.packs_checked, 5);
    assert_eq!(r_meta_err.missing_packs, vec![missing_path.clone()]);
    assert_eq!(env.remote.counts().exists - exists_before_meta_err, 0);

    let exists_before_full_err = env.remote.counts().exists;
    let r_full_err = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        true,
    )
    .await
    .unwrap();
    assert!(!r_full_err.ok);
    assert_eq!(r_full_err.packs_checked, 5);
    assert_eq!(r_full_err.missing_packs, vec![missing_path]);
    assert_eq!(r_full_err.corrupt_packs, vec![corrupt_header_path]);
    assert_eq!(r_full_err.corrupt_chunks.len(), 1);
    assert_eq!(r_full_err.chunks_verified, 2);
    assert_eq!(env.remote.counts().exists - exists_before_full_err, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repack_coalesces_range_gets_runs_on_background_lane_and_preempts_for_foreground() {
    use bottomless_core::remote::{PriorityLimiterConfig, QuotaCostModel, RemoteLane};

    let env = setup_env("gc-coalesced-bg").await;
    let (vfs, lm, packer, rep, pack_gc) = open_services(&env);
    let remote = &env.remote;

    // --- Part 1: Coalesced GC repack Range-GET counts + Background lane
    //             (with Lease verification staying on Foreground lane) ---
    // Create 2 sparse Packs, each with 6 kept ~32 KiB files interleaved with 6 dropped ~64 KiB
    // files (< 50% live ratio; each dropped gap is ~64 KiB <= 256 KiB coalesce gap).
    let mut kept_files: Vec<(String, Vec<u8>)> = Vec::new();
    for p_idx in 0..2u8 {
        for f_idx in 0..6u8 {
            let keep_name = format!("p{p_idx}_keep_{f_idx}.bin");
            let keep_data =
                write_chunked_file(&vfs, &keep_name, 10 + p_idx * 30 + f_idx, 32 * 1024);
            kept_files.push((keep_name, keep_data));

            let drop_name = format!("p{p_idx}_drop_{f_idx}.bin");
            write_chunked_file(&vfs, &drop_name, 100 + p_idx * 30 + f_idx, 64 * 1024);
        }
        packer.flush().await.unwrap();
    }
    assert_eq!(vfs.meta_store().list_packs().unwrap().len(), 2);

    // Unlink all dropped files and evict every kept Chunk so Step 2 must download from remote.
    for p_idx in 0..2u8 {
        for f_idx in 0..6u8 {
            vfs.unlink(ROOT_INODE, format!("p{p_idx}_drop_{f_idx}.bin").as_bytes())
                .unwrap();
        }
    }
    for (name, _) in &kept_files {
        let attr = vfs.lookup(ROOT_INODE, name.as_bytes()).unwrap();
        for ext in vfs.meta_store().read_extents(attr.inode).unwrap() {
            if let Some(cid) = ext.chunk_id {
                let _ = vfs.local_cache().evict_clean_chunk(&cid).unwrap();
                assert!(!vfs.local_cache().is_chunk_cached(&cid));
            }
        }
    }

    // Take snapshot S1 so Part 2 exercises full retained-snapshot + .bwal reads.
    rep.force_snapshot().await.unwrap();

    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 10_000);
    remote.enable_op_recording(true);
    remote.clear_recorded_ops();

    let report = pack_gc.run(false).await.unwrap();
    assert_eq!(report.packs_compacted, 2);
    assert_eq!(report.new_packs_created, 1);
    assert_eq!(report.chunks_migrated, 12);

    let ops_part1 = remote.recorded_ops();
    let lease_ops: Vec<_> = ops_part1
        .iter()
        .filter(|op| op.path.starts_with(LEASE_REMOTE_PREFIX))
        .collect();
    assert!(
        !lease_ops.is_empty(),
        "expected uncached Lease verification calls during GC Step 1"
    );
    assert!(
        lease_ops.iter().all(|op| op.lane == RemoteLane::Foreground),
        "meta/leases/ verification calls must stay on RemoteLane::Foreground (got {lease_ops:?})"
    );
    let range_gets: Vec<_> = ops_part1.iter().filter(|op| op.op == "get_range").collect();
    assert_eq!(
        range_gets.len(),
        2,
        "12 evicted Chunks across 2 Packs must coalesce into exactly 2 Range-GETs (got {range_gets:?})"
    );
    assert!(
        range_gets
            .iter()
            .all(|op| op.lane == RemoteLane::Background),
        "all GC repack Range-GETs must run on RemoteLane::Background (got {range_gets:?})"
    );

    // Verify every repacked file hydrates from P_new byte-for-byte identical.
    for (name, expected) in &kept_files {
        let attr = vfs.lookup(ROOT_INODE, name.as_bytes()).unwrap();
        let fh = vfs.open(attr.inode, OpenFlags::READ).unwrap().fh;
        let got = vfs.read_async(fh, 0, expected.len() as u32).await.unwrap();
        vfs.release(fh).unwrap();
        assert_eq!(&got, expected);
    }

    // --- Part 2: Retained-snapshot (.bsnap, .manifest.json.enc, .bwal) & orphan-sweep `packs/`
    //             listing run on RemoteLane::Background ---
    let orphan_id = PackId::new_v7_at_ns(env.clock.now_ns() - DEFAULT_GC_MIN_PACK_AGE_NS - 10_000);
    let orphan_path = pack_remote_path(lm.local_epoch(), orphan_id);
    let dummy_chunk = vec![7u8; 4096];
    let dummy_cid = env.keys.chunk_id(&dummy_chunk);
    let enc = encode_pack(&env.keys, orphan_id, &[(dummy_cid, &dummy_chunk)]).unwrap();
    remote.put(&orphan_path, enc.bytes).await.unwrap();

    remote.clear_recorded_ops();
    let sweep_report = pack_gc.run(true).await.unwrap();
    assert_eq!(sweep_report.orphans_swept, 1);

    let ops_part2 = remote.recorded_ops();
    let packs_list_ops: Vec<_> = ops_part2
        .iter()
        .filter(|op| op.op == "list" && op.path == "packs/")
        .collect();
    assert!(!packs_list_ops.is_empty());
    assert!(
        packs_list_ops
            .iter()
            .all(|op| op.lane == RemoteLane::Background),
        "GC orphan sweep packs/ list must run on RemoteLane::Background (got {packs_list_ops:?})"
    );
    let snap_and_wal_ops: Vec<_> = ops_part2
        .iter()
        .filter(|op| op.path.starts_with("meta/epochs/"))
        .collect();
    assert!(
        !snap_and_wal_ops.is_empty(),
        "expected retained-snapshot/bwal reads during orphan sweep"
    );
    assert!(
        snap_and_wal_ops
            .iter()
            .all(|op| op.lane == RemoteLane::Background),
        "all GC retained-snapshot/bwal reads must run on RemoteLane::Background (got {snap_and_wal_ops:?})"
    );

    // --- Part 3: Foreground Hydrate preempts queued GC repack Range-GETs in PriorityHttpTransport ---
    let mut p34_kept_names = Vec::new();
    for p_idx in 3..5u8 {
        let keep_name = format!("preempt_p{p_idx}_keep.bin");
        write_chunked_file(&vfs, &keep_name, 200 + p_idx, 32 * 1024);
        write_chunked_file(
            &vfs,
            &format!("preempt_p{p_idx}_drop.bin"),
            210 + p_idx,
            96 * 1024,
        );
        packer.flush().await.unwrap();
        vfs.unlink(ROOT_INODE, format!("preempt_p{p_idx}_drop.bin").as_bytes())
            .unwrap();
        p34_kept_names.push(keep_name);
    }

    // Advance clock > 24h BEFORE creating `fg_preempt.bin` so only the 2 sparse Packs (`P_3`,
    // `P_4`) are selected for compaction (total aged small Packs = 3 < `min_small_packs = 4`,
    // and `P_fg` is fresh with age 0).
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 10_000);

    // Create a dedicated foreground file in its own fresh Pack so GC will NOT compact it.
    let fg_data = write_chunked_file(&vfs, "fg_preempt.bin", 250, 64 * 1024);
    packer.flush().await.unwrap();
    let fg_attr = vfs.lookup(ROOT_INODE, b"fg_preempt.bin").unwrap();
    let fg_cid = vfs.meta_store().read_extents(fg_attr.inode).unwrap()[0]
        .chunk_id
        .unwrap();
    let fg_loc = vfs
        .meta_store()
        .get_chunk_location(&fg_cid)
        .unwrap()
        .unwrap();
    let fg_pack_path = pack_remote_path(fg_loc.created_epoch, fg_loc.pack_id);

    // Evict P3/P4 kept chunks and the foreground chunk so all require remote Range-GETs.
    for name in &p34_kept_names {
        let attr = vfs.lookup(ROOT_INODE, name.as_bytes()).unwrap();
        for ext in vfs.meta_store().read_extents(attr.inode).unwrap() {
            if let Some(cid) = ext.chunk_id {
                let _ = vfs.local_cache().evict_clean_chunk(&cid).unwrap();
            }
        }
    }
    let _ = vfs.local_cache().evict_clean_chunk(&fg_cid).unwrap();
    assert!(!vfs.local_cache().is_chunk_cached(&fg_cid));

    // 400 ms token refill interval gives ~399 ms scheduling margin while completing in < 1s.
    let dispatched = remote
        .set_get_range_priority_limiter(Some(PriorityLimiterConfig {
            requests_per_sec: 2.5,
            burst_capacity: 1.0,
            max_retries: 0,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            cost_model: QuotaCostModel::Uniform,
            recovery_rate_per_sec: 0.0,
        }))
        .unwrap();

    let gc_task = {
        let gc = pack_gc.clone();
        tokio::spawn(async move { gc.run(false).await })
    };

    // Deterministically wait until the second concurrent GC repack Range-GET is actually queued in
    // `PriorityHttpTransport`'s `bg_waiters` (zero sleep race).
    tokio::time::timeout(
        Duration::from_secs(5),
        remote.wait_for_bg_limiter_waiters(1),
    )
    .await
    .expect("timed out waiting for GC repack Range-GET to enqueue in PriorityHttpTransport");

    // Issue foreground demand Hydrate while GC's second Range-GET is queued in `bg_waiters`.
    vfs.hydrator().unwrap().hydrate_chunk(fg_cid).await.unwrap();
    let gc_res = gc_task.await.unwrap().unwrap();
    assert_eq!(gc_res.packs_compacted, 2);

    remote.set_get_range_priority_limiter(None);
    let order = dispatched.lock().clone();
    assert_eq!(
        order.len(),
        3,
        "expected 2 GC repack + 1 foreground dispatch (order: {order:?})"
    );
    assert_eq!(order[0].1, RemoteLane::Background);
    assert_eq!(
        order[1],
        (fg_pack_path, RemoteLane::Foreground),
        "foreground demand Hydrate MUST preempt queued GC repack Range-GETs (order: {order:?})"
    );
    assert_eq!(order[2].1, RemoteLane::Background);

    let fh = vfs.open(fg_attr.inode, OpenFlags::READ).unwrap().fh;
    let got_fg = vfs.read_async(fh, 0, fg_data.len() as u32).await.unwrap();
    vfs.release(fh).unwrap();
    assert_eq!(got_fg, fg_data);
}

#[tokio::test]
async fn repack_local_reads_bypass_ram_cache_with_zero_hot_eviction() {
    use bottomless_core::local_cache::{DATA_CACHE_SHARDS, DEFAULT_CHUNK_DATA_CACHE_BYTES};

    let env = setup_env("gc-ram-bypass").await;
    let (vfs, _lm, packer, _rep, pack_gc) = open_services(&env);

    // Create a sparse Pack (< 50% live): 1 kept Chunk (`cold_keep.bin`) + 2 dropped files.
    let kept_data = write_chunked_file(&vfs, "cold_keep.bin", 41, 128 * 1024);
    write_chunked_file(&vfs, "cold_drop_1.bin", 42, 256 * 1024);
    write_chunked_file(&vfs, "cold_drop_2.bin", 43, 256 * 1024);
    packer.flush().await.unwrap();

    vfs.unlink(ROOT_INODE, b"cold_drop_1.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"cold_drop_2.bin").unwrap();

    let kept_attr = vfs.lookup(ROOT_INODE, b"cold_keep.bin").unwrap();
    let kept_cids: Vec<_> = vfs
        .meta_store()
        .read_extents(kept_attr.inode)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(!kept_cids.is_empty());
    let cold_cid = kept_cids[0];

    // Drop the kept Chunk from RAM + FD caches while keeping it on disk in Local Cache.
    vfs.local_cache().trim_memory(true);
    assert!(vfs.local_cache().is_chunk_cached(&cold_cid));
    assert!(vfs.local_cache().get_cached_chunk_arc(&cold_cid).is_none());
    assert!(!vfs.local_cache().fd_cache().contains(&cold_cid));

    // Flush access times and record `cold_cid`'s `last_access_ns` in `local.db`.
    vfs.local_cache()
        .flush_access_times(env.clock.now_ns())
        .unwrap();
    let local_conn = open_local_db(&env.data_dir.join("local.db")).unwrap();
    let before_access: i64 = local_conn
        .query_row(
            "SELECT last_access_ns FROM local_chunks WHERE chunk_id = ?1",
            [cold_cid.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();

    // Fill `cold_cid`'s exact RAM-cache shard (`16 MiB` = `8 * 2 MiB`) with hot Chunks so any
    // RAM-cache insertion of `cold_cid` during GC repack would immediately evict a hot Chunk.
    let target_shard = (cold_cid.as_bytes()[0] as usize) & (DATA_CACHE_SHARDS - 1);
    let per_shard_budget = DEFAULT_CHUNK_DATA_CACHE_BYTES / DATA_CACHE_SHARDS;
    const HOT_CHUNK_BYTES: usize = 2 * 1024 * 1024;
    let hot_count = per_shard_budget / HOT_CHUNK_BYTES;
    assert_eq!(hot_count * HOT_CHUNK_BYTES, per_shard_budget);

    let mut hot_cids = Vec::with_capacity(hot_count);
    let mut seed: u64 = 1;
    let mut buf = vec![0xA5u8; HOT_CHUNK_BYTES];
    while hot_cids.len() < hot_count {
        buf[..8].copy_from_slice(&seed.to_le_bytes());
        seed += 1;
        let cid = env.keys.chunk_id(&buf);
        if ((cid.as_bytes()[0] as usize) & (DATA_CACHE_SHARDS - 1)) == target_shard {
            vfs.local_cache()
                .write_clean_chunk(cid, &buf, false, env.clock.now_ns())
                .unwrap();
            assert!(vfs.local_cache().get_cached_chunk_arc(&cid).is_some());
            hot_cids.push(cid);
        }
    }

    // Advance clock > 24h and run Pack GC compaction (reads `cold_cid` from local disk).
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 10_000);
    env.remote.reset_counts();
    let report = pack_gc.run(false).await.unwrap();
    assert_eq!(report.packs_compacted, 1);
    assert_eq!(report.new_packs_created, 1);
    assert_eq!(report.chunks_migrated, kept_cids.len());
    assert_eq!(
        env.remote.counts().get_range,
        0,
        "GC repack must read locally cached cold Chunk from disk without remote Range-GET"
    );

    // Cold Chunk must NOT have been inserted into RAM cache or FD cache, and its `last_access_ns`
    // must remain completely untouched.
    assert!(
        vfs.local_cache().get_cached_chunk_arc(&cold_cid).is_none(),
        "Pack GC local read must bypass hot RAM Chunk cache insertion"
    );
    assert!(
        !vfs.local_cache().fd_cache().contains(&cold_cid),
        "Pack GC local read must not pollute ChunkFdCache"
    );
    vfs.local_cache()
        .flush_access_times(env.clock.now_ns())
        .unwrap();
    let after_access: i64 = local_conn
        .query_row(
            "SELECT last_access_ns FROM local_chunks WHERE chunk_id = ?1",
            [cold_cid.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        before_access, after_access,
        "Pack GC local read must leave last_access_ns untouched"
    );

    // ZERO hot RAM-cache evictions: every single hot Chunk in `target_shard` must still be hot!
    for (idx, hot_cid) in hot_cids.iter().enumerate() {
        assert!(
            vfs.local_cache().get_cached_chunk_arc(hot_cid).is_some(),
            "hot RAM Chunk #{idx} in shard {target_shard} was unexpectedly evicted by Pack GC repack"
        );
    }

    // Repacked file still reads back byte-for-byte identical.
    let fh = vfs.open(kept_attr.inode, OpenFlags::READ).unwrap().fh;
    let got = vfs.read_async(fh, 0, kept_data.len() as u32).await.unwrap();
    vfs.release(fh).unwrap();
    assert_eq!(got, kept_data);
}

fn recorded_get_paths(remote: &FaultInjectingRemoteStore) -> Vec<String> {
    remote
        .recorded_ops()
        .into_iter()
        .filter(|op| op.op == "get")
        .map(|op| op.path)
        .collect()
}

#[tokio::test]
async fn gc_step6_and_orphan_sweep_zero_replay_authenticated_pack_refs_and_local_cache() {
    let env = setup_env("gc-opt17-zero-replay").await;
    let e1_holder;
    let p_snap;
    let p_bwal;

    // 1. Epoch 1: write `P_snap` -> snapshot S1, then write `P_bwal` -> `.bwal` v2 #1.
    {
        let vfs = Arc::new(
            LocalVfs::open_with_keys(&env.data_dir, env.keys.clone(), env.clock.clone()).unwrap(),
        );
        let lm = Arc::new(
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
            .with_lease_manager(lm.clone()),
        );
        let rep = Arc::new(Replicator::new(
            vfs.clone(),
            env.remote.clone(),
            lm.clone(),
            ReplicatorConfig {
                retry_base_backoff: Duration::ZERO,
                ..Default::default()
            },
        ));
        e1_holder = lm.local_holder_id();
        write_chunked_file(&vfs, "keep_snap.bin", 201, 64 * 1024);
        write_chunked_file(&vfs, "drop_snap.bin", 202, 128 * 1024);
        packer.flush().await.unwrap();
        let packs = vfs.meta_store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        p_snap = packs[0];
        assert_eq!(
            rep.force_snapshot().await.unwrap().snapshot_uploaded,
            Some(1)
        );

        write_chunked_file(&vfs, "bwal_only.bin", 203, 64 * 1024);
        packer.flush().await.unwrap();
        let packs2 = vfs.meta_store().list_packs().unwrap();
        assert_eq!(packs2.len(), 2);
        p_bwal = packs2
            .into_iter()
            .find(|p| p.pack_id != p_snap.pack_id)
            .unwrap();
        assert_eq!(rep.flush().await.unwrap().bwal_uploaded, Some(1));
    }

    // 2. Restore into Epoch 2 so Epoch 1's snapshot S1 + `.bwal` #1 remain retained as an
    //    older-epoch generation that Step 6 MUST inspect without downloading `.db.zst.enc`.
    let restore_tmp = tempdir().unwrap();
    let e2_data = restore_tmp.path().join("e2-data");
    let mut r_opts =
        RestoreOptions::new("gc-opt17-e2", "memory://").with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(e2_data.clone());
    r_opts.settle_window = Duration::ZERO;
    let r_rep = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(r_rep.new_epoch, 2);

    let vfs2 =
        Arc::new(LocalVfs::open_with_keys(&e2_data, env.keys.clone(), env.clock.clone()).unwrap());
    let lm2 = Arc::new(
        LeaseManager::open(
            &e2_data,
            env.remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap(),
    );
    let rep2 = Arc::new(Replicator::new(
        vfs2.clone(),
        env.remote.clone(),
        lm2.clone(),
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            online_checkpoint_interval_ns: i64::MAX,
            // Retain 3 so Epoch 1 snapshots are not pruned yet when we take 1 extra Epoch 2 snapshot.
            retain_snapshots: 3,
            ..Default::default()
        },
    ));
    let gc2 = Arc::new(PackGc::new(
        vfs2.clone(),
        env.remote.clone(),
        lm2.clone(),
        rep2.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));

    // Delete `drop_snap.bin`, compact `p_snap` in Epoch 2, advance past 24h grace, and take an
    // Epoch 2 snapshot post-dating cutover while Epoch 1's S1 still retains `p_snap`.
    vfs2.unlink(ROOT_INODE, b"drop_snap.bin").unwrap();
    env.clock
        .advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 2_000_000_000);
    let r_compact = gc2.run(false).await.unwrap();
    assert_eq!(r_compact.packs_compacted, 1);

    // Take Epoch 2 snapshot S2 (gen 2) and prune only Epoch 2 gen 1 (leaving Epoch 1 S1 intact)
    // by deleting Epoch 2 gen 1's manifest so current-epoch snapshots strictly post-date cutover.
    rep2.force_snapshot().await.unwrap();
    env.remote
        .delete(&snapshot_manifest_path(2, r_rep.new_holder_id, 1))
        .await
        .unwrap();

    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 2_000_000_000);

    // 3. Step 6 Run 1: MUST defer `p_snap` because Epoch 1 S1 references it, with ZERO `.bsnap`
    //    downloads (authenticated manifest + `.bwal` v2 #1 downloaded once and cached in local.db).
    env.remote.enable_op_recording(true);
    env.remote.clear_recorded_ops();
    let r_s6_1 = gc2.run(false).await.unwrap();
    let gets_run1 = recorded_get_paths(&env.remote);
    assert_eq!(r_s6_1.packs_deleted, 0);
    assert!(r_s6_1.packs_deferred_by_snapshot_barrier >= 1);
    assert!(
        env.remote
            .exists(&pack_remote_path(p_snap.created_epoch, p_snap.pack_id))
            .await
            .unwrap(),
        "P_snap referenced by Epoch 1 S1 must not be deleted"
    );
    assert!(
        !gets_run1.iter().any(|p| p.ends_with(".db.zst.enc")),
        "Step 6 fast path must not download retained .bsnap payloads: {gets_run1:?}"
    );
    let e1_bwal_path = bwal_remote_path(1, e1_holder, 1, 1);
    assert_eq!(
        gets_run1
            .iter()
            .filter(|p| p.as_str() == e1_bwal_path)
            .count(),
        1,
        "uncached Epoch 1 .bwal v2 #1 should be downloaded once on first inspection"
    );

    // 4. Step 6 Run 2: MUST reuse `local.db` cache with ZERO `.bsnap` AND ZERO `.bwal` downloads!
    env.remote.clear_recorded_ops();
    let r_s6_2 = gc2.run(false).await.unwrap();
    let gets_run2 = recorded_get_paths(&env.remote);
    assert_eq!(r_s6_2.packs_deleted, 0);
    assert!(r_s6_2.packs_deferred_by_snapshot_barrier >= 1);
    assert!(
        !gets_run2.iter().any(|p| p.ends_with(".db.zst.enc")),
        "cached Step 6 must not download .bsnap: {gets_run2:?}"
    );
    assert!(
        !gets_run2.iter().any(|p| p.ends_with(".bwal")),
        "cached Step 6 must not re-download immutable .bwal objects: {gets_run2:?}"
    );

    // 5. Orphan sweep: remove `p_bwal` from Epoch 2 local `meta.db` and plant an aged orphan;
    //    `p_bwal` MUST be preserved (via cached Epoch 1 `.bwal` v2 #1) with ZERO `.bsnap` downloads,
    //    while `p_orphan` is swept.
    {
        let meta_conn = open_meta_db(&e2_data.join("meta.db")).unwrap();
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
    let orphan_id = PackId::new_v7_at_ns(env.clock.now_ns() - DEFAULT_GC_MIN_PACK_AGE_NS - 10_000);
    let orphan_path = pack_remote_path(2, orphan_id);
    let dummy = vec![7u8; 4096];
    let enc_orphan =
        encode_pack(&env.keys, orphan_id, &[(env.keys.chunk_id(&dummy), &dummy)]).unwrap();
    env.remote
        .put(&orphan_path, enc_orphan.bytes)
        .await
        .unwrap();

    env.remote.clear_recorded_ops();
    let r_sweep = gc2.run(true).await.unwrap();
    let gets_sweep = recorded_get_paths(&env.remote);
    assert_eq!(r_sweep.orphans_swept, 1);
    assert!(
        !env.remote.exists(&orphan_path).await.unwrap(),
        "unreferenced aged orphan must be swept"
    );
    assert!(
        env.remote
            .exists(&pack_remote_path(p_bwal.created_epoch, p_bwal.pack_id))
            .await
            .unwrap(),
        "P_bwal referenced by Epoch 1 .bwal v2 must be preserved"
    );
    assert!(
        !gets_sweep.iter().any(|p| p.ends_with(".db.zst.enc")),
        "orphan sweep fast path must not download .bsnap: {gets_sweep:?}"
    );
    assert!(
        !gets_sweep.iter().any(|p| p.ends_with(".bwal")),
        "orphan sweep must reuse cached .bwal entries from local.db: {gets_sweep:?}"
    );

    // 6. Once Epoch 1 snapshot S1 is removed remotely, Step 6 prunes obsolete Epoch 1 cache
    //    state and unblocks deletion of `p_snap`; if S1 were later re-added, its `.bwal` would
    //    be downloaded fresh because the obsolete cache row was pruned.
    let e1_mpath = snapshot_manifest_path(1, e1_holder, 1);
    let saved_e1_manifest = env.remote.get(&e1_mpath).await.unwrap();
    env.remote.delete(&e1_mpath).await.unwrap();
    let r_final = gc2.run(false).await.unwrap();
    assert_eq!(r_final.packs_deleted, 1);
    assert!(
        !env.remote
            .exists(&pack_remote_path(p_snap.created_epoch, p_snap.pack_id))
            .await
            .unwrap()
    );

    // Re-publish S1's manifest and run orphan sweep to verify through remote GETs that Epoch 1's
    // cache row had been pruned (so `.bwal` #1 is downloaded fresh rather than served from cache).
    env.remote.put(&e1_mpath, saved_e1_manifest).await.unwrap();
    env.remote.clear_recorded_ops();
    let _ = gc2.run(true).await.unwrap();
    let gets_after_prune = recorded_get_paths(&env.remote);
    assert_eq!(
        gets_after_prune
            .iter()
            .filter(|p| p.as_str() == e1_bwal_path)
            .count(),
        1,
        "pruned Epoch 1 cache row should require re-downloading .bwal #1 if S1 reappears"
    );
}

#[tokio::test]
async fn gc_legacy_manifest_and_legacy_bwal_v1_fallback_and_tampered_bwal_v2_abort() {
    let env = setup_env("gc-opt17-legacy-fallback").await;
    let vfs = Arc::new(
        LocalVfs::open_with_keys(&env.data_dir, env.keys.clone(), env.clock.clone()).unwrap(),
    );
    let lm = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            env.remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap(),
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
        .with_lease_manager(lm.clone()),
    );
    let rep = Arc::new(Replicator::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            online_checkpoint_interval_ns: i64::MAX,
            ..Default::default()
        },
    ));
    let pack_gc = Arc::new(PackGc::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        rep.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));

    // 1. Create S1 (`P_base`) and `.bwal` #1 (`P_bwal`), then rewrite both remote objects into
    //    genuine legacy format (manifest with `referenced_pack_ids = None`, `.bwal` v1).
    write_chunked_file(&vfs, "base.bin", 211, 64 * 1024);
    packer.flush().await.unwrap();
    rep.force_snapshot().await.unwrap();

    write_chunked_file(&vfs, "wal_pack.bin", 212, 64 * 1024);
    packer.flush().await.unwrap();
    rep.flush().await.unwrap();

    let epoch = lm.local_epoch();
    let holder = lm.local_holder_id();
    let m1_path = snapshot_manifest_path(epoch, holder, 1);
    let m1_raw = env.remote.get(&m1_path).await.unwrap();
    let mut legacy_manifest = SnapshotManifest::decrypt(&m1_path, &m1_raw, &env.keys).unwrap();
    legacy_manifest.referenced_pack_ids = None;
    let (_, legacy_m1_bytes) = legacy_manifest.encrypt(&env.keys).unwrap();
    env.remote.put(&m1_path, legacy_m1_bytes).await.unwrap();

    // Re-encode `.bwal` #1 as legacy v1 from the exact committed WAL frames on disk.
    let wal_bytes = std::fs::read(env.data_dir.join("meta.db-wal")).unwrap();
    let parsed_wal = parse_sqlite_wal(&wal_bytes).unwrap().unwrap();
    let (legacy_bwal1, _) = encode_bwal(
        &env.keys,
        &env.volume_id,
        epoch,
        &holder,
        1,
        1,
        &parsed_wal.header,
        &parsed_wal.committed_frames,
        parsed_wal.last_commit_db_size,
    )
    .unwrap();
    let bwal1_path = bwal_remote_path(epoch, holder, 1, 1);
    env.remote.put(&bwal1_path, legacy_bwal1).await.unwrap();
    assert_eq!(
        decode_bwal(
            &env.keys,
            &env.volume_id,
            epoch,
            &holder,
            1,
            1,
            &env.remote.get(&bwal1_path).await.unwrap()
        )
        .unwrap()
        .referenced_pack_ids,
        None
    );

    let packs = vfs.meta_store().list_packs().unwrap();
    assert_eq!(packs.len(), 2);
    let p_bwal = packs[1];
    let p_bwal_path = pack_remote_path(p_bwal.created_epoch, p_bwal.pack_id);

    // Drop `p_bwal` from local `meta.db` and age > 24h so ONLY retained S1's legacy `.bwal` v1
    // references `p_bwal`.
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

    let plant_orphan = |seed: u8, now_ns: i64| {
        let oid = PackId::new_v7_at_ns(now_ns - DEFAULT_GC_MIN_PACK_AGE_NS - 10_000);
        let opath = pack_remote_path(epoch, oid);
        let data = vec![seed; 4096];
        let enc = encode_pack(&env.keys, oid, &[(env.keys.chunk_id(&data), &data)]).unwrap();
        (opath, enc.bytes)
    };

    // 2. First orphan sweep MUST fall back to full `.bsnap` + `.bwal` v1 replay, preserve
    //    `p_bwal`, sweep `orphan1`, and persist immutable results into `local.db`.
    let (orphan1_path, orphan1_bytes) = plant_orphan(1, env.clock.now_ns());
    env.remote.put(&orphan1_path, orphan1_bytes).await.unwrap();

    env.remote.enable_op_recording(true);
    env.remote.clear_recorded_ops();
    let r1 = pack_gc.run(true).await.unwrap();
    let gets_r1 = recorded_get_paths(&env.remote);
    assert_eq!(r1.orphans_swept, 1);
    assert!(!env.remote.exists(&orphan1_path).await.unwrap());
    assert!(
        env.remote.exists(&p_bwal_path).await.unwrap(),
        "legacy fallback replay must preserve Pack referenced only by legacy .bwal v1"
    );
    let bsnap1_path = snapshot_data_path(epoch, holder, 1);
    assert!(
        gets_r1.iter().any(|p| p == &bsnap1_path),
        "legacy manifest without referenced_pack_ids must fall back to .bsnap download: {gets_r1:?}"
    );
    assert!(
        gets_r1.iter().any(|p| p == &bwal1_path),
        "legacy fallback must replay legacy .bwal v1: {gets_r1:?}"
    );

    // 3. Second orphan sweep MUST reuse cached legacy results from `local.db` with ZERO `.bsnap`
    //    and ZERO `.bwal` downloads while still preserving `p_bwal` and sweeping `orphan2`.
    let (orphan2_path, orphan2_bytes) = plant_orphan(2, env.clock.now_ns());
    env.remote.put(&orphan2_path, orphan2_bytes).await.unwrap();

    env.remote.clear_recorded_ops();
    let r2 = pack_gc.run(true).await.unwrap();
    let gets_r2 = recorded_get_paths(&env.remote);
    assert_eq!(r2.orphans_swept, 1);
    assert!(!env.remote.exists(&orphan2_path).await.unwrap());
    assert!(env.remote.exists(&p_bwal_path).await.unwrap());
    assert!(
        !gets_r2
            .iter()
            .any(|p| p.ends_with(".db.zst.enc") || p.ends_with(".bwal")),
        "second sweep must serve cached legacy snapshot & .bwal from local.db: {gets_r2:?}"
    );

    // 4. Ship a new `.bwal` v2 (#2), tamper its ciphertext remotely, plant `orphan3`, and verify
    //    orphan sweep aborts conservatively with `RetainedSnapshotError` and ZERO remote DELETEs.
    write_chunked_file(&vfs, "after_v2.bin", 213, 64 * 1024);
    packer.flush().await.unwrap();
    let w2 = rep.flush().await.unwrap();
    let bwal2_seq = w2.bwal_uploaded.unwrap();
    assert_eq!(bwal2_seq, 2);
    let bwal2_path = bwal_remote_path(epoch, holder, 1, bwal2_seq);
    let mut bad_bwal2 = env.remote.get(&bwal2_path).await.unwrap();
    let tail_idx = bad_bwal2.len() - 1;
    bad_bwal2[tail_idx] ^= 0xFF;
    env.remote.put(&bwal2_path, bad_bwal2).await.unwrap();

    let (orphan3_path, orphan3_bytes) = plant_orphan(3, env.clock.now_ns());
    env.remote.put(&orphan3_path, orphan3_bytes).await.unwrap();

    let deletes_before = env.remote.counts().delete;
    let err = pack_gc.run(true).await.unwrap_err();
    assert!(
        matches!(err, GcError::RetainedSnapshotError(_)),
        "tampered .bwal v2 must abort GC conservatively with RetainedSnapshotError, got {err:?}"
    );
    assert_eq!(env.remote.counts().delete, deletes_before);
    assert!(env.remote.exists(&orphan3_path).await.unwrap());
}

#[tokio::test]
async fn gc_modern_manifest_with_legacy_bwal_v1_falls_back_and_preserves_pack() {
    let env = setup_env("gc-opt17-modern-manifest-legacy-bwal").await;
    let vfs = Arc::new(
        LocalVfs::open_with_keys(&env.data_dir, env.keys.clone(), env.clock.clone()).unwrap(),
    );
    let lm = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            env.remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap(),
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
        .with_lease_manager(lm.clone()),
    );
    let rep = Arc::new(Replicator::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            online_checkpoint_interval_ns: i64::MAX,
            ..Default::default()
        },
    ));
    let pack_gc = Arc::new(PackGc::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        rep.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));

    // 1. Create a modern S1 (`SnapshotManifest::referenced_pack_ids == Some(...)`) and `.bwal` #1,
    //    then replace ONLY `.bwal` #1 with a legacy `.bwal` v1 (`referenced_pack_ids == None`).
    write_chunked_file(&vfs, "base_modern.bin", 221, 64 * 1024);
    packer.flush().await.unwrap();
    rep.force_snapshot().await.unwrap();

    write_chunked_file(&vfs, "legacy_wal_only.bin", 222, 64 * 1024);
    packer.flush().await.unwrap();
    rep.flush().await.unwrap();

    let epoch = lm.local_epoch();
    let holder = lm.local_holder_id();
    let m1_path = snapshot_manifest_path(epoch, holder, 1);
    let m1_manifest = SnapshotManifest::decrypt(
        &m1_path,
        &env.remote.get(&m1_path).await.unwrap(),
        &env.keys,
    )
    .unwrap();
    assert!(
        m1_manifest.referenced_pack_ids.is_some(),
        "S1 manifest must remain modern (Some(referenced_pack_ids))"
    );

    let wal_bytes = std::fs::read(env.data_dir.join("meta.db-wal")).unwrap();
    let parsed_wal = parse_sqlite_wal(&wal_bytes).unwrap().unwrap();
    let (legacy_bwal1, _) = encode_bwal(
        &env.keys,
        &env.volume_id,
        epoch,
        &holder,
        1,
        1,
        &parsed_wal.header,
        &parsed_wal.committed_frames,
        parsed_wal.last_commit_db_size,
    )
    .unwrap();
    let bwal1_path = bwal_remote_path(epoch, holder, 1, 1);
    env.remote.put(&bwal1_path, legacy_bwal1).await.unwrap();

    let packs = vfs.meta_store().list_packs().unwrap();
    assert_eq!(packs.len(), 2);
    let p_bwal = packs[1];
    let p_bwal_path = pack_remote_path(p_bwal.created_epoch, p_bwal.pack_id);

    // Drop `p_bwal` from local `meta.db` and age > 24h so ONLY the legacy `.bwal` v1 references it.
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

    // 2. First orphan sweep sees modern manifest + legacy `.bwal` v1 -> MUST fall back to `.bsnap`
    //    + `.bwal` replay, preserve `p_bwal`, and sweep an aged unreferenced orphan.
    let orphan_id = PackId::new_v7_at_ns(env.clock.now_ns() - DEFAULT_GC_MIN_PACK_AGE_NS - 10_000);
    let orphan_path = pack_remote_path(epoch, orphan_id);
    let dummy = vec![9u8; 4096];
    let enc_orphan =
        encode_pack(&env.keys, orphan_id, &[(env.keys.chunk_id(&dummy), &dummy)]).unwrap();
    env.remote
        .put(&orphan_path, enc_orphan.bytes)
        .await
        .unwrap();

    env.remote.enable_op_recording(true);
    env.remote.clear_recorded_ops();
    let r1 = pack_gc.run(true).await.unwrap();
    let gets_r1 = recorded_get_paths(&env.remote);
    assert_eq!(r1.orphans_swept, 1);
    assert!(!env.remote.exists(&orphan_path).await.unwrap());
    assert!(
        env.remote.exists(&p_bwal_path).await.unwrap(),
        "modern manifest + legacy .bwal v1 fallback must preserve Pack referenced in .bwal v1"
    );
    let bsnap1_path = snapshot_data_path(epoch, holder, 1);
    assert!(
        gets_r1.iter().any(|p| p == &bsnap1_path),
        "encountering legacy .bwal v1 under a modern manifest must fall back to .bsnap replay: {gets_r1:?}"
    );

    // 3. Subsequent sweep reuses cached results from `local.db` with ZERO `.bsnap`/`.bwal` GETs.
    let orphan2_id = PackId::new_v7_at_ns(env.clock.now_ns() - DEFAULT_GC_MIN_PACK_AGE_NS - 20_000);
    let orphan2_path = pack_remote_path(epoch, orphan2_id);
    let dummy2 = vec![10u8; 4096];
    let enc_orphan2 = encode_pack(
        &env.keys,
        orphan2_id,
        &[(env.keys.chunk_id(&dummy2), &dummy2)],
    )
    .unwrap();
    env.remote
        .put(&orphan2_path, enc_orphan2.bytes)
        .await
        .unwrap();

    env.remote.clear_recorded_ops();
    let r2 = pack_gc.run(true).await.unwrap();
    let gets_r2 = recorded_get_paths(&env.remote);
    assert_eq!(r2.orphans_swept, 1);
    assert!(!env.remote.exists(&orphan2_path).await.unwrap());
    assert!(env.remote.exists(&p_bwal_path).await.unwrap());
    assert!(
        !gets_r2
            .iter()
            .any(|p| p.ends_with(".db.zst.enc") || p.ends_with(".bwal")),
        "cached legacy .bwal v1 replay results must avoid re-downloading .bsnap/.bwal: {gets_r2:?}"
    );
}

/// LD-04: Verify History-Aware Rewriting (HAR) fragmentation scoring prioritizes fragmented Packs
/// (even when `live_raw_bytes / payload_raw_bytes >= 50%`, combining dead bytes + intra-Pack holes
/// + cross-Pack file scatter), restores contiguous `(parent_inode, inode, logical_offset)`
/// locality in `P_new`, preserves zero `Local Cache` LRU pollution, enforces the retained-snapshot
/// barrier, and halts with zero remote deletes when the `Lease` is fenced before Step 6 `DELETE`.
#[tokio::test]
async fn har_gc_fragmentation_scoring_prioritizes_fragmented_packs_preserving_snapshot_barrier_and_lease_fencing()
 {
    use bottomless_core::gc::har_fragmentation_score;
    use bottomless_core::lease::acquire_next_epoch;

    let env = setup_env("har_gc_frag").await;
    let (vfs, lm, packer, replicator, _default_gc) = open_services(&env);

    // 1. Pack `P_healthy`: 100% live contiguous file (HAR score == 0.0 -> never compacted).
    write_chunked_file(&vfs, "healthy.bin", 10, 128 * 1024);
    let p_healthy = packer.flush().await.unwrap().pack_ids[0];

    // 2. Pack `P_fragmented`: `56.25%` live (`>= 50%` live ratio, so live-ratio-only GC would
    //    SKIP it), Swiss-cheesed with interleaved dead gaps (`run_fragmentation == 1.0`) AND all
    //    3 live files scattered across 3 Packs (`K = 3`, `file_scatter_ratio == 2/3`) -> HAR score
    //    `~0.65 >= 0.50`!
    let mut scattered_inodes = Vec::new();
    for idx in 0..3u8 {
        let live_name = format!("scattered_{idx}.bin");
        let (attr, open) = vfs
            .create(
                ROOT_INODE,
                live_name.as_bytes(),
                0o644,
                OpenFlags::WRITE,
                PrincipalId { uid: 0, gid: 0 },
            )
            .unwrap();
        let data = vec![0x30 + idx; 144 * 1024];
        vfs.write(open.fh, 0, &data).unwrap();
        vfs.release(open.fh).unwrap();
        vfs.seal_all_now().unwrap();
        scattered_inodes.push(attr.inode);

        write_chunked_file(&vfs, &format!("frag_dead_{idx}.bin"), 40 + idx, 112 * 1024);
    }
    let p_fragmented = packer.flush().await.unwrap().pack_ids[0];

    // Write sparse-separated extents for each `scattered_{0..3}.bin` into 2 additional Packs so
    // their original `P_fragmented` Chunks remain untouched while each file spans `K = 3` Packs.
    for step in 1..=2u64 {
        for (idx, &ino) in scattered_inodes.iter().enumerate() {
            let rw = vfs
                .open(ino, OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0))
                .unwrap();
            let chunk_data = vec![(0x50 + step * 10 + idx as u64) as u8; 64 * 1024];
            vfs.write(rw.fh, step * 4 * 1024 * 1024, &chunk_data)
                .unwrap();
            vfs.release(rw.fh).unwrap();
        }
        vfs.seal_all_now().unwrap();
        let _ = packer.flush().await.unwrap();
    }

    // Unlink the 3 interleaved dead files inside `P_fragmented`, leaving `432 / 768 = 56.25%` live
    // with interleaved dead gaps (`run_fragmentation == 1.0`) and cross-Pack file scatter (`K = 3`).
    for dead_name in ["frag_dead_0.bin", "frag_dead_1.bin", "frag_dead_2.bin"] {
        vfs.unlink(ROOT_INODE, dead_name.as_bytes()).unwrap();
    }

    // Establish initial snapshot gen 1 referencing `P_fragmented` (tests retained-snapshot barrier).
    replicator.flush().await.unwrap();

    // Advance clock past `min_pack_age_ns` (`24h`).
    env.clock.advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 10_000);

    let pack_target = env.remote.profile().pack_target_bytes;
    let active = vfs
        .meta_store()
        .list_packs_by_state(PACK_STATE_ACTIVE)
        .unwrap();
    let har = vfs
        .meta_store()
        .compute_har_pack_analysis(&[p_healthy, p_fragmented], pack_target)
        .unwrap();
    let healthy_row = active.iter().find(|p| p.pack_id == p_healthy).unwrap();
    let frag_row = active.iter().find(|p| p.pack_id == p_fragmented).unwrap();
    assert!(
        (frag_row.live_raw_bytes as f64) / (frag_row.payload_raw_bytes as f64) >= 0.50,
        "test precondition: P_fragmented must have >= 50% live bytes to prove HAR triggers beyond live-ratio alone"
    );
    let healthy_metrics = har.metrics.get(&p_healthy).unwrap();
    let frag_metrics = har.metrics.get(&p_fragmented).unwrap();
    assert_eq!(
        healthy_metrics.file_scatter_ratio, 0.0,
        "healthy single-Pack file must have 0.0 file_scatter_ratio"
    );
    assert!(
        (frag_metrics.file_scatter_ratio - (2.0 / 3.0)).abs() < 1e-6,
        "3 files each scattered across K=3 Packs must report file_scatter_ratio ~= 2/3 (got {})",
        frag_metrics.file_scatter_ratio
    );
    let healthy_score = har_fragmentation_score(healthy_row, healthy_metrics, pack_target);
    let frag_score = har_fragmentation_score(frag_row, frag_metrics, pack_target);
    assert_eq!(healthy_score, 0.0, "healthy contiguous Pack must score 0.0");
    assert!(
        frag_score >= 0.50,
        "Swiss-cheesed scattered Pack must meet HAR threshold >= 0.50 (got {frag_score}, metrics={frag_metrics:?})"
    );

    // Run `PackGc` with `min_small_packs: 100` (disabling small-Pack coalescing so selection is
    // driven strictly by HAR fragmentation scoring) and verify ONLY `P_fragmented` is compacted
    // (`P_healthy` and the two small healthy extension Packs remain untouched and Active).
    let gc = PackGc::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        replicator.clone(),
        GcConfig {
            min_pack_age_ns: DEFAULT_GC_MIN_PACK_AGE_NS,
            grace_period_ns: DEFAULT_GC_GRACE_NS,
            min_small_packs: 100,
            max_repack_batches: Some(1),
            ..GcConfig::default()
        },
    );
    let r1 = gc.run(false).await.unwrap();
    assert_eq!(r1.packs_compacted, 1);
    assert_eq!(r1.new_packs_created, 1);
    assert_eq!(r1.packs_grace_stamped, 1);
    assert_eq!(r1.packs_deleted, 0);

    let packs_after = vfs.meta_store().list_packs().unwrap();
    assert_eq!(
        packs_after
            .iter()
            .find(|p| p.pack_id == p_healthy)
            .unwrap()
            .state,
        PACK_STATE_ACTIVE,
        "healthy Pack must stay Active"
    );
    assert_eq!(
        packs_after
            .iter()
            .find(|p| p.pack_id == p_fragmented)
            .unwrap()
            .state,
        PACK_STATE_DRAINING_GRACE,
        "HAR-selected fragmented Pack must transition to DrainingGrace"
    );

    // Advance past grace period (`24h`): Step 6 MUST still defer deletion because snapshot gen 1
    // pre-dates `cutover_commit_ns` (retained-snapshot barrier preserved!).
    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 10_000);
    let r2 = gc.run(false).await.unwrap();
    assert_eq!(r2.packs_deleted, 0);
    assert_eq!(r2.packs_deferred_by_snapshot_barrier, 1);

    let frag_path = pack_remote_path(lm.local_epoch(), p_fragmented);
    assert!(
        env.remote.exists(&frag_path).await.unwrap(),
        "P_fragmented must survive remotely while retained snapshot references it"
    );

    // Advance snapshots past `cutover_commit_ns` (2 checkpoints so older snapshot gen 1 is pruned),
    // THEN fence the Lease with a rival host BEFORE Step 6 `DELETE`: `PackGc` MUST abort with
    // `GcError::LeaseFenced` and perform ZERO remote deletes!
    for idx in 0..2u8 {
        write_chunked_file(&vfs, &format!("snap_adv_{idx}.bin"), 90 + idx, 16 * 1024);
        packer.flush().await.unwrap();
        replicator.force_snapshot().await.unwrap();
    }

    let rival = Uuid::new_v4();
    let _ = acquire_next_epoch(
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        rival,
        env.clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();

    env.remote.reset_counts();
    let err = gc.run(false).await.unwrap_err();
    assert!(
        matches!(err, GcError::LeaseFenced),
        "fenced host must halt HAR GC with LeaseFenced, got {err:?}"
    );
    assert_eq!(
        env.remote.counts().delete,
        0,
        "fenced host must issue ZERO remote deletes"
    );
    assert!(
        env.remote.exists(&frag_path).await.unwrap(),
        "P_fragmented must remain untouched remotely when host is fenced"
    );
}

#[tokio::test]
async fn verify_volume_rejects_negative_and_out_of_range_meta_db_chunk_integers() {
    let env = setup_env("verify-bounds").await;
    let vfs = Arc::new(
        LocalVfs::open_with_keys(&env.data_dir, env.keys.clone(), env.clock.clone()).unwrap(),
    );
    let lm = Arc::new(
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
    let packer = Packer::new(
        vfs.clone(),
        env.remote.clone(),
        PackerConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    )
    .with_lease_manager(lm);

    write_chunked_file(&vfs, "data.bin", 42, 16 * 1024);
    packer.flush().await.unwrap();
    drop(packer);
    drop(vfs);

    // Baseline verification must pass before corruption.
    let clean = verify_volume(
        &env.data_dir,
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        false,
    )
    .await
    .unwrap();
    assert!(clean.ok, "baseline verify must pass: {clean:?}");

    let meta_path = env.data_dir.join("meta.db");
    let cases: [(&str, &str, &str); 5] = [
        (
            "UPDATE chunks SET compression = 256 WHERE refcount > 0",
            "UPDATE chunks SET compression = 1 WHERE refcount > 0",
            "compression",
        ),
        (
            "UPDATE chunks SET raw_len = -1 WHERE refcount > 0",
            "UPDATE chunks SET raw_len = 16384 WHERE refcount > 0",
            "raw_len",
        ),
        (
            "UPDATE chunks SET pack_offset = -5 WHERE refcount > 0",
            "UPDATE chunks SET pack_offset = 0 WHERE refcount > 0",
            "pack_offset",
        ),
        (
            "UPDATE chunks SET pack_enc_len = 5000000000 WHERE refcount > 0",
            "UPDATE chunks SET pack_enc_len = 100 WHERE refcount > 0",
            "pack_enc_len",
        ),
        (
            "UPDATE packs SET created_epoch = -1",
            "UPDATE packs SET created_epoch = 1",
            "created_epoch",
        ),
    ];

    for (corrupt_sql, restore_sql, expected_field) in cases {
        {
            let conn = open_meta_db(&meta_path).unwrap();
            conn.execute_batch(corrupt_sql).unwrap();
        }
        let report = verify_volume(
            &env.data_dir,
            env.remote.as_ref(),
            env.volume_id,
            &env.keys,
            false,
        )
        .await
        .unwrap();
        assert!(
            !report.ok,
            "verify_volume must fail when {expected_field} is invalid: {report:?}"
        );
        assert!(
            report.errors.iter().any(|e| e.contains(expected_field)),
            "expected error mentioning {expected_field}, got: {:?}",
            report.errors
        );
        {
            let conn = open_meta_db(&meta_path).unwrap();
            conn.execute_batch(restore_sql).unwrap();
        }
    }
}

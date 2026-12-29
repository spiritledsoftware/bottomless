use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bottomless_core::circuit_breaker::BREAKER_MAX_PROBE_BACKOFF_NS;
use bottomless_core::clock::ManualClock;
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError,
};
use bottomless_core::space_manager::{
    ASYNC_HOST_FLOOR_MARGIN_BYTES, ASYNC_HOST_TARGET_MARGIN_BYTES, SpaceManagerConfig,
};
use bottomless_core::vfs::{
    CasePolicy, INLINE_MAX_BYTES, InodeId, OpenFlags, PrincipalId, ROOT_INODE, ReadOutcome,
    SetAttr, Vfs, VfsError,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tempfile::tempdir;
use uuid::Uuid;

const SEC_NS: i64 = 1_000_000_000;
const PLENTY_HOST_FREE_BYTES: u64 = 100 * 1024 * 1024 * 1024;

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

struct TestEnv {
    _tmp: tempfile::TempDir,
    clock: Arc<ManualClock>,
    remote: Arc<FaultInjectingRemoteStore>,
    vfs: Arc<LocalVfs>,
    packer: Arc<Packer>,
}

fn setup_runtime_env(
    initial_ns: i64,
    profile: BackendProfile,
    space_config: SpaceManagerConfig,
) -> TestEnv {
    let tmp = tempdir().unwrap();
    let vol_id = VolumeId::from_uuid(Uuid::from_bytes([0x16; 16]));
    let master = MasterKey::from_bytes([0x42; 32]);
    let keys = VolumeKeys::derive(&master, &vol_id);
    let clock = Arc::new(ManualClock::new(initial_ns));

    init_meta_db(
        &tmp.path().join("meta.db"),
        vol_id,
        CasePolicy::Sensitive,
        initial_ns,
        true,
    )
    .unwrap();
    init_local_db(&tmp.path().join("local.db"), Uuid::new_v4(), initial_ns).unwrap();

    let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let remote = Arc::new(FaultInjectingRemoteStore::new(inner).with_profile(profile));

    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys,
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            space_config,
        )
        .unwrap(),
    );

    let packer = Arc::new(Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig {
            host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
            ..PackerConfig::default()
        },
    ));

    TestEnv {
        _tmp: tmp,
        clock,
        remote,
        vfs,
        packer,
    }
}

fn default_space_config(cache_max_bytes: u64) -> SpaceManagerConfig {
    SpaceManagerConfig {
        cache_max_bytes,
        host_free_floor_bytes: 5 * 1024 * 1024 * 1024,
        host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
    }
}

fn write_and_seal(vfs: &LocalVfs, name: &[u8], data: &[u8]) -> InodeId {
    let (attr, open) = vfs
        .create(
            ROOT_INODE,
            name,
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    vfs.write(open.fh, 0, data).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();
    attr.inode
}

#[tokio::test]
async fn write_pack_evict_and_8way_singleflight_hydrate() {
    let env = setup_runtime_env(
        1_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );

    let payload = deterministic_bytes(42, 300 * 1024);
    let inode = write_and_seal(&env.vfs, b"singleflight.bin", &payload);

    // Pack & upload remotely so chunks become Clean and evictable.
    let summary = env.packer.flush().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);

    let extents = env.vfs.meta_store().read_extents(inode).unwrap();
    assert!(!extents.is_empty());
    let chunk_id = extents[0].chunk_id.expect("non-hole chunk");

    // Populate the hot RAM + FD caches, then verify manual Evict removes both + unlinks file.
    let open = env.vfs.open(inode, OpenFlags::READ).unwrap();
    let cached_read = env.vfs.try_read_inline(open.fh, 0, 4096).unwrap();
    assert_eq!(cached_read, ReadOutcome::Ready(payload[..4096].to_vec()));
    assert!(
        env.vfs
            .local_cache()
            .get_cached_chunk_arc(&chunk_id)
            .is_some()
            || env.vfs.local_cache().fd_cache().contains(&chunk_id)
    );
    let chunk_path = env.vfs.local_cache().chunk_path(&chunk_id);
    let _ = env
        .vfs
        .local_cache()
        .fd_cache()
        .get_or_open(&chunk_id, &chunk_path)
        .unwrap();
    assert!(env.vfs.local_cache().fd_cache().contains(&chunk_id));

    let evictor = env.vfs.evictor().unwrap();
    let evict_summary = evictor.evict_inode(inode).unwrap();
    assert!(evict_summary.chunks_evicted >= 1);
    assert!(!env.vfs.local_cache().fd_cache().contains(&chunk_id));
    assert!(
        env.vfs
            .local_cache()
            .get_cached_chunk_arc(&chunk_id)
            .is_none()
    );
    assert!(!env.vfs.local_cache().is_chunk_cached(&chunk_id));

    // Inline read now reports NeedsHydrate without touching remote!
    env.remote.reset_counts();
    let inline = env
        .vfs
        .try_read_inline(open.fh, 0, payload.len() as u32)
        .unwrap();
    assert_eq!(inline, ReadOutcome::NeedsHydrate(vec![chunk_id]));
    assert_eq!(env.remote.counts().get_range, 0);

    // Add a short artificial delay so all 8 concurrent callers overlap in singleflight.
    env.remote
        .set_get_range_delay(Some(Duration::from_millis(40)));
    let hydrator = env.vfs.hydrator().unwrap();

    // Also spawn a 9th caller that cancels immediately to verify detached completion.
    let cancel_hydrator = hydrator.clone();
    let cancel_handle = tokio::spawn(async move { cancel_hydrator.hydrate_chunk(chunk_id).await });
    tokio::time::sleep(Duration::from_millis(5)).await;
    cancel_handle.abort();

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let h = hydrator.clone();
        tasks.push(tokio::spawn(async move { h.hydrate_chunk(chunk_id).await }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }

    // Exactly 1 Range-GET executed across all 8+1 concurrent callers!
    assert_eq!(env.remote.counts().get_range, 1);
    assert_eq!(hydrator.in_flight_count(), 0);

    // Verify file mode is 0400 and full read returns exact original bytes.
    let chunk_path = env.vfs.local_cache().chunk_path(&chunk_id);
    let mode = std::fs::metadata(&chunk_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o400);

    env.remote.set_get_range_delay(None);
    let read_back = env
        .vfs
        .read_async(open.fh, 0, payload.len() as u32)
        .await
        .unwrap();
    assert_eq!(read_back, payload);
    env.vfs.release(open.fh).unwrap();
}

#[tokio::test]
async fn dual_guard_space_manager_async_sync_eviction_and_enospc() {
    // 1 MiB cache cap so we can deterministically hit 90%, 98%, and ENOSPC.
    let cache_cap = 1024 * 1024;
    let host_free = Arc::new(AtomicU64::new(PLENTY_HOST_FREE_BYTES));
    let host_free_cb = host_free.clone();
    let space_cfg = SpaceManagerConfig {
        cache_max_bytes: cache_cap,
        host_free_floor_bytes: 5 * 1024 * 1024 * 1024,
        host_free_bytes_override: Some(Arc::new(move || host_free_cb.load(Ordering::SeqCst))),
    };
    let env = setup_runtime_env(3_000 * SEC_NS, BackendProfile::S3, space_cfg);
    let sm = env.vfs.space_manager().unwrap();
    let evictor = env.vfs.evictor().unwrap();

    // Spawn background async evictor.
    let evictor_handle = evictor.clone().spawn_background();

    // Write 3 files (~300 KiB each = ~900 KiB, ~88% of 1 MiB), pack them so they are Clean.
    let f1 = deterministic_bytes(1, 300 * 1024);
    let f2 = deterministic_bytes(2, 300 * 1024);
    let f3 = deterministic_bytes(3, 300 * 1024);
    let _ino1 = write_and_seal(&env.vfs, b"f1.bin", &f1);
    env.clock.advance_ns(SEC_NS);
    let _ino2 = write_and_seal(&env.vfs, b"f2.bin", &f2);
    env.clock.advance_ns(SEC_NS);
    let _ino3 = write_and_seal(&env.vfs, b"f3.bin", &f3);

    env.packer.flush().await.unwrap();
    assert_eq!(sm.dirty_bytes(), 0);
    assert!(sm.clean_unpinned_bytes() >= 900 * 1024);

    // Writing a 4th file (100 KiB) crosses 90% and wakes async eviction down to <= 80%.
    let f4 = deterministic_bytes(4, 100 * 1024);
    let _ino4 = write_and_seal(&env.vfs, b"f4.bin", &f4);
    env.packer.flush().await.unwrap();

    // Wait briefly for background async evictor to drain down to <= 80%.
    for _ in 0..40 {
        if sm.total_cache_bytes() <= sm.async_target_bytes() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        sm.total_cache_bytes() <= sm.async_target_bytes(),
        "expected async evictor to bring total ({}) <= 80% target ({})",
        sm.total_cache_bytes(),
        sm.async_target_bytes()
    );

    // Now test sync reclaim at 98% and hard ENOSPC when only Dirty or Pinned chunks remain.
    evictor_handle.shutdown().await;

    // Evict everything remaining first so we start clean.
    let _ = evictor.evict_to_target(0).unwrap();
    assert_eq!(sm.total_cache_bytes(), 0);

    // Write 600 KiB clean file and Pin all its chunks.
    let pinned_data = deterministic_bytes(10, 600 * 1024);
    let pinned_ino = write_and_seal(&env.vfs, b"pinned.bin", &pinned_data);
    env.packer.flush().await.unwrap();
    for ext in env.vfs.meta_store().read_extents(pinned_ino).unwrap() {
        if let Some(cid) = ext.chunk_id {
            env.vfs.local_cache().set_chunk_pinned(&cid, true).unwrap();
        }
    }
    assert_eq!(sm.clean_unpinned_bytes(), 0);
    assert!(sm.clean_pinned_bytes() >= 600 * 1024);

    // Write 350 KiB Dirty file (unpacked). Total = 950 KiB (all Pinned + Dirty, 0 unpinned).
    let dirty_data = deterministic_bytes(11, 350 * 1024);
    let _dirty_ino = write_and_seal(&env.vfs, b"dirty.bin", &dirty_data);
    assert!(sm.dirty_bytes() >= 350 * 1024);

    // Attempting to write another 200 KiB exceeds 1 MiB cap; sync reclaim cannot free Pinned or
    // Dirty chunks -> MUST fail cleanly with VfsError::NoSpace (ENOSPC)!
    let (_attr, open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"overflow.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    let overflow_data = deterministic_bytes(12, 200 * 1024);
    let err = env.vfs.write(open.fh, 0, &overflow_data).unwrap_err();
    assert!(
        matches!(err, VfsError::NoSpace),
        "expected VfsError::NoSpace, got {err:?}"
    );

    // After Packer::flush() turns the 350 KiB Dirty file into Clean unpinned chunks, retrying the
    // write triggers synchronous LRU eviction of the newly Clean chunks and succeeds cleanly!
    env.packer.flush().await.unwrap();
    assert!(sm.clean_unpinned_bytes() >= 350 * 1024);
    let written = env.vfs.write(open.fh, 0, &overflow_data).unwrap();
    assert_eq!(written as usize, overflow_data.len());
    env.vfs.release(open.fh).unwrap();

    // Also verify host_free_floor_bytes guard triggers async eviction when free space drops
    // within `floor + 512 MiB`.
    let floor = sm.config().host_free_floor_bytes;
    host_free.store(
        floor + ASYNC_HOST_FLOOR_MARGIN_BYTES - 1024,
        Ordering::SeqCst,
    );
    sm.force_refresh_host_free();
    assert!(sm.needs_async_eviction());
    assert!(
        sm.async_evict_bytes_needed()
            >= ASYNC_HOST_TARGET_MARGIN_BYTES - ASYNC_HOST_FLOOR_MARGIN_BYTES
    );
}

#[tokio::test]
async fn eviction_skips_open_chunk_refs_and_respects_lru_access_recency() {
    let env = setup_runtime_env(
        5_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let evictor = env.vfs.evictor().unwrap();

    // Write two distinct files at t=0 and t=1s, pack both so both are Clean.
    let d1 = deterministic_bytes(101, 200 * 1024);
    let d2 = deterministic_bytes(102, 200 * 1024);
    let ino1 = write_and_seal(&env.vfs, b"older.bin", &d1);
    env.clock.advance_ns(SEC_NS);
    let ino2 = write_and_seal(&env.vfs, b"newer.bin", &d2);
    env.packer.flush().await.unwrap();

    let cid1 = env.vfs.meta_store().read_extents(ino1).unwrap()[0]
        .chunk_id
        .unwrap();
    let cid2 = env.vfs.meta_store().read_extents(ino2).unwrap()[0]
        .chunk_id
        .unwrap();

    // Hold an active open_chunk_refs guard on cid1 -> eviction MUST skip cid1!
    let guard = env.vfs.local_cache().acquire_chunk_read_guard(cid1);
    assert!(env.vfs.local_cache().is_chunk_open_for_read(&cid1));
    assert_eq!(evictor.evict_chunk(cid1).unwrap(), None);
    assert!(env.vfs.local_cache().is_chunk_cached(&cid1));
    drop(guard);
    assert!(!env.vfs.local_cache().is_chunk_open_for_read(&cid1));

    // Read `older.bin` at t=2s so coalesced `last_access_ns` makes cid1 MORE recent than cid2!
    env.clock.advance_ns(SEC_NS);
    let open1 = env.vfs.open(ino1, OpenFlags::READ).unwrap();
    let _ = env.vfs.try_read_inline(open1.fh, 0, 4096).unwrap();
    env.vfs.release(open1.fh).unwrap();

    // Reclaim 1 chunk's worth of bytes: Evictor flushes coalesced access times first, so cid2
    // (least recently accessed) MUST be evicted while cid1 stays cached!
    let freed = evictor.reclaim_to_budget(100 * 1024).unwrap();
    assert_eq!(freed.chunks_evicted, 1);
    assert!(!env.vfs.local_cache().is_chunk_cached(&cid2));
    assert!(env.vfs.local_cache().is_chunk_cached(&cid1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_eviction_during_inline_demotion_seal_never_fails() {
    use std::sync::atomic::AtomicBool;

    let env = setup_runtime_env(
        19_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let evictor = env.vfs.evictor().unwrap().clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_evict = stop.clone();

    let evict_thread = std::thread::spawn(move || {
        while !stop_evict.load(Ordering::Relaxed) {
            let _ = evictor.evict_to_target(0);
            std::thread::yield_now();
        }
    });

    let demoted_len = (INLINE_MAX_BYTES / 2) as u64;
    for i in 0..12u64 {
        let name = format!("inline_race_{i}.bin");
        let initial = deterministic_bytes(900 + i, 256 * 1024);
        let inode = write_and_seal(&env.vfs, name.as_bytes(), &initial);
        env.packer.flush().await.unwrap();

        // Truncate below `INLINE_MAX_BYTES` and seal while `evict_to_target(0)` runs concurrently.
        env.vfs
            .setattr(
                inode,
                SetAttr {
                    size: Some(demoted_len),
                    ..Default::default()
                },
            )
            .unwrap();

        let vfs_seal = env.vfs.clone();
        tokio::task::spawn_blocking(move || vfs_seal.seal_all_now())
            .await
            .unwrap()
            .expect("inline demotion seal must not fail under concurrent eviction");

        let open = env.vfs.open(inode, OpenFlags::READ).unwrap();
        let got = env
            .vfs
            .read_async(open.fh, 0, demoted_len as u32)
            .await
            .unwrap();
        assert_eq!(got, initial[..demoted_len as usize]);
        env.vfs.release(open.fh).unwrap();
    }

    stop.store(true, Ordering::Relaxed);
    evict_thread.join().unwrap();

    // Ensure no read guards remain leaked and all Clean Chunks can be evicted cleanly.
    let _ = env.vfs.evictor().unwrap().evict_to_target(0).unwrap();
    assert_eq!(env.vfs.space_manager().unwrap().clean_unpinned_bytes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_eviction_during_fastcdc_seal_never_fails() {
    use std::sync::atomic::AtomicBool;

    let env = setup_runtime_env(
        20_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let evictor = env.vfs.evictor().unwrap().clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_evict = stop.clone();

    let evict_thread = std::thread::spawn(move || {
        while !stop_evict.load(Ordering::Relaxed) {
            let _ = evictor.evict_to_target(0);
            std::thread::yield_now();
        }
    });

    let mut sealed_files = Vec::new();
    for i in 0..10u64 {
        let name = format!("fastcdc_race_{i}.bin");
        let mut expected = deterministic_bytes(1000 + i, 512 * 1024);
        let inode = write_and_seal(&env.vfs, name.as_bytes(), &expected);
        env.packer.flush().await.unwrap();

        // Perform a partial mid-file write forcing FastCDC to read base Chunks from Local Cache.
        let patch = deterministic_bytes(1100 + i, 8 * 1024);
        let patch_off = 32 * 1024usize;
        expected[patch_off..patch_off + patch.len()].copy_from_slice(&patch);

        let open = env.vfs.open(inode, OpenFlags::WRITE).unwrap();
        env.vfs.write(open.fh, patch_off as u64, &patch).unwrap();
        env.vfs.release(open.fh).unwrap();

        let vfs_seal = env.vfs.clone();
        tokio::task::spawn_blocking(move || vfs_seal.seal_all_now())
            .await
            .unwrap()
            .expect("FastCDC seal must not fail under concurrent eviction");

        sealed_files.push((inode, expected));
    }

    stop.store(true, Ordering::Relaxed);
    evict_thread.join().unwrap();

    for (inode, expected) in sealed_files {
        let open_r = env.vfs.open(inode, OpenFlags::READ).unwrap();
        let got = env
            .vfs
            .read_async(open_r.fh, 0, expected.len() as u32)
            .await
            .unwrap();
        assert_eq!(got, expected);
        env.vfs.release(open_r.fh).unwrap();
    }

    // Flush newly sealed Dirty Chunks to remote Packs, then verify all Clean Chunks are evictable.
    env.packer.flush().await.unwrap();
    let _ = env.vfs.evictor().unwrap().evict_to_target(0).unwrap();
    assert_eq!(env.vfs.space_manager().unwrap().clean_unpinned_bytes(), 0);
}

struct ReopenableEnv {
    tmp: tempfile::TempDir,
    keys: VolumeKeys,
    clock: Arc<ManualClock>,
    remote: Arc<FaultInjectingRemoteStore>,
    space_cfg: SpaceManagerConfig,
}

impl ReopenableEnv {
    fn new(id_byte: u8, initial_ns: i64) -> Self {
        let tmp = tempdir().unwrap();
        let vol_id = VolumeId::from_uuid(Uuid::from_bytes([id_byte; 16]));
        let master = MasterKey::from_bytes([id_byte; 32]);
        let keys = VolumeKeys::derive(&master, &vol_id);
        let clock = Arc::new(ManualClock::new(initial_ns));

        init_meta_db(
            &tmp.path().join("meta.db"),
            vol_id,
            CasePolicy::Sensitive,
            initial_ns,
            true,
        )
        .unwrap();
        init_local_db(&tmp.path().join("local.db"), Uuid::new_v4(), initial_ns).unwrap();

        let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let remote =
            Arc::new(FaultInjectingRemoteStore::new(inner).with_profile(BackendProfile::S3));
        let space_cfg = default_space_config(64 * 1024 * 1024);

        Self {
            tmp,
            keys,
            clock,
            remote,
            space_cfg,
        }
    }

    fn open(&self, seal_debounce_ns: i64) -> (Arc<LocalVfs>, Arc<Packer>) {
        let vfs = Arc::new(
            LocalVfs::open_with_runtime(
                self.tmp.path(),
                self.keys.clone(),
                self.clock.clone(),
                seal_debounce_ns,
                self.remote.clone(),
                self.space_cfg.clone(),
            )
            .unwrap(),
        );
        let packer = Arc::new(Packer::new(
            vfs.clone(),
            self.remote.clone(),
            PackerConfig {
                host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
                ..PackerConfig::default()
            },
        ));
        (vfs, packer)
    }

    fn set_offline(&self, offline: bool) {
        if offline {
            self.remote.set_get_range_fault(Some(Arc::new(|_, _| {
                Some(RemoteError::Backend("network offline".into()))
            })));
        } else {
            self.remote.set_get_range_fault(None);
        }
    }
}

#[tokio::test]
async fn crash_recovery_partial_write_with_evicted_base_offline_reopen_then_reconnect() {
    let env = ReopenableEnv::new(0x45, 21_000 * SEC_NS);

    let payload = deterministic_bytes(4501, 300 * 1024);
    let patch_offset: u64 = 16 * 1024;
    let patch = deterministic_bytes(4502, 8 * 1024);
    let mut expected = payload.clone();
    expected[patch_offset as usize..patch_offset as usize + patch.len()].copy_from_slice(&patch);

    let inode = {
        let (vfs, packer) = env.open(3600 * SEC_NS);
        let inode = write_and_seal(&vfs, b"offline_partial.bin", &payload);
        packer.flush().await.unwrap();
        let evicted = vfs.evictor().unwrap().evict_inode(inode).unwrap();
        assert!(evicted.chunks_evicted >= 1);

        let open = vfs.open(inode, OpenFlags::WRITE).unwrap();
        vfs.write(open.fh, patch_offset, &patch).unwrap();
        vfs.fsync(open.fh, false).unwrap();
        vfs.release(open.fh).unwrap();
        inode
    };

    // Simulate complete remote outage before reopening.
    env.set_offline(true);
    env.clock.advance_ns(10 * SEC_NS);
    let (vfs, packer) = env.open(3600 * SEC_NS);

    assert_eq!(vfs.getattr(inode).unwrap().size, expected.len() as u64);
    assert_eq!(
        vfs.space_manager().unwrap().dirty_bytes(),
        patch.len() as u64
    );

    // Offline reads strictly within the dirty range (both sync `Vfs::read` and `read_async`)
    // must succeed without touching remote!
    let open = vfs.open(inode, OpenFlags::READ).unwrap();
    let dirty_sync = vfs.read(open.fh, patch_offset, patch.len() as u32).unwrap();
    assert_eq!(dirty_sync, patch);
    let dirty_async = vfs
        .read_async(open.fh, patch_offset, patch.len() as u32)
        .await
        .unwrap();
    assert_eq!(dirty_async, patch);

    // Offline read of an untouched evicted range must fail fast with an I/O error.
    let err = vfs
        .read_async(open.fh, 0, 4096)
        .await
        .expect_err("reading untouched evicted range while offline must fail");
    assert!(matches!(err, VfsError::Io(_)), "unexpected error: {err:?}");
    vfs.release(open.fh).unwrap();

    // Sealing while offline must fail AND preserve work/<inode>.dat + active_write_files.
    assert!(vfs.seal_all_now().is_err());
    assert!(vfs.local_cache().work_file_path(inode).exists());
    assert_eq!(
        vfs.local_cache().list_active_write_files().unwrap().len(),
        1
    );

    // Stage 3 additional locally created files while offline (> 2 total staged inodes,
    // exercising the `inodes.len() > 2` batched sealing path!): all 3 local files must seal
    // cleanly even though `inode` fails offline hydration in the same batch.
    let mut local_inodes = Vec::new();
    for i in 0..3u8 {
        let name = format!("offline_local_{i}.bin");
        let local_data = deterministic_bytes(4510 + u64::from(i), 16 * 1024);
        let (local_attr, local_open) = vfs
            .create(
                ROOT_INODE,
                name.as_bytes(),
                0o644,
                OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
                PrincipalId { uid: 0, gid: 0 },
            )
            .unwrap();
        vfs.write(local_open.fh, 0, &local_data).unwrap();
        vfs.release(local_open.fh).unwrap();
        local_inodes.push(local_attr.inode);
    }
    assert!(vfs.seal_all_now().is_err());
    for local_ino in local_inodes {
        assert!(!vfs.local_cache().work_file_path(local_ino).exists());
    }
    assert!(vfs.local_cache().work_file_path(inode).exists());

    // Restore connectivity and advance past circuit-breaker backoff.
    env.set_offline(false);
    env.clock.advance_ns(BREAKER_MAX_PROBE_BACKOFF_NS + SEC_NS);

    // Sealing now succeeds and commits the recovered partial write cleanly.
    let sealed = vfs.seal_all_now().unwrap();
    assert_eq!(sealed, 1);
    assert!(!vfs.local_cache().work_file_path(inode).exists());
    assert!(
        vfs.local_cache()
            .list_active_write_files()
            .unwrap()
            .is_empty()
    );

    packer.flush().await.unwrap();
    assert_eq!(vfs.space_manager().unwrap().dirty_bytes(), 0);

    let open = vfs.open(inode, OpenFlags::READ).unwrap();
    let got = vfs
        .read_async(open.fh, 0, expected.len() as u32)
        .await
        .unwrap();
    assert_eq!(got, expected);
    vfs.release(open.fh).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tight_budget_seal_and_pack_do_not_livelock_on_enospc() {
    let env = setup_runtime_env(
        23_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(14_000),
    );
    let sm = env.vfs.space_manager().unwrap();
    let evictor = env.vfs.evictor().unwrap();

    // 1. Write, seal, and pack File A (6,000 B > INLINE_MAX_BYTES -> 1 Clean unpinned Chunk).
    let file_a_init = deterministic_bytes(1401, 6_000);
    let inode_a = write_and_seal(&env.vfs, b"tight_a.bin", &file_a_init);
    env.packer.flush().await.unwrap();
    let base_cid_a = env.vfs.meta_store().read_extents(inode_a).unwrap()[0]
        .chunk_id
        .unwrap();
    assert!(env.vfs.local_cache().is_chunk_cached(&base_cid_a));

    // 2. Write two staged files (6,000 B each) so synchronous reclaim evicts File A's base Chunk
    //    and fills Local Cache with 12,000 B of dirty staged data.
    let (_attr_b, open_b) = env
        .vfs
        .create(
            ROOT_INODE,
            b"tight_b.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    env.vfs
        .write(open_b.fh, 0, &deterministic_bytes(1402, 6_000))
        .unwrap();
    env.vfs.release(open_b.fh).unwrap();

    let (_attr_c, open_c) = env
        .vfs
        .create(
            ROOT_INODE,
            b"tight_c.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    env.vfs
        .write(open_c.fh, 0, &deterministic_bytes(1403, 6_000))
        .unwrap();
    env.vfs.release(open_c.fh).unwrap();

    assert!(
        !env.vfs.local_cache().is_chunk_cached(&base_cid_a),
        "File A base Chunk should have been evicted to admit File B + File C"
    );
    assert_eq!(sm.dirty_bytes(), 12_000);

    // 3. Append 1,500 B to File A (total dirty_bytes = 13,500 <= 14,000).
    let append_a = deterministic_bytes(1404, 1_500);
    let open_a = env
        .vfs
        .open(inode_a, OpenFlags(OpenFlags::WRITE.0 | OpenFlags::APPEND.0))
        .unwrap();
    env.vfs.write(open_a.fh, 0, &append_a).unwrap();
    env.vfs.release(open_a.fh).unwrap();
    assert_eq!(sm.dirty_bytes(), 13_500);

    // 4. Seal and pack: sealing File A must temporarily hydrate its evicted 6,000 B base Chunk
    //    bypassing `cache_max_bytes` (honoring host floor) instead of livelocking with ENOSPC.
    let vfs_seal = env.vfs.clone();
    tokio::task::spawn_blocking(move || vfs_seal.seal_all_now())
        .await
        .unwrap()
        .expect("seal_all_now must not livelock on ENOSPC under tight cache_max_bytes");

    env.packer
        .flush()
        .await
        .expect("Packer::flush must succeed after tight-budget seal");

    // 5. Verify File A reads back intact.
    let mut expected_a = file_a_init;
    expected_a.extend_from_slice(&append_a);
    let open_r = env.vfs.open(inode_a, OpenFlags::READ).unwrap();
    let got_a = env
        .vfs
        .read_async(open_r.fh, 0, expected_a.len() as u32)
        .await
        .unwrap();
    assert_eq!(got_a, expected_a);
    env.vfs.release(open_r.fh).unwrap();

    // 6. Verify the temporarily hydrated old base Chunk (and all Clean Chunks) remain evictable.
    assert!(!env.vfs.local_cache().is_chunk_open_for_read(&base_cid_a));
    let _ = evictor.evict_to_target(0).unwrap();
    assert!(!env.vfs.local_cache().is_chunk_cached(&base_cid_a));
    assert_eq!(sm.clean_unpinned_bytes(), 0);
}

#[test]
fn concurrent_writes_respect_tight_cache_max_bytes_without_racing() {
    use std::sync::Barrier;

    let cache_max = 20_000u64;
    let env = setup_runtime_env(
        25_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(cache_max),
    );
    let sm = env.vfs.space_manager().unwrap();

    let threads = 8usize;
    let write_len = 5_000usize; // > INLINE_MAX_BYTES -> staged working file
    let barrier = Arc::new(Barrier::new(threads));

    // Pre-create all files so all threads hit `Vfs::write` simultaneously.
    let handles: Vec<_> = (0..threads)
        .map(|i| {
            let name = format!("conc_{i}.bin");
            let (_attr, open) = env
                .vfs
                .create(
                    ROOT_INODE,
                    name.as_bytes(),
                    0o644,
                    OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
                    PrincipalId { uid: 0, gid: 0 },
                )
                .unwrap();
            open.fh
        })
        .collect();

    let results: Vec<Result<u32, VfsError>> = std::thread::scope(|s| {
        let join_handles: Vec<_> = handles
            .iter()
            .enumerate()
            .map(|(i, &fh)| {
                let vfs = env.vfs.clone();
                let b = barrier.clone();
                let payload = deterministic_bytes(1600 + i as u64, write_len);
                s.spawn(move || {
                    b.wait();
                    vfs.write(fh, 0, &payload)
                })
            })
            .collect();
        join_handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    });

    for fh in handles {
        env.vfs.release(fh).unwrap();
    }

    let mut ok_count = 0usize;
    let mut nospace_count = 0usize;
    for res in results {
        match res {
            Ok(n) => {
                assert_eq!(n as usize, write_len);
                ok_count += 1;
            }
            Err(VfsError::NoSpace) => nospace_count += 1,
            Err(other) => panic!("expected Ok or VfsError::NoSpace, got {other:?}"),
        }
    }

    assert_eq!(ok_count + nospace_count, threads);
    assert!(
        ok_count <= 4,
        "at most 4 * 5,000 B writes may fit in 20,000 B cache_max_bytes, got {ok_count}"
    );
    assert_eq!(ok_count, 4, "exact budget should admit 4 writers");
    assert_eq!(nospace_count, 4);
    assert_eq!(sm.dirty_bytes(), (ok_count as u64) * (write_len as u64));
    assert!(sm.total_cache_bytes() <= cache_max);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_mid_file_edits_over_evicted_base_chunks_coalesces_range_gets() {
    let env = setup_runtime_env(
        30_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(16 * 1024 * 1024),
    );
    let evictor = env.vfs.evictor().unwrap();

    // 1. Create a ~4 MiB high-entropy file spanning >= 6 FastCDC Chunks and pack into ONE Pack.
    let mut data = deterministic_bytes(2101, 4 * 1024 * 1024);
    let inode = write_and_seal(&env.vfs, b"coalesce_seal.bin", &data);
    env.packer.flush().await.unwrap();

    let extents = env.vfs.meta_store().read_extents(inode).unwrap();
    let chunk_extents: Vec<_> = extents.iter().filter(|e| e.chunk_id.is_some()).collect();
    assert!(
        chunk_extents.len() >= 6,
        "expected >= 6 Chunks in 4 MiB file, got {}",
        chunk_extents.len()
    );
    let first_cid = chunk_extents[0].chunk_id.unwrap();

    // 2. Evict all Clean Chunks from Local Cache so sealing must hydrate touched base Chunks.
    let evicted = evictor.evict_to_target(0).unwrap();
    assert!(evicted.chunks_evicted > 0);
    for ext in &chunk_extents {
        assert!(
            !env.vfs
                .local_cache()
                .is_chunk_cached(&ext.chunk_id.unwrap())
        );
    }

    // 3. Apply scattered small mid-file edits inside 4 distinct interior Chunks (skipping
    //    extent 0 so untouched prefix remains evicted).
    let open = env
        .vfs
        .open(inode, OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0))
        .unwrap();
    for (idx, ext) in chunk_extents.iter().skip(1).take(4).enumerate() {
        let patch_off = ext.logical_offset + (ext.length / 2);
        let patch = format!("SEAL_PATCH_{idx:02}!");
        env.vfs.write(open.fh, patch_off, patch.as_bytes()).unwrap();
        let off = patch_off as usize;
        data[off..off + patch.len()].copy_from_slice(patch.as_bytes());
    }
    env.vfs.release(open.fh).unwrap();

    // 4. Reset remote counters and seal: pre-collected evicted base Chunks in the same Pack must
    //    coalesce into 1–2 Range-GETs instead of >= 4 serial Range-GETs.
    env.remote.reset_counts();
    let vfs_seal = env.vfs.clone();
    tokio::task::spawn_blocking(move || vfs_seal.seal_all_now())
        .await
        .unwrap()
        .unwrap();

    let range_gets = env.remote.counts().get_range;
    assert!(
        (1..=2).contains(&range_gets),
        "expected 1..=2 coalesced remote Range-GETs for 4 evicted base Chunks, got {range_gets}"
    );
    assert!(
        !env.vfs.local_cache().is_chunk_cached(&first_cid),
        "untouched prefix base Chunk must NOT be hydrated during sealing"
    );

    // 5. Verify full file reads back intact byte-for-byte.
    let open_r = env.vfs.open(inode, OpenFlags::READ).unwrap();
    let mut got = Vec::with_capacity(data.len());
    let mut off = 0u64;
    while (off as usize) < data.len() {
        let slice = env
            .vfs
            .read_async(open_r.fh, off, 256 * 1024)
            .await
            .unwrap();
        assert!(!slice.is_empty());
        off += slice.len() as u64;
        got.extend_from_slice(&slice);
    }
    env.vfs.release(open_r.fh).unwrap();
    assert_eq!(got, data);
}

#[test]
fn seal_fastcdc_non_resync_overshoot_hydrates_via_single_chunk_fallback() {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use bottomless_core::chunker::CHUNK_MAX_BYTES;
    use bottomless_core::clock::Clock;
    use bottomless_core::crypto::ChunkId;
    use bottomless_core::staging::{SealPlan, StagedFile, compute_sealed_extents_with_hydrate};
    use bottomless_core::vfs::FileExtent;

    let env = setup_runtime_env(
        31_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(16 * 1024 * 1024),
    );
    let local_cache = env.vfs.local_cache();
    let keys = env.vfs.keys();

    // Build a 5 MiB file with synthetic fixed 512 KiB base_extents (non-FastCDC boundaries)
    // so FastCDC cannot resync inside the upfront `d_end + CHUNK_MAX_BYTES` (2 MiB) lookahead
    // window and genuinely overshoots into extents starting >= d_end + CHUNK_MAX_BYTES.
    const PART_LEN: usize = 512 * 1024;
    const NUM_PARTS: usize = 10;
    let mut expected = deterministic_bytes(2202, PART_LEN * NUM_PARTS);

    let mut base_extents = Vec::with_capacity(NUM_PARTS);
    let mut saved: HashMap<ChunkId, Vec<u8>> = HashMap::new();
    for i in 0..NUM_PARTS {
        let start = i * PART_LEN;
        let slice = expected[start..start + PART_LEN].to_vec();
        let cid = keys.chunk_id(&slice);
        saved.insert(cid, slice);
        base_extents.push(FileExtent {
            logical_offset: start as u64,
            length: PART_LEN as u64,
            chunk_id: Some(cid),
            chunk_offset: 0,
        });
    }

    // All base Chunks start evicted (absent from Local Cache).
    let inode = InodeId(99_001);
    let mut stage = StagedFile::create(
        local_cache,
        inode,
        expected.len() as u64,
        base_extents.clone(),
        None,
        env.clock.now_ns(),
    )
    .unwrap();

    // Edit only the first 64 bytes (`d_end = 64`), so `d_end + CHUNK_MAX_BYTES = 2 MiB + 64`.
    let patch = deterministic_bytes(2299, 64);
    stage.write_at(0, &patch, env.clock.now_ns()).unwrap();
    expected[..64].copy_from_slice(&patch);

    let lookahead_end = 64u64 + u64::from(CHUNK_MAX_BYTES);
    let beyond_lookahead_cids: std::collections::HashSet<ChunkId> = base_extents
        .iter()
        .filter(|e| e.logical_offset >= lookahead_end)
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(!beyond_lookahead_cids.is_empty());

    let calls: RefCell<Vec<Vec<ChunkId>>> = RefCell::new(Vec::new());
    let plan = compute_sealed_extents_with_hydrate(&stage, local_cache, keys, &|cids| {
        calls.borrow_mut().push(cids.to_vec());
        for &cid in cids {
            let bytes = saved.get(&cid).expect("saved base chunk");
            local_cache.write_clean_chunk(cid, bytes, false, env.clock.now_ns())?;
        }
        Ok(())
    })
    .unwrap();

    let recorded = calls.into_inner();
    assert!(
        recorded.first().is_some_and(|batch| batch.len() > 1),
        "expected upfront multi-Chunk batch call, got {recorded:?}"
    );
    let saw_overshoot_fallback = recorded[1..]
        .iter()
        .any(|batch| batch.len() == 1 && beyond_lookahead_cids.contains(&batch[0]));
    assert!(
        saw_overshoot_fallback,
        "expected single-Chunk fallback call for extent >= d_end + CHUNK_MAX_BYTES, got {recorded:?}"
    );

    // Reconstruct the sealed file byte-for-byte and verify exact equality with `expected`.
    let SealPlan::Chunks {
        extents: sealed_extents,
        new_chunks,
    } = plan
    else {
        panic!("expected SealPlan::Chunks");
    };
    let new_map: HashMap<ChunkId, &[u8]> = new_chunks
        .iter()
        .map(|(cid, bytes)| (*cid, bytes.as_slice()))
        .collect();
    let mut reconstructed = vec![0u8; expected.len()];
    for ext in &sealed_extents {
        let start = ext.logical_offset as usize;
        let len = ext.length as usize;
        if let Some(cid) = ext.chunk_id {
            let bytes = new_map
                .get(&cid)
                .copied()
                .unwrap_or_else(|| saved.get(&cid).expect("base chunk").as_slice());
            let off = ext.chunk_offset as usize;
            reconstructed[start..start + len].copy_from_slice(&bytes[off..off + len]);
        }
    }
    assert_eq!(reconstructed, expected);
    stage.remove_work_file();
}

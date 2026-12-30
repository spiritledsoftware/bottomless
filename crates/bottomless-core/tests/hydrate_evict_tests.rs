use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bottomless_core::circuit_breaker::BREAKER_MAX_PROBE_BACKOFF_NS;
use bottomless_core::clock::{Clock, ManualClock};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_seal_hydrate_does_not_block_concurrent_stat_read_or_write() {
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    let env = setup_runtime_env(
        40_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    env.vfs
        .attach_remote_runtime(tokio::runtime::Handle::current());
    let owner = PrincipalId { uid: 501, gid: 20 };

    // 1. Create, seal, pack, and evict `sealing.bin` so a partial edit requires remote base-Chunk
    //    Hydrate during sealing.
    let mut expected_sealing = deterministic_bytes(0x5EA1, 300 * 1024);
    let sealing_inode = write_and_seal(&env.vfs, b"sealing.bin", &expected_sealing);
    assert_eq!(env.packer.flush().await.unwrap().packs_uploaded, 1);
    assert!(
        env.vfs
            .evictor()
            .unwrap()
            .evict_inode(sealing_inode)
            .unwrap()
            .chunks_evicted
            >= 1
    );

    // Stage a partial edit on `sealing.bin`, close writable handle, and advance past debounce.
    env.clock.advance_ns(SEC_NS);
    let patch = deterministic_bytes(0x5EA2, 4096);
    let open_w = env
        .vfs
        .open(sealing_inode, OpenFlags::READ.union(OpenFlags::WRITE))
        .unwrap();
    env.vfs.write(open_w.fh, 0, &patch).unwrap();
    expected_sealing[..patch.len()].copy_from_slice(&patch);
    env.vfs.release(open_w.fh).unwrap();
    let expected_sealing_attr = env.vfs.getattr(sealing_inode).unwrap();
    assert_eq!(expected_sealing_attr.size, expected_sealing.len() as u64);

    // Keep a read-only handle open on `sealing.bin` for concurrent dirty-range reads while stalled.
    let sealing_ro = env.vfs.open(sealing_inode, OpenFlags::READ).unwrap();

    // 2. Create an unrelated staged file with an open writable handle.
    let unrelated_init = deterministic_bytes(0xABCD, 64 * 1024);
    let (unrelated_attr, unrelated_open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"unrelated.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    env.vfs
        .write(unrelated_open.fh, 0, &unrelated_init)
        .unwrap();
    let unrelated_inode = unrelated_attr.inode;

    // 3. Install a remote Range-GET barrier gate that stalls Phase 2 of `seal_inodes_batched`.
    //    Using `seal_closed_staged_now()` without advancing `clock` past `DEFAULT_SEAL_DEBOUNCE_NS`
    //    prevents the background `bottomless-sealer` thread from racing with the test gate.
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_hook = Arc::clone(&gate);
    env.remote.set_get_range_fault(Some(Arc::new(move |_, _| {
        let (lock, cvar) = &*gate_hook;
        let mut state = lock.lock().unwrap();
        state.0 = true;
        cvar.notify_all();
        let wait_res = cvar
            .wait_timeout_while(state, Duration::from_secs(15), |s| !s.1)
            .unwrap();
        assert!(
            wait_res.0.1,
            "stalled seal hydrate gate timed out without being released"
        );
        None
    })));

    let vfs_sealer = env.vfs.clone();
    let sealer_thread = std::thread::spawn(move || vfs_sealer.seal_closed_staged_now());

    // Wait until Phase 2 has entered remote base-Chunk Hydrate and stalled on the gate.
    {
        let (lock, cvar) = &*gate;
        let state = lock.lock().unwrap();
        let (state, _) = cvar
            .wait_timeout_while(state, Duration::from_secs(10), |s| !s.0)
            .unwrap();
        assert!(state.0, "sealer never reached remote base-Chunk Hydrate");
    }

    // 4. While remote Hydrate is stalled, verify `stat`/`getattr`, `readdirplus`, `read` on the
    //    sealing inode's dirty prefix, and `stat`/`read`/`write` on the unrelated inode ALL
    //    complete immediately without blocking!
    let start = Instant::now();

    let stat_sealing = env.vfs.getattr(sealing_inode).unwrap();
    assert_eq!(stat_sealing.size, expected_sealing_attr.size);
    assert_eq!(stat_sealing.mtime_ns, expected_sealing_attr.mtime_ns);
    assert_eq!(stat_sealing.ctime_ns, expected_sealing_attr.ctime_ns);

    let dir_entries = env.vfs.readdirplus(ROOT_INODE, 0).unwrap();
    let sealing_dir_entry = dir_entries
        .iter()
        .find(|e| e.entry.inode == sealing_inode)
        .expect("sealing.bin in readdirplus");
    assert_eq!(sealing_dir_entry.attr.size, expected_sealing_attr.size);

    let dirty_read = env.vfs.read(sealing_ro.fh, 0, patch.len() as u32).unwrap();
    assert_eq!(dirty_read, patch);

    let unrelated_extra = deterministic_bytes(0xDCBA, 16 * 1024);
    env.vfs
        .write(
            unrelated_open.fh,
            unrelated_init.len() as u64,
            &unrelated_extra,
        )
        .unwrap();
    let stat_unrelated = env.vfs.getattr(unrelated_inode).unwrap();
    assert_eq!(
        stat_unrelated.size,
        (unrelated_init.len() + unrelated_extra.len()) as u64
    );
    let read_unrelated = env
        .vfs
        .read(
            unrelated_open.fh,
            unrelated_init.len() as u64,
            unrelated_extra.len() as u32,
        )
        .unwrap();
    assert_eq!(read_unrelated, unrelated_extra);

    assert!(
        start.elapsed() < Duration::from_secs(2),
        "stat/read/write stalled behind remote Hydrate: {:?}",
        start.elapsed()
    );

    // 5. Release the Hydrate barrier and verify `sealing.bin` finishes sealing intact.
    {
        let (lock, cvar) = &*gate;
        lock.lock().unwrap().1 = true;
        cvar.notify_all();
    }
    assert_eq!(sealer_thread.join().unwrap().unwrap(), 1);
    env.remote.set_get_range_fault(None);

    let work_file = env.vfs.local_cache().work_file_path(sealing_inode);
    assert!(
        !work_file.exists(),
        "sealing.bin work file must be unlinked after seal"
    );

    let mut got = Vec::with_capacity(expected_sealing.len());
    let mut off = 0u64;
    while (off as usize) < expected_sealing.len() {
        let slice = env
            .vfs
            .read_async(sealing_ro.fh, off, 256 * 1024)
            .await
            .unwrap();
        assert!(!slice.is_empty());
        off += slice.len() as u64;
        got.extend_from_slice(&slice);
    }
    assert_eq!(got, expected_sealing);

    env.vfs.release(sealing_ro.fh).unwrap();
    env.vfs.release(unrelated_open.fh).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_write_and_open_during_phase2_abort_raced_inodes_and_stress_deadlock_free() {
    use std::collections::HashMap;
    use std::sync::{Condvar, Mutex};

    let env = setup_runtime_env(
        45_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    env.vfs
        .attach_remote_runtime(tokio::runtime::Handle::current());
    let owner = PrincipalId { uid: 501, gid: 20 };

    // ── Part A: Deterministic Phase-2 race with concurrent write & open(O_WRONLY) ──
    let mut expected_raced_write = deterministic_bytes(0x7001, 300 * 1024);
    let mut expected_raced_open = deterministic_bytes(0x7002, 300 * 1024);
    let raced_write_inode = write_and_seal(&env.vfs, b"raced_write.bin", &expected_raced_write);
    let raced_open_inode = write_and_seal(&env.vfs, b"raced_open.bin", &expected_raced_open);

    assert_eq!(env.packer.flush().await.unwrap().packs_uploaded, 1);
    let evictor = env.vfs.evictor().unwrap();
    assert!(
        evictor
            .evict_inode(raced_write_inode)
            .unwrap()
            .chunks_evicted
            >= 1
    );
    assert!(
        evictor
            .evict_inode(raced_open_inode)
            .unwrap()
            .chunks_evicted
            >= 1
    );

    // Stage partial v1 edits on both evicted files and two fresh unrelated files (4 total so
    // parallel Phase-2 workers and multi-inode ascending Phase-3 re-lock both exercise).
    let patch_v1 = deterministic_bytes(0x7101, 4096);
    {
        let o = env
            .vfs
            .open(raced_write_inode, OpenFlags::READ.union(OpenFlags::WRITE))
            .unwrap();
        env.vfs.write(o.fh, 0, &patch_v1).unwrap();
        expected_raced_write[..patch_v1.len()].copy_from_slice(&patch_v1);
        env.vfs.release(o.fh).unwrap();
    }
    {
        let o = env
            .vfs
            .open(raced_open_inode, OpenFlags::READ.union(OpenFlags::WRITE))
            .unwrap();
        env.vfs.write(o.fh, 0, &patch_v1).unwrap();
        expected_raced_open[..patch_v1.len()].copy_from_slice(&patch_v1);
        env.vfs.release(o.fh).unwrap();
    }

    let clean_a_data = deterministic_bytes(0x7201, 64 * 1024);
    let (clean_a_attr, clean_a_open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"clean_a.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    env.vfs.write(clean_a_open.fh, 0, &clean_a_data).unwrap();
    env.vfs.release(clean_a_open.fh).unwrap();

    let clean_b_data = deterministic_bytes(0x7202, 64 * 1024);
    let (clean_b_attr, clean_b_open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"clean_b.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    env.vfs.write(clean_b_open.fh, 0, &clean_b_data).unwrap();
    env.vfs.release(clean_b_open.fh).unwrap();

    // Install gate before calling `seal_closed_staged_now()` (without advancing `clock` past
    // debounce so the background `bottomless-sealer` thread cannot race with this deterministic
    // Phase-2 stall).
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_hook = Arc::clone(&gate);
    env.remote.set_get_range_fault(Some(Arc::new(move |_, _| {
        let (lock, cvar) = &*gate_hook;
        let mut state = lock.lock().unwrap();
        state.0 = true;
        cvar.notify_all();
        let wait_res = cvar
            .wait_timeout_while(state, Duration::from_secs(15), |s| !s.1)
            .unwrap();
        assert!(wait_res.0.1, "Phase-2 race gate timed out");
        None
    })));

    let vfs_sealer = env.vfs.clone();
    let sealer_thread = std::thread::spawn(move || vfs_sealer.seal_closed_staged_now());

    // Wait until Phase 2 is stalled in remote Hydrate.
    {
        let (lock, cvar) = &*gate;
        let state = lock.lock().unwrap();
        let (state, _) = cvar
            .wait_timeout_while(state, Duration::from_secs(10), |s| !s.0)
            .unwrap();
        assert!(state.0, "sealer never reached remote Hydrate");
    }

    // Race 1: open -> write v2 -> CLOSE on `raced_write.bin` while Phase 2 is stalled.
    // Closing before Phase 3 ensures `has_writable_handles == false` at Phase 3, proving that
    // `seal_gen` mismatch alone aborts the stale seal without dropping `patch_v2`!
    let patch_v2 = deterministic_bytes(0x7301, 8192);
    {
        let o = env
            .vfs
            .open(raced_write_inode, OpenFlags::READ.union(OpenFlags::WRITE))
            .unwrap();
        env.vfs.write(o.fh, 1024, &patch_v2).unwrap();
        expected_raced_write[1024..1024 + patch_v2.len()].copy_from_slice(&patch_v2);
        env.vfs.release(o.fh).unwrap();
    }

    // Race 2: open(O_WRONLY) on `raced_open.bin` while Phase 2 is stalled.
    let raced_open_w = env.vfs.open(raced_open_inode, OpenFlags::WRITE).unwrap();

    // Release the gate and wait for `seal_due_inodes` to finish Phase 2 + Phase 3.
    {
        let (lock, cvar) = &*gate;
        lock.lock().unwrap().1 = true;
        cvar.notify_all();
    }
    let sealed_count = sealer_thread.join().unwrap().unwrap();
    env.remote.set_get_range_fault(None);

    // Exactly the two unrelated files must have sealed; both raced files must have been deferred.
    assert_eq!(
        sealed_count, 2,
        "only clean_a and clean_b should have sealed"
    );
    assert!(
        !env.vfs
            .local_cache()
            .work_file_path(clean_a_attr.inode)
            .exists()
    );
    assert!(
        !env.vfs
            .local_cache()
            .work_file_path(clean_b_attr.inode)
            .exists()
    );
    assert!(
        env.vfs
            .local_cache()
            .work_file_path(raced_write_inode)
            .exists(),
        "raced_write.bin must remain staged after seal_gen mismatch"
    );
    assert!(
        env.vfs
            .local_cache()
            .work_file_path(raced_open_inode)
            .exists(),
        "raced_open.bin must remain staged after concurrent open(O_WRONLY)"
    );

    // Write v2 through the raced O_WRONLY handle, close, advance debounce, and seal both cleanly.
    let open_patch_v2 = deterministic_bytes(0x7302, 8192);
    env.vfs
        .write(raced_open_w.fh, 2048, &open_patch_v2)
        .unwrap();
    expected_raced_open[2048..2048 + open_patch_v2.len()].copy_from_slice(&open_patch_v2);
    env.vfs.release(raced_open_w.fh).unwrap();

    assert_eq!(env.vfs.seal_closed_staged_now().unwrap(), 2);

    // Verify all 4 files read back byte-for-byte with zero lost or corrupted bytes.
    for (inode, expected) in [
        (raced_write_inode, expected_raced_write),
        (raced_open_inode, expected_raced_open),
        (clean_a_attr.inode, clean_a_data),
        (clean_b_attr.inode, clean_b_data),
    ] {
        let open_r = env.vfs.open(inode, OpenFlags::READ).unwrap();
        let mut got = Vec::with_capacity(expected.len());
        let mut off = 0u64;
        while (off as usize) < expected.len() {
            let chunk = env
                .vfs
                .read_async(open_r.fh, off, 256 * 1024)
                .await
                .unwrap();
            assert!(!chunk.is_empty());
            off += chunk.len() as u64;
            got.extend_from_slice(&chunk);
        }
        env.vfs.release(open_r.fh).unwrap();
        assert_eq!(got, expected, "content mismatch for inode {inode:?}");
    }

    // ── Part B: Multi-threaded stress across 6 inodes (zero deadlocks, zero lost writes) ──
    let mut stress_inodes = Vec::new();
    let mut expected_final: HashMap<InodeId, Vec<u8>> = HashMap::new();
    for idx in 0..6u64 {
        let name = format!("stress_{idx}.bin");
        let init = deterministic_bytes(0x8000 + idx, 32 * 1024);
        let (attr, open) = env
            .vfs
            .create(
                ROOT_INODE,
                name.as_bytes(),
                0o644,
                OpenFlags::READ.union(OpenFlags::WRITE),
                owner,
            )
            .unwrap();
        env.vfs.write(open.fh, 0, &init).unwrap();
        env.vfs.release(open.fh).unwrap();
        stress_inodes.push(attr.inode);
        expected_final.insert(attr.inode, init);
    }

    // Dedicated correlated-attribute file to verify tear-free `(size, mtime_ns, ctime_ns)`
    // snapshots and non-stale `readdirplus` across concurrent sealing through real `Vfs` seams.
    let (corr_attr, corr_open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"corr_attr.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let corr_inode = corr_attr.inode;
    let init_corr_size: u64 = 8192;
    env.vfs
        .setattr(
            corr_inode,
            SetAttr {
                size: Some(init_corr_size),
                mtime_ns: Some((init_corr_size as i64) * 1000),
                ctime_ns: Some((init_corr_size as i64) * 2000),
                ..Default::default()
            },
        )
        .unwrap();
    env.vfs.release(corr_open.fh).unwrap();

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut threads = Vec::new();

    // Two concurrent sealer threads hammering `seal_all_now` and `seal_due_inodes`.
    for mode in 0..2 {
        let vfs = env.vfs.clone();
        let clock = env.clock.clone();
        let stop_flag = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            while !stop_flag.load(std::sync::atomic::Ordering::Acquire) {
                if mode == 0 {
                    let _ = vfs.seal_all_now().unwrap();
                } else {
                    clock.advance_ns(DEFAULT_SEAL_DEBOUNCE_NS + 1);
                    let _ = vfs.seal_due_inodes().unwrap();
                }
            }
        }));
    }

    // Dedicated writer updating `corr_attr.bin` with coupled `(size, mtime_ns, ctime_ns)` tuples
    // concurrently with sealing so readers verify tear-free `getattr` & `readdirplus` overlays.
    let corr_writer = {
        let vfs = env.vfs.clone();
        std::thread::spawn(move || {
            for step in 1u64..=120 {
                let sz = init_corr_size + step * 64;
                vfs.setattr(
                    corr_inode,
                    SetAttr {
                        size: Some(sz),
                        mtime_ns: Some((sz as i64) * 1000),
                        ctime_ns: Some((sz as i64) * 2000),
                        ..Default::default()
                    },
                )
                .unwrap();
            }
        })
    };

    // Two reader/stat threads hammering `getattr`, `readdirplus`, and `read` in reverse inode order,
    // asserting non-stale `readdirplus` sizes and tear-free `(size, mtime_ns, ctime_ns)` tuples.
    let stress_set: std::collections::HashSet<InodeId> = stress_inodes.iter().copied().collect();
    for _ in 0..2 {
        let vfs = env.vfs.clone();
        let inodes: Vec<InodeId> = stress_inodes.iter().copied().rev().collect();
        let stress_set = stress_set.clone();
        let stop_flag = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            while !stop_flag.load(std::sync::atomic::Ordering::Acquire) {
                let entries = vfs.readdirplus(ROOT_INODE, 0).unwrap();
                for item in &entries {
                    if stress_set.contains(&item.entry.inode) {
                        assert!(
                            item.attr.size >= 4096,
                            "readdirplus observed stale pre-seal size={} for {:?}",
                            item.attr.size,
                            item.entry.inode
                        );
                    } else if item.entry.inode == corr_inode {
                        assert!(
                            item.attr.size >= init_corr_size,
                            "readdirplus observed stale pre-seal size={} for corr_attr.bin",
                            item.attr.size
                        );
                        assert_eq!(
                            item.attr.mtime_ns,
                            (item.attr.size as i64) * 1000,
                            "torn readdirplus mtime for size={}",
                            item.attr.size
                        );
                        assert_eq!(
                            item.attr.ctime_ns,
                            (item.attr.size as i64) * 2000,
                            "torn readdirplus ctime for size={}",
                            item.attr.size
                        );
                    }
                }
                let corr_stat = vfs.getattr(corr_inode).unwrap();
                assert!(corr_stat.size >= init_corr_size);
                assert_eq!(
                    corr_stat.mtime_ns,
                    (corr_stat.size as i64) * 1000,
                    "torn getattr mtime for size={}",
                    corr_stat.size
                );
                assert_eq!(
                    corr_stat.ctime_ns,
                    (corr_stat.size as i64) * 2000,
                    "torn getattr ctime for size={}",
                    corr_stat.size
                );
                for &inode in &inodes {
                    let attr = vfs.getattr(inode).unwrap();
                    assert!(attr.size >= 4096);
                    let ro = vfs.open(inode, OpenFlags::READ).unwrap();
                    let _ = vfs.read(ro.fh, 0, 4096).unwrap();
                    vfs.release(ro.fh).unwrap();
                }
            }
        }));
    }

    // One dedicated writer per inode executing writes, fsyncs, and truncates/extensions concurrently
    // with sealing so each inode's exact final byte state is deterministically verified.
    let writer_handles: Vec<_> = stress_inodes
        .iter()
        .enumerate()
        .map(|(idx, &inode)| {
            let vfs = env.vfs.clone();
            let mut truth = expected_final.remove(&inode).unwrap();
            std::thread::spawn(move || {
                for iter in 0..40u64 {
                    let o = vfs
                        .open(inode, OpenFlags::READ.union(OpenFlags::WRITE))
                        .unwrap();
                    let off = ((iter * 1319 + (idx as u64) * 521) % 24_576) as usize;
                    let payload = deterministic_bytes(0x9000 + (idx as u64) * 1000 + iter, 4096);
                    vfs.write(o.fh, off as u64, &payload).unwrap();
                    let end = off + payload.len();
                    if end > truth.len() {
                        truth.resize(end, 0);
                    }
                    truth[off..end].copy_from_slice(&payload);
                    if iter % 5 == 0 {
                        vfs.fsync(o.fh, true).unwrap();
                    }
                    if iter % 11 == 10 {
                        let new_len = 28 * 1024 + ((iter as usize) * 64);
                        vfs.setattr(
                            inode,
                            SetAttr {
                                size: Some(new_len as u64),
                                ..Default::default()
                            },
                        )
                        .unwrap();
                        truth.resize(new_len, 0);
                    }
                    vfs.release(o.fh).unwrap();
                }
                (inode, truth)
            })
        })
        .collect();

    let mut verified_truths = Vec::new();
    for wh in writer_handles {
        verified_truths.push(wh.join().unwrap());
    }
    corr_writer.join().unwrap();
    stop.store(true, std::sync::atomic::Ordering::Release);
    for th in threads {
        th.join().unwrap();
    }

    env.vfs.seal_all_now().unwrap();
    for (inode, expected) in verified_truths {
        let attr = env.vfs.getattr(inode).unwrap();
        assert_eq!(attr.size, expected.len() as u64);
        let ro = env.vfs.open(inode, OpenFlags::READ).unwrap();
        let got = env.vfs.read(ro.fh, 0, expected.len() as u32).unwrap();
        env.vfs.release(ro.fh).unwrap();
        assert_eq!(
            got, expected,
            "lost/corrupted bytes on stress inode {inode:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raced_phase3_abort_on_dedup_packed_chunk_stays_clean_and_seal_all_now_retries() {
    use std::collections::HashSet;
    use std::sync::{Condvar, Mutex};

    let env = setup_runtime_env(
        50_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    env.vfs
        .attach_remote_runtime(tokio::runtime::Handle::current());
    let owner = PrincipalId { uid: 501, gid: 20 };

    // 1. Create `donor.bin` and `staller.bin`, pack them remotely, and evict all their Chunks.
    let donor_data = deterministic_bytes(0xD00D, 128 * 1024);
    let mut staller_expected = deterministic_bytes(0x57A1, 300 * 1024);
    let donor_inode = write_and_seal(&env.vfs, b"donor.bin", &donor_data);
    let staller_inode = write_and_seal(&env.vfs, b"staller.bin", &staller_expected);

    assert_eq!(env.packer.flush().await.unwrap().packs_uploaded, 1);
    let donor_cids: HashSet<_> = env
        .vfs
        .meta_store()
        .read_extents(donor_inode)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(!donor_cids.is_empty());

    let evictor = env.vfs.evictor().unwrap();
    assert!(evictor.evict_inode(donor_inode).unwrap().chunks_evicted >= donor_cids.len());
    assert!(evictor.evict_inode(staller_inode).unwrap().chunks_evicted >= 1);
    assert_eq!(env.vfs.space_manager().unwrap().dirty_bytes(), 0);
    for cid in &donor_cids {
        assert!(!env.vfs.local_cache().is_chunk_cached(cid));
    }

    // 2. Stage a partial edit on `staller.bin` (triggers remote Hydrate in Phase 2) and stage
    //    `raced_dedup.bin` with bytes IDENTICAL to `donor.bin` so Phase 2 writes the exact
    //    already-packed `donor_cids` into Local Cache before Phase 3 aborts `raced_dedup.bin`.
    let staller_patch = deterministic_bytes(0x57A2, 4096);
    {
        let o = env
            .vfs
            .open(staller_inode, OpenFlags::READ.union(OpenFlags::WRITE))
            .unwrap();
        env.vfs.write(o.fh, 0, &staller_patch).unwrap();
        staller_expected[..staller_patch.len()].copy_from_slice(&staller_patch);
        env.vfs.release(o.fh).unwrap();
    }

    let (dedup_attr, dedup_open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"raced_dedup.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let dedup_inode = dedup_attr.inode;
    env.vfs.write(dedup_open.fh, 0, &donor_data).unwrap();
    env.vfs.release(dedup_open.fh).unwrap();

    // 3. Stall Phase 2 on `staller.bin`'s remote Hydrate; while stalled, append past
    //    `donor_data.len()` on `raced_dedup.bin` (bumping `seal_gen` without altering bytes
    //    `[0..donor_data.len())` that Phase 2's snapshot hashes into `donor_cids`).
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_hook = Arc::clone(&gate);
    env.remote.set_get_range_fault(Some(Arc::new(move |_, _| {
        let (lock, cvar) = &*gate_hook;
        let mut state = lock.lock().unwrap();
        state.0 = true;
        cvar.notify_all();
        let wait_res = cvar
            .wait_timeout_while(state, Duration::from_secs(15), |s| !s.1)
            .unwrap();
        assert!(wait_res.0.1, "dedup abort gate timed out");
        None
    })));

    let vfs_sealer = env.vfs.clone();
    let sealer_thread = std::thread::spawn(move || vfs_sealer.seal_closed_staged_now());

    {
        let (lock, cvar) = &*gate;
        let state = lock.lock().unwrap();
        let (state, _) = cvar
            .wait_timeout_while(state, Duration::from_secs(10), |s| !s.0)
            .unwrap();
        assert!(state.0, "sealer never reached remote Hydrate");
    }

    let appended_tail = deterministic_bytes(0xD00E, 4096);
    {
        let o = env
            .vfs
            .open(dedup_inode, OpenFlags::READ.union(OpenFlags::WRITE))
            .unwrap();
        env.vfs
            .write(o.fh, donor_data.len() as u64, &appended_tail)
            .unwrap();
        env.vfs.release(o.fh).unwrap();
    }

    {
        let (lock, cvar) = &*gate;
        lock.lock().unwrap().1 = true;
        cvar.notify_all();
    }
    assert_eq!(sealer_thread.join().unwrap().unwrap(), 1);
    env.remote.set_get_range_fault(None);

    // 4. Verify none of `donor_cids` were stranded as `Dirty` in `local.db`, and
    //    `SpaceManager::dirty_bytes()` matches exact dirty chunks + staged bytes.
    let dirty_chunks = env.vfs.local_cache().list_dirty_chunks().unwrap();
    for dc in &dirty_chunks {
        assert!(
            !donor_cids.contains(&dc.chunk_id),
            "already-packed deduplicated chunk {:?} stranded as Dirty after Phase-3 abort",
            dc.chunk_id
        );
    }
    for cid in &donor_cids {
        assert!(
            env.vfs.local_cache().is_chunk_cached(cid),
            "deduplicated packed chunk {cid:?} should remain cached as Clean"
        );
    }
    let dirty_chunk_bytes: u64 = dirty_chunks.iter().map(|c| c.disk_bytes).sum();
    let expected_dirty = dirty_chunk_bytes + env.vfs.total_staged_bytes();
    assert_eq!(
        env.vfs.space_manager().unwrap().dirty_bytes(),
        expected_dirty,
        "SpaceManager::dirty_bytes leaked after Phase-3 abort on dedup packed chunk"
    );

    // Flush everything and confirm `dirty_bytes == 0` and `raced_dedup.bin` retained its append.
    assert!(env.packer.flush().await.unwrap().packs_uploaded >= 1);
    assert_eq!(env.vfs.space_manager().unwrap().dirty_bytes(), 0);
    assert!(
        env.vfs
            .local_cache()
            .list_dirty_chunks()
            .unwrap()
            .is_empty()
    );

    let mut dedup_expected = donor_data.clone();
    dedup_expected.extend_from_slice(&appended_tail);
    let ro = env.vfs.open(dedup_inode, OpenFlags::READ).unwrap();
    let got_dedup = env
        .vfs
        .read_async(ro.fh, 0, dedup_expected.len() as u32)
        .await
        .unwrap();
    env.vfs.release(ro.fh).unwrap();
    assert_eq!(got_dedup, dedup_expected);

    // 5. Verify `seal_all_now()` (`force && !skip_writable`) retries a raced live inode instead
    //    of silently returning `Ok(0)` while leaving `work/<inode>.dat` unsealed.
    assert!(evictor.evict_inode(staller_inode).unwrap().chunks_evicted >= 1);
    let retry_patch_v1 = deterministic_bytes(0x57A3, 4096);
    {
        let o = env
            .vfs
            .open(staller_inode, OpenFlags::READ.union(OpenFlags::WRITE))
            .unwrap();
        env.vfs.write(o.fh, 0, &retry_patch_v1).unwrap();
        staller_expected[..retry_patch_v1.len()].copy_from_slice(&retry_patch_v1);
        env.vfs.release(o.fh).unwrap();
    }

    let oneshot_gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let oneshot_calls = Arc::new(AtomicU64::new(0));
    let oneshot_gate_hook = Arc::clone(&oneshot_gate);
    let oneshot_calls_hook = Arc::clone(&oneshot_calls);
    env.remote.set_get_range_fault(Some(Arc::new(move |_, _| {
        if oneshot_calls_hook.fetch_add(1, Ordering::SeqCst) == 0 {
            let (lock, cvar) = &*oneshot_gate_hook;
            let mut state = lock.lock().unwrap();
            state.0 = true;
            cvar.notify_all();
            let wait_res = cvar
                .wait_timeout_while(state, Duration::from_secs(15), |s| !s.1)
                .unwrap();
            assert!(wait_res.0.1, "seal_all_now retry gate timed out");
        }
        None
    })));

    let vfs_flush = env.vfs.clone();
    let flush_thread = std::thread::spawn(move || vfs_flush.seal_all_now());

    {
        let (lock, cvar) = &*oneshot_gate;
        let state = lock.lock().unwrap();
        let (state, _) = cvar
            .wait_timeout_while(state, Duration::from_secs(10), |s| !s.0)
            .unwrap();
        assert!(state.0, "seal_all_now never reached remote Hydrate");
    }

    // Race a concurrent write during Phase 2 of `seal_all_now()`.
    let retry_patch_v2 = deterministic_bytes(0x57A4, 4096);
    {
        let o = env
            .vfs
            .open(staller_inode, OpenFlags::READ.union(OpenFlags::WRITE))
            .unwrap();
        env.vfs.write(o.fh, 4096, &retry_patch_v2).unwrap();
        staller_expected[4096..4096 + retry_patch_v2.len()].copy_from_slice(&retry_patch_v2);
        env.vfs.release(o.fh).unwrap();
    }

    {
        let (lock, cvar) = &*oneshot_gate;
        lock.lock().unwrap().1 = true;
        cvar.notify_all();
    }
    assert_eq!(
        flush_thread.join().unwrap().unwrap(),
        1,
        "seal_all_now must retry and seal the raced live inode"
    );
    env.remote.set_get_range_fault(None);
    assert!(
        !env.vfs.local_cache().work_file_path(staller_inode).exists(),
        "staller.bin work file must be unlinked after seal_all_now retry"
    );

    let ro = env.vfs.open(staller_inode, OpenFlags::READ).unwrap();
    let mut got_staller = Vec::with_capacity(staller_expected.len());
    let mut off = 0u64;
    while (off as usize) < staller_expected.len() {
        let slice = env.vfs.read_async(ro.fh, off, 256 * 1024).await.unwrap();
        assert!(!slice.is_empty());
        off += slice.len() as u64;
        got_staller.extend_from_slice(&slice);
    }
    env.vfs.release(ro.fh).unwrap();
    assert_eq!(got_staller, staller_expected);
}

#[test]
fn batched_evictor_keyset_pagination_advances_past_pinned_and_open_chunks_preserving_adr0008() {
    use bottomless_core::crypto::ChunkId;

    let env = setup_runtime_env(
        35_000 * SEC_NS,
        BackendProfile::S3,
        SpaceManagerConfig {
            cache_max_bytes: 64 * 1024 * 1024,
            host_free_floor_bytes: 0,
            host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
        },
    );
    let lc = env.vfs.local_cache();
    let sm = env.vfs.space_manager().unwrap();
    let evictor = env.vfs.evictor().unwrap();

    // Populate > 256 (EVICT_BATCH_LIMIT) Clean Chunks with shared & ascending timestamps so
    // keyset pagination MUST advance across multiple pages using `(last_access_ns, chunk_id)`:
    // - 20 pinned chunks (oldest timestamps)
    // - 280 open-read-guarded chunks (next oldest timestamps, spanning an entire 256-row page!)
    // - 100 evictable chunks (newest timestamps, sitting past page 1)
    const CHUNK_LEN: usize = 4096;
    let make_cid = |idx: u32| -> ChunkId {
        let mut b = [0u8; 32];
        // Use little-endian so `bytes[0..2]` assigns each test chunk to a distinct
        // `open_chunk_refs` stripe (out of 4,096) rather than colliding on stripe 0.
        b[..4].copy_from_slice(&idx.to_le_bytes());
        ChunkId::from_bytes(b)
    };

    let mut pinned_cids = Vec::new();
    for i in 0u32..20 {
        let cid = make_cid(i);
        lc.write_clean_chunk(cid, &vec![0x11u8; CHUNK_LEN], true, 1_000)
            .unwrap();
        pinned_cids.push(cid);
    }

    let mut open_guards = Vec::new();
    let mut open_cids = Vec::new();
    for i in 20u32..300 {
        let cid = make_cid(i);
        // Deliberately assign tied timestamps (every 4 chunks share `last_access_ns`) to test
        // `(last_access_ns, chunk_id)` tie-breaking across page boundaries.
        let ts = 2_000 + i64::from(i / 4);
        lc.write_clean_chunk(cid, &vec![0x22u8; CHUNK_LEN], false, ts)
            .unwrap();
        open_guards.push(lc.acquire_owned_chunk_read_guard(cid));
        open_cids.push(cid);
    }

    let mut evictable_cids = Vec::new();
    for i in 300u32..400 {
        let cid = make_cid(i);
        let ts = 10_000 + i64::from(i / 4);
        let data = vec![0x33u8; CHUNK_LEN];
        lc.write_clean_chunk(cid, &data, false, ts).unwrap();
        // Warm FD cache too so we verify ADR-0008 evicts RAM + FD caches before unlink.
        let _ = lc
            .fd_cache()
            .get_or_open(&cid, &lc.chunk_path(&cid))
            .unwrap();
        assert!(lc.get_cached_chunk_arc(&cid).is_some());
        assert!(lc.fd_cache().contains(&cid));
        evictable_cids.push(cid);
    }

    assert_eq!(
        sm.clean_pinned_bytes(),
        (pinned_cids.len() * CHUNK_LEN) as u64
    );
    assert_eq!(
        sm.clean_unpinned_bytes(),
        ((open_cids.len() + evictable_cids.len()) * CHUNK_LEN) as u64
    );

    // Reclaim 60 chunks' worth of bytes: Evictor must paginate past all 280 open-read chunks
    // (multiple 256-row pages) and evict exactly 60 of the 100 evictable chunks in LRU order.
    let summary = evictor.reclaim_to_budget((60 * CHUNK_LEN) as u64).unwrap();
    assert_eq!(summary.chunks_evicted, 60);
    assert_eq!(summary.bytes_freed, (60 * CHUNK_LEN) as u64);
    assert_eq!(summary.chunks_skipped, open_cids.len());

    // First 60 evictable chunks must be gone from RAM cache, FD cache, and disk (ADR-0008).
    for cid in &evictable_cids[..60] {
        assert!(lc.get_cached_chunk_arc(cid).is_none());
        assert!(!lc.fd_cache().contains(cid));
        assert!(!lc.is_chunk_cached(cid));
    }
    // Remaining 40 evictable chunks, all 280 open chunks, and all 20 pinned chunks must remain.
    for cid in &evictable_cids[60..] {
        assert!(lc.is_chunk_cached(cid));
    }
    for cid in &open_cids {
        assert!(lc.is_chunk_cached(cid));
    }
    for cid in &pinned_cids {
        assert!(lc.is_chunk_cached(cid));
    }

    // SpaceManager byte counters must strictly match `local.db`.
    let (db_unpinned, db_pinned, db_dirty) = lc.local_chunk_byte_totals().unwrap();
    assert_eq!(sm.clean_unpinned_bytes(), db_unpinned);
    assert_eq!(sm.clean_pinned_bytes(), db_pinned);
    assert_eq!(sm.dirty_bytes(), db_dirty);
    assert_eq!(db_unpinned, ((open_cids.len() + 40) * CHUNK_LEN) as u64);

    // Dropping open guards allows remaining unpinned chunks to evict cleanly in batches.
    drop(open_guards);
    let rest = evictor.evict_to_target(0).unwrap();
    assert_eq!(rest.chunks_evicted, open_cids.len() + 40);
    assert_eq!(sm.clean_unpinned_bytes(), 0);
    assert_eq!(
        sm.clean_pinned_bytes(),
        (pinned_cids.len() * CHUNK_LEN) as u64
    );
}

#[test]
fn dirty_overwrite_bypasses_space_reservation_at_budget_limit() {
    let cache_max = 16 * 1024u64;
    let env = setup_runtime_env(
        40_000 * SEC_NS,
        BackendProfile::S3,
        SpaceManagerConfig {
            cache_max_bytes: cache_max,
            host_free_floor_bytes: 0,
            host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
        },
    );
    let sm = env.vfs.space_manager().unwrap();

    // 1. Fill the entire 16 KiB dirty budget with one staged file (`dirty_bytes == cache_max`).
    let (_attr, open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"overwrite_fastpath.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    let initial = vec![0xAAu8; cache_max as usize];
    assert_eq!(
        env.vfs.write(open.fh, 0, &initial).unwrap() as u64,
        cache_max
    );
    assert_eq!(sm.dirty_bytes(), cache_max);

    // 2. Appending new uncovered bytes MUST fail with ENOSPC (budget full, nothing evictable).
    let err = env
        .vfs
        .write(open.fh, cache_max, &[0xBBu8; 4096])
        .unwrap_err();
    assert!(
        matches!(err, VfsError::NoSpace),
        "expected NoSpace, got {err:?}"
    );

    // 3. Pure overwrite of an already-dirty range (`uncovered == 0`) MUST bypass SpaceManager
    //    admission/reservation completely and succeed even at the dirty budget cap.
    let patch = vec![0xCCu8; 4096];
    assert_eq!(env.vfs.write(open.fh, 4096, &patch).unwrap(), 4096);
    assert_eq!(sm.dirty_bytes(), cache_max);

    // Verify overwritten bytes are readable and intact.
    let read_back = env.vfs.read(open.fh, 4096, 4096).unwrap();
    assert_eq!(read_back, patch);

    env.vfs.release(open.fh).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefetch_uses_background_lane_respects_budget_and_yields_to_foreground() {
    use std::sync::atomic::AtomicUsize;

    use bottomless_core::remote::{PriorityLimiterConfig, QuotaCostModel, RemoteLane};
    use tokio::sync::{Notify, watch};

    // `max_hydrates = 8` -> prefetch cap = `max(2, 8 / 4) = 2`.
    let profile = BackendProfile {
        max_hydrates: 8,
        ..BackendProfile::S3
    };
    let env = setup_runtime_env(
        50_000 * SEC_NS,
        profile,
        default_space_config(64 * 1024 * 1024),
    );
    let remote = &env.remote;
    let vfs = &env.vfs;

    // Write 6 single-Chunk files into 6 distinct Packs so prefetch produces 6 independent runs.
    let mut payloads = Vec::new();
    let mut inodes = Vec::new();
    let mut cids = Vec::new();
    let mut pack_paths = Vec::new();
    for idx in 0..6u64 {
        let data = deterministic_bytes(900 + idx, 96 * 1024);
        let name = format!("pf_{idx}.bin");
        let ino = write_and_seal(vfs, name.as_bytes(), &data);
        env.packer.flush().await.unwrap();
        let cid = vfs.meta_store().read_extents(ino).unwrap()[0]
            .chunk_id
            .unwrap();
        let loc = vfs.meta_store().get_chunk_location(&cid).unwrap().unwrap();
        let path = bottomless_core::bpack::pack_remote_path(loc.created_epoch, loc.pack_id);
        payloads.push(data);
        inodes.push(ino);
        cids.push(cid);
        pack_paths.push(path);
    }

    let evictor = vfs.evictor().unwrap();
    let hydrator = vfs.hydrator().unwrap();

    // --- Part 1: Deterministic release gate proving prefetch cap (`<= 2`), Background lane,
    //             zero foreground starvation behind `prefetch_sem`, and unified singleflight ---
    let _ = evictor.evict_to_target(0).unwrap();
    for cid in &cids {
        assert!(!vfs.local_cache().is_chunk_cached(cid));
    }

    remote.enable_op_recording(true);
    remote.clear_recorded_ops();
    remote.reset_counts();

    let (release_tx, release_rx) = watch::channel(false);
    let bg_entered = Arc::new(AtomicUsize::new(0));
    let bg_notify = Arc::new(Notify::new());
    {
        let bg_entered = bg_entered.clone();
        let bg_notify = bg_notify.clone();
        remote.set_get_range_async_hook(Some(Arc::new(move |_path, _range, lane| {
            let bg_entered = bg_entered.clone();
            let bg_notify = bg_notify.clone();
            let mut rx = release_rx.clone();
            Box::pin(async move {
                if lane == RemoteLane::Background {
                    bg_entered.fetch_add(1, Ordering::SeqCst);
                    bg_notify.notify_waiters();
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            })
        })));
    }

    let submitted = hydrator.spawn_coalesced_prefetch(cids.clone());
    assert_eq!(submitted, 6);

    // Deterministically wait until the first 2 background prefetch runs are held at the gate.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while bg_entered.load(Ordering::SeqCst) < 2 {
        let notified = bg_notify.notified();
        if bg_entered.load(Ordering::SeqCst) >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for 2 active prefetch runs"
        );
        tokio::select! {
            _ = notified => {}
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }

    // Because `plan_coalesced_runs` preserves first-seen Pack order and `prefetch_sem` caps at 2,
    // `cids[0]` and `cids[1]` are held at the gate while `cids[2..6]` are queued behind `prefetch_sem`.
    assert_eq!(remote.active_bg_get_range(), 2);
    assert_eq!(remote.peak_bg_get_range(), 2);

    // While BOTH background prefetch slots are deterministically held inside `get_range`,
    // foreground `hydrate_chunk(cids[5])` MUST run to completion on `RemoteLane::Foreground`
    // (proving zero starvation or deadlock behind `prefetch_sem`).
    hydrator.hydrate_chunk(cids[5]).await.unwrap();
    assert!(vfs.local_cache().is_chunk_cached(&cids[5]));
    assert_eq!(
        remote.active_bg_get_range(),
        2,
        "held background prefetches must still be capped at 2"
    );

    // Start foreground `hydrate_chunk(cids[0])` while `cids[0]` is held in-flight on prefetch so
    // it joins the unified singleflight `watch::Receiver`, then release the background gate.
    let join_task = {
        let h = hydrator.clone();
        let cid = cids[0];
        tokio::spawn(async move { h.hydrate_chunk(cid).await })
    };
    tokio::task::yield_now().await;
    let _ = release_tx.send(true);
    join_task.await.unwrap().unwrap();

    // Wait for all 6 chunks to finish hydrating and release in-flight singleflight/write guards.
    let wait_all = tokio::time::Instant::now() + Duration::from_secs(5);
    while cids.iter().any(|c| !vfs.local_cache().is_chunk_cached(c))
        || hydrator.in_flight_count() > 0
    {
        assert!(
            tokio::time::Instant::now() < wait_all,
            "timed out waiting for background prefetches to complete"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    remote.set_get_range_async_hook(None);
    assert!(
        remote.peak_bg_get_range() <= 2,
        "speculative prefetch concurrency exceeded max(2, max_hydrates / 4) = 2 (observed {})",
        remote.peak_bg_get_range()
    );
    let range_ops: Vec<_> = remote
        .recorded_ops()
        .into_iter()
        .filter(|op| op.op == "get_range")
        .collect();
    assert_eq!(
        range_ops.len(),
        6,
        "unified singleflight deduplication must execute exactly 1 Range-GET per Chunk (got {range_ops:?})"
    );
    let fg_ops: Vec<_> = range_ops
        .iter()
        .filter(|op| op.lane == RemoteLane::Foreground)
        .collect();
    assert_eq!(
        fg_ops.len(),
        1,
        "only the non-in-flight foreground demand read should run on Foreground lane (ops: {range_ops:?})"
    );
    assert_eq!(fg_ops[0].path, pack_paths[5]);

    // --- Part 2: Real `PriorityHttpTransport` foreground preemption over queued prefetch ---
    let _ = evictor.evict_to_target(0).unwrap();
    for cid in &cids {
        assert!(!vfs.local_cache().is_chunk_cached(cid));
    }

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

    // Prefetch 2 chunks (`cids[0..2]`): run 0 consumes the 1 initial burst token; run 1 queues in
    // `PriorityHttpTransport`'s `bg_waiters` waiting for the next 400 ms token refill.
    let submitted2 = hydrator.spawn_coalesced_prefetch(cids[..2].to_vec());
    assert_eq!(submitted2, 2);

    // Deterministically wait until run 1 is actually enqueued in `bg_waiters` (zero sleep race).
    tokio::time::timeout(
        Duration::from_secs(5),
        remote.wait_for_bg_limiter_waiters(1),
    )
    .await
    .expect("timed out waiting for background prefetch to enqueue in PriorityHttpTransport");

    // Demand-hydrate `cids[5]` on `RemoteLane::Foreground`: MUST preempt queued background run 1!
    hydrator.hydrate_chunk(cids[5]).await.unwrap();

    // Wait for queued background prefetches to finish cleanly.
    let wait_bg = tokio::time::Instant::now() + Duration::from_secs(5);
    while cids[..2]
        .iter()
        .any(|c| !vfs.local_cache().is_chunk_cached(c))
        || hydrator.in_flight_count() > 0
    {
        assert!(
            tokio::time::Instant::now() < wait_bg,
            "timed out waiting for remaining prefetches"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    remote.set_get_range_priority_limiter(None);
    let order = dispatched.lock().clone();
    assert_eq!(
        order.len(),
        3,
        "expected 2 prefetch + 1 foreground dispatch (order: {order:?})"
    );
    assert_eq!(
        order[0].1,
        RemoteLane::Background,
        "first burst token taken by initial background prefetch"
    );
    assert_eq!(
        order[1],
        (pack_paths[5].clone(), RemoteLane::Foreground),
        "foreground demand Hydrate MUST preempt queued background prefetches (order: {order:?})"
    );
    assert_eq!(
        order[2].1,
        RemoteLane::Background,
        "remaining queued dispatch should be background prefetch (order: {order:?})"
    );

    // Verify hydrated files read back byte-for-byte identical.
    for idx in [0usize, 1, 5] {
        let open = vfs.open(inodes[idx], OpenFlags::READ).unwrap();
        let read_back = vfs
            .read_async(open.fh, 0, payloads[idx].len() as u32)
            .await
            .unwrap();
        vfs.release(open.fh).unwrap();
        assert_eq!(read_back, payloads[idx]);
    }
}

/// OPT-31: Verify that `StagedCleanBatch` reuses staged temp files across `pin_sync_gen` retries
/// without rewriting disk bytes, installs atomically via `RENAME_EXCL`/`RENAME_NOREPLACE`
/// (preserving existing immutable Chunk files on `EEXIST`), cleans up all unconsumed temp files
/// on drop, and remains race-free under concurrent `Pin`/`Unpin` storms during multi-chunk
/// `Hydrate`.
#[tokio::test]
async fn hydrate_reuses_staged_temp_files_across_pin_gen_retries_and_cleans_up() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::AtomicBool;

    let env = setup_runtime_env(
        1_700_000_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(128 * 1024 * 1024),
    );
    let vfs = &env.vfs;
    let lc = vfs.local_cache();
    let tmp_dir = env._tmp.path().join("tmp");

    let list_tmp_inodes = || -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for entry in std::fs::read_dir(&tmp_dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            out.insert(entry.file_name().to_string_lossy().into_owned(), meta.ino());
        }
        out
    };

    // Create a multi-chunk file (~1.5 MiB) and a sibling file for concurrent Pin/Unpin races.
    let payload = deterministic_bytes(31_001, 1536 * 1024);
    let file_ino = write_and_seal(vfs, b"retry_stage.bin", &payload);
    let sibling_data = deterministic_bytes(31_002, 128 * 1024);
    let sibling_ino = write_and_seal(vfs, b"sibling_pin.bin", &sibling_data);
    env.packer.flush().await.unwrap();

    let cids: Vec<_> = vfs
        .meta_store()
        .read_extents(file_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(
        cids.len() >= 2,
        "expected multi-chunk file, got {}",
        cids.len()
    );

    // Capture plaintext bytes before evicting so we can test StagedCleanBatch directly.
    let mut chunk_payloads: Vec<(_, Arc<[u8]>)> = Vec::with_capacity(cids.len());
    for &cid in &cids {
        let bytes = std::fs::read(lc.chunk_path(&cid)).unwrap();
        chunk_payloads.push((cid, Arc::from(bytes)));
    }

    let evictor = vfs.evictor().unwrap();
    let _ = evictor.evict_to_target(0).unwrap();
    for cid in &cids {
        assert!(!lc.is_chunk_cached(cid));
    }

    // --- Part 1: StagedCleanBatch preserves exact staged temp files across pin_sync_gen retries ---
    let mut staged = lc.stage_clean_chunks_batch(&chunk_payloads).unwrap();
    let tmp_before_retry = list_tmp_inodes();
    assert_eq!(
        tmp_before_retry.len(),
        cids.len(),
        "each unique chunk should be staged once in tmp/"
    );

    let stale_gen = lc.pin_sync_gen().unwrap();
    let _ = lc.sync_chunk_pin_states(&cids, &[]).unwrap();

    // Commit with stale pin_sync_gen must return Ok(None) WITHOUT touching or rewriting tmp files.
    let first_attempt = lc
        .commit_staged_clean_chunks_if_pin_gen_matches(
            &mut staged,
            |_| Some(false),
            Some(stale_gen),
            env.clock.now_ns(),
        )
        .unwrap();
    assert_eq!(first_attempt, None);
    assert_eq!(
        list_tmp_inodes(),
        tmp_before_retry,
        "stale pin_sync_gen retry must reuse exact staged temp files without rewriting disk bytes"
    );
    for cid in &cids {
        assert!(
            !lc.is_chunk_cached(cid),
            "stale pin_sync_gen abort must not publish untracked chunk files"
        );
    }

    // Retry with fresh pin_sync_gen succeeds and consumes all staged temp files.
    let fresh_gen = lc.pin_sync_gen().unwrap();
    let second_attempt = lc
        .commit_staged_clean_chunks_if_pin_gen_matches(
            &mut staged,
            |_| Some(false),
            Some(fresh_gen),
            env.clock.now_ns(),
        )
        .unwrap();
    assert_eq!(second_attempt, Some(cids.len()));
    assert!(
        list_tmp_inodes().is_empty(),
        "all staged temp files must be consumed after commit"
    );

    // Record installed chunk inodes and SpaceManager accounting.
    let installed_inodes: Vec<u64> = cids
        .iter()
        .map(|cid| {
            let meta = std::fs::metadata(lc.chunk_path(cid)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o400);
            meta.ino()
        })
        .collect();
    let snap_after_install = vfs.space_manager().unwrap().snapshot();

    // --- Part 2: EEXIST via RENAME_EXCL/RENAME_NOREPLACE keeps existing files & cleans tmp/ ---
    let mut dup_staged = lc.stage_clean_chunks_batch(&chunk_payloads).unwrap();
    let dup_gen = lc.pin_sync_gen().unwrap();
    let dup_res = lc
        .commit_staged_clean_chunks_if_pin_gen_matches(
            &mut dup_staged,
            |_| Some(false),
            Some(dup_gen),
            env.clock.now_ns(),
        )
        .unwrap();
    assert_eq!(
        dup_res,
        Some(0),
        "duplicate chunks must not re-insert DB rows"
    );
    assert!(
        list_tmp_inodes().is_empty(),
        "EEXIST must unlink staged temp files with zero leaks"
    );
    let post_eexist_inodes: Vec<u64> = cids
        .iter()
        .map(|cid| std::fs::metadata(lc.chunk_path(cid)).unwrap().ino())
        .collect();
    assert_eq!(
        post_eexist_inodes, installed_inodes,
        "RENAME_EXCL/RENAME_NOREPLACE must preserve existing immutable Chunk files on EEXIST"
    );
    assert_eq!(
        vfs.space_manager().unwrap().snapshot().clean_unpinned_bytes,
        snap_after_install.clean_unpinned_bytes,
        "EEXIST must not double-count SpaceManager bytes"
    );

    // --- Part 3: Dropping uncommitted StagedCleanBatch cleans up ALL temp files ---
    {
        let _abandoned = lc.stage_clean_chunks_batch(&chunk_payloads).unwrap();
        assert_eq!(list_tmp_inodes().len(), cids.len());
    }
    assert!(
        list_tmp_inodes().is_empty(),
        "dropping uncommitted StagedCleanBatch must leave zero temp files"
    );

    // --- Part 4: Concurrent Pin/Unpin storm during multi-chunk Hydrate ---
    let stop = Arc::new(AtomicBool::new(false));
    let pin_prop = vfs.pin_propagator();
    let pin_thread = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut pinned = false;
            while !stop.load(Ordering::Relaxed) {
                if pinned {
                    let _ = pin_prop.unpin_inode(sibling_ino);
                } else {
                    let _ = pin_prop.pin_inode(sibling_ino, "/sibling_pin.bin");
                }
                pinned = !pinned;
            }
            if pinned {
                let _ = pin_prop.unpin_inode(sibling_ino);
            }
        })
    };

    let hydrator = vfs.hydrator().unwrap();
    for _round in 0..8 {
        let _ = evictor.evict_to_target(0).unwrap();
        let res = hydrator.hydrate_chunks(&cids).await;
        // Under an extreme Pin/Unpin storm, WouldBlock is the only acceptable retry-exhaustion
        // outcome; any other error is a bug.
        match res {
            Ok(()) => {
                let open = vfs.open(file_ino, OpenFlags::READ).unwrap();
                let read_back = vfs
                    .read_async(open.fh, 0, payload.len() as u32)
                    .await
                    .unwrap();
                vfs.release(open.fh).unwrap();
                assert_eq!(read_back, payload);
            }
            Err(bottomless_core::hydrate::HydrateError::Vfs(VfsError::WouldBlock)) => {}
            Err(other) => panic!("unexpected hydrate error during Pin/Unpin storm: {other}"),
        }
    }

    stop.store(true, Ordering::Relaxed);
    pin_thread.join().unwrap();

    assert!(
        list_tmp_inodes().is_empty(),
        "concurrent Pin/Unpin + Hydrate storm must leave zero temp files in tmp/"
    );
    // Final hydrate after storm must succeed cleanly and read back intact.
    hydrator.hydrate_chunks(&cids).await.unwrap();
    let open = vfs.open(file_ino, OpenFlags::READ).unwrap();
    let final_read = vfs
        .read_async(open.fh, 0, payload.len() as u32)
        .await
        .unwrap();
    vfs.release(open.fh).unwrap();
    assert_eq!(final_read, payload);
}

/// OPT-33: Verify stale-DB fallback when `local.db` still records a `Chunk` as cached, RAM cache
/// is cold, and the backing disk file was externally removed (`ENOENT`). Both `LocalVfs::read_async`
/// and `Hydrator::hydrate_chunks` must fall back to hydrating cleanly from remote.
#[tokio::test]
async fn hydrate_stale_db_row_recovers_cleanly_on_missing_disk_file() {
    let env = setup_runtime_env(
        1_700_000_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let vfs = &env.vfs;
    let lc = vfs.local_cache();

    let payload = deterministic_bytes(33_001, 4 * 1024 * 1024);
    let file_ino = write_and_seal(vfs, b"stale_db.bin", &payload);
    env.packer.flush().await.unwrap();

    let cids: Vec<_> = vfs
        .meta_store()
        .read_extents(file_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(
        cids.len() >= 4,
        "expected >= 4 chunks for multi-chunk stale-DB recovery test, got {}",
        cids.len()
    );

    // Evict RAM + FD caches while keeping `local_chunks` DB rows intact, then delete 3 chunk files
    // externally to simulate >= 3 stale `local.db` rows in a single read (`MAX_HYDRATE_ATTEMPTS = 3`).
    lc.trim_memory(true);
    let stale_cids = &cids[..3];
    for cid in stale_cids {
        assert!(lc.is_chunk_cached_db(cid).unwrap());
        std::fs::remove_file(lc.chunk_path(cid)).unwrap();
        assert!(!lc.is_chunk_cached(cid));
    }

    // A single LocalVfs read must discover and hydrate ALL >= 3 stale-DB chunks without hitting
    // `MAX_HYDRATE_ATTEMPTS` ("chunk repeatedly evicted during read hydration").
    let open = vfs.open(file_ino, OpenFlags::READ).unwrap();
    let read_back = vfs
        .read_async(open.fh, 0, payload.len() as u32)
        .await
        .unwrap();
    vfs.release(open.fh).unwrap();
    assert_eq!(read_back, payload);
    for cid in stale_cids {
        assert!(
            lc.is_chunk_cached(cid),
            "stale-DB chunk file must be re-materialized on disk after fallback hydrate"
        );
    }

    // Also verify batch `Hydrator::hydrate_chunks` directly recovers a stale-DB row.
    lc.trim_memory(true);
    let stale_cid_batch = cids[3];
    std::fs::remove_file(lc.chunk_path(&stale_cid_batch)).unwrap();
    assert!(lc.is_chunk_cached_db(&stale_cid_batch).unwrap());
    assert!(!lc.is_chunk_cached(&stale_cid_batch));

    vfs.hydrator().unwrap().hydrate_chunks(&cids).await.unwrap();
    assert!(
        lc.is_chunk_cached(&stale_cid_batch),
        "hydrate_chunks must probe disk on DB-present cold chunks and recover stale-DB ENOENT"
    );
}

/// LD-03: Verify sequential cold reads of incompressible multi-Chunk files (`~512 KiB` FastCDC
/// Chunks) escalate adaptively up to whole-Pack Range-GETs without fracturing prefetch windows
/// when Chunks are already `in_flight`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sequential_incompressible_cold_hydrate_escalates_whole_pack_without_in_flight_fracture() {
    use std::sync::atomic::AtomicUsize;

    use bottomless_core::remote::RemoteLane;
    use parking_lot::Mutex;
    use tokio::sync::{Notify, watch};

    // S3 profile (`pack_target_bytes = 16 MiB`): a 28 MiB incompressible file spans 2 Packs
    // (~55 FastCDC Chunks averaging ~512 KiB, well above the removed 256 KiB read-around gate).
    let env = setup_runtime_env(
        1_750_000_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(256 * 1024 * 1024),
    );
    let vfs = &env.vfs;
    let remote = &env.remote;
    let evictor = vfs.evictor().unwrap();
    let hydrator = vfs.hydrator().unwrap();

    // Build a 28 MiB incompressible file across 2 distinct Packs on S3 (`pack_target = 16 MiB`):
    // Pack 1 holds bytes `0..14 MiB` (~26 FastCDC Chunks) and Pack 2 holds `14..28 MiB` (~26
    // FastCDC Chunks), all averaging ~512 KiB (above the removed 256 KiB read-around gate).
    let payload = deterministic_bytes(140_001, 28 * 1024 * 1024);
    let half = 14 * 1024 * 1024usize;
    let inode = write_and_seal(vfs, b"incompressible_28m.bin", &payload[..half]);
    let pack1_summary = env.packer.flush().await.unwrap();
    assert_eq!(pack1_summary.packs_uploaded, 1);

    let rw = vfs
        .open(inode, OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0))
        .unwrap();
    vfs.write(rw.fh, half as u64, &payload[half..]).unwrap();
    vfs.release(rw.fh).unwrap();
    vfs.seal_all_now().unwrap();
    let pack2_summary = env.packer.flush().await.unwrap();
    assert_eq!(pack2_summary.packs_uploaded, 1);

    let exts = vfs.meta_store().read_extents(inode).unwrap();
    let cids: Vec<_> = exts.iter().filter_map(|e| e.chunk_id).collect();
    assert!(
        cids.len() >= 40,
        "expected >= 40 FastCDC chunks in 28 MiB incompressible file, got {}",
        cids.len()
    );
    let locs = vfs.meta_store().get_chunk_locations_batch(&cids).unwrap();
    let pack1_id = locs[&cids[0]].pack_id;
    let mut pack1_cids: Vec<_> = cids
        .iter()
        .copied()
        .filter(|cid| locs[cid].pack_id == pack1_id)
        .collect();
    let pack2_cids: Vec<_> = cids
        .iter()
        .copied()
        .filter(|cid| locs[cid].pack_id != pack1_id)
        .collect();
    assert!(
        pack1_cids.len() >= 20 && pack2_cids.len() >= 20,
        "expected multi-chunk Packs (pack1={}, pack2={})",
        pack1_cids.len(),
        pack2_cids.len()
    );
    let pack1_path =
        bottomless_core::bpack::pack_remote_path(locs[&pack1_cids[0]].created_epoch, pack1_id);
    let pack2_path = bottomless_core::bpack::pack_remote_path(
        locs[&pack2_cids[0]].created_epoch,
        locs[&pack2_cids[0]].pack_id,
    );

    // --- Part 1: `in_flight` Chunks are counted INSIDE the prefetch window (zero fracturing) ---
    let _ = evictor.evict_to_target(0).unwrap();
    hydrator.read_ahead().reset(inode);
    remote.reset_counts();

    let (release_tx, release_rx) = watch::channel(false);
    let bg_entered = Arc::new(AtomicUsize::new(0));
    let bg_notify = Arc::new(Notify::new());
    {
        let bg_entered = bg_entered.clone();
        let bg_notify = bg_notify.clone();
        remote.set_get_range_async_hook(Some(Arc::new(move |_path, _range, lane| {
            let bg_entered = bg_entered.clone();
            let bg_notify = bg_notify.clone();
            let mut rx = release_rx.clone();
            Box::pin(async move {
                if lane == RemoteLane::Background {
                    bg_entered.fetch_add(1, Ordering::SeqCst);
                    bg_notify.notify_waiters();
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            })
        })));
    }

    // Hydrate Chunk 0 first so it sits in RAM like after a cold read at offset 0.
    hydrator.hydrate_chunk(cids[0]).await.unwrap();
    assert_eq!(
        hydrator.maybe_prefetch_after_read(inode, &exts, 0, 128 * 1024),
        0,
        "initial read should not prefetch yet"
    );
    let submitted = hydrator.maybe_prefetch_after_read(inode, &exts, 128 * 1024, 128 * 1024);
    assert!(
        submitted >= 1,
        "first sequential read must launch Tier-1 prefetch"
    );

    // Deterministically wait until all submitted Tier-1 Chunks are registered `in_flight`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while hydrator.in_flight_count() < submitted || bg_entered.load(Ordering::SeqCst) < 1 {
        let notified = bg_notify.notified();
        if hydrator.in_flight_count() >= submitted && bg_entered.load(Ordering::SeqCst) >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Tier-1 prefetch to enter get_range"
        );
        tokio::select! {
            _ = notified => {}
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }
    let bg_before = bg_entered.load(Ordering::SeqCst);

    // (a) Repeated sequential reads within the active prefetch window while Chunks are held
    // `in_flight` MUST return 0 and MUST NOT spawn fractured Range-GETs past `in_flight`.
    for step in 2..6u64 {
        let off = step * 128 * 1024;
        let extra = hydrator.maybe_prefetch_after_read(inode, &exts, off, 128 * 1024);
        assert_eq!(
            extra, 0,
            "read at offset {off} while window is in_flight must not fracture prefetch"
        );
    }

    // (b) Even with a freshly reset cursor (no prior `active_prefetch`), `in_flight` Chunks
    // ahead of `read_end` MUST be counted *inside* `window` rather than skipped past!
    hydrator.read_ahead().reset(inode);
    assert_eq!(
        hydrator.maybe_prefetch_after_read(inode, &exts, 0, 128 * 1024),
        0
    );
    assert_eq!(
        hydrator.maybe_prefetch_after_read(inode, &exts, 128 * 1024, 128 * 1024),
        0,
        "fresh sequential read must count already-in_flight Chunks inside its window (zero skip/fracture)"
    );
    assert_eq!(
        bg_entered.load(Ordering::SeqCst),
        bg_before,
        "no additional Range-GETs may launch while Tier-1 window is already in flight"
    );

    let _ = release_tx.send(true);
    let wait_done = tokio::time::Instant::now() + Duration::from_secs(5);
    while hydrator.in_flight_count() > 0 {
        assert!(tokio::time::Instant::now() < wait_done);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    remote.set_get_range_async_hook(None);

    // --- Part 2: Full sequential cold read via `vfs.read_async` escalates to whole-Pack GETs ---
    let _ = evictor.evict_to_target(0).unwrap();
    hydrator.read_ahead().reset(inode);
    remote.reset_counts();

    type RecordedRanges = Arc<Mutex<Vec<(String, u64, u64, RemoteLane)>>>;
    let recorded_ranges: RecordedRanges = Arc::new(Mutex::new(Vec::new()));
    {
        let recorded = recorded_ranges.clone();
        remote.set_get_range_async_hook(Some(Arc::new(move |path, range, lane| {
            recorded
                .lock()
                .push((path.to_string(), range.start, range.end, lane));
            Box::pin(async {})
        })));
    }

    let open = vfs.open(inode, OpenFlags::READ).unwrap();
    let mut read_back = Vec::with_capacity(payload.len());
    let mut off = 0u64;
    while (off as usize) < payload.len() {
        let chunk = vfs.read_async(open.fh, off, 256 * 1024).await.unwrap();
        assert!(!chunk.is_empty());
        off += chunk.len() as u64;
        read_back.extend_from_slice(&chunk);
    }
    vfs.release(open.fh).unwrap();
    assert_eq!(read_back, payload);

    let wait_bg = tokio::time::Instant::now() + Duration::from_secs(5);
    while hydrator.in_flight_count() > 0 {
        assert!(tokio::time::Instant::now() < wait_bg);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    remote.set_get_range_async_hook(None);

    let ops = recorded_ranges.lock().clone();
    let pack1_ops: Vec<_> = ops.iter().filter(|(p, ..)| p == &pack1_path).collect();
    let pack2_ops: Vec<_> = ops.iter().filter(|(p, ..)| p == &pack2_path).collect();
    assert!(
        pack1_ops.len() < pack1_cids.len(),
        "Pack 1 ({} chunks) must coalesce significantly via adaptive escalation (got {} Range-GETs)",
        pack1_cids.len(),
        pack1_ops.len()
    );
    assert!(
        pack2_ops.len() <= 2,
        "Pack 2 ({} chunks) once escalated must hydrate in 1-2 whole-Pack Range-GETs (got {} Range-GETs: {pack2_ops:?})",
        pack2_cids.len(),
        pack2_ops.len()
    );
    assert!(
        ops.iter()
            .any(|(_, _, _, lane)| *lane == RemoteLane::Background),
        "speculative sequential prefetch must stay on RemoteLane::Background"
    );

    // --- Part 3: Direct sequential `hydrate_chunk` across ~512 KiB Chunks escalates Pack read-around ---
    let _ = evictor.evict_to_target(0).unwrap();
    remote.reset_counts();
    pack1_cids.sort_by_key(|cid| locs[cid].pack_offset);
    for &cid in &pack1_cids {
        hydrator.hydrate_chunk(cid).await.unwrap();
    }
    let direct_gets = remote.counts().get_range;
    assert!(
        direct_gets <= 4,
        "sequential hydrate_chunk across {} incompressible ~512 KiB Chunks in 1 Pack must escalate adaptively (`256 KiB -> 1 MiB -> 4 MiB -> remaining Pack`, got {direct_gets} Range-GETs)",
        pack1_cids.len()
    );
}

/// LD-03: Verify sparse random seeks on both large incompressible Chunks and small (< 256 KiB)
/// Chunks stay tightly bounded and do NOT trigger whole-Pack read-around amplification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sparse_random_seeks_suppress_whole_pack_read_around_amplification() {
    use bottomless_core::remote::RemoteLane;
    use parking_lot::Mutex;

    let env = setup_runtime_env(
        1_760_000_000 * SEC_NS,
        BackendProfile::GDRIVE,
        default_space_config(256 * 1024 * 1024),
    );
    let vfs = &env.vfs;
    let remote = &env.remote;
    let lc = vfs.local_cache();
    let evictor = vfs.evictor().unwrap();
    let hydrator = vfs.hydrator().unwrap();

    // --- Part 1: Large incompressible file (12 MiB, >= 20 FastCDC Chunks in 1 Drive Pack) ---
    let payload = deterministic_bytes(140_002, 12 * 1024 * 1024);
    let large_ino = write_and_seal(vfs, b"random_12m.bin", &payload);
    env.packer.flush().await.unwrap();

    let exts = vfs.meta_store().read_extents(large_ino).unwrap();
    let cids: Vec<_> = exts.iter().filter_map(|e| e.chunk_id).collect();
    assert!(
        cids.len() >= 18,
        "expected >= 18 chunks, got {}",
        cids.len()
    );
    let locs = vfs.meta_store().get_chunk_locations_batch(&cids).unwrap();

    let _ = evictor.evict_to_target(0).unwrap();
    hydrator.read_ahead().reset(large_ino);

    type RecordedRanges = Arc<Mutex<Vec<(String, u64, u64, RemoteLane)>>>;
    let recorded: RecordedRanges = Arc::new(Mutex::new(Vec::new()));
    {
        let rec = recorded.clone();
        remote.set_get_range_async_hook(Some(Arc::new(move |path, range, lane| {
            rec.lock()
                .push((path.to_string(), range.start, range.end, lane));
            Box::pin(async {})
        })));
    }

    // Sparse non-sequential 4 KiB seeks across distant Chunks in the same Pack.
    let seek_indices = [0usize, cids.len() - 3, 5, cids.len() - 1];
    let open = vfs.open(large_ino, OpenFlags::READ).unwrap();
    let mut expected_bytes = 0u64;
    for &idx in &seek_indices {
        let ext = exts[idx];
        let got = vfs
            .read_async(open.fh, ext.logical_offset, 4096)
            .await
            .unwrap();
        let off = ext.logical_offset as usize;
        assert_eq!(got, payload[off..off + got.len()]);
        expected_bytes += u64::from(locs[&cids[idx]].pack_enc_len);
    }
    vfs.release(open.fh).unwrap();

    // Let any hypothetical accidental background task surface before asserting.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let ops = recorded.lock().clone();
    let fetched_bytes: u64 = ops.iter().map(|(_, s, e, _)| e.saturating_sub(*s)).sum();
    assert_eq!(
        ops.len(),
        seek_indices.len(),
        "sparse random seeks must issue exactly 1 Range-GET per seek with 0 prefetch (ops: {ops:?})"
    );
    assert_eq!(
        fetched_bytes, expected_bytes,
        "sparse random seeks must not amplify beyond the requested Chunks"
    );
    assert!(
        !lc.is_chunk_cached(&cids[1]) && !lc.is_chunk_cached(&cids[6]),
        "unrequested neighboring Chunks must remain uncached after sparse random seeks"
    );

    // --- Part 2: Small-Chunk Pack (32 x 64 KiB files in 1 Pack): random seeks stay suppressed ---
    let mut small_cids = Vec::new();
    for idx in 0..32u64 {
        let data = deterministic_bytes(140_100 + idx, 64 * 1024);
        let name = format!("small_{idx:02}.bin");
        let ino = write_and_seal(vfs, name.as_bytes(), &data);
        let cid = vfs.meta_store().read_extents(ino).unwrap()[0]
            .chunk_id
            .unwrap();
        small_cids.push(cid);
    }
    env.packer.flush().await.unwrap();
    let small_locs = vfs
        .meta_store()
        .get_chunk_locations_batch(&small_cids)
        .unwrap();
    // Order by actual `pack_offset` so indices 0, 24, 12 are guaranteed non-contiguous Pack seeks.
    small_cids.sort_by_key(|cid| small_locs[cid].pack_offset);

    let _ = evictor.evict_to_target(0).unwrap();
    recorded.lock().clear();

    // First miss (index 0): Tier-0 read-around strictly bounded to <= 256 KiB (not 2 MiB!).
    hydrator.hydrate_chunk(small_cids[0]).await.unwrap();
    {
        let ops = recorded.lock();
        assert_eq!(ops.len(), 1);
        let span = ops[0].2.saturating_sub(ops[0].1);
        assert!(
            span <= 256 * 1024,
            "Tier-0 initial read-around must stay <= 256 KiB, got {span}"
        );
    }

    // Subsequent non-contiguous random seeks (index 24, then index 12) must suppress read-around
    // completely and download ONLY the single requested 64 KiB Chunk.
    for &idx in &[24usize, 12usize] {
        recorded.lock().clear();
        hydrator.hydrate_chunk(small_cids[idx]).await.unwrap();
        let ops = recorded.lock();
        assert_eq!(ops.len(), 1);
        let span = ops[0].2.saturating_sub(ops[0].1);
        let exact_enc_len = u64::from(small_locs[&small_cids[idx]].pack_enc_len);
        assert_eq!(
            span, exact_enc_len,
            "random seek to small chunk {idx} must suppress read-around completely (got {span}, want {exact_enc_len})"
        );
        assert!(
            !lc.is_chunk_cached(&small_cids[idx + 1]),
            "neighboring small chunk {} must not be fetched on suppressed random seek",
            idx + 1
        );
    }
    remote.set_get_range_async_hook(None);
}

/// OPT-45: Verify `is_pinned` + `pin_sync_gen` pass-through from the initial `Hydrate` location
/// query preserves `Pin` durability both on steady-state pinned hydrates and when a concurrent
/// `Pin` races while `get_range` is in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hydrate_is_pinned_passthrough_and_concurrent_pin_race_preserves_durability() {
    use std::sync::atomic::AtomicBool;

    use tokio::sync::{Notify, watch};

    let env = setup_runtime_env(
        1_770_000_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(128 * 1024 * 1024),
    );
    let vfs = &env.vfs;
    let remote = &env.remote;
    let lc = vfs.local_cache();
    let sm = vfs.space_manager().unwrap();
    let evictor = vfs.evictor().unwrap();
    let hydrator = vfs.hydrator().unwrap();

    // --- Part 1: Steady-state pinned cold Hydrate via `hydrate_chunk` + `hydrate_chunks` ---
    let steady_payload = deterministic_bytes(140_200, 3 * 1024 * 1024);
    let steady_ino = write_and_seal(vfs, b"pinned_steady.bin", &steady_payload);
    let race_payload = deterministic_bytes(140_201, 3 * 1024 * 1024);
    let race_ino = write_and_seal(vfs, b"pinned_race.bin", &race_payload);
    env.packer.flush().await.unwrap();

    let steady_cids: Vec<_> = vfs
        .meta_store()
        .read_extents(steady_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    let race_cids: Vec<_> = vfs
        .meta_store()
        .read_extents(race_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(steady_cids.len() >= 4 && race_cids.len() >= 4);

    // Evict everything while unpinned.
    let _ = evictor.evict_to_target(0).unwrap();
    assert_eq!(sm.clean_pinned_bytes(), 0);
    assert_eq!(sm.clean_unpinned_bytes(), 0);

    // Pin `steady_ino` while its Chunks are cold (`meta.db` + `pin_sync_gen` updated, no auto-hydrate).
    vfs.meta_store()
        .pin_inode(steady_ino, "/pinned_steady.bin".into(), env.clock.now_ns())
        .unwrap();

    hydrator.hydrate_chunk(steady_cids[0]).await.unwrap();
    hydrator.hydrate_chunks(&steady_cids[1..]).await.unwrap();

    assert_eq!(
        sm.clean_pinned_bytes(),
        steady_payload.len() as u64,
        "steady-state pinned chunks must land in SpaceManager clean_pinned_bytes via OPT-45 pass-through"
    );
    assert_eq!(sm.clean_unpinned_bytes(), 0);
    let evicted = evictor.evict_to_target(0).unwrap();
    assert_eq!(
        evicted.chunks_evicted, 0,
        "Evictor must never evict hydrated pinned chunks"
    );

    // --- Part 2: Concurrent `Pin` mid-flight during `get_range` forces `pin_sync_gen` retry ---
    let (release_tx, release_rx) = watch::channel(false);
    let entered = Arc::new(AtomicBool::new(false));
    let entered_notify = Arc::new(Notify::new());
    {
        let entered = entered.clone();
        let entered_notify = entered_notify.clone();
        remote.set_get_range_async_hook(Some(Arc::new(move |_path, _range, _lane| {
            let entered = entered.clone();
            let entered_notify = entered_notify.clone();
            let mut rx = release_rx.clone();
            Box::pin(async move {
                entered.store(true, Ordering::SeqCst);
                entered_notify.notify_waiters();
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
        })));
    }

    // Start `hydrate_chunks` on `race_cids` while `race_ino` is still UNPINNED so initial lookup
    // observes `(is_pinned = false, old_pin_sync_gen)`.
    let hydrate_task = {
        let h = hydrator.clone();
        let cids = race_cids.clone();
        tokio::spawn(async move { h.hydrate_chunks(&cids).await })
    };

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !entered.load(Ordering::SeqCst) {
        let notified = entered_notify.notified();
        if entered.load(Ordering::SeqCst) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for hydrate_chunks get_range to pause"
        );
        tokio::select! {
            _ = notified => {}
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }

    // Flip `race_ino` to PINNED mid-flight (bumping `local.db` `pin_sync_gen`).
    vfs.pin_propagator()
        .pin_inode(race_ino, "/pinned_race.bin")
        .unwrap();

    // Release `get_range` and await completion.
    let _ = release_tx.send(true);
    hydrate_task.await.unwrap().unwrap();
    remote.set_get_range_async_hook(None);

    let expected_pinned = (steady_payload.len() + race_payload.len()) as u64;
    assert_eq!(
        sm.clean_pinned_bytes(),
        expected_pinned,
        "mid-flight Pin race must be caught by pin_sync_gen retry so all chunks commit as pinned"
    );
    assert_eq!(sm.clean_unpinned_bytes(), 0);
    let evicted_after_race = evictor.evict_to_target(0).unwrap();
    assert_eq!(
        evicted_after_race.chunks_evicted, 0,
        "Evictor must never evict chunks pinned concurrently during Hydrate"
    );
    for cid in steady_cids.iter().chain(race_cids.iter()) {
        assert!(lc.is_chunk_cached(cid));
    }
}

/// LD-04: Verify (1) cold-miss bidirectional Pack read-around + same-`(parent_inode, pack_id)`
/// sibling prefetch reduces 200-small-file cold reads (including reverse/mid-directory reads) to
/// 1–2 Range-GETs on `RemoteLane::Background` and NEVER triggers on `readdir`/`stat` or when the
/// circuit breaker is Open / budget blocks prefetch; (2) Forward Assembly Area (FAA) Pack-ordered
/// assembly in `hydrate_chunks` and `Pin` hydration visits each Pack once in forward Pack order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_miss_bidirectional_sibling_prefetch_and_faa_pack_ordered_hydration() {
    use bottomless_core::crypto::ChunkId;
    use bottomless_core::hydrate::{max_coalesced_range_bytes, plan_faa_coalesced_runs};
    use bottomless_core::remote::RemoteLane;
    use parking_lot::Mutex;

    let env = setup_runtime_env(
        1_780_000_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(128 * 1024 * 1024),
    );
    let vfs = &env.vfs;
    let remote = &env.remote;
    let lc = vfs.local_cache();
    let evictor = vfs.evictor().unwrap();
    let hydrator = vfs.hydrator().unwrap();
    let owner = PrincipalId { uid: 0, gid: 0 };

    // --- Part 1: 200 small chunked files (`8 KiB` each = `1.6 MiB` > 256 KiB Tier-0 span) ---
    let src_dir = vfs.mkdir(ROOT_INODE, b"src_dir", 0o755, owner).unwrap();
    let other_dir = vfs.mkdir(ROOT_INODE, b"other_dir", 0o755, owner).unwrap();

    let mut src_files: Vec<(InodeId, Vec<u8>)> = Vec::with_capacity(200);
    for i in 0..200u64 {
        let data = deterministic_bytes(141_500 + i, 8 * 1024);
        let name = format!("f_{i:03}.rs");
        let (attr, open) = vfs
            .create(
                src_dir.inode,
                name.as_bytes(),
                0o644,
                OpenFlags::WRITE,
                owner,
            )
            .unwrap();
        vfs.write(open.fh, 0, &data).unwrap();
        vfs.release(open.fh).unwrap();
        src_files.push((attr.inode, data));
    }
    let other_data = deterministic_bytes(141_900, 32 * 1024);
    let (_other_attr, other_open) = vfs
        .create(
            other_dir.inode,
            b"unrelated.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(other_open.fh, 0, &other_data).unwrap();
    vfs.release(other_open.fh).unwrap();

    vfs.seal_all_now().unwrap();
    let pack_summary = env.packer.flush().await.unwrap();
    assert_eq!(
        pack_summary.packs_uploaded, 1,
        "200 x 8 KiB files + 32 KiB file should pack into 1 S3 Pack"
    );

    // Evict everything so all 200 files are cold.
    let _ = evictor.evict_to_target(0).unwrap();
    remote.reset_counts();

    // (a) `readdir` + `getattr` (`stat`) across all 200 files MUST trigger ZERO Range-GETs.
    let entries = vfs.readdir(src_dir.inode, 0).unwrap();
    assert_eq!(entries.len(), 200);
    for entry in &entries {
        let _ = vfs.getattr(entry.inode).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        remote.counts().get_range,
        0,
        "readdir/stat must NEVER trigger cold-miss sibling prefetch or Hydrate"
    );

    // (b) Cold-read starting from the MIDDLE (index 100) then walking in REVERSE & FORWARD
    //     across all 200 files: bidirectional read-around + background sibling prefetch must
    //     collapse all 200 small-file cold reads into 1–2 Range-GETs total!
    type RecordedRanges = Arc<Mutex<Vec<(String, u64, u64, RemoteLane)>>>;
    let recorded: RecordedRanges = Arc::new(Mutex::new(Vec::new()));
    {
        let rec = recorded.clone();
        remote.set_get_range_async_hook(Some(Arc::new(move |path, range, lane| {
            rec.lock()
                .push((path.to_string(), range.start, range.end, lane));
            Box::pin(async {})
        })));
    }

    // Start at index 100 (mid-directory) and read reverse 100..=0, then forward 101..200.
    let mut read_order: Vec<usize> = (0..=100).rev().collect();
    read_order.extend(101..200);
    for &idx in &read_order {
        let (ino, ref expected) = src_files[idx];
        let open = vfs.open(ino, OpenFlags::READ).unwrap();
        let got = vfs
            .read_async(open.fh, 0, expected.len() as u32)
            .await
            .unwrap();
        vfs.release(open.fh).unwrap();
        assert_eq!(&got, expected, "content mismatch on file index {idx}");
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while hydrator.in_flight_count() > 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    remote.set_get_range_async_hook(None);

    let ops = recorded.lock().clone();
    assert!(
        (1..=2).contains(&ops.len()),
        "200 small-file mid/reverse cold reads must collapse into 1–2 Range-GETs via bidirectional read-around + sibling prefetch (got {} ops: {ops:?})",
        ops.len()
    );
    if ops.len() == 2 {
        assert!(
            ops.iter()
                .any(|(_, _, _, lane)| *lane == RemoteLane::Background),
            "sibling prefetch Range-GET must run on RemoteLane::Background (ops: {ops:?})"
        );
    }

    // Verify the initial mid-Pack Range-GET was bidirectional (extended BEFORE index 100's offset).
    let mid_cid = vfs.meta_store().read_extents(src_files[100].0).unwrap()[0]
        .chunk_id
        .unwrap();
    let mid_loc = vfs
        .meta_store()
        .get_chunk_location(&mid_cid)
        .unwrap()
        .unwrap();
    assert!(
        ops[0].1 < mid_loc.pack_offset,
        "mid-Pack initial cold read at offset {} must expand bidirectionally before offset (got range {}..{})",
        mid_loc.pack_offset,
        ops[0].1,
        ops[0].2
    );

    // (c) Gate check: when the circuit breaker is Open, cold reads fail immediately with 0
    //     remote Range-GETs and sibling prefetch does NOT fire.
    let _ = evictor.evict_to_target(0).unwrap();
    remote.reset_counts();
    for _ in 0..3 {
        hydrator
            .circuit_breaker()
            .record_external_remote_error(&RemoteError::Backend("simulated offline".into()));
    }
    assert!(hydrator.circuit_breaker().is_open_now());
    let open0 = vfs.open(src_files[0].0, OpenFlags::READ).unwrap();
    let offline_err = vfs
        .read_async(open0.fh, 0, src_files[0].1.len() as u32)
        .await
        .unwrap_err();
    vfs.release(open0.fh).unwrap();
    assert!(matches!(offline_err, VfsError::Io(_)));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        remote.counts().get_range,
        0,
        "Open circuit breaker must block both demand Hydrate and sibling prefetch"
    );
    // Reset breaker back to Closed before Part 2.
    hydrator.circuit_breaker().record_external_success();

    // --- Part 2: Forward Assembly Area (FAA) Pack-ordered assembly in `hydrate_chunks` & `Pin` ---
    let faa_dir = vfs.mkdir(ROOT_INODE, b"faa_dir", 0o755, owner).unwrap();
    let mut pack_cids_by_pack: Vec<(bottomless_core::bpack::PackId, Vec<ChunkId>)> = Vec::new();
    for p_idx in 0..3u64 {
        let mut cids_this_pack = Vec::new();
        for f_idx in 0..3u64 {
            let data = deterministic_bytes(142_000 + p_idx * 10 + f_idx, 32 * 1024);
            let name = format!("p{p_idx}_f{f_idx}.bin");
            let (attr, open) = vfs
                .create(
                    faa_dir.inode,
                    name.as_bytes(),
                    0o644,
                    OpenFlags::WRITE,
                    owner,
                )
                .unwrap();
            vfs.write(open.fh, 0, &data).unwrap();
            vfs.release(open.fh).unwrap();
            vfs.seal_all_now().unwrap();
            let cid = vfs.meta_store().read_extents(attr.inode).unwrap()[0]
                .chunk_id
                .unwrap();
            cids_this_pack.push(cid);
        }
        let s = env.packer.flush().await.unwrap();
        assert_eq!(s.packs_uploaded, 1);
        pack_cids_by_pack.push((s.pack_ids[0], cids_this_pack));
    }

    // Interleave Chunks in reverse Pack order `[P2, P0, P1, P2, P0, P1, ...]` and verify
    // `plan_faa_coalesced_runs` reorders strictly into forward `(created_epoch, pack_id)` order.
    let mut interleaved = Vec::new();
    for f_idx in 0..3usize {
        interleaved.push(pack_cids_by_pack[2].1[f_idx]);
        interleaved.push(pack_cids_by_pack[0].1[f_idx]);
        interleaved.push(pack_cids_by_pack[1].1[f_idx]);
    }
    let loc_map = vfs
        .meta_store()
        .get_chunk_locations_batch(&interleaved)
        .unwrap();
    let interleaved_locs: Vec<_> = interleaved.iter().map(|c| loc_map[c]).collect();
    let faa_runs = plan_faa_coalesced_runs(
        &interleaved_locs,
        BackendProfile::S3.max_coalesce_gap_bytes,
        max_coalesced_range_bytes(BackendProfile::S3),
    );
    assert_eq!(
        faa_runs.len(),
        3,
        "expected exactly 1 coalesced run per Pack"
    );
    for pair in faa_runs.windows(2) {
        assert!(
            (pair[0].created_epoch, pair[0].pack_id) <= (pair[1].created_epoch, pair[1].pack_id),
            "FAA runs must be strictly ordered by (created_epoch, pack_id)"
        );
    }

    // Evict all chunks and Pin `faa_dir`: FAA Pack-ordered hydration must materialize all 9
    // interleaved Chunks across 3 Packs in exactly 3 Range-GETs (1 per Pack).
    let _ = evictor.evict_to_target(0).unwrap();
    remote.reset_counts();
    let pin_res = vfs
        .pin_propagator()
        .pin_inode(faa_dir.inode, "/faa_dir")
        .unwrap();
    assert_eq!(pin_res.chunks_queued_hydrate, 9);

    let pin_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while interleaved.iter().any(|c| !lc.is_chunk_cached(c)) {
        assert!(
            tokio::time::Instant::now() < pin_deadline,
            "timed out waiting for FAA Pin hydration"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        remote.counts().get_range,
        3,
        "FAA Pin hydration across 9 interleaved Chunks in 3 Packs must issue exactly 1 Range-GET per Pack"
    );
}

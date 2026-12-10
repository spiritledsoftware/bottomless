use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bottomless_core::circuit_breaker::{
    BREAKER_INITIAL_PROBE_BACKOFF_NS, BREAKER_MAX_PROBE_BACKOFF_NS, BreakerState,
};
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::hydrate::{
    GDRIVE_COALESCE_MAX_GAP_BYTES, HydrateError, ReadAheadTracker, S3_COALESCE_MAX_GAP_BYTES,
    plan_coalesced_runs,
};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError,
};
use bottomless_core::space_manager::{
    ASYNC_HOST_FLOOR_MARGIN_BYTES, ASYNC_HOST_TARGET_MARGIN_BYTES, NEAR_FLOOR_MARGIN_BYTES,
    STATVFS_NORMAL_BYTES, STATVFS_NORMAL_INTERVAL_NS, STATVFS_TIGHT_BYTES,
    STATVFS_TIGHT_INTERVAL_NS, SpaceManagerConfig,
};
use bottomless_core::vfs::{
    CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, ReadOutcome, Vfs, VfsError,
};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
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

    // Warm the FD cache via an inline read, then verify manual Evict drops FD + unlinks file.
    let open = env.vfs.open(inode, OpenFlags::READ).unwrap();
    let warm = env.vfs.try_read_inline(open.fh, 0, 4096).unwrap();
    assert_eq!(warm, ReadOutcome::Ready(payload[..4096].to_vec()));
    assert!(env.vfs.local_cache().fd_cache().contains(&chunk_id));

    let evictor = env.vfs.evictor().unwrap();
    let evict_summary = evictor.evict_inode(inode).unwrap();
    assert!(evict_summary.chunks_evicted >= 1);
    assert!(!env.vfs.local_cache().fd_cache().contains(&chunk_id));
    assert!(!env.vfs.local_cache().is_chunk_cached(&chunk_id));

    // Inline read now reports NeedsHydrate without touching remote!
    env.remote.reset_counts();
    let inline = env
        .vfs
        .try_read_inline(open.fh, 0, payload.len() as u32)
        .unwrap();
    assert_eq!(inline, ReadOutcome::NeedsHydrate);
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
async fn sequential_prefetch_coalesces_same_pack_range_gets_s3_and_gdrive() {
    for (profile, expected_max_window, expected_gap) in [
        (BackendProfile::S3, 4usize, S3_COALESCE_MAX_GAP_BYTES),
        (
            BackendProfile::GDRIVE,
            8usize,
            GDRIVE_COALESCE_MAX_GAP_BYTES,
        ),
    ] {
        // Verify ReadAheadTracker escalation curve (1 -> 2 -> 4 [-> 8]) and reset on random seek.
        let tracker = ReadAheadTracker::new(profile);
        assert_eq!(tracker.record_read(InodeId(99), 0, 100), 0);
        assert_eq!(tracker.record_read(InodeId(99), 100, 100), 1);
        assert_eq!(tracker.record_read(InodeId(99), 200, 100), 2);
        assert_eq!(tracker.record_read(InodeId(99), 300, 100), 4);
        assert_eq!(
            tracker.record_read(InodeId(99), 400, 100),
            expected_max_window
        );
        // Random seek resets window to 0.
        assert_eq!(tracker.record_read(InodeId(99), 0, 100), 0);

        let env = setup_runtime_env(
            2_000 * SEC_NS,
            profile,
            default_space_config(128 * 1024 * 1024),
        );

        // Write a ~5 MiB random file producing ~10 FastCDC chunks packed into 1 Pack.
        let payload = deterministic_bytes(777, 5 * 1024 * 1024);
        let inode = write_and_seal(&env.vfs, b"seq.bin", &payload);
        let flushed = env.packer.flush().await.unwrap();
        assert_eq!(flushed.packs_uploaded, 1);

        let extents = env.vfs.meta_store().read_extents(inode).unwrap();
        let chunk_count = extents.iter().filter(|e| e.chunk_id.is_some()).count();
        assert!(chunk_count >= 5, "expected >= 5 chunks, got {chunk_count}");

        // Verify coalescing planner merges all chunks in the single Pack into 1 run.
        let cids: Vec<_> = extents.iter().filter_map(|e| e.chunk_id).collect();
        let loc_map = env
            .vfs
            .meta_store()
            .get_chunk_locations_batch(&cids)
            .unwrap();
        let locs: Vec<_> = cids
            .iter()
            .filter_map(|c| loc_map.get(c).copied())
            .collect();
        let runs = plan_coalesced_runs(&locs, expected_gap);
        assert_eq!(runs.len(), 1, "same-Pack chunks should coalesce into 1 run");

        // Evict all chunks of the file.
        let evicted = env.vfs.evictor().unwrap().evict_inode(inode).unwrap();
        assert_eq!(evicted.chunks_evicted, chunk_count);

        env.remote.reset_counts();
        let open = env.vfs.open(inode, OpenFlags::READ).unwrap();

        // Read sequentially chunk-by-chunk; yield briefly after each read so background coalesced
        // prefetch completes ahead of subsequent reads.
        let mut collected = Vec::with_capacity(payload.len());
        for ext in &extents {
            let chunk_bytes = env
                .vfs
                .read_async(open.fh, ext.logical_offset, ext.length as u32)
                .await
                .unwrap();
            collected.extend_from_slice(&chunk_bytes);
            // Allow background coalesced prefetch task to finish.
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        env.vfs.release(open.fh).unwrap();

        assert_eq!(collected, payload);
        let range_gets = env.remote.counts().get_range;
        assert!(
            range_gets < chunk_count as u64,
            "profile {:?}: expected coalesced prefetch Range-GETs ({range_gets}) < chunk_count ({chunk_count})",
            profile
        );
    }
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
async fn space_manager_amortized_statvfs_cadence() {
    let floor = 5 * 1024 * 1024 * 1024u64;
    let host_free = Arc::new(AtomicU64::new(floor + 10 * 1024 * 1024 * 1024));
    let cb = host_free.clone();
    let cfg = SpaceManagerConfig {
        cache_max_bytes: 50 * 1024 * 1024 * 1024,
        host_free_floor_bytes: floor,
        host_free_bytes_override: Some(Arc::new(move || cb.load(Ordering::SeqCst))),
    };
    let env = setup_runtime_env(4_000 * SEC_NS, BackendProfile::S3, cfg);
    let sm = env.vfs.space_manager().unwrap();

    let initial_polls = sm.statvfs_polls();
    // Normal cadence: < 1s and < 32 MiB does NOT re-poll.
    env.clock.advance_ns(STATVFS_NORMAL_INTERVAL_NS - 1);
    sm.refresh_host_free_if_due(STATVFS_NORMAL_BYTES - 1);
    assert_eq!(sm.statvfs_polls(), initial_polls);

    // Crossing 32 MiB triggers a poll.
    sm.refresh_host_free_if_due(1);
    assert_eq!(sm.statvfs_polls(), initial_polls + 1);

    // Crossing 1s triggers a poll.
    env.clock.advance_ns(STATVFS_NORMAL_INTERVAL_NS);
    sm.refresh_host_free_if_due(0);
    assert_eq!(sm.statvfs_polls(), initial_polls + 2);

    // Drop host free space within 2 GiB of floor -> tightens to 100ms / 4 MiB.
    host_free.store(floor + NEAR_FLOOR_MARGIN_BYTES - 1024, Ordering::SeqCst);
    sm.force_refresh_host_free();
    let tight_base = sm.statvfs_polls();

    env.clock.advance_ns(STATVFS_TIGHT_INTERVAL_NS - 1);
    sm.refresh_host_free_if_due(STATVFS_TIGHT_BYTES - 1);
    assert_eq!(sm.statvfs_polls(), tight_base);

    // Crossing 4 MiB in tight zone polls immediately.
    sm.refresh_host_free_if_due(1);
    assert_eq!(sm.statvfs_polls(), tight_base + 1);

    // Crossing 100ms in tight zone polls immediately.
    env.clock.advance_ns(STATVFS_TIGHT_INTERVAL_NS);
    sm.refresh_host_free_if_due(0);
    assert_eq!(sm.statvfs_polls(), tight_base + 2);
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

#[tokio::test]
async fn circuit_breaker_trips_only_on_transport_errors_and_backs_off_5_10_20_30s() {
    let env = setup_runtime_env(
        10_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );

    let payload = deterministic_bytes(555, 256 * 1024);
    let inode = write_and_seal(&env.vfs, b"breaker.bin", &payload);
    env.packer.flush().await.unwrap();
    let cid = env.vfs.meta_store().read_extents(inode).unwrap()[0]
        .chunk_id
        .unwrap();
    env.vfs.evictor().unwrap().evict_inode(inode).unwrap();

    let hydrator = env.vfs.hydrator().unwrap();
    let breaker = hydrator.circuit_breaker().clone();

    // 1. 404 (NotFound), 403 (PermissionDenied), and AEAD/BLAKE3 tamper errors MUST NEVER trip
    //    the circuit breaker Open (even after 5+ consecutive occurrences!).
    env.remote.queue_get_range_errors(vec![
        RemoteError::NotFound("404 missing".into()),
        RemoteError::NotFound("404 missing".into()),
        RemoteError::PermissionDenied("403 forbidden".into()),
        RemoteError::PermissionDenied("403 forbidden".into()),
        RemoteError::NotFound("404 missing".into()),
    ]);
    for _ in 0..5 {
        let err = hydrator.hydrate_chunk(cid).await.unwrap_err();
        assert!(!matches!(err, HydrateError::Offline));
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert_eq!(breaker.consecutive_transport_failures(), 0);
    }

    // Tamper ciphertext bytes on 5 consecutive Range-GETs -> AEAD auth fails, breaker stays Closed!
    env.remote.set_range_get_tamper(Some(Arc::new(|_, _, buf| {
        if let Some(last) = buf.last_mut() {
            *last ^= 0xFF;
        }
    })));
    for _ in 0..5 {
        let err = hydrator.hydrate_chunk(cid).await.unwrap_err();
        assert!(!matches!(err, HydrateError::Offline));
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert_eq!(breaker.consecutive_transport_failures(), 0);
    }
    env.remote.set_range_get_tamper(None);

    // 2. 3 consecutive transport / 5xx / 429 errors trip Open!
    env.remote.queue_get_range_errors(vec![
        RemoteError::Backend("503 service unavailable".into()),
        RemoteError::RateLimited {
            message: "429 too many requests".into(),
            retry_after_secs: Some(2),
        },
        RemoteError::Backend("TLS reset".into()),
    ]);
    for i in 1..=3 {
        let err = hydrator.hydrate_chunk(cid).await.unwrap_err();
        assert!(!matches!(err, HydrateError::Offline));
        if i < 3 {
            assert_eq!(breaker.state(), BreakerState::Closed);
        }
    }

    let t_open = env.clock.now_ns();
    assert_eq!(
        breaker.state(),
        BreakerState::Open {
            opened_at_ns: t_open,
            next_probe_at_ns: t_open + BREAKER_INITIAL_PROBE_BACKOFF_NS,
            probe_backoff_ns: BREAKER_INITIAL_PROBE_BACKOFF_NS,
        }
    );

    // 3. While Open (< next_probe_at_ns), Hydrate fails in < 1 ms with Offline / EIO and 0 remote calls.
    env.remote.reset_counts();
    let started = Instant::now();
    let offline_err = hydrator.hydrate_chunk(cid).await.unwrap_err();
    let elapsed = started.elapsed();
    assert!(matches!(offline_err, HydrateError::Offline));
    assert!(
        elapsed < Duration::from_millis(5),
        "offline fail-fast took {elapsed:?}"
    );
    assert_eq!(env.remote.counts().get_range, 0);

    // Vfs::read_async maps Offline to VfsError::Io (EIO) with 0 remote calls.
    let open = env.vfs.open(inode, OpenFlags::READ).unwrap();
    let vfs_err = env.vfs.read_async(open.fh, 0, 4096).await.unwrap_err();
    assert!(matches!(vfs_err, VfsError::Io(_)));
    assert_eq!(env.remote.counts().get_range, 0);

    // 4. Probe backoff progression: 5s -> 10s -> 20s -> 30s (capped at 30s).
    for (advance_secs, expected_next_backoff_secs) in [(5, 10), (10, 20), (20, 30), (30, 30)] {
        env.clock.advance_ns(advance_secs * SEC_NS);
        env.remote
            .queue_get_range_errors(vec![RemoteError::Backend("still offline".into())]);
        let _ = hydrator.hydrate_chunk(cid).await.unwrap_err();
        let now = env.clock.now_ns();
        assert_eq!(
            breaker.state(),
            BreakerState::Open {
                opened_at_ns: t_open,
                next_probe_at_ns: now + expected_next_backoff_secs * SEC_NS,
                probe_backoff_ns: expected_next_backoff_secs * SEC_NS,
            }
        );
    }

    // 5. Advance 30s and let the HalfOpen probe succeed -> transitions cleanly back to Closed!
    env.clock.advance_ns(BREAKER_MAX_PROBE_BACKOFF_NS);
    let recovered = env
        .vfs
        .read_async(open.fh, 0, payload.len() as u32)
        .await
        .unwrap();
    assert_eq!(recovered, payload);
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert_eq!(breaker.consecutive_transport_failures(), 0);
    env.vfs.release(open.fh).unwrap();
}

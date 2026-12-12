use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bottomless_core::bpack::PackId;
use bottomless_core::circuit_breaker::{
    BREAKER_INITIAL_PROBE_BACKOFF_NS, BREAKER_MAX_PROBE_BACKOFF_NS, BreakerState, CircuitBreaker,
};
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{ChunkId, MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db};
use bottomless_core::hydrate::{
    GDRIVE_COALESCE_MAX_GAP_BYTES, HydrateError, MAX_COALESCED_RANGE_BYTES, ReadAheadTracker,
    S3_COALESCE_MAX_GAP_BYTES, plan_coalesced_runs,
};
use bottomless_core::local_cache::LocalCache;
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::meta_store::ChunkLocation;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteError,
};
use bottomless_core::space_manager::{
    ASYNC_HOST_FLOOR_MARGIN_BYTES, ASYNC_HOST_TARGET_MARGIN_BYTES, NEAR_FLOOR_MARGIN_BYTES,
    STATVFS_NORMAL_BYTES, STATVFS_NORMAL_INTERVAL_NS, STATVFS_TIGHT_BYTES,
    STATVFS_TIGHT_INTERVAL_NS, SpaceManager, SpaceManagerConfig,
};
use bottomless_core::staging::{SealPlan, StagedFile, compute_sealed_extents_with_hydrate};
use bottomless_core::vfs::{
    CasePolicy, INLINE_MAX_BYTES, InodeId, OpenFlags, PrincipalId, ROOT_INODE, ReadOutcome,
    SetAttr, Vfs, VfsError,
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

#[test]
fn coalescing_gap_boundaries_span_cap_and_multi_pack_isolation() {
    let pack_a = PackId::from_bytes([1u8; 16]);
    let pack_b = PackId::from_bytes([2u8; 16]);
    let make_loc = |id: u8, pack_id: PackId, offset: u64, enc_len: u32| ChunkLocation {
        chunk_id: ChunkId::from_bytes([id; 32]),
        pack_id,
        created_epoch: 1,
        pack_offset: offset,
        pack_enc_len: enc_len,
        raw_len: enc_len,
        compression: 0,
        is_pinned: false,
    };

    // Gap == 128 KiB coalesces under S3; gap == 128 KiB + 1 splits under S3 but coalesces under Drive!
    let c1 = make_loc(1, pack_a, 32, 4096);
    let c2_exact_s3 = make_loc(2, pack_a, 32 + 4096 + S3_COALESCE_MAX_GAP_BYTES, 4096);
    let runs_s3_exact = plan_coalesced_runs(&[c1, c2_exact_s3], S3_COALESCE_MAX_GAP_BYTES);
    assert_eq!(runs_s3_exact.len(), 1);

    let c2_over_s3 = make_loc(3, pack_a, 32 + 4096 + S3_COALESCE_MAX_GAP_BYTES + 1, 4096);
    let runs_s3_split = plan_coalesced_runs(&[c1, c2_over_s3], S3_COALESCE_MAX_GAP_BYTES);
    assert_eq!(runs_s3_split.len(), 2);
    let runs_drive_coalesce = plan_coalesced_runs(&[c1, c2_over_s3], GDRIVE_COALESCE_MAX_GAP_BYTES);
    assert_eq!(runs_drive_coalesce.len(), 1);

    // Gap == 256 KiB + 1 splits even under Drive.
    let c2_over_drive = make_loc(
        4,
        pack_a,
        32 + 4096 + GDRIVE_COALESCE_MAX_GAP_BYTES + 1,
        4096,
    );
    assert_eq!(
        plan_coalesced_runs(&[c1, c2_over_drive], GDRIVE_COALESCE_MAX_GAP_BYTES).len(),
        2
    );

    // Span exceeding MAX_COALESCED_RANGE_BYTES splits even with 0-byte gaps.
    let big_len = (MAX_COALESCED_RANGE_BYTES / 2 + 1024 * 1024) as u32;
    let big1 = make_loc(10, pack_a, 32, big_len);
    let big2 = make_loc(11, pack_a, 32 + u64::from(big_len), big_len);
    assert!(u64::from(big_len) * 2 > MAX_COALESCED_RANGE_BYTES);
    assert_eq!(
        plan_coalesced_runs(&[big1, big2], S3_COALESCE_MAX_GAP_BYTES).len(),
        2
    );

    // Chunks in different Packs NEVER coalesce even at identical offsets.
    let p1 = make_loc(20, pack_a, 32, 4096);
    let p2 = make_loc(21, pack_b, 32 + 4096, 4096);
    assert_eq!(
        plan_coalesced_runs(&[p1, p2], GDRIVE_COALESCE_MAX_GAP_BYTES).len(),
        2
    );
}

#[tokio::test]
async fn host_free_floor_enforces_enospc_when_no_clean_chunks_evictable() {
    let floor = 5 * 1024 * 1024 * 1024u64;
    let host_free = Arc::new(AtomicU64::new(floor - 4096));
    let cb = host_free.clone();
    let cfg = SpaceManagerConfig {
        cache_max_bytes: 50 * 1024 * 1024 * 1024,
        host_free_floor_bytes: floor,
        host_free_bytes_override: Some(Arc::new(move || cb.load(Ordering::SeqCst))),
    };
    let env = setup_runtime_env(11_000 * SEC_NS, BackendProfile::S3, cfg);

    let (_attr, open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"floor_enospc.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    let data = deterministic_bytes(88, 64 * 1024);
    let err = env.vfs.write(open.fh, 0, &data).unwrap_err();
    assert!(
        matches!(err, VfsError::NoSpace),
        "expected ENOSPC at host_free_floor_bytes, got {err:?}"
    );

    // Once host free space rises above floor + write size, write succeeds cleanly.
    host_free.store(floor + 1024 * 1024, Ordering::SeqCst);
    env.vfs.space_manager().unwrap().force_refresh_host_free();
    let written = env.vfs.write(open.fh, 0, &data).unwrap();
    assert_eq!(written as usize, data.len());
    env.vfs.release(open.fh).unwrap();
}

#[tokio::test]
async fn breaker_ignores_unsupported_and_rejects_concurrent_half_open_and_stale_permits() {
    let clock = Arc::new(ManualClock::new(20_000 * SEC_NS));
    let breaker = Arc::new(CircuitBreaker::new(clock.clone()));

    // Unsupported, Permanent, and InvalidGrant NEVER trip the breaker.
    for _ in 0..5 {
        let p = breaker.acquire().unwrap();
        p.record_remote_error(&RemoteError::Unsupported("not supported".into()));
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert_eq!(breaker.consecutive_transport_failures(), 0);

        let p2 = breaker.acquire().unwrap();
        p2.record_remote_error(&RemoteError::Permanent("range not satisfied".into()));
        assert_eq!(breaker.state(), BreakerState::Closed);

        let p3 = breaker.acquire().unwrap();
        p3.record_remote_error(&RemoteError::InvalidGrant("token revoked".into()));
        assert_eq!(breaker.state(), BreakerState::Closed);
    }

    // Grab a pre-open permit BEFORE tripping Open to verify stale permit isolation.
    let stale_pre_open = breaker.acquire().unwrap();

    for _ in 0..3 {
        let p = breaker.acquire().unwrap();
        p.record_remote_error(&RemoteError::Backend("timeout".into()));
    }
    assert!(matches!(breaker.state(), BreakerState::Open { .. }));

    // Advance 5s -> first acquire transitions Open -> HalfOpen; second concurrent acquire fails!
    clock.advance_ns(BREAKER_INITIAL_PROBE_BACKOFF_NS);
    let probe = breaker.acquire().unwrap();
    assert!(probe.is_probe());
    assert_eq!(breaker.state(), BreakerState::HalfOpen);
    assert!(breaker.acquire().is_err());
    assert!(breaker.acquire_closed_only().is_err());

    // Stale pre-open permit finishing while HalfOpen MUST NOT close or re-open the breaker!
    stale_pre_open.record_success();
    assert_eq!(breaker.state(), BreakerState::HalfOpen);

    // Real probe succeeds -> breaker returns to Closed.
    probe.record_success();
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[tokio::test]
async fn seal_and_truncate_staged_file_with_evicted_base_extents_hydrates_cleanly() {
    let env = setup_runtime_env(
        12_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );

    let payload = deterministic_bytes(303, 300 * 1024);
    let inode = write_and_seal(&env.vfs, b"evicted_base.bin", &payload);
    env.packer.flush().await.unwrap();

    // Evict all base chunks from Local Cache.
    let evicted = env.vfs.evictor().unwrap().evict_inode(inode).unwrap();
    assert!(evicted.chunks_evicted >= 1);

    // Truncate to 1 KiB (<= 4 KiB Inline Payload) and seal: sealing must hydrate the evicted base
    // chunk to read the surviving 1 KiB prefix instead of failing with NotFound/EIO!
    env.vfs
        .setattr(
            inode,
            SetAttr {
                size: Some(1024),
                ..Default::default()
            },
        )
        .unwrap();
    env.vfs.seal_all_now().unwrap();

    let open = env.vfs.open(inode, OpenFlags::READ).unwrap();
    let got = env.vfs.read_async(open.fh, 0, 1024).await.unwrap();
    assert_eq!(got, &payload[..1024]);
    env.vfs.release(open.fh).unwrap();
}

#[test]
fn space_manager_init_sparse_work_file_and_open_o_trunc_dirty_non_leak() {
    let env = setup_runtime_env(
        13_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let sm = env.vfs.space_manager().unwrap();

    // Create a file, write 128 KiB (staged in work/<inode>.dat), do NOT seal yet.
    let (attr, open) = env
        .vfs
        .create(
            ROOT_INODE,
            b"trunc_test.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    let data = deterministic_bytes(404, 128 * 1024);
    env.vfs.write(open.fh, 0, &data).unwrap();
    assert_eq!(sm.dirty_bytes(), 128 * 1024);
    env.vfs.release(open.fh).unwrap();

    // Re-open with O_TRUNC: staged dirty_bytes must be decremented back to 0!
    let trunc_open = env
        .vfs
        .open(
            attr.inode,
            OpenFlags(OpenFlags::WRITE.0 | OpenFlags::TRUNCATE.0),
        )
        .unwrap();
    assert_eq!(sm.dirty_bytes(), 0);
    env.vfs.release(trunc_open.fh).unwrap();

    // Also test sparse work file initialization in SpaceManager::from_local_cache:
    // a 100 MiB sparse file with 0 dirty ranges must report 0 dirty_bytes, not 100 MiB!
    let tmp2 = tempdir().unwrap();
    let lc = LocalCache::open(tmp2.path(), 1_000).unwrap();
    let sparse_path = lc.work_file_path(InodeId(77));
    let sparse_file = std::fs::File::create(&sparse_path).unwrap();
    sparse_file.set_len(100 * 1024 * 1024).unwrap();
    drop(sparse_file);

    let sm2 = SpaceManager::from_local_cache(
        &lc,
        Arc::new(ManualClock::new(1_000)),
        default_space_config(64 * 1024 * 1024),
    )
    .unwrap();
    assert!(
        sm2.dirty_bytes() < 1024 * 1024,
        "sparse 100 MiB work file should not be counted as 100 MiB dirty, got {}",
        sm2.dirty_bytes()
    );
}

#[test]
fn non_tokio_os_thread_cold_read_does_not_wedge_in_flight() {
    // Set up and pack a file inside a temporary runtime, then perform a synchronous Vfs::read
    // on a plain non-Tokio OS thread (no runtime handle attached) and verify clean completion
    // with 0 wedged `in_flight` entries!
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let env = setup_runtime_env(
        14_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let payload = deterministic_bytes(909, 300 * 1024);
    let inode = write_and_seal(&env.vfs, b"sync_cold.bin", &payload);
    rt.block_on(env.packer.flush()).unwrap();
    env.vfs.evictor().unwrap().evict_inode(inode).unwrap();
    drop(rt);

    // Now on a plain OS thread with no Tokio runtime active:
    let open = env.vfs.open(inode, OpenFlags::READ).unwrap();
    let got = env.vfs.read(open.fh, 0, payload.len() as u32).unwrap();
    assert_eq!(got, payload);
    assert_eq!(env.vfs.hydrator().unwrap().in_flight_count(), 0);
    env.vfs.release(open.fh).unwrap();
}

#[tokio::test]
async fn append_to_evicted_multichunk_file_hydrates_only_tail_not_prefix() {
    let env = setup_runtime_env(
        15_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );

    // Create a ~3 MiB multi-chunk file (>= 4 chunks), pack it, and evict ALL chunks.
    let initial = deterministic_bytes(606, 3 * 1024 * 1024);
    let inode = write_and_seal(&env.vfs, b"append_evicted.bin", &initial);
    env.packer.flush().await.unwrap();

    let extents = env.vfs.meta_store().read_extents(inode).unwrap();
    let cids: Vec<ChunkId> = extents.iter().filter_map(|e| e.chunk_id).collect();
    assert!(cids.len() >= 4, "expected >= 4 chunks, got {}", cids.len());

    let evicted = env.vfs.evictor().unwrap().evict_inode(inode).unwrap();
    assert_eq!(evicted.chunks_evicted, cids.len());

    // Append 16 KiB to the end and seal: ONLY the touched tail chunk should be hydrated;
    // untouched prefix chunks MUST remain evicted (0 Range-GETs for prefix chunks)!
    env.remote.reset_counts();
    let open = env
        .vfs
        .open(inode, OpenFlags(OpenFlags::WRITE.0 | OpenFlags::APPEND.0))
        .unwrap();
    let tail_extra = deterministic_bytes(607, 16 * 1024);
    env.vfs.write(open.fh, 0, &tail_extra).unwrap();
    env.vfs.release(open.fh).unwrap();
    env.vfs.seal_all_now().unwrap();

    assert!(
        env.remote.counts().get_range <= 1,
        "pure append should hydrate at most 1 tail chunk, got {} Range-GETs",
        env.remote.counts().get_range
    );
    // All untouched prefix chunks (0..len-1) MUST still be absent from Local Cache!
    for prefix_cid in &cids[..cids.len() - 1] {
        assert!(
            !env.vfs.local_cache().is_chunk_cached(prefix_cid),
            "untouched prefix chunk {} should not have been hydrated during pure append seal",
            prefix_cid.to_hex()
        );
    }

    // Verify full file reads back accurately (hydrating the remaining prefix on read).
    let open_r = env.vfs.open(inode, OpenFlags::READ).unwrap();
    let full = env
        .vfs
        .read_async(open_r.fh, 0, (initial.len() + tail_extra.len()) as u32)
        .await
        .unwrap();
    assert_eq!(&full[..initial.len()], &initial[..]);
    assert_eq!(&full[initial.len()..], &tail_extra[..]);
    env.vfs.release(open_r.fh).unwrap();
}

#[tokio::test]
async fn half_open_probe_multi_run_hydrate_chunks_succeeds() {
    let env = setup_runtime_env(
        16_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );

    // Put two files in two separate Packs so `hydrate_chunks` produces 2 runs.
    let p1 = deterministic_bytes(701, 200 * 1024);
    let ino1 = write_and_seal(&env.vfs, b"probe_a.bin", &p1);
    env.packer.flush().await.unwrap();

    let p2 = deterministic_bytes(702, 200 * 1024);
    let ino2 = write_and_seal(&env.vfs, b"probe_b.bin", &p2);
    env.packer.flush().await.unwrap();

    let cid1 = env.vfs.meta_store().read_extents(ino1).unwrap()[0]
        .chunk_id
        .unwrap();
    let cid2 = env.vfs.meta_store().read_extents(ino2).unwrap()[0]
        .chunk_id
        .unwrap();

    env.vfs.evictor().unwrap().evict_inode(ino1).unwrap();
    env.vfs.evictor().unwrap().evict_inode(ino2).unwrap();

    // Trip the circuit breaker to Open via 3 transient transport failures, then advance the
    // clock past the cooldown so the breaker allows a single `HalfOpen` probe permit.
    let hydrator = env.vfs.hydrator().unwrap();
    let breaker = hydrator.circuit_breaker();
    env.remote.queue_get_range_errors(vec![
        RemoteError::Backend("offline 1".into()),
        RemoteError::Backend("offline 2".into()),
        RemoteError::Backend("offline 3".into()),
    ]);
    for _ in 0..3 {
        let _ = hydrator.hydrate_chunk(cid1).await;
    }
    assert!(matches!(breaker.state(), BreakerState::Open { .. }));

    env.clock.advance_ns(60 * SEC_NS);

    // Hydrating across 2 distinct Packs in `HalfOpen` must await the probe run to close the
    // breaker and then hydrate the second run cleanly instead of failing with `Offline`.
    hydrator.hydrate_chunks(&[cid1, cid2]).await.unwrap();
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert!(env.vfs.local_cache().is_chunk_cached(&cid1));
    assert!(env.vfs.local_cache().is_chunk_cached(&cid2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_inline_demotion_guards_base_chunks_against_eviction() {
    let env = setup_runtime_env(
        17_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );

    let initial = deterministic_bytes(801, 256 * 1024);
    let inode = write_and_seal(&env.vfs, b"inline_guard.bin", &initial);
    env.packer.flush().await.unwrap();

    let base_extents = env.vfs.meta_store().read_extents(inode).unwrap();
    let base_cid = base_extents[0].chunk_id.unwrap();
    let evictor = env.vfs.evictor().unwrap();
    let local_cache = env.vfs.local_cache();
    let hydrator = env.vfs.hydrator().unwrap();

    // Evict the base Chunk so sealing must invoke `ensure_chunk`.
    assert!(evictor.evict_chunk(base_cid).unwrap().is_some());
    assert!(!local_cache.is_chunk_cached(&base_cid));

    // Stage a truncate below `INLINE_MAX_BYTES` so sealing takes the Inline Payload demotion path.
    let demoted_len = (INLINE_MAX_BYTES / 2) as u64;
    let mut stage = StagedFile::create(
        local_cache,
        inode,
        initial.len() as u64,
        base_extents,
        None,
        env.clock.now_ns(),
    )
    .unwrap();
    stage
        .truncate(demoted_len, env.clock.now_ns(), env.clock.now_ns())
        .unwrap();

    // Error path: ensure_chunk failure must not leak `open_chunk_refs`.
    let err = compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|cid| {
        assert!(
            local_cache.is_chunk_open_for_read(&cid),
            "base chunk must hold a read guard before ensure_chunk runs"
        );
        Err(VfsError::Io("injected hydrate failure".into()))
    })
    .unwrap_err();
    assert!(matches!(err, VfsError::Io(_)));
    assert!(
        !local_cache.is_chunk_open_for_read(&base_cid),
        "ChunkReadGuard leaked after inline demotion error"
    );

    // Deterministic TOCTOU: inside `ensure_chunk`, hydrate the base Chunk and immediately try to
    // evict it. Without a `ChunkReadGuard` held across hydration + read, eviction would unlink
    // the file and `stage.read_at` would fail with ENOENT.
    let handle = tokio::runtime::Handle::current();
    let plan = tokio::task::block_in_place(|| {
        compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|cid| {
            handle
                .block_on(hydrator.hydrate_chunk(cid))
                .map_err(|e| VfsError::Io(format!("hydrate failed: {e}")))?;
            assert!(
                evictor.evict_chunk(cid)?.is_none(),
                "Evictor must not evict guarded base chunk during inline demotion seal"
            );
            Ok(())
        })
    })
    .unwrap();

    match plan {
        SealPlan::Inline(bytes) => assert_eq!(bytes, initial[..demoted_len as usize]),
        other => panic!("expected SealPlan::Inline, got {other:?}"),
    }

    // After sealing finishes, the read guard must be released and the Clean base Chunk evictable.
    assert!(!local_cache.is_chunk_open_for_read(&base_cid));
    let summary = evictor.evict_to_target(0).unwrap();
    assert!(summary.chunks_evicted >= 1);
    assert!(!local_cache.is_chunk_cached(&base_cid));

    stage.remove_work_file();
    local_cache.remove_active_write_file(inode).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_fastcdc_guards_base_chunks_against_eviction() {
    let env = setup_runtime_env(
        18_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );

    let initial = deterministic_bytes(802, 512 * 1024);
    let inode = write_and_seal(&env.vfs, b"fastcdc_guard.bin", &initial);
    env.packer.flush().await.unwrap();

    let base_extents = env.vfs.meta_store().read_extents(inode).unwrap();
    let base_cids: Vec<ChunkId> = base_extents.iter().filter_map(|e| e.chunk_id).collect();
    assert!(!base_cids.is_empty());

    let evictor = env.vfs.evictor().unwrap();
    let local_cache = env.vfs.local_cache();
    let hydrator = env.vfs.hydrator().unwrap();

    // Evict all base Chunks so FastCDC `StagedWindowReader` must hydrate touched base Chunks.
    let evicted = evictor.evict_inode(inode).unwrap();
    assert_eq!(evicted.chunks_evicted, base_cids.len());

    // Stage a partial write in the middle of the first Chunk so FastCDC must read untouched bytes
    // from the base Chunk alongside the dirty range.
    let patch = deterministic_bytes(803, 4096);
    let mut stage = StagedFile::create(
        local_cache,
        inode,
        initial.len() as u64,
        base_extents,
        None,
        env.clock.now_ns(),
    )
    .unwrap();
    stage
        .write_at(16 * 1024, &patch, env.clock.now_ns())
        .unwrap();

    // Error path: ensure_chunk failure must not leak `open_chunk_refs`.
    let err = compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|cid| {
        assert!(
            local_cache.is_chunk_open_for_read(&cid),
            "base chunk must hold a read guard before ensure_chunk runs"
        );
        Err(VfsError::Io("injected hydrate failure".into()))
    })
    .unwrap_err();
    assert!(matches!(err, VfsError::Io(_)));
    for cid in &base_cids {
        assert!(
            !local_cache.is_chunk_open_for_read(cid),
            "ChunkReadGuard leaked after FastCDC error"
        );
    }

    // Deterministic TOCTOU: hydrate each touched Chunk and immediately attempt to evict it.
    let handle = tokio::runtime::Handle::current();
    let plan = tokio::task::block_in_place(|| {
        compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|cid| {
            handle
                .block_on(hydrator.hydrate_chunk(cid))
                .map_err(|e| VfsError::Io(format!("hydrate failed: {e}")))?;
            assert!(
                evictor.evict_chunk(cid)?.is_none(),
                "Evictor must not evict guarded base chunk during FastCDC seal"
            );
            Ok(())
        })
    })
    .unwrap();

    assert!(matches!(plan, SealPlan::Chunks { .. }));

    // After sealing finishes, all read guards must be released and Clean base Chunks evictable.
    for cid in &base_cids {
        assert!(!local_cache.is_chunk_open_for_read(cid));
    }
    let summary = evictor.evict_to_target(0).unwrap();
    assert!(summary.chunks_evicted >= 1);
    for cid in &base_cids {
        assert!(!local_cache.is_chunk_cached(cid));
    }

    stage.remove_work_file();
    local_cache.remove_active_write_file(inode).unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_retries_ensure_chunk_after_stale_singleflight_miss() {
    use std::collections::HashSet;
    use std::sync::Mutex;

    let env = setup_runtime_env(
        21_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let evictor = env.vfs.evictor().unwrap();
    let local_cache = env.vfs.local_cache();
    let hydrator = env.vfs.hydrator().unwrap();
    let handle = tokio::runtime::Handle::current();

    // 1. Inline Payload demotion path: first `ensure_chunk` returns `Ok(())` without populating
    // the cache (simulating a stale singleflight hit); second call hydrates while guarded.
    let inline_initial = deterministic_bytes(1201, 256 * 1024);
    let inline_inode = write_and_seal(&env.vfs, b"stale_sf_inline.bin", &inline_initial);
    env.packer.flush().await.unwrap();
    let inline_extents = env.vfs.meta_store().read_extents(inline_inode).unwrap();
    let inline_cid = inline_extents[0].chunk_id.unwrap();
    assert!(evictor.evict_chunk(inline_cid).unwrap().is_some());

    let demoted_len = (INLINE_MAX_BYTES / 2) as u64;
    let mut inline_stage = StagedFile::create(
        local_cache,
        inline_inode,
        inline_initial.len() as u64,
        inline_extents,
        None,
        env.clock.now_ns(),
    )
    .unwrap();
    inline_stage
        .truncate(demoted_len, env.clock.now_ns(), env.clock.now_ns())
        .unwrap();

    let inline_calls = AtomicU64::new(0);
    let plan = tokio::task::block_in_place(|| {
        compute_sealed_extents_with_hydrate(&inline_stage, local_cache, env.vfs.keys(), &|cid| {
            assert!(local_cache.is_chunk_open_for_read(&cid));
            if inline_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                // Simulate stale singleflight returning `Ok(())` while Chunk is still absent.
                return Ok(());
            }
            handle
                .block_on(hydrator.hydrate_chunk(cid))
                .map_err(|e| VfsError::Io(format!("hydrate failed: {e}")))
        })
    })
    .unwrap();
    assert_eq!(inline_calls.load(Ordering::Relaxed), 2);
    match plan {
        SealPlan::Inline(bytes) => assert_eq!(bytes, inline_initial[..demoted_len as usize]),
        other => panic!("expected SealPlan::Inline, got {other:?}"),
    }
    assert!(!local_cache.is_chunk_open_for_read(&inline_cid));
    inline_stage.remove_work_file();
    local_cache.remove_active_write_file(inline_inode).unwrap();

    // 2. FastCDC `StagedWindowReader` path: same stale-singleflight simulation per touched Chunk.
    let fastcdc_initial = deterministic_bytes(1202, 512 * 1024);
    let fastcdc_inode = write_and_seal(&env.vfs, b"stale_sf_fastcdc.bin", &fastcdc_initial);
    env.packer.flush().await.unwrap();
    let fastcdc_extents = env.vfs.meta_store().read_extents(fastcdc_inode).unwrap();
    let fastcdc_cids: Vec<ChunkId> = fastcdc_extents.iter().filter_map(|e| e.chunk_id).collect();
    assert_eq!(
        evictor.evict_inode(fastcdc_inode).unwrap().chunks_evicted,
        fastcdc_cids.len()
    );

    let patch = deterministic_bytes(1203, 4096);
    let mut fastcdc_stage = StagedFile::create(
        local_cache,
        fastcdc_inode,
        fastcdc_initial.len() as u64,
        fastcdc_extents,
        None,
        env.clock.now_ns(),
    )
    .unwrap();
    fastcdc_stage
        .write_at(16 * 1024, &patch, env.clock.now_ns())
        .unwrap();

    let missed_once: Mutex<HashSet<ChunkId>> = Mutex::new(HashSet::new());
    let fastcdc_retries = AtomicU64::new(0);
    let plan = tokio::task::block_in_place(|| {
        compute_sealed_extents_with_hydrate(&fastcdc_stage, local_cache, env.vfs.keys(), &|cid| {
            assert!(local_cache.is_chunk_open_for_read(&cid));
            if missed_once.lock().unwrap().insert(cid) {
                // First call for this Chunk simulates a stale singleflight hit.
                return Ok(());
            }
            fastcdc_retries.fetch_add(1, Ordering::Relaxed);
            handle
                .block_on(hydrator.hydrate_chunk(cid))
                .map_err(|e| VfsError::Io(format!("hydrate failed: {e}")))
        })
    })
    .unwrap();
    assert!(fastcdc_retries.load(Ordering::Relaxed) >= 1);
    assert!(matches!(plan, SealPlan::Chunks { .. }));
    for cid in &fastcdc_cids {
        assert!(!local_cache.is_chunk_open_for_read(cid));
    }
    fastcdc_stage.remove_work_file();
    local_cache.remove_active_write_file(fastcdc_inode).unwrap();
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
async fn crash_recovery_partial_write_with_evicted_base_online_reopen_and_seal() {
    let env = ReopenableEnv::new(0x44, 20_000 * SEC_NS);

    let payload = deterministic_bytes(4401, 300 * 1024);
    let patch_offset: u64 = 16 * 1024;
    let patch = deterministic_bytes(4402, 8 * 1024);
    let mut expected = payload.clone();
    expected[patch_offset as usize..patch_offset as usize + patch.len()].copy_from_slice(&patch);

    let inode = {
        let (vfs, packer) = env.open(3600 * SEC_NS);
        let inode = write_and_seal(&vfs, b"evicted_partial.bin", &payload);
        packer.flush().await.unwrap();
        let evicted = vfs.evictor().unwrap().evict_inode(inode).unwrap();
        assert!(evicted.chunks_evicted >= 1);

        // Partial write + fsync + release without sealing, then simulate crash by dropping VFS.
        let open = vfs.open(inode, OpenFlags::WRITE).unwrap();
        vfs.write(open.fh, patch_offset, &patch).unwrap();
        vfs.fsync(open.fh, false).unwrap();
        vfs.release(open.fh).unwrap();
        assert!(vfs.local_cache().work_file_path(inode).exists());
        inode
    };

    // Reopen online via open_with_runtime: must succeed instead of failing with ENOENT!
    env.clock.advance_ns(10 * SEC_NS);
    let (vfs, packer) = env.open(3600 * SEC_NS);

    assert_eq!(vfs.getattr(inode).unwrap().size, expected.len() as u64);

    // Sync `Vfs::read` on a restored staged file must hydrate evicted base chunks and return the
    // exact merged base + overwritten bytes.
    let open = vfs.open(inode, OpenFlags::READ).unwrap();
    let got_sync = vfs.read(open.fh, 0, expected.len() as u32).unwrap();
    assert_eq!(got_sync, expected);
    // Async read must also return the exact merged bytes.
    let got_async = vfs
        .read_async(open.fh, 0, expected.len() as u32)
        .await
        .unwrap();
    assert_eq!(got_async, expected);
    vfs.release(open.fh).unwrap();

    // Subsequent sealing (and Packer flush) must commit cleanly and remove work/<inode>.dat +
    // active_write_files row.
    packer.flush().await.unwrap();
    assert!(!vfs.local_cache().work_file_path(inode).exists());
    assert!(
        vfs.local_cache()
            .list_active_write_files()
            .unwrap()
            .is_empty()
    );
    assert_eq!(vfs.space_manager().unwrap().dirty_bytes(), 0);

    let open = vfs.open(inode, OpenFlags::READ).unwrap();
    let got_after = vfs
        .read_async(open.fh, 0, expected.len() as u32)
        .await
        .unwrap();
    assert_eq!(got_after, expected);
    vfs.release(open.fh).unwrap();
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

#[tokio::test]
async fn crash_recovery_partial_truncate_with_evicted_base_online_and_offline() {
    let env = ReopenableEnv::new(0x46, 22_000 * SEC_NS);

    let payload_chunked = deterministic_bytes(4601, 300 * 1024);
    let trunc_chunked_len: u64 = 100 * 1024;
    let payload_inline = deterministic_bytes(4602, 300 * 1024);
    let trunc_inline_len: u64 = 1024;

    let (ino_chunked, ino_inline) = {
        let (vfs, packer) = env.open(3600 * SEC_NS);
        let ino_chunked = write_and_seal(&vfs, b"trunc_chunked.bin", &payload_chunked);
        let ino_inline = write_and_seal(&vfs, b"trunc_inline.bin", &payload_inline);
        packer.flush().await.unwrap();

        assert!(
            vfs.evictor()
                .unwrap()
                .evict_inode(ino_chunked)
                .unwrap()
                .chunks_evicted
                >= 1
        );
        assert!(
            vfs.evictor()
                .unwrap()
                .evict_inode(ino_inline)
                .unwrap()
                .chunks_evicted
                >= 1
        );

        // Partial truncate both evicted files without sealing, then simulate crash.
        vfs.setattr(
            ino_chunked,
            SetAttr {
                size: Some(trunc_chunked_len),
                ..Default::default()
            },
        )
        .unwrap();
        vfs.setattr(
            ino_inline,
            SetAttr {
                size: Some(trunc_inline_len),
                ..Default::default()
            },
        )
        .unwrap();
        (ino_chunked, ino_inline)
    };

    // Reopen offline first: mount must succeed and report both truncated sizes.
    env.set_offline(true);
    env.clock.advance_ns(10 * SEC_NS);
    {
        let (vfs, _) = env.open(3600 * SEC_NS);
        assert_eq!(vfs.getattr(ino_chunked).unwrap().size, trunc_chunked_len);
        assert_eq!(vfs.getattr(ino_inline).unwrap().size, trunc_inline_len);

        let open = vfs.open(ino_chunked, OpenFlags::READ).unwrap();
        assert!(vfs.read_async(open.fh, 0, 4096).await.is_err());
        // Reading at/past truncated EOF returns empty immediately even offline.
        assert!(
            vfs.read_async(open.fh, trunc_chunked_len, 4096)
                .await
                .unwrap()
                .is_empty()
        );
        vfs.release(open.fh).unwrap();
    }

    // Reopen online and verify both partial truncates read accurately and seal cleanly.
    env.set_offline(false);
    env.clock.advance_ns(10 * SEC_NS);
    let (vfs, _) = env.open(3600 * SEC_NS);
    assert_eq!(vfs.getattr(ino_chunked).unwrap().size, trunc_chunked_len);
    assert_eq!(vfs.getattr(ino_inline).unwrap().size, trunc_inline_len);

    let open_c = vfs.open(ino_chunked, OpenFlags::READ).unwrap();
    let got_c = vfs
        .read_async(open_c.fh, 0, trunc_chunked_len as u32)
        .await
        .unwrap();
    assert_eq!(got_c, &payload_chunked[..trunc_chunked_len as usize]);
    vfs.release(open_c.fh).unwrap();

    let open_i = vfs.open(ino_inline, OpenFlags::READ).unwrap();
    let got_i = vfs
        .read_async(open_i.fh, 0, trunc_inline_len as u32)
        .await
        .unwrap();
    assert_eq!(got_i, &payload_inline[..trunc_inline_len as usize]);
    vfs.release(open_i.fh).unwrap();

    let sealed = vfs.seal_all_now().unwrap();
    assert_eq!(sealed, 2);
    assert!(!vfs.local_cache().work_file_path(ino_chunked).exists());
    assert!(!vfs.local_cache().work_file_path(ino_inline).exists());
    assert!(
        vfs.local_cache()
            .list_active_write_files()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn crash_recovery_background_sealer_backs_off_offline_and_seals_on_reconnect() {
    let env = ReopenableEnv::new(0x47, 23_000 * SEC_NS);
    let payload = deterministic_bytes(4701, 300 * 1024);
    let patch_offset: u64 = 16 * 1024;
    let patch = deterministic_bytes(4702, 8 * 1024);
    let mut expected = payload.clone();
    expected[patch_offset as usize..patch_offset as usize + patch.len()].copy_from_slice(&patch);

    let inode = {
        let (vfs, packer) = env.open(3600 * SEC_NS);
        let inode = write_and_seal(&vfs, b"bg_seal_recovered.bin", &payload);
        packer.flush().await.unwrap();
        assert!(
            vfs.evictor()
                .unwrap()
                .evict_inode(inode)
                .unwrap()
                .chunks_evicted
                >= 1
        );

        let open = vfs.open(inode, OpenFlags::WRITE).unwrap();
        vfs.write(open.fh, patch_offset, &patch).unwrap();
        vfs.fsync(open.fh, false).unwrap();
        vfs.release(open.fh).unwrap();
        inode
    };

    // Reopen offline with a short 50ms seal debounce.
    env.set_offline(true);
    let (vfs, _) = env.open(50_000_000);
    // Advance past the 50ms debounce and trigger one failed seal attempt so the retry backoff
    // (5s) is armed; a subsequent `seal_due_inodes()` before the 5s backoff expires must be a
    // fast no-op (not hitting remote again).
    env.clock.advance_ns(100_000_000);
    assert!(vfs.seal_due_inodes().is_err());
    let calls_after_fail = env.remote.counts().get_range;
    assert_eq!(vfs.seal_due_inodes().unwrap(), 0);
    assert_eq!(env.remote.counts().get_range, calls_after_fail);

    // Restore connectivity and advance clock past both the 5s seal retry backoff and circuit
    // breaker backoff; the background `sealer_thread` must automatically seal the file without
    // any manual `seal_all_now()` call!
    env.set_offline(false);
    env.clock.advance_ns(BREAKER_MAX_PROBE_BACKOFF_NS + SEC_NS);

    let deadline = Instant::now() + Duration::from_secs(3);
    while vfs.local_cache().work_file_path(inode).exists() {
        assert!(
            Instant::now() < deadline,
            "background sealer did not seal recovered file after reconnect"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        vfs.local_cache()
            .list_active_write_files()
            .unwrap()
            .is_empty()
    );
    let open = vfs.open(inode, OpenFlags::READ).unwrap();
    let got = vfs.read(open.fh, 0, expected.len() as u32).unwrap();
    assert_eq!(got, expected);
    vfs.release(open.fh).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_fastcdc_preserves_typed_vfs_errors() {
    let env = setup_runtime_env(
        22_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let initial = deterministic_bytes(1301, 256 * 1024);
    let inode = write_and_seal(&env.vfs, b"typed_err.bin", &initial);
    env.packer.flush().await.unwrap();

    let base_extents = env.vfs.meta_store().read_extents(inode).unwrap();
    let base_cids: Vec<ChunkId> = base_extents.iter().filter_map(|e| e.chunk_id).collect();
    assert!(!base_cids.is_empty());

    let evictor = env.vfs.evictor().unwrap();
    let local_cache = env.vfs.local_cache();
    assert_eq!(
        evictor.evict_inode(inode).unwrap().chunks_evicted,
        base_cids.len()
    );

    let patch = deterministic_bytes(1302, 4096);
    let mut stage = StagedFile::create(
        local_cache,
        inode,
        initial.len() as u64,
        base_extents,
        None,
        env.clock.now_ns(),
    )
    .unwrap();
    stage
        .write_at(16 * 1024, &patch, env.clock.now_ns())
        .unwrap();

    // FastCDC must preserve `VfsError::NoSpace`, `PermissionDenied`, and `ReadOnly` verbatim.
    let err = compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|_| {
        Err(VfsError::NoSpace)
    })
    .unwrap_err();
    assert!(
        matches!(err, VfsError::NoSpace),
        "expected VfsError::NoSpace, got {err:?}"
    );

    let err = compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|_| {
        Err(VfsError::PermissionDenied)
    })
    .unwrap_err();
    assert!(
        matches!(err, VfsError::PermissionDenied),
        "expected VfsError::PermissionDenied, got {err:?}"
    );

    let err = compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|_| {
        Err(VfsError::ReadOnly)
    })
    .unwrap_err();
    assert!(
        matches!(err, VfsError::ReadOnly),
        "expected VfsError::ReadOnly, got {err:?}"
    );

    for cid in &base_cids {
        assert!(!local_cache.is_chunk_open_for_read(cid));
    }
    stage.remove_work_file();
    local_cache.remove_active_write_file(inode).unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_hydration_still_enforces_host_free_floor_and_returns_nospace() {
    let host_free = Arc::new(AtomicU64::new(100 * 1024 * 1024));
    let host_free_probe = host_free.clone();
    let cfg = SpaceManagerConfig {
        cache_max_bytes: 14_000,
        host_free_floor_bytes: 10_000,
        host_free_bytes_override: Some(Arc::new(move || host_free_probe.load(Ordering::Relaxed))),
    };
    let env = setup_runtime_env(24_000 * SEC_NS, BackendProfile::S3, cfg);

    let file_init = deterministic_bytes(1501, 6_000);
    let inode = write_and_seal(&env.vfs, b"host_floor_seal.bin", &file_init);
    env.packer.flush().await.unwrap();

    // Evict base Chunk and stage an append while host free space is healthy.
    assert!(
        env.vfs
            .evictor()
            .unwrap()
            .evict_inode(inode)
            .unwrap()
            .chunks_evicted
            >= 1
    );
    let append = deterministic_bytes(1502, 1_500);
    let open_w = env
        .vfs
        .open(inode, OpenFlags(OpenFlags::WRITE.0 | OpenFlags::APPEND.0))
        .unwrap();
    env.vfs.write(open_w.fh, 0, &append).unwrap();
    env.vfs.release(open_w.fh).unwrap();

    // Drop host free space below `host_free_floor_bytes`: seal hydration MUST fail with exact
    // `VfsError::NoSpace` (ADR-0007), never `VfsError::Io`.
    host_free.store(8_000, Ordering::Relaxed);
    let vfs_fail = env.vfs.clone();
    let err = tokio::task::spawn_blocking(move || vfs_fail.seal_all_now())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(err, VfsError::NoSpace),
        "expected VfsError::NoSpace when host free floor violated during seal, got {err:?}"
    );

    // Restore host free space: seal must now succeed cleanly.
    host_free.store(100 * 1024 * 1024, Ordering::Relaxed);
    let vfs_ok = env.vfs.clone();
    tokio::task::spawn_blocking(move || vfs_ok.seal_all_now())
        .await
        .unwrap()
        .expect("seal_all_now must succeed once host free space recovers");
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
async fn staged_file_protects_cached_base_chunks_from_eviction_until_sealed() {
    let env = setup_runtime_env(
        26_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let evictor = env.vfs.evictor().unwrap();

    let init = deterministic_bytes(1701, 8_000);
    let inode = write_and_seal(&env.vfs, b"staged_base_guard.bin", &init);
    env.packer.flush().await.unwrap();

    let base_cid = env.vfs.meta_store().read_extents(inode).unwrap()[0]
        .chunk_id
        .unwrap();
    assert!(env.vfs.local_cache().is_chunk_cached(&base_cid));

    // Stage an append via LocalVfs so the file enters StagingTable.
    let open_w = env
        .vfs
        .open(inode, OpenFlags(OpenFlags::WRITE.0 | OpenFlags::APPEND.0))
        .unwrap();
    env.vfs
        .write(open_w.fh, 0, &deterministic_bytes(1702, 1_000))
        .unwrap();
    env.vfs.release(open_w.fh).unwrap();

    // Base Chunk must be protected from routine eviction while staged.
    assert!(
        evictor.evict_chunk(base_cid).unwrap().is_none(),
        "Evictor must not evict a cached base Chunk of an active StagingTable entry"
    );
    assert!(env.vfs.local_cache().is_chunk_cached(&base_cid));

    // Seal the file: no remote Range-GET should be needed because base Chunk stayed cached.
    let gets_before = env.remote.counts().get_range;
    let vfs_seal = env.vfs.clone();
    tokio::task::spawn_blocking(move || vfs_seal.seal_all_now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(env.remote.counts().get_range, gets_before);

    // Once sealed, the guard must be released and the old base Chunk evictable.
    assert!(
        evictor.evict_chunk(base_cid).unwrap().is_some(),
        "old base Chunk must be evictable once sealing completes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_fastcdc_preserves_non_vfs_os_error_details() {
    let env = setup_runtime_env(
        27_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let local_cache = env.vfs.local_cache();
    let inode = InodeId(99_001);
    let mut stage = StagedFile::create(
        local_cache,
        inode,
        8_192,
        Vec::new(),
        None,
        env.clock.now_ns(),
    )
    .unwrap();
    stage
        .write_at(0, &deterministic_bytes(1801, 8_192), env.clock.now_ns())
        .unwrap();
    // Truncate the underlying OS work file directly so `read_exact_at` raises a raw OS
    // `io::ErrorKind::UnexpectedEof` (non-`VfsError`) inside `StagedWindowReader::read`.
    stage.file.set_len(128).unwrap();

    let err = compute_sealed_extents_with_hydrate(&stage, local_cache, env.vfs.keys(), &|_| Ok(()))
        .unwrap_err();
    match err {
        VfsError::Io(msg) => {
            assert!(
                msg.contains("failed to fill whole buffer") || msg.contains("unexpected end"),
                "expected raw OS io::Error detail to be preserved, got: {msg}"
            );
        }
        other => panic!("expected VfsError::Io with OS error detail, got {other:?}"),
    }

    stage.remove_work_file();
    local_cache.remove_active_write_file(inode).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_hydration_refreshes_stale_host_free_before_sync_reclaim() {
    let host_free = Arc::new(AtomicU64::new(100 * 1024 * 1024));
    let host_free_probe = host_free.clone();
    let cfg = SpaceManagerConfig {
        cache_max_bytes: 64 * 1024 * 1024,
        host_free_floor_bytes: 10_000,
        host_free_bytes_override: Some(Arc::new(move || host_free_probe.load(Ordering::Relaxed))),
    };
    let env = setup_runtime_env(28_000 * SEC_NS, BackendProfile::S3, cfg);
    let local_cache = env.vfs.local_cache();
    let evictor = env.vfs.evictor().unwrap();

    // File A (6,000 B) and File B (8,000 B): pack both so both Chunks are Clean unpinned.
    let inode_a = write_and_seal(
        &env.vfs,
        b"stale_floor_a.bin",
        &deterministic_bytes(1901, 6_000),
    );
    let inode_b = write_and_seal(
        &env.vfs,
        b"stale_floor_b.bin",
        &deterministic_bytes(1902, 8_000),
    );
    env.packer.flush().await.unwrap();
    let cid_b = env.vfs.meta_store().read_extents(inode_b).unwrap()[0]
        .chunk_id
        .unwrap();
    assert!(local_cache.is_chunk_cached(&cid_b));

    // Evict ONLY File A's base Chunk, then stage a small append to File A while host_free is stale-high.
    assert!(evictor.evict_inode(inode_a).unwrap().chunks_evicted >= 1);
    let open_a = env
        .vfs
        .open(inode_a, OpenFlags(OpenFlags::WRITE.0 | OpenFlags::APPEND.0))
        .unwrap();
    env.vfs
        .write(open_a.fh, 0, &deterministic_bytes(1903, 1_500))
        .unwrap();
    env.vfs.release(open_a.fh).unwrap();

    // Drop real host free space to 12,000 (< floor 10,000 + 6,000) WITHOUT advancing the clock
    // so `cached_host_free_bytes` is still stale at 100 MiB. Seal hydration MUST refresh host free
    // space BEFORE checking `needs_sync_reclaim`, triggering synchronous eviction of File B's Clean
    // Chunk before failing with `VfsError::NoSpace` (since our static override doesn't grow on unlink).
    host_free.store(12_000, Ordering::Relaxed);
    let vfs_seal = env.vfs.clone();
    let err = tokio::task::spawn_blocking(move || vfs_seal.seal_all_now())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, VfsError::NoSpace));
    assert!(
        !local_cache.is_chunk_cached(&cid_b),
        "BypassCacheMaxHonorHostFloor must refresh host free space before sync reclaim and evict File B"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staged_file_guards_only_cached_chunks_and_prunes_on_partial_truncate() {
    let env = setup_runtime_env(
        29_000 * SEC_NS,
        BackendProfile::S3,
        default_space_config(64 * 1024 * 1024),
    );
    let local_cache = env.vfs.local_cache();
    let evictor = env.vfs.evictor().unwrap();

    // Write a multi-chunk file (>= 2 distinct Chunks) and pack it.
    let initial = deterministic_bytes(2001, 1024 * 1024);
    let inode = write_and_seal(&env.vfs, b"partial_trunc_guard.bin", &initial);
    env.packer.flush().await.unwrap();

    let base_extents = env.vfs.meta_store().read_extents(inode).unwrap();
    let cids: Vec<ChunkId> = base_extents.iter().filter_map(|e| e.chunk_id).collect();
    assert!(cids.len() >= 2, "expected >= 2 chunks, got {}", cids.len());
    let cid0 = cids[0];
    let cid1 = cids[1];
    assert_ne!(cid0, cid1);

    // Evict ONLY the first Chunk, leaving `cid1` cached.
    assert!(evictor.evict_chunk(cid0).unwrap().is_some());
    assert!(!local_cache.is_chunk_cached(&cid0));
    assert!(local_cache.is_chunk_cached(&cid1));

    let mut stage = StagedFile::create(
        local_cache,
        inode,
        initial.len() as u64,
        base_extents.clone(),
        None,
        env.clock.now_ns(),
    )
    .unwrap();
    stage.guard_base_chunks(local_cache);

    // Already-evicted `cid0` must NOT be pre-guarded; cached `cid1` MUST be guarded.
    assert!(
        !local_cache.is_chunk_open_for_read(&cid0),
        "already-evicted base Chunk must not be pre-guarded"
    );
    assert!(
        local_cache.is_chunk_open_for_read(&cid1),
        "cached base Chunk must be guarded while staged"
    );

    // Partially truncate to the end of extent 0 (still > 0!): `cid1` is now past `valid_base_len`
    // and its read guard must be pruned immediately.
    let partial_len = base_extents[0].end();
    assert!(partial_len > 0 && partial_len < initial.len() as u64);
    stage
        .truncate(partial_len, env.clock.now_ns(), env.clock.now_ns())
        .unwrap();
    assert!(
        !local_cache.is_chunk_open_for_read(&cid1),
        "partial truncate must prune read guards for base Chunks beyond valid_base_len"
    );

    stage.remove_work_file();
    local_cache.remove_active_write_file(inode).unwrap();
}

#[test]
fn reserved_dirty_bytes_enforce_host_free_floor_across_concurrent_writers() {
    let cfg = SpaceManagerConfig {
        cache_max_bytes: 64 * 1024 * 1024,
        host_free_floor_bytes: 10_000,
        host_free_bytes_override: Some(Arc::new(|| 30_000)),
    };
    let env = setup_runtime_env(30_000 * SEC_NS, BackendProfile::S3, cfg);
    let sm = env.vfs.space_manager().unwrap();

    // 30,000 B host free - 10,000 B floor = 20,000 B headroom -> 4 x 5,000 B in-flight
    // reservations succeed; the 5th MUST fail with VfsError::NoSpace before pwrite updates statvfs.
    let mut held = Vec::new();
    for _ in 0..4 {
        let res = sm.admit_and_reserve_dirty(5_000, |_| Ok(())).unwrap();
        held.push(res);
    }
    assert_eq!(sm.reserved_dirty_bytes(), 20_000);
    assert_eq!(sm.dirty_bytes(), 20_000);

    let err = sm.admit_and_reserve_dirty(5_000, |_| Ok(())).unwrap_err();
    assert!(
        matches!(err, VfsError::NoSpace),
        "expected VfsError::NoSpace when reserved_dirty_bytes exhausts host_free_floor headroom, got {err:?}"
    );

    // Dropping one reservation frees 5,000 B of reserved headroom and dirty_bytes.
    held.pop();
    assert_eq!(sm.reserved_dirty_bytes(), 15_000);
    assert_eq!(sm.dirty_bytes(), 15_000);

    let res5 = sm.admit_and_reserve_dirty(5_000, |_| Ok(())).unwrap();
    assert_eq!(sm.reserved_dirty_bytes(), 20_000);
    res5.commit(5_000);
    assert_eq!(sm.reserved_dirty_bytes(), 15_000);
    assert_eq!(sm.dirty_bytes(), 20_000);

    drop(held);
    assert_eq!(sm.reserved_dirty_bytes(), 0);
    assert_eq!(sm.dirty_bytes(), 5_000);
}

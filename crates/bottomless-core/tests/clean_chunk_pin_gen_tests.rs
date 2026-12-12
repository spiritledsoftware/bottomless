//! Unit and concurrency tests for issue #48: `LocalCache` must not leak untracked Clean Chunk
//! files or temp files on disk when `write_clean_chunk_if_pin_gen_matches` or
//! `write_clean_chunks_batch_if_pin_gen_matches` aborts on a `pin_sync_gen` mismatch, and
//! `remove_untracked_orphan_chunk` must respect active `open_chunk_refs` read guards.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bottomless_core::clock::{Clock, SystemClock};
use bottomless_core::crypto::ChunkId;
use bottomless_core::db::{init_local_db, open_local_db};
use bottomless_core::local_cache::LocalCache;
use bottomless_core::space_manager::{SpaceManager, SpaceManagerConfig};
use tempfile::TempDir;
use uuid::Uuid;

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
fn single_stale_pin_gen_uncached_leaves_no_chunk_or_temp_file() {
    let (dir, local_cache, sm, now_ns) = setup_local_cache();
    let initial_gen = local_cache.pin_sync_gen().unwrap();

    // Bump pin_sync_gen via a dummy chunk ID so `initial_gen` becomes stale.
    let dummy = ChunkId::from_bytes([0xFF; 32]);
    let new_gen = local_cache.sync_chunk_pin_states(&[dummy], &[]).unwrap();
    assert!(new_gen > initial_gen);

    let cid = ChunkId::from_bytes([0x11; 32]);
    let data = vec![0xABu8; 8192];

    let res = local_cache
        .write_clean_chunk_if_pin_gen_matches(cid, &data, false, initial_gen, now_ns)
        .unwrap();
    assert_eq!(res, None, "stale pin_sync_gen must return Ok(None)");

    assert!(
        !local_cache.is_chunk_cached(&cid),
        "stale pin_sync_gen must not leave untracked Chunk file at chunks/<ab>/<hex>"
    );
    assert_eq!(
        count_tmp_entries(dir.path()),
        0,
        "stale pin_sync_gen must not leak temp files in tmp/"
    );
    assert_eq!(local_cache.local_chunk_byte_totals().unwrap(), (0, 0, 0));
    assert_eq!(sm.clean_unpinned_bytes(), 0);
    assert_eq!(sm.clean_pinned_bytes(), 0);
    assert_eq!(sm.dirty_bytes(), 0);
}

#[test]
fn batch_stale_pin_gen_uncached_leaves_no_chunk_or_temp_files() {
    let (dir, local_cache, sm, now_ns) = setup_local_cache();
    let initial_gen = local_cache.pin_sync_gen().unwrap();

    let dummy = ChunkId::from_bytes([0xEE; 32]);
    let new_gen = local_cache.sync_chunk_pin_states(&[dummy], &[]).unwrap();
    assert!(new_gen > initial_gen);

    // Exercise both the sequential (< 8 items) and parallel (>= 8 items) staging paths.
    for (label, count, base) in [("small", 3usize, 0x20u8), ("parallel", 16usize, 0x40u8)] {
        let batch: Vec<(ChunkId, Arc<[u8]>, bool)> = (0..count)
            .map(|i| {
                let cid = ChunkId::from_bytes([base + i as u8; 32]);
                let data: Arc<[u8]> = Arc::from(vec![base + i as u8; 4096]);
                (cid, data, i % 2 == 0)
            })
            .collect();

        let res = local_cache
            .write_clean_chunks_batch_if_pin_gen_matches(&batch, Some(initial_gen), now_ns)
            .unwrap();
        assert_eq!(
            res, None,
            "{label} batch stale pin_sync_gen must return Ok(None)"
        );

        for (cid, _, _) in &batch {
            assert!(
                !local_cache.is_chunk_cached(cid),
                "{label} batch stale pin_sync_gen leaked Chunk file {}",
                cid.to_hex()
            );
        }
        assert_eq!(
            count_tmp_entries(dir.path()),
            0,
            "{label} batch stale pin_sync_gen leaked temp files in tmp/"
        );
        assert_eq!(local_cache.local_chunk_byte_totals().unwrap(), (0, 0, 0));
        assert_eq!(sm.clean_unpinned_bytes(), 0);
        assert_eq!(sm.clean_pinned_bytes(), 0);
        assert_eq!(sm.dirty_bytes(), 0);
    }
}

#[test]
fn single_and_batch_stale_pin_gen_already_cached_preserves_existing_chunk() {
    let (dir, local_cache, sm, now_ns) = setup_local_cache();

    let cid_a = ChunkId::from_bytes([0xA1; 32]);
    let data_a = vec![0x1Au8; 4096];
    let cid_b = ChunkId::from_bytes([0xB2; 32]);
    let data_b = vec![0x2Bu8; 6144];
    let cid_c = ChunkId::from_bytes([0xC3; 32]);
    let data_c = vec![0x3Cu8; 2048];

    // Pre-cache cid_a and cid_b as Pinned Clean Chunks.
    assert!(
        local_cache
            .write_clean_chunk(cid_a, &data_a, true, now_ns)
            .unwrap()
    );
    assert!(
        local_cache
            .write_clean_chunk(cid_b, &data_b, true, now_ns)
            .unwrap()
    );
    let expected_pinned = (data_a.len() + data_b.len()) as u64;
    assert_eq!(
        local_cache.local_chunk_byte_totals().unwrap(),
        (0, expected_pinned, 0)
    );
    assert_eq!(sm.clean_pinned_bytes(), expected_pinned);
    assert_eq!(sm.clean_unpinned_bytes(), 0);

    let stale_gen = local_cache.pin_sync_gen().unwrap();
    let dummy = ChunkId::from_bytes([0xDD; 32]);
    let _ = local_cache.sync_chunk_pin_states(&[dummy], &[]).unwrap();

    // Single stale-gen write for already-cached cid_a (with flipped is_pinned = false).
    let single_res = local_cache
        .write_clean_chunk_if_pin_gen_matches(cid_a, &data_a, false, stale_gen, now_ns)
        .unwrap();
    assert_eq!(single_res, None);

    // Batch stale-gen write mixing already-cached cid_b and uncached cid_c.
    let batch = vec![
        (cid_b, Arc::<[u8]>::from(data_b.as_slice()), false),
        (cid_c, Arc::<[u8]>::from(data_c.as_slice()), false),
    ];
    let batch_res = local_cache
        .write_clean_chunks_batch_if_pin_gen_matches(&batch, Some(stale_gen), now_ns)
        .unwrap();
    assert_eq!(batch_res, None);

    // Existing tracked Chunks must remain intact on disk and Pinned; uncached cid_c must not exist.
    assert!(local_cache.is_chunk_cached(&cid_a));
    assert!(local_cache.is_chunk_cached(&cid_b));
    assert!(!local_cache.is_chunk_cached(&cid_c));
    assert_eq!(fs::read(local_cache.chunk_path(&cid_a)).unwrap(), data_a);
    assert_eq!(fs::read(local_cache.chunk_path(&cid_b)).unwrap(), data_b);
    assert_eq!(local_cache.read_chunk_all(&cid_a).unwrap().unwrap(), data_a);
    assert_eq!(local_cache.read_chunk_all(&cid_b).unwrap().unwrap(), data_b);
    assert_eq!(count_tmp_entries(dir.path()), 0);
    assert_eq!(
        local_cache.local_chunk_byte_totals().unwrap(),
        (0, expected_pinned, 0)
    );
    assert_eq!(sm.clean_pinned_bytes(), expected_pinned);
    assert_eq!(sm.clean_unpinned_bytes(), 0);
}

#[test]
fn remove_untracked_orphan_chunk_skips_active_read_guard() {
    let (_dir, local_cache, _sm, _now_ns) = setup_local_cache();
    let cid = ChunkId::from_bytes([0x77; 32]);
    let path = local_cache.chunk_path(&cid);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"untracked-chunk-payload").unwrap();

    // While an active read guard is held, remove_untracked_orphan_chunk must NOT unlink.
    let read_guard = local_cache.acquire_chunk_read_guard(cid);
    let removed_while_open = local_cache.remove_untracked_orphan_chunk(&cid).unwrap();
    assert!(
        !removed_while_open,
        "remove_untracked_orphan_chunk must skip when open_chunk_refs > 0"
    );
    assert!(
        path.exists(),
        "orphan file must remain on disk while ChunkReadGuard is active"
    );

    drop(read_guard);

    // Once the read guard is dropped, remove_untracked_orphan_chunk unlinks it cleanly.
    let removed_after_drop = local_cache.remove_untracked_orphan_chunk(&cid).unwrap();
    assert!(removed_after_drop);
    assert!(!path.exists());
}

#[test]
fn failed_rename_cleans_up_temp_files_and_leaves_no_untracked_chunks() {
    let (dir, local_cache, sm, now_ns) = setup_local_cache();
    let pin_gen = local_cache.pin_sync_gen().unwrap();

    // Put `cid_blocked` in a read-only bucket directory (`0o500`) so staging to `tmp/` succeeds
    // while `publish_if_absent` (`fs::rename`) fails with EACCES.
    let cid_ok = ChunkId::from_bytes([0x51; 32]);
    let cid_blocked = ChunkId::from_bytes([0x52; 32]);
    let blocked_bucket = local_cache
        .chunk_path(&cid_blocked)
        .parent()
        .unwrap()
        .to_path_buf();
    fs::create_dir_all(&blocked_bucket).unwrap();
    fs::set_permissions(&blocked_bucket, fs::Permissions::from_mode(0o500)).unwrap();

    // Skip only if the test runner has root/CAP_DAC_OVERRIDE (where chmod 0500 allows rename).
    let probe_path = blocked_bucket.join(".write-probe");
    if fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
        .is_ok()
    {
        let _ = fs::remove_file(&probe_path);
        let _ = fs::set_permissions(&blocked_bucket, fs::Permissions::from_mode(0o700));
        return;
    }

    let data_ok = vec![0x51u8; 4096];
    let data_blocked = vec![0x52u8; 4096];

    // 1. Single write fails during rename -> returns Err, cleans up tmp/, leaves no Chunk file.
    let single_err = local_cache
        .write_clean_chunk_if_pin_gen_matches(cid_blocked, &data_blocked, false, pin_gen, now_ns)
        .expect_err("rename into 0500 bucket must fail");
    assert!(
        single_err.to_string().contains("rename clean chunk failed"),
        "unexpected error: {single_err}"
    );
    assert_eq!(count_tmp_entries(dir.path()), 0);
    assert!(!local_cache.is_chunk_cached(&cid_blocked));

    // 2. Batch write where item 1 renames into a writable bucket and item 2 fails rename ->
    //    rolls back local.db, cleans up item 2's temp file, and unlinks item 1's orphan file.
    let batch = vec![
        (cid_ok, Arc::<[u8]>::from(data_ok.as_slice()), false),
        (
            cid_blocked,
            Arc::<[u8]>::from(data_blocked.as_slice()),
            true,
        ),
    ];
    let batch_err = local_cache
        .write_clean_chunks_batch_if_pin_gen_matches(&batch, Some(pin_gen), now_ns)
        .expect_err("batch rename into 0500 bucket must fail");
    assert!(
        batch_err.to_string().contains("rename clean chunk failed"),
        "unexpected error: {batch_err}"
    );

    // Restore permissions so TempDir cleanup succeeds even if an assertion fails below.
    fs::set_permissions(&blocked_bucket, fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(
        count_tmp_entries(dir.path()),
        0,
        "failed batch must not leak temp files in tmp/"
    );
    assert!(
        !local_cache.is_chunk_cached(&cid_ok),
        "already-renamed item in failed batch must be cleaned up on rollback"
    );
    assert!(!local_cache.is_chunk_cached(&cid_blocked));
    assert_eq!(local_cache.local_chunk_byte_totals().unwrap(), (0, 0, 0));
    assert_eq!(sm.clean_unpinned_bytes(), 0);
    assert_eq!(sm.clean_pinned_bytes(), 0);
    assert_eq!(sm.dirty_bytes(), 0);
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

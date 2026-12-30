use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bottomless_core::bpack::{
    BPACK_CIPHER_SUITE, BPACK_HEADER_LEN, BPACK_HEADER_MAGIC, BPACK_TRAILER_LEN,
    BPACK_TRAILER_MAGIC, BpackError, COMPRESSION_NONE, COMPRESSION_ZSTD, ChunkPayload, PackEncoder,
    PackId, chunk_record_aad, compress_chunk_payload, decode_chunk_record,
    decode_chunk_records_parallel, decode_pack_footer, encode_pack,
};
use bottomless_core::chunker::CHUNK_MAX_BYTES;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::codec_pool::{MAX_CODEC_POOL_WORKERS, codec_pool};
use bottomless_core::crypto::{AEAD_NONCE_LEN, MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{
    STORAGE_KIND_CHUNKS, init_local_db, init_meta_db, open_local_db, open_meta_db,
};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::meta_store::CommitPackRequest;
use bottomless_core::packer::{
    DEFAULT_HOST_FREE_FLOOR_BYTES, MAX_PACKER_HOST_BACKPRESSURE_MARGIN_BYTES, Packer, PackerConfig,
    PackerError, packer_host_backpressure_margin_bytes, packer_host_backpressure_threshold_bytes,
};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteStore,
};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, SetAttr, Vfs};
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tempfile::tempdir;
use uuid::Uuid;

const SEC_NS: i64 = 1_000_000_000;
const PLENTY_HOST_FREE_BYTES: u64 = 100 * 1024 * 1024 * 1024;

fn stable_packer_config() -> PackerConfig {
    PackerConfig {
        host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
        ..PackerConfig::default()
    }
}

fn test_keys(seed: u8) -> VolumeKeys {
    let master = MasterKey::from_bytes([seed; 32]);
    let vol_id = VolumeId::from_uuid(Uuid::from_bytes([seed.wrapping_add(1); 16]));
    VolumeKeys::derive(&master, &vol_id)
}

fn deterministic_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

fn setup_volume(
    initial_ns: i64,
) -> (
    tempfile::TempDir,
    Arc<ManualClock>,
    VolumeKeys,
    Arc<LocalVfs>,
) {
    let tmp = tempdir().unwrap();
    let vol_id = VolumeId::new_v4();
    let master = MasterKey::generate();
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

    let vfs = Arc::new(LocalVfs::open_with_keys(tmp.path(), keys.clone(), clock.clone()).unwrap());
    (tmp, clock, keys, vfs)
}

fn write_and_seal_file(vfs: &LocalVfs, name: &[u8], data: &[u8]) -> InodeId {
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

fn craft_chunk_record(
    keys: &VolumeKeys,
    pack_id: PackId,
    chunk_id: bottomless_core::crypto::ChunkId,
    pack_offset: u64,
    raw_len: u32,
    compression: u8,
    payload: &[u8],
) -> Vec<u8> {
    let nonce_bytes = [0x42u8; AEAD_NONCE_LEN];
    let aad = chunk_record_aad(pack_id, chunk_id, pack_offset, raw_len, compression);
    let cipher = XChaCha20Poly1305::new(keys.pack_enc_key().into());
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: payload,
                aad: &aad,
            },
        )
        .unwrap();

    let mut rec = Vec::with_capacity(32 + ciphertext.len());
    rec.extend_from_slice(&nonce_bytes);
    rec.extend_from_slice(&raw_len.to_le_bytes());
    rec.push(compression);
    rec.extend_from_slice(&[0u8; 3]);
    rec.extend_from_slice(&ciphertext);
    rec
}

#[test]
fn bpack_header_footer_and_single_range_get_roundtrip() {
    let keys = test_keys(0x11);
    let pack_id = PackId::new_v7();

    let c1_data: Vec<u8> = b"compressible-chunk-pattern-abcdef0123456789\n"
        .iter()
        .copied()
        .cycle()
        .take(64 * 1024)
        .collect();
    let c2_data = deterministic_random_bytes(101, 64 * 1024);
    let c1_id = keys.chunk_id(&c1_data);
    let c2_id = keys.chunk_id(&c2_data);

    let encoded = encode_pack(
        &keys,
        pack_id,
        &[(c1_id, c1_data.as_slice()), (c2_id, c2_data.as_slice())],
    )
    .unwrap();

    // Verify exact 32 B header & 32 B trailer bytes
    assert_eq!(&encoded.bytes[0..8], &BPACK_HEADER_MAGIC);
    assert_eq!(&encoded.bytes[8..24], pack_id.as_bytes());
    assert_eq!(encoded.bytes[24], BPACK_CIPHER_SUITE);
    assert_eq!(encoded.bytes[25], 0);
    assert_eq!(&encoded.bytes[26..BPACK_HEADER_LEN], &[0u8; 6]);

    let trailer_start = encoded.bytes.len() - BPACK_TRAILER_LEN;
    assert_eq!(&encoded.bytes[trailer_start + 24..], &BPACK_TRAILER_MAGIC);
    assert_eq!(
        u64::from_le_bytes(
            encoded.bytes[trailer_start + 16..trailer_start + 24]
                .try_into()
                .unwrap()
        ),
        encoded.bytes.len() as u64
    );

    // Decode footer index
    let index = decode_pack_footer(&keys, &encoded.bytes).unwrap();
    assert_eq!(index.pack_id, pack_id);
    assert_eq!(index.entries, encoded.entries);
    assert_eq!(index.entries.len(), 2);
    assert_eq!(index.entries[0].compression, COMPRESSION_ZSTD);
    assert!(index.entries[0].pack_enc_len < index.entries[0].raw_len);
    assert_eq!(index.entries[1].compression, COMPRESSION_NONE);

    // Single-Range-GET decode of each chunk independently
    for (entry, expected) in index.entries.iter().zip([&c1_data, &c2_data]) {
        let start = entry.pack_offset as usize;
        let end = start + entry.pack_enc_len as usize;
        let decoded = decode_chunk_record(
            &keys,
            pack_id,
            entry.chunk_id,
            entry.pack_offset,
            &encoded.bytes[start..end],
        )
        .unwrap();
        assert_eq!(&decoded, expected);
    }
}

#[test]
fn bpack_rejects_tamper_aad_mismatch_and_wrong_key() {
    let keys = test_keys(0x33);
    let wrong_keys = test_keys(0x44);
    let pack_id = PackId::new_v7();
    let other_pack_id = PackId::new_v7();

    let payload = b"integrity-protected-chunk-bytes-repeat\n"
        .iter()
        .copied()
        .cycle()
        .take(32 * 1024)
        .collect::<Vec<_>>();
    let cid = keys.chunk_id(&payload);
    let encoded = encode_pack(&keys, pack_id, &[(cid, &payload)]).unwrap();
    let entry = encoded.entries[0];
    let rec_start = entry.pack_offset as usize;
    let rec_end = rec_start + entry.pack_enc_len as usize;
    let record = &encoded.bytes[rec_start..rec_end];

    // Wrong keys
    assert!(matches!(
        decode_chunk_record(&wrong_keys, pack_id, cid, entry.pack_offset, record),
        Err(BpackError::AuthFailed)
    ));
    assert!(matches!(
        decode_pack_footer(&wrong_keys, &encoded.bytes),
        Err(BpackError::AuthFailed)
    ));

    // AAD mismatches (pack_id, chunk_id, pack_offset)
    assert!(matches!(
        decode_chunk_record(&keys, other_pack_id, cid, entry.pack_offset, record),
        Err(BpackError::AuthFailed)
    ));
    assert!(matches!(
        decode_chunk_record(
            &keys,
            pack_id,
            keys.chunk_id(b"other"),
            entry.pack_offset,
            record
        ),
        Err(BpackError::AuthFailed)
    ));
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, cid, entry.pack_offset + 1, record),
        Err(BpackError::AuthFailed)
    ));

    // Bit-flip in ciphertext
    let mut flipped = record.to_vec();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, cid, entry.pack_offset, &flipped),
        Err(BpackError::AuthFailed)
    ));

    // Bit-flip in trailer magic
    let mut bad_trailer = encoded.bytes.clone();
    let tlast = bad_trailer.len() - 1;
    bad_trailer[tlast] ^= 0xFF;
    assert!(matches!(
        decode_pack_footer(&keys, &bad_trailer),
        Err(BpackError::InvalidTrailer(_))
    ));

    // Tamper with header pack_id -> footer AAD authentication fails!
    let mut bad_header_pack_id = encoded.bytes.clone();
    bad_header_pack_id[8] ^= 0x01;
    assert!(matches!(
        decode_pack_footer(&keys, &bad_header_pack_id),
        Err(BpackError::AuthFailed)
    ));

    // Tamper with chunk record header raw_len -> chunk AAD authentication fails BEFORE branching!
    let mut bad_rec_raw_len = record.to_vec();
    bad_rec_raw_len[24] ^= 0x01;
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, cid, entry.pack_offset, &bad_rec_raw_len),
        Err(BpackError::AuthFailed)
    ));
}

#[test]
fn bpack_rejects_zip_bomb_oversized_raw_len_and_digest_mismatch() {
    let keys = test_keys(0x55);
    let pack_id = PackId::new_v7();
    let dummy_cid = keys.chunk_id(b"dummy");

    // 1. Declared raw_len > CHUNK_MAX_BYTES rejected BEFORE decompression
    let oversized_rec = craft_chunk_record(
        &keys,
        pack_id,
        dummy_cid,
        32,
        CHUNK_MAX_BYTES + 1,
        COMPRESSION_NONE,
        b"tiny",
    );
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, dummy_cid, 32, &oversized_rec),
        Err(BpackError::ChunkTooLarge(_))
    ));

    // 2. Zip bomb: valid raw_len = 4096, but Zstd stream expands to 4 MiB
    let bomb_plain = vec![0u8; 4 * 1024 * 1024];
    let bomb_zstd = zstd::bulk::compress(&bomb_plain, 3).unwrap();
    let bomb_rec = craft_chunk_record(
        &keys,
        pack_id,
        dummy_cid,
        32,
        4096,
        COMPRESSION_ZSTD,
        &bomb_zstd,
    );
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, dummy_cid, 32, &bomb_rec),
        Err(BpackError::DecompressionLimitExceeded { .. })
    ));

    // 3. Under-sized Zstd output (declares 4096, decompresses to 1024)
    let short_zstd = zstd::bulk::compress(&vec![7u8; 1024], 3).unwrap();
    let short_rec = craft_chunk_record(
        &keys,
        pack_id,
        dummy_cid,
        32,
        4096,
        COMPRESSION_ZSTD,
        &short_zstd,
    );
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, dummy_cid, 32, &short_rec),
        Err(BpackError::RawLengthMismatch {
            expected: 4096,
            actual: 1024
        })
    ));

    // 4. Valid AEAD + raw_len, but plaintext digest != chunk_id
    let mismatch_rec = craft_chunk_record(
        &keys,
        pack_id,
        dummy_cid,
        32,
        10,
        COMPRESSION_NONE,
        b"0123456789",
    );
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, dummy_cid, 32, &mismatch_rec),
        Err(BpackError::ChunkDigestMismatch { .. })
    ));
}

#[tokio::test]
async fn packer_retries_reuse_exact_encrypted_buffer() {
    let (_tmp, _clock, _keys, vfs) = setup_volume(1_000 * SEC_NS);
    let data = deterministic_random_bytes(303, 180 * 1024);
    write_and_seal_file(&vfs, b"retry.bin", &data);

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
    fault_remote.fail_next_puts(2);

    let packer = Packer::new(
        vfs.clone(),
        fault_remote.clone(),
        PackerConfig {
            max_upload_retries: 3,
            retry_base_backoff: Duration::ZERO,
            ..PackerConfig::default()
        },
    );

    let summary = packer.flush().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);
    assert_eq!(fault_remote.counts().put, 3);

    let puts = fault_remote.recorded_puts();
    assert_eq!(puts.len(), 3);
    assert_eq!(puts[0].0, puts[1].0);
    assert_eq!(puts[1].0, puts[2].0);
    assert_eq!(
        puts[0].1, puts[1].1,
        "retry 1 must reuse exact encrypted buffer"
    );
    assert_eq!(
        puts[1].1, puts[2].1,
        "retry 2 must reuse exact encrypted buffer"
    );
    assert!(vfs.meta_store().list_dirty_chunks().unwrap().is_empty());
}

#[tokio::test]
async fn packer_continuous_append_pending_generation_promotion_anti_livelock() {
    let (tmp, clock, keys, vfs) = setup_volume(6_000 * SEC_NS);

    // Generation 1: write 200 KiB and seal
    let part1 = deterministic_random_bytes(701, 200 * 1024);
    let inode = write_and_seal_file(&vfs, b"append.log", &part1);
    let g1_chunks = vfs.meta_store().list_dirty_chunks().unwrap();
    assert!(!g1_chunks.is_empty());

    // Capture G1's chunks for packing (simulating a pack that started before G2 was sealed)
    let mut g1_loaded = Vec::new();
    for (cid, _) in &g1_chunks {
        let bytes = vfs.local_cache().read_chunk_all(cid).unwrap().unwrap();
        g1_loaded.push((*cid, bytes));
    }

    // Generation 2: append another 200 KiB and seal BEFORE G1's pack commits!
    let part2 = deterministic_random_bytes(702, 200 * 1024);
    let open = vfs
        .open(inode, OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0))
        .unwrap();
    vfs.write(open.fh, part1.len() as u64, &part2).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();

    // Commit ONLY G1's chunks into a Pack
    let g1_slices: Vec<_> = g1_loaded.iter().map(|(c, b)| (*c, b.as_slice())).collect();
    let pack1_id = PackId::new_v7();
    let encoded1 = encode_pack(&keys, pack1_id, &g1_slices).unwrap();
    let outcome1 = vfs
        .meta_store()
        .commit_pack(CommitPackRequest {
            pack_id: pack1_id,
            created_epoch: 1,
            total_bytes: encoded1.bytes.len() as u64,
            payload_raw_bytes: encoded1.payload_raw_bytes,
            created_at_ns: clock.now_ns(),
            entries: encoded1.entries,
        })
        .unwrap();
    assert_eq!(outcome1.promoted_inodes, vec![inode]);

    // Verify anti-livelock: G1 is now committed in `file_extents` while G2 remains in `pending_file_extents`!
    {
        let conn = open_meta_db(&tmp.path().join("meta.db")).unwrap();
        let (ever_committed, storage_kind, committed_size, has_pending, pending_size): (
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = conn
            .query_row(
                "SELECT ever_committed, committed_storage_kind, committed_size, has_pending, pending_size
                 FROM inodes WHERE inode = ?1",
                [inode.0 as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(ever_committed, 1);
        assert_eq!(storage_kind, STORAGE_KIND_CHUNKS);
        assert_eq!(committed_size as usize, part1.len());
        assert_eq!(has_pending, 1);
        assert_eq!(pending_size as usize, part1.len() + part2.len());

        let pending_gens: Vec<i64> = conn
            .prepare(
                "SELECT DISTINCT pending_generation FROM pending_file_extents WHERE inode = ?1",
            )
            .unwrap()
            .query_map([inode.0 as i64], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(pending_gens, vec![2]);
    }

    // Live reads still see full 400 KiB (G2)
    let fh_read = vfs.open(inode, OpenFlags::READ).unwrap().fh;
    let read_back = vfs
        .read(fh_read, 0, (part1.len() + part2.len()) as u32)
        .unwrap();
    vfs.release(fh_read).unwrap();
    assert_eq!(&read_back[..part1.len()], part1.as_slice());
    assert_eq!(&read_back[part1.len()..], part2.as_slice());

    // Now flush G2 via Packer -> promotes G2 and clears `has_pending`
    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let packer = Packer::new(vfs.clone(), mem, PackerConfig::default());
    let summary = packer.flush().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);
    assert_eq!(summary.promoted_inodes, 1);

    let conn = open_meta_db(&tmp.path().join("meta.db")).unwrap();
    let (committed_size, has_pending): (i64, i64) = conn
        .query_row(
            "SELECT committed_size, has_pending FROM inodes WHERE inode = ?1",
            [inode.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(committed_size as usize, part1.len() + part2.len());
    assert_eq!(has_pending, 0);
}

#[tokio::test]
async fn packer_mid_upload_crash_invariance_and_mount_reconciliation() {
    let (tmp, clock, keys, vfs) = setup_volume(7_000 * SEC_NS);
    let data = deterministic_random_bytes(801, 200 * 1024);
    write_and_seal_file(&vfs, b"crash.bin", &data);

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
    // Simulate a crash AFTER the remote PUT lands, BEFORE SQLite commit!
    fault_remote.fail_after_next_puts(1);

    let packer = Packer::new(
        vfs.clone(),
        fault_remote.clone(),
        PackerConfig {
            max_upload_retries: 0,
            ..PackerConfig::default()
        },
    );

    let err = packer.flush().await.unwrap_err();
    assert!(err.to_string().contains("injected post-put crash"));

    // Remote has the orphan `.bpack`, while `meta.db` and `local.db` remain completely intact & dirty
    let remote_packs = fault_remote.list("packs/").await.unwrap();
    assert_eq!(remote_packs.len(), 1);
    assert!(!vfs.meta_store().list_dirty_chunks().unwrap().is_empty());
    assert!(!vfs.local_cache().list_dirty_chunks().unwrap().is_empty());

    // Drop and reopen `LocalVfs` to exercise mount-time reconciliation
    drop(packer);
    drop(vfs);

    let vfs2 = Arc::new(LocalVfs::open_with_keys(tmp.path(), keys.clone(), clock.clone()).unwrap());
    assert!(!vfs2.meta_store().list_dirty_chunks().unwrap().is_empty());
    assert!(!vfs2.local_cache().list_dirty_chunks().unwrap().is_empty());

    // Subsequent flush succeeds cleanly
    let packer2 = Packer::new(vfs2.clone(), fault_remote.clone(), stable_packer_config());
    let summary = packer2.flush().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);
    assert!(vfs2.meta_store().list_dirty_chunks().unwrap().is_empty());
    assert!(vfs2.local_cache().list_dirty_chunks().unwrap().is_empty());

    // Verify exact chunks.refcount, pinned_refcount, and packs.live_* after recovery + flush
    {
        let meta_conn = open_meta_db(&tmp.path().join("meta.db")).unwrap();
        let (chunk_count, total_refcount, total_pinned): (i64, i64, i64) = meta_conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(refcount), 0), COALESCE(SUM(pinned_refcount), 0) FROM chunks",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert!(chunk_count >= 1);
        assert_eq!(total_refcount, chunk_count);
        assert_eq!(total_pinned, 0);

        let (live_chunks, live_raw_bytes): (i64, i64) = meta_conn
            .query_row(
                "SELECT live_chunks, live_raw_bytes FROM packs WHERE pack_id = ?1",
                [summary.pack_ids[0].as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(live_chunks, chunk_count);
        assert_eq!(live_raw_bytes as usize, data.len());
    }

    // Now simulate a post-commit crash where `local.db` missed `mark_chunks_clean` and an orphan
    // chunk file was left on disk; reopening `LocalVfs` must reconcile `state = 0` and unlink orphan.
    let orphan_cid = keys.chunk_id(b"orphan-chunk-not-in-meta");
    let orphan_path = vfs2.local_cache().chunk_path(&orphan_cid);
    std::fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
    std::fs::write(&orphan_path, b"orphan-bytes").unwrap();
    assert!(orphan_path.exists());

    drop(packer2);
    drop(vfs2);

    {
        let local_conn = open_local_db(&tmp.path().join("local.db")).unwrap();
        local_conn
            .execute(
                "UPDATE local_chunks SET state = 1, dirty_since_ns = 123",
                [],
            )
            .unwrap();
    }

    let vfs3 = LocalVfs::open_with_keys(tmp.path(), keys, clock).unwrap();
    assert!(
        vfs3.local_cache().list_dirty_chunks().unwrap().is_empty(),
        "mount reconciliation must mark packed chunks clean"
    );
    assert!(
        !orphan_path.exists(),
        "mount reconciliation must unlink orphan chunk files absent from meta.db"
    );
}

#[tokio::test]
async fn packer_recreating_previously_packed_and_unlinked_chunk_marks_dirty_and_packs() {
    let (_tmp, clock, _keys, vfs) = setup_volume(10_000 * SEC_NS);
    let data = deterministic_random_bytes(901, 200 * 1024);
    write_and_seal_file(&vfs, b"v1.bin", &data);

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
    let packer = Packer::new(vfs.clone(), fault_remote.clone(), stable_packer_config());

    // Pack v1 -> chunk is now Clean in local_chunks (state = 0) and on disk
    assert_eq!(packer.flush().await.unwrap().packs_uploaded, 1);
    assert!(vfs.local_cache().list_dirty_chunks().unwrap().is_empty());

    // Unlink v1 -> chunk row is deleted from meta.db (local file remains clean on disk)
    vfs.unlink(ROOT_INODE, b"v1.bin").unwrap();

    // Write identical bytes as v2 -> `dst_path.exists()` hits local dedup, and writer-thread
    // sync MUST flip `local_chunks.state = 1, dirty_since_ns = now_ns`!
    clock.advance_ns(5 * SEC_NS);
    write_and_seal_file(&vfs, b"v2.bin", &data);
    let local_dirty = vfs.local_cache().list_dirty_chunks().unwrap();
    assert!(
        !local_dirty.is_empty(),
        "re-created chunk must be marked Dirty in local_chunks"
    );

    // Advance 60s -> background Packer::tick() must pack it cleanly without starving!
    clock.advance_ns(60 * SEC_NS);
    let tick_summary = packer.tick().await.unwrap();
    assert_eq!(tick_summary.packs_uploaded, 1);
    assert!(vfs.meta_store().list_dirty_chunks().unwrap().is_empty());
    assert!(vfs.local_cache().list_dirty_chunks().unwrap().is_empty());
}

#[tokio::test]
async fn packer_concurrent_unlink_during_in_flight_upload_reconciles_dead_bytes() {
    use async_trait::async_trait;
    use bottomless_core::remote::RemoteError;
    use std::ops::Range;
    use tokio::sync::Notify;

    struct PausingPutRemote {
        inner: Arc<dyn RemoteStore>,
        put_started: Arc<Notify>,
        allow_finish: Arc<Notify>,
    }

    #[async_trait]
    impl RemoteStore for PausingPutRemote {
        fn profile(&self) -> BackendProfile {
            self.inner.profile()
        }
        async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
            self.inner.create_dir(path).await
        }
        async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
            self.put_started.notify_one();
            self.allow_finish.notified().await;
            self.inner.put(path, data).await
        }
        async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
            self.inner.put_if_not_exists(path, data).await
        }
        async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
            self.inner.get(path).await
        }
        async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
            self.inner.get_range(path, range).await
        }
        async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
            self.inner.exists(path).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, path: &str) -> Result<(), RemoteError> {
            self.inner.delete(path).await
        }
    }

    let (tmp, _clock, _keys, vfs) = setup_volume(11_000 * SEC_NS);
    let d1 = deterministic_random_bytes(911, 180 * 1024);
    let d2 = deterministic_random_bytes(912, 220 * 1024);
    write_and_seal_file(&vfs, b"ephemeral.bin", &d1);
    write_and_seal_file(&vfs, b"keeper.bin", &d2);

    let put_started = Arc::new(Notify::new());
    let allow_finish = Arc::new(Notify::new());
    let remote = Arc::new(PausingPutRemote {
        inner: Arc::new(OpenDalRemoteStore::in_memory().unwrap()),
        put_started: put_started.clone(),
        allow_finish: allow_finish.clone(),
    });
    let packer = Arc::new(Packer::new(vfs.clone(), remote, stable_packer_config()));

    let packer_task = {
        let p = packer.clone();
        tokio::spawn(async move { p.flush().await })
    };

    // Wait until the remote PUT is genuinely in flight
    put_started.notified().await;

    // Unlink `ephemeral.bin` concurrently while PUT is paused!
    vfs.unlink(ROOT_INODE, b"ephemeral.bin").unwrap();

    // Let PUT complete and commit_pack run
    allow_finish.notify_one();
    let summary = packer_task.await.unwrap().unwrap();
    assert_eq!(summary.packs_uploaded, 1);

    let conn = open_meta_db(&tmp.path().join("meta.db")).unwrap();
    let (payload_raw, live_raw): (i64, i64) = conn
        .query_row(
            "SELECT payload_raw_bytes, live_raw_bytes FROM packs WHERE pack_id = ?1",
            [summary.pack_ids[0].as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(payload_raw as usize, d1.len() + d2.len());
    assert_eq!(live_raw as usize, d2.len());
}

fn setup_runtime_volume(
    initial_ns: i64,
    remote: Arc<dyn RemoteStore>,
) -> (
    tempfile::TempDir,
    Arc<ManualClock>,
    VolumeKeys,
    Arc<LocalVfs>,
) {
    let tmp = tempdir().unwrap();
    let vol_id = VolumeId::new_v4();
    let master = MasterKey::generate();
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

    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys.clone(),
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote,
            SpaceManagerConfig {
                host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
                ..SpaceManagerConfig::default()
            },
        )
        .unwrap(),
    );
    (tmp, clock, keys, vfs)
}

async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !pred() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn packer_background_skips_idle_ticks_and_wakes_on_sparse_dirty_and_max_age() {
    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let (tmp, clock, _keys, vfs) = setup_runtime_volume(12_000 * SEC_NS, remote.clone());
    let sm = vfs.space_manager().unwrap();

    let tick_probes = Arc::new(AtomicU64::new(0));
    let probes_cb = tick_probes.clone();
    let packer = Arc::new(Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig {
            // Deliberately huge: proves idle/pending loops use notifications + deadlines,
            // never a fixed 500ms polling cadence.
            poll_interval: Duration::from_secs(60),
            host_free_bytes_override: Some(Arc::new(move || {
                probes_cb.fetch_add(1, Ordering::AcqRel);
                PLENTY_HOST_FREE_BYTES
            })),
            ..PackerConfig::default()
        },
    ));

    let handle = packer.clone().spawn_background();

    // 1. Initial mount-recovery pass runs once; subsequent idle iterations run 0 ticks.
    wait_until(Duration::from_secs(2), || {
        tick_probes.load(Ordering::Acquire) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(
        tick_probes.load(Ordering::Acquire),
        1,
        "idle mount must execute 1 recovery pass and 0 subsequent idle ticks"
    );
    assert_eq!(vfs.commit_batches(), 0);

    // 2. (a) Pure-sparse pending inode commit (`dirty_bytes == 0`) wakes background loop
    //    via `commit_batches()` and promotes `has_pending` to committed `file_extents`.
    let sparse_len: u64 = 64 * 1024;
    let (sparse_attr, open) = vfs
        .create(
            ROOT_INODE,
            b"pure_sparse.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    vfs.setattr(
        sparse_attr.inode,
        SetAttr {
            size: Some(sparse_len),
            ..Default::default()
        },
    )
    .unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();
    assert_eq!(
        sm.dirty_bytes(),
        0,
        "pure-sparse file must have 0 dirty_bytes"
    );

    let meta_db_path = tmp.path().join("meta.db");
    wait_until(Duration::from_secs(2), || {
        let conn = open_meta_db(&meta_db_path).unwrap();
        let (ever_committed, committed_size, has_pending): (i64, i64, i64) = conn
            .query_row(
                "SELECT ever_committed, committed_size, has_pending FROM inodes WHERE inode = ?1",
                [sparse_attr.inode.0 as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        ever_committed == 1 && committed_size as u64 == sparse_len && has_pending == 0
    })
    .await;

    // Allow the confirming post-promotion pass to complete, then verify ticks return to 0.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let probes_after_sparse = tick_probes.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(
        tick_probes.load(Ordering::Acquire),
        probes_after_sparse,
        "packer must return to 0 idle ticks after pure-sparse promotion settles"
    );

    // 3. (b) Write below pack target (`dirty_bytes > 0`) keeps evaluating ticks without
    //    packing early, and (c) max dirty age expiry triggers upload and returns to idle.
    let small_data = deterministic_random_bytes(1201, 128 * 1024);
    assert!((small_data.len() as u64) < remote.profile().pack_target_bytes);
    let small_inode = write_and_seal_file(&vfs, b"small.bin", &small_data);
    assert!(
        sm.dirty_bytes() > 0,
        "sealed below-target write must keep dirty_bytes > 0"
    );

    wait_until(Duration::from_secs(2), || {
        tick_probes.load(Ordering::Acquire) > probes_after_sparse
    })
    .await;
    assert!(
        remote.list("packs/").await.unwrap().is_empty(),
        "below-target write must not upload before quiet/max-age threshold"
    );
    // Once the pending `Dirty Chunk` is seen, the loop must sleep until the computed quiet/max-age
    // deadline (zero 500ms polling wakeups while below target).
    tokio::time::sleep(Duration::from_millis(60)).await;
    let probes_below_target = tick_probes.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(
        tick_probes.load(Ordering::Acquire),
        probes_below_target,
        "below-target dirty chunk must sleep until its deadline without polling"
    );

    // Advance past `DEFAULT_MAX_DIRTY_AGE_NS` (60s) -> deadline notification wakes and packs.
    clock.advance_ns(61 * SEC_NS);
    wait_until(Duration::from_secs(2), || {
        vfs.meta_store().list_dirty_chunks().unwrap().is_empty() && sm.dirty_bytes() == 0
    })
    .await;
    assert_eq!(remote.list("packs/").await.unwrap().len(), 1);
    {
        let conn = open_meta_db(&meta_db_path).unwrap();
        let (committed_size, has_pending): (i64, i64) = conn
            .query_row(
                "SELECT committed_size, has_pending FROM inodes WHERE inode = ?1",
                [small_inode.0 as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(committed_size as usize, small_data.len());
        assert_eq!(has_pending, 0);
    }

    // Confirming pass settles, then ticks drop back to 0.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let probes_after_pack = tick_probes.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(
        tick_probes.load(Ordering::Acquire),
        probes_after_pack,
        "packer must return to 0 idle ticks after max-age pack settles"
    );

    let t_shutdown = tokio::time::Instant::now();
    handle.shutdown().await;
    assert!(
        t_shutdown.elapsed() < Duration::from_secs(1),
        "background packer shutdown must wake immediately, not wait for a timer"
    );
}

#[tokio::test]
async fn packer_background_flush_and_shutdown_wake_immediately_while_deadline_pending() {
    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let (_tmp, _clock, _keys, vfs) = setup_runtime_volume(14_000 * SEC_NS, remote.clone());
    let packer = Arc::new(Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig {
            // Pending max-age deadline is minutes away; only explicit wake/flush/shutdown wake it.
            max_dirty_age_ns: 600 * SEC_NS,
            poll_interval: Duration::from_secs(600),
            host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
            ..PackerConfig::default()
        },
    ));
    let handle = packer.clone().spawn_background();
    // Wait for the mandatory startup pass to settle.
    tokio::time::sleep(Duration::from_millis(40)).await;

    let data = deterministic_random_bytes(1401, 64 * 1024);
    write_and_seal_file(&vfs, b"flush-wake.bin", &data);
    // Let background observe the below-target dirty chunk and arm its long deadline.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!vfs.meta_store().list_dirty_chunks().unwrap().is_empty());

    // Explicit flush must complete promptly (not blocked by background timer) and ship the chunk;
    // its post-flush wake lets background re-arm to idle.
    let t_flush = tokio::time::Instant::now();
    let summary = tokio::time::timeout(Duration::from_secs(2), packer.flush())
        .await
        .expect("flush must not wait on background deadline")
        .unwrap();
    assert!(t_flush.elapsed() < Duration::from_secs(1));
    assert!(summary.packs_uploaded >= 1);
    assert!(vfs.meta_store().list_dirty_chunks().unwrap().is_empty());
    assert_eq!(remote.list("packs/").await.unwrap().len(), 1);

    // Shutdown must interrupt any pending sleep immediately.
    let t_shutdown = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(1), handle.shutdown())
        .await
        .expect("background packer shutdown must wake immediately");
    assert!(t_shutdown.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn packer_background_commit_during_tick_triggers_followup_pass() {
    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let (_tmp, _clock, _keys, vfs) = setup_runtime_volume(13_000 * SEC_NS, remote.clone());
    let sm = vfs.space_manager().unwrap();

    let tick_probes = Arc::new(AtomicU64::new(0));
    let probes_cb = tick_probes.clone();
    let vfs_cb = vfs.clone();
    let packer = Arc::new(Packer::new(
        vfs.clone(),
        remote,
        PackerConfig {
            // Deliberately huge: commit-during-tick follow-up must come from metadata
            // notification / commit baseline mismatch, not polling.
            poll_interval: Duration::from_secs(60),
            host_free_bytes_override: Some(Arc::new(move || {
                let prev = probes_cb.fetch_add(1, Ordering::AcqRel);
                if prev == 0 {
                    // Simulate a metadata commit arriving *during* tick #1 while dirty_bytes == 0.
                    vfs_cb
                        .mkdir(
                            ROOT_INODE,
                            b"during-tick",
                            0o755,
                            PrincipalId { uid: 0, gid: 0 },
                        )
                        .unwrap();
                }
                PLENTY_HOST_FREE_BYTES
            })),
            ..PackerConfig::default()
        },
    ));

    let handle = packer.clone().spawn_background();

    // Pre-tick baseline (0) stored after tick #1 must mismatch commit_batches (1) on the next
    // iteration and immediately trigger tick #2, then settle at 0 subsequent idle ticks.
    wait_until(Duration::from_secs(2), || {
        tick_probes.load(Ordering::Acquire) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        tick_probes.load(Ordering::Acquire),
        2,
        "commit arriving during tick #1 must trigger exactly one follow-up pass, then idle"
    );
    assert_eq!(sm.dirty_bytes(), 0);
    assert_eq!(vfs.commit_batches(), 1);

    handle.shutdown().await;
}

#[test]
fn persistent_codec_pool_bounded_workers_recursive_and_concurrent_pack_encode_decode() {
    use std::collections::HashSet;
    use std::thread::ThreadId;

    let pool = codec_pool();
    let host_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let expected_cap = host_cpus.clamp(1, MAX_CODEC_POOL_WORKERS);
    assert!(pool.worker_count() >= 1 && pool.worker_count() <= expected_cap);

    // 1. Recursive nested dispatch inside pool workers must complete without deadlock.
    let outer: Vec<usize> = (0..16).collect();
    let nested = pool
        .par_try_map(&outer, |&x| -> Result<usize, &'static str> {
            let inner: Vec<usize> = (0..4).map(|j| x * 10 + j).collect();
            let mapped = pool.par_try_map(&inner, |&v| Ok::<_, &'static str>(v * 2))?;
            Ok(mapped.into_iter().sum())
        })
        .unwrap();
    for (x, sum) in nested.into_iter().enumerate() {
        let expected: usize = (0..4).map(|j| (x * 10 + j) * 2).sum();
        assert_eq!(sum, expected);
    }

    // 2. Repeated waves of Zstd compression reuse the exact same bounded set of persistent OS
    //    worker threads (preserving thread-local Zstd contexts across calls).
    let sample = vec![b'A'; 64 * 1024];
    let items: Vec<usize> = (0..32).collect();
    let mut observed_threads: HashSet<ThreadId> = HashSet::new();
    for _wave in 0..6 {
        let tids = pool
            .par_try_map(&items, |_| -> Result<ThreadId, BpackError> {
                let (_, codec) = compress_chunk_payload(&sample)?;
                assert_eq!(codec, COMPRESSION_ZSTD);
                Ok(std::thread::current().id())
            })
            .unwrap();
        observed_threads.extend(tids);
    }
    assert!(
        observed_threads.len() <= pool.worker_count(),
        "expected <= {} distinct persistent worker threads, saw {}",
        pool.worker_count(),
        observed_threads.len()
    );

    // 3. Concurrent multi-caller Pack encode + parallel decode preserves ADR-0002 AEAD/AAD and
    //    keyed BLAKE3 guarantees under heavy pool contention.
    let keys = Arc::new(test_keys(77));
    let mut callers = Vec::new();
    for caller_id in 0u64..12 {
        let keys = Arc::clone(&keys);
        callers.push(std::thread::spawn(move || {
            let mut owned_chunks: Vec<(bottomless_core::crypto::ChunkId, Vec<u8>)> =
                Vec::with_capacity(8);
            for i in 0u64..8 {
                let data = if i % 2 == 0 {
                    // Compressible payload (>= 64 KiB each -> >= 512 KiB total -> parallel path)
                    let mut buf = vec![0u8; 64 * 1024];
                    for (idx, b) in buf.iter_mut().enumerate() {
                        *b = ((idx / 64) as u8).wrapping_add((caller_id + i) as u8);
                    }
                    buf
                } else {
                    deterministic_random_bytes(caller_id * 100 + i + 1, 64 * 1024)
                };
                let cid = keys.chunk_id(&data);
                owned_chunks.push((cid, data));
            }

            let refs: Vec<(bottomless_core::crypto::ChunkId, &[u8])> = owned_chunks
                .iter()
                .map(|(cid, data)| (*cid, data.as_slice()))
                .collect();
            let pack_id = PackId::new_v7();
            let encoded = encode_pack(&keys, pack_id, &refs).unwrap();
            let index = decode_pack_footer(&keys, &encoded.bytes).unwrap();
            assert_eq!(index.entries.len(), owned_chunks.len());

            let records: Vec<(bottomless_core::crypto::ChunkId, u64, &[u8])> = index
                .entries
                .iter()
                .map(|e| {
                    let start = e.pack_offset as usize;
                    let end = start + e.pack_enc_len as usize;
                    (e.chunk_id, e.pack_offset, &encoded.bytes[start..end])
                })
                .collect();
            let decoded = decode_chunk_records_parallel(&keys, pack_id, &records).unwrap();
            assert_eq!(decoded.len(), owned_chunks.len());
            for ((exp_cid, exp_plain), (got_cid, got_plain)) in
                owned_chunks.iter().zip(decoded.iter())
            {
                assert_eq!(got_cid, exp_cid);
                assert_eq!(got_plain, exp_plain);
            }

            // Flip a byte in a record and verify parallel decode still enforces AEAD auth.
            let mut tampered = encoded.bytes.clone();
            let mid_entry = index.entries[3];
            let tamper_pos = mid_entry.pack_offset as usize + 36;
            tampered[tamper_pos] ^= 0x01;
            let tampered_records: Vec<(bottomless_core::crypto::ChunkId, u64, &[u8])> = index
                .entries
                .iter()
                .map(|e| {
                    let start = e.pack_offset as usize;
                    let end = start + e.pack_enc_len as usize;
                    (e.chunk_id, e.pack_offset, &tampered[start..end])
                })
                .collect();
            assert!(matches!(
                decode_chunk_records_parallel(&keys, pack_id, &tampered_records),
                Err(BpackError::AuthFailed)
            ));
        }));
    }
    for handle in callers {
        handle.join().unwrap();
    }
}

#[tokio::test]
async fn packer_and_hydrator_roundtrip_on_persistent_codec_pool() {
    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let (_tmp, _clock, _keys, vfs) = setup_runtime_volume(14_000 * SEC_NS, remote.clone());
    vfs.attach_remote_runtime(tokio::runtime::Handle::current());

    // Write 10 multi-chunk files (> 1 MiB total) exercising LocalCache batch dirty writes,
    // Packer parallel BLAKE3 + Zstd + AEAD, eviction, and Hydrator coalesced parallel decode.
    let mut files: Vec<(InodeId, Vec<u8>)> = Vec::new();
    for i in 0u64..10 {
        let mut data = deterministic_random_bytes(1400 + i, 96 * 1024);
        data.extend(std::iter::repeat_n((i as u8).wrapping_mul(17), 32 * 1024));
        let name = format!("pool_file_{i}.bin");
        let inode = write_and_seal_file(&vfs, name.as_bytes(), &data);
        files.push((inode, data));
    }

    let packer = Packer::new(vfs.clone(), remote.clone(), stable_packer_config());
    let summary = packer.flush().await.unwrap();
    assert!(summary.packs_uploaded >= 1);
    assert!(summary.chunks_packed >= 10);

    // Evict every clean chunk from Local Cache so reads must hydrate from remote Packs.
    let evictor = vfs.evictor().expect("runtime volume has evictor");
    evictor.evict_to_target(0).unwrap();
    assert_eq!(vfs.space_manager().unwrap().clean_unpinned_bytes(), 0);

    // Read back all 10 files concurrently through `Vfs::read_cold_async` / `Hydrator`.
    let mut tasks = Vec::new();
    for (inode, expected) in files {
        let vfs_c = vfs.clone();
        tasks.push(tokio::spawn(async move {
            let open = vfs_c.open(inode, OpenFlags::READ).unwrap();
            let mut got = Vec::with_capacity(expected.len());
            let mut offset = 0u64;
            while (offset as usize) < expected.len() {
                let want = (expected.len() - offset as usize).min(64 * 1024) as u32;
                let chunk = match vfs_c.try_read_inline(open.fh, offset, want).unwrap() {
                    bottomless_core::vfs::ReadOutcome::Ready(bytes) => bytes,
                    bottomless_core::vfs::ReadOutcome::NeedsHydrate(missing) => vfs_c
                        .read_cold_async(open.fh, offset, want, missing)
                        .await
                        .unwrap(),
                };
                assert!(!chunk.is_empty());
                offset += chunk.len() as u64;
                got.extend_from_slice(&chunk);
            }
            vfs_c.release(open.fh).unwrap();
            assert_eq!(got, expected);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn packer_fails_fast_on_permanent_errors_and_retries_only_transport_failures() {
    use bottomless_core::circuit_breaker::{BreakerState, CircuitBreaker};
    use bottomless_core::remote::RemoteError;
    use parking_lot::RwLock;

    let (_tmp, clock, _keys, vfs) = setup_volume(14_000 * SEC_NS);
    let data = deterministic_random_bytes(1401, 256 * 1024);
    write_and_seal_file(&vfs, b"fail_fast.bin", &data);

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
    let breaker = Arc::new(CircuitBreaker::new(clock));
    let auth_error = Arc::new(RwLock::new(None));

    let packer = Packer::new(
        vfs.clone(),
        fault_remote.clone(),
        PackerConfig {
            max_upload_retries: 3,
            retry_base_backoff: Duration::from_millis(1),
            ..stable_packer_config()
        },
    )
    .with_circuit_breaker(breaker.clone())
    .with_auth_error(auth_error.clone());

    // Permanent / non-transport errors MUST fail fast in 1 attempt (0 retries) without tripping
    // CircuitBreaker.
    for err in [
        RemoteError::PermissionDenied("403 forbidden".into()),
        RemoteError::NotFound("404 missing bucket".into()),
        RemoteError::Permanent("403 dailyLimitExceeded".into()),
        RemoteError::Unsupported("501 unsupported".into()),
        RemoteError::InvalidGrant("token revoked".into()),
    ] {
        let is_invalid_grant = err.is_invalid_grant();
        fault_remote.reset_counts();
        fault_remote.queue_put_errors([err]);
        let res = packer.flush().await;
        assert!(res.is_err(), "permanent error must fail flush");
        assert_eq!(
            fault_remote.counts().put,
            1,
            "Packer must NOT retry non-transport/permanent upload errors"
        );
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert_eq!(breaker.consecutive_transport_failures(), 0);
        if is_invalid_grant {
            assert!(auth_error.read().is_some());
        }
    }

    // Transient transport/availability errors (RateLimited + Backend) MUST retry and recover.
    fault_remote.reset_counts();
    fault_remote.queue_put_errors([
        RemoteError::RateLimited {
            message: "429 rate limited".into(),
            retry_after_secs: None,
        },
        RemoteError::Backend("503 service unavailable".into()),
    ]);
    let summary = packer.flush().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);
    assert_eq!(
        fault_remote.counts().put,
        3,
        "Packer must retry transient RateLimited/Backend errors until success"
    );
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert!(auth_error.read().is_none());
}

#[test]
fn bpack_streaming_encoder_roundtrip_releases_plaintext_and_verifies_digests() {
    let keys = test_keys(0x94);
    let pack_id = PackId::new_v7();

    // Build 16 Chunks of 384 KiB each (6 MiB total > 4 MiB wave bound), alternating compressible
    // and incompressible payloads so both Zstd and raw paths exercise incremental release.
    let mut expected_chunks: Vec<(bottomless_core::crypto::ChunkId, Vec<u8>, u8)> =
        Vec::with_capacity(16);
    for i in 0u64..16 {
        let (data, expected_codec) = if i % 2 == 0 {
            let pattern = format!("streaming-pack-wave-chunk-{i:02}-repeat-payload\n");
            let buf: Vec<u8> = pattern
                .into_bytes()
                .into_iter()
                .cycle()
                .take(384 * 1024)
                .collect();
            (buf, COMPRESSION_ZSTD)
        } else {
            (
                deterministic_random_bytes(9400 + i, 384 * 1024),
                COMPRESSION_NONE,
            )
        };
        let cid = keys.chunk_id(&data);
        expected_chunks.push((cid, data, expected_codec));
    }

    let total_raw: u64 = expected_chunks.iter().map(|(_, d, _)| d.len() as u64).sum();
    let mut encoder = PackEncoder::new(&keys, pack_id, expected_chunks.len(), total_raw);

    // Feed 4 waves of 4 Chunks via `ChunkPayload::Shared(Arc<[u8]>)` and assert that every
    // plaintext `Arc` in each wave has dropped to 0 strong refs as soon as the wave finishes
    // (before `finish()` is called).
    for wave_slice in expected_chunks.chunks(4) {
        let mut wave = Vec::with_capacity(wave_slice.len());
        let mut weaks = Vec::with_capacity(wave_slice.len());
        for (cid, data, _) in wave_slice {
            let shared: Arc<[u8]> = Arc::from(data.as_slice());
            weaks.push(Arc::downgrade(&shared));
            wave.push((*cid, ChunkPayload::Shared(Bytes::from_owner(shared))));
        }
        encoder.push_chunks_verified(wave).unwrap();
        for (idx, weak) in weaks.iter().enumerate() {
            assert_eq!(
                weak.strong_count(),
                0,
                "plaintext Chunk {idx} in wave must be released immediately after wave encode"
            );
        }
    }

    let encoded = encoder.finish().unwrap();
    let index = decode_pack_footer(&keys, &encoded.bytes).unwrap();
    assert_eq!(index.pack_id, pack_id);
    assert_eq!(index.entries.len(), expected_chunks.len());
    assert_eq!(encoded.payload_raw_bytes, total_raw);

    for ((exp_cid, exp_plain, exp_codec), entry) in expected_chunks.iter().zip(index.entries.iter())
    {
        assert_eq!(entry.chunk_id, *exp_cid);
        assert_eq!(entry.compression, *exp_codec);
        let start = entry.pack_offset as usize;
        let end = start + entry.pack_enc_len as usize;
        let decoded = decode_chunk_record(
            &keys,
            pack_id,
            entry.chunk_id,
            entry.pack_offset,
            &encoded.bytes[start..end],
        )
        .unwrap();
        assert_eq!(&decoded, exp_plain);
    }

    // ADR-0002: `push_chunks_verified` must reject a Chunk whose payload mismatches its ChunkId.
    let mut bad_encoder = PackEncoder::new(&keys, PackId::new_v7(), 1, 64 * 1024);
    let expected_cid = expected_chunks[0].0;
    let mut tampered = expected_chunks[0].1.clone();
    tampered[123] ^= 0x5A;
    let err = bad_encoder
        .push_chunks_verified(vec![(expected_cid, ChunkPayload::Owned(tampered))])
        .unwrap_err();
    assert!(matches!(
        err,
        BpackError::ChunkDigestMismatch { expected } if expected == expected_cid
    ));
}

#[tokio::test]
async fn packer_bounds_concurrent_encodes_allows_concurrent_uploads_and_verifies_blake3() {
    use async_trait::async_trait;
    use bottomless_core::remote::RemoteError;
    use std::ops::Range;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize};
    use tokio::sync::Barrier;

    struct EncodeRendezvous {
        active: usize,
        max_active: usize,
        first_pair_met: bool,
    }

    struct EncodeTrackingClock {
        now_ns: AtomicI64,
        track_encodes: AtomicBool,
        rendezvous: parking_lot::Mutex<EncodeRendezvous>,
        cv: parking_lot::Condvar,
    }

    impl Clock for EncodeTrackingClock {
        fn now_ns(&self) -> i64 {
            let ts = self.now_ns.fetch_add(1_000, Ordering::AcqRel);
            if self.track_encodes.load(Ordering::Acquire) {
                let is_first_pair = {
                    let mut st = self.rendezvous.lock();
                    st.active += 1;
                    if st.active > st.max_active {
                        st.max_active = st.active;
                    }
                    if !st.first_pair_met {
                        if st.active >= 2 {
                            st.first_pair_met = true;
                            self.cv.notify_all();
                        } else {
                            let deadline = std::time::Instant::now() + Duration::from_secs(5);
                            while !st.first_pair_met {
                                if self.cv.wait_until(&mut st, deadline).timed_out() {
                                    break;
                                }
                            }
                        }
                        true
                    } else {
                        false
                    }
                };

                // Hold briefly once 2 encodes are active together so queued tasks 3..6 would
                // overlap here if the encode semaphore were broken (> 2).
                if is_first_pair {
                    std::thread::sleep(Duration::from_millis(30));
                }

                let mut st = self.rendezvous.lock();
                st.active -= 1;
            }
            ts
        }
    }

    struct BarrierPutRemote {
        inner: Arc<dyn RemoteStore>,
        profile: BackendProfile,
        barrier: Arc<Barrier>,
        barrier_slots: usize,
        arrived_puts: AtomicUsize,
        in_flight_puts: AtomicUsize,
        max_in_flight_puts: AtomicUsize,
        clock: Arc<EncodeTrackingClock>,
    }

    #[async_trait]
    impl RemoteStore for BarrierPutRemote {
        fn profile(&self) -> BackendProfile {
            self.profile
        }
        async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
            self.inner.create_dir(path).await
        }
        async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
            let in_flight = self.in_flight_puts.fetch_add(1, Ordering::AcqRel) + 1;
            self.max_in_flight_puts
                .fetch_max(in_flight, Ordering::AcqRel);
            let slot = self.arrived_puts.fetch_add(1, Ordering::AcqRel);
            if slot < self.barrier_slots {
                if slot + 1 == self.barrier_slots {
                    // Stop sleeping on clock once all 6 concurrent uploads have reached the barrier.
                    self.clock.track_encodes.store(false, Ordering::Release);
                }
                let _ = tokio::time::timeout(Duration::from_secs(5), self.barrier.wait())
                    .await
                    .expect("all 6 uploads must run concurrently and reach the barrier");
            }
            let res = self.inner.put(path, data).await;
            self.in_flight_puts.fetch_sub(1, Ordering::AcqRel);
            res
        }
        async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
            self.inner.put_if_not_exists(path, data).await
        }
        async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
            self.inner.get(path).await
        }
        async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
            self.inner.get_range(path, range).await
        }
        async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
            self.inner.exists(path).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, path: &str) -> Result<(), RemoteError> {
            self.inner.delete(path).await
        }
    }

    let tmp = tempdir().unwrap();
    let vol_id = VolumeId::new_v4();
    let master = MasterKey::generate();
    let keys = VolumeKeys::derive(&master, &vol_id);
    let clock = Arc::new(EncodeTrackingClock {
        now_ns: AtomicI64::new(20_000 * SEC_NS),
        track_encodes: AtomicBool::new(false),
        rendezvous: parking_lot::Mutex::new(EncodeRendezvous {
            active: 0,
            max_active: 0,
            first_pair_met: false,
        }),
        cv: parking_lot::Condvar::new(),
    });

    init_meta_db(
        &tmp.path().join("meta.db"),
        vol_id,
        CasePolicy::Sensitive,
        20_000 * SEC_NS,
        true,
    )
    .unwrap();
    init_local_db(
        &tmp.path().join("local.db"),
        Uuid::new_v4(),
        20_000 * SEC_NS,
    )
    .unwrap();

    let vfs = Arc::new(LocalVfs::open_with_keys(tmp.path(), keys.clone(), clock.clone()).unwrap());

    // Write 8 distinct 256 KiB files so `pack_target = 200 KiB` produces >= 8 Packs.
    for i in 0u64..8 {
        let data = deterministic_random_bytes(9500 + i, 256 * 1024);
        let name = format!("concurrent_pack_{i}.bin");
        write_and_seal_file(&vfs, name.as_bytes(), &data);
    }

    let inner_remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let remote = Arc::new(BarrierPutRemote {
        inner: inner_remote.clone(),
        profile: BackendProfile {
            pack_target_bytes: 200 * 1024,
            max_uploads: 6,
            ..BackendProfile::GDRIVE
        },
        barrier: Arc::new(Barrier::new(6)),
        barrier_slots: 6,
        arrived_puts: AtomicUsize::new(0),
        in_flight_puts: AtomicUsize::new(0),
        max_in_flight_puts: AtomicUsize::new(0),
        clock: clock.clone(),
    });

    let packer = Packer::new(vfs.clone(), remote.clone(), stable_packer_config());

    // Enable encode concurrency tracking only during `flush()`.
    clock.track_encodes.store(true, Ordering::Release);
    let summary = packer.flush().await.unwrap();
    clock.track_encodes.store(false, Ordering::Release);

    assert!(
        summary.packs_uploaded >= 8,
        "expected >= 8 packs uploaded, got {}",
        summary.packs_uploaded
    );
    let peak_encodes = clock.rendezvous.lock().max_active;
    assert!(
        (1..=2).contains(&peak_encodes),
        "Packer must bound concurrent encodes to <= 2, observed {peak_encodes}"
    );
    assert_eq!(
        peak_encodes, 2,
        "Packer should utilize both encode permits concurrently"
    );
    assert_eq!(
        remote.max_in_flight_puts.load(Ordering::Acquire),
        6,
        "Packer must allow up to 6 concurrent remote uploads"
    );

    // Verify every uploaded `.bpack` decodes cleanly end-to-end.
    let remote_packs = inner_remote.list("packs/").await.unwrap();
    assert_eq!(remote_packs.len(), summary.packs_uploaded);
    for path in &remote_packs {
        let bytes = inner_remote.get(path).await.unwrap();
        let index = decode_pack_footer(&keys, &bytes).unwrap();
        for entry in &index.entries {
            let start = entry.pack_offset as usize;
            let end = start + entry.pack_enc_len as usize;
            let _plain = decode_chunk_record(
                &keys,
                index.pack_id,
                entry.chunk_id,
                entry.pack_offset,
                &bytes[start..end],
            )
            .unwrap();
        }
    }

    // ADR-0002 pre-upload keyed BLAKE3 verification: corrupt a Dirty Chunk on disk, reopen
    // `LocalVfs` so it is read from disk rather than RAM cache, and verify `Packer::flush()`
    // aborts with `PackerError::ChunkDigestMismatch` without uploading any Pack.
    let victim_data = deterministic_random_bytes(9600, 128 * 1024);
    write_and_seal_file(&vfs, b"corrupt_victim.bin", &victim_data);
    let dirty_chunks = vfs.meta_store().list_dirty_chunks().unwrap();
    assert_eq!(dirty_chunks.len(), 1);
    let corrupt_cid = dirty_chunks[0].0;
    let chunk_path = vfs.local_cache().chunk_path(&corrupt_cid);
    let mut on_disk = std::fs::read(&chunk_path).unwrap();
    on_disk[42] ^= 0xFF;
    let mut perms = std::fs::metadata(&chunk_path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o600);
    }
    std::fs::set_permissions(&chunk_path, perms).unwrap();
    std::fs::write(&chunk_path, &on_disk).unwrap();

    drop(packer);
    drop(vfs);

    let vfs_reopened = Arc::new(LocalVfs::open_with_keys(tmp.path(), keys, clock.clone()).unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(inner_remote));
    let packer2 = Packer::new(vfs_reopened, fault_remote.clone(), stable_packer_config());
    let err = packer2.flush().await.unwrap_err();
    assert!(
        matches!(err, PackerError::ChunkDigestMismatch(cid) if cid == corrupt_cid),
        "expected ChunkDigestMismatch({corrupt_cid}), got {err:?}"
    );
    assert_eq!(
        fault_remote.counts().put,
        0,
        "corrupted Dirty Chunk must never be uploaded to remote storage"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlinked_open_file_is_never_sealed_or_packed_on_flush() {
    let (tmp, clock, _keys, vfs) = setup_volume(1_700_000_000 * SEC_NS);
    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let packer = Packer::new(vfs.clone(), remote.clone(), stable_packer_config());
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let rw_flags = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);

    // 1. Staged file unlinked while still open (`nlink == 0`): `flush_all_staged()` and
    //    `Packer::flush()` must skip it completely while preserving readability until `release`.
    let staged_payload = deterministic_random_bytes(9701, 200 * 1024);
    let (staged_attr, staged_open) = vfs
        .create(ROOT_INODE, b"ephemeral_staged.bin", 0o644, rw_flags, owner)
        .unwrap();
    vfs.write(staged_open.fh, 0, &staged_payload).unwrap();
    vfs.unlink(ROOT_INODE, b"ephemeral_staged.bin").unwrap();
    assert_eq!(vfs.getattr(staged_attr.inode).unwrap().nlink, 0);

    assert_eq!(
        vfs.flush_all_staged().unwrap(),
        0,
        "flush_all_staged must skip nlink == 0 staged inodes"
    );
    let summary = packer.flush().await.unwrap();
    assert_eq!(summary.sealed_inodes, 0);
    assert_eq!(summary.packs_uploaded, 0);
    assert!(remote.list("packs/").await.unwrap().is_empty());
    assert_eq!(
        vfs.read(staged_open.fh, 0, staged_payload.len() as u32)
            .unwrap(),
        staged_payload,
        "open-unlinked staged file must remain readable until final release"
    );
    vfs.release(staged_open.fh).unwrap();
    assert!(vfs.getattr(staged_attr.inode).is_err());

    // 2. File sealed into `Dirty Chunks`, then unlinked while a reader handle remains open
    //    (`nlink == 0`): `list_dirty_chunks()` must exclude its exclusive chunks so `Packer::flush`
    //    uploads zero Packs (Anomaly 1 / DESIGN.md §5).
    let sealed_payload = deterministic_random_bytes(9702, 200 * 1024);
    let (sealed_attr, sealed_w) = vfs
        .create(ROOT_INODE, b"ephemeral_sealed.bin", 0o644, rw_flags, owner)
        .unwrap();
    vfs.write(sealed_w.fh, 0, &sealed_payload).unwrap();
    let sealed_r = vfs.open(sealed_attr.inode, OpenFlags::READ).unwrap();
    vfs.release(sealed_w.fh).unwrap();
    assert_eq!(vfs.seal_all_now().unwrap(), 1);
    assert!(!vfs.meta_store().list_dirty_chunks().unwrap().is_empty());

    vfs.unlink(ROOT_INODE, b"ephemeral_sealed.bin").unwrap();
    assert_eq!(vfs.getattr(sealed_attr.inode).unwrap().nlink, 0);
    assert!(
        vfs.meta_store().list_dirty_chunks().unwrap().is_empty(),
        "list_dirty_chunks must exclude Dirty Chunks referenced only by nlink == 0 inodes"
    );

    let summary_after_unlink = packer.flush().await.unwrap();
    assert_eq!(summary_after_unlink.packs_uploaded, 0);
    assert!(remote.list("packs/").await.unwrap().is_empty());

    // 3. Shared deduplicated Dirty Chunk referenced by BOTH the open-unlinked inode and a live
    //    (`nlink == 1`) inode MUST still be listed and packed.
    let (_live_attr, live_w) = vfs
        .create(
            ROOT_INODE,
            b"live_shared.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(live_w.fh, 0, &sealed_payload).unwrap();
    vfs.release(live_w.fh).unwrap();
    clock.advance_ns(DEFAULT_SEAL_DEBOUNCE_NS + SEC_NS);
    assert_eq!(vfs.seal_all_now().unwrap(), 1);
    assert!(
        !vfs.meta_store().list_dirty_chunks().unwrap().is_empty(),
        "Dirty Chunk shared with a live nlink > 0 inode must still be packable"
    );
    let summary_shared = packer.flush().await.unwrap();
    assert_eq!(summary_shared.packs_uploaded, 1);

    vfs.release(sealed_r.fh).unwrap();
    drop(tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packer_host_backpressure_floor_cap_preserves_quiet_window_on_large_disk() {
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * GIB;

    assert_eq!(
        packer_host_backpressure_margin_bytes(50 * GIB),
        DEFAULT_HOST_FREE_FLOOR_BYTES
    );
    assert_eq!(packer_host_backpressure_margin_bytes(500 * GIB), 10 * GIB);
    assert_eq!(
        packer_host_backpressure_margin_bytes(TIB),
        MAX_PACKER_HOST_BACKPRESSURE_MARGIN_BYTES
    );
    assert_eq!(
        packer_host_backpressure_margin_bytes(4 * TIB),
        MAX_PACKER_HOST_BACKPRESSURE_MARGIN_BYTES
    );

    // Threshold always stays `5–20 GiB` strictly above `SpaceManager`'s `max(5 GiB, total / 20)`
    // hard `ENOSPC` floor while capping the extra margin at `20 GiB`.
    let floor_4tib = (4 * TIB) / 20; // 204.8 GiB
    assert_eq!(packer_host_backpressure_threshold_bytes(50 * GIB), 10 * GIB);
    assert_eq!(
        packer_host_backpressure_threshold_bytes(500 * GIB),
        (500 * GIB) / 20 + 10 * GIB
    );
    assert_eq!(
        packer_host_backpressure_threshold_bytes(4 * TIB),
        floor_4tib + MAX_PACKER_HOST_BACKPRESSURE_MARGIN_BYTES
    );

    let (tmp, _clock, _keys, vfs) = setup_volume(1_700_000_000 * SEC_NS);
    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    // Start 25 GiB above `SpaceManager`'s 4 TiB `ENOSPC` floor (~5.6% free, < 10%): must NOT trip
    // `backpressure_host` inside the seal debounce / 10s quiet window.
    let simulated_free = Arc::new(AtomicU64::new(floor_4tib + 25 * GIB));
    let free_for_sm = simulated_free.clone();
    let sm = Arc::new(
        bottomless_core::space_manager::SpaceManager::from_local_cache(
            vfs.local_cache(),
            vfs.clock().clone(),
            SpaceManagerConfig {
                cache_max_bytes: 50 * GIB,
                host_free_floor_bytes: floor_4tib,
                host_free_bytes_override: Some(Arc::new(move || {
                    free_for_sm.load(Ordering::Acquire)
                })),
            },
        )
        .unwrap(),
    );
    vfs.local_cache().attach_space_manager(sm.clone());

    let cfg = PackerConfig::for_host_fs_total_bytes(4 * TIB);
    assert_eq!(cfg.host_free_floor_bytes, floor_4tib);
    assert_eq!(
        cfg.host_backpressure_threshold_bytes(),
        floor_4tib + 20 * GIB
    );
    let packer = Packer::new(vfs.clone(), remote.clone(), cfg);

    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let payload = deterministic_random_bytes(9703, 200 * 1024);
    let (_attr, open) = vfs
        .create(ROOT_INODE, b"ephemeral.o", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(open.fh, 0, &payload).unwrap();
    vfs.release(open.fh).unwrap();

    let quiet_tick = packer.tick().await.unwrap();
    assert_eq!(quiet_tick.sealed_inodes, 0);
    assert_eq!(quiet_tick.packs_uploaded, 0);

    // Dropping host free to `floor + 19 GiB` (still cleanly *above* `SpaceManager`'s hard `ENOSPC`
    // floor, but below `floor + 20 GiB`) must trigger `backpressure_host` via `SpaceManager`'s
    // shared free-space probe so Dirty Chunks pack before writes can fail with `ENOSPC`.
    simulated_free.store(floor_4tib + 19 * GIB, Ordering::Release);
    sm.force_refresh_host_free();
    assert!(
        !sm.needs_sync_reclaim(0),
        "host free is still 19 GiB above SpaceManager's hard ENOSPC floor"
    );
    let pressured_tick = packer.tick().await.unwrap();
    assert_eq!(pressured_tick.sealed_inodes, 1);
    assert_eq!(pressured_tick.packs_uploaded, 1);
    drop(tmp);
}

/// LD-04: Verify `Packer` sorts `Dirty Chunks` by age bucket (`>=60s`, `15–60s`, `5–15s`, `0–5s`)
/// and then `(parent_inode, inode, logical_offset)` so directory siblings pack contiguously
/// without starving aged `>=60s` `Dirty Chunks`, and verify legacy `local.db` schema migration.
#[tokio::test]
async fn packer_clusters_directory_inode_offset_within_age_buckets_without_starving_60s_dirty_chunks()
 {
    let (_tmp, clock, _keys, vfs) = setup_volume(1_000 * SEC_NS);

    let owner = PrincipalId { uid: 0, gid: 0 };
    let dir_a = vfs.mkdir(ROOT_INODE, b"dir_a", 0o755, owner).unwrap();
    let dir_b = vfs.mkdir(ROOT_INODE, b"dir_b", 0o755, owner).unwrap();
    assert!(dir_a.inode.0 < dir_b.inode.0);

    let write_in_dir = |parent: InodeId, name: &str, data: &[u8]| -> InodeId {
        let (attr, open) = vfs
            .create(parent, name.as_bytes(), 0o644, OpenFlags::WRITE, owner)
            .unwrap();
        let written = vfs.write(open.fh, 0, data).unwrap();
        assert_eq!(written as usize, data.len());
        vfs.release(open.fh).unwrap();
        vfs.seal_all_now().unwrap();
        attr.inode
    };

    // 1. Seal an old `Dirty Chunk` in `dir_b` (higher `parent_inode`) at t = 1000s.
    let old_b_ino = write_in_dir(
        dir_b.inode,
        "aged_b.bin",
        &deterministic_random_bytes(141_001, 32 * 1024),
    );
    let old_b_cid = vfs.meta_store().read_extents(old_b_ino).unwrap()[0]
        .chunk_id
        .unwrap();

    // 2. Advance clock by 61s so `old_b` is in the `>= 60s` age bucket, then seal interleaved
    //    files across `dir_a` and `dir_b` within the `0–5s` age bucket (including a multi-chunk
    //    file in `dir_a` to verify `(inode, logical_offset)` ordering).
    clock.advance_ns(61 * SEC_NS);
    let mut dir_a_inodes = Vec::new();
    let mut dir_b_young_inodes = Vec::new();

    for i in 0..4u64 {
        let b_ino = write_in_dir(
            dir_b.inode,
            &format!("young_b_{i}.bin"),
            &deterministic_random_bytes(141_100 + i, 32 * 1024),
        );
        dir_b_young_inodes.push(b_ino);

        let a_ino = write_in_dir(
            dir_a.inode,
            &format!("young_a_{i}.bin"),
            &deterministic_random_bytes(141_200 + i, 32 * 1024),
        );
        dir_a_inodes.push(a_ino);
    }
    let multi_a_ino = write_in_dir(
        dir_a.inode,
        "multi_a.bin",
        &deterministic_random_bytes(141_300, 1536 * 1024),
    );
    let multi_a_cids: Vec<_> = vfs
        .meta_store()
        .read_extents(multi_a_ino)
        .unwrap()
        .into_iter()
        .filter_map(|e| e.chunk_id)
        .collect();
    assert!(
        multi_a_cids.len() >= 2,
        "expected multi-chunk file in dir_a"
    );

    // Pack all Dirty Chunks into a single S3 Pack (`16 MiB` target) so `pack_offset` reflects
    // exact `Packer` ordering.
    let remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let packer = Packer::new(vfs.clone(), remote, stable_packer_config());
    let summary = packer.flush().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);

    let old_b_loc = vfs
        .meta_store()
        .get_chunk_location(&old_b_cid)
        .unwrap()
        .unwrap();
    let dir_a_locs: Vec<_> = dir_a_inodes
        .iter()
        .map(|&ino| {
            let cid = vfs.meta_store().read_extents(ino).unwrap()[0]
                .chunk_id
                .unwrap();
            vfs.meta_store().get_chunk_location(&cid).unwrap().unwrap()
        })
        .collect();
    let multi_a_locs: Vec<_> = multi_a_cids
        .iter()
        .map(|cid| vfs.meta_store().get_chunk_location(cid).unwrap().unwrap())
        .collect();
    let dir_b_young_locs: Vec<_> = dir_b_young_inodes
        .iter()
        .map(|&ino| {
            let cid = vfs.meta_store().read_extents(ino).unwrap()[0]
                .chunk_id
                .unwrap();
            vfs.meta_store().get_chunk_location(&cid).unwrap().unwrap()
        })
        .collect();

    // (a) Aged `>= 60s` `Dirty Chunk` in `dir_b` MUST pack BEFORE all younger `0–5s` chunks
    //     (zero starvation even though `dir_a` has a smaller `parent_inode`).
    let min_dir_a_off = dir_a_locs.iter().map(|l| l.pack_offset).min().unwrap();
    assert!(
        old_b_loc.pack_offset < min_dir_a_off,
        "aged >=60s Dirty Chunk (offset {}) must pack ahead of younger dir_a chunks (min offset {min_dir_a_off})",
        old_b_loc.pack_offset
    );

    // (b) Within the `0–5s` age bucket, ALL `dir_a` siblings (plus `multi_a`) must cluster
    //     contiguously ahead of ALL younger `dir_b` siblings, and `multi_a`'s Chunks must be
    //     strictly ascending by `logical_offset`.
    let max_dir_a_off = dir_a_locs
        .iter()
        .chain(multi_a_locs.iter())
        .map(|l| l.pack_offset)
        .max()
        .unwrap();
    let min_dir_b_young_off = dir_b_young_locs
        .iter()
        .map(|l| l.pack_offset)
        .min()
        .unwrap();
    assert!(
        max_dir_a_off < min_dir_b_young_off,
        "dir_a siblings (max offset {max_dir_a_off}) must pack contiguously before younger dir_b siblings (min offset {min_dir_b_young_off})"
    );
    for pair in multi_a_locs.windows(2) {
        assert!(
            pair[0].pack_offset < pair[1].pack_offset,
            "multi-chunk file chunks must preserve logical_offset order inside Pack"
        );
    }

    // (c) Verify additive migration on a pre-existing legacy `local.db` lacking `hint_*` columns.
    let legacy_dir = tempdir().unwrap();
    let legacy_db = legacy_dir.path().join("local.db");
    {
        let conn = rusqlite::Connection::open(&legacy_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE local_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                lease_epoch INTEGER NOT NULL,
                lease_holder_id TEXT NOT NULL,
                lease_verified_at_ns INTEGER NOT NULL,
                lease_fenced INTEGER NOT NULL,
                needs_full_snapshot INTEGER NOT NULL,
                active_snap_gen INTEGER NOT NULL,
                last_shipped_bwal_seq INTEGER NOT NULL,
                last_shipped_frame INTEGER NOT NULL,
                last_shipped_wal_salt1 INTEGER NOT NULL,
                last_shipped_wal_salt2 INTEGER NOT NULL,
                pin_sync_gen INTEGER NOT NULL
            );
            CREATE TABLE local_chunks (
                chunk_id BLOB PRIMARY KEY,
                disk_bytes INTEGER NOT NULL,
                state INTEGER NOT NULL,
                is_pinned INTEGER NOT NULL,
                last_access_ns INTEGER NOT NULL,
                dirty_since_ns INTEGER
            ) WITHOUT ROWID;
            CREATE TABLE active_write_files (
                inode INTEGER PRIMARY KEY,
                rel_path TEXT NOT NULL,
                dirty_since_ns INTEGER NOT NULL
            );",
        )
        .unwrap();
    }
    let migrated = bottomless_core::db::open_local_db(&legacy_db).unwrap();
    let cols: Vec<String> = migrated
        .prepare("PRAGMA table_info(local_chunks)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for expected in ["hint_parent_inode", "hint_inode", "hint_logical_offset"] {
        assert!(
            cols.iter().any(|c| c == expected),
            "legacy local.db migration missing column {expected}: {cols:?}"
        );
    }
}

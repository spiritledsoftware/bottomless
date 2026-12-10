use std::sync::Arc;
use std::time::Duration;

use bottomless_core::bpack::{
    BPACK_CIPHER_SUITE, BPACK_HEADER_LEN, BPACK_HEADER_MAGIC, BPACK_TRAILER_LEN,
    BPACK_TRAILER_MAGIC, BpackError, COMPRESSION_NONE, COMPRESSION_ZSTD, PackId, chunk_record_aad,
    decode_chunk_record, decode_pack_footer, encode_pack, pack_remote_path,
};
use bottomless_core::chunker::CHUNK_MAX_BYTES;
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{AEAD_NONCE_LEN, MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{
    STORAGE_KIND_CHUNKS, init_local_db, init_meta_db, open_local_db, open_meta_db,
};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::meta_store::CommitPackRequest;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteStore,
};
use bottomless_core::vfs::{CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, SetAttr, Vfs};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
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
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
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

    let path = pack_remote_path(7, pack_id);
    assert!(path.starts_with("packs/000007_"));
    assert!(path.ends_with(".bpack"));
    assert_eq!(path.len(), "packs/000007_".len() + 32 + ".bpack".len());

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
fn bpack_compressibility_probe_and_95_percent_threshold() {
    let keys = test_keys(0x22);
    let pack_id = PackId::new_v7();

    // 1. >= 32 KiB incompressible random data -> probe skips full compression
    let big_random = deterministic_random_bytes(202, 48 * 1024);
    // 2. < 32 KiB incompressible random data -> full compression >= 95% discarded
    let small_random = deterministic_random_bytes(203, 16 * 1024);
    // 3. >= 32 KiB compressible data -> Zstd compressed
    let big_zero_pattern = vec![b'A'; 48 * 1024];
    // 4. >= 32 KiB chunk with incompressible first 4 KiB + middle 4 KiB and compressible remainder:
    //    8 KiB probe-compress MUST skip full compression even though overall chunk is compressible!
    let mut probe_incompressible = vec![b'Z'; 64 * 1024];
    let rand_head = deterministic_random_bytes(204, 4 * 1024);
    let rand_mid = deterministic_random_bytes(205, 4 * 1024);
    probe_incompressible[..4 * 1024].copy_from_slice(&rand_head);
    probe_incompressible[32 * 1024..36 * 1024].copy_from_slice(&rand_mid);

    let encoded = encode_pack(
        &keys,
        pack_id,
        &[
            (keys.chunk_id(&big_random), &big_random),
            (keys.chunk_id(&small_random), &small_random),
            (keys.chunk_id(&big_zero_pattern), &big_zero_pattern),
            (keys.chunk_id(&probe_incompressible), &probe_incompressible),
        ],
    )
    .unwrap();

    assert_eq!(encoded.entries[0].compression, COMPRESSION_NONE);
    assert_eq!(encoded.entries[1].compression, COMPRESSION_NONE);
    assert_eq!(encoded.entries[2].compression, COMPRESSION_ZSTD);
    assert!(encoded.entries[2].pack_enc_len < 1024);
    assert_eq!(
        encoded.entries[3].compression, COMPRESSION_NONE,
        "8 KiB probe (first 4 KiB + middle 4 KiB) must skip full compression"
    );

    // Verify canonical BackendProfile pack targets per DESIGN.md §7
    assert_eq!(BackendProfile::S3.pack_target_bytes, 16 * 1024 * 1024);
    assert_eq!(BackendProfile::GDRIVE.pack_target_bytes, 24 * 1024 * 1024);
    assert_eq!(
        BackendProfile::LOCAL_OR_MEMORY.pack_target_bytes,
        8 * 1024 * 1024
    );
}

#[tokio::test]
async fn bpack_rejects_tamper_aad_mismatch_and_wrong_key() {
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

    // Tamper hook on FaultInjectingRemoteStore::get_range
    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
    let remote_path = pack_remote_path(1, pack_id);
    fault_remote
        .put(&remote_path, encoded.bytes.clone())
        .await
        .unwrap();
    fault_remote.set_range_get_tamper(Some(Arc::new(|_path, _range, buf| {
        if let Some(b) = buf.last_mut() {
            *b ^= 0x80;
        }
    })));
    let tampered = fault_remote
        .get_range(
            &remote_path,
            entry.pack_offset..entry.pack_offset + u64::from(entry.pack_enc_len),
        )
        .await
        .unwrap();
    assert!(matches!(
        decode_chunk_record(&keys, pack_id, cid, entry.pack_offset, &tampered),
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
async fn packer_transient_write_and_delete_within_10s_does_zero_remote_puts() {
    let (_tmp, clock, _keys, vfs) = setup_volume(10_000 * SEC_NS);
    let data = deterministic_random_bytes(404, 200 * 1024);
    write_and_seal_file(&vfs, b"temp.o", &data);

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
    let packer = Packer::new(vfs.clone(), fault_remote.clone(), stable_packer_config());

    // At t + 5s (< 10s quiet window): 0 PUTs
    clock.advance_ns(5 * SEC_NS);
    let s1 = packer.tick().await.unwrap();
    assert_eq!(s1.packs_uploaded, 0);
    assert_eq!(fault_remote.counts().put, 0);

    // Unlink transient file before 10s quiet window elapses
    clock.advance_ns(SEC_NS);
    vfs.unlink(ROOT_INODE, b"temp.o").unwrap();
    assert!(vfs.meta_store().list_dirty_chunks().unwrap().is_empty());

    // Even after 120s, 0 remote PUTs ever happen
    clock.advance_ns(120 * SEC_NS);
    let s2 = packer.tick().await.unwrap();
    assert_eq!(s2.packs_uploaded, 0);
    assert_eq!(fault_remote.counts().put, 0);
}

#[tokio::test]
async fn packer_coalescing_triggers_10s_60s_pack_target_and_backpressure() {
    // 1. 60s max dirty age trigger (below pack_target)
    {
        let (_tmp, clock, _keys, vfs) = setup_volume(1_000 * SEC_NS);
        write_and_seal_file(
            &vfs,
            b"small.bin",
            &deterministic_random_bytes(501, 200 * 1024),
        );

        let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
        let packer = Packer::new(vfs.clone(), fault_remote.clone(), stable_packer_config());

        clock.advance_ns(15 * SEC_NS); // quiet (>10s), but < pack_target (8 MiB) and < 60s
        assert_eq!(packer.tick().await.unwrap().packs_uploaded, 0);

        clock.advance_ns(45 * SEC_NS); // now at 60s -> triggers pack!
        assert_eq!(packer.tick().await.unwrap().packs_uploaded, 1);
        assert_eq!(fault_remote.counts().put, 1);
    }

    // 2. Quiet chunks reaching pack_target_bytes after 10s quiet window
    {
        let (_tmp, clock, _keys, vfs) = setup_volume(2_000 * SEC_NS);
        write_and_seal_file(
            &vfs,
            b"target.bin",
            &deterministic_random_bytes(502, 300 * 1024),
        );

        let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem).with_profile(
            BackendProfile {
                pack_target_bytes: 256 * 1024,
                ..BackendProfile::LOCAL_OR_MEMORY
            },
        ));
        let packer = Packer::new(vfs.clone(), fault_remote.clone(), stable_packer_config());

        clock.advance_ns(5 * SEC_NS); // < 10s quiet window -> 0 PUTs
        assert_eq!(packer.tick().await.unwrap().packs_uploaded, 0);

        clock.advance_ns(5 * SEC_NS); // == 10s quiet window & >= 256 KiB target -> uploads!
        assert_eq!(packer.tick().await.unwrap().packs_uploaded, 1);
        assert_eq!(fault_remote.counts().put, 1);
    }

    // 3. Backpressure bypass: dirty_bytes >= 50% of cache_max_bytes (bypasses 10s quiet window)
    {
        let (_tmp, _clock, _keys, vfs) = setup_volume(3_000 * SEC_NS);
        write_and_seal_file(
            &vfs,
            b"bp.bin",
            &deterministic_random_bytes(503, 250 * 1024),
        );

        let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
        let packer = Packer::new(
            vfs.clone(),
            fault_remote.clone(),
            PackerConfig {
                cache_max_bytes: 400 * 1024, // 250 KiB >= 50% (200 KiB)
                host_free_bytes_override: Some(Arc::new(|| PLENTY_HOST_FREE_BYTES)),
                ..PackerConfig::default()
            },
        );

        // Immediately at t = 0 (without advancing 10s): backpressure bypasses quiet window!
        assert_eq!(packer.tick().await.unwrap().packs_uploaded, 1);
        assert_eq!(fault_remote.counts().put, 1);
    }

    // 4. Backpressure bypass: host free space < 2 * host_free_floor_bytes
    {
        let (_tmp, _clock, _keys, vfs) = setup_volume(4_000 * SEC_NS);
        write_and_seal_file(
            &vfs,
            b"lowdisk.bin",
            &deterministic_random_bytes(504, 150 * 1024),
        );

        let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
        let packer = Packer::new(
            vfs.clone(),
            fault_remote.clone(),
            PackerConfig {
                host_free_floor_bytes: 1_000_000,
                host_free_bytes_override: Some(Arc::new(|| 1_500_000)), // < 2 * 1_000_000
                ..PackerConfig::default()
            },
        );

        assert_eq!(packer.tick().await.unwrap().packs_uploaded, 1);
        assert_eq!(fault_remote.counts().put, 1);
    }
}

#[tokio::test]
async fn packer_dead_dirty_reclaim_and_post_upload_reconciliation() {
    let (tmp, clock, keys, vfs) = setup_volume(5_000 * SEC_NS);
    let data1 = deterministic_random_bytes(601, 180 * 1024);
    let data2 = deterministic_random_bytes(602, 220 * 1024);
    write_and_seal_file(&vfs, b"f1.bin", &data1);
    write_and_seal_file(&vfs, b"f2.bin", &data2);

    // Snapshot all dirty chunks before unlinking `f1.bin` (simulating an upload already in flight)
    let dirty_before = vfs.meta_store().list_dirty_chunks().unwrap();
    assert!(dirty_before.len() >= 2);
    let mut loaded = Vec::new();
    for (cid, _) in &dirty_before {
        let bytes = vfs.local_cache().read_chunk_all(cid).unwrap().unwrap();
        loaded.push((*cid, bytes));
    }
    let slices: Vec<_> = loaded.iter().map(|(c, b)| (*c, b.as_slice())).collect();
    let pack_id = PackId::new_v7();
    let encoded = encode_pack(&keys, pack_id, &slices).unwrap();

    // Concurrently unlink `f1.bin` while the Pack is in flight!
    vfs.unlink(ROOT_INODE, b"f1.bin").unwrap();
    let dirty_after_unlink = vfs.meta_store().list_dirty_chunks().unwrap();
    let live_expected_bytes: u64 = dirty_after_unlink.iter().map(|(_, len)| *len).sum();
    let live_expected_chunks = dirty_after_unlink.len() as u64;
    assert_eq!(live_expected_bytes, data2.len() as u64);

    // Commit the in-flight Pack: dead bytes from `f1.bin` must be reconciled atomically!
    let outcome = vfs
        .meta_store()
        .commit_pack(CommitPackRequest {
            pack_id,
            created_epoch: 1,
            total_bytes: encoded.bytes.len() as u64,
            payload_raw_bytes: encoded.payload_raw_bytes,
            created_at_ns: clock.now_ns(),
            entries: encoded.entries,
        })
        .unwrap();
    assert_eq!(outcome.live_chunks, live_expected_chunks);
    assert_eq!(outcome.live_raw_bytes, live_expected_bytes);

    // Verify `packs` row reflects reconciled live counts
    {
        let conn = open_meta_db(&tmp.path().join("meta.db")).unwrap();
        let (payload_raw, live_raw, live_chunks): (i64, i64, i64) = conn
            .query_row(
                "SELECT payload_raw_bytes, live_raw_bytes, live_chunks FROM packs WHERE pack_id = ?1",
                [pack_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(payload_raw as u64, (data1.len() + data2.len()) as u64);
        assert_eq!(live_raw as u64, data2.len() as u64);
        assert_eq!(live_chunks as u64, live_expected_chunks);
    }

    // Now unlink `f2.bin` (which references packed chunks): `packs.live_*` must drop to 0!
    vfs.unlink(ROOT_INODE, b"f2.bin").unwrap();
    {
        let conn = open_meta_db(&tmp.path().join("meta.db")).unwrap();
        let (live_raw, live_chunks): (i64, i64) = conn
            .query_row(
                "SELECT live_raw_bytes, live_chunks FROM packs WHERE pack_id = ?1",
                [pack_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(live_raw, 0);
        assert_eq!(live_chunks, 0);

        let remaining_chunks: i64 = conn
            .query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining_chunks, 0);
    }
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

#[tokio::test]
async fn truncate_shrinking_dirty_chunked_file_reclaims_truncated_chunks_immediately() {
    let (_tmp, _clock, _keys, vfs) = setup_volume(12_000 * SEC_NS);
    // Write a 2 MiB random file (multiple FastCDC chunks) and seal it
    let big = deterministic_random_bytes(921, 2 * 1024 * 1024);
    let inode = write_and_seal_file(&vfs, b"shrink.bin", &big);
    let dirty_before = vfs.meta_store().list_dirty_chunks().unwrap();
    let bytes_before: u64 = dirty_before.iter().map(|(_, len)| *len).sum();
    assert!(dirty_before.len() >= 2);
    assert_eq!(bytes_before, big.len() as u64);

    // Shrink via `setattr(size = 64 KiB)` (still > 4 KiB chunked!) and seal
    vfs.setattr(
        inode,
        SetAttr {
            size: Some(64 * 1024),
            ..SetAttr::default()
        },
    )
    .unwrap();
    vfs.seal_all_now().unwrap();

    let dirty_after = vfs.meta_store().list_dirty_chunks().unwrap();
    let bytes_after: u64 = dirty_after.iter().map(|(_, len)| *len).sum();
    assert_eq!(
        bytes_after,
        64 * 1024,
        "truncated-away Dirty Chunks must be reclaimed immediately"
    );
}

#[tokio::test]
async fn packer_flush_seals_active_unsealed_working_file_directly() {
    let (_tmp, _clock, _keys, vfs) = setup_volume(13_000 * SEC_NS);
    let data = deterministic_random_bytes(931, 160 * 1024);
    let (_attr, open) = vfs
        .create(
            ROOT_INODE,
            b"unsealed.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    vfs.write(open.fh, 0, &data).unwrap();
    vfs.release(open.fh).unwrap();
    // Do NOT call `seal_all_now()` — let `Packer::flush()` seal & upload directly!

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let packer = Packer::new(vfs.clone(), mem, stable_packer_config());
    let summary = packer.flush().await.unwrap();
    assert_eq!(summary.sealed_inodes, 1);
    assert_eq!(summary.packs_uploaded, 1);
    assert!(vfs.meta_store().list_dirty_chunks().unwrap().is_empty());
}

#[tokio::test]
async fn packer_tick_promotes_pure_sparse_pending_inode_with_zero_dirty_chunks() {
    let (tmp, _clock, _keys, vfs) = setup_volume(14_000 * SEC_NS);
    let (attr, open) = vfs
        .create(
            ROOT_INODE,
            b"sparse.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    vfs.release(open.fh).unwrap();

    // Extend to 1 MiB sparse hole only (> 4 KiB, 0 Dirty Chunks) and seal
    vfs.setattr(
        attr.inode,
        SetAttr {
            size: Some(1024 * 1024),
            ..SetAttr::default()
        },
    )
    .unwrap();
    vfs.seal_all_now().unwrap();
    assert!(vfs.meta_store().list_dirty_chunks().unwrap().is_empty());

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(FaultInjectingRemoteStore::new(mem));
    let packer = Packer::new(vfs.clone(), fault_remote.clone(), stable_packer_config());

    let summary = packer.tick().await.unwrap();
    assert_eq!(summary.packs_uploaded, 0);
    assert_eq!(summary.promoted_inodes, 1);
    assert_eq!(fault_remote.counts().put, 0);

    let conn = open_meta_db(&tmp.path().join("meta.db")).unwrap();
    let (has_pending, committed_size): (i64, i64) = conn
        .query_row(
            "SELECT has_pending, committed_size FROM inodes WHERE inode = ?1",
            [attr.inode.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(has_pending, 0);
    assert_eq!(committed_size, 1024 * 1024);
}

#[tokio::test]
async fn packer_quiet_target_multi_chunk_uploads_full_pack_and_leaves_tail_dirty() {
    let (_tmp, clock, _keys, vfs) = setup_volume(15_000 * SEC_NS);
    // Write three separate 200 KiB files (each < 500 KiB pack_target, total 600 KiB > 500 KiB)
    write_and_seal_file(
        &vfs,
        b"c1.bin",
        &deterministic_random_bytes(951, 200 * 1024),
    );
    write_and_seal_file(
        &vfs,
        b"c2.bin",
        &deterministic_random_bytes(952, 200 * 1024),
    );
    write_and_seal_file(
        &vfs,
        b"c3.bin",
        &deterministic_random_bytes(953, 200 * 1024),
    );
    assert_eq!(vfs.meta_store().list_dirty_chunks().unwrap().len(), 3);

    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let fault_remote = Arc::new(
        FaultInjectingRemoteStore::new(mem).with_profile(BackendProfile {
            pack_target_bytes: 500 * 1024,
            ..BackendProfile::LOCAL_OR_MEMORY
        }),
    );
    let packer = Packer::new(vfs.clone(), fault_remote.clone(), stable_packer_config());

    // Advance exactly to 10s quiet window (< 60s max age):
    // First batch (400 KiB, 2 chunks) MUST upload even though 400 KiB < 500 KiB, and the
    // final 200 KiB tail MUST remain dirty for future coalescing!
    clock.advance_ns(10 * SEC_NS);
    let summary = packer.tick().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);
    assert_eq!(summary.chunks_packed, 2);
    assert_eq!(fault_remote.counts().put, 1);

    let remaining = vfs.meta_store().list_dirty_chunks().unwrap();
    assert_eq!(
        remaining.len(),
        1,
        "200 KiB tail chunk must stay dirty for coalescing"
    );
    assert_eq!(remaining[0].1, 200 * 1024);
}

#[tokio::test]
async fn packer_same_pack_two_pending_generations_cleans_up_superseded_chunk() {
    let (_tmp, _clock, _keys, vfs) = setup_volume(16_000 * SEC_NS);
    // Generation 1: 150 KiB random file (1 chunk C1)
    let g1_data = deterministic_random_bytes(961, 150 * 1024);
    let inode = write_and_seal_file(&vfs, b"evolve.bin", &g1_data);
    let g1_chunks = vfs.meta_store().list_dirty_chunks().unwrap();
    assert_eq!(g1_chunks.len(), 1);
    let c1_id = g1_chunks[0].0;
    let c1_path = vfs.local_cache().chunk_path(&c1_id);
    assert!(c1_path.exists());

    // Generation 2: overwrite + extend to 160 KiB (`size_2 >= size_1`, so G1 is preserved
    // alongside G2 in `pending_file_extents` and BOTH C1 and C2 are dirty in `meta.db`!).
    let g2_data = deterministic_random_bytes(962, 160 * 1024);
    let open = vfs
        .open(inode, OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0))
        .unwrap();
    vfs.write(open.fh, 0, &g2_data).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();
    assert_eq!(vfs.meta_store().list_dirty_chunks().unwrap().len(), 2);

    // Pack BOTH C1 and C2 in a single `.bpack` via `Packer::flush()`:
    // Promotion to G2 deletes C1 from `chunks`, and C1 must ALSO be removed from `local_chunks`
    // and unlinked from disk so nothing stays stuck as `state = 1`!
    let mem = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let packer = Packer::new(vfs.clone(), mem, stable_packer_config());
    let summary = packer.flush().await.unwrap();
    assert_eq!(summary.packs_uploaded, 1);

    assert!(vfs.meta_store().list_dirty_chunks().unwrap().is_empty());
    assert!(
        vfs.local_cache().list_dirty_chunks().unwrap().is_empty(),
        "superseded chunk C1 must not remain stuck in local_chunks with state = 1"
    );
    assert!(
        !c1_path.exists(),
        "superseded chunk C1 file must be unlinked from LocalCache"
    );
}

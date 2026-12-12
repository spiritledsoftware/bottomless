use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_local_db, init_meta_db, open_local_db, open_meta_db};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::vfs::{
    CasePolicy, INLINE_MAX_BYTES, OpenFlags, PrincipalId, ROOT_INODE, SetAttr, Vfs,
};
use tempfile::tempdir;
use uuid::Uuid;

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn setup_volume() -> (
    tempfile::TempDir,
    Arc<ManualClock>,
    VolumeKeys,
    Arc<LocalVfs>,
) {
    let dir = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(10_000_000_000));
    let volume_id = VolumeId::new_v4();
    let master_key = MasterKey::from_bytes([0x42u8; 32]);
    let keys = VolumeKeys::derive(&master_key, &volume_id);

    for sub in ["chunks", "tmp", "work", "wal_stage"] {
        fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    let meta_conn = init_meta_db(
        &dir.path().join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    drop(meta_conn);
    let local_conn =
        init_local_db(&dir.path().join("local.db"), Uuid::new_v4(), clock.now_ns()).unwrap();
    drop(local_conn);

    let vfs = Arc::new(LocalVfs::open_with_keys(dir.path(), keys.clone(), clock.clone()).unwrap());
    (dir, clock, keys, vfs)
}

fn read_all(vfs: &LocalVfs, fh: bottomless_core::vfs::FileHandle, total_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(total_len);
    let mut off = 0u64;
    while (off as usize) < total_len {
        let chunk = vfs.read(fh, off, 256 * 1024).unwrap();
        if chunk.is_empty() {
            break;
        }
        off += chunk.len() as u64;
        out.extend_from_slice(&chunk);
    }
    out
}

#[test]
fn large_multichunk_write_debounce_seal_0400_cache_and_read() {
    let (dir, clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let data = deterministic_bytes(0x1001, 3 * 1024 * 1024 + 12345);

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"large.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();

    // Write in 256 KiB slices
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + 256 * 1024).min(data.len());
        let n = vfs.write(open_res.fh, off as u64, &data[off..end]).unwrap();
        assert_eq!(n as usize, end - off);
        off = end;
    }

    // Working file must exist while open; reads must serve staged data
    let work_file = dir
        .path()
        .join("work")
        .join(format!("{}.dat", attr.inode.0));
    assert!(work_file.exists());
    assert_eq!(vfs.getattr(attr.inode).unwrap().size, data.len() as u64);
    assert_eq!(read_all(&vfs, open_res.fh, data.len()), data);

    // Even if clock advances while writable handle is still open, sealing is suppressed!
    clock.advance_ns(DEFAULT_SEAL_DEBOUNCE_NS * 2);
    assert_eq!(vfs.seal_due_inodes().unwrap(), 0);
    assert!(work_file.exists());

    // Release closes the last writable handle and schedules debounce
    vfs.release(open_res.fh).unwrap();
    // Before debounce elapses, not yet sealed
    clock.advance_ns(DEFAULT_SEAL_DEBOUNCE_NS - 1);
    assert_eq!(vfs.seal_due_inodes().unwrap(), 0);
    assert!(work_file.exists());

    // Once debounce elapses, seal commits Dirty Chunks into 256-bucket 0400 Local Cache and unlinks work file
    clock.advance_ns(1);
    assert_eq!(vfs.seal_due_inodes().unwrap(), 1);
    assert!(!work_file.exists());

    // Verify 0400 permissions on every chunk file in 256-bucket layout and local_chunks rows
    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let chunk_count: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM chunks WHERE pack_id IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(chunk_count >= 3, "expected >= 3 chunks, got {chunk_count}");

    let mut stmt = meta_conn
        .prepare("SELECT chunk_id FROM chunks WHERE pack_id IS NULL")
        .unwrap();
    let chunk_ids: Vec<Vec<u8>> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    for raw_id in &chunk_ids {
        let hex_id = hex::encode(raw_id);
        let path = dir.path().join("chunks").join(&hex_id[..2]).join(&hex_id);
        assert!(path.exists(), "missing chunk file {}", path.display());
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o400, "chunk file must be immutable 0400");
    }

    let local_conn = open_local_db(&dir.path().join("local.db")).unwrap();
    let local_chunk_count: i64 = local_conn
        .query_row(
            "SELECT COUNT(*) FROM local_chunks WHERE state = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(local_chunk_count, chunk_count);
    let active_work_count: i64 = local_conn
        .query_row("SELECT COUNT(*) FROM active_write_files", [], |r| r.get(0))
        .unwrap();
    assert_eq!(active_work_count, 0);

    // Reopen and read back through 64-shard read-only Chunk FD cache
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&vfs, ro.fh, data.len()), data);
    vfs.release(ro.fh).unwrap();
}

#[test]
fn cross_file_deduplication_in_local_cache_and_refcount_cleanup() {
    let (dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let data = deterministic_bytes(0x2002, 2 * 1024 * 1024);

    for name in [b"copy1.bin".as_slice(), b"copy2.bin".as_slice()] {
        let (_attr, open_res) = vfs
            .create(ROOT_INODE, name, 0o644, OpenFlags::WRITE, owner)
            .unwrap();
        vfs.write(open_res.fh, 0, &data).unwrap();
        vfs.release(open_res.fh).unwrap();
    }
    vfs.seal_all_now().unwrap();

    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let min_refcount: i64 = meta_conn
        .query_row("SELECT MIN(refcount) FROM chunks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        min_refcount, 2,
        "identical chunks must be deduplicated with refcount=2"
    );

    // Unlink first copy -> chunks remain with refcount=1 and stay on disk
    vfs.unlink(ROOT_INODE, b"copy1.bin").unwrap();
    let min_refcount_after: i64 = meta_conn
        .query_row("SELECT MIN(refcount) FROM chunks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(min_refcount_after, 1);

    // Second copy is still readable
    let attr2 = vfs.lookup(ROOT_INODE, b"copy2.bin").unwrap();
    let ro = vfs.open(attr2.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&vfs, ro.fh, data.len()), data);
    vfs.release(ro.fh).unwrap();

    // Unlink second copy -> dirty chunks drop to refcount=0 and are removed from meta.db, local.db, and disk
    vfs.unlink(ROOT_INODE, b"copy2.bin").unwrap();
    let remaining_chunks: i64 = meta_conn
        .query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining_chunks, 0);
}

#[test]
fn inline_to_chunk_grow_and_shrink_transitions_and_o_trunc_staging() {
    let (dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Start inline (100 bytes)
    let (attr, fh1) = vfs
        .create(
            ROOT_INODE,
            b"morph.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let small_prefix = vec![0x11u8; 100];
    vfs.write(fh1.fh, 0, &small_prefix).unwrap();
    assert_eq!(vfs.read(fh1.fh, 0, 200).unwrap(), small_prefix);

    // Grow beyond 4096 B -> transitions to chunked staging
    let tail = deterministic_bytes(0x3003, 1024 * 1024);
    vfs.write(fh1.fh, 100, &tail).unwrap();
    vfs.release(fh1.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let mut expected = small_prefix.clone();
    expected.extend_from_slice(&tail);
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&vfs, ro.fh, expected.len()), expected);
    vfs.release(ro.fh).unwrap();

    // O_TRUNC on chunked file stages in work/<inode>.dat WITHOUT dropping committed/pending extents before seal
    let trunc_open = vfs
        .open(
            attr.inode,
            OpenFlags::READ
                .union(OpenFlags::WRITE)
                .union(OpenFlags::TRUNCATE),
        )
        .unwrap();
    assert_eq!(vfs.getattr(attr.inode).unwrap().size, 0);
    assert!(vfs.read(trunc_open.fh, 0, 64).unwrap().is_empty());

    // Verify meta.db still has its existing extents until seal confirms final size <= 4096!
    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let pending_extents_before_seal: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM pending_file_extents WHERE inode = ?1",
            [attr.inode.0 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert!(pending_extents_before_seal > 0);

    // Write 512 bytes (<= 4096 B) and seal -> shrinks back to Inline Payload and drops old dirty chunks
    let shrunk = vec![0x77u8; 512];
    vfs.write(trunc_open.fh, 0, &shrunk).unwrap();
    vfs.release(trunc_open.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let ro2 = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(vfs.read(ro2.fh, 0, 1024).unwrap(), shrunk);
    vfs.release(ro2.fh).unwrap();

    let pending_after_shrink: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM pending_file_extents WHERE inode = ?1",
            [attr.inode.0 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_after_shrink, 0);
    let inline_len: usize = meta_conn
        .query_row(
            "SELECT length(data) FROM inline_payloads WHERE inode = ?1",
            [attr.inode.0 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(inline_len, 512);
}

#[test]
fn linker_offset_0_header_patch_resynchronizes_and_pure_append_preserves_prefix() {
    let (dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    let mut data = deterministic_bytes(0x4004, 4 * 1024 * 1024);
    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"binary.out",
            0o755,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, &data).unwrap();
    vfs.release(open_res.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let query_chunk_ids = |inode_id: i64| -> Vec<Vec<u8>> {
        let mut stmt = meta_conn
            .prepare(
                "SELECT p.chunk_id FROM pending_file_extents p
                 JOIN inodes i ON i.inode = p.inode AND i.pending_generation = p.pending_generation
                 WHERE p.inode = ?1
                 ORDER BY p.logical_offset ASC",
            )
            .unwrap();
        stmt.query_map([inode_id], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    let orig_chunks = query_chunk_ids(attr.inode.0 as i64);
    assert!(orig_chunks.len() >= 4);

    // 1. Linker-style offset-0 4 KiB header patch
    let rw = vfs
        .open(attr.inode, OpenFlags::READ.union(OpenFlags::WRITE))
        .unwrap();
    let header_patch = vec![0xDEu8; INLINE_MAX_BYTES];
    vfs.write(rw.fh, 0, &header_patch).unwrap();
    data[..INLINE_MAX_BYTES].copy_from_slice(&header_patch);
    vfs.release(rw.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let patched_chunks = query_chunk_ids(attr.inode.0 as i64);
    assert_ne!(patched_chunks[0], orig_chunks[0], "first chunk must change");
    // Tail chunks must resynchronize and reuse the exact same ChunkIds!
    assert_eq!(
        patched_chunks[patched_chunks.len() - 2..],
        orig_chunks[orig_chunks.len() - 2..],
        "tail chunks must resynchronize with original boundaries"
    );

    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&vfs, ro.fh, data.len()), data);
    vfs.release(ro.fh).unwrap();

    // 2. Pure append: prefix chunks before tail remain identical
    let append_bytes = deterministic_bytes(0x5005, 300 * 1024);
    let rw2 = vfs
        .open(attr.inode, OpenFlags::WRITE.union(OpenFlags::APPEND))
        .unwrap();
    vfs.write(rw2.fh, 0, &append_bytes).unwrap();
    data.extend_from_slice(&append_bytes);
    vfs.release(rw2.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let appended_chunks = query_chunk_ids(attr.inode.0 as i64);
    assert_eq!(
        appended_chunks[..patched_chunks.len() - 1],
        patched_chunks[..patched_chunks.len() - 1],
        "pure append must leave all prefix chunks before tail untouched"
    );

    let ro2 = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&vfs, ro2.fh, data.len()), data);
    vfs.release(ro2.fh).unwrap();
}

#[test]
fn multi_gib_sparse_file_emits_hole_extents_and_reads_zeros() {
    let (dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let two_gib: u64 = 2 * 1024 * 1024 * 1024;

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"sparse.img",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();

    vfs.write(open_res.fh, 0, b"HEAD").unwrap();
    vfs.write(open_res.fh, two_gib, b"TAIL").unwrap();
    // Extend another 1 GiB via ftruncate/setattr
    vfs.setattr(
        attr.inode,
        SetAttr {
            size: Some(two_gib + 1024 * 1024 * 1024),
            ..Default::default()
        },
    )
    .unwrap();
    vfs.release(open_res.fh).unwrap();

    // Sealing a 3 GiB sparse file must complete quickly without hashing zero pages
    vfs.seal_all_now().unwrap();

    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let hole_count: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM pending_file_extents WHERE inode = ?1 AND chunk_id IS NULL",
            [attr.inode.0 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        hole_count >= 2,
        "expected >= 2 hole extents, got {hole_count}"
    );

    let data_chunk_count: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM pending_file_extents WHERE inode = ?1 AND chunk_id IS NOT NULL",
            [attr.inode.0 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(data_chunk_count, 2);

    // Read head, middle of hole, tail, and past-tail hole
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(vfs.read(ro.fh, 0, 16).unwrap(), {
        let mut v = b"HEAD".to_vec();
        v.resize(16, 0);
        v
    });
    assert_eq!(
        vfs.read(ro.fh, 1024 * 1024 * 1024, 4096).unwrap(),
        vec![0u8; 4096]
    );
    assert_eq!(vfs.read(ro.fh, two_gib, 8).unwrap(), {
        let mut v = b"TAIL".to_vec();
        v.resize(8, 0);
        v
    });
    vfs.release(ro.fh).unwrap();
}

#[test]
fn open_unlinked_large_file_is_never_sealed() {
    let (dir, clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let data = deterministic_bytes(0x6006, 1024 * 1024);

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"temp.o",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, &data).unwrap();
    vfs.unlink(ROOT_INODE, b"temp.o").unwrap();

    // Still readable while open
    assert_eq!(read_all(&vfs, open_res.fh, data.len()), data);

    // Even forced seal_all_now must NOT seal nlink == 0 files!
    clock.advance_ns(DEFAULT_SEAL_DEBOUNCE_NS * 10);
    assert_eq!(vfs.seal_all_now().unwrap(), 0);

    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let chunk_count: i64 = meta_conn
        .query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(chunk_count, 0);

    // Final release unlinks work/<inode>.dat and sweeps the inode
    let work_file = dir
        .path()
        .join("work")
        .join(format!("{}.dat", attr.inode.0));
    assert!(work_file.exists());
    vfs.release(open_res.fh).unwrap();
    assert!(!work_file.exists());
    assert!(vfs.getattr(attr.inode).is_err());
}

#[test]
fn fsync_preserves_committed_metadata_and_mount_recovers_surviving_work_files() {
    let (dir, clock, keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let data = deterministic_bytes(0x7007, 1_500_000);

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"crash.dat",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, &data).unwrap();
    vfs.fsync(open_res.fh, true).unwrap();

    // fsync updates inodes.size without mutating committed_size!
    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let (size, committed_size): (i64, i64) = meta_conn
        .query_row(
            "SELECT size, committed_size FROM inodes WHERE inode = ?1",
            [attr.inode.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(size as usize, data.len());
    assert_eq!(committed_size, 0, "fsync must not mutate committed_size");
    drop(meta_conn);

    // Also plant a stray tmp file to verify mount-time tmp/ sweep
    let stray_tmp = dir.path().join("tmp").join("abandoned.tmp");
    fs::write(&stray_tmp, b"junk").unwrap();

    // Simulate crash: drop LocalVfs WITHOUT sealing or releasing handle
    drop(vfs);

    let work_file = dir
        .path()
        .join("work")
        .join(format!("{}.dat", attr.inode.0));
    assert!(
        work_file.exists(),
        "work file must still exist prior to recovery"
    );

    // Remount -> crash recovery sweeps tmp/ and seals surviving live work/<inode>.dat
    let recovered = LocalVfs::open_with_keys(dir.path(), keys, clock).unwrap();
    assert!(!stray_tmp.exists(), "tmp/ must be swept on mount");
    assert!(
        !work_file.exists(),
        "work file must be sealed and unlinked on recovery"
    );

    let ro = recovered.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&recovered, ro.fh, data.len()), data);
    recovered.release(ro.fh).unwrap();
}

#[test]
fn hot_cache_inlines_up_to_two_extents_and_fd_cache_respects_bounds() {
    let (_dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    // FD cache capacity must be within [64, 4096]
    let cap = vfs.local_cache().fd_cache().capacity();
    assert!((64..=4096).contains(&cap), "unexpected FD cache cap {cap}");

    // 1-chunk file (64 KiB > 4096 B, <= 128 KiB min) must populate CachedInode::inline_extents
    let data_1 = deterministic_bytes(0x8008, 64 * 1024);
    let (attr1, fh1) = vfs
        .create(ROOT_INODE, b"one_chunk.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(fh1.fh, 0, &data_1).unwrap();
    vfs.release(fh1.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let cached1 = vfs.hot_cache().get_inode(attr1.inode).unwrap();
    assert!(cached1.is_chunked());
    let inline1 = cached1
        .inline_extents
        .as_ref()
        .expect("1-chunk file must be inlined in HotCache");
    assert_eq!(inline1.len(), 1);

    // Multi-chunk (>2 chunks) file sets inline_extents = None
    let data_many = deterministic_bytes(0x9009, 3 * 1024 * 1024);
    let (attr_many, fh_many) = vfs
        .create(
            ROOT_INODE,
            b"many_chunks.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_many.fh, 0, &data_many).unwrap();
    vfs.release(fh_many.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let cached_many = vfs.hot_cache().get_inode(attr_many.inode).unwrap();
    assert!(cached_many.is_chunked());
    assert!(
        cached_many.inline_extents.is_none(),
        ">2 chunk file must not inline extents"
    );
}

#[test]
fn mid_chunk_truncate_preserves_surviving_tail_bytes() {
    let (_dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let data = deterministic_bytes(0xA001, 1024 * 1024);

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"trunc_mid.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, &data).unwrap();
    vfs.release(open_res.fh).unwrap();
    vfs.seal_all_now().unwrap();

    // Truncate mid-chunk down to 300 KiB and re-seal.
    let new_len = 300 * 1024usize;
    vfs.setattr(
        attr.inode,
        SetAttr {
            size: Some(new_len as u64),
            ..Default::default()
        },
    )
    .unwrap();
    vfs.seal_all_now().unwrap();

    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    let read_back = read_all(&vfs, ro.fh, new_len);
    assert_eq!(read_back.len(), new_len);
    assert_eq!(read_back, data[..new_len]);
    vfs.release(ro.fh).unwrap();
}

#[test]
fn crash_recovery_preserves_subblock_patch_and_o_trunc_sparse_extend() {
    let (dir, clock, keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    // (a) Sub-block mid-file patch + crash
    let mut data_a = deterministic_bytes(0xA002, 1024 * 1024);
    let (attr_a, fh_a) = vfs
        .create(ROOT_INODE, b"patch.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(fh_a.fh, 0, &data_a).unwrap();
    vfs.release(fh_a.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let rw_a = vfs.open(attr_a.inode, OpenFlags::WRITE).unwrap();
    let patch = b"SUBBLOCK-17-BYTES";
    vfs.write(rw_a.fh, 1234, patch).unwrap();
    vfs.fsync(rw_a.fh, true).unwrap();
    data_a[1234..1234 + patch.len()].copy_from_slice(patch);

    // (b) O_TRUNC + sparse extend + crash on a previously non-zero 1 MiB file
    let data_b = vec![0xEEu8; 1024 * 1024];
    let (attr_b, fh_b) = vfs
        .create(
            ROOT_INODE,
            b"otrunc_sparse.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_b.fh, 0, &data_b).unwrap();
    vfs.release(fh_b.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let _rw_b = vfs
        .open(attr_b.inode, OpenFlags::WRITE.union(OpenFlags::TRUNCATE))
        .unwrap();
    vfs.setattr(
        attr_b.inode,
        SetAttr {
            size: Some(1024 * 1024),
            ..Default::default()
        },
    )
    .unwrap();

    // Crash without sealing either file
    drop(vfs);

    let recovered = LocalVfs::open_with_keys(dir.path(), keys, clock).unwrap();

    // (a) Sub-block patch must recover byte-for-byte without zeroing neighboring bytes in the block
    let ro_a = recovered.open(attr_a.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&recovered, ro_a.fh, data_a.len()), data_a);
    recovered.release(ro_a.fh).unwrap();

    // (b) O_TRUNC + sparse extend must recover as all zeros (never resurrecting old 0xEE extents)
    let ro_b = recovered.open(attr_b.inode, OpenFlags::READ).unwrap();
    assert_eq!(
        read_all(&recovered, ro_b.fh, 1024 * 1024),
        vec![0u8; 1024 * 1024]
    );
    recovered.release(ro_b.fh).unwrap();
}

#[test]
fn resealing_preserves_prior_pending_generations_in_meta_db() {
    let (dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (attr, fh1) = vfs
        .create(ROOT_INODE, b"multi_gen.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    let gen1 = deterministic_bytes(0xA003, 700 * 1024);
    vfs.write(fh1.fh, 0, &gen1).unwrap();
    vfs.release(fh1.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let fh2 = vfs
        .open(attr.inode, OpenFlags::WRITE.union(OpenFlags::APPEND))
        .unwrap();
    let extra = deterministic_bytes(0xA004, 300 * 1024);
    vfs.write(fh2.fh, 0, &extra).unwrap();
    vfs.release(fh2.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let meta_conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let distinct_gens: i64 = meta_conn
        .query_row(
            "SELECT COUNT(DISTINCT pending_generation) FROM pending_file_extents WHERE inode = ?1",
            [attr.inode.0 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        distinct_gens, 2,
        "sealing twice must preserve both pending_generation 1 and 2 for Packer promotion"
    );

    let mut expected = gen1;
    expected.extend_from_slice(&extra);
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&vfs, ro.fh, expected.len()), expected);
    vfs.release(ro.fh).unwrap();
}

#[test]
fn over_4gib_sparse_file_splices_holes_without_u32_overflow() {
    let (_dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let five_gib: u64 = 5 * 1024 * 1024 * 1024;

    let (attr, fh1) = vfs
        .create(ROOT_INODE, b"sparse5g.img", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.setattr(
        attr.inode,
        SetAttr {
            size: Some(five_gib),
            ..Default::default()
        },
    )
    .unwrap();
    vfs.release(fh1.fh).unwrap();
    vfs.seal_all_now().unwrap();

    // Write a 4 KiB block past 4 GiB inside the existing 5 GiB hole, then re-seal
    // (exercises hole splitting/splicing with offsets > u32::MAX!).
    let offset_past_4g: u64 = 4 * 1024 * 1024 * 1024 + 65536;
    let rw = vfs.open(attr.inode, OpenFlags::WRITE).unwrap();
    vfs.write(rw.fh, offset_past_4g, b"PAST_4G").unwrap();
    vfs.release(rw.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(vfs.read(ro.fh, offset_past_4g, 7).unwrap(), b"PAST_4G");
    assert_eq!(
        vfs.read(ro.fh, offset_past_4g + 4096, 64).unwrap(),
        vec![0u8; 64]
    );
    vfs.release(ro.fh).unwrap();
}

#[test]
fn setattr_mtime_on_staged_file_is_preserved_across_seal() {
    let (_dir, _clock, _keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (attr, fh) = vfs
        .create(ROOT_INODE, b"mtime.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(fh.fh, 0, &vec![0x33u8; 16 * 1024]).unwrap();

    let explicit_mtime = 123_456_789_000i64;
    let updated = vfs
        .setattr(
            attr.inode,
            SetAttr {
                mtime_ns: Some(explicit_mtime),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(updated.mtime_ns, explicit_mtime);
    assert_eq!(vfs.getattr(attr.inode).unwrap().mtime_ns, explicit_mtime);

    vfs.release(fh.fh).unwrap();
    vfs.seal_all_now().unwrap();
    assert_eq!(vfs.getattr(attr.inode).unwrap().mtime_ns, explicit_mtime);
}

#[test]
fn crash_recovery_clamps_stale_stage_meta_dirty_ranges_after_truncate_crash() {
    let (dir, clock, keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let data = deterministic_bytes(0xC001, 512 * 1024);

    let (attr, fh) = vfs
        .create(
            ROOT_INODE,
            b"stale_meta.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh.fh, 0, &data).unwrap();
    vfs.fsync(fh.fh, true).unwrap();
    drop(vfs);

    // Simulate crash right after `work/<inode>.dat` was truncated to 64 KiB BEFORE `stage_meta`
    // in `local.db` was updated (leaving `dirty_ranges = [(0, 512 KiB)]` > actual 64 KiB file).
    let work_file = dir
        .path()
        .join("work")
        .join(format!("{}.dat", attr.inode.0));
    fs::OpenOptions::new()
        .write(true)
        .open(&work_file)
        .unwrap()
        .set_len(64 * 1024)
        .unwrap();

    // Recovery must clamp dirty_ranges to 64 KiB and succeed instead of hitting UnexpectedEof!
    let recovered = LocalVfs::open_with_keys(dir.path(), keys, clock).unwrap();
    assert!(!work_file.exists());
    let ro = recovered.open(attr.inode, OpenFlags::READ).unwrap();
    let first_64k = recovered.read(ro.fh, 0, 64 * 1024).unwrap();
    assert_eq!(first_64k, data[..64 * 1024]);
    recovered.release(ro.fh).unwrap();
}

#[test]
fn crash_recovery_unlinks_empty_orphan_work_file_without_wiping_committed_file() {
    let (dir, clock, keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };
    let data = deterministic_bytes(0xC002, 1024 * 1024);

    let (attr, fh) = vfs
        .create(ROOT_INODE, b"committed.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(fh.fh, 0, &data).unwrap();
    vfs.release(fh.fh).unwrap();
    vfs.seal_all_now().unwrap();
    drop(vfs);

    // Simulate crash right after creating an empty 0-byte `work/<inode>.dat` BEFORE registering
    // an `active_write_files` row in `local.db`.
    let orphan_work = dir
        .path()
        .join("work")
        .join(format!("{}.dat", attr.inode.0));
    fs::File::create(&orphan_work).unwrap();
    assert_eq!(fs::metadata(&orphan_work).unwrap().len(), 0);

    // Recovery must unlink the empty orphan and leave the 1 MiB committed file completely intact!
    let recovered = LocalVfs::open_with_keys(dir.path(), keys, clock).unwrap();
    assert!(!orphan_work.exists());
    let ro = recovered.open(attr.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&recovered, ro.fh, data.len()), data);
    recovered.release(ro.fh).unwrap();
}

#[test]
fn crash_recovery_preserves_unfsynced_create_and_write_with_and_without_release() {
    let (dir, clock, keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    // File A: create, write > Inline Payload threshold (with embedded zeros), release WITHOUT fsync, crash.
    let mut data_a = deterministic_bytes(0xD001, 128 * 1024 + 333);
    data_a[4096..8192].fill(0);
    let (attr_a, fh_a) = vfs
        .create(
            ROOT_INODE,
            b"unfsynced_released.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_a.fh, 0, &data_a).unwrap();
    vfs.release(fh_a.fh).unwrap();

    // File B: create, write > Inline Payload threshold, NO release, NO fsync, crash.
    let mut data_b = deterministic_bytes(0xD002, 192 * 1024 + 777);
    data_b[16384..20480].fill(0);
    let (attr_b, fh_b) = vfs
        .create(
            ROOT_INODE,
            b"unfsynced_open.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_b.fh, 0, &data_b).unwrap();

    // Crash before seal debounce fires.
    drop(vfs);

    let recovered = LocalVfs::open_with_keys(dir.path(), keys, clock).unwrap();

    let ro_a = recovered.open(attr_a.inode, OpenFlags::READ).unwrap();
    assert_eq!(
        recovered.getattr(attr_a.inode).unwrap().size,
        data_a.len() as u64
    );
    assert_eq!(read_all(&recovered, ro_a.fh, data_a.len()), data_a);
    recovered.release(ro_a.fh).unwrap();

    let ro_b = recovered.open(attr_b.inode, OpenFlags::READ).unwrap();
    assert_eq!(
        recovered.getattr(attr_b.inode).unwrap().size,
        data_b.len() as u64
    );
    assert_eq!(read_all(&recovered, ro_b.fh, data_b.len()), data_b);
    recovered.release(ro_b.fh).unwrap();
}

#[test]
fn crash_recovery_preserves_unfsynced_overwrite_and_extend_with_and_without_release() {
    let (dir, clock, keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Seed two sealed 1 MiB files.
    let mut data_a = deterministic_bytes(0xD003, 1024 * 1024);
    let (attr_a, fh_a) = vfs
        .create(
            ROOT_INODE,
            b"overwrite_released.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_a.fh, 0, &data_a).unwrap();
    vfs.release(fh_a.fh).unwrap();

    let mut data_b = deterministic_bytes(0xD004, 1024 * 1024);
    let (attr_b, fh_b) = vfs
        .create(
            ROOT_INODE,
            b"overwrite_open.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_b.fh, 0, &data_b).unwrap();
    vfs.release(fh_b.fh).unwrap();
    vfs.seal_all_now().unwrap();

    // File A: sub-block mid-file overwrite + tail extension, release WITHOUT fsync.
    let rw_a = vfs.open(attr_a.inode, OpenFlags::WRITE).unwrap();
    let patch_a = b"RELEASED-PATCH-19B!";
    vfs.write(rw_a.fh, 1234, patch_a).unwrap();
    data_a[1234..1234 + patch_a.len()].copy_from_slice(patch_a);
    let ext_a = deterministic_bytes(0xD005, 96 * 1024);
    vfs.write(rw_a.fh, data_a.len() as u64, &ext_a).unwrap();
    data_a.extend_from_slice(&ext_a);
    vfs.release(rw_a.fh).unwrap();

    // File B: sub-block mid-file overwrite + tail extension, NO release, NO fsync.
    let rw_b = vfs.open(attr_b.inode, OpenFlags::WRITE).unwrap();
    let patch_b = b"UNRELEASED-PATCH-21B!";
    vfs.write(rw_b.fh, 1234, patch_b).unwrap();
    data_b[1234..1234 + patch_b.len()].copy_from_slice(patch_b);
    let ext_b = deterministic_bytes(0xD006, 96 * 1024);
    vfs.write(rw_b.fh, data_b.len() as u64, &ext_b).unwrap();
    data_b.extend_from_slice(&ext_b);

    // Crash without sealing.
    drop(vfs);

    let recovered = LocalVfs::open_with_keys(dir.path(), keys, clock).unwrap();

    let ro_a = recovered.open(attr_a.inode, OpenFlags::READ).unwrap();
    assert_eq!(
        recovered.getattr(attr_a.inode).unwrap().size,
        data_a.len() as u64
    );
    assert_eq!(read_all(&recovered, ro_a.fh, data_a.len()), data_a);
    recovered.release(ro_a.fh).unwrap();

    let ro_b = recovered.open(attr_b.inode, OpenFlags::READ).unwrap();
    assert_eq!(
        recovered.getattr(attr_b.inode).unwrap().size,
        data_b.len() as u64
    );
    assert_eq!(read_all(&recovered, ro_b.fh, data_b.len()), data_b);
    recovered.release(ro_b.fh).unwrap();
}

#[test]
fn crash_recovery_preserves_zero_overwrite_and_explicit_setattr_truncations() {
    let (dir, clock, keys, vfs) = setup_volume();
    let owner = PrincipalId { uid: 501, gid: 20 };

    // (a) Zero-byte overwrite over non-zero base region + release (no fsync) + crash.
    let mut data_z = vec![0xAAu8; 512 * 1024];
    let (attr_z, fh_z) = vfs
        .create(
            ROOT_INODE,
            b"zero_overwrite.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_z.fh, 0, &data_z).unwrap();
    vfs.release(fh_z.fh).unwrap();

    // (b) Explicit shrink via setattr + crash (must not revive truncated tail).
    let data_s = deterministic_bytes(0xD007, 512 * 1024);
    let (attr_s, fh_s) = vfs
        .create(ROOT_INODE, b"shrink.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(fh_s.fh, 0, &data_s).unwrap();
    vfs.release(fh_s.fh).unwrap();

    // (c) Explicit shrink to 0 via setattr + crash.
    let data_0 = deterministic_bytes(0xD008, 256 * 1024);
    let (attr_0, fh_0) = vfs
        .create(
            ROOT_INODE,
            b"shrink_zero.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_0.fh, 0, &data_0).unwrap();
    vfs.release(fh_0.fh).unwrap();

    // (d) Explicit shrink to 64 KiB, then un-fsynced/un-released write at 64..128 KiB + crash.
    let data_re = deterministic_bytes(0xD009, 512 * 1024);
    let (attr_re, fh_re) = vfs
        .create(
            ROOT_INODE,
            b"shrink_then_write.bin",
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.write(fh_re.fh, 0, &data_re).unwrap();
    vfs.release(fh_re.fh).unwrap();

    // (e) Explicit sparse extend via setattr + crash.
    let data_ext = deterministic_bytes(0xD00A, 128 * 1024);
    let (attr_ext, fh_ext) = vfs
        .create(ROOT_INODE, b"extend.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(fh_ext.fh, 0, &data_ext).unwrap();
    vfs.release(fh_ext.fh).unwrap();

    vfs.seal_all_now().unwrap();

    // Perform mutations without sealing.
    let rw_z = vfs.open(attr_z.inode, OpenFlags::WRITE).unwrap();
    let zeros = vec![0u8; 8192];
    vfs.write(rw_z.fh, 65536, &zeros).unwrap();
    data_z[65536..65536 + 8192].fill(0);
    vfs.release(rw_z.fh).unwrap();

    let shrink_len = 200 * 1024usize;
    vfs.setattr(
        attr_s.inode,
        SetAttr {
            size: Some(shrink_len as u64),
            ..Default::default()
        },
    )
    .unwrap();

    vfs.setattr(
        attr_0.inode,
        SetAttr {
            size: Some(0),
            ..Default::default()
        },
    )
    .unwrap();

    vfs.setattr(
        attr_re.inode,
        SetAttr {
            size: Some(64 * 1024),
            ..Default::default()
        },
    )
    .unwrap();
    let rw_re = vfs.open(attr_re.inode, OpenFlags::WRITE).unwrap();
    let new_tail = deterministic_bytes(0xD00B, 64 * 1024);
    vfs.write(rw_re.fh, 64 * 1024, &new_tail).unwrap();
    let mut expected_re = data_re[..64 * 1024].to_vec();
    expected_re.extend_from_slice(&new_tail);

    let ext_len = 256 * 1024usize;
    vfs.setattr(
        attr_ext.inode,
        SetAttr {
            size: Some(ext_len as u64),
            ..Default::default()
        },
    )
    .unwrap();
    let mut expected_ext = data_ext.clone();
    expected_ext.resize(ext_len, 0);

    // Crash without sealing.
    drop(vfs);

    let recovered = LocalVfs::open_with_keys(dir.path(), keys, clock).unwrap();

    // (a) Zero overwrite preserved as zeros
    let ro_z = recovered.open(attr_z.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&recovered, ro_z.fh, data_z.len()), data_z);
    recovered.release(ro_z.fh).unwrap();

    // (b) Shrink preserved without reviving tail
    assert_eq!(
        recovered.getattr(attr_s.inode).unwrap().size,
        shrink_len as u64
    );
    let ro_s = recovered.open(attr_s.inode, OpenFlags::READ).unwrap();
    assert_eq!(
        read_all(&recovered, ro_s.fh, shrink_len),
        data_s[..shrink_len]
    );
    recovered.release(ro_s.fh).unwrap();

    // (c) Shrink to 0 preserved
    assert_eq!(recovered.getattr(attr_0.inode).unwrap().size, 0);
    let ro_0 = recovered.open(attr_0.inode, OpenFlags::READ).unwrap();
    assert!(recovered.read(ro_0.fh, 0, 64).unwrap().is_empty());
    recovered.release(ro_0.fh).unwrap();

    // (d) Shrink + un-fsynced re-extend preserves prefix + new tail, not old truncated tail
    assert_eq!(
        recovered.getattr(attr_re.inode).unwrap().size,
        expected_re.len() as u64
    );
    let ro_re = recovered.open(attr_re.inode, OpenFlags::READ).unwrap();
    assert_eq!(
        read_all(&recovered, ro_re.fh, expected_re.len()),
        expected_re
    );
    recovered.release(ro_re.fh).unwrap();

    // (e) Sparse extend preserved
    assert_eq!(
        recovered.getattr(attr_ext.inode).unwrap().size,
        ext_len as u64
    );
    let ro_ext = recovered.open(attr_ext.inode, OpenFlags::READ).unwrap();
    assert_eq!(read_all(&recovered, ro_ext.fh, ext_len), expected_ext);
    recovered.release(ro_ext.fh).unwrap();
}

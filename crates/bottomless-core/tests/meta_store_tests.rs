use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use bottomless_core::bpack::{PackChunkEntry, PackId};
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{ChunkId, VolumeId};
use bottomless_core::db::{init_meta_db, open_meta_db};
use bottomless_core::hot_cache::{
    CachedDentryEntry, CachedInode, HotCache, dentry_shard, inode_shard,
};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::meta_store::{
    CommitPackRequest, HandleHooks, MAX_GROUP_COMMIT_BATCH, MetaStore, WriteOp, WriteOutcome,
};
use bottomless_core::vfs::{
    CasePolicy, FileAttr, FileExtent, InodeFlags, InodeId, NodeKind, OpenFlags, PrincipalId,
    ROOT_INODE, SetAttr, Vfs, VfsError, XattrFlags, fold_filename_cow,
};
use icu_casemap::CaseMapper;
use parking_lot::Mutex;
use rusqlite::Connection;
use tempfile::TempDir;
use unicode_normalization::UnicodeNormalization;

type StateSyncCall = (Vec<ChunkId>, Vec<ChunkId>, i64);

fn open_meta_with_sync_spy(
    case_policy: CasePolicy,
) -> (
    TempDir,
    Arc<ManualClock>,
    MetaStore,
    Arc<Mutex<Vec<StateSyncCall>>>,
) {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let conn = init_meta_db(
        &dir.path().join("meta.db"),
        volume_id,
        case_policy,
        clock.now_ns(),
        true,
    )
    .unwrap();
    drop(conn);

    let state_syncs: Arc<Mutex<Vec<StateSyncCall>>> = Arc::new(Mutex::new(Vec::new()));
    let state_syncs_hook = state_syncs.clone();

    let hooks = HandleHooks {
        retain_if_open: Arc::new(|_| false),
        finish_delete: Arc::new(|_| {}),
        reserve_on_create: Arc::new(|_| {}),
        cancel_reservation: Arc::new(|_| {}),
        on_dead_dirty_chunks: Arc::new(|_| {}),
        on_chunk_states_changed: Arc::new(move |dirty, clean, now_ns| {
            state_syncs_hook.lock().push((dirty, clean, now_ns));
        }),
        on_chunk_pins_changed: Arc::new(|_, _| {}),
        on_pending_pin_state_changed: Arc::new(|_, _| {}),
    };

    let meta =
        MetaStore::open(dir.path(), Arc::new(HotCache::new()), hooks, clock.clone()).unwrap();
    (dir, clock, meta, state_syncs)
}

fn setup_vfs(case_policy: CasePolicy) -> (TempDir, Arc<ManualClock>, Arc<LocalVfs>) {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let conn = init_meta_db(
        &dir.path().join("meta.db"),
        volume_id,
        case_policy,
        clock.now_ns(),
        true,
    )
    .unwrap();
    drop(conn);

    let vfs = Arc::new(LocalVfs::open(dir.path(), clock.clone()).unwrap());
    (dir, clock, vfs)
}

fn chunk_id(tag: u8) -> ChunkId {
    let mut bytes = [0u8; 32];
    bytes[0] = tag;
    bytes[31] = tag.wrapping_mul(31).wrapping_add(7);
    ChunkId::from_bytes(bytes)
}

#[test]
fn submit_batch_commits_atomically_isolates_failures_and_coalesces_state_syncs() {
    let (_dir, clock, meta, state_syncs) = open_meta_with_sync_spy(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };
    let now_ns = clock.now_ns();

    // 1. Submit 66 ops (> MAX_GROUP_COMMIT_BATCH = 64) including two failing ops in the middle:
    //    every op must run inside ONE SQLite commit batch with exact per-op savepoint isolation.
    let valid_count = MAX_GROUP_COMMIT_BATCH;
    let mut create_ops = Vec::with_capacity(valid_count + 2);
    for i in 0..valid_count {
        create_ops.push(WriteOp::Create {
            parent: ROOT_INODE,
            name: format!("batch_file_{i:03}.bin"),
            mode: 0o644,
            flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
            now_ns,
        });
        if i == 10 {
            // Duplicate EXCLUSIVE create against the file just created earlier in the same batch.
            create_ops.push(WriteOp::Create {
                parent: ROOT_INODE,
                name: "batch_file_000.bin".into(),
                mode: 0o644,
                flags: OpenFlags::WRITE
                    .union(OpenFlags::CREATE)
                    .union(OpenFlags::EXCLUSIVE),
                owner,
                now_ns,
            });
        }
        if i == 40 {
            // Create under a non-existent parent directory.
            create_ops.push(WriteOp::Create {
                parent: InodeId(999_999),
                name: "orphan.bin".into(),
                mode: 0o644,
                flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
                owner,
                now_ns,
            });
        }
    }
    assert_eq!(create_ops.len(), valid_count + 2);

    let batches_before = meta.commit_batches();
    let results = meta.submit_batch(create_ops);
    assert_eq!(
        meta.commit_batches(),
        batches_before + 1,
        "entire submit_batch must commit in one atomic SQLite transaction"
    );
    assert_eq!(results.len(), valid_count + 2);

    let mut created_inodes = Vec::with_capacity(valid_count);
    for (idx, res) in results.into_iter().enumerate() {
        if idx == 11 {
            assert!(matches!(res, Err(VfsError::AlreadyExists)));
        } else if idx == 42 {
            assert!(matches!(res, Err(VfsError::NotFound)));
        } else {
            match res.expect("valid create in batch must succeed") {
                WriteOutcome::Created { entry, is_new } => {
                    assert!(is_new);
                    created_inodes.push(entry.attr.inode);
                }
                _ => panic!("unexpected outcome for Create"),
            }
        }
    }
    assert_eq!(created_inodes.len(), valid_count);
    assert_eq!(meta.count_inodes().unwrap(), (1 + valid_count) as u64);

    // 2. Submit 64 SealChunks ops (sharing a deduplicated chunk across two files) PLUS a
    //    CommitPack op packing chunk_0 in the SAME atomic batch.
    //    All state syncs must coalesce into ONE on_chunk_states_changed callback where chunk_0's
    //    final state is Clean (overwriting the earlier Dirty transition in the same batch).
    state_syncs.lock().clear();
    let packed_cid = chunk_id(0);
    let shared_dirty_cid = chunk_id(200);
    let mut seal_ops = Vec::with_capacity(valid_count + 1);
    for (i, &inode) in created_inodes.iter().enumerate() {
        let cid = if i == 0 {
            packed_cid
        } else if i == 1 || i == 2 {
            shared_dirty_cid
        } else {
            chunk_id(i as u8)
        };
        let ts = now_ns + i as i64;
        seal_ops.push(WriteOp::SealChunks {
            inode,
            size: 8192,
            mtime_ns: ts,
            ctime_ns: ts,
            now_ns: ts,
            extents: vec![FileExtent {
                logical_offset: 0,
                length: 8192,
                chunk_id: Some(cid),
                chunk_offset: 0,
            }],
            chunk_raw_lens: vec![(cid, 8192)],
            fdatasync_wal: false,
            mark_uncommitted: false,
        });
    }
    seal_ops.push(WriteOp::CommitPack(CommitPackRequest {
        pack_id: PackId::new_v7(),
        created_epoch: 1,
        total_bytes: 9000,
        payload_raw_bytes: 8192,
        created_at_ns: now_ns + 1_000,
        entries: vec![PackChunkEntry {
            chunk_id: packed_cid,
            pack_offset: 0,
            pack_enc_len: 8224,
            raw_len: 8192,
            compression: 0,
        }],
    }));

    let batches_before = meta.commit_batches();
    let seal_results = meta.submit_batch(seal_ops);
    assert_eq!(meta.commit_batches(), batches_before + 1);
    assert!(seal_results.iter().all(Result::is_ok));

    let calls = state_syncs.lock();
    assert_eq!(
        calls.len(),
        1,
        "all chunk state syncs in a group commit must coalesce into one callback"
    );
    let (ref dirty, ref clean, sync_now_ns) = calls[0];
    assert_eq!(clean, &[packed_cid]);
    assert!(!dirty.contains(&packed_cid));
    assert_eq!(
        dirty.iter().filter(|&&c| c == shared_dirty_cid).count(),
        1,
        "deduplicated dirty chunk must appear only once in coalesced sync"
    );
    // 64 files: 1 packed + 2 sharing shared_dirty_cid + 61 unique dirty = 62 dirty chunks total.
    assert_eq!(dirty.len(), valid_count - 2);
    assert_eq!(sync_now_ns, now_ns + (valid_count - 1) as i64);
}

#[test]
fn lookup_with_name_serves_case_insensitive_and_unicode_hits_from_hot_cache_and_invalidates() {
    let owner = PrincipalId { uid: 501, gid: 20 };

    // --- Case-insensitive Volume ---
    let (dir_ci, _clock_ci, ci) = setup_vfs(CasePolicy::Insensitive);
    let (readme_attr, h1) = ci
        .create(ROOT_INODE, b"README.md", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    ci.release(h1.fh).unwrap();
    let (lower_attr, h2) = ci
        .create(ROOT_INODE, b"lower.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    ci.release(h2.fh).unwrap();
    let unicode_nfd = "Cafe\u{0301}_NFD.txt";
    let (uni_attr, h3) = ci
        .create(
            ROOT_INODE,
            unicode_nfd.as_bytes(),
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    ci.release(h3.fh).unwrap();

    // Cold `lookup` (not `lookup_with_name`) must still populate HotCache with canonical names.
    ci.hot_cache().trim(true);
    assert_eq!(
        ci.lookup(ROOT_INODE, b"rEaDmE.mD").unwrap().inode,
        readme_attr.inode
    );
    assert_eq!(
        ci.lookup(ROOT_INODE, b"LOWER.TXT").unwrap().inode,
        lower_attr.inode
    );
    assert_eq!(
        ci.lookup(ROOT_INODE, "caf\u{00e9}_nfd.txt".as_bytes())
            .unwrap()
            .inode,
        uni_attr.inode
    );

    // Mutate `dentries.name` out-of-band in SQLite behind HotCache's back to prove
    // `lookup_with_name` serves positive hits directly from HotCache (not SQLite).
    {
        let raw_conn = Connection::open(dir_ci.path().join("meta.db")).unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'SQLITE_SENTINEL_README' WHERE child_inode = ?1",
                [readme_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'SQLITE_SENTINEL_LOWER' WHERE child_inode = ?1",
                [lower_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'SQLITE_SENTINEL_UNI' WHERE child_inode = ?1",
                [uni_attr.inode.0 as i64],
            )
            .unwrap();
    }
    let (hit_attr, hit_name) = ci.lookup_with_name(ROOT_INODE, b"ReAdMe.Md").unwrap();
    assert_eq!(hit_attr.inode, readme_attr.inode);
    assert_eq!(hit_name, "README.md");

    let (lower_hit_attr, lower_hit_name) = ci.lookup_with_name(ROOT_INODE, b"Lower.Txt").unwrap();
    assert_eq!(lower_hit_attr.inode, lower_attr.inode);
    assert_eq!(lower_hit_name, "lower.txt");

    let (uni_hit_attr, uni_hit_name) = ci
        .lookup_with_name(ROOT_INODE, "CAF\u{00c9}_NFD.TXT".as_bytes())
        .unwrap();
    assert_eq!(uni_hit_attr.inode, uni_attr.inode);
    assert_eq!(uni_hit_name, unicode_nfd);

    // Restore DB spelling before running VFS renames/unlinks.
    {
        let raw_conn = Connection::open(dir_ci.path().join("meta.db")).unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'README.md' WHERE child_inode = ?1",
                [readme_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'lower.txt' WHERE child_inode = ?1",
                [lower_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = ?1 WHERE child_inode = ?2",
                rusqlite::params![unicode_nfd, uni_attr.inode.0 as i64],
            )
            .unwrap();
    }

    // Case-only rename updates cached canonical name in place.
    ci.rename(ROOT_INODE, b"readme.md", ROOT_INODE, b"ReadMe.MD")
        .unwrap();
    assert_eq!(
        ci.lookup_with_name(ROOT_INODE, b"README.MD").unwrap().1,
        "ReadMe.MD"
    );

    // Case-only rename to exact folded spelling updates canonical name cleanly.
    ci.rename(ROOT_INODE, b"ReadMe.MD", ROOT_INODE, b"readme.md")
        .unwrap();
    assert_eq!(
        ci.lookup_with_name(ROOT_INODE, b"README.md").unwrap().1,
        "readme.md"
    );

    // Cross-name rename invalidates old folded key and populates new key.
    ci.rename(ROOT_INODE, b"readme.md", ROOT_INODE, b"Guide.TXT")
        .unwrap();
    assert!(matches!(
        ci.lookup_with_name(ROOT_INODE, b"readme.md"),
        Err(VfsError::NotFound)
    ));
    let (renamed_attr, renamed_name) = ci.lookup_with_name(ROOT_INODE, b"guide.txt").unwrap();
    assert_eq!(renamed_attr.inode, readme_attr.inode);
    assert_eq!(renamed_name, "Guide.TXT");

    // Unlink invalidates cached positive entry.
    ci.unlink(ROOT_INODE, b"guide.txt").unwrap();
    assert!(matches!(
        ci.lookup_with_name(ROOT_INODE, b"Guide.TXT"),
        Err(VfsError::NotFound)
    ));

    // --- Case-sensitive Volume with NFD/NFC Unicode ---
    let (dir_cs, _clock_cs, cs) = setup_vfs(CasePolicy::Sensitive);
    let nfd = "cafe\u{0301}.txt";
    let nfc = "caf\u{00e9}.txt";
    let (nfd_attr, hs) = cs
        .create(ROOT_INODE, nfd.as_bytes(), 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    cs.release(hs.fh).unwrap();
    let (ascii_attr, ha) = cs
        .create(ROOT_INODE, b"MixedCase.rs", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    cs.release(ha.fh).unwrap();

    let (ascii_hit_attr, ascii_hit_name) =
        cs.lookup_with_name(ROOT_INODE, b"MixedCase.rs").unwrap();
    assert_eq!(ascii_hit_attr.inode, ascii_attr.inode);
    assert_eq!(ascii_hit_name, "MixedCase.rs");

    // Prove Unicode NFD canonical spelling is served from HotCache on NFC lookup.
    {
        let raw_conn = Connection::open(dir_cs.path().join("meta.db")).unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'SQLITE_SENTINEL_NFD' WHERE child_inode = ?1",
                [nfd_attr.inode.0 as i64],
            )
            .unwrap();
    }
    let (nfc_hit_attr, nfc_hit_name) = cs.lookup_with_name(ROOT_INODE, nfc.as_bytes()).unwrap();
    assert_eq!(nfc_hit_attr.inode, nfd_attr.inode);
    assert_eq!(nfc_hit_name, nfd);

    // Restore DB spelling and test spelling-only NFD -> NFC rename + unlink invalidation.
    {
        let raw_conn = Connection::open(dir_cs.path().join("meta.db")).unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = ?1 WHERE child_inode = ?2",
                rusqlite::params![nfd, nfd_attr.inode.0 as i64],
            )
            .unwrap();
    }
    cs.rename(ROOT_INODE, nfd.as_bytes(), ROOT_INODE, nfc.as_bytes())
        .unwrap();
    let (after_rename_attr, after_rename_name) =
        cs.lookup_with_name(ROOT_INODE, nfd.as_bytes()).unwrap();
    assert_eq!(after_rename_attr.inode, nfd_attr.inode);
    assert_eq!(after_rename_name, nfc);

    // Directory canonical names are also cached properly on mkdir after unlink.
    let dir_attr = cs.mkdir(ROOT_INODE, nfd.as_bytes(), 0o755, owner);
    assert!(matches!(dir_attr, Err(VfsError::AlreadyExists)));
    cs.unlink(ROOT_INODE, nfc.as_bytes()).unwrap();
    assert!(matches!(
        cs.lookup_with_name(ROOT_INODE, nfd.as_bytes()),
        Err(VfsError::NotFound)
    ));
    let created_dir = cs.mkdir(ROOT_INODE, nfd.as_bytes(), 0o755, owner).unwrap();
    let (dir_hit, dir_name) = cs.lookup_with_name(ROOT_INODE, nfc.as_bytes()).unwrap();
    assert_eq!(dir_hit.inode, created_dir.inode);
    assert_eq!(dir_hit.kind, NodeKind::Directory);
    assert_eq!(dir_name, nfd);
}

#[test]
fn fold_filename_cow_ascii_fast_path_matches_unicode_folding() {
    let mapper = CaseMapper::new();
    for byte in 0u8..=0x7F {
        let buf = [byte];
        let s = std::str::from_utf8(&buf).unwrap();
        let ref_sensitive: String = s.nfc().collect();
        let ref_insensitive: String = s.nfc().map(|c| mapper.simple_fold(c)).nfc().collect();
        assert_eq!(
            fold_filename_cow(s, CasePolicy::Sensitive).as_ref(),
            ref_sensitive
        );
        assert_eq!(
            fold_filename_cow(s, CasePolicy::Insensitive).as_ref(),
            ref_insensitive
        );
    }
}

#[test]
fn readdir_limited_multi_page_continuity_cache_miss_cache_hit_and_invalidation() {
    let owner = PrincipalId { uid: 501, gid: 20 };
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);

    let big_dir = vfs.mkdir(ROOT_INODE, b"big", 0o755, owner).unwrap();
    for i in 0..250usize {
        let name = format!("entry_{i:04}");
        if i % 10 == 0 {
            vfs.mkdir(big_dir.inode, name.as_bytes(), 0o755, owner)
                .unwrap();
        } else {
            let (_, open) = vfs
                .create(
                    big_dir.inode,
                    name.as_bytes(),
                    0o644,
                    OpenFlags::WRITE,
                    owner,
                )
                .unwrap();
            vfs.release(open.fh).unwrap();
        }
    }

    let expected = vfs.readdir(big_dir.inode, 0).unwrap();
    assert_eq!(expected.len(), 250);

    // 1. Cache-miss bounded SQLite pagination must reproduce the exact full listing.
    vfs.hot_cache().trim(true);
    assert!(vfs.hot_cache().get_dir_listing(big_dir.inode).is_none());
    let mut miss_walked = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = vfs
            .readdir_limited(big_dir.inode, offset, Some(37))
            .unwrap();
        assert!(page.len() <= 37);
        if page.is_empty() {
            break;
        }
        offset = page.last().unwrap().cookie;
        miss_walked.extend(page);
    }
    assert_eq!(miss_walked, expected);
    // Bounded multi-page miss must not insert a truncated slice into `dir_shards`.
    assert!(vfs.hot_cache().get_dir_listing(big_dir.inode).is_none());

    // 2. Cache-hit slicing over cached `Arc<[DirEntry]>` must match across arbitrary page sizes.
    let _ = vfs.readdir(big_dir.inode, 0).unwrap();
    assert!(vfs.hot_cache().get_dir_listing(big_dir.inode).is_some());
    for page_size in [1usize, 17, 64, 250, 512] {
        let mut hit_walked = Vec::new();
        let mut off = 0u64;
        loop {
            let page = vfs
                .readdir_limited(big_dir.inode, off, Some(page_size))
                .unwrap();
            assert!(page.len() <= page_size);
            if page.is_empty() {
                break;
            }
            off = page.last().unwrap().cookie;
            hit_walked.extend(page);
        }
        assert_eq!(hit_walked, expected, "mismatch for page_size={page_size}");
    }

    // 3. `limit == Some(0)` returns empty on valid directory, and still errors on invalid inodes.
    assert!(
        vfs.readdir_limited(big_dir.inode, 0, Some(0))
            .unwrap()
            .is_empty()
    );
    let regular_inode = expected
        .iter()
        .find(|e| e.kind == NodeKind::RegularFile)
        .unwrap()
        .inode;
    assert!(matches!(
        vfs.readdir_limited(regular_inode, 0, Some(0)),
        Err(VfsError::NotDirectory)
    ));
    assert!(matches!(
        vfs.readdir_limited(InodeId(999_999), 0, Some(10)),
        Err(VfsError::NotFound)
    ));

    // 4. Small directory complete on first bounded page populates `dir_shards`, and mutations invalidate it.
    let small_dir = vfs.mkdir(ROOT_INODE, b"small", 0o755, owner).unwrap();
    for i in 0..8usize {
        let (_, open) = vfs
            .create(
                small_dir.inode,
                format!("s{i}").as_bytes(),
                0o644,
                OpenFlags::WRITE,
                owner,
            )
            .unwrap();
        vfs.release(open.fh).unwrap();
    }
    vfs.hot_cache().trim(true);
    let small_page = vfs.readdir_limited(small_dir.inode, 0, Some(64)).unwrap();
    assert_eq!(small_page.len(), 8);
    assert!(vfs.hot_cache().get_dir_listing(small_dir.inode).is_some());

    vfs.unlink(small_dir.inode, b"s3").unwrap();
    assert!(vfs.hot_cache().get_dir_listing(small_dir.inode).is_none());
    let after_unlink = vfs.readdir_limited(small_dir.inode, 0, Some(64)).unwrap();
    assert_eq!(after_unlink.len(), 7);
    assert!(!after_unlink.iter().any(|e| e.name == "s3"));
}

#[test]
fn hot_cache_shares_arc_inode_entries_and_handles_stack_and_heap_dentry_keys() {
    let cache = HotCache::new();
    let inode = InodeId(42);
    let attr = FileAttr {
        inode,
        kind: NodeKind::RegularFile,
        size: 0,
        mode: 0o644,
        nlink: 1,
        owner: PrincipalId { uid: 501, gid: 20 },
        atime_ns: 1,
        mtime_ns: 1,
        ctime_ns: 1,
        crtime_ns: 1,
        flags: InodeFlags::NONE,
        generation: 1,
    };
    let expected_epoch = cache.inode_epoch(inode);
    assert!(cache.insert_inode_if_epoch_matches(
        inode,
        CachedInode::inline(attr, 7),
        expected_epoch
    ));
    let first = cache.get_inode(inode).expect("inode hit");
    let second = cache.get_inode(inode).expect("inode hit");
    assert!(
        Arc::ptr_eq(&first, &second),
        "warm inode lookups must share the cached Arc<CachedInode>"
    );

    // 255 B filename exercises the stack `[u8; 264]` key path; 300 B exercises the heap fallback.
    for len in [1usize, 255, 300] {
        let name = "n".repeat(len);
        let epoch = cache.dentry_epoch(ROOT_INODE, &name);
        let dentry = CachedDentryEntry::new(inode, NodeKind::RegularFile, &name, &name);
        assert!(cache.insert_dentry_if_epoch_matches(ROOT_INODE, &name, Some(dentry), epoch));
        let hit = cache
            .get_dentry(ROOT_INODE, &name)
            .expect("dentry hit")
            .expect("positive dentry");
        assert_eq!(hit.inode, inode);
        assert_eq!(hit.canonical_name_or(&name), name);
    }
}

#[test]
fn readdirplus_limited_populates_hot_cache_and_respects_epoch_invalidation() {
    let owner = PrincipalId { uid: 501, gid: 20 };
    let (dir, _clock, vfs) = setup_vfs(CasePolicy::Insensitive);

    // Inline file with xattr.
    let (inline_attr, h_inline) = vfs
        .create(
            ROOT_INODE,
            b"AlphaFile.TXT",
            0o640,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(h_inline.fh, 0, b"inline-body").unwrap();
    vfs.release(h_inline.fh).unwrap();
    vfs.setxattr(
        inline_attr.inode,
        b"user.tag",
        b"v1",
        XattrFlags::CreateOrReplace,
    )
    .unwrap();

    // Chunked (> 4 KiB) file sealed so `committed_storage_kind == STORAGE_KIND_CHUNKS`.
    let (chunked_attr, h_chunked) = vfs
        .create(
            ROOT_INODE,
            b"Chunked.BIN",
            0o600,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let chunk_payload: Vec<u8> = (0..12_288).map(|i| (i % 251) as u8).collect();
    vfs.write(h_chunked.fh, 0, &chunk_payload).unwrap();
    vfs.fsync(h_chunked.fh, false).unwrap();
    vfs.release(h_chunked.fh).unwrap();

    // Unicode NFD file and a subdirectory.
    let unicode_nfd = "Cafe\u{0301}.md";
    let (uni_attr, h_uni) = vfs
        .create(
            ROOT_INODE,
            unicode_nfd.as_bytes(),
            0o644,
            OpenFlags::WRITE,
            owner,
        )
        .unwrap();
    vfs.release(h_uni.fh).unwrap();
    let sub_attr = vfs.mkdir(ROOT_INODE, b"SubDir", 0o750, owner).unwrap();
    let sym_attr = vfs
        .symlink(ROOT_INODE, b"Link.SYM", b"AlphaFile.TXT", owner)
        .unwrap();

    // Additional entries for multi-page `readdirplus_limited` pagination.
    for i in 0..80usize {
        let (_, open) = vfs
            .create(
                ROOT_INODE,
                format!("Extra_{i:03}.dat").as_bytes(),
                0o644,
                OpenFlags::WRITE,
                owner,
            )
            .unwrap();
        vfs.release(open.fh).unwrap();
    }

    let expected = vfs.readdirplus(ROOT_INODE, 0).unwrap();
    assert_eq!(expected.len(), 85);

    // Cold scan via bounded `readdirplus_limited` pages must populate both `inode_shards`
    // and `dentry_shards` (with canonical names, xattr presence, and chunked extent safety).
    vfs.hot_cache().trim(true);
    let mut walked = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = vfs
            .readdirplus_limited(ROOT_INODE, offset, Some(23))
            .unwrap();
        assert!(page.len() <= 23);
        if page.is_empty() {
            break;
        }
        offset = page.last().unwrap().entry.cookie;
        walked.extend(page);
    }
    assert_eq!(walked, expected);

    // Mutate SQLite out-of-band behind HotCache's back to prove immediate follow-up
    // `getattr`, `lookup_with_name`, `open`, and `getxattr` hit RAM instead of SQLite.
    {
        let raw_conn = Connection::open(dir.path().join("meta.db")).unwrap();
        raw_conn
            .execute(
                "UPDATE inodes SET mode = ?1 WHERE inode IN (?2, ?3, ?4)",
                rusqlite::params![
                    0o777i64,
                    inline_attr.inode.0 as i64,
                    uni_attr.inode.0 as i64,
                    sub_attr.inode.0 as i64,
                ],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'SQLITE_SENTINEL' WHERE child_inode IN (?1, ?2)",
                rusqlite::params![inline_attr.inode.0 as i64, uni_attr.inode.0 as i64],
            )
            .unwrap();
    }

    // Immediate `getattr` hits HotCache (sees original modes, not sentinel 0o777).
    assert_eq!(vfs.getattr(inline_attr.inode).unwrap().mode, 0o640);
    assert_eq!(vfs.getattr(uni_attr.inode).unwrap().mode, 0o644);
    assert_eq!(vfs.getattr(sub_attr.inode).unwrap().mode, 0o750);

    // Immediate `lookup_with_name` hits HotCache with canonical spelling (case-insensitive & Unicode).
    let (hit_inline, hit_inline_name) = vfs.lookup_with_name(ROOT_INODE, b"alphafile.txt").unwrap();
    assert_eq!(hit_inline.inode, inline_attr.inode);
    assert_eq!(hit_inline.mode, 0o640);
    assert_eq!(hit_inline_name, "AlphaFile.TXT");

    let (hit_uni, hit_uni_name) = vfs
        .lookup_with_name(ROOT_INODE, "CAF\u{00c9}.MD".as_bytes())
        .unwrap();
    assert_eq!(hit_uni.inode, uni_attr.inode);
    assert_eq!(hit_uni_name, unicode_nfd);

    // `has_xattrs` populated accurately so `getxattr` does NOT falsely short-circuit with NoData.
    assert_eq!(vfs.getxattr(inline_attr.inode, b"user.tag").unwrap(), b"v1");
    assert!(matches!(
        vfs.getxattr(uni_attr.inode, b"user.tag"),
        Err(VfsError::NoData)
    ));

    // Inline file and symlink populated via `readdirplus_limited` read back cleanly.
    let open_inline = vfs.open(inline_attr.inode, OpenFlags::READ).unwrap();
    let inline_bytes = vfs.read(open_inline.fh, 0, 64).unwrap();
    vfs.release(open_inline.fh).unwrap();
    assert_eq!(inline_bytes, b"inline-body");
    assert_eq!(vfs.readlink(sym_attr.inode).unwrap(), b"AlphaFile.TXT");

    // Chunked file populated via `readdirplus_limited` reads back its exact full payload
    // (proving `inline_extents: None` falls back to extent lookup instead of returning zeros/EOF).
    let open_chunked = vfs.open(chunked_attr.inode, OpenFlags::READ).unwrap();
    let read_back = vfs
        .read(open_chunked.fh, 0, chunk_payload.len() as u32)
        .unwrap();
    vfs.release(open_chunked.fh).unwrap();
    assert_eq!(read_back, chunk_payload);

    // Restore DB rows before testing post-scan mutations & seqlock epoch rejection.
    {
        let raw_conn = Connection::open(dir.path().join("meta.db")).unwrap();
        raw_conn
            .execute(
                "UPDATE inodes SET mode = ?1 WHERE inode = ?2",
                rusqlite::params![0o640i64, inline_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE inodes SET mode = ?1 WHERE inode = ?2",
                rusqlite::params![0o644i64, uni_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE inodes SET mode = ?1 WHERE inode = ?2",
                rusqlite::params![0o750i64, sub_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = 'AlphaFile.TXT' WHERE child_inode = ?1",
                [inline_attr.inode.0 as i64],
            )
            .unwrap();
        raw_conn
            .execute(
                "UPDATE dentries SET name = ?1 WHERE child_inode = ?2",
                rusqlite::params![unicode_nfd, uni_attr.inode.0 as i64],
            )
            .unwrap();
    }

    // Snapshot epochs before a mutation, mutate via VFS, then assert stale epoch inserts abort!
    let stale_inode_epochs = vfs.hot_cache().snapshot_inode_epochs();
    let stale_dentry_epochs = vfs.hot_cache().snapshot_dentry_epochs();

    let updated = vfs
        .setattr(
            inline_attr.inode,
            SetAttr {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(updated.mode, 0o600);
    assert_eq!(vfs.getattr(inline_attr.inode).unwrap().mode, 0o600);

    let mut stale_cached = CachedInode::inline(inline_attr.clone(), 0);
    stale_cached.attr.mode = 0o777;
    assert!(
        !vfs.hot_cache().insert_inode_if_epoch_matches(
            inline_attr.inode,
            stale_cached,
            stale_inode_epochs[inode_shard(inline_attr.inode)],
        ),
        "stale epoch insert must abort after concurrent setattr"
    );
    assert_eq!(vfs.getattr(inline_attr.inode).unwrap().mode, 0o600);

    vfs.rename(ROOT_INODE, b"alphafile.txt", ROOT_INODE, b"Renamed.TXT")
        .unwrap();
    let stale_dentry = CachedDentryEntry::new(
        inline_attr.inode,
        NodeKind::RegularFile,
        "AlphaFile.TXT",
        "alphafile.txt",
    );
    assert!(
        !vfs.hot_cache().insert_dentry_if_epoch_matches(
            ROOT_INODE,
            "alphafile.txt",
            Some(stale_dentry),
            stale_dentry_epochs[dentry_shard(ROOT_INODE, "alphafile.txt")],
        ),
        "stale dentry epoch insert must abort after concurrent rename"
    );
    assert!(matches!(
        vfs.lookup_with_name(ROOT_INODE, b"alphafile.txt"),
        Err(VfsError::NotFound)
    ));
    let (_, new_name) = vfs.lookup_with_name(ROOT_INODE, b"renamed.txt").unwrap();
    assert_eq!(new_name, "Renamed.TXT");
}

#[test]
fn read_pool_16_thread_race_with_passive_and_quiesced_truncate() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Seed an inode with an xattr so reader threads always hit `ReadPool::checkout()`
    // (xattr reads bypass `HotCache`), saturating the <=8-connection pool with 16 threads.
    let (attr, fh) = vfs
        .create(ROOT_INODE, b"shared.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.release(fh.fh).unwrap();
    let expected_xattr = b"read-pool-race-value".to_vec();
    vfs.setxattr(
        attr.inode,
        b"user.probe",
        &expected_xattr,
        XattrFlags::Create,
    )
    .unwrap();

    let reader_count = 16usize;
    let start_barrier = Arc::new(Barrier::new(reader_count + 1));
    let stop = Arc::new(AtomicBool::new(false));
    let total_reads = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(reader_count);
    for _ in 0..reader_count {
        let vfs_r = Arc::clone(&vfs);
        let barrier_r = Arc::clone(&start_barrier);
        let stop_r = Arc::clone(&stop);
        let reads_r = Arc::clone(&total_reads);
        let expected_r = expected_xattr.clone();
        let inode = attr.inode;
        handles.push(thread::spawn(move || {
            barrier_r.wait();
            let mut local_reads = 0usize;
            while !stop_r.load(Ordering::Relaxed) {
                let got = vfs_r
                    .meta_store()
                    .get_xattr(inode, "user.probe")
                    .expect("concurrent ReadPool xattr read must succeed");
                assert_eq!(got, expected_r);
                local_reads += 1;
            }
            reads_r.fetch_add(local_reads, Ordering::Relaxed);
        }));
    }

    start_barrier.wait();

    // Race 12 rounds of WAL writes + unlocked PASSIVE + quiesced TRUNCATE against 16 readers.
    let mut prev_ts = 0i64;
    for round in 0..12usize {
        for j in 0..8usize {
            let name = format!("round_{round:02}_file_{j:02}.txt");
            let (f_attr, f_open) = vfs
                .create(ROOT_INODE, name.as_bytes(), 0o644, OpenFlags::WRITE, owner)
                .unwrap();
            vfs.write(f_open.fh, 0, b"wal-growth-payload").unwrap();
            vfs.release(f_open.fh).unwrap();
            vfs.setxattr(
                f_attr.inode,
                b"user.round",
                round.to_string().as_bytes(),
                XattrFlags::Create,
            )
            .unwrap();
        }
        let cp = vfs
            .meta_store()
            .checkpoint_truncate_quiesced()
            .expect("quiesced PASSIVE+TRUNCATE must complete cleanly without deadlock");
        assert_eq!(cp.busy, 0);
        assert_eq!(cp.log, cp.checkpointed);
        assert!(cp.checkpoint_ts_ns > prev_ts);
        prev_ts = cp.checkpoint_ts_ns;
    }

    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("reader thread must exit cleanly");
    }
    assert!(
        total_reads.load(Ordering::Relaxed) > reader_count,
        "all 16 concurrent readers must make progress across checkpoints"
    );
}

#[test]
fn existing_meta_db_gets_additive_partial_indexes_and_uses_indexed_plans() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("meta.db");
    let now_ns = 1_700_000_000_000_000_000i64;
    let conn = init_meta_db(
        &db_path,
        VolumeId::new_v4(),
        CasePolicy::Sensitive,
        now_ns,
        true,
    )
    .unwrap();

    // Simulate a pre-OPT-50 existing Volume by dropping all 5 additive indexes.
    let expected_indexes = [
        "idx_file_extents_chunk",
        "idx_pending_pin_propagations_root",
        "idx_chunks_pack_offset",
        "idx_packs_state_created",
        "idx_inodes_unlinked",
    ];
    for idx in expected_indexes {
        conn.execute(&format!("DROP INDEX {idx}"), []).unwrap();
    }
    drop(conn);

    // Reopening via `open_meta_db` must add all 5 indexes cleanly without errors.
    let migrated = open_meta_db(&db_path).unwrap();
    for idx in expected_indexes {
        let exists: bool = migrated
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
                [idx],
                |r| r.get(0),
            )
            .unwrap();
        assert!(exists, "expected additive index {idx} after open_meta_db");
    }

    let explain = |sql: &str| -> Vec<String> {
        let mut stmt = migrated
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };

    // 1. Mount-time O(1) inode count replacement must use PK seek (no full-table SCAN).
    let max_inode_plan = explain("SELECT COALESCE(MAX(inode), 0) FROM inodes");
    assert!(
        !max_inode_plan.iter().any(|l| l.starts_with("SCAN ")),
        "expected PK search for MAX(inode), got: {max_inode_plan:?}"
    );

    // 2. Mount-time orphan sweep uses partial index `idx_inodes_unlinked`.
    let unlinked_plan = explain("SELECT inode FROM inodes WHERE nlink = 0");
    assert!(
        unlinked_plan
            .iter()
            .any(|l| l.contains("idx_inodes_unlinked")),
        "expected idx_inodes_unlinked, got: {unlinked_plan:?}"
    );

    // 3. Pack read-around uses `idx_chunks_pack_offset` with zero temp B-tree sort.
    let pack_offset_plan = explain(
        "SELECT chunk_id, pack_offset, pack_enc_len, raw_len, compression, pinned_refcount > 0
         FROM chunks
         WHERE pack_id = X'0102030405060708090a0b0c0d0e0f10'
           AND pack_id IS NOT NULL
           AND refcount > 0
           AND pack_offset >= 0
           AND pack_offset < 1048576
         ORDER BY pack_offset ASC
         LIMIT 16",
    );
    assert!(
        pack_offset_plan
            .iter()
            .any(|l| l.contains("idx_chunks_pack_offset")),
        "expected idx_chunks_pack_offset, got: {pack_offset_plan:?}"
    );
    assert!(
        !pack_offset_plan.iter().any(|l| l.contains("TEMP B-TREE")),
        "unexpected temp B-tree sort in pack_offset_plan: {pack_offset_plan:?}"
    );

    // 4. `list_packs_by_state` uses `idx_packs_state_created` with zero temp B-tree sort.
    let packs_state_plan =
        explain("SELECT pack_id FROM packs WHERE state = 0 ORDER BY created_at_ns ASC");
    assert!(
        packs_state_plan
            .iter()
            .any(|l| l.contains("idx_packs_state_created")),
        "expected idx_packs_state_created, got: {packs_state_plan:?}"
    );
    assert!(
        !packs_state_plan.iter().any(|l| l.contains("TEMP B-TREE")),
        "unexpected temp B-tree sort in packs_state_plan: {packs_state_plan:?}"
    );

    // 5. Filtered `list_dirty_chunks` uses `idx_chunks_dirty`, `idx_pending_extents_chunk`,
    //    and `idx_file_extents_chunk`.
    let dirty_chunks_plan = explain(
        "SELECT c.chunk_id, c.raw_len
         FROM chunks c
         WHERE c.pack_id IS NULL
           AND (
               EXISTS (
                   SELECT 1 FROM pending_file_extents pfe
                   JOIN inodes i ON i.inode = pfe.inode
                   WHERE pfe.chunk_id = c.chunk_id AND i.nlink > 0
               )
               OR EXISTS (
                   SELECT 1 FROM file_extents fe
                   JOIN inodes i ON i.inode = fe.inode
                   WHERE fe.chunk_id = c.chunk_id AND i.nlink > 0
               )
           )",
    );
    assert!(
        dirty_chunks_plan
            .iter()
            .any(|l| l.contains("idx_chunks_dirty")),
        "expected idx_chunks_dirty, got: {dirty_chunks_plan:?}"
    );
    assert!(
        dirty_chunks_plan
            .iter()
            .any(|l| l.contains("idx_file_extents_chunk")),
        "expected idx_file_extents_chunk, got: {dirty_chunks_plan:?}"
    );
    assert!(
        dirty_chunks_plan
            .iter()
            .any(|l| l.contains("idx_pending_extents_chunk")),
        "expected idx_pending_extents_chunk, got: {dirty_chunks_plan:?}"
    );

    // 6. `pending_pin_propagations` lookup by `root_inode` uses `idx_pending_pin_propagations_root`.
    let pin_prop_plan = explain("DELETE FROM pending_pin_propagations WHERE root_inode = 42");
    assert!(
        pin_prop_plan
            .iter()
            .any(|l| l.contains("idx_pending_pin_propagations_root")),
        "expected idx_pending_pin_propagations_root, got: {pin_prop_plan:?}"
    );
}

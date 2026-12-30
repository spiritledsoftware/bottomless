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

fn chunk_id_u32(n: u32) -> ChunkId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    bytes[28..32].copy_from_slice(&n.wrapping_mul(2_654_435_761).to_le_bytes());
    ChunkId::from_bytes(bytes)
}

#[test]
fn batched_seal_pack_commit_promote_and_release_preserve_refcount_and_pin_parity_over_500_chunks() {
    use std::collections::{HashMap, HashSet};

    let dir = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let now_ns = clock.now_ns();
    let conn = init_meta_db(
        &dir.path().join("meta.db"),
        VolumeId::new_v4(),
        CasePolicy::Sensitive,
        now_ns,
        true,
    )
    .unwrap();
    drop(conn);

    type PinChangeLog = Arc<Mutex<Vec<(Vec<ChunkId>, Vec<ChunkId>)>>>;

    let dead_dirty_log: Arc<Mutex<Vec<ChunkId>>> = Arc::new(Mutex::new(Vec::new()));
    let pin_events: PinChangeLog = Arc::new(Mutex::new(Vec::new()));
    let dead_dirty_hook = dead_dirty_log.clone();
    let pin_events_hook = pin_events.clone();

    let hooks = HandleHooks {
        retain_if_open: Arc::new(|_| false),
        finish_delete: Arc::new(|_| {}),
        reserve_on_create: Arc::new(|_| {}),
        cancel_reservation: Arc::new(|_| {}),
        on_dead_dirty_chunks: Arc::new(move |dead| dead_dirty_hook.lock().extend(dead)),
        on_chunk_states_changed: Arc::new(|_, _, _| {}),
        on_chunk_pins_changed: Arc::new(move |pinned, unpinned| {
            pin_events_hook.lock().push((pinned, unpinned));
        }),
        on_pending_pin_state_changed: Arc::new(|_, _| {}),
    };

    let meta =
        MetaStore::open(dir.path(), Arc::new(HotCache::new()), hooks, clock.clone()).unwrap();
    let owner = PrincipalId { uid: 501, gid: 20 };

    let create_file = |name: &str| -> InodeId {
        match meta
            .submit(WriteOp::Create {
                parent: ROOT_INODE,
                name: name.into(),
                mode: 0o644,
                flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
                owner,
                now_ns,
            })
            .unwrap()
        {
            WriteOutcome::Created { entry, .. } => entry.attr.inode,
            _ => panic!("expected Created"),
        }
    };

    let f_pinned = create_file("pinned_big.bin");
    let f_unpinned = create_file("unpinned_big.bin");
    let f_partial = create_file("partial_multi_gen.bin");
    let f_partial_2 = create_file("partial_multi_gen_2.bin");
    let f_trunc = create_file("trunc_dirty.bin");
    meta.pin_inode(f_pinned, "/pinned_big.bin".into(), now_ns)
        .unwrap();

    // 1. Seal >500 chunks on `f_pinned` including a 5x deduplicated chunk and a sparse hole.
    let dup_cid = chunk_id_u32(99_999);
    let mut pinned_extents = Vec::with_capacity(560);
    let mut pinned_raw_lens = Vec::with_capacity(555);
    let mut offset = 0u64;
    for i in 0..550u32 {
        let cid = chunk_id_u32(i);
        pinned_extents.push(FileExtent {
            logical_offset: offset,
            length: 4096,
            chunk_id: Some(cid),
            chunk_offset: 0,
        });
        pinned_raw_lens.push((cid, 4096));
        offset += 4096;
    }
    for _ in 0..5 {
        pinned_extents.push(FileExtent {
            logical_offset: offset,
            length: 4096,
            chunk_id: Some(dup_cid),
            chunk_offset: 0,
        });
        offset += 4096;
    }
    pinned_raw_lens.push((dup_cid, 4096));
    // Sparse hole (`chunk_id: None`).
    pinned_extents.push(FileExtent {
        logical_offset: offset,
        length: 8192,
        chunk_id: None,
        chunk_offset: 0,
    });
    offset += 8192;

    meta.submit(WriteOp::SealChunks {
        inode: f_pinned,
        size: offset,
        mtime_ns: now_ns + 1,
        ctime_ns: now_ns + 1,
        now_ns: now_ns + 1,
        extents: pinned_extents,
        chunk_raw_lens: pinned_raw_lens,
        fdatasync_wal: false,
        mark_uncommitted: false,
    })
    .unwrap();

    // 2. Seal >500 chunks on `f_unpinned`: shares chunks 0..100 with `f_pinned` + 450 new chunks.
    let mut unpinned_extents = Vec::with_capacity(550);
    let mut unpinned_raw_lens = Vec::with_capacity(550);
    for idx in 0..550u32 {
        let cid = if idx < 100 {
            chunk_id_u32(idx)
        } else {
            chunk_id_u32(1_000 + idx)
        };
        unpinned_extents.push(FileExtent {
            logical_offset: u64::from(idx) * 4096,
            length: 4096,
            chunk_id: Some(cid),
            chunk_offset: 0,
        });
        unpinned_raw_lens.push((cid, 4096));
    }
    meta.submit(WriteOp::SealChunks {
        inode: f_unpinned,
        size: 550 * 4096,
        mtime_ns: now_ns + 2,
        ctime_ns: now_ns + 2,
        now_ns: now_ns + 2,
        extents: unpinned_extents,
        chunk_raw_lens: unpinned_raw_lens,
        fdatasync_wal: false,
        mark_uncommitted: false,
    })
    .unwrap();

    // 3. Seal 530 small 1-chunk files (>500 inodes in a single promotion batch!) plus a
    //    multi-generation file (`f_partial`: gen 1 packed, gen 2 stays dirty).
    let mut small_inodes = Vec::with_capacity(530);
    let mut create_small_ops = Vec::with_capacity(530);
    for i in 0..530u32 {
        create_small_ops.push(WriteOp::Create {
            parent: ROOT_INODE,
            name: format!("small_{i:04}.bin"),
            mode: 0o644,
            flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
            now_ns,
        });
    }
    for res in meta.submit_batch(create_small_ops) {
        match res.unwrap() {
            WriteOutcome::Created { entry, .. } => small_inodes.push(entry.attr.inode),
            _ => panic!("expected Created"),
        }
    }
    let mut small_seal_ops = Vec::with_capacity(530);
    let mut small_cids = Vec::with_capacity(530);
    for (i, &ino) in small_inodes.iter().enumerate() {
        let cid = chunk_id_u32(10_000 + i as u32);
        small_cids.push(cid);
        small_seal_ops.push(WriteOp::SealChunks {
            inode: ino,
            size: 4096,
            mtime_ns: now_ns + 3,
            ctime_ns: now_ns + 3,
            now_ns: now_ns + 3,
            extents: vec![FileExtent {
                logical_offset: 0,
                length: 4096,
                chunk_id: Some(cid),
                chunk_offset: 0,
            }],
            chunk_raw_lens: vec![(cid, 4096)],
            fdatasync_wal: false,
            mark_uncommitted: false,
        });
    }
    assert!(meta.submit_batch(small_seal_ops).iter().all(Result::is_ok));

    let partial_g1_cid = chunk_id_u32(20_001);
    let partial_g2_cid = chunk_id_u32(20_002);
    let partial2_g1_cid = chunk_id_u32(20_003);
    let partial2_g2_cid = chunk_id_u32(20_004);
    for (ino, g1_cid, g2_cid) in [
        (f_partial, partial_g1_cid, partial_g2_cid),
        (f_partial_2, partial2_g1_cid, partial2_g2_cid),
    ] {
        meta.submit(WriteOp::SealChunks {
            inode: ino,
            size: 4096,
            mtime_ns: now_ns + 4,
            ctime_ns: now_ns + 4,
            now_ns: now_ns + 4,
            extents: vec![FileExtent {
                logical_offset: 0,
                length: 4096,
                chunk_id: Some(g1_cid),
                chunk_offset: 0,
            }],
            chunk_raw_lens: vec![(g1_cid, 4096)],
            fdatasync_wal: false,
            mark_uncommitted: false,
        })
        .unwrap();
        meta.submit(WriteOp::SealChunks {
            inode: ino,
            size: 8192,
            mtime_ns: now_ns + 5,
            ctime_ns: now_ns + 5,
            now_ns: now_ns + 5,
            extents: vec![
                FileExtent {
                    logical_offset: 0,
                    length: 4096,
                    chunk_id: Some(g1_cid),
                    chunk_offset: 0,
                },
                FileExtent {
                    logical_offset: 4096,
                    length: 4096,
                    chunk_id: Some(g2_cid),
                    chunk_offset: 0,
                },
            ],
            chunk_raw_lens: vec![(g1_cid, 4096), (g2_cid, 4096)],
            fdatasync_wal: false,
            mark_uncommitted: false,
        })
        .unwrap();
    }

    // Verify pre-pack refcounts directly in SQLite.
    {
        let raw = open_meta_db(&dir.path().join("meta.db")).unwrap();
        let (rc, prc): (i64, i64) = raw
            .query_row(
                "SELECT refcount, pinned_refcount FROM chunks WHERE chunk_id = ?1",
                [dup_cid.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((rc, prc), (5, 5), "5x deduplicated pinned chunk refcounts");

        let (shared_rc, shared_prc): (i64, i64) = raw
            .query_row(
                "SELECT refcount, pinned_refcount FROM chunks WHERE chunk_id = ?1",
                [chunk_id_u32(42).as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (shared_rc, shared_prc),
            (2, 1),
            "chunk shared between pinned and unpinned files"
        );
    }

    // 4. Commit a Pack with >1,500 chunks (multi-batch `op_commit_pack` + >500-inode promotion)
    //    plus a stale/unreferenced chunk entry that must be ignored cleanly.
    let mut pack_entries = Vec::new();
    let mut pack_off = 0u64;
    let mut push_pack_entry = |cid: ChunkId| {
        pack_entries.push(PackChunkEntry {
            chunk_id: cid,
            pack_offset: pack_off,
            pack_enc_len: 4128,
            raw_len: 4096,
            compression: 0,
        });
        pack_off += 4128;
    };
    for i in 0..550u32 {
        push_pack_entry(chunk_id_u32(i));
    }
    push_pack_entry(dup_cid);
    for idx in 100..550u32 {
        push_pack_entry(chunk_id_u32(1_000 + idx));
    }
    for &cid in &small_cids {
        push_pack_entry(cid);
    }
    push_pack_entry(partial_g1_cid);
    push_pack_entry(partial2_g1_cid);
    // Non-existent chunk (simulates concurrent unlink during upload) + duplicate entry.
    push_pack_entry(chunk_id_u32(999_999));
    push_pack_entry(dup_cid);

    let expected_live_chunks = (550 + 1 + 450 + 530 + 2) as u64;
    let pack_id = PackId::new_v7();
    let commit_out = meta
        .commit_pack(CommitPackRequest {
            pack_id,
            created_epoch: 1,
            total_bytes: pack_off + 128,
            payload_raw_bytes: expected_live_chunks * 4096,
            created_at_ns: now_ns + 10,
            entries: pack_entries,
        })
        .unwrap();

    assert_eq!(commit_out.live_chunks, expected_live_chunks);
    assert_eq!(commit_out.live_raw_bytes, expected_live_chunks * 4096);
    assert_eq!(
        commit_out.packed_chunk_ids.len() as u64,
        expected_live_chunks
    );
    // f_pinned + f_unpinned + 530 small files + f_partial & f_partial_2 (gen 1) = 534 promoted.
    assert_eq!(commit_out.promoted_inodes.len(), 534);

    // Verify HotCache state after batched promotion.
    let cached_pinned = meta.get_inode(f_pinned).unwrap();
    assert!(!cached_pinned.has_pending);
    assert!(
        cached_pinned.inline_extents.is_none(),
        ">2-extent promoted file must not inline extents in HotCache"
    );
    let cached_small = meta.get_inode(small_inodes[512]).unwrap();
    assert!(!cached_small.has_pending);
    assert_eq!(
        cached_small.inline_extents.as_ref().map(|v| v.len()),
        Some(1),
        "1-extent promoted file must retain inline_extents in HotCache"
    );
    let cached_partial = meta.get_inode(f_partial).unwrap();
    assert!(
        cached_partial.has_pending,
        "partial promotion must keep has_pending=1 for newer dirty gen"
    );
    assert!(meta.get_inode(f_partial_2).unwrap().has_pending);
    assert_eq!(meta.read_extents(f_pinned).unwrap().len(), 556);

    // 5. Unlink `f_pinned`: releases >550 chunks (including 5x dup_cid and 100 shared chunks).
    pin_events.lock().clear();
    meta.submit(WriteOp::Unlink {
        parent: ROOT_INODE,
        name: "pinned_big.bin".into(),
        now_ns: now_ns + 20,
    })
    .unwrap();

    let unpinned_reported: HashSet<ChunkId> = pin_events
        .lock()
        .iter()
        .flat_map(|(_, unpinned)| unpinned.iter().copied())
        .collect();
    // Every unique chunk of f_pinned (550 + dup_cid = 551) must transition pinned -> unpinned.
    assert_eq!(unpinned_reported.len(), 551);
    assert!(unpinned_reported.contains(&dup_cid));
    assert!(unpinned_reported.contains(&chunk_id_u32(42)));

    // 451 exclusive chunks (100..550 + dup_cid) must be deleted; 100 shared chunks remain rc=1, prc=0.
    let expected_after_pinned_unlink = expected_live_chunks - 451;
    {
        let raw = open_meta_db(&dir.path().join("meta.db")).unwrap();
        let (pack_live_chunks, pack_live_bytes): (i64, i64) = raw
            .query_row(
                "SELECT live_chunks, live_raw_bytes FROM packs WHERE pack_id = ?1",
                [pack_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(pack_live_chunks as u64, expected_after_pinned_unlink);
        assert_eq!(pack_live_bytes as u64, expected_after_pinned_unlink * 4096);

        let dup_exists: bool = raw
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM chunks WHERE chunk_id = ?1)",
                [dup_cid.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !dup_exists,
            "5x deduplicated chunk must be deleted on unlink"
        );

        let (shared_rc, shared_prc): (i64, i64) = raw
            .query_row(
                "SELECT refcount, pinned_refcount FROM chunks WHERE chunk_id = ?1",
                [chunk_id_u32(42).as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((shared_rc, shared_prc), (1, 0));
    }

    // 6. Unlink `f_unpinned`: drops remaining 550 chunks (100 shared + 450 exclusive).
    meta.submit(WriteOp::Unlink {
        parent: ROOT_INODE,
        name: "unpinned_big.bin".into(),
        now_ns: now_ns + 21,
    })
    .unwrap();
    let expected_after_both = expected_after_pinned_unlink - 550;
    {
        let raw = open_meta_db(&dir.path().join("meta.db")).unwrap();
        let (pack_live_chunks, pack_live_bytes): (i64, i64) = raw
            .query_row(
                "SELECT live_chunks, live_raw_bytes FROM packs WHERE pack_id = ?1",
                [pack_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(pack_live_chunks as u64, expected_after_both);
        assert_eq!(pack_live_bytes as u64, expected_after_both * 4096);
    }

    // 7. Pending shrink (truncation) of >500 dirty chunks must reclaim truncated-away dirty chunks
    //    via batched `release_chunk_refs` while keeping surviving chunks alive.
    let mut trunc_extents_v1 = Vec::with_capacity(520);
    let mut trunc_lens_v1 = Vec::with_capacity(520);
    for i in 0..520u32 {
        let cid = chunk_id_u32(50_000 + i);
        trunc_extents_v1.push(FileExtent {
            logical_offset: u64::from(i) * 4096,
            length: 4096,
            chunk_id: Some(cid),
            chunk_offset: 0,
        });
        trunc_lens_v1.push((cid, 4096));
    }
    meta.submit(WriteOp::SealChunks {
        inode: f_trunc,
        size: 520 * 4096,
        mtime_ns: now_ns + 30,
        ctime_ns: now_ns + 30,
        now_ns: now_ns + 30,
        extents: trunc_extents_v1,
        chunk_raw_lens: trunc_lens_v1,
        fdatasync_wal: false,
        mark_uncommitted: false,
    })
    .unwrap();

    dead_dirty_log.lock().clear();
    let keep_cid = chunk_id_u32(50_000);
    meta.submit(WriteOp::SealChunks {
        inode: f_trunc,
        size: 4096,
        mtime_ns: now_ns + 31,
        ctime_ns: now_ns + 31,
        now_ns: now_ns + 31,
        extents: vec![FileExtent {
            logical_offset: 0,
            length: 4096,
            chunk_id: Some(keep_cid),
            chunk_offset: 0,
        }],
        chunk_raw_lens: vec![(keep_cid, 4096)],
        fdatasync_wal: false,
        mark_uncommitted: false,
    })
    .unwrap();

    let dead_set: HashSet<ChunkId> = dead_dirty_log.lock().iter().copied().collect();
    assert_eq!(
        dead_set.len(),
        519,
        "all 519 truncated-away dirty chunks must be reported dead"
    );
    assert!(!dead_set.contains(&keep_cid));
    let dirty_map: HashMap<ChunkId, u64> = meta.list_dirty_chunks().unwrap().into_iter().collect();
    assert!(dirty_map.contains_key(&keep_cid));
    assert!(!dirty_map.contains_key(&chunk_id_u32(50_519)));
}

#[test]
fn list_subtree_inodes_and_chunks_batches_over_500_files_hardlinks_and_cancellation() {
    use std::collections::{HashMap, HashSet};

    let (_dir, clock, meta, _syncs) = open_meta_with_sync_spy(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };
    let now_ns = clock.now_ns();

    let mkdir = |parent: InodeId, name: &str| -> InodeId {
        match meta
            .submit(WriteOp::Mkdir {
                parent,
                name: name.into(),
                mode: 0o755,
                owner,
                now_ns,
            })
            .unwrap()
        {
            WriteOutcome::Attr(entry) => entry.attr.inode,
            _ => panic!("expected Attr"),
        }
    };

    let subtree_root = mkdir(ROOT_INODE, "node_modules");
    let pkg_a = mkdir(subtree_root, "pkg_a");
    let pkg_a_nested = mkdir(pkg_a, "deep");
    let pkg_b = mkdir(subtree_root, "pkg_b");
    let _empty_dir = mkdir(subtree_root, "empty_sub");

    // Symlink inside subtree must be excluded from `file_inodes`.
    meta.submit(WriteOp::Symlink {
        parent: subtree_root,
        name: "link_to_a".into(),
        target: b"pkg_a".to_vec(),
        owner,
        now_ns,
    })
    .unwrap();

    // Create 560 regular files (> SQLITE_MAX_BATCH_PARAMS = 500) across nested dirs.
    let mut create_ops = Vec::with_capacity(560);
    let mut parents = Vec::with_capacity(560);
    for i in 0..560usize {
        let parent = match i % 3 {
            0 => pkg_a,
            1 => pkg_a_nested,
            _ => pkg_b,
        };
        parents.push((parent, format!("file_{i:04}.js")));
        create_ops.push(WriteOp::Create {
            parent,
            name: format!("file_{i:04}.js"),
            mode: 0o644,
            flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
            now_ns,
        });
    }
    let file_inodes: Vec<InodeId> = meta
        .submit_batch(create_ops)
        .into_iter()
        .map(|r| match r.unwrap() {
            WriteOutcome::Created { entry, .. } => entry.attr.inode,
            _ => panic!("expected Created"),
        })
        .collect();

    // Add a hardlink to file_0 inside pkg_b: subtree scan must visit the inode only once.
    meta.submit(WriteOp::Link {
        inode: file_inodes[0],
        new_parent: pkg_b,
        new_name: "hardlink_file_0.js".into(),
        now_ns,
    })
    .unwrap();

    // Seal all 560 files: share a deduplicated chunk across batch 1 (idx 10) and batch 2 (idx 540),
    // add a sparse hole on file 1, and pack the first 300 chunks so we mix committed + pending.
    let shared_across_batches = chunk_id_u32(77_777);
    let mut seal_ops = Vec::with_capacity(560);
    let mut expected_chunks: HashMap<ChunkId, (u64, bool, bool)> = HashMap::new();
    let mut to_pack = Vec::new();
    for (i, &ino) in file_inodes.iter().enumerate() {
        let cid = if i == 10 || i == 540 {
            shared_across_batches
        } else {
            chunk_id_u32(30_000 + i as u32)
        };
        let mut extents = vec![FileExtent {
            logical_offset: 0,
            length: 4096,
            chunk_id: Some(cid),
            chunk_offset: 0,
        }];
        let mut size = 4096u64;
        if i == 1 {
            extents.push(FileExtent {
                logical_offset: 4096,
                length: 4096,
                chunk_id: None,
                chunk_offset: 0,
            });
            size = 8192;
        }
        seal_ops.push(WriteOp::SealChunks {
            inode: ino,
            size,
            mtime_ns: now_ns + 1,
            ctime_ns: now_ns + 1,
            now_ns: now_ns + 1,
            extents,
            chunk_raw_lens: vec![(cid, 4096)],
            fdatasync_wal: false,
            mark_uncommitted: false,
        });
        let will_pack = i < 300 && cid != shared_across_batches;
        if will_pack {
            to_pack.push(cid);
        }
        expected_chunks
            .entry(cid)
            .or_insert((4096, will_pack, false));
    }
    assert!(meta.submit_batch(seal_ops).iter().all(Result::is_ok));

    // Pack first batch of chunks so those files move to committed `file_extents` while the rest
    // remain in `pending_file_extents`.
    let entries: Vec<PackChunkEntry> = to_pack
        .iter()
        .enumerate()
        .map(|(idx, &cid)| PackChunkEntry {
            chunk_id: cid,
            pack_offset: idx as u64 * 4128,
            pack_enc_len: 4128,
            raw_len: 4096,
            compression: 0,
        })
        .collect();
    meta.commit_pack(CommitPackRequest {
        pack_id: PackId::new_v7(),
        created_epoch: 1,
        total_bytes: entries.len() as u64 * 4128 + 64,
        payload_raw_bytes: entries.len() as u64 * 4096,
        created_at_ns: now_ns + 2,
        entries,
    })
    .unwrap();

    // Pin file 0 so its chunk has `is_pinned = true`.
    meta.pin_inode(
        file_inodes[0],
        "/node_modules/pkg_a/file_0000.js".into(),
        now_ns + 3,
    )
    .unwrap();
    expected_chunks.get_mut(&chunk_id_u32(30_000)).unwrap().2 = true;

    let (scanned_inodes, scanned_chunks) =
        meta.list_subtree_inodes_and_chunks(subtree_root).unwrap();
    let scanned_inode_set: HashSet<InodeId> = scanned_inodes.iter().copied().collect();
    assert_eq!(scanned_inodes.len(), 560);
    assert_eq!(
        scanned_inode_set.len(),
        560,
        "hardlinked file must be deduplicated"
    );
    assert_eq!(scanned_chunks.len(), expected_chunks.len());
    for info in &scanned_chunks {
        let &(exp_len, exp_packed, exp_pinned) = expected_chunks
            .get(&info.chunk_id)
            .expect("unexpected chunk in subtree scan");
        assert_eq!(info.raw_len, exp_len);
        assert_eq!(info.is_packed, exp_packed);
        assert_eq!(info.is_pinned, exp_pinned);
    }

    // Cancellation flag must abort cleanly with `WouldBlock`.
    let cancelled = AtomicBool::new(true);
    assert!(matches!(
        meta.list_subtree_inodes_and_chunks_cancellable(subtree_root, &cancelled),
        Err(VfsError::WouldBlock)
    ));

    // Delete the entire subtree and verify zero remaining files or leaked chunks.
    let mut unlink_ops = Vec::with_capacity(parents.len() + 2);
    unlink_ops.push(WriteOp::Unlink {
        parent: pkg_b,
        name: "hardlink_file_0.js".into(),
        now_ns: now_ns + 10,
    });
    unlink_ops.push(WriteOp::Unlink {
        parent: subtree_root,
        name: "link_to_a".into(),
        now_ns: now_ns + 10,
    });
    for (parent, name) in parents {
        unlink_ops.push(WriteOp::Unlink {
            parent,
            name,
            now_ns: now_ns + 10,
        });
    }
    assert!(meta.submit_batch(unlink_ops).iter().all(Result::is_ok));

    let rmdir_ops = vec![
        WriteOp::Rmdir {
            parent: pkg_a,
            name: "deep".into(),
            now_ns: now_ns + 11,
        },
        WriteOp::Rmdir {
            parent: subtree_root,
            name: "pkg_a".into(),
            now_ns: now_ns + 11,
        },
        WriteOp::Rmdir {
            parent: subtree_root,
            name: "pkg_b".into(),
            now_ns: now_ns + 11,
        },
        WriteOp::Rmdir {
            parent: subtree_root,
            name: "empty_sub".into(),
            now_ns: now_ns + 11,
        },
        WriteOp::Rmdir {
            parent: ROOT_INODE,
            name: "node_modules".into(),
            now_ns: now_ns + 11,
        },
    ];
    assert!(meta.submit_batch(rmdir_ops).iter().all(Result::is_ok));
    assert!(matches!(
        meta.list_subtree_inodes_and_chunks(subtree_root),
        Err(VfsError::NotFound)
    ));
    assert!(meta.list_dirty_chunks().unwrap().is_empty());
}

#[test]
fn savepoint_bl_op_rollback_isolates_failed_ops_and_releases_delete_guards() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let now_ns = clock.now_ns();
    let conn = init_meta_db(
        &dir.path().join("meta.db"),
        VolumeId::new_v4(),
        CasePolicy::Sensitive,
        now_ns,
        true,
    )
    .unwrap();
    drop(conn);

    let retained_calls: Arc<Mutex<Vec<InodeId>>> = Arc::new(Mutex::new(Vec::new()));
    let finished_deletes: Arc<Mutex<Vec<InodeId>>> = Arc::new(Mutex::new(Vec::new()));
    let rc_hook = retained_calls.clone();
    let fd_hook = finished_deletes.clone();

    let hooks = HandleHooks {
        retain_if_open: Arc::new(move |inode| {
            rc_hook.lock().push(inode);
            false
        }),
        finish_delete: Arc::new(move |inode| {
            fd_hook.lock().push(inode);
        }),
        reserve_on_create: Arc::new(|_| {}),
        cancel_reservation: Arc::new(|_| {}),
        on_dead_dirty_chunks: Arc::new(|_| {}),
        on_chunk_states_changed: Arc::new(|_, _, _| {}),
        on_chunk_pins_changed: Arc::new(|_, _| {}),
        on_pending_pin_state_changed: Arc::new(|_, _| {}),
    };

    let meta =
        MetaStore::open(dir.path(), Arc::new(HotCache::new()), hooks, clock.clone()).unwrap();
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Seed a non-empty directory and three files.
    let dir_ino = match meta
        .submit(WriteOp::Mkdir {
            parent: ROOT_INODE,
            name: "nonempty".into(),
            mode: 0o755,
            owner,
            now_ns,
        })
        .unwrap()
    {
        WriteOutcome::Attr(e) => e.attr.inode,
        _ => panic!("expected Attr"),
    };
    let f1 = match meta
        .submit(WriteOp::Create {
            parent: ROOT_INODE,
            name: "del1.txt".into(),
            mode: 0o644,
            flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
            now_ns,
        })
        .unwrap()
    {
        WriteOutcome::Created { entry, .. } => entry.attr.inode,
        _ => panic!("expected Created"),
    };
    let f2 = match meta
        .submit(WriteOp::Create {
            parent: ROOT_INODE,
            name: "del2.txt".into(),
            mode: 0o644,
            flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
            now_ns,
        })
        .unwrap()
    {
        WriteOutcome::Created { entry, .. } => entry.attr.inode,
        _ => panic!("expected Created"),
    };
    let keep = match meta
        .submit(WriteOp::Create {
            parent: dir_ino,
            name: "inside.txt".into(),
            mode: 0o644,
            flags: OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
            now_ns,
        })
        .unwrap()
    {
        WriteOutcome::Created { entry, .. } => entry.attr.inode,
        _ => panic!("expected Created"),
    };

    // Non-delete ops must never invoke `retain_if_open` or `finish_delete`.
    assert!(retained_calls.lock().is_empty());
    assert!(finished_deletes.lock().is_empty());

    // Mixed multi-op batch: valid non-delete, valid delete, two failing ops that must roll back
    // to `SAVEPOINT bl_op`, and a final valid delete.
    let results = meta.submit_batch(vec![
        WriteOp::WriteInline {
            inode: keep,
            offset: 0,
            append: false,
            data: b"kept".to_vec(),
            now_ns: now_ns + 1,
            preserve_mtime: false,
        },
        WriteOp::Unlink {
            parent: ROOT_INODE,
            name: "del1.txt".into(),
            now_ns: now_ns + 2,
        },
        WriteOp::Rmdir {
            parent: ROOT_INODE,
            name: "nonempty".into(),
            now_ns: now_ns + 3,
        },
        WriteOp::Rename {
            parent: dir_ino,
            name: "inside.txt".into(),
            new_parent: ROOT_INODE,
            new_name: "del2.txt".into(),
            no_replace: true,
            now_ns: now_ns + 4,
        },
        WriteOp::Unlink {
            parent: ROOT_INODE,
            name: "del2.txt".into(),
            now_ns: now_ns + 5,
        },
    ]);

    assert!(results[0].is_ok());
    assert!(results[1].is_ok());
    assert!(matches!(results[2], Err(VfsError::NotEmpty)));
    assert!(matches!(results[3], Err(VfsError::AlreadyExists)));
    assert!(results[4].is_ok());

    assert_eq!(meta.read_inline_payload(keep).unwrap(), b"kept");
    assert_eq!(meta.lookup_dentry(ROOT_INODE, "del1.txt").unwrap(), None);
    assert_eq!(meta.lookup_dentry(ROOT_INODE, "del2.txt").unwrap(), None);
    assert_eq!(
        meta.lookup_dentry(dir_ino, "inside.txt").unwrap(),
        Some((keep, NodeKind::RegularFile))
    );
    assert_eq!(*finished_deletes.lock(), vec![f1, f2]);

    // Single-op fast path: valid delete releases its guard, failing delete does not leak.
    finished_deletes.lock().clear();
    assert!(matches!(
        meta.submit(WriteOp::Unlink {
            parent: ROOT_INODE,
            name: "missing.txt".into(),
            now_ns: now_ns + 6,
        }),
        Err(VfsError::NotFound)
    ));
    assert!(finished_deletes.lock().is_empty());

    meta.submit(WriteOp::Unlink {
        parent: dir_ino,
        name: "inside.txt".into(),
        now_ns: now_ns + 7,
    })
    .unwrap();
    assert_eq!(*finished_deletes.lock(), vec![keep]);
}

#[test]
fn readdirplus_hot_cache_serves_warm_pages_with_exact_eof_and_stays_consistent_on_mutations() {
    let (_dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let sub = vfs.mkdir(ROOT_INODE, b"sub", 0o755, owner).unwrap();
    let mut created = Vec::new();
    for i in 0..4usize {
        let name = format!("f{i}.txt");
        let (attr, open) = vfs
            .create(sub.inode, name.as_bytes(), 0o644, OpenFlags::WRITE, owner)
            .unwrap();
        vfs.release(open.fh).unwrap();
        created.push(attr);
    }

    // Clear caches so the first `readdirplus_page` misses SQLite and warms dir_shards + inode_shards.
    vfs.hot_cache().trim(true);
    let cold_page = vfs.readdirplus_page(sub.inode, 0, Some(4)).unwrap();
    assert_eq!(cold_page.entries.len(), 4);
    assert!(cold_page.eof, "exact-multiple page must report eof=true");
    assert_ne!(cold_page.verifier, 0);
    assert!(
        vfs.hot_cache().get_dir_listing(sub.inode).is_some(),
        "offset=0 && eof readdirplus_page must warm dir_shards"
    );

    // Warm hit must serve directly from HotCache (dir_shards + inode_shards) with zero cache misses.
    let misses_before = vfs.metrics().snapshot().hot_cache_misses;
    let warm_p1 = vfs.readdirplus_page(sub.inode, 0, Some(2)).unwrap();
    assert_eq!(warm_p1.entries.len(), 2);
    assert!(!warm_p1.eof);
    assert_eq!(warm_p1.verifier, cold_page.verifier);
    let warm_p2 = vfs
        .readdirplus_page(
            sub.inode,
            warm_p1.entries.last().unwrap().entry.cookie,
            Some(2),
        )
        .unwrap();
    assert_eq!(warm_p2.entries.len(), 2);
    assert!(
        warm_p2.eof,
        "final exact-multiple warm page must report eof=true"
    );
    assert_eq!(warm_p2.verifier, cold_page.verifier);
    assert_eq!(
        vfs.metrics().snapshot().hot_cache_misses,
        misses_before,
        "warm readdirplus_page must not miss HotCache"
    );

    // Child metadata mutation (setattr + setxattr) must be immediately visible through warm dir_shards.
    vfs.setattr(
        created[0].inode,
        SetAttr {
            mode: Some(0o600),
            ..Default::default()
        },
    )
    .unwrap();
    vfs.setxattr(created[0].inode, b"user.tag", b"v1", XattrFlags::Create)
        .unwrap();
    let after_attr = vfs.readdirplus_page(sub.inode, 0, Some(4)).unwrap();
    let f0 = after_attr
        .entries
        .iter()
        .find(|e| e.entry.inode == created[0].inode)
        .unwrap();
    assert_eq!(f0.attr.mode, 0o600);
    assert!(f0.has_xattrs);

    // Evicting one child inode forces SQLite fallback cleanly without stale data.
    vfs.hot_cache().invalidate_inode(created[1].inode);
    let after_evict = vfs.readdirplus_page(sub.inode, 0, Some(4)).unwrap();
    assert_eq!(after_evict.entries.len(), 4);
    assert!(after_evict.eof);

    // Directory mutation (unlink + create) invalidates dir_shards and advances verifier.
    clock.advance_ns(1_000_000_000);
    vfs.unlink(sub.inode, b"f3.txt").unwrap();
    let after_unlink = vfs.readdirplus_page(sub.inode, 0, Some(4)).unwrap();
    assert_eq!(after_unlink.entries.len(), 3);
    assert!(after_unlink.eof);
    assert_ne!(after_unlink.verifier, cold_page.verifier);
    assert!(
        after_unlink
            .entries
            .iter()
            .all(|e| e.entry.name != "f3.txt")
    );
}

#[test]
fn warm_lookup_dentry_skips_parent_inode_while_preserving_non_dir_checks() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let sub = vfs.mkdir(ROOT_INODE, b"dir", 0o755, owner).unwrap();
    let (file, open) = vfs
        .create(sub.inode, b"child.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.release(open.fh).unwrap();
    let link = vfs.symlink(sub.inode, b"sym", b"child.txt", owner).unwrap();

    // Warm both positive (`child.txt`) and negative (`missing.txt`) dentries under `sub`.
    assert_eq!(
        vfs.lookup(sub.inode, b"child.txt").unwrap().inode,
        file.inode
    );
    assert!(matches!(
        vfs.lookup(sub.inode, b"missing.txt"),
        Err(VfsError::NotFound)
    ));

    // Evict `sub` from `inode_cache` (without touching `dentry_shards`), then verify warm
    // `lookup` and `lookup_with_name` succeed without fetching `sub` back into `inode_cache`.
    vfs.hot_cache().invalidate_inode(sub.inode);
    assert!(vfs.hot_cache().get_inode(sub.inode).is_none());

    assert_eq!(
        vfs.lookup(sub.inode, b"child.txt").unwrap().inode,
        file.inode
    );
    let (looked, canonical) = vfs.lookup_with_name(sub.inode, b"child.txt").unwrap();
    assert_eq!(looked.inode, file.inode);
    assert_eq!(canonical, "child.txt");
    assert!(matches!(
        vfs.lookup(sub.inode, b"missing.txt"),
        Err(VfsError::NotFound)
    ));
    assert!(
        vfs.hot_cache().get_inode(sub.inode).is_none(),
        "warm lookup_dentry hits must not fetch parent inode into HotCache"
    );

    // Non-directory parents (regular file and symlink) must still return NotDirectory,
    // and nonexistent parents must still return NotFound.
    assert!(matches!(
        vfs.lookup(file.inode, b"anything"),
        Err(VfsError::NotDirectory)
    ));
    assert!(matches!(
        vfs.lookup_with_name(file.inode, b"anything"),
        Err(VfsError::NotDirectory)
    ));
    assert!(matches!(
        vfs.lookup(link.inode, b"anything"),
        Err(VfsError::NotDirectory)
    ));
    assert!(matches!(
        vfs.lookup(InodeId(999_999), b"anything"),
        Err(VfsError::NotFound)
    ));

    // After unlinking children and removing `sub`, lookups under `sub` return NotFound.
    vfs.unlink(sub.inode, b"child.txt").unwrap();
    vfs.unlink(sub.inode, b"sym").unwrap();
    vfs.rmdir(ROOT_INODE, b"dir").unwrap();
    assert!(matches!(
        vfs.lookup(sub.inode, b"child.txt"),
        Err(VfsError::NotFound)
    ));
    assert!(matches!(
        vfs.lookup(sub.inode, b"missing.txt"),
        Err(VfsError::NotFound)
    ));
}

#[test]
fn fsmonitor_ring_tracks_mutations_renames_prefixes_overflow_and_restart() {
    let (dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let meta = vfs.meta_store();
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };

    // Unknown/initial token requests a trivial full rescan and returns the current session token.
    let init = meta.fsmonitor_since(None, None);
    assert!(init.trivial_rescan);
    assert!(init.paths.is_empty());
    let mut tok = init.token;

    // Querying again with no changes returns trivial_rescan = false and empty paths.
    let idle = meta.fsmonitor_since(Some(&tok), None);
    assert!(!idle.trivial_rescan);
    assert!(idle.paths.is_empty());
    assert_eq!(idle.token, tok);

    // Create nested repo + outside file, edit, setattr, rename file, rename dir with child, delete.
    let repo_dir = vfs.mkdir(ROOT_INODE, b"repo", 0o755, owner).unwrap().inode;
    let src_dir = vfs.mkdir(repo_dir, b"src", 0o755, owner).unwrap().inode;
    let (a_attr, a_open) = vfs
        .create(src_dir, b"a.rs", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(a_open.fh, 0, b"fn main() {}").unwrap();
    vfs.release(a_open.fh).unwrap();
    vfs.setattr(
        a_attr.inode,
        SetAttr {
            mode: Some(0o600),
            ..Default::default()
        },
    )
    .unwrap();
    let (_out_attr, out_open) = vfs
        .create(ROOT_INODE, b"outside.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.release(out_open.fh).unwrap();

    // Failed unlink must not pollute the ring.
    assert!(matches!(
        vfs.unlink(repo_dir, b"does-not-exist"),
        Err(VfsError::NotFound)
    ));

    // Prefix-scoped query for nested `repo` strips `repo/` and excludes `outside.txt`.
    let snap_repo = meta.fsmonitor_since(Some(&tok), Some("repo"));
    assert!(!snap_repo.trivial_rescan);
    assert!(snap_repo.paths.contains(&"src".to_owned()));
    assert!(snap_repo.paths.contains(&"src/a.rs".to_owned()));
    assert!(!snap_repo.paths.iter().any(|p| p.contains("outside.txt")));
    assert!(!snap_repo.paths.iter().any(|p| p.contains("does-not-exist")));

    // Volume-root query includes `outside.txt` and `repo/src/a.rs`.
    let snap_root = meta.fsmonitor_since(Some(&tok), None);
    assert!(!snap_root.trivial_rescan);
    assert!(snap_root.paths.contains(&"outside.txt".to_owned()));
    assert!(snap_root.paths.contains(&"repo/src/a.rs".to_owned()));
    tok = snap_root.token;

    // File rename records both old and new paths; directory rename records old/new dir + descendants.
    vfs.rename(src_dir, b"a.rs", src_dir, b"b.rs").unwrap();
    vfs.rename(repo_dir, b"src", repo_dir, b"lib").unwrap();
    vfs.unlink(ROOT_INODE, b"outside.txt").unwrap();

    let snap_rename = meta.fsmonitor_since(Some(&tok), Some("repo"));
    assert!(!snap_rename.trivial_rescan);
    assert!(snap_rename.paths.contains(&"src/a.rs".to_owned()));
    assert!(snap_rename.paths.contains(&"src/b.rs".to_owned()));
    assert!(snap_rename.paths.contains(&"src".to_owned()));
    assert!(snap_rename.paths.contains(&"lib".to_owned()));
    assert!(snap_rename.paths.contains(&"lib/b.rs".to_owned()));

    let snap_del = meta.fsmonitor_since(Some(&tok), None);
    assert!(snap_del.paths.contains(&"outside.txt".to_owned()));
    tok = snap_del.token;

    // Ring overflow forces trivial_rescan = true.
    meta.set_fsmonitor_ring_capacity(4);
    for i in 0..8 {
        let name = format!("f{i}.txt");
        let (_attr, fh) = vfs
            .create(repo_dir, name.as_bytes(), 0o644, OpenFlags::WRITE, owner)
            .unwrap();
        vfs.release(fh.fh).unwrap();
    }
    let overflow = meta.fsmonitor_since(Some(&tok), Some("repo"));
    assert!(overflow.trivial_rescan);
    assert!(overflow.paths.is_empty());
    let fresh_tok = overflow.token;

    // Reopening MetaStore (daemon restart) mints a new session_id -> prior token triggers rescan.
    drop(vfs);
    let reopened = LocalVfs::open(dir.path(), clock).unwrap();
    let after_restart = reopened
        .meta_store()
        .fsmonitor_since(Some(&fresh_tok), None);
    assert!(after_restart.trivial_rescan);
    assert!(after_restart.paths.is_empty());
    assert_ne!(after_restart.token, fresh_tok);
}

#[test]
fn fsmonitor_reports_staged_chunked_and_pending_inline_edits_before_seal() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let volume_id = VolumeId::new_v4();
    let conn = init_meta_db(
        &dir.path().join("meta.db"),
        volume_id,
        CasePolicy::Sensitive,
        clock.now_ns(),
        true,
    )
    .unwrap();
    drop(conn);

    // Default `LocalVfs::open` uses the 3s `DEFAULT_SEAL_DEBOUNCE_NS` delay so staged writes
    // and staged truncates stay unsealed until debounce expires.
    let vfs = LocalVfs::open(dir.path(), clock).unwrap();
    let meta = vfs.meta_store();
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };

    let repo_dir = vfs.mkdir(ROOT_INODE, b"repo", 0o755, owner).unwrap().inode;

    // Seed and seal a chunked (> 4 KiB) file and a small inline file.
    let (big_attr, big_open) = vfs
        .create(repo_dir, b"big.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(big_open.fh, 0, &vec![0xAA; 16 * 1024]).unwrap();
    vfs.release(big_open.fh).unwrap();
    vfs.seal_all_now().unwrap();

    let (small_attr, small_open) = vfs
        .create(repo_dir, b"small.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(small_open.fh, 0, b"hello").unwrap();
    vfs.release(small_open.fh).unwrap();

    // Capture a clean token after initial setup.
    let mut tok = meta.fsmonitor_current_token();
    let idle = meta.fsmonitor_since(Some(&tok), Some("repo"));
    assert!(!idle.trivial_rescan);
    assert!(idle.paths.is_empty());

    // 1. Edit existing chunked (> 4 KiB) file without fsync/release/seal -> must appear immediately.
    let edit_open = vfs.open(big_attr.inode, OpenFlags::WRITE).unwrap();
    vfs.write(edit_open.fh, 0, b"patch").unwrap();
    let after_chunked_write = meta.fsmonitor_since(Some(&tok), Some("repo"));
    assert!(!after_chunked_write.trivial_rescan);
    assert!(
        after_chunked_write.paths.contains(&"big.bin".to_owned()),
        "staged chunked edit must appear before seal: {:?}",
        after_chunked_write.paths
    );
    vfs.release(edit_open.fh).unwrap();
    tok = meta.fsmonitor_current_token();

    // 2. Staged truncate (setattr size) on existing chunked file -> must appear immediately before seal.
    vfs.setattr(
        big_attr.inode,
        SetAttr {
            size: Some(8 * 1024),
            ..Default::default()
        },
    )
    .unwrap();
    let after_truncate = meta.fsmonitor_since(Some(&tok), Some("repo"));
    assert!(!after_truncate.trivial_rescan);
    assert!(
        after_truncate.paths.contains(&"big.bin".to_owned()),
        "staged truncate must appear before seal: {:?}",
        after_truncate.paths
    );
    tok = after_truncate.token;

    // 3. PendingInline write on existing inline file before release/fsync -> must appear immediately.
    let inline_open = vfs.open(small_attr.inode, OpenFlags::WRITE).unwrap();
    vfs.write(inline_open.fh, 0, b"world").unwrap();
    let after_inline_write = meta.fsmonitor_since(Some(&tok), Some("repo"));
    assert!(!after_inline_write.trivial_rescan);
    assert!(
        after_inline_write.paths.contains(&"small.txt".to_owned()),
        "PendingInline edit must appear before flush/release: {:?}",
        after_inline_write.paths
    );
    vfs.release(inline_open.fh).unwrap();
}

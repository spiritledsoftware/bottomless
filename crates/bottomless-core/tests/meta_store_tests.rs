use std::borrow::Cow;
use std::sync::Arc;

use bottomless_core::bpack::{PackChunkEntry, PackId};
use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::{ChunkId, VolumeId};
use bottomless_core::db::init_meta_db;
use bottomless_core::hot_cache::HotCache;
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::meta_store::{
    CommitPackRequest, HandleHooks, MAX_GROUP_COMMIT_BATCH, MetaStore, WriteOp, WriteOutcome,
};
use bottomless_core::vfs::{
    CasePolicy, FileExtent, InodeId, NodeKind, OpenFlags, PrincipalId, ROOT_INODE, Vfs, VfsError,
    fold_filename, fold_filename_cow,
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

    // HotCache stores Some(canonical) only when name != name_folded, and None when identical.
    let cached_readme = ci
        .hot_cache()
        .get_dentry(ROOT_INODE, "readme.md")
        .flatten()
        .expect("README.md cached on create");
    assert_eq!(cached_readme.inode, readme_attr.inode);
    assert_eq!(cached_readme.canonical_name.as_deref(), Some("README.md"));

    let cached_lower = ci
        .hot_cache()
        .get_dentry(ROOT_INODE, "lower.txt")
        .flatten()
        .expect("lower.txt cached on create");
    assert_eq!(cached_lower.inode, lower_attr.inode);
    assert_eq!(cached_lower.canonical_name, None);

    // Cold `lookup` (not `lookup_with_name`) must still populate HotCache with canonical names.
    ci.hot_cache().trim(true);
    assert!(ci.hot_cache().get_dentry(ROOT_INODE, "readme.md").is_none());
    assert_eq!(
        ci.lookup(ROOT_INODE, b"rEaDmE.mD").unwrap().inode,
        readme_attr.inode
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
                "UPDATE dentries SET name = 'SQLITE_SENTINEL_UNI' WHERE child_inode = ?1",
                [uni_attr.inode.0 as i64],
            )
            .unwrap();
    }
    let (hit_attr, hit_name) = ci.lookup_with_name(ROOT_INODE, b"ReAdMe.Md").unwrap();
    assert_eq!(hit_attr.inode, readme_attr.inode);
    assert_eq!(hit_name, "README.md");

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
    assert_eq!(
        ci.hot_cache()
            .get_dentry(ROOT_INODE, "readme.md")
            .flatten()
            .unwrap()
            .canonical_name
            .as_deref(),
        Some("ReadMe.MD")
    );

    // Case-only rename to exact folded spelling clears optional canonical_name to None.
    ci.rename(ROOT_INODE, b"ReadMe.MD", ROOT_INODE, b"readme.md")
        .unwrap();
    assert_eq!(
        ci.lookup_with_name(ROOT_INODE, b"README.md").unwrap().1,
        "readme.md"
    );
    assert_eq!(
        ci.hot_cache()
            .get_dentry(ROOT_INODE, "readme.md")
            .flatten()
            .unwrap()
            .canonical_name,
        None
    );

    // Cross-name rename invalidates old folded key (negative cache) and populates new key.
    ci.rename(ROOT_INODE, b"readme.md", ROOT_INODE, b"Guide.TXT")
        .unwrap();
    assert!(matches!(
        ci.lookup_with_name(ROOT_INODE, b"readme.md"),
        Err(VfsError::NotFound)
    ));
    assert_eq!(
        ci.hot_cache().get_dentry(ROOT_INODE, "readme.md"),
        Some(None)
    );
    let (renamed_attr, renamed_name) = ci.lookup_with_name(ROOT_INODE, b"guide.txt").unwrap();
    assert_eq!(renamed_attr.inode, readme_attr.inode);
    assert_eq!(renamed_name, "Guide.TXT");

    // Unlink invalidates HotCache to negative hit.
    ci.unlink(ROOT_INODE, b"guide.txt").unwrap();
    assert!(matches!(
        ci.lookup_with_name(ROOT_INODE, b"Guide.TXT"),
        Err(VfsError::NotFound)
    ));
    assert_eq!(
        ci.hot_cache().get_dentry(ROOT_INODE, "guide.txt"),
        Some(None)
    );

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

    // Sensitive ASCII preserves byte-identical canonical_name == None.
    assert_eq!(
        cs.hot_cache()
            .get_dentry(ROOT_INODE, "MixedCase.rs")
            .flatten()
            .unwrap()
            .canonical_name,
        None
    );
    assert_eq!(
        cs.lookup_with_name(ROOT_INODE, b"MixedCase.rs")
            .unwrap()
            .0
            .inode,
        ascii_attr.inode
    );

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
    assert_eq!(
        cs.hot_cache()
            .get_dentry(ROOT_INODE, nfc)
            .flatten()
            .unwrap()
            .canonical_name,
        None
    );

    // Directory & symlink canonical names are also cached properly on mkdir/symlink.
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
fn fold_filename_cow_zero_alloc_and_adr0006_parity() {
    // 1. Zero-allocation Cow::Borrowed guarantees on ASCII fast paths.
    for ascii in [
        "readme.md",
        "README.md",
        "Mixed_Case-123.rs",
        ".metadata_never_index",
    ] {
        let cow = fold_filename_cow(ascii, CasePolicy::Sensitive);
        assert!(
            matches!(cow, Cow::Borrowed(s) if std::ptr::eq(s.as_ptr(), ascii.as_ptr())),
            "Sensitive ASCII {ascii:?} must borrow without allocating"
        );
    }
    for lower_ascii in ["readme.md", "foo_bar-09.txt", ".gitignore", "12345"] {
        let cow = fold_filename_cow(lower_ascii, CasePolicy::Insensitive);
        assert!(
            matches!(cow, Cow::Borrowed(s) if std::ptr::eq(s.as_ptr(), lower_ascii.as_ptr())),
            "Insensitive lowercase ASCII {lower_ascii:?} must borrow without allocating"
        );
    }
    let mixed = fold_filename_cow("ReadMe.MD", CasePolicy::Insensitive);
    assert!(matches!(mixed, Cow::Owned(ref s) if s == "readme.md"));

    // 2. Exact ADR-0006 parity against reference NFC + Unicode CaseFolding (C+S) + NFC.
    let mapper = CaseMapper::new();
    let samples = [
        "plain.txt",
        "UPPER.TXT",
        "MiXeD_123.rs",
        "cafe\u{0301}.txt",         // NFD
        "caf\u{00e9}.txt",          // NFC
        "CAFE\u{0301}.txt",         // uppercase NFD
        "CAF\u{00c9}.txt",          // uppercase NFC
        "Stra\u{00df}e",            // German sharp s (stays ß under simple folding)
        "STRA\u{1e9e}E",            // Capital sharp S (U+1E9E -> ß under simple folding)
        "\u{03a3}\u{03c3}\u{03c2}", // Greek Sigma / sigma / final sigma
        "\u{0416}\u{0436}",         // Cyrillic Zhe
        "\u{0130}stanbul",          // Latin Capital Letter I With Dot Above
        "日本語ファイル.txt",
        "rust_🦀_file",
    ];

    for sample in samples {
        let ref_sensitive: String = sample.nfc().collect();
        let ref_insensitive: String = sample.nfc().map(|c| mapper.simple_fold(c)).nfc().collect();

        assert_eq!(
            fold_filename_cow(sample, CasePolicy::Sensitive).as_ref(),
            ref_sensitive
        );
        assert_eq!(fold_filename(sample, CasePolicy::Sensitive), ref_sensitive);

        assert_eq!(
            fold_filename_cow(sample, CasePolicy::Insensitive).as_ref(),
            ref_insensitive
        );
        assert_eq!(
            fold_filename(sample, CasePolicy::Insensitive),
            ref_insensitive
        );
    }

    // Specific ADR-0006 equivalence checks.
    assert_eq!(
        fold_filename_cow("cafe\u{0301}.txt", CasePolicy::Sensitive),
        fold_filename_cow("caf\u{00e9}.txt", CasePolicy::Sensitive)
    );
    assert_eq!(
        fold_filename_cow("CAFE\u{0301}.txt", CasePolicy::Insensitive),
        fold_filename_cow("caf\u{00e9}.txt", CasePolicy::Insensitive)
    );
    assert_eq!(
        fold_filename_cow("STRA\u{1e9e}E", CasePolicy::Insensitive),
        fold_filename_cow("stra\u{00df}e", CasePolicy::Insensitive)
    );
}

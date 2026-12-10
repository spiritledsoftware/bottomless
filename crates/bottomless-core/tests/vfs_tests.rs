use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::crypto::VolumeId;
use bottomless_core::db::{init_meta_db, open_meta_db};
use bottomless_core::hot_cache::{CachedInode, HotCache, dentry_shard, inode_shard};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::vfs::{
    ByteRangeLock, ByteRangeLockKind, CasePolicy, DEFAULT_VIRTUAL_CAPACITY_BYTES, FileAttr,
    FlockOp, INLINE_MAX_BYTES, InodeFlags, InodeId, LockOwner, NodeKind, OpenFlags, PrincipalId,
    ROOT_INODE, SetAttr, VFS_BLOCK_SIZE, VFS_MAX_NAME_LEN, Vfs, VfsError, XattrFlags,
};
use tempfile::tempdir;

fn setup_vfs(case_policy: CasePolicy) -> (tempfile::TempDir, Arc<ManualClock>, Arc<LocalVfs>) {
    let dir = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let meta_path = dir.path().join("meta.db");
    let conn = init_meta_db(
        &meta_path,
        VolumeId::new_v4(),
        case_policy,
        clock.now_ns(),
        true,
    )
    .unwrap();
    drop(conn);

    let vfs = Arc::new(LocalVfs::open(dir.path(), clock.clone()).unwrap());
    (dir, clock, vfs)
}

#[test]
fn statfs_reports_default_virtual_capacity_and_limits() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let st = vfs.statfs().unwrap();
    assert_eq!(st.bsize, VFS_BLOCK_SIZE);
    assert_eq!(st.frsize, VFS_BLOCK_SIZE);
    assert_eq!(st.namelen, VFS_MAX_NAME_LEN);
    assert_eq!(
        st.blocks,
        DEFAULT_VIRTUAL_CAPACITY_BYTES / u64::from(VFS_BLOCK_SIZE)
    );
    assert_eq!(st.bfree, st.blocks);
    assert_eq!(st.bavail, st.blocks);
}

#[test]
fn inline_file_crud_truncate_writeback_read_and_metadata_invariants() {
    let (dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"hello.txt",
            0o644,
            OpenFlags::WRITE, // O_WRONLY
            owner,
        )
        .unwrap();
    assert_eq!(attr.kind, NodeKind::RegularFile);
    assert_eq!(attr.size, 0);
    assert_eq!(attr.nlink, 1);
    assert_eq!(attr.owner, owner);
    assert_eq!(open_res.write_generation, 0);

    clock.advance_ns(10_000);
    let written = vfs.write(open_res.fh, 0, b"hello world").unwrap();
    assert_eq!(written, 11);

    // DESIGN.md §9: read MUST succeed even on an O_WRONLY handle for FUSE_WRITEBACK_CACHE RMW fills.
    let read_back = vfs.read(open_res.fh, 0, 64).unwrap();
    assert_eq!(read_back, b"hello world");

    // Sparse zero-fill within inline limit
    clock.advance_ns(10_000);
    vfs.write(open_res.fh, 20, b"!").unwrap();
    let full = vfs.read(open_res.fh, 0, 64).unwrap();
    assert_eq!(full.len(), 21);
    assert_eq!(&full[..11], b"hello world");
    assert_eq!(&full[11..20], &[0u8; 9]);
    assert_eq!(full[20], b'!');

    // Exact 4096 B boundary succeeds
    let max_buf = vec![0xABu8; INLINE_MAX_BYTES];
    vfs.write(open_res.fh, 0, &max_buf).unwrap();
    assert_eq!(vfs.read(open_res.fh, 0, 8192).unwrap(), max_buf);

    // > 4096 B returns FileTooLarge until large-file staging (#14)
    assert!(matches!(
        vfs.write(open_res.fh, INLINE_MAX_BYTES as u64, b"x"),
        Err(VfsError::FileTooLarge)
    ));
    assert!(matches!(
        vfs.setattr(
            attr.inode,
            SetAttr {
                size: Some(INLINE_MAX_BYTES as u64 + 1),
                ..Default::default()
            }
        ),
        Err(VfsError::FileTooLarge)
    ));

    // Truncate shrink and extend via setattr + flags update
    clock.advance_ns(10_000);
    let updated = vfs
        .setattr(
            attr.inode,
            SetAttr {
                size: Some(5),
                flags: Some(InodeFlags::HIDDEN.union(InodeFlags::ARCHIVE)),
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(updated.size, 5);
    assert_eq!(updated.mode, 0o600);
    assert!(updated.flags.contains(InodeFlags::HIDDEN));
    assert!(updated.flags.contains(InodeFlags::ARCHIVE));
    assert_eq!(vfs.read(open_res.fh, 0, 16).unwrap(), vec![0xABu8; 5]);

    // Verify meta.db inline invariants directly
    vfs.fsync(open_res.fh, true).unwrap();
    let conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let (size, committed_size, mtime_ns, committed_mtime_ns, storage_kind, ever_committed, write_gen): (
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = conn
        .query_row(
            "SELECT size, committed_size, mtime_ns, committed_mtime_ns, committed_storage_kind, ever_committed, write_generation
             FROM inodes WHERE inode = ?1",
            [attr.inode.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .unwrap();
    assert_eq!(size, 5);
    assert_eq!(committed_size, 5);
    assert_eq!(mtime_ns, committed_mtime_ns);
    assert_eq!(storage_kind, 0);
    assert_eq!(ever_committed, 1);
    assert!(write_gen >= 4);

    // Open with O_TRUNC clears payload and increments write_generation
    let trunc_open = vfs
        .open(attr.inode, OpenFlags::WRITE.union(OpenFlags::TRUNCATE))
        .unwrap();
    assert!(trunc_open.write_generation > write_gen as u64);
    assert_eq!(vfs.getattr(attr.inode).unwrap().size, 0);
    assert!(vfs.read(trunc_open.fh, 0, 16).unwrap().is_empty());

    // O_APPEND appends regardless of supplied offset
    let append_open = vfs.open(attr.inode, OpenFlags::APPEND).unwrap();
    vfs.write(trunc_open.fh, 0, b"abc").unwrap();
    vfs.write(append_open.fh, 0, b"def").unwrap();
    assert_eq!(vfs.read(append_open.fh, 0, 16).unwrap(), b"abcdef");

    // Writing to an O_RDONLY handle fails with BadFileHandle
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    assert!(matches!(
        vfs.write(ro.fh, 0, b"x"),
        Err(VfsError::BadFileHandle)
    ));

    vfs.release(ro.fh).unwrap();
    vfs.release(append_open.fh).unwrap();
    vfs.release(open_res.fh).unwrap();
    vfs.release(trunc_open.fh).unwrap();
}

#[test]
fn atomic_rename_semantics_and_directory_nlink_invariants() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };

    let dir_a = vfs.mkdir(ROOT_INODE, b"a", 0o755, owner).unwrap();
    let dir_b = vfs.mkdir(ROOT_INODE, b"b", 0o755, owner).unwrap();
    let dir_sub = vfs.mkdir(dir_a.inode, b"sub", 0o755, owner).unwrap();
    assert_eq!(vfs.getattr(ROOT_INODE).unwrap().nlink, 4); // ., .., a, b
    assert_eq!(vfs.getattr(dir_a.inode).unwrap().nlink, 3); // ., .., sub

    // Reject moving dir into itself or descendant
    assert!(matches!(
        vfs.rename(ROOT_INODE, b"a", dir_a.inode, b"self"),
        Err(VfsError::InvalidArgument(_))
    ));
    assert!(matches!(
        vfs.rename(ROOT_INODE, b"a", dir_sub.inode, b"desc"),
        Err(VfsError::InvalidArgument(_))
    ));

    // File-over-file atomic overwrite
    let (f1, h1) = vfs
        .create(dir_a.inode, b"f1", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(h1.fh, 0, b"first").unwrap();
    vfs.release(h1.fh).unwrap();

    let (f2, h2) = vfs
        .create(dir_b.inode, b"f2", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(h2.fh, 0, b"second").unwrap();
    vfs.release(h2.fh).unwrap();

    // Reject dir-over-file and file-over-dir
    assert!(matches!(
        vfs.rename(dir_a.inode, b"sub", dir_b.inode, b"f2"),
        Err(VfsError::NotDirectory)
    ));
    assert!(matches!(
        vfs.rename(dir_b.inode, b"f2", dir_a.inode, b"sub"),
        Err(VfsError::IsDirectory)
    ));

    // File-over-file succeeds and removes overwritten inode
    vfs.rename(dir_a.inode, b"f1", dir_b.inode, b"f2").unwrap();
    assert!(matches!(
        vfs.lookup(dir_a.inode, b"f1"),
        Err(VfsError::NotFound)
    ));
    assert_eq!(vfs.lookup(dir_b.inode, b"f2").unwrap().inode, f1.inode);
    assert!(matches!(vfs.getattr(f2.inode), Err(VfsError::NotFound)));

    // Non-empty dir overwrite rejected
    let empty_dir = vfs.mkdir(ROOT_INODE, b"empty", 0o755, owner).unwrap();
    assert!(matches!(
        vfs.rename(ROOT_INODE, b"empty", ROOT_INODE, b"b"),
        Err(VfsError::NotEmpty)
    ));

    // Empty-dir-over-empty-dir succeeds and updates parent nlink
    let empty2 = vfs.mkdir(dir_b.inode, b"empty2", 0o755, owner).unwrap();
    vfs.rename(ROOT_INODE, b"empty", dir_b.inode, b"empty2")
        .unwrap();
    assert_eq!(
        vfs.lookup(dir_b.inode, b"empty2").unwrap().inode,
        empty_dir.inode
    );
    assert!(matches!(vfs.getattr(empty2.inode), Err(VfsError::NotFound)));
    assert_eq!(vfs.getattr(ROOT_INODE).unwrap().nlink, 4); // ., .., a, b

    // Same-entry rename is a no-op
    vfs.rename(dir_b.inode, b"f2", dir_b.inode, b"f2").unwrap();
    assert_eq!(vfs.lookup(dir_b.inode, b"f2").unwrap().inode, f1.inode);
}

#[test]
fn hardlinks_symlinks_and_xattrs() {
    let (_dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (file, h) = vfs
        .create(ROOT_INODE, b"orig.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(h.fh, 0, b"shared-bytes").unwrap();
    vfs.release(h.fh).unwrap();

    clock.advance_ns(5_000);
    let linked = vfs.link(file.inode, ROOT_INODE, b"alias.txt").unwrap();
    assert_eq!(linked.inode, file.inode);
    assert_eq!(linked.nlink, 2);
    assert!(linked.ctime_ns > file.ctime_ns);

    // Reject directory hardlinks
    let sub = vfs.mkdir(ROOT_INODE, b"dir", 0o755, owner).unwrap();
    assert!(matches!(
        vfs.link(sub.inode, ROOT_INODE, b"dir_link"),
        Err(VfsError::PermissionDenied) | Err(VfsError::NotSupported(_))
    ));

    // Unlink original keeps alias alive with nlink == 1
    vfs.unlink(ROOT_INODE, b"orig.txt").unwrap();
    assert!(matches!(
        vfs.lookup(ROOT_INODE, b"orig.txt"),
        Err(VfsError::NotFound)
    ));
    let alias = vfs.lookup(ROOT_INODE, b"alias.txt").unwrap();
    assert_eq!(alias.nlink, 1);
    let rh = vfs.open(alias.inode, OpenFlags::READ).unwrap();
    assert_eq!(vfs.read(rh.fh, 0, 32).unwrap(), b"shared-bytes");
    vfs.release(rh.fh).unwrap();

    // Symlink + readlink
    let sym = vfs
        .symlink(ROOT_INODE, b"sym", b"alias.txt", owner)
        .unwrap();
    assert_eq!(sym.kind, NodeKind::Symlink);
    assert_eq!(sym.size, 9);
    assert_eq!(vfs.readlink(sym.inode).unwrap(), b"alias.txt");
    assert!(matches!(
        vfs.readlink(alias.inode),
        Err(VfsError::InvalidArgument(_))
    ));

    // Xattrs: Create, Replace, CreateOrReplace, get, list, remove
    assert!(matches!(
        vfs.getxattr(alias.inode, b"user.tag"),
        Err(VfsError::NoData)
    ));
    assert!(matches!(
        vfs.setxattr(alias.inode, b"user.tag", b"v1", XattrFlags::Replace),
        Err(VfsError::NoData)
    ));
    vfs.setxattr(alias.inode, b"user.tag", b"v1", XattrFlags::Create)
        .unwrap();
    assert!(matches!(
        vfs.setxattr(alias.inode, b"user.tag", b"v2", XattrFlags::Create),
        Err(VfsError::AlreadyExists)
    ));
    vfs.setxattr(alias.inode, b"user.tag", b"v2", XattrFlags::Replace)
        .unwrap();
    vfs.setxattr(
        alias.inode,
        b"user.extra",
        b"abc",
        XattrFlags::CreateOrReplace,
    )
    .unwrap();
    assert_eq!(vfs.getxattr(alias.inode, b"user.tag").unwrap(), b"v2");
    assert_eq!(
        vfs.listxattr(alias.inode).unwrap(),
        vec!["user.extra".to_string(), "user.tag".to_string()]
    );
    vfs.removexattr(alias.inode, b"user.tag").unwrap();
    assert!(matches!(
        vfs.removexattr(alias.inode, b"user.tag"),
        Err(VfsError::NoData)
    ));
}

#[test]
fn open_unlinked_cleanup_on_final_close_and_crash_recovery() {
    let (dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (file, h1) = vfs
        .create(ROOT_INODE, b"temp.dat", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(h1.fh, 0, b"ephemeral").unwrap();
    vfs.setxattr(file.inode, b"user.k", b"v", XattrFlags::Create)
        .unwrap();
    let h2 = vfs.open(file.inode, OpenFlags::READ).unwrap();

    // Unlink while 2 handles are open
    vfs.unlink(ROOT_INODE, b"temp.dat").unwrap();
    assert!(matches!(
        vfs.lookup(ROOT_INODE, b"temp.dat"),
        Err(VfsError::NotFound)
    ));
    let unlinked_attr = vfs.getattr(file.inode).unwrap();
    assert_eq!(unlinked_attr.nlink, 0);
    assert_eq!(vfs.read(h2.fh, 0, 32).unwrap(), b"ephemeral");

    // Closing first handle still keeps inode alive
    vfs.release(h1.fh).unwrap();
    assert_eq!(vfs.read(h2.fh, 0, 32).unwrap(), b"ephemeral");

    // Closing final handle deletes inode + payload + xattrs
    vfs.release(h2.fh).unwrap();
    assert!(matches!(vfs.getattr(file.inode), Err(VfsError::NotFound)));

    // Simulate crash with an open-unlinked inode still in meta.db
    let (crashed, hc) = vfs
        .create(ROOT_INODE, b"orphan.dat", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.write(hc.fh, 0, b"orphaned").unwrap();
    vfs.unlink(ROOT_INODE, b"orphan.dat").unwrap();
    assert_eq!(vfs.getattr(crashed.inode).unwrap().nlink, 0);
    // Drop VFS without calling release(hc.fh)
    drop(vfs);

    // Reopen LocalVfs -> crash recovery sweeps nlink == 0 inodes
    let vfs2 = LocalVfs::open(dir.path(), clock).unwrap();
    assert!(matches!(
        vfs2.getattr(crashed.inode),
        Err(VfsError::NotFound)
    ));
    let conn = open_meta_db(&dir.path().join("meta.db")).unwrap();
    let payload_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM inline_payloads WHERE inode = ?1",
            [crashed.inode.0 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(payload_count, 0);
}

#[test]
fn stable_readdir_pagination_across_mid_scan_deletes() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };

    for name in [b"a", b"b", b"c", b"d", b"e"] {
        let (_, h) = vfs
            .create(ROOT_INODE, name, 0o644, OpenFlags::WRITE, owner)
            .unwrap();
        vfs.release(h.fh).unwrap();
    }

    let first_page = vfs.readdir(ROOT_INODE, 0).unwrap();
    assert_eq!(first_page.len(), 5);
    let cookie_after_b = first_page[1].cookie;
    assert!(first_page.windows(2).all(|w| w[0].cookie < w[1].cookie));

    // Delete "b" (already seen) and "d" (not yet seen), and add "f"
    vfs.unlink(ROOT_INODE, b"b").unwrap();
    vfs.unlink(ROOT_INODE, b"d").unwrap();
    let (_, hf) = vfs
        .create(ROOT_INODE, b"f", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.release(hf.fh).unwrap();

    // Resuming from cookie_after_b returns "c", "e", "f" with strictly increasing cookies
    let rest = vfs.readdir(ROOT_INODE, cookie_after_b).unwrap();
    let names: Vec<&str> = rest.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["c", "e", "f"]);

    let plus = vfs.readdirplus(ROOT_INODE, cookie_after_b).unwrap();
    assert_eq!(plus.len(), 3);
    assert_eq!(plus[0].entry.name, "c");
    assert_eq!(plus[0].attr.inode, plus[0].entry.inode);
}

#[test]
fn utf8_validation_nfc_equivalence_and_case_policies() {
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Case-sensitive volume
    let (_d1, _c1, sensitive) = setup_vfs(CasePolicy::Sensitive);
    assert!(matches!(
        sensitive.lookup(ROOT_INODE, &[0xff, 0xfe]),
        Err(VfsError::InvalidUtf8)
    ));
    assert!(matches!(
        sensitive.mkdir(ROOT_INODE, b"bad/name", 0o755, owner),
        Err(VfsError::InvalidName(_))
    ));
    assert!(matches!(
        sensitive.create(ROOT_INODE, b"..", 0o644, OpenFlags::WRITE, owner),
        Err(VfsError::InvalidName(_))
    ));

    // NFC vs NFD refer to the same entry even under CasePolicy::Sensitive
    let nfd = "cafe\u{0301}.txt";
    let nfc = "caf\u{00e9}.txt";
    let (created, h) = sensitive
        .create(ROOT_INODE, nfd.as_bytes(), 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    sensitive.release(h.fh).unwrap();
    let found = sensitive.lookup(ROOT_INODE, nfc.as_bytes()).unwrap();
    assert_eq!(found.inode, created.inode);
    assert!(matches!(
        sensitive.create(
            ROOT_INODE,
            nfc.as_bytes(),
            0o644,
            OpenFlags::WRITE.union(OpenFlags::EXCLUSIVE),
            owner
        ),
        Err(VfsError::AlreadyExists)
    ));

    // Sensitive distinguishes Foo vs foo
    let (upper, h1) = sensitive
        .create(ROOT_INODE, b"Foo.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    let (lower, h2) = sensitive
        .create(ROOT_INODE, b"foo.txt", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    sensitive.release(h1.fh).unwrap();
    sensitive.release(h2.fh).unwrap();
    assert_ne!(upper.inode, lower.inode);

    // Case-insensitive volume
    let (_d2, _c2, insensitive) = setup_vfs(CasePolicy::Insensitive);
    let (orig, hi) = insensitive
        .create(ROOT_INODE, b"README.md", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    insensitive.release(hi.fh).unwrap();
    assert_eq!(
        insensitive.lookup(ROOT_INODE, b"readme.md").unwrap().inode,
        orig.inode
    );
    assert!(matches!(
        insensitive.create(
            ROOT_INODE,
            b"readme.md",
            0o644,
            OpenFlags::WRITE.union(OpenFlags::EXCLUSIVE),
            owner
        ),
        Err(VfsError::AlreadyExists)
    ));

    // Case-only rename updates stored display name in place
    insensitive
        .rename(ROOT_INODE, b"README.md", ROOT_INODE, b"Readme.md")
        .unwrap();
    let entries = insensitive.readdir(ROOT_INODE, 0).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "Readme.md");
    assert_eq!(entries[0].inode, orig.inode);
}

#[test]
fn hot_cache_per_shard_seqlock_isolation_and_stale_fill_rejection() {
    let cache = HotCache::new();

    // Pick two inodes in distinct shards
    let inode_a = InodeId(10);
    let shard_a = inode_shard(inode_a);
    let mut inode_b = InodeId(11);
    while inode_shard(inode_b) == shard_a {
        inode_b = InodeId(inode_b.0 + 1);
    }

    let make_attr = |inode: InodeId, size: u64| CachedInode {
        attr: FileAttr {
            inode,
            kind: NodeKind::RegularFile,
            size,
            mode: 0o644,
            nlink: 1,
            owner: PrincipalId::default(),
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            crtime_ns: 0,
            flags: InodeFlags::NONE,
            generation: 1,
        },
        write_generation: 0,
    };

    // Capture epochs for both shards before a concurrent write to shard A
    let epoch_a = cache.inode_epoch(inode_a);
    let epoch_b = cache.inode_epoch(inode_b);

    // Writer mutates shard A
    cache.invalidate_inode(inode_a);

    // Shard A epoch bumped; shard B epoch untouched
    assert_ne!(cache.inode_epoch(inode_a), epoch_a);
    assert_eq!(cache.inode_epoch(inode_b), epoch_b);

    // Stale reader for shard A is rejected; concurrent reader for shard B succeeds
    assert!(!cache.insert_inode_if_epoch_matches(inode_a, make_attr(inode_a, 1), epoch_a));
    assert!(cache.get_inode(inode_a).is_none());

    assert!(cache.insert_inode_if_epoch_matches(inode_b, make_attr(inode_b, 2), epoch_b));
    assert_eq!(cache.get_inode(inode_b).unwrap().attr.size, 2);

    // Same isolation for dentry_cache including negative ENOENT hits
    let parent = ROOT_INODE;
    let name_a = "alpha".to_string();
    let dshard_a = dentry_shard(parent, &name_a);
    let mut idx = 0usize;
    let name_b = loop {
        let candidate = format!("beta_{idx}");
        if dentry_shard(parent, &candidate) != dshard_a {
            break candidate;
        }
        idx += 1;
    };

    let de_a = cache.dentry_epoch(parent, &name_a);
    let de_b = cache.dentry_epoch(parent, &name_b);
    cache.invalidate_dentry(parent, &name_a);
    assert_ne!(cache.dentry_epoch(parent, &name_a), de_a);
    assert_eq!(cache.dentry_epoch(parent, &name_b), de_b);

    // Negative hit cached in shard B
    assert!(cache.insert_dentry_if_epoch_matches(parent, name_b.clone(), None, de_b));
    assert_eq!(cache.get_dentry(parent, &name_b), Some(None));
    // Stale fill in shard A aborted
    assert!(!cache.insert_dentry_if_epoch_matches(
        parent,
        name_a.clone(),
        Some((inode_a, NodeKind::RegularFile)),
        de_a
    ));
    assert_eq!(cache.get_dentry(parent, &name_a), None);
}

#[test]
fn group_commit_isolates_failing_ops_and_batches_concurrent_writes() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Pre-create one file so one thread in a concurrent burst hits AlreadyExists
    let (_, h) = vfs
        .create(ROOT_INODE, b"collision", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.release(h.fh).unwrap();

    let n_threads = 16;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::new();
    for i in 0..n_threads {
        let vfs = vfs.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            if i == 0 {
                let res = vfs.mkdir(ROOT_INODE, b"collision", 0o755, owner);
                assert!(matches!(res, Err(VfsError::AlreadyExists)));
            } else {
                let name = format!("file_{i}");
                let (_, fh) = vfs
                    .create(ROOT_INODE, name.as_bytes(), 0o644, OpenFlags::WRITE, owner)
                    .unwrap();
                vfs.release(fh.fh).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // All 15 non-colliding creates succeeded despite the failing op in the burst
    for i in 1..n_threads {
        let name = format!("file_{i}");
        assert!(vfs.lookup(ROOT_INODE, name.as_bytes()).is_ok());
    }
    vfs.fsyncdir(ROOT_INODE, false).unwrap();
}

#[test]
fn advisory_flock_and_posix_byte_range_locks() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (file, h1) = vfs
        .create(ROOT_INODE, b"lockfile", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    let h2 = vfs.open(file.inode, OpenFlags::READ).unwrap();

    // Shared flock compatible with another shared flock
    vfs.flock(h1.fh, FlockOp::shared(true)).unwrap();
    vfs.flock(h2.fh, FlockOp::shared(true)).unwrap();

    // Non-blocking exclusive flock fails with WouldBlock
    assert!(matches!(
        vfs.flock(h2.fh, FlockOp::exclusive(true)),
        Err(VfsError::WouldBlock)
    ));

    // Blocking exclusive flock on h2 wakes when h1 releases
    let vfs_bg = vfs.clone();
    let h2_fh = h2.fh;
    let waiter = thread::spawn(move || vfs_bg.flock(h2_fh, FlockOp::exclusive(false)));
    thread::sleep(Duration::from_millis(25));
    vfs.release(h1.fh).unwrap();
    waiter.join().unwrap().unwrap();

    // Unlock and release h2
    vfs.flock(h2.fh, FlockOp::unlock()).unwrap();
    vfs.release(h2.fh).unwrap();

    // POSIX byte-range fcntl locks
    let owner1 = LockOwner(1);
    let owner2 = LockOwner(2);

    // Owner 1 locks [0, 99] exclusive
    let l1 = ByteRangeLock::from_offset_len(0, 100, ByteRangeLockKind::Exclusive, 1001);
    vfs.setlk(file.inode, owner1, l1, false).unwrap();

    // Owner 2 checks conflict on [50, 149] -> sees owner1's lock
    let probe = ByteRangeLock::from_offset_len(50, 100, ByteRangeLockKind::Shared, 2002);
    let conflict = vfs.getlk(file.inode, owner2, probe).unwrap().unwrap();
    assert_eq!(conflict.start, 0);
    assert_eq!(conflict.end, 99);
    assert_eq!(conflict.kind, ByteRangeLockKind::Exclusive);
    assert_eq!(conflict.pid, 1001);

    // Owner 2 non-blocking fails with WouldBlock
    assert!(matches!(
        vfs.setlk(file.inode, owner2, probe, false),
        Err(VfsError::WouldBlock)
    ));

    // Owner 1 splits [0, 99] by unlocking [40, 59], leaving [0, 39] and [60, 99]
    let unlock_mid = ByteRangeLock::from_offset_len(40, 20, ByteRangeLockKind::Unlock, 1001);
    vfs.setlk(file.inode, owner1, unlock_mid, false).unwrap();

    // Owner 2 can now acquire [40, 59] exclusive!
    let mid_excl = ByteRangeLock::from_offset_len(40, 20, ByteRangeLockKind::Exclusive, 2002);
    assert!(vfs.getlk(file.inode, owner2, mid_excl).unwrap().is_none());
    vfs.setlk(file.inode, owner2, mid_excl, false).unwrap();

    // Owner 1 blocking lock on [40, 59] wakes when owner 2 releases locks
    let vfs_bg = vfs.clone();
    let inode_id = file.inode;
    let waiter = thread::spawn(move || {
        vfs_bg.setlk(
            inode_id,
            owner1,
            ByteRangeLock::from_offset_len(40, 20, ByteRangeLockKind::Exclusive, 1001),
            true,
        )
    });
    thread::sleep(Duration::from_millis(25));
    vfs.release_posix_locks(file.inode, owner2).unwrap();
    waiter.join().unwrap().unwrap();

    // Owner 1's [0,39] + [40,59] + [60,99] coalesced back into [0,99]
    let coalesced = vfs
        .getlk(
            file.inode,
            owner2,
            ByteRangeLock::from_offset_len(0, 100, ByteRangeLockKind::Shared, 2002),
        )
        .unwrap()
        .unwrap();
    assert_eq!(coalesced.start, 0);
    assert_eq!(coalesced.end, 99);

    vfs.release_posix_locks(file.inode, owner1).unwrap();
    assert!(
        vfs.getlk(
            file.inode,
            owner2,
            ByteRangeLock::from_offset_len(0, 0, ByteRangeLockKind::Exclusive, 2002),
        )
        .unwrap()
        .is_none()
    );
}

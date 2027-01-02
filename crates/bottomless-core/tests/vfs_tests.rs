use std::mem::MaybeUninit;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{init_meta_db, open_local_db, open_meta_db};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::InMemoryKeyStore;
use bottomless_core::lease::LeaseManager;
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{
    ByteRangeLock, ByteRangeLockKind, CasePolicy, FlockOp, INLINE_MAX_BYTES, InodeFlags, LockOwner,
    NodeKind, OpenFlags, PrincipalId, ROOT_INODE, ReadBuf, ReadIntoOutcome, SetAttr, Vfs, VfsError,
    XattrFlags,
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

    // Exact 4096 B boundary succeeds on the inline path
    let max_buf = vec![0xABu8; INLINE_MAX_BYTES];
    vfs.write(open_res.fh, 0, &max_buf).unwrap();
    assert_eq!(vfs.read(open_res.fh, 0, 8192).unwrap(), max_buf);

    // Truncate shrink and extend (zero-fill) via setattr + flags update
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

    // Truncate-extend zero-fills newly extended bytes
    let extended = vfs
        .setattr(
            attr.inode,
            SetAttr {
                size: Some(9),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(extended.size, 9);
    assert_eq!(
        vfs.read(open_res.fh, 0, 16).unwrap(),
        vec![0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0, 0, 0, 0]
    );
    // Shrink back to 5 for subsequent assertions
    vfs.setattr(
        attr.inode,
        SetAttr {
            size: Some(5),
            ..Default::default()
        },
    )
    .unwrap();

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
        Err(VfsError::PermissionDenied)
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

#[test]
fn flock_wakeup_on_concurrent_release_and_posix_setlk_deadlock_detection() {
    let (_dir, _clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // 1. Blocking flock woken by concurrent release(fh) returns BadFileHandle and holds no lock
    let (file_a, ha1) = vfs
        .create(ROOT_INODE, b"lock_a", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    let ha2 = vfs.open(file_a.inode, OpenFlags::WRITE).unwrap();
    vfs.flock(ha1.fh, FlockOp::exclusive(true)).unwrap();

    let vfs_bg = vfs.clone();
    let ha2_fh = ha2.fh;
    let waiter = thread::spawn(move || vfs_bg.flock(ha2_fh, FlockOp::exclusive(false)));
    thread::sleep(Duration::from_millis(25));
    // Close ha2 while ha2 is blocked waiting on ha1's exclusive lock
    vfs.release(ha2.fh).unwrap();
    assert!(matches!(
        waiter.join().unwrap(),
        Err(VfsError::BadFileHandle)
    ));

    // Releasing ha1 leaves file_a completely unlocked for a fresh handle
    vfs.release(ha1.fh).unwrap();
    let ha3 = vfs.open(file_a.inode, OpenFlags::WRITE).unwrap();
    vfs.flock(ha3.fh, FlockOp::exclusive(true)).unwrap();
    vfs.release(ha3.fh).unwrap();

    // 2. POSIX setlk AB-BA deadlock detection (EDEADLK)
    let (file_b, hb) = vfs
        .create(ROOT_INODE, b"lock_b", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    vfs.release(hb.fh).unwrap();

    let owner1 = LockOwner(10);
    let owner2 = LockOwner(20);
    let excl = ByteRangeLock::from_offset_len(0, 10, ByteRangeLockKind::Exclusive, 100);
    vfs.setlk(file_a.inode, owner1, excl, false).unwrap();
    vfs.setlk(file_b.inode, owner2, excl, false).unwrap();

    let vfs_t1 = vfs.clone();
    let fb_inode = file_b.inode;
    let t1 = thread::spawn(move || vfs_t1.setlk(fb_inode, owner1, excl, true));
    thread::sleep(Duration::from_millis(25));

    // Owner 2 requesting file_a while Owner 1 waits on Owner 2 for file_b -> Deadlock!
    assert!(matches!(
        vfs.setlk(file_a.inode, owner2, excl, true),
        Err(VfsError::Deadlock)
    ));
    vfs.release_posix_locks(file_b.inode, owner2).unwrap();
    t1.join().unwrap().unwrap();
    vfs.release_posix_locks(file_a.inode, owner1).unwrap();
    vfs.release_posix_locks(file_b.inode, owner1).unwrap();

    // 3. POSIX setlk dual-reader upgrade deadlock detection (EDEADLK)
    let shared = ByteRangeLock::from_offset_len(0, 10, ByteRangeLockKind::Shared, 100);
    vfs.setlk(file_a.inode, owner1, shared, false).unwrap();
    vfs.setlk(file_a.inode, owner2, shared, false).unwrap();

    let vfs_up = vfs.clone();
    let fa_inode = file_a.inode;
    let t_up = thread::spawn(move || vfs_up.setlk(fa_inode, owner1, excl, true));
    thread::sleep(Duration::from_millis(25));

    assert!(matches!(
        vfs.setlk(file_a.inode, owner2, excl, true),
        Err(VfsError::Deadlock)
    ));
    vfs.release_posix_locks(file_a.inode, owner2).unwrap();
    t_up.join().unwrap().unwrap();
    vfs.release_posix_locks(file_a.inode, owner1).unwrap();

    // 4. Unlocking file_b immediately before blocking on file_a must NOT trigger spurious EDEADLK
    vfs.setlk(file_a.inode, owner1, excl, false).unwrap();
    vfs.setlk(file_b.inode, owner2, excl, false).unwrap();
    let vfs_t1 = vfs.clone();
    let t1_nondeadlock = thread::spawn(move || {
        vfs_t1.setlk(fb_inode, owner1, excl, true).unwrap();
        // Once owner1 acquires file_b, release file_a so owner2 can acquire it cleanly
        vfs_t1.release_posix_locks(fa_inode, owner1).unwrap();
        vfs_t1.release_posix_locks(fb_inode, owner1).unwrap();
    });
    thread::sleep(Duration::from_millis(25));
    vfs.release_posix_locks(file_b.inode, owner2).unwrap();
    // Immediately block on file_a (even if t1 hasn't yet woken from condvar)
    vfs.setlk(file_a.inode, owner2, excl, true).unwrap();
    t1_nondeadlock.join().unwrap();
    vfs.release_posix_locks(file_a.inode, owner2).unwrap();
}

#[tokio::test]
async fn try_read_inline_into_uninit_initializes_sparse_holes_and_staged_tail_zeros() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();
    let data_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");

    let remote = Arc::new(OpenDalRemoteStore::from_fs(&remote_dir).unwrap());
    let ks = InMemoryKeyStore::new();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));

    let init = init_volume(
        InitOptions {
            name: "fskit-test".into(),
            remote_uri: format!("file://{}", remote_dir.display()),
            config_dir: Some(config_dir),
            data_dir: Some(data_dir.clone()),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: false,
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        remote.as_ref(),
        Some(&ks),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);
    let vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &data_dir,
            keys.clone(),
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            SpaceManagerConfig::for_data_dir(&data_dir),
        )
        .unwrap(),
    );
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Create a file with a sparse zero hole in the middle and tail zeros past base_extents.
    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"sparse.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let head = vec![0x42u8; 8192];
    let tail = vec![0x79u8; 4096];
    vfs.write(open_res.fh, 0, &head).unwrap();
    vfs.write(open_res.fh, 16384, &tail).unwrap();
    vfs.release(open_res.fh).unwrap();

    // Seal + flush so extents become chunked (head + zero gap + tail).
    let lease = Arc::new(
        LeaseManager::open(
            &data_dir,
            remote.clone(),
            init.volume_id,
            keys.clone(),
            clock.clone(),
        )
        .unwrap(),
    );
    let packer = Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig::for_data_dir(&data_dir),
    )
    .with_lease_manager(lease);
    packer.flush().await.unwrap();

    let total_len = 20480;
    let mut expected = vec![0u8; total_len];
    expected[..8192].copy_from_slice(&head);
    expected[16384..20480].copy_from_slice(&tail);

    // Read chunked sparse file into non-zero sentinel MaybeUninit buffer (after trimming RAM
    // chunk cache so the disk `pread_chunk_with_ref_guard_into` -> `pread_exact_into_read_buf`
    // path is exercised through LocalVfs): hole bytes MUST be 0.
    vfs.trim_memory(true);
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    let mut uninit_buf = vec![MaybeUninit::new(0xEEu8); total_len + 128];
    let mut rb = ReadBuf::uninit(&mut uninit_buf);
    let res = vfs.try_read_inline_into(ro.fh, 0, &mut rb).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(total_len));
    assert_eq!(rb.filled(), expected.as_slice());

    // EOF (offset >= file_size) on chunked file returns Ready(0) and leaves buffer unfilled.
    let mut eof_buf = [MaybeUninit::new(0xCCu8); 32];
    let mut eof_rb = ReadBuf::uninit(&mut eof_buf);
    let res = vfs
        .try_read_inline_into(ro.fh, total_len as u64, &mut eof_rb)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(0));
    assert!(eof_rb.filled().is_empty());

    // Appending into a pre-filled ReadBuf preserves the prefix and reports only newly read bytes.
    let mut prefilled_backing = [MaybeUninit::new(0xAAu8); 64];
    let mut prefilled_rb = ReadBuf::uninit(&mut prefilled_backing);
    prefilled_rb.put_slice(b"HDR:");
    let res = vfs
        .try_read_inline_into(ro.fh, 0, &mut prefilled_rb)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(60));
    assert_eq!(&prefilled_rb.filled()[..4], b"HDR:");
    assert_eq!(&prefilled_rb.filled()[4..64], &head[..60]);
    vfs.release(ro.fh).unwrap();

    // Re-open writable, extend file via setattr (tail zeros past valid_base_len) + dirty patch.
    let rw = vfs
        .open(attr.inode, OpenFlags::READ.union(OpenFlags::WRITE))
        .unwrap();
    vfs.setattr(
        attr.inode,
        SetAttr {
            size: Some(24576),
            ..Default::default()
        },
    )
    .unwrap();
    vfs.write(rw.fh, 4096, &[0x99u8; 1024]).unwrap();

    let mut expected_staged = vec![0u8; 24576];
    expected_staged[..8192].copy_from_slice(&head);
    expected_staged[4096..5120].fill(0x99);
    expected_staged[16384..20480].copy_from_slice(&tail);

    vfs.trim_memory(true);
    let mut staged_uninit = vec![MaybeUninit::new(0xFFu8); 24576];
    let mut staged_rb = ReadBuf::uninit(&mut staged_uninit);
    let res = vfs.try_read_inline_into(rw.fh, 0, &mut staged_rb).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(24576));
    assert_eq!(staged_rb.filled(), expected_staged.as_slice());

    // EOF on staged file returns Ready(0) without advancing ReadBuf.
    let mut staged_eof_buf = [MaybeUninit::new(0xCCu8); 32];
    let mut staged_eof_rb = ReadBuf::uninit(&mut staged_eof_buf);
    let res = vfs
        .try_read_inline_into(rw.fh, 24576, &mut staged_eof_rb)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(0));
    assert!(staged_eof_rb.filled().is_empty());
    vfs.release(rw.fh).unwrap();

    // EOF on inline payload file returns Ready(0) without advancing ReadBuf.
    let (_, inl_open) = vfs
        .create(
            ROOT_INODE,
            b"eof-inline.txt",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(inl_open.fh, 0, b"abc").unwrap();
    let mut inl_eof_buf = [MaybeUninit::new(0xCCu8); 16];
    let mut inl_eof_rb = ReadBuf::uninit(&mut inl_eof_buf);
    let res = vfs
        .try_read_inline_into(inl_open.fh, 3, &mut inl_eof_rb)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(0));
    assert!(inl_eof_rb.filled().is_empty());
    vfs.release(inl_open.fh).unwrap();
}

#[test]
fn readdirplus_limited_pagination_query_plan_and_semantics() {
    use bottomless_core::vfs::{DirEntryPlus, InodeId};
    use std::time::Instant;

    let dir = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let meta_path = dir.path().join("meta.db");
    let now = clock.now_ns();
    let mut conn = init_meta_db(
        &meta_path,
        VolumeId::new_v4(),
        CasePolicy::Sensitive,
        now,
        true,
    )
    .unwrap();

    // 1. Verify EXPLAIN QUERY PLAN uses idx_dentries_parent_cookie with zero temp B-tree sort.
    let plan: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT d.cookie, d.child_inode, d.child_kind, d.name,
                        i.kind, i.mode, i.uid, i.gid, i.nlink, i.size,
                        i.atime_ns, i.mtime_ns, i.ctime_ns, i.crtime_ns, i.flags, i.generation
                 FROM dentries d
                 JOIN inodes i ON i.inode = d.child_inode
                 WHERE d.parent_inode = ?1 AND d.cookie > ?2
                 ORDER BY d.cookie ASC
                 LIMIT ?3",
            )
            .unwrap();
        stmt.query_map([ROOT_INODE.0 as i64, 0i64, 100i64], |r| {
            r.get::<_, String>(3)
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
    };
    assert!(
        plan.iter()
            .any(|line| line.contains("idx_dentries_parent_cookie")),
        "expected idx_dentries_parent_cookie in query plan, got: {plan:?}"
    );
    assert!(
        plan.iter().all(|line| !line.contains("TEMP B-TREE")),
        "unexpected TEMP B-TREE in query plan: {plan:?}"
    );

    // 2. Bulk-seed 5,000 entries under ROOT_INODE in a single transaction.
    const TOTAL_ENTRIES: usize = 5_000;
    const PAGE_SIZE: usize = 100;
    {
        let tx = conn.transaction().unwrap();
        let mut ins_inode = tx
            .prepare(
                "INSERT INTO inodes (
                    inode, kind, mode, uid, gid, nlink, size,
                    committed_size, committed_mtime_ns, committed_storage_kind,
                    ever_committed, has_pending, pending_size, pending_mtime_ns,
                    pending_generation, write_generation,
                    atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation
                 ) VALUES (
                    ?1, 1, 420, 1000, 1000, 1, ?2,
                    ?2, ?3, 0,
                    1, 0, 0, 0,
                    0, 0,
                    ?3, ?3, ?3, ?3, 0, 0, 1
                 )",
            )
            .unwrap();
        let mut ins_dentry = tx
            .prepare(
                "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
                 VALUES (?1, ?2, ?3, ?3, ?4, 1)",
            )
            .unwrap();
        for idx in 0..TOTAL_ENTRIES {
            let inode_id = (idx as i64) + 100;
            let cookie = (idx as i64) + 1;
            let name = format!("entry_{idx:05}.bin");
            ins_inode
                .execute(rusqlite::params![inode_id, idx as i64, now])
                .unwrap();
            ins_dentry
                .execute(rusqlite::params![
                    cookie,
                    ROOT_INODE.0 as i64,
                    name,
                    inode_id
                ])
                .unwrap();
        }
        tx.execute(
            "UPDATE volume_meta SET next_inode = ?1, next_dentry_cookie = ?2 WHERE id = 1",
            rusqlite::params![(TOTAL_ENTRIES as i64) + 100, (TOTAL_ENTRIES as i64) + 1],
        )
        .unwrap();
        drop(ins_inode);
        drop(ins_dentry);
        tx.commit().unwrap();
    }
    drop(conn);

    let vfs = Arc::new(LocalVfs::open(dir.path(), clock.clone()).unwrap());

    // 3. Measure BEFORE (unbounded readdirplus taking PAGE_SIZE per page) vs AFTER (readdirplus_limited).
    let t_before = Instant::now();
    let mut before_rows = 0usize;
    let mut before_collected: Vec<DirEntryPlus> = Vec::with_capacity(TOTAL_ENTRIES);
    let mut cookie = 0u64;
    loop {
        let page = vfs.readdirplus(ROOT_INODE, cookie).unwrap();
        before_rows += page.len();
        if page.is_empty() {
            break;
        }
        let take = page.len().min(PAGE_SIZE);
        before_collected.extend_from_slice(&page[..take]);
        cookie = page[take - 1].entry.cookie;
    }
    let before_elapsed = t_before.elapsed();

    let t_after = Instant::now();
    let mut after_rows = 0usize;
    let mut after_collected: Vec<DirEntryPlus> = Vec::with_capacity(TOTAL_ENTRIES);
    let mut cookie = 0u64;
    loop {
        let page = vfs
            .readdirplus_limited(ROOT_INODE, cookie, Some(PAGE_SIZE))
            .unwrap();
        after_rows += page.len();
        if page.is_empty() {
            break;
        }
        cookie = page.last().unwrap().entry.cookie;
        after_collected.extend(page);
    }
    let after_elapsed = t_after.elapsed();

    eprintln!(
        "readdirplus 5k walk (page={PAGE_SIZE}): plan={plan:?} | before_rows={before_rows} ({before_elapsed:?}) -> after_rows={after_rows} ({after_elapsed:?})"
    );

    assert_eq!(before_collected.len(), TOTAL_ENTRIES);
    assert_eq!(after_collected, before_collected);
    assert_eq!(before_rows, 127_500); // 5000 + 4900 + ... + 100
    assert_eq!(after_rows, TOTAL_ENTRIES);

    // 4. Edge cases: limit = Some(0), offset >= i64::MAX, NotDirectory / NotFound propagation.
    assert!(
        vfs.readdirplus_limited(ROOT_INODE, 0, Some(0))
            .unwrap()
            .is_empty()
    );
    assert!(
        vfs.readdirplus_limited(ROOT_INODE, i64::MAX as u64, Some(10))
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        vfs.readdirplus_limited(InodeId(100), 0, Some(0)),
        Err(VfsError::NotDirectory)
    ));
    assert!(matches!(
        vfs.readdirplus_limited(InodeId(999_999), 0, Some(0)),
        Err(VfsError::NotFound)
    ));

    // 5. Mid-scan unlink/create monotonicity and staged-attr overlay on readdirplus_limited.
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let sub = vfs.mkdir(ROOT_INODE, b"sub_limited", 0o755, owner).unwrap();
    for name in [b"a", b"b", b"c", b"d"] {
        let (_, h) = vfs
            .create(sub.inode, name, 0o644, OpenFlags::WRITE, owner)
            .unwrap();
        vfs.release(h.fh).unwrap();
    }
    let p1 = vfs.readdirplus_limited(sub.inode, 0, Some(2)).unwrap();
    assert_eq!(
        p1.iter().map(|e| e.entry.name.as_str()).collect::<Vec<_>>(),
        vec!["a", "b"]
    );
    let resume_cookie = p1[1].entry.cookie;

    // Delete "c" and create staged file "e" (> INLINE_MAX_BYTES while still open).
    vfs.unlink(sub.inode, b"c").unwrap();
    clock.advance_ns(50_000);
    let (_, he) = vfs
        .create(
            sub.inode,
            b"e",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let staged_payload = vec![0x5Au8; INLINE_MAX_BYTES + 256];
    vfs.write(he.fh, 0, &staged_payload).unwrap();

    let p2 = vfs
        .readdirplus_limited(sub.inode, resume_cookie, Some(2))
        .unwrap();
    assert_eq!(
        p2.iter().map(|e| e.entry.name.as_str()).collect::<Vec<_>>(),
        vec!["d", "e"]
    );
    assert_eq!(p2[1].attr.size, staged_payload.len() as u64);
    assert!(
        vfs.readdirplus_limited(sub.inode, p2[1].entry.cookie, Some(2))
            .unwrap()
            .is_empty()
    );
    vfs.release(he.fh).unwrap();
}

#[test]
fn removexattr_fast_path_and_vfs_write_with_options() {
    let (_tmp, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let (file, opened) = vfs
        .create(
            ROOT_INODE,
            b"fastpath.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();

    // 1. removexattr short-circuits with NoData when !has_xattrs with zero writer-op submissions.
    let ops_before = vfs.meta_store().submitted_ops();
    let ctime_before = vfs.getattr(file.inode).unwrap().ctime_ns;
    clock.advance_ns(1_000_000);
    assert!(matches!(
        vfs.removexattr(file.inode, b"security.capability"),
        Err(VfsError::NoData)
    ));
    assert_eq!(vfs.meta_store().submitted_ops(), ops_before);
    assert_eq!(vfs.getattr(file.inode).unwrap().ctime_ns, ctime_before);
    assert!(matches!(
        vfs.removexattr(
            bottomless_core::vfs::InodeId(999_999),
            b"security.capability"
        ),
        Err(VfsError::NotFound)
    ));
    assert_eq!(vfs.meta_store().submitted_ops(), ops_before);

    // Set xattr -> has_xattrs becomes true -> removing missing name returns NoData,
    // removing real name succeeds and flips has_xattrs back to false -> next remove short-circuits.
    vfs.setxattr(
        file.inode,
        b"security.capability",
        b"cap-blob",
        XattrFlags::Create,
    )
    .unwrap();
    assert!(matches!(
        vfs.removexattr(file.inode, b"user.absent"),
        Err(VfsError::NoData)
    ));
    vfs.removexattr(file.inode, b"security.capability").unwrap();
    let ops_after_remove = vfs.meta_store().submitted_ops();
    let ctime_after_remove = vfs.getattr(file.inode).unwrap().ctime_ns;
    clock.advance_ns(1_000_000);
    assert!(matches!(
        vfs.removexattr(file.inode, b"security.capability"),
        Err(VfsError::NoData)
    ));
    assert_eq!(vfs.meta_store().submitted_ops(), ops_after_remove);
    assert_eq!(
        vfs.getattr(file.inode).unwrap().ctime_ns,
        ctime_after_remove
    );

    // 2. Vfs::write_with_options via `&dyn Vfs` preserves mtime for both inline and staged writes.
    let dyn_vfs: &dyn Vfs = vfs.as_ref();
    let initial_mtime = dyn_vfs.getattr(file.inode).unwrap().mtime_ns;
    clock.advance_ns(5_000_000);
    assert_eq!(
        dyn_vfs
            .write_with_options(opened.fh, 0, b"inline", true)
            .unwrap(),
        6
    );
    assert_eq!(dyn_vfs.getattr(file.inode).unwrap().mtime_ns, initial_mtime);

    let big = vec![0x77u8; INLINE_MAX_BYTES + 128];
    assert_eq!(
        dyn_vfs
            .write_with_options(opened.fh, 0, &big, true)
            .unwrap(),
        big.len() as u32
    );
    assert_eq!(dyn_vfs.getattr(file.inode).unwrap().mtime_ns, initial_mtime);

    // preserve_mtime = false advances mtime normally.
    assert_eq!(
        dyn_vfs
            .write_with_options(opened.fh, 0, b"adv", false)
            .unwrap(),
        3
    );
    assert_eq!(
        dyn_vfs.getattr(file.inode).unwrap().mtime_ns,
        clock.now_ns()
    );

    vfs.release(opened.fh).unwrap();
}

#[test]
fn handleless_try_read_inode_into_and_lazy_flock_release_invariants() {
    use std::mem::MaybeUninit;

    use bottomless_core::vfs::{ReadBuf, ReadIntoOutcome};

    let (_dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // 1. Inline file: handle-less read returns exact bytes + inline FileAttr without open/release.
    let (inline_attr, h_inl) = vfs
        .create(
            ROOT_INODE,
            b"inline.txt",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(h_inl.fh, 0, b"hello handleless").unwrap();
    vfs.release(h_inl.fh).unwrap();

    let mut uninit = [MaybeUninit::new(0xAAu8); 32];
    let mut rb = ReadBuf::uninit(&mut uninit);
    let (outcome, attr_opt) = vfs
        .try_read_inode_into(inline_attr.inode, 0, &mut rb)
        .unwrap();
    assert_eq!(outcome, ReadIntoOutcome::Ready(16));
    assert_eq!(rb.filled(), b"hello handleless");
    let got_attr = attr_opt.expect("inline attr must be returned on Ready");
    assert_eq!(got_attr.inode, inline_attr.inode);
    assert_eq!(got_attr.size, 16);

    // 2. Staged file (> INLINE_MAX_BYTES): handle-less read observes staged size/mtime + bytes.
    let (staged_attr, h_stg) = vfs
        .create(
            ROOT_INODE,
            b"staged.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let payload: Vec<u8> = (0..(INLINE_MAX_BYTES + 2048))
        .map(|i| (i % 251) as u8)
        .collect();
    clock.advance_ns(2_000_000);
    let write_ts = clock.now_ns();
    vfs.write(h_stg.fh, 0, &payload).unwrap();

    let mut stg_uninit = vec![MaybeUninit::new(0xBBu8); payload.len()];
    let mut stg_rb = ReadBuf::uninit(&mut stg_uninit);
    let (stg_outcome, stg_attr_opt) = vfs
        .try_read_inode_into(staged_attr.inode, 0, &mut stg_rb)
        .unwrap();
    assert_eq!(stg_outcome, ReadIntoOutcome::Ready(payload.len()));
    assert_eq!(stg_rb.filled(), payload.as_slice());
    let got_stg_attr = stg_attr_opt.expect("staged attr must be returned");
    assert_eq!(got_stg_attr.size, payload.len() as u64);
    assert_eq!(got_stg_attr.mtime_ns, write_ts);

    // Seal into chunked storage, close handle, and verify handle-less chunked read + EOF.
    vfs.release(h_stg.fh).unwrap();
    vfs.seal_all_now().unwrap();
    let mut chk_uninit = vec![MaybeUninit::new(0xCCu8); payload.len()];
    let mut chk_rb = ReadBuf::uninit(&mut chk_uninit);
    let (chk_outcome, chk_attr_opt) = vfs
        .try_read_inode_into(staged_attr.inode, 0, &mut chk_rb)
        .unwrap();
    assert_eq!(chk_outcome, ReadIntoOutcome::Ready(payload.len()));
    assert_eq!(chk_rb.filled(), payload.as_slice());
    assert_eq!(chk_attr_opt.unwrap().size, payload.len() as u64);

    let mut eof_uninit = [MaybeUninit::new(0xDDu8); 16];
    let mut eof_rb = ReadBuf::uninit(&mut eof_uninit);
    let (eof_outcome, eof_attr_opt) = vfs
        .try_read_inode_into(staged_attr.inode, payload.len() as u64, &mut eof_rb)
        .unwrap();
    assert_eq!(eof_outcome, ReadIntoOutcome::Ready(0));
    assert!(eof_rb.filled().is_empty());
    assert_eq!(eof_attr_opt.unwrap().size, payload.len() as u64);

    // 3. Error semantics: missing inode, directory, and symlink.
    let mut err_buf = [MaybeUninit::new(0u8); 16];
    assert!(matches!(
        vfs.try_read_inode_into(
            bottomless_core::vfs::InodeId(999_999),
            0,
            &mut ReadBuf::uninit(&mut err_buf)
        ),
        Err(VfsError::NotFound)
    ));
    assert!(matches!(
        vfs.try_read_inode_into(ROOT_INODE, 0, &mut ReadBuf::uninit(&mut err_buf)),
        Err(VfsError::IsDirectory)
    ));
    let sym = vfs
        .symlink(ROOT_INODE, b"sym", b"inline.txt", owner)
        .unwrap();
    assert!(matches!(
        vfs.try_read_inode_into(sym.inode, 0, &mut ReadBuf::uninit(&mut err_buf)),
        Err(VfsError::InvalidArgument(_))
    ));

    // 4. Lazy LockManager registration (`has_locks` fast-path):
    //    - Unlocking an unlocked handle is a no-op and does not break another handle's lock.
    //    - Releasing an unlocked handle does not disturb an active exclusive flock on another handle.
    let h_locked = vfs.open(inline_attr.inode, OpenFlags::READ).unwrap();
    let h_unlocked = vfs.open(inline_attr.inode, OpenFlags::READ).unwrap();
    let h_probe = vfs.open(inline_attr.inode, OpenFlags::READ).unwrap();

    vfs.flock(h_locked.fh, FlockOp::exclusive(true)).unwrap();
    vfs.flock(h_unlocked.fh, FlockOp::unlock()).unwrap();
    vfs.release(h_unlocked.fh).unwrap();

    assert!(matches!(
        vfs.flock(h_probe.fh, FlockOp::exclusive(true)),
        Err(VfsError::WouldBlock)
    ));
    vfs.release(h_locked.fh).unwrap();
    vfs.flock(h_probe.fh, FlockOp::exclusive(true)).unwrap();
    vfs.release(h_probe.fh).unwrap();
}

#[test]
fn recover_surviving_work_files_uses_current_clock_for_dirty_chunk_timestamps() {
    let (dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Create a staged (> 4 KiB) file, backdate its mtime to an ancient timestamp, and fsync so
    // `work/<inode>.dat` and `active_write_files` survive without sealing.
    let (attr, open) = vfs
        .create(ROOT_INODE, b"backdated.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    let payload = vec![0x5Au8; 16 * 1024];
    vfs.write(open.fh, 0, &payload).unwrap();
    let ancient_mtime_ns = 123_456_789i64;
    vfs.setattr(
        attr.inode,
        SetAttr {
            mtime_ns: Some(ancient_mtime_ns),
            ..SetAttr::default()
        },
    )
    .unwrap();
    vfs.fsync(open.fh, false).unwrap();

    // Simulate crash (drop without release/seal) and reopen at a much newer recovery clock.
    drop(vfs);
    let recovery_now_ns = 1_800_000_000_000_000_000i64;
    clock.set_ns(recovery_now_ns);
    let recovered_vfs = LocalVfs::open(dir.path(), clock.clone()).unwrap();

    // Inode mtime must preserve the user's backdated mtime, while dirty chunk timestamps use `recovery_now_ns`.
    let recovered_attr = recovered_vfs.getattr(attr.inode).unwrap();
    assert_eq!(recovered_attr.mtime_ns, ancient_mtime_ns);

    let exts = recovered_vfs.meta_store().read_extents(attr.inode).unwrap();
    assert_eq!(exts.len(), 1);
    let cid = exts[0].chunk_id.expect("recovered chunk id");
    let local_conn = open_local_db(&dir.path().join("local.db")).unwrap();
    let (dirty_since_ns, last_access_ns): (i64, i64) = local_conn
        .query_row(
            "SELECT dirty_since_ns, last_access_ns FROM local_chunks WHERE chunk_id = ?1",
            [cid.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(dirty_since_ns, recovery_now_ns);
    assert_eq!(last_access_ns, recovery_now_ns);
}

#[test]
fn create_truncating_existing_chunked_file_records_fs_mutation_and_preserves_readonly_seal_deadline()
 {
    let (_dir, clock, vfs) = setup_vfs(CasePolicy::Sensitive);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // 1. Seed a committed chunked file (> 4 KiB).
    let (attr, open) = vfs
        .create(ROOT_INODE, b"chunked.bin", 0o644, OpenFlags::WRITE, owner)
        .unwrap();
    let payload = vec![0x3Cu8; 16 * 1024];
    vfs.write(open.fh, 0, &payload).unwrap();
    vfs.release(open.fh).unwrap();
    vfs.seal_all_now().unwrap();

    // 2. `create` with `!is_new && O_TRUNC` on the chunked file must emit an fsmonitor mutation.
    let token_before = vfs.meta_store().fsmonitor_current_token();
    let (trunc_attr, trunc_open) = vfs
        .create(
            ROOT_INODE,
            b"chunked.bin",
            0o644,
            OpenFlags::WRITE.union(OpenFlags::TRUNCATE),
            owner,
        )
        .unwrap();
    assert_eq!(trunc_attr.inode, attr.inode);
    assert_eq!(trunc_attr.size, 0);
    let snap = vfs.meta_store().fsmonitor_since(Some(&token_before), None);
    assert!(
        snap.paths.iter().any(|p| p == "chunked.bin"),
        "create(!is_new, O_TRUNC) on chunked file must record fs mutation: {snap:?}"
    );
    vfs.release(trunc_open.fh).unwrap();

    // 3. Releasing the writer armed `seal_after_ns`. Calling `create` with non-writable `O_TRUNC`
    //    must NOT clear that seal deadline, so advancing past debounce still seals the file.
    let (_ro_attr, ro_open) = vfs
        .create(
            ROOT_INODE,
            b"chunked.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::TRUNCATE),
            owner,
        )
        .unwrap();
    vfs.release(ro_open.fh).unwrap();
    clock.advance_ns(DEFAULT_SEAL_DEBOUNCE_NS + 1_000_000);
    let sealed = vfs.seal_due_inodes().unwrap();
    assert_eq!(
        sealed, 1,
        "non-writable create(O_TRUNC) must not suppress debounced sealing"
    );
}

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bottomless_core::clock::{ManualClock, SystemClock};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::{
    CasePolicy, DEFAULT_VIRTUAL_CAPACITY_BYTES, FileAttr, InodeFlags, InodeId, NodeKind, OpenFlags,
    PrincipalId, ROOT_INODE, SetAttr, StatFs, VFS_BLOCK_SIZE, Vfs, VfsError, XattrFlags,
};
use bottomless_fuse::error::vfs_error_to_errno;
use bottomless_fuse::fs::{
    BottomlessFs, DEFAULT_LINUX_WRITEBACK_HEADROOM_BYTES, SpaceBudget, WriteGenTracker,
    compute_host_free_floor_bytes, translate_open_flags, vfs_attr_to_fuse_for_mount,
};
use bottomless_fuse::platform::{
    MacFuseVersion, SpotlightStatus, build_linux_mount_options, build_macos_mount_options,
    macos_session_acl, parse_info_plist_version, parse_mdutil_status, preflight_macos_at,
    spotlight_guidance,
};
use bottomless_fuse::{
    FuseErrno as Errno, MountConfig, MountOption, SessionAcl as SessionACL, build_session_config,
    effective_worker_threads,
};
use tempfile::tempdir;

fn option_strings(opts: &[MountOption]) -> Vec<String> {
    opts.iter()
        .map(|o| match o {
            MountOption::FSName(s) => format!("fsname={s}"),
            MountOption::Subtype(s) => format!("subtype={s}"),
            MountOption::CUSTOM(s) => s.clone(),
            MountOption::AutoUnmount => "auto_unmount".to_string(),
            MountOption::DefaultPermissions => "default_permissions".to_string(),
            MountOption::Dev => "dev".to_string(),
            MountOption::NoDev => "nodev".to_string(),
            MountOption::Suid => "suid".to_string(),
            MountOption::NoSuid => "nosuid".to_string(),
            MountOption::RO => "ro".to_string(),
            MountOption::RW => "rw".to_string(),
            MountOption::Exec => "exec".to_string(),
            MountOption::NoExec => "noexec".to_string(),
            MountOption::Atime => "atime".to_string(),
            MountOption::NoAtime => "noatime".to_string(),
            MountOption::DirSync => "dirsync".to_string(),
            MountOption::Sync => "sync".to_string(),
            MountOption::Async => "async".to_string(),
        })
        .collect()
}

#[test]
fn linux_mount_options_include_expected_defaults() {
    let rw = option_strings(&build_linux_mount_options("work", false));
    assert!(rw.contains(&"fsname=bottomless:work".to_string()));
    assert!(rw.contains(&"subtype=bottomless".to_string()));
    assert!(rw.contains(&"default_permissions".to_string()));
    assert!(rw.contains(&"nodev".to_string()));
    assert!(rw.contains(&"nosuid".to_string()));
    assert!(rw.contains(&"rw".to_string()));
    assert!(!rw.contains(&"ro".to_string()));

    let ro = option_strings(&build_linux_mount_options("work", true));
    assert!(ro.contains(&"ro".to_string()));
    assert!(!ro.contains(&"rw".to_string()));
}

#[test]
fn macos_mount_options_gate_noappledouble_on_5_6_and_never_pass_forbidden_opts() {
    let v55 = MacFuseVersion::new(5, 5, 0);
    let opts_55 = option_strings(&build_macos_mount_options("dev", false, v55));
    assert!(opts_55.contains(&"backend=fskit".to_string()));
    assert!(opts_55.contains(&"fsname=bottomless:dev".to_string()));
    assert!(opts_55.contains(&"volname=dev".to_string()));
    assert!(opts_55.contains(&"local".to_string()));
    assert!(opts_55.contains(&"daemon_timeout=60".to_string()));
    assert!(opts_55.contains(&"rw".to_string()));
    assert!(!opts_55.contains(&"noappledouble".to_string()));
    assert!(!opts_55.contains(&"owners".to_string()));
    assert!(!opts_55.contains(&"sync_read".to_string()));

    let v56 = MacFuseVersion::new(5, 6, 0);
    let opts_56 = option_strings(&build_macos_mount_options("dev", true, v56));
    assert!(opts_56.contains(&"backend=fskit".to_string()));
    assert!(opts_56.contains(&"noappledouble".to_string()));
    assert!(opts_56.contains(&"ro".to_string()));
    assert!(!opts_56.contains(&"rw".to_string()));
    assert!(!opts_56.contains(&"owners".to_string()));
    assert!(!opts_56.contains(&"sync_read".to_string()));
}

#[test]
fn macfuse_plist_version_parsing_and_preflight_checks() {
    let sample_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>io.macfuse.filesystems.macfuse</string>
    <key>CFBundleShortVersionString</key>
    <string>5.5.2</string>
</dict>
</plist>"#;

    let parsed = parse_info_plist_version(sample_plist).expect("valid plist version");
    assert_eq!(parsed, MacFuseVersion::new(5, 5, 2));
    assert!(parsed >= MacFuseVersion::new(5, 5, 0));
    assert!(parsed < MacFuseVersion::new(5, 6, 0));

    // Missing framework returns actionable guidance
    let tmp = tempdir().unwrap();
    let missing_fw = tmp.path().join("MFMount.framework");
    let missing_plist = tmp.path().join("Info.plist");
    let err = preflight_macos_at(&[missing_fw.as_path()], &[missing_plist.as_path()])
        .expect_err("missing framework must fail preflight");
    let msg = err.to_string();
    assert!(msg.contains("brew install --cask macfuse"), "msg: {msg}");
    assert!(msg.contains("File System Extensions"), "msg: {msg}");

    // Outdated version (< 5.5.0) fails preflight with upgrade guidance
    std::fs::create_dir_all(&missing_fw).unwrap();
    let old_plist = sample_plist.replace("5.5.2", "5.4.1");
    std::fs::write(&missing_plist, &old_plist).unwrap();
    let err = preflight_macos_at(&[missing_fw.as_path()], &[missing_plist.as_path()])
        .expect_err("old macFUSE must fail preflight");
    let msg = err.to_string();
    assert!(msg.contains("5.4.1"), "msg: {msg}");
    assert!(msg.contains("5.5.0"), "msg: {msg}");

    // Valid version >= 5.5.0 passes preflight
    std::fs::write(&missing_plist, sample_plist).unwrap();
    let ok = preflight_macos_at(&[missing_fw.as_path()], &[missing_plist.as_path()])
        .expect("5.5.2 should pass preflight");
    assert_eq!(ok, MacFuseVersion::new(5, 5, 2));
}

#[test]
fn spotlight_mdutil_status_parsing_and_guidance() {
    assert_eq!(
        parse_mdutil_status("/Volumes/dev:\n\tIndexing enabled.\n"),
        SpotlightStatus::Enabled
    );
    assert_eq!(
        parse_mdutil_status("/Volumes/dev:\n\tIndexing disabled.\n"),
        SpotlightStatus::Disabled
    );
    let guidance = spotlight_guidance(Path::new("/Volumes/dev"));
    assert!(guidance.contains("mdutil -i off"));
    assert!(guidance.contains("/Volumes/dev"));
}

#[test]
fn vfs_error_to_errno_maps_all_variants() {
    assert_eq!(vfs_error_to_errno(&VfsError::NotFound), Errno::ENOENT);
    assert_eq!(vfs_error_to_errno(&VfsError::AlreadyExists), Errno::EEXIST);
    assert_eq!(vfs_error_to_errno(&VfsError::NotEmpty), Errno::ENOTEMPTY);
    assert_eq!(vfs_error_to_errno(&VfsError::NotDirectory), Errno::ENOTDIR);
    assert_eq!(vfs_error_to_errno(&VfsError::IsDirectory), Errno::EISDIR);
    assert_eq!(vfs_error_to_errno(&VfsError::InvalidUtf8), Errno::EILSEQ);
    assert_eq!(
        vfs_error_to_errno(&VfsError::InvalidName("bad".into())),
        Errno::EINVAL
    );
    assert_eq!(
        vfs_error_to_errno(&VfsError::NameTooLong),
        Errno::ENAMETOOLONG
    );
    assert_eq!(
        vfs_error_to_errno(&VfsError::InvalidArgument("bad".into())),
        Errno::EINVAL
    );
    assert_eq!(vfs_error_to_errno(&VfsError::BadFileHandle), Errno::EBADF);
    assert_eq!(vfs_error_to_errno(&VfsError::WouldBlock), Errno::EAGAIN);
    assert_eq!(vfs_error_to_errno(&VfsError::Deadlock), Errno::EDEADLK);
    assert_eq!(vfs_error_to_errno(&VfsError::NoData), Errno::NO_XATTR);
    assert_eq!(vfs_error_to_errno(&VfsError::FileTooLarge), Errno::EFBIG);
    assert_eq!(
        vfs_error_to_errno(&VfsError::PermissionDenied),
        Errno::EACCES
    );
    assert_eq!(vfs_error_to_errno(&VfsError::NoSpace), Errno::ENOSPC);
    assert_eq!(vfs_error_to_errno(&VfsError::ReadOnly), Errno::EROFS);
    assert_eq!(vfs_error_to_errno(&VfsError::Io("disk".into())), Errno::EIO);
}

#[test]
fn fopen_keep_cache_gated_on_write_generation() {
    let tracker = WriteGenTracker::new();
    let ino = InodeId(42);

    // First open: unknown generation -> do not keep cache, records gen 1
    assert!(!tracker.should_keep_cache(ino, 1));
    // Subsequent open at same generation -> keep cache!
    assert!(tracker.should_keep_cache(ino, 1));
    // File was modified (gen bumped to 2) -> invalidate cache, records gen 2
    assert!(!tracker.should_keep_cache(ino, 2));
    // Next open at gen 2 -> keep cache again
    assert!(tracker.should_keep_cache(ino, 2));
    // After forget, next open does not keep cache
    tracker.forget(ino);
    assert!(!tracker.should_keep_cache(ino, 2));
}

#[test]
fn statfs_reports_1_pib_and_drops_bavail_to_zero_at_enospc_floor_with_headroom() {
    let free_bytes = Arc::new(AtomicU64::new(20 * 1024 * 1024 * 1024)); // 20 GiB free
    let floor = 5 * 1024 * 1024 * 1024; // 5 GiB floor
    let headroom = DEFAULT_LINUX_WRITEBACK_HEADROOM_BYTES; // 1 GiB writeback reserve
    let free_ref = free_bytes.clone();

    let budget = SpaceBudget::new(
        DEFAULT_VIRTUAL_CAPACITY_BYTES,
        floor,
        headroom,
        Arc::new(move || free_ref.load(Ordering::Relaxed)),
    );

    let base = StatFs {
        blocks: 100,
        bfree: 100,
        bavail: 100,
        files: 1_000_000,
        ffree: 999_990,
        bsize: VFS_BLOCK_SIZE,
        namelen: 255,
        frsize: VFS_BLOCK_SIZE,
    };

    let expected_blocks = DEFAULT_VIRTUAL_CAPACITY_BYTES / u64::from(VFS_BLOCK_SIZE);
    let healthy = budget.adjust_statfs(base);
    assert_eq!(healthy.blocks, expected_blocks);
    assert_eq!(healthy.bavail, expected_blocks);
    assert!(!budget.is_at_enospc_floor());

    // Drop local free space to floor + headroom (exact boundary): bavail must drop to 0
    free_bytes.store(floor + headroom, Ordering::Relaxed);
    let at_reserve = budget.adjust_statfs(base);
    assert_eq!(at_reserve.blocks, expected_blocks);
    assert_eq!(at_reserve.bavail, 0);
    assert!(budget.is_at_enospc_floor());

    // Just above floor + headroom: bavail is non-zero again
    free_bytes.store(floor + headroom + 1, Ordering::Relaxed);
    let above_reserve = budget.adjust_statfs(base);
    assert_eq!(above_reserve.bavail, expected_blocks);
    assert!(!budget.is_at_enospc_floor());
}

#[test]
fn worker_thread_clamping_and_session_config_defaults() {
    assert_eq!(effective_worker_threads(1), 4);
    assert_eq!(effective_worker_threads(4), 4);
    assert_eq!(effective_worker_threads(8), 8);
    assert_eq!(effective_worker_threads(64), 16);

    let cfg = MountConfig::new("work");
    let session_cfg = build_session_config(&cfg, Some(MacFuseVersion::new(5, 5, 0)));
    let n_threads = session_cfg.n_threads.expect("n_threads must be set");
    assert!((4..=16).contains(&n_threads));
    assert_eq!(session_cfg.clone_fd, cfg!(target_os = "linux"));
}

#[test]
fn remote_rt_accepts_send_static_async_work() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
    let clock = Arc::new(SystemClock::new());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        init_volume(
            InitOptions {
                name: "unit".into(),
                remote_uri: "memory://".into(),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: true,
                key_store_config: bottomless_core::config::KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
            },
            &remote,
            None,
            clock.as_ref(),
        )
        .await
        .unwrap();
    });

    let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
    let fs = BottomlessFs::new(vfs, clock, MountConfig::new("unit")).unwrap();

    // Verify dedicated remote_rt can execute Send + 'static futures (matching Reply* dispatch)
    let handle = fs.spawn_remote(async move { 40usize + 2 });
    let result = fs.remote_runtime().block_on(handle).unwrap();
    assert_eq!(result, 42);
}

#[test]
fn non_root_mount_remaps_seeded_root_owner_to_mounting_user() {
    let root_attr = FileAttr {
        inode: ROOT_INODE,
        kind: NodeKind::Directory,
        size: 0,
        mode: 0o755,
        nlink: 2,
        owner: PrincipalId { uid: 0, gid: 0 },
        atime_ns: 0,
        mtime_ns: 0,
        ctime_ns: 0,
        crtime_ns: 0,
        flags: InodeFlags::NONE,
        generation: 1,
    };

    // Unprivileged user (uid=1000, gid=1000) remaps seeded (0, 0) to (1000, 1000)
    let remapped = vfs_attr_to_fuse_for_mount(&root_attr, 1000, 1000);
    assert_eq!(remapped.uid, 1000);
    assert_eq!(remapped.gid, 1000);

    // Root mount (uid=0) keeps (0, 0)
    let as_root = vfs_attr_to_fuse_for_mount(&root_attr, 0, 0);
    assert_eq!(as_root.uid, 0);
    assert_eq!(as_root.gid, 0);

    // Non-root stored owner is never overwritten
    let mut user_attr = root_attr.clone();
    user_attr.owner = PrincipalId { uid: 501, gid: 20 };
    let preserved = vfs_attr_to_fuse_for_mount(&user_attr, 1000, 1000);
    assert_eq!(preserved.uid, 501);
    assert_eq!(preserved.gid, 20);
}

#[test]
fn open_flags_strip_append_only_under_writeback_cache() {
    let raw = libc::O_WRONLY | libc::O_APPEND;

    let without_wb = translate_open_flags(raw, false);
    assert!(without_wb.contains(OpenFlags::WRITE));
    assert!(without_wb.contains(OpenFlags::APPEND));

    let with_wb = translate_open_flags(raw, true);
    assert!(with_wb.contains(OpenFlags::WRITE));
    assert!(!with_wb.contains(OpenFlags::APPEND));
}

#[test]
fn writeback_flush_preserves_kernel_driven_mtime() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
    let clock = Arc::new(ManualClock::new(1_000_000_000));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        init_volume(
            InitOptions {
                name: "wb".into(),
                remote_uri: "memory://".into(),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: true,
                key_store_config: bottomless_core::config::KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
            },
            &remote,
            None,
            clock.as_ref(),
        )
        .await
        .unwrap();
    });

    let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
    let fs = BottomlessFs::new(vfs.clone(), clock.clone(), MountConfig::new("wb")).unwrap();
    fs.set_writeback_cache_enabled(true);

    let (attr, opened) = vfs
        .create(
            ROOT_INODE,
            b"file.txt",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            PrincipalId {
                uid: 1000,
                gid: 1000,
            },
        )
        .unwrap();

    // Kernel sets authoritative mtime via setattr
    let kernel_mtime_ns = 1_500_000_000;
    vfs.setattr(
        attr.inode,
        SetAttr {
            mtime_ns: Some(kernel_mtime_ns),
            ..Default::default()
        },
    )
    .unwrap();

    // Clock advances significantly before the delayed page-cache flush arrives
    clock.set_ns(9_000_000_000);
    fs.write_preserving_mtime(attr.inode, opened.fh, 0, b"cached-page", true)
        .unwrap();

    let after = vfs.getattr(attr.inode).unwrap();
    assert_eq!(after.mtime_ns, kernel_mtime_ns);
    assert_eq!(after.size, b"cached-page".len() as u64);

    // Non-writeback write (e.g. direct I/O) still advances mtime normally
    fs.write_preserving_mtime(attr.inode, opened.fh, 0, b"direct-page", false)
        .unwrap();
    let after_direct = vfs.getattr(attr.inode).unwrap();
    assert_eq!(after_direct.mtime_ns, 9_000_000_000);

    vfs.release(opened.fh).unwrap();
}

#[test]
fn clear_killpriv_strips_suid_sgid_and_security_capability() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
    let clock = Arc::new(SystemClock::new());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        init_volume(
            InitOptions {
                name: "kp".into(),
                remote_uri: "memory://".into(),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: true,
                key_store_config: bottomless_core::config::KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
            },
            &remote,
            None,
            clock.as_ref(),
        )
        .await
        .unwrap();
    });

    let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
    let fs = BottomlessFs::new(vfs.clone(), clock, MountConfig::new("kp")).unwrap();

    let (attr, opened) = vfs
        .create(
            ROOT_INODE,
            b"bin",
            0o6755,
            OpenFlags::READ.union(OpenFlags::WRITE),
            PrincipalId {
                uid: 1000,
                gid: 1000,
            },
        )
        .unwrap();
    vfs.setxattr(
        attr.inode,
        b"security.capability",
        b"cap-blob",
        XattrFlags::CreateOrReplace,
    )
    .unwrap();

    fs.clear_killpriv(attr.inode).unwrap();

    let updated = vfs.getattr(attr.inode).unwrap();
    assert_eq!(updated.mode & 0o7777, 0o0755);
    assert!(matches!(
        vfs.getxattr(attr.inode, b"security.capability"),
        Err(VfsError::NoData)
    ));

    // Calling clear_killpriv again when xattr is already absent succeeds cleanly
    fs.clear_killpriv(attr.inode).unwrap();
    vfs.release(opened.fh).unwrap();
}

#[test]
fn host_free_floor_is_max_of_5_gib_and_5_percent() {
    let gib = 1024 * 1024 * 1024u64;
    // 50 GiB disk -> 5% is 2.5 GiB -> clamped up to 5 GiB
    assert_eq!(compute_host_free_floor_bytes(50 * gib), 5 * gib);
    // 500 GiB disk -> 5% is 25 GiB -> 25 GiB
    assert_eq!(compute_host_free_floor_bytes(500 * gib), 25 * gib);
}

#[test]
fn macos_session_acl_supports_macos_26_and_27() {
    assert_eq!(macos_session_acl(26), SessionACL::All);
    assert_eq!(macos_session_acl(27), SessionACL::Owner);
    assert_eq!(macos_session_acl(28), SessionACL::Owner);
}

#[test]
fn plist_parser_rejects_non_string_value_without_stealing_later_key() {
    let malformed = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleShortVersionString</key>
    <integer>5</integer>
    <key>OtherStringKey</key>
    <string>9.9.9</string>
</dict>
</plist>"#;
    assert_eq!(parse_info_plist_version(malformed), None);
}

fn init_memory_volume_sync(
    name: &str,
    case_policy: CasePolicy,
) -> (tempfile::TempDir, std::path::PathBuf, Arc<SystemClock>) {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();
    let clock = Arc::new(SystemClock::new());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        init_volume(
            InitOptions {
                name: name.into(),
                remote_uri: "memory://".into(),
                config_dir: Some(config_dir),
                data_dir: Some(data_dir.clone()),
                case_policy,
                allow_spotlight: true,
                key_store_config: bottomless_core::config::KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
            },
            &remote,
            None,
            clock.as_ref(),
        )
        .await
        .unwrap();
    });
    (tmp, data_dir, clock)
}

#[test]
fn bottomless_fs_drop_inside_tokio_runtime_does_not_panic() {
    let (_tmp, data_dir, clock) = init_memory_volume_sync("drop-in-async", CasePolicy::Sensitive);

    let outer_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    outer_rt.block_on(async {
        let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
        let fs = BottomlessFs::new(vfs, clock.clone(), MountConfig::new("drop-in-async")).unwrap();
        // Dropping `BottomlessFs` inside an active Tokio runtime must shut down `remote_rt`
        // cleanly in the background instead of panicking on blocking runtime drop.
        drop(fs);
    });
}

#[test]
fn apply_time_machine_exclusion_is_fast_and_sets_xattr_on_macos() {
    let tmp = tempdir().unwrap();
    let started = std::time::Instant::now();
    bottomless_fuse::platform::apply_time_machine_exclusion(tmp.path()).unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "apply_time_machine_exclusion must not block on slow tmutil XPC calls"
    );

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        const EXPECTED_BPLIST: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0x5f, 0x10, 0x11, 0x63, 0x6f, 0x6d,
            0x2e, 0x61, 0x70, 0x70, 0x6c, 0x65, 0x2e, 0x62, 0x61, 0x63, 0x6b, 0x75, 0x70, 0x64,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x1c,
        ];

        let c_path = CString::new(tmp.path().as_os_str().as_bytes()).unwrap();
        let mut buf = [0u8; 128];
        // SAFETY: `c_path` and the static C string are valid NUL-terminated pointers and `buf`
        // is writable for `buf.len()` bytes.
        let n = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c"com.apple.metadata:com_apple_backup_excludeItem".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                0,
            )
        };
        assert_eq!(
            n,
            EXPECTED_BPLIST.len() as isize,
            "expected 61-byte com.apple.backupd binary plist xattr"
        );
        assert_eq!(&buf[..EXPECTED_BPLIST.len()], EXPECTED_BPLIST);

        let missing = tmp.path().join("does-not-exist");
        assert!(bottomless_fuse::platform::apply_time_machine_exclusion(&missing).is_err());
    }
}

#[test]
fn parse_rename_flags_accepts_noreplace_and_rejects_unsupported_flags() {
    use bottomless_fuse::RenameFlags;
    use bottomless_fuse::fs::parse_rename_flags;

    assert_eq!(parse_rename_flags(RenameFlags::empty()), Ok(false));

    let unknown = RenameFlags::from_bits_retain(0x80);
    assert_eq!(parse_rename_flags(unknown), Err(Errno::EINVAL));

    #[cfg(target_os = "macos")]
    {
        assert_eq!(parse_rename_flags(RenameFlags::RENAME_EXCL), Ok(true));
        assert_eq!(
            parse_rename_flags(RenameFlags::RENAME_SWAP),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parse_rename_flags(RenameFlags::RENAME_SWAP | RenameFlags::RENAME_EXCL),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parse_rename_flags(RenameFlags::RENAME_EXCL | unknown),
            Err(Errno::EINVAL)
        );
    }

    #[cfg(target_os = "linux")]
    {
        assert_eq!(parse_rename_flags(RenameFlags::RENAME_NOREPLACE), Ok(true));
        assert_eq!(
            parse_rename_flags(RenameFlags::RENAME_EXCHANGE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parse_rename_flags(RenameFlags::RENAME_WHITEOUT),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parse_rename_flags(RenameFlags::RENAME_NOREPLACE | RenameFlags::RENAME_EXCHANGE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            parse_rename_flags(RenameFlags::RENAME_NOREPLACE | unknown),
            Err(Errno::EINVAL)
        );
    }
}

#[test]
fn rename_noreplace_handles_new_existing_self_and_hardlink_targets() {
    let (_tmp, data_dir, clock) = init_memory_volume_sync("rename-excl", CasePolicy::Sensitive);

    let vfs = LocalVfs::open(&data_dir, clock).unwrap();
    let owner = PrincipalId { uid: 0, gid: 0 };
    let (a_attr, a_open) = vfs
        .create(
            ROOT_INODE,
            b"a.txt",
            0o644,
            OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
        )
        .unwrap();
    vfs.release(a_open.fh).unwrap();

    // 1. Rename to a non-existent destination succeeds.
    vfs.rename_noreplace(ROOT_INODE, b"a.txt", ROOT_INODE, b"b.txt")
        .unwrap();
    assert!(matches!(
        vfs.lookup(ROOT_INODE, b"a.txt"),
        Err(VfsError::NotFound)
    ));
    assert_eq!(
        vfs.lookup(ROOT_INODE, b"b.txt").unwrap().inode,
        a_attr.inode
    );

    // 2. Rename onto self fails with AlreadyExists under noreplace.
    assert!(matches!(
        vfs.rename_noreplace(ROOT_INODE, b"b.txt", ROOT_INODE, b"b.txt"),
        Err(VfsError::AlreadyExists)
    ));

    // 3. Rename onto another existing file fails with AlreadyExists without overwriting it.
    let (c_attr, c_open) = vfs
        .create(
            ROOT_INODE,
            b"c.txt",
            0o644,
            OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
        )
        .unwrap();
    vfs.release(c_open.fh).unwrap();
    assert!(matches!(
        vfs.rename_noreplace(ROOT_INODE, b"b.txt", ROOT_INODE, b"c.txt"),
        Err(VfsError::AlreadyExists)
    ));
    assert_eq!(
        vfs.lookup(ROOT_INODE, b"b.txt").unwrap().inode,
        a_attr.inode
    );
    assert_eq!(
        vfs.lookup(ROOT_INODE, b"c.txt").unwrap().inode,
        c_attr.inode
    );

    // 4. Rename onto another hardlink of the same inode also fails with AlreadyExists.
    vfs.link(a_attr.inode, ROOT_INODE, b"b-link.txt").unwrap();
    assert!(matches!(
        vfs.rename_noreplace(ROOT_INODE, b"b.txt", ROOT_INODE, b"b-link.txt"),
        Err(VfsError::AlreadyExists)
    ));
}

#[test]
fn rename_noreplace_rejects_case_folded_collisions_on_case_insensitive_volume() {
    let (_tmp, data_dir, clock) =
        init_memory_volume_sync("rename-excl-ci", CasePolicy::Insensitive);

    let vfs = LocalVfs::open(&data_dir, clock).unwrap();
    let owner = PrincipalId { uid: 0, gid: 0 };
    let (foo_attr, foo_open) = vfs
        .create(
            ROOT_INODE,
            b"foo.txt",
            0o644,
            OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
        )
        .unwrap();
    vfs.release(foo_open.fh).unwrap();

    let (bar_attr, bar_open) = vfs
        .create(
            ROOT_INODE,
            b"bar.txt",
            0o644,
            OpenFlags::WRITE.union(OpenFlags::CREATE),
            owner,
        )
        .unwrap();
    vfs.release(bar_open.fh).unwrap();

    // Case-only self-rename (`foo.txt` -> `FOO.txt`) must fail with AlreadyExists under noreplace.
    assert!(matches!(
        vfs.rename_noreplace(ROOT_INODE, b"foo.txt", ROOT_INODE, b"FOO.txt"),
        Err(VfsError::AlreadyExists)
    ));
    // Verify original stored spelling was not mutated.
    let entries = vfs.readdir(ROOT_INODE, 0).unwrap();
    assert!(entries.iter().any(|e| e.name == "foo.txt"));
    assert!(!entries.iter().any(|e| e.name == "FOO.txt"));

    // Cross-entry case-folded collision (`foo.txt` -> `BAR.txt` when `bar.txt` exists) must fail.
    assert!(matches!(
        vfs.rename_noreplace(ROOT_INODE, b"foo.txt", ROOT_INODE, b"BAR.txt"),
        Err(VfsError::AlreadyExists)
    ));
    assert_eq!(
        vfs.lookup(ROOT_INODE, b"foo.txt").unwrap().inode,
        foo_attr.inode
    );
    assert_eq!(
        vfs.lookup(ROOT_INODE, b"bar.txt").unwrap().inode,
        bar_attr.inode
    );

    // Non-colliding target still succeeds.
    vfs.rename_noreplace(ROOT_INODE, b"foo.txt", ROOT_INODE, b"baz.txt")
        .unwrap();
    assert_eq!(
        vfs.lookup(ROOT_INODE, b"baz.txt").unwrap().inode,
        foo_attr.inode
    );
}

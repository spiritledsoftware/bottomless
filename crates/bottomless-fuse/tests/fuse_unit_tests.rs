use std::sync::Arc;

use bottomless_core::clock::{ManualClock, SystemClock};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::{
    CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, SetAttr, Vfs, VfsError, XattrFlags,
};
use bottomless_fuse::MountConfig;
use bottomless_fuse::fs::BottomlessFs;
use tempfile::tempdir;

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

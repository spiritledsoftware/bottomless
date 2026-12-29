use std::sync::Arc;

use bottomless_core::clock::{Clock, ManualClock, SystemClock};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::{
    CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, SetAttr, Vfs, VfsError, XattrFlags,
};
use bottomless_fuse::MountConfig;
use bottomless_fuse::fs::BottomlessFs;
use tempfile::{TempDir, tempdir};

fn setup_bottomless_fs(name: &str, clock: Arc<dyn Clock>) -> (TempDir, Arc<dyn Vfs>, BottomlessFs) {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let remote = OpenDalRemoteStore::from_uri("memory://").unwrap();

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
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: true,
                key_store_config: bottomless_core::config::KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                tls_policy: None,
            },
            &remote,
            None,
            clock.as_ref(),
        )
        .await
        .unwrap();
    });

    let vfs: Arc<dyn Vfs> = Arc::new(LocalVfs::open(&data_dir, clock.clone()).unwrap());
    let fs = BottomlessFs::new(vfs.clone(), clock, MountConfig::new(name)).unwrap();
    (tmp, vfs, fs)
}

#[test]
fn writeback_flush_preserves_kernel_driven_mtime() {
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let (_tmp, vfs, fs) = setup_bottomless_fs("wb", clock.clone());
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
    let (_tmp, vfs, fs) = setup_bottomless_fs("kp", Arc::new(SystemClock::new()));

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
fn bottomless_fs_reuses_external_tokio_handle_without_spawning_runtime() {
    use bottomless_core::clock::ManualClock;
    use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
    use bottomless_core::db::{init_local_db, init_meta_db};
    use bottomless_core::local_vfs::DEFAULT_SEAL_DEBOUNCE_NS;
    use bottomless_core::packer::{Packer, PackerConfig};
    use bottomless_core::remote::RemoteStore;
    use bottomless_core::space_manager::SpaceManagerConfig;
    use bottomless_core::vfs::ReadOutcome;

    let caller_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("caller-shared-rt")
        .enable_all()
        .build()
        .unwrap();

    let tmp = tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(10_000_000_000));
    let remote: Arc<dyn RemoteStore> = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let vol_id = VolumeId::new_v4();
    let keys = VolumeKeys::derive(&MasterKey::generate(), &vol_id);
    init_meta_db(
        &tmp.path().join("meta.db"),
        vol_id,
        CasePolicy::Sensitive,
        10_000_000_000,
        true,
    )
    .unwrap();
    init_local_db(
        &tmp.path().join("local.db"),
        *VolumeId::new_v4().as_uuid(),
        10_000_000_000,
    )
    .unwrap();

    let local_vfs = Arc::new(
        LocalVfs::open_with_runtime(
            tmp.path(),
            keys,
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            SpaceManagerConfig {
                host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
                ..SpaceManagerConfig::default()
            },
        )
        .unwrap(),
    );
    let vfs: Arc<dyn Vfs> = local_vfs.clone();

    // 1. Explicit `MountConfig::runtime_handle` reuses the caller's multi-thread Tokio runtime.
    let mut cfg = MountConfig::new("shared-rt");
    cfg.runtime_handle = Some(caller_rt.handle().clone());
    let fs = BottomlessFs::new(vfs.clone(), clock.clone(), cfg).unwrap();
    assert_eq!(fs.remote_handle().id(), caller_rt.handle().id());
    assert_eq!(
        local_vfs.hydrator().unwrap().runtime_handle().unwrap().id(),
        caller_rt.handle().id()
    );

    // Verify `spawn_remote` executes on the caller's runtime worker threads.
    let (ran_rt_id, thread_name) = caller_rt
        .block_on(fs.spawn_remote(async {
            (
                tokio::runtime::Handle::current().id(),
                std::thread::current()
                    .name()
                    .unwrap_or_default()
                    .to_string(),
            )
        }))
        .unwrap();
    assert_eq!(ran_rt_id, caller_rt.handle().id());
    assert_eq!(thread_name, "caller-shared-rt");

    // 2. End-to-end cold Hydrate read dispatched via `BottomlessFs::spawn_remote` on the shared
    //    runtime returns bit-exact plaintext after Local Cache eviction.
    let payload = vec![0x5Au8; 96 * 1024];
    let (attr, open) = local_vfs
        .create(
            ROOT_INODE,
            b"hydrated.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            PrincipalId { uid: 0, gid: 0 },
        )
        .unwrap();
    local_vfs.write(open.fh, 0, &payload).unwrap();
    local_vfs.release(open.fh).unwrap();
    local_vfs.seal_all_now().unwrap();

    caller_rt.block_on(async {
        let packer = Packer::new(
            local_vfs.clone(),
            remote.clone(),
            PackerConfig {
                host_free_bytes_override: Some(Arc::new(|| 100 * 1024 * 1024 * 1024)),
                ..PackerConfig::default()
            },
        );
        let summary = packer.flush().await.unwrap();
        assert_eq!(summary.packs_uploaded, 1);
    });
    local_vfs.evictor().unwrap().evict_to_target(0).unwrap();

    let read_open = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    let payload_len = payload.len() as u32;
    let missing = match vfs.try_read_inline(read_open.fh, 0, payload_len).unwrap() {
        ReadOutcome::NeedsHydrate(chunks) => chunks,
        ReadOutcome::Ready(_) => panic!("expected cold read after eviction"),
    };
    let vfs_for_cold = vfs.clone();
    let hydrated = caller_rt
        .block_on(fs.spawn_remote(async move {
            vfs_for_cold
                .read_cold_async(read_open.fh, 0, payload_len, missing)
                .await
        }))
        .unwrap()
        .unwrap();
    assert_eq!(hydrated, payload);
    vfs.release(read_open.fh).unwrap();

    // 3. Dropping a shared-handle `BottomlessFs` inside the caller runtime must neither panic nor
    //    shut down the caller runtime; ambient multi-thread runtime is also auto-reused.
    caller_rt.block_on(async {
        drop(fs);
        let ambient_fs =
            BottomlessFs::new(vfs.clone(), clock.clone(), MountConfig::new("ambient-rt")).unwrap();
        assert_eq!(
            ambient_fs.remote_handle().id(),
            tokio::runtime::Handle::current().id()
        );
        drop(ambient_fs);
    });

    // 4. Standalone construction outside any Tokio runtime falls back to a dedicated owned runtime.
    let fallback_fs =
        BottomlessFs::new(vfs.clone(), clock.clone(), MountConfig::new("fallback-rt")).unwrap();
    assert_ne!(fallback_fs.remote_handle().id(), caller_rt.handle().id());
    let fallback_thread = fallback_fs
        .remote_handle()
        .block_on(fallback_fs.spawn_remote(async {
            std::thread::current()
                .name()
                .unwrap_or_default()
                .to_string()
        }))
        .unwrap();
    assert_eq!(fallback_thread, "bottomless-remote");

    // 5. Explicit `CurrentThread` Tokio handle is rejected with `InvalidInput` to prevent deadlocks.
    let current_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut bad_cfg = MountConfig::new("bad-current-rt");
    bad_cfg.runtime_handle = Some(current_rt.handle().clone());
    let err = BottomlessFs::new(vfs, clock, bad_cfg).unwrap_err();
    match err {
        bottomless_fuse::error::MountError::Runtime(io_err) => {
            assert_eq!(io_err.kind(), std::io::ErrorKind::InvalidInput);
        }
        other => panic!("expected MountError::Runtime(InvalidInput), got {other:?}"),
    }
}

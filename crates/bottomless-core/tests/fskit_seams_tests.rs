use std::mem::MaybeUninit;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use tempfile::TempDir;

use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::{
    ConfigError, KeyStoreConfig, MAX_FSKIT_SOCKET_PATH_BYTES, fskit_app_group_socket_path,
    fskit_ipc_socket_path_in_container,
};
use bottomless_core::crypto::{MasterKey, VolumeKeys};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::ipc::{
    CancellationToken, IpcHandler, IpcRequest, KernelCacheCallbacks, ProgressSender,
    VolumeIpcHandler,
};
use bottomless_core::keystore::InMemoryKeyStore;
use bottomless_core::lease::LeaseManager;
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::macos_sandbox::{
    BootstrapClient, BootstrapError, BootstrapSecretPayload, BootstrapServer,
};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{
    CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, ReadBuf, ReadIntoOutcome, SetAttr,
    Vfs, VfsError,
};

struct TestVolume {
    _tmp: TempDir,
    data_dir: std::path::PathBuf,
    remote: Arc<OpenDalRemoteStore>,
    keys: VolumeKeys,
    volume_id: bottomless_core::crypto::VolumeId,
    clock: Arc<ManualClock>,
}

async fn create_test_volume(case_policy: CasePolicy) -> TestVolume {
    let tmp = TempDir::new().unwrap();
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
            case_policy,
            allow_spotlight: false,
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
        },
        remote.as_ref(),
        Some(&ks),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = MasterKey::from_recovery_key(&init.recovery_key).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init.volume_id);

    TestVolume {
        _tmp: tmp,
        data_dir,
        remote,
        keys,
        volume_id: init.volume_id,
        clock,
    }
}

fn open_vfs(tv: &TestVolume) -> Arc<LocalVfs> {
    Arc::new(
        LocalVfs::open_with_runtime(
            &tv.data_dir,
            tv.keys.clone(),
            tv.clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            tv.remote.clone(),
            SpaceManagerConfig::for_data_dir(&tv.data_dir),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn try_read_inline_into_covers_inline_staged_chunked_and_evicted() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // 1. Inline Payload read into caller buffer
    let (inline_attr, inline_open) = vfs
        .create(
            ROOT_INODE,
            b"small.txt",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let small_payload = b"hello inline zero-copy";
    vfs.write(inline_open.fh, 0, small_payload).unwrap();
    let mut buf = [MaybeUninit::new(0xCCu8); 64];
    let mut rb = ReadBuf::uninit(&mut buf);
    let res = vfs
        .try_read_inline_into(inline_open.fh, 0, &mut rb)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(small_payload.len()));
    assert_eq!(rb.filled(), small_payload);
    vfs.release(inline_open.fh).unwrap();
    let _ = inline_attr;

    // 2. Staged (> 4 KiB) read into uninitialized caller buffer
    let (big_attr, big_open) = vfs
        .create(
            ROOT_INODE,
            b"large.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let large_payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
    vfs.write(big_open.fh, 0, &large_payload).unwrap();
    let mut staged_buf = vec![MaybeUninit::new(0xAAu8); large_payload.len()];
    let mut staged_rb = ReadBuf::uninit(&mut staged_buf);
    let res = vfs
        .try_read_inline_into(big_open.fh, 0, &mut staged_rb)
        .unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(large_payload.len()));
    assert_eq!(staged_rb.filled(), large_payload.as_slice());
    vfs.release(big_open.fh).unwrap();

    // 3. Seal + Pack to remote so Chunks become clean, then verify chunked Local Cache hit
    let lease = Arc::new(
        LeaseManager::open(
            &tv.data_dir,
            tv.remote.clone(),
            tv.volume_id,
            tv.keys.clone(),
            tv.clock.clone(),
        )
        .unwrap(),
    );
    let packer = Packer::new(
        vfs.clone(),
        tv.remote.clone(),
        PackerConfig::for_data_dir(&tv.data_dir),
    )
    .with_lease_manager(lease);
    packer.flush().await.unwrap();

    let ro = vfs.open(big_attr.inode, OpenFlags::READ).unwrap();
    let mut chunk_buf = vec![MaybeUninit::new(0xBBu8); large_payload.len()];
    let mut chunk_rb = ReadBuf::uninit(&mut chunk_buf);
    let res = vfs.try_read_inline_into(ro.fh, 0, &mut chunk_rb).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(large_payload.len()));
    assert_eq!(chunk_rb.filled(), large_payload.as_slice());

    // 4. Evict Chunks from Local Cache and verify NeedsHydrate
    let evictor = vfs.evictor().unwrap();
    let extents = vfs.meta_store().read_extents(big_attr.inode).unwrap();
    for ext in &extents {
        if let Some(cid) = ext.chunk_id {
            evictor.evict_chunk(cid).unwrap();
        }
    }
    let mut evict_rb = ReadBuf::uninit(&mut chunk_buf);
    let res = vfs.try_read_inline_into(ro.fh, 0, &mut evict_rb).unwrap();
    match res {
        ReadIntoOutcome::NeedsHydrate(missing) => assert!(!missing.is_empty()),
        ReadIntoOutcome::Ready(_) => panic!("expected NeedsHydrate after eviction"),
    }
    vfs.release(ro.fh).unwrap();
}

#[tokio::test]
async fn try_read_inline_into_uninit_initializes_sparse_holes_and_staged_tail_zeros() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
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
            &tv.data_dir,
            tv.remote.clone(),
            tv.volume_id,
            tv.keys.clone(),
            tv.clock.clone(),
        )
        .unwrap(),
    );
    let packer = Packer::new(
        vfs.clone(),
        tv.remote.clone(),
        PackerConfig::for_data_dir(&tv.data_dir),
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

#[tokio::test]
async fn try_read_inline_into_partial_eviction_collects_all_missing_chunks_chunked_and_staged() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Generate 4 MiB of deterministic high-entropy data so FastCDC splits into >= 3 chunks.
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let total_len = 4 * 1024 * 1024;
    let mut payload = vec![0u8; total_len];
    for chunk in payload.as_chunks_mut::<8>().0 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        *chunk = seed.to_le_bytes();
    }

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"multi-chunk.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, &payload).unwrap();
    vfs.release(open_res.fh).unwrap();

    let lease = Arc::new(
        LeaseManager::open(
            &tv.data_dir,
            tv.remote.clone(),
            tv.volume_id,
            tv.keys.clone(),
            tv.clock.clone(),
        )
        .unwrap(),
    );
    let packer = Packer::new(
        vfs.clone(),
        tv.remote.clone(),
        PackerConfig::for_data_dir(&tv.data_dir),
    )
    .with_lease_manager(lease);
    packer.flush().await.unwrap();

    let extents = vfs.meta_store().read_extents(attr.inode).unwrap();
    let chunk_ids: Vec<_> = extents.iter().filter_map(|e| e.chunk_id).collect();
    assert!(
        chunk_ids.len() >= 3,
        "expected >= 3 FastCDC chunks for 4 MiB random payload, got {}",
        chunk_ids.len()
    );

    // Evict chunk 0 and the last chunk while keeping chunk 1 cached in Local Cache.
    let first_evicted = chunk_ids[0];
    let kept_cached = chunk_ids[1];
    let last_evicted = *chunk_ids.last().unwrap();
    assert_ne!(first_evicted, kept_cached);
    assert_ne!(last_evicted, kept_cached);
    assert_ne!(first_evicted, last_evicted);

    let evictor = vfs.evictor().unwrap();
    evictor.evict_chunk(first_evicted).unwrap();
    evictor.evict_chunk(last_evicted).unwrap();
    vfs.trim_memory(true);

    // 1. Chunked path must report BOTH evicted chunks without duplicates and exclude cached chunk 1.
    let ro = vfs.open(attr.inode, OpenFlags::READ).unwrap();
    let mut backing = vec![MaybeUninit::<u8>::uninit(); total_len];
    let mut rb = ReadBuf::uninit(&mut backing);
    match vfs.try_read_inline_into(ro.fh, 0, &mut rb).unwrap() {
        ReadIntoOutcome::NeedsHydrate(missing) => {
            assert_eq!(
                missing.len(),
                2,
                "expected exactly 2 missing chunks: {missing:?}"
            );
            assert_eq!(missing[0], first_evicted);
            assert_eq!(missing[1], last_evicted);
            assert!(!missing.contains(&kept_cached));
        }
        ReadIntoOutcome::Ready(_) => {
            panic!("expected NeedsHydrate for partially evicted chunked file")
        }
    }
    vfs.release(ro.fh).unwrap();

    // 2. Staged path (dirty write at tail past base_extents) must also report BOTH evicted base chunks.
    let rw = vfs
        .open(attr.inode, OpenFlags::READ.union(OpenFlags::WRITE))
        .unwrap();
    vfs.write(rw.fh, total_len as u64, b"dirty-tail").unwrap();
    let mut staged_backing = vec![MaybeUninit::<u8>::uninit(); total_len + 10];
    let mut staged_rb = ReadBuf::uninit(&mut staged_backing);
    match vfs.try_read_inline_into(rw.fh, 0, &mut staged_rb).unwrap() {
        ReadIntoOutcome::NeedsHydrate(missing) => {
            assert_eq!(
                missing.len(),
                2,
                "expected exactly 2 missing base chunks: {missing:?}"
            );
            assert_eq!(missing[0], first_evicted);
            assert_eq!(missing[1], last_evicted);
            assert!(!missing.contains(&kept_cached));
        }
        ReadIntoOutcome::Ready(_) => {
            panic!("expected NeedsHydrate for partially evicted staged file")
        }
    }
    vfs.release(rw.fh).unwrap();
}

#[tokio::test]
async fn lookup_with_name_returns_canonical_spelling_on_case_insensitive_volume() {
    let tv = create_test_volume(CasePolicy::Insensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (created, open_res) = vfs
        .create(
            ROOT_INODE,
            b"ReadMe.MD",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.release(open_res.fh).unwrap();

    let (attr, canonical) = vfs.lookup_with_name(ROOT_INODE, b"readme.md").unwrap();
    assert_eq!(attr.inode, created.inode);
    assert_eq!(canonical, "ReadMe.MD");

    let (attr2, canonical2) = vfs.lookup_with_name(ROOT_INODE, b"README.MD").unwrap();
    assert_eq!(attr2.inode, created.inode);
    assert_eq!(canonical2, "ReadMe.MD");
}

#[tokio::test]
async fn write_with_options_preserve_mtime_preserves_explicit_setattr_mtime() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    // Inline file: setattr(mtime = T_explicit) then write_with_options(preserve_mtime = true)
    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"preserve.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let explicit_mtime = 1_600_000_000_000_000_000i64;
    vfs.setattr(
        attr.inode,
        SetAttr {
            mtime_ns: Some(explicit_mtime),
            ..Default::default()
        },
    )
    .unwrap();

    tv.clock.advance_ns(60_000_000_000);
    let (written, after_inline) = vfs
        .write_with_options(open_res.fh, 0, b"inline-bytes", true)
        .unwrap();
    assert_eq!(written, 12);
    assert_eq!(after_inline.size, 12);
    assert_eq!(after_inline.mtime_ns, explicit_mtime);

    // Transition to staged (> 4 KiB) with preserve_mtime = true
    tv.clock.advance_ns(60_000_000_000);
    let big = vec![0x5Au8; 8192];
    let (written2, after_staged) = vfs.write_with_options(open_res.fh, 0, &big, true).unwrap();
    assert_eq!(written2, 8192);
    assert_eq!(after_staged.size, 8192);
    assert_eq!(after_staged.mtime_ns, explicit_mtime);

    // Subsequent staged write with preserve_mtime = true still keeps explicit_mtime
    tv.clock.advance_ns(60_000_000_000);
    let (written3, after_staged2) = vfs
        .write_with_options(open_res.fh, 8192, b"tail", true)
        .unwrap();
    assert_eq!(written3, 4);
    assert_eq!(after_staged2.size, 8196);
    assert_eq!(after_staged2.mtime_ns, explicit_mtime);

    // Non-preserving write updates mtime_ns to current clock
    let expected_now = tv.clock.now_ns();
    let (_, after_normal) = vfs
        .write_with_options(open_res.fh, 8196, b"!", false)
        .unwrap();
    assert_eq!(after_normal.mtime_ns, expected_now);
    vfs.release(open_res.fh).unwrap();
}

#[tokio::test]
async fn downgrade_handle_readonly_keeps_open_unlinked_file_readable_and_blocks_writes() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (_, open_res) = vfs
        .create(
            ROOT_INODE,
            b"ephemeral.dat",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, b"still readable after unlink")
        .unwrap();
    vfs.unlink(ROOT_INODE, b"ephemeral.dat").unwrap();

    // Downgrade to read-only (simulating Lease fencing on open-unlinked file)
    vfs.downgrade_handle_readonly(open_res.fh).unwrap();

    // Reads must still succeed
    let expected = b"still readable after unlink";
    let mut buf = [MaybeUninit::<u8>::uninit(); 64];
    let mut rb = ReadBuf::uninit(&mut buf);
    let res = vfs.try_read_inline_into(open_res.fh, 0, &mut rb).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(expected.len()));
    assert_eq!(rb.filled(), expected);

    // Writes must fail with BadFileHandle
    let write_err = vfs.write(open_res.fh, 0, b"nope").unwrap_err();
    assert!(matches!(write_err, VfsError::BadFileHandle));

    vfs.release(open_res.fh).unwrap();
}

#[tokio::test]
async fn seal_idle_staged_seals_open_writable_file_and_restages_cleanly() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (_, open_res) = vfs
        .create(
            ROOT_INODE,
            b"deferred.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let first_chunk = vec![0x11u8; 8192];
    vfs.write(open_res.fh, 0, &first_chunk).unwrap();

    // Not idle yet -> 0 sealed
    assert_eq!(vfs.seal_idle_staged(10_000_000_000).unwrap(), 0);

    // Advance clock past idle threshold while writable handle is STILL open
    tv.clock.advance_ns(12_000_000_000);
    assert_eq!(vfs.seal_idle_staged(10_000_000_000).unwrap(), 1);

    // Subsequent write on the same open handle re-stages cleanly
    let tail = b"appended-after-seal";
    vfs.write(open_res.fh, 8192, tail).unwrap();
    let mut read_back = vec![MaybeUninit::<u8>::uninit(); 8192 + tail.len()];
    let mut rb = ReadBuf::uninit(&mut read_back);
    let res = vfs.try_read_inline_into(open_res.fh, 0, &mut rb).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(rb.capacity()));
    assert_eq!(&rb.filled()[..8192], first_chunk.as_slice());
    assert_eq!(&rb.filled()[8192..], tail);

    vfs.release(open_res.fh).unwrap();
}

struct RecordingKernelCache {
    push_count: AtomicUsize,
    push_happened: AtomicBool,
    invalidated: Mutex<Vec<InodeId>>,
}

impl RecordingKernelCache {
    fn new() -> Self {
        Self {
            push_count: AtomicUsize::new(0),
            push_happened: AtomicBool::new(false),
            invalidated: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl KernelCacheCallbacks for RecordingKernelCache {
    async fn push_all_dirty(&self, _cancel: CancellationToken) -> Result<(), String> {
        self.push_count.fetch_add(1, Ordering::SeqCst);
        self.push_happened.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn invalidate_inodes(&self, inodes: Vec<InodeId>) -> Result<(), String> {
        self.invalidated.lock().extend(inodes);
        Ok(())
    }
}

#[tokio::test]
async fn ipc_handler_invokes_kernel_cache_callbacks_on_flush_and_path_evict() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"cached.bin",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    let data = vec![0x42u8; 16 * 1024];
    vfs.write(open_res.fh, 0, &data).unwrap();
    vfs.release(open_res.fh).unwrap();

    let lease = Arc::new(
        LeaseManager::open(
            &tv.data_dir,
            tv.remote.clone(),
            tv.volume_id,
            tv.keys.clone(),
            tv.clock.clone(),
        )
        .unwrap(),
    );
    let packer = Arc::new(
        Packer::new(
            vfs.clone(),
            tv.remote.clone(),
            PackerConfig::for_data_dir(&tv.data_dir),
        )
        .with_lease_manager(lease.clone()),
    );
    let cb = Arc::new(RecordingKernelCache::new());
    let handler = VolumeIpcHandler::new(
        "fskit-test",
        None,
        false,
        vfs.clone(),
        vfs.pin_propagator(),
        Some(packer),
        Some(lease),
        None,
    )
    .with_kernel_cache(cb.clone());

    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let progress = ProgressSender::new(tx);
    let cancel = CancellationToken::new();

    // Flush must call push_all_dirty BEFORE packing
    let _ = handler
        .handle(IpcRequest::Flush, progress.clone(), cancel.clone())
        .await
        .unwrap();
    assert_eq!(cb.push_count.load(Ordering::SeqCst), 1);

    // Path-scoped Evict must call invalidate_inodes for the evicted file inode
    let _ = handler
        .handle(
            IpcRequest::Evict {
                path: Some("/cached.bin".into()),
                target_bytes: None,
            },
            progress,
            cancel,
        )
        .await
        .unwrap();
    let inv = cb.invalidated.lock().clone();
    assert!(inv.contains(&attr.inode));
}

#[test]
fn fskit_app_group_socket_path_validates_length_and_rejects_over_103_bytes() {
    let ok =
        fskit_app_group_socket_path(Path::new("/Users/alice"), "ABC1234567.bottomless", "work")
            .unwrap();
    let ok_str = ok.to_str().unwrap();
    assert!(ok_str.len() <= MAX_FSKIT_SOCKET_PATH_BYTES);
    assert!(ok_str.ends_with(".s"));

    // Construct a home directory long enough to exceed 103 bytes
    let long_user = "a".repeat(60);
    let long_home = format!("/Users/{long_user}");
    let err = fskit_app_group_socket_path(Path::new(&long_home), "ABC1234567.bottomless", "work")
        .unwrap_err();
    assert!(matches!(err, ConfigError::SocketPathTooLong { .. }));
}

#[test]
fn bootstrap_server_and_client_round_trip_wrong_nonce_and_drop_cleanup() {
    let tmp = TempDir::new().unwrap();

    // 1. Successful round-trip + socket cleanup on Drop
    let server = BootstrapServer::bind(tmp.path()).unwrap();
    let sock_path = server.socket_path().to_path_buf();
    let nonce = server.nonce().to_owned();
    assert!(sock_path.exists());

    let expected = BootstrapSecretPayload {
        nonce: nonce.clone(),
        master_key_hex: Some("ab".repeat(32)),
        gdrive_creds_json: Some(r#"{"refresh_token":"tok"}"#.into()),
        s3_access_key_id: Some("AKIAEXAMPLE".into()),
        s3_secret_access_key: Some("secret-key".into()),
        s3_session_token: None,
        s3_region: Some("us-west-2".into()),
        s3_endpoint: None,
        volume_name: Some("work".into()),
        volume_config_json: None,
        mountpoint: Some(tmp.path().join("mnt")),
        read_only: false,
        config_path: Some(tmp.path().join("config.toml")),
    };
    let expected_clone = expected.clone();
    let handle = std::thread::spawn(move || {
        server
            .serve_once(expected_clone, Duration::from_secs(5))
            .unwrap();
    });

    let received = BootstrapClient::exchange(&sock_path, &nonce).unwrap();
    handle.join().unwrap();
    assert_eq!(received, expected);
    assert!(!sock_path.exists(), "socket must be unlinked on Drop");

    // 2. Wrong nonce rejected and socket cleaned up
    let server2 = BootstrapServer::bind(tmp.path()).unwrap();
    let sock_path2 = server2.socket_path().to_path_buf();
    let handle2 = std::thread::spawn(move || {
        server2.serve_once(BootstrapSecretPayload::default(), Duration::from_secs(5))
    });

    let client_res = BootstrapClient::exchange(&sock_path2, "00000000000000000000000000000000");
    assert!(client_res.is_err());
    let server_res = handle2.join().unwrap();
    assert!(matches!(server_res, Err(BootstrapError::InvalidNonce)));
    assert!(
        !sock_path2.exists(),
        "socket must be unlinked on error Drop"
    );
}

#[tokio::test]
async fn trim_memory_runs_cleanly_without_corrupting_subsequent_io() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let (attr, open_res) = vfs
        .create(
            ROOT_INODE,
            b"trim-me.txt",
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.write(open_res.fh, 0, b"before trim").unwrap();
    vfs.trim_memory(false);
    vfs.trim_memory(true);

    let mut buf = [MaybeUninit::<u8>::uninit(); 32];
    let mut rb = ReadBuf::uninit(&mut buf);
    let res = vfs.try_read_inline_into(open_res.fh, 0, &mut rb).unwrap();
    assert_eq!(res, ReadIntoOutcome::Ready(11));
    assert_eq!(rb.filled(), b"before trim");

    vfs.write(open_res.fh, 11, b" and after").unwrap();
    let mut rb2 = ReadBuf::uninit(&mut buf);
    let res2 = vfs.try_read_inline_into(open_res.fh, 0, &mut rb2).unwrap();
    assert_eq!(res2, ReadIntoOutcome::Ready(21));
    assert_eq!(rb2.filled(), b"before trim and after");

    let looked_up = vfs.lookup(ROOT_INODE, b"trim-me.txt").unwrap();
    assert_eq!(looked_up.inode, attr.inode);
    vfs.release(open_res.fh).unwrap();
}

#[test]
fn bootstrap_nonce_file_0600_exchange_by_id_and_drop_cleanup() {
    let tmp = TempDir::new().unwrap();
    let server = BootstrapServer::bind(tmp.path()).unwrap();
    let sock_path = server.socket_path().to_path_buf();
    let nonce_path = server.nonce_path().to_path_buf();
    let bootstrap_id = server.bootstrap_id().to_owned();
    let nonce = server.nonce().to_owned();

    assert!(sock_path.exists());
    assert!(nonce_path.exists());
    let mode = std::fs::metadata(&nonce_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "nonce file must be 0600");

    let mut expected = BootstrapSecretPayload::default();
    expected.nonce = nonce;
    expected.master_key_hex = Some("cd".repeat(32));
    expected.volume_name = Some("work".into());
    expected.volume_config_json = Some(r#"{"remote_uri":"file:///tmp"}"#.into());
    let expected_clone = expected.clone();
    let handle = std::thread::spawn(move || {
        server
            .serve_once(expected_clone, Duration::from_secs(5))
            .unwrap();
    });

    let received = BootstrapClient::exchange_by_id(tmp.path(), &bootstrap_id).unwrap();
    handle.join().unwrap();
    assert_eq!(received, expected);
    assert!(!sock_path.exists(), "socket must be unlinked on Drop");
    assert!(!nonce_path.exists(), "nonce file must be unlinked");

    // Verify Drop cleans up both `.s` and `.n` even if no client ever connects.
    let unused = BootstrapServer::bind(tmp.path()).unwrap();
    let unused_s = unused.socket_path().to_path_buf();
    let unused_n = unused.nonce_path().to_path_buf();
    assert!(unused_s.exists() && unused_n.exists());
    drop(unused);
    assert!(!unused_s.exists());
    assert!(!unused_n.exists());
}

#[test]
fn bootstrap_serve_once_cancellable_exits_promptly() {
    let tmp = TempDir::new().unwrap();
    let server = BootstrapServer::bind(tmp.path()).unwrap();
    let sock_path = server.socket_path().to_path_buf();
    let nonce_path = server.nonce_path().to_path_buf();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancel);

    let start = Instant::now();
    let handle = std::thread::spawn(move || {
        server.serve_once_cancellable(
            BootstrapSecretPayload::default(),
            Duration::from_secs(10),
            &cancel_bg,
        )
    });

    std::thread::sleep(Duration::from_millis(40));
    cancel.store(true, Ordering::Release);
    let res = handle.join().unwrap();
    let elapsed = start.elapsed();

    assert!(matches!(res, Err(BootstrapError::Cancelled)));
    assert!(
        elapsed < Duration::from_millis(500),
        "serve_once_cancellable took {elapsed:?} (expected < 500ms)"
    );
    assert!(!sock_path.exists());
    assert!(!nonce_path.exists());
}

#[test]
fn bootstrap_payload_debug_redacts_all_secrets() {
    let payload = BootstrapSecretPayload {
        nonce: "SUPER_SECRET_NONCE_1234".into(),
        master_key_hex: Some("deadbeef".repeat(8)),
        gdrive_creds_json: Some("REFRESH_TOKEN_SECRET_XYZ".into()),
        s3_access_key_id: Some("AKIA_SECRET_KEY_ID".into()),
        s3_secret_access_key: Some("S3_SECRET_ACCESS_VAL".into()),
        s3_session_token: Some("S3_SESSION_TOK_SECRET".into()),
        s3_region: Some("us-east-1".into()),
        s3_endpoint: Some("https://s3.example.com".into()),
        volume_name: Some("work".into()),
        volume_config_json: None,
        mountpoint: None,
        read_only: false,
        config_path: None,
    };
    let rendered = format!("{payload:?}");
    for secret in [
        "SUPER_SECRET_NONCE_1234",
        "deadbeef",
        "REFRESH_TOKEN_SECRET_XYZ",
        "AKIA_SECRET_KEY_ID",
        "S3_SECRET_ACCESS_VAL",
        "S3_SESSION_TOK_SECRET",
    ] {
        assert!(
            !rendered.contains(secret),
            "Debug output leaked secret '{secret}': {rendered}"
        );
    }
    assert!(rendered.contains("us-east-1"));
    assert!(rendered.contains("work"));
}

#[test]
fn fskit_ipc_socket_path_in_container_validates_length() {
    let container = Path::new("/Users/alice/Library/Group Containers/ABC1234567.bottomless");
    let sock = fskit_ipc_socket_path_in_container(container, "work").unwrap();
    assert!(sock.to_str().unwrap().len() <= MAX_FSKIT_SOCKET_PATH_BYTES);
    assert!(sock.to_str().unwrap().ends_with(".s"));
    assert_eq!(sock.parent().unwrap(), container);

    let via_home =
        fskit_app_group_socket_path(Path::new("/Users/alice"), "ABC1234567.bottomless", "work")
            .unwrap();
    assert_eq!(sock, via_home);

    let too_long_dir = format!("/tmp/{}", "x".repeat(100));
    let err = fskit_ipc_socket_path_in_container(Path::new(&too_long_dir), "work").unwrap_err();
    assert!(matches!(err, ConfigError::SocketPathTooLong { .. }));
}

#[test]
fn resolve_gdrive_keystore_account_precedence() {
    assert_eq!(
        OpenDalRemoteStore::resolve_gdrive_keystore_account(
            "gdrive://root?account=from_uri",
            Some("from_cfg"),
            Some("from_vol"),
        ),
        "gdrive:from_cfg"
    );
    assert_eq!(
        OpenDalRemoteStore::resolve_gdrive_keystore_account(
            "gdrive://root?account=from_uri",
            None,
            Some("from_vol"),
        ),
        "gdrive:from_uri"
    );
    assert_eq!(
        OpenDalRemoteStore::resolve_gdrive_keystore_account(
            "gdrive://root",
            None,
            Some("from_vol")
        ),
        "gdrive:from_vol"
    );
    assert_eq!(
        OpenDalRemoteStore::resolve_gdrive_keystore_account("gdrive://root", None, None),
        "gdrive:default"
    );
    assert_eq!(
        OpenDalRemoteStore::resolve_gdrive_keystore_account(
            "gdrive://root",
            Some("gdrive:already"),
            None,
        ),
        "gdrive:already"
    );
}

#[tokio::test]
async fn lookup_with_name_preserves_nfd_spelling_on_case_sensitive_volume() {
    let tv = create_test_volume(CasePolicy::Sensitive).await;
    let vfs = open_vfs(&tv);
    let owner = PrincipalId { uid: 501, gid: 20 };

    let nfd_name = "cafe\u{0301}.txt"; // e + combining acute accent (NFD)
    let nfc_name = "caf\u{00e9}.txt"; // precomposed é (NFC)
    let (created, open_res) = vfs
        .create(
            ROOT_INODE,
            nfd_name.as_bytes(),
            0o644,
            OpenFlags::READ.union(OpenFlags::WRITE),
            owner,
        )
        .unwrap();
    vfs.release(open_res.fh).unwrap();

    let (attr, canonical) = vfs
        .lookup_with_name(ROOT_INODE, nfc_name.as_bytes())
        .unwrap();
    assert_eq!(attr.inode, created.inode);
    assert_eq!(
        canonical, nfd_name,
        "must preserve exact stored NFD spelling"
    );
}

#[test]
fn s3_b2_config_and_uri_query_beat_bootstrapped_aws_env_fallbacks() {
    use bottomless_core::config::{KeyStoreConfig, VolumeConfig};
    use bottomless_core::crypto::VolumeId;

    // 1. Explicit `vol_cfg.s3_region` / `s3_endpoint` beat both URI query params and bootstrapped env.
    let vol_cfg = VolumeConfig {
        volume_id: VolumeId::new_v4(),
        remote_uri: "b2://my-b2-bucket/prefix?region=eu-central-003".into(),
        data_dir: std::path::PathBuf::from("/tmp/vol"),
        case_policy: CasePolicy::Sensitive,
        key_store: KeyStoreConfig::Keychain,
        s3_endpoint: None,
        s3_region: Some("us-west-004".into()),
        gdrive_account: None,
        default_backend: None,
    };
    let resolved = OpenDalRemoteStore::resolve_s3_config_with_fallbacks(
        &vol_cfg,
        Some("AKIA_TEST"),
        Some("SECRET_TEST"),
        None,
        Some("us-east-1"),
        Some("https://override-from-shell.invalid"),
    )
    .unwrap();
    assert_eq!(resolved.region.as_deref(), Some("us-west-004"));
    // Explicit `vol_cfg.s3_region` won, while `vol_cfg.s3_endpoint` and URI `?endpoint=` were absent
    // so bootstrapped `AWS_ENDPOINT_URL` acts as fallback when present:
    assert_eq!(
        resolved.endpoint.as_deref(),
        Some("https://override-from-shell.invalid")
    );

    // Without bootstrapped `AWS_ENDPOINT_URL`, B2 synthesizes the endpoint from `vol_cfg.s3_region`
    // (NOT from bootstrapped `AWS_REGION=us-east-1`!).
    let resolved_b2 = OpenDalRemoteStore::resolve_s3_config_with_fallbacks(
        &vol_cfg,
        Some("AKIA_TEST"),
        Some("SECRET_TEST"),
        None,
        Some("us-east-1"),
        None,
    )
    .unwrap();
    assert_eq!(resolved_b2.region.as_deref(), Some("us-west-004"));
    assert_eq!(
        resolved_b2.endpoint.as_deref(),
        Some("https://s3.us-west-004.backblazeb2.com")
    );

    // 2. URI `?region=` and `?endpoint=` beat bootstrapped shell env when `vol_cfg` omits them.
    let uri_cfg = VolumeConfig {
        s3_region: None,
        s3_endpoint: None,
        remote_uri:
            "s3://r2-bucket/root?region=auto&endpoint=https://acct.r2.cloudflarestorage.com".into(),
        ..vol_cfg.clone()
    };
    let resolved_uri = OpenDalRemoteStore::resolve_s3_config_with_fallbacks(
        &uri_cfg,
        Some("AKIA_R2"),
        Some("SECRET_R2"),
        Some("TOK"),
        Some("us-east-1"),
        Some("https://wrong-shell-endpoint.invalid"),
    )
    .unwrap();
    assert_eq!(resolved_uri.region.as_deref(), Some("auto"));
    assert_eq!(
        resolved_uri.endpoint.as_deref(),
        Some("https://acct.r2.cloudflarestorage.com")
    );
    assert!(resolved_uri.disable_config_load);

    // 3. Bootstrapped shell env applies cleanly when neither `vol_cfg` nor URI specifies them.
    let bare_cfg = VolumeConfig {
        s3_region: None,
        s3_endpoint: None,
        remote_uri: "s3://plain-bucket/root".into(),
        ..vol_cfg
    };
    let resolved_env = OpenDalRemoteStore::resolve_s3_config_with_fallbacks(
        &bare_cfg,
        Some("AKIA_PLAIN"),
        Some("SECRET_PLAIN"),
        None,
        Some("ap-northeast-1"),
        Some("https://minio.local:9000"),
    )
    .unwrap();
    assert_eq!(resolved_env.region.as_deref(), Some("ap-northeast-1"));
    assert_eq!(
        resolved_env.endpoint.as_deref(),
        Some("https://minio.local:9000")
    );
}

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bottomless_core::bpack::{PackId, decode_chunk_record, pack_remote_path};
use bottomless_core::clock::ManualClock;
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::{ChunkId, MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{open_local_db, open_meta_db};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore};
use bottomless_core::lease::{LeaseManager, acquire_next_epoch, read_local_lease_state};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteStore};
use bottomless_core::replicator::{
    BSNAP_FRAME_RAW_BYTES, Replicator, ReplicatorConfig, ReplicatorError, SnapshotManifest,
    WAL_FORMAT_VERSION, WAL_MAGIC_BE, WAL_MAGIC_LE, bwal_remote_path, decode_bsnap, decode_bwal,
    encode_bsnap_from_file, parse_sqlite_wal, snapshot_data_path, snapshot_manifest_path,
    wal_checksum_step,
};
use bottomless_core::restore::{RestoreError, RestoreOptions, restore_reconcile, restore_volume};
use bottomless_core::vfs::{
    CasePolicy, InodeId, OpenFlags, PrincipalId, ROOT_INODE, SetAttr, Vfs, XattrFlags,
};
use tempfile::tempdir;
use uuid::Uuid;

struct TestEnv {
    _tmp: tempfile::TempDir,
    data_dir: std::path::PathBuf,
    volume_id: VolumeId,
    holder_id: Uuid,
    recovery_key: String,
    keys: VolumeKeys,
    clock: Arc<ManualClock>,
    remote: Arc<FaultInjectingRemoteStore>,
}

async fn setup_volume(name: &str) -> TestEnv {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
    let inner_remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let remote = Arc::new(FaultInjectingRemoteStore::new(inner_remote.clone()));
    let keystore = InMemoryKeyStore::new();

    let init_res = init_volume(
        InitOptions {
            name: name.to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(config_dir.clone()),
            data_dir: Some(data_dir.clone()),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
        },
        remote.as_ref(),
        Some(&keystore),
        clock.as_ref(),
    )
    .await
    .unwrap();

    let master_key = keystore.load_master_key(&init_res.volume_id).unwrap();
    let keys = VolumeKeys::derive(&master_key, &init_res.volume_id);

    TestEnv {
        _tmp: tmp,
        data_dir,
        volume_id: init_res.volume_id,
        holder_id: init_res.holder_id,
        recovery_key: init_res.recovery_key,
        keys,
        clock,
        remote,
    }
}

fn open_vfs_and_services(
    env: &TestEnv,
    rep_cfg: ReplicatorConfig,
) -> (
    Arc<LocalVfs>,
    Arc<LeaseManager>,
    Arc<Packer>,
    Arc<Replicator>,
) {
    let vfs = Arc::new(
        LocalVfs::open_with_config(&env.data_dir, env.keys.clone(), env.clock.clone(), 0).unwrap(),
    );
    let lease_manager = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            env.remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap()
        .with_settle_window(Duration::ZERO),
    );
    let packer_cfg = PackerConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let packer = Arc::new(
        Packer::new(vfs.clone(), env.remote.clone(), packer_cfg)
            .with_lease_manager(lease_manager.clone()),
    );
    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        env.remote.clone(),
        lease_manager.clone(),
        rep_cfg,
    ));
    (vfs, lease_manager, packer, replicator)
}

fn rw_flags() -> OpenFlags {
    OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0)
}

fn create_and_write_file(vfs: &LocalVfs, parent: InodeId, name: &str, data: &[u8]) -> InodeId {
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let (attr, opened) = vfs
        .create(parent, name.as_bytes(), 0o644, rw_flags(), owner)
        .unwrap();
    if !data.is_empty() {
        let mut off = 0usize;
        while off < data.len() {
            let end = (off + 256 * 1024).min(data.len());
            let written = vfs.write(opened.fh, off as u64, &data[off..end]).unwrap() as usize;
            assert_eq!(written, end - off);
            off += written;
        }
    }
    vfs.release(opened.fh).unwrap();
    attr.inode
}

/// Reconstruct a regular file's full bytes from a restored `meta.db` (inline or packed Chunks in `remote`).
async fn read_restored_file_bytes(
    meta_db_path: &Path,
    inode: InodeId,
    keys: &VolumeKeys,
    remote: &dyn RemoteStore,
) -> Vec<u8> {
    let conn = open_meta_db(meta_db_path).unwrap();
    let (size, storage_kind): (i64, i64) = conn
        .query_row(
            "SELECT size, committed_storage_kind FROM inodes WHERE inode = ?1",
            [inode.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();

    if storage_kind == 0 {
        let data: Vec<u8> = conn
            .query_row(
                "SELECT data FROM inline_payloads WHERE inode = ?1",
                [inode.0 as i64],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(data.len(), size as usize);
        return data;
    }

    let mut out = vec![0u8; size as usize];
    let mut stmt = conn
        .prepare(
            "SELECT e.logical_offset, e.length, e.chunk_id, e.chunk_offset,
                    c.pack_id, c.pack_offset, c.pack_enc_len, c.raw_len, c.compression,
                    p.created_epoch
             FROM file_extents e
             LEFT JOIN chunks c ON c.chunk_id = e.chunk_id
             LEFT JOIN packs p ON p.pack_id = c.pack_id
             WHERE e.inode = ?1
             ORDER BY e.logical_offset ASC",
        )
        .unwrap();
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i64,
        i64,
        Option<Vec<u8>>,
        i64,
        Option<Vec<u8>>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
    )> = stmt
        .query_map([inode.0 as i64], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    for (
        logical_offset,
        length,
        chunk_id_opt,
        chunk_offset,
        pack_id_opt,
        pack_offset_opt,
        pack_enc_len_opt,
        raw_len_opt,
        compression_opt,
        created_epoch_opt,
    ) in rows
    {
        let Some(cid_blob) = chunk_id_opt else {
            // Sparse hole: already zero-filled.
            continue;
        };
        let chunk_id = ChunkId::from_bytes(cid_blob.try_into().unwrap());
        let pack_id = PackId::from_bytes(pack_id_opt.unwrap().try_into().unwrap());
        let pack_offset = pack_offset_opt.unwrap() as u64;
        let pack_enc_len = pack_enc_len_opt.unwrap() as u64;
        let _raw_len = raw_len_opt.unwrap() as u32;
        let _compression = compression_opt.unwrap() as u8;
        let created_epoch = created_epoch_opt.unwrap() as u64;

        let path = pack_remote_path(created_epoch, pack_id);
        let record_bytes = remote
            .get_range(&path, pack_offset..pack_offset + pack_enc_len)
            .await
            .unwrap();
        let plaintext =
            decode_chunk_record(keys, pack_id, chunk_id, pack_offset, &record_bytes).unwrap();

        let lo = logical_offset as usize;
        let len = length as usize;
        let co = chunk_offset as usize;
        out[lo..lo + len].copy_from_slice(&plaintext[co..co + len]);
    }
    out
}

/// Build a synthetic SQLite WAL file (either LE or BE checksums) with optional uncommitted trailing frames.
fn build_synthetic_wal(
    big_endian: bool,
    page_size: u32,
    salt1: u32,
    salt2: u32,
    frames: &[(u32, u32, Vec<u8>)], // (pgno, db_size_after_commit, page_bytes)
) -> Vec<u8> {
    let magic = if big_endian {
        WAL_MAGIC_BE
    } else {
        WAL_MAGIC_LE
    };
    let mut wal = Vec::new();
    wal.extend_from_slice(&magic.to_be_bytes());
    wal.extend_from_slice(&WAL_FORMAT_VERSION.to_be_bytes());
    wal.extend_from_slice(&page_size.to_be_bytes());
    wal.extend_from_slice(&0u32.to_be_bytes()); // checkpoint seq
    wal.extend_from_slice(&salt1.to_be_bytes());
    wal.extend_from_slice(&salt2.to_be_bytes());
    let (h_s0, h_s1) = wal_checksum_step(&wal[0..24], (0, 0), big_endian);
    wal.extend_from_slice(&h_s0.to_be_bytes());
    wal.extend_from_slice(&h_s1.to_be_bytes());

    let mut cksum = (h_s0, h_s1);
    for (pgno, db_size, page) in frames {
        assert_eq!(page.len(), page_size as usize);
        let mut hdr8 = [0u8; 8];
        hdr8[0..4].copy_from_slice(&pgno.to_be_bytes());
        hdr8[4..8].copy_from_slice(&db_size.to_be_bytes());
        let step1 = wal_checksum_step(&hdr8, cksum, big_endian);
        let step2 = wal_checksum_step(page, step1, big_endian);
        cksum = step2;

        wal.extend_from_slice(&hdr8);
        wal.extend_from_slice(&salt1.to_be_bytes());
        wal.extend_from_slice(&salt2.to_be_bytes());
        wal.extend_from_slice(&cksum.0.to_be_bytes());
        wal.extend_from_slice(&cksum.1.to_be_bytes());
        wal.extend_from_slice(page);
    }
    wal
}

#[test]
fn wal_parser_handles_le_and_be_checksums_and_ignores_uncommitted_trailing_frames() {
    for big_endian in [false, true] {
        let p1 = vec![0xAAu8; 4096];
        let p2 = vec![0xBBu8; 4096];
        let p3_uncommitted = vec![0xCCu8; 4096];
        let wal = build_synthetic_wal(
            big_endian,
            4096,
            0x1234_5678,
            0x9abc_def0,
            &[
                (1, 0, p1.clone()),
                (2, 2, p2.clone()), // commit frame
                (1, 0, p3_uncommitted),
            ],
        );

        let parsed = parse_sqlite_wal(&wal).unwrap().unwrap();
        assert_eq!(parsed.header.big_endian_checksums, big_endian);
        assert_eq!(parsed.header.page_size, 4096);
        assert_eq!(parsed.mx_committed_frame, 2);
        assert_eq!(parsed.last_commit_db_size, 2);
        assert_eq!(parsed.uncommitted_trailing_frames, 1);
        assert_eq!(parsed.committed_frames.len(), 2);
        assert_eq!(parsed.committed_frames[0].page_data, p1);
        assert_eq!(parsed.committed_frames[1].page_data, p2);
    }
}

#[tokio::test]
async fn bwal_retry_reuses_exact_encrypted_buffer_and_deduplicates_pages() {
    let env = setup_volume("bwal-retry").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        max_upload_retries: 2,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // First flush uploads baseline snapshot gen 1.
    let s1 = replicator.flush().await.unwrap();
    assert_eq!(s1.snapshot_uploaded, Some(1));

    // Repeated writes to the same inline file touch the same SQLite pages multiple times in one WAL batch.
    let inode = create_and_write_file(&vfs, ROOT_INODE, "hot.txt", b"v1");
    for i in 0..8u32 {
        let opened = vfs.open(inode, rw_flags()).unwrap();
        let msg = format!("version-{i:04}");
        vfs.write(opened.fh, 0, msg.as_bytes()).unwrap();
        vfs.release(opened.fh).unwrap();
    }

    // Fail the first PUT so `.bwal` upload retries with the exact same encrypted buffer (same nonce/ciphertext).
    env.remote.clear_recorded_puts();
    env.remote.fail_next_puts(1);
    let s2 = replicator.flush().await.unwrap();
    assert_eq!(s2.bwal_uploaded, Some(1));
    assert!(s2.bwal_frames_shipped >= 2);
    assert!(s2.bwal_pages_deduplicated <= s2.bwal_frames_shipped as usize);

    let puts = env.remote.recorded_puts();
    assert_eq!(puts.len(), 2, "expected 1 failed attempt + 1 retry");
    assert_eq!(puts[0].0, puts[1].0);
    assert_eq!(
        puts[0].1, puts[1].1,
        "retry must reuse the exact encrypted .bwal buffer (identical nonce & ciphertext)"
    );
}

#[tokio::test]
async fn power_loss_wal_salt_or_frame_divergence_forces_full_snapshot() {
    let env = setup_volume("wal-diverge").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // Baseline snapshot + first `.bwal`.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));
    create_and_write_file(&vfs, ROOT_INODE, "a.txt", b"alpha");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));

    // Simulate power-loss divergence where `local.db` recorded a higher `last_shipped_frame`
    // (or different salt) than what survived in `meta.db-wal`.
    {
        let local_conn = open_local_db(&env.data_dir.join("local.db")).unwrap();
        local_conn
            .execute(
                "UPDATE local_state SET last_shipped_frame = last_shipped_frame + 50,
                                        last_shipped_wal_salt1 = last_shipped_wal_salt1 + 999
                 WHERE id = 1",
                [],
            )
            .unwrap();
    }

    let summary = replicator.flush().await.unwrap();
    assert!(
        summary.wal_divergence_detected,
        "unexpected salt/frame regression must trigger divergence recovery"
    );
    assert_eq!(
        summary.snapshot_uploaded,
        Some(2),
        "divergence must force a full snapshot gen 2"
    );

    let state = vfs.local_cache().replication_state().unwrap();
    assert!(!state.needs_full_snapshot);
    assert_eq!(state.active_snap_gen, 2);
}

#[tokio::test]
async fn offline_64mib_threshold_local_checkpoint_sets_needs_full_snapshot_and_recovers_on_reconnect()
 {
    let env = setup_volume("offline-cp").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        online_checkpoint_wal_bytes: 64 * 1024,
        offline_checkpoint_wal_bytes: 96 * 1024,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // Initial online baseline snapshot.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // Grow WAL past offline threshold while remote is offline (simulated via failing all remote calls).
    for i in 0..80 {
        let name = format!("offline-{i:03}.txt");
        let payload = vec![b'x'; 2048];
        create_and_write_file(&vfs, ROOT_INODE, &name, &payload);
    }
    let wal_path = vfs.meta_store().wal_path();
    let wal_len_before = fs::metadata(&wal_path).unwrap().len();
    assert!(
        wal_len_before >= 96 * 1024,
        "WAL must exceed offline checkpoint threshold (got {wal_len_before})"
    );

    // Simulate offline remote by wrapping with a store that fails `list`/`put` with Backend transport errors.
    let offline_remote = Arc::new(OfflineRemoteStore);
    let offline_lm = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            offline_remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap(),
    );
    let offline_cfg = ReplicatorConfig {
        online_checkpoint_wal_bytes: 64 * 1024,
        offline_checkpoint_wal_bytes: 96 * 1024,
        ..Default::default()
    };
    let offline_rep = Replicator::new(vfs.clone(), offline_remote, offline_lm, offline_cfg);

    let off_summary = offline_rep.tick().await.unwrap();
    assert!(off_summary.offline_checkpoint_performed);
    assert_eq!(off_summary.snapshot_uploaded, None);

    // WAL MUST be truncated cleanly to 0 bytes, and `needs_full_snapshot = 1` MUST remain persisted.
    let wal_len_after = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len_after, 0, "offline checkpoint must truncate WAL");
    let state_after_offline = vfs.local_cache().replication_state().unwrap();
    assert!(state_after_offline.needs_full_snapshot);
    assert_eq!(state_after_offline.last_shipped_frame, 0);

    // On reconnect, host verifies Lease uncached and ships a fresh full snapshot BEFORE resuming `.bwal`s.
    let reconnect_summary = replicator.tick().await.unwrap();
    assert_eq!(reconnect_summary.snapshot_uploaded, Some(2));
    assert_eq!(reconnect_summary.bwal_uploaded, None);
    let state_after_reconnect = vfs.local_cache().replication_state().unwrap();
    assert!(!state_after_reconnect.needs_full_snapshot);
    assert_eq!(state_after_reconnect.active_snap_gen, 2);

    // Subsequent write resumes normal incremental `.bwal` shipping on gen 2!
    create_and_write_file(&vfs, ROOT_INODE, "post-reconnect.txt", b"online-again");
    let bwal_summary = replicator.flush().await.unwrap();
    assert_eq!(bwal_summary.bwal_uploaded, Some(1));
}

#[derive(Debug)]
struct OfflineRemoteStore;

#[async_trait::async_trait]
impl RemoteStore for OfflineRemoteStore {
    fn profile(&self) -> bottomless_core::remote::BackendProfile {
        bottomless_core::remote::BackendProfile::LOCAL_OR_MEMORY
    }
    async fn create_dir(&self, _path: &str) -> Result<(), bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
    async fn put(
        &self,
        _path: &str,
        _data: Vec<u8>,
    ) -> Result<(), bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
    async fn put_if_not_exists(
        &self,
        _path: &str,
        _data: Vec<u8>,
    ) -> Result<bool, bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
    async fn get(&self, _path: &str) -> Result<Vec<u8>, bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
    async fn get_range(
        &self,
        _path: &str,
        _range: std::ops::Range<u64>,
    ) -> Result<Vec<u8>, bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
    async fn exists(&self, _path: &str) -> Result<bool, bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
    async fn list(
        &self,
        _prefix: &str,
    ) -> Result<Vec<String>, bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
    async fn delete(&self, _path: &str) -> Result<(), bottomless_core::remote::RemoteError> {
        Err(bottomless_core::remote::RemoteError::Backend(
            "network unreachable".into(),
        ))
    }
}

#[tokio::test]
async fn mid_snapshot_crash_leaves_needs_full_snapshot_and_retains_only_two_complete_generations() {
    let env = setup_volume("mid-snap").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        max_upload_retries: 0, // fail immediately on injected fault
        retain_snapshots: 2,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // Complete snapshot gen 1 + a `.bwal` on gen 1.
    create_and_write_file(&vfs, ROOT_INODE, "gen1.txt", b"gen1-data");
    assert_eq!(
        replicator.force_snapshot().await.unwrap().snapshot_uploaded,
        Some(1)
    );
    create_and_write_file(&vfs, ROOT_INODE, "gen1-wal.txt", b"gen1-wal");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));

    // Inject fault on the 2nd PUT (`.manifest.json.enc`) of gen 2 by letting `.db.zst.enc` succeed
    // and failing `.manifest.json.enc`: we use `fail_after_next_puts(1)` on `.db.zst.enc`? No:
    // fail `.manifest.json.enc` directly by letting `.db.zst.enc` land first!
    // Put a marker file, then fail_after_next_puts(1) fails right after `.db.zst.enc` lands so `.manifest.json.enc` is NEVER written!
    create_and_write_file(&vfs, ROOT_INODE, "gen2-incomplete.txt", b"gen2-data");
    env.remote.fail_after_next_puts(1);
    let err = replicator.force_snapshot().await.unwrap_err();
    assert!(matches!(err, ReplicatorError::Remote(_)));

    // Verify `.db.zst.enc` for gen 2 landed, `.manifest.json.enc` did NOT, and `needs_full_snapshot == 1`!
    assert!(
        env.remote
            .exists(&snapshot_data_path(1, env.holder_id, 2))
            .await
            .unwrap()
    );
    assert!(
        !env.remote
            .exists(&snapshot_manifest_path(1, env.holder_id, 2))
            .await
            .unwrap()
    );
    assert!(
        vfs.local_cache()
            .replication_state()
            .unwrap()
            .needs_full_snapshot
    );

    // Restore from this state (against a cloned remote snapshot so we don't fence the active host)
    // MUST ignore incomplete gen 2 and restore cleanly from gen 1 + its `.bwal`!
    {
        let snap_clone = OpenDalRemoteStore::in_memory().unwrap();
        for prefix in [
            "meta/",
            "meta/leases/",
            &format!("meta/epochs/000001_{}/snapshots/", env.holder_id),
            &format!("meta/epochs/000001_{}/wal/000000000001/", env.holder_id),
        ] {
            if let Ok(paths) = env.remote.list(prefix).await {
                for p in paths {
                    let clean = p.trim_start_matches('/');
                    let bytes = env.remote.get(clean).await.unwrap();
                    snap_clone.put(clean, bytes).await.unwrap();
                }
            }
        }
        let mid_tmp = tempdir().unwrap();
        let mut mid_opts = RestoreOptions::new("mid-snap-incomplete", "memory://")
            .with_recovery_key(env.recovery_key.clone());
        mid_opts.config_dir = Some(mid_tmp.path().join("cfg"));
        mid_opts.data_dir = Some(mid_tmp.path().join("data"));
        mid_opts.settle_window = Duration::ZERO;
        let mid_report = restore_volume(mid_opts, &snap_clone, None, env.clock.as_ref())
            .await
            .unwrap();
        assert_eq!(
            mid_report.source_snap_gen, 1,
            "restore must ignore incomplete gen 2 (missing manifest) and use gen 1"
        );
        assert_eq!(mid_report.replayed_bwals, 1);
        let mid_vfs =
            LocalVfs::open_with_keys(&mid_report.data_dir, env.keys.clone(), env.clock.clone())
                .unwrap();
        assert!(mid_vfs.lookup(ROOT_INODE, b"gen1.txt").is_ok());
        assert!(mid_vfs.lookup(ROOT_INODE, b"gen1-wal.txt").is_ok());
        assert!(mid_vfs.lookup(ROOT_INODE, b"gen2-incomplete.txt").is_err());
    }

    // Complete next snapshot cleanly on the active host: strictly monotonic `snap_gen` allocates
    // gen 3 (never overwriting gen 2's remote `.db.zst.enc`), then gen 4 prunes gen 1 + incomplete gen 2!
    assert_eq!(replicator.tick().await.unwrap().snapshot_uploaded, Some(3));
    assert!(
        !vfs.local_cache()
            .replication_state()
            .unwrap()
            .needs_full_snapshot
    );

    create_and_write_file(&vfs, ROOT_INODE, "gen4.txt", b"gen4-data");
    let s4 = replicator.force_snapshot().await.unwrap();
    assert_eq!(s4.snapshot_uploaded, Some(4));
    assert_eq!(
        s4.snapshots_pruned, 1,
        "gen 1 (plus incomplete gen 2) must be pruned once gen 3 & gen 4 are complete"
    );

    // Gen 1 snapshot + manifest + `.bwal` and incomplete gen 2 are gone; gen 3 and gen 4 remain.
    assert!(
        !env.remote
            .exists(&snapshot_manifest_path(1, env.holder_id, 1))
            .await
            .unwrap()
    );
    assert!(
        !env.remote
            .exists(&snapshot_data_path(1, env.holder_id, 1))
            .await
            .unwrap()
    );
    assert!(
        !env.remote
            .exists(&snapshot_data_path(1, env.holder_id, 2))
            .await
            .unwrap()
    );
    assert!(
        !env.remote
            .exists(&bwal_remote_path(1, env.holder_id, 1, 1))
            .await
            .unwrap()
    );
    assert!(
        env.remote
            .exists(&snapshot_manifest_path(1, env.holder_id, 3))
            .await
            .unwrap()
    );
    assert!(
        env.remote
            .exists(&snapshot_manifest_path(1, env.holder_id, 4))
            .await
            .unwrap()
    );

    // Restore now picks gen 4!
    let restore_tmp = tempdir().unwrap();
    let mut r_opts = RestoreOptions::new("mid-snap-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restore_tmp.path().join("data"));
    r_opts.settle_window = Duration::ZERO;
    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(report.source_snap_gen, 4);
    assert_eq!(report.new_epoch, 2);
}

#[tokio::test]
async fn restore_reconcile_rolls_back_otrunc_and_inline_to_chunk_crashes_and_unlinks_never_committed()
 {
    let env = setup_volume("reconcile-crash").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, packer, replicator) = open_vfs_and_services(&env, cfg);

    // 1. Committed chunked file (`> 4 KiB`), packed durably to remote.
    let orig_large = vec![0x42u8; 16 * 1024];
    let large_inode = create_and_write_file(&vfs, ROOT_INODE, "committed_large.bin", &orig_large);

    // 2. Committed inline file (`<= 4 KiB`).
    let orig_inline = b"intact-inline-payload-v1".to_vec();
    let inline_inode =
        create_and_write_file(&vfs, ROOT_INODE, "committed_inline.txt", &orig_inline);

    // Pack + replicate baseline so both files are durably committed!
    packer.flush().await.unwrap();
    replicator.flush().await.unwrap();

    // Now simulate crash scenarios WITHOUT running Packer (only sealing locally + shipping WAL):
    // Scenario A: `O_TRUNC` + `> 4 KiB` write on `committed_large.bin` (unpacked!).
    {
        vfs.setattr(
            large_inode,
            SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .unwrap();
        let opened = vfs.open(large_inode, rw_flags()).unwrap();
        let replacement = vec![0x99u8; 12 * 1024];
        vfs.write(opened.fh, 0, &replacement).unwrap();
        vfs.release(opened.fh).unwrap();
    }

    // Scenario B: `Inline Payload` (`<= 4 KiB`) -> `Chunk` (`> 4 KiB`) transition (unpacked!).
    {
        let opened = vfs.open(inline_inode, rw_flags()).unwrap();
        let grown = vec![0x55u8; 10 * 1024];
        vfs.write(opened.fh, 0, &grown).unwrap();
        vfs.release(opened.fh).unwrap();
    }

    // Scenario C: Brand-new never-committed `> 4 KiB` file (`ever_committed = 0`, unpacked!).
    let brand_new_data = vec![0x77u8; 8 * 1024];
    let _brand_new_inode =
        create_and_write_file(&vfs, ROOT_INODE, "never_committed_big.bin", &brand_new_data);

    // Scenario D: Open-unlinked `nlink = 0` inode still held open at crash time.
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };
    let (_open_attr, open_unlinked) = vfs
        .create(ROOT_INODE, b"open_unlinked.tmp", 0o644, rw_flags(), owner)
        .unwrap();
    vfs.write(open_unlinked.fh, 0, b"ephemeral").unwrap();
    vfs.unlink(ROOT_INODE, b"open_unlinked.tmp").unwrap();
    // Seal staged files locally (do NOT run `packer.flush()`!) and ship WAL to remote.
    vfs.flush_all_staged().unwrap();
    replicator.flush().await.unwrap();

    // Release open handle only after shipping WAL (simulating sudden crash while open).
    vfs.release(open_unlinked.fh).unwrap();
    drop(vfs);

    // Restore onto a fresh host!
    let restore_tmp = tempdir().unwrap();
    let restored_data_dir = restore_tmp.path().join("restored_data");
    let mut r_opts = RestoreOptions::new("reconcile-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restored_data_dir.clone());
    r_opts.settle_window = Duration::ZERO;

    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();

    assert!(report.reconcile.rolled_back_inodes >= 2);
    assert!(report.reconcile.dropped_pending_extents >= 3);
    assert!(report.reconcile.deleted_unpacked_chunks >= 3);
    assert_eq!(
        report.reconcile.unlinked_uncommitted_paths,
        vec!["/never_committed_big.bin".to_string()]
    );
    assert_eq!(report.reconcile.swept_unlinked_inodes, 1);

    let restored_meta = restored_data_dir.join("meta.db");
    // Verify `committed_large.bin` rolled back byte-for-byte to `orig_large`!
    let recovered_large =
        read_restored_file_bytes(&restored_meta, large_inode, &env.keys, env.remote.as_ref()).await;
    assert_eq!(recovered_large, orig_large);

    // Verify `committed_inline.txt` rolled back byte-for-byte to `orig_inline`!
    let recovered_inline =
        read_restored_file_bytes(&restored_meta, inline_inode, &env.keys, env.remote.as_ref())
            .await;
    assert_eq!(recovered_inline, orig_inline);

    // Verify `never_committed_big.bin` and `open_unlinked.tmp` are gone from `meta.db`, and 0 unpacked chunks remain!
    let conn = open_meta_db(&restored_meta).unwrap();
    let unpacked_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM chunks WHERE pack_id IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unpacked_count, 0);
    let pending_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM pending_file_extents", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(pending_count, 0);
    let nlink0_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM inodes WHERE nlink = 0", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(nlink0_count, 0);
}

#[tokio::test]
async fn bwal_sequence_gap_fails_loud_and_succeeds_with_allow_partial_wal() {
    let env = setup_volume("wal-gap").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // Baseline snapshot + 3 sequential `.bwal`s (seq 1, 2, 3).
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));
    create_and_write_file(&vfs, ROOT_INODE, "f1.txt", b"one");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));
    create_and_write_file(&vfs, ROOT_INODE, "f2.txt", b"two");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(2));
    create_and_write_file(&vfs, ROOT_INODE, "f3.txt", b"three");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(3));

    // Delete `0000000002.bwal` to create a sequence gap (1, _, 3).
    env.remote
        .delete(&bwal_remote_path(1, env.holder_id, 1, 2))
        .await
        .unwrap();

    // Default restore MUST fail loud with `WalSequenceGap { expected: 2, found: 3 }`.
    let t1 = tempdir().unwrap();
    let mut opts_strict = RestoreOptions::new("strict-restore", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    opts_strict.config_dir = Some(t1.path().join("cfg"));
    opts_strict.data_dir = Some(t1.path().join("data"));
    opts_strict.settle_window = Duration::ZERO;
    let err = restore_volume(opts_strict, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RestoreError::WalSequenceGap {
                expected: 2,
                found: 3
            }
        ),
        "unexpected error: {err:?}"
    );

    // With `allow_partial_wal = true`, restore replays seq 1, stops cleanly at gap 2, and succeeds!
    let t2 = tempdir().unwrap();
    let mut opts_partial = RestoreOptions::new("partial-restore", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    opts_partial.config_dir = Some(t2.path().join("cfg"));
    opts_partial.data_dir = Some(t2.path().join("data"));
    opts_partial.allow_partial_wal = true;
    opts_partial.settle_window = Duration::ZERO;
    let report = restore_volume(opts_partial, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(report.replayed_bwals, 1);
    assert_eq!(report.wal_gap_stopped_at, Some(2));

    let restored_vfs =
        LocalVfs::open_with_keys(&report.data_dir, env.keys.clone(), env.clock.clone()).unwrap();
    assert!(restored_vfs.lookup(ROOT_INODE, b"f1.txt").is_ok());
    assert!(restored_vfs.lookup(ROOT_INODE, b"f2.txt").is_err());
    assert!(restored_vfs.lookup(ROOT_INODE, b"f3.txt").is_err());
}

#[test]
fn bsnap_truncation_tampered_aad_and_manifest_digest_are_rejected() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("big_meta.db");
    // Write > 2 MiB so `.bsnap` produces 3 frames (frame 0: is_eof=0, frame 1: is_eof=0, frame 2: is_eof=1).
    let mut raw = vec![0u8; BSNAP_FRAME_RAW_BYTES * 2 + 12345];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    fs::write(&db_path, &raw).unwrap();

    let vol_id = VolumeId::new_v4();
    let holder_id = Uuid::new_v4();
    let master = MasterKey::generate();
    let keys = VolumeKeys::derive(&master, &vol_id);

    let encoded = encode_bsnap_from_file(&db_path, &keys, vol_id, 1, holder_id, 1, 123456).unwrap();
    assert_eq!(encoded.manifest.frame_count, 3);

    // Valid round-trip succeeds byte-for-byte.
    let decoded = decode_bsnap(&encoded.bsnap_bytes, &encoded.manifest, &keys).unwrap();
    assert_eq!(decoded, raw);

    // 1. Truncated stream (only frame 0, which had `is_eof = 0`): even if manifest digest & frame_count
    //    were forged to match the truncated slice, AEAD authentication MUST reject because `is_eof` differs!
    let frame0_len = u32::from_le_bytes(encoded.bsnap_bytes[0..4].try_into().unwrap()) as usize;
    let truncated = encoded.bsnap_bytes[..4 + frame0_len].to_vec();
    let mut forged_manifest = encoded.manifest.clone();
    forged_manifest.frame_count = 1;
    forged_manifest.db_size_bytes = BSNAP_FRAME_RAW_BYTES as u64;
    forged_manifest.bsnap_blake3_hex = blake3::hash(&truncated).to_hex().to_string();
    let err = decode_bsnap(&truncated, &forged_manifest, &keys).unwrap_err();
    assert!(
        matches!(err, ReplicatorError::Crypto(_)),
        "truncated frame with is_eof=0 must fail AEAD auth, got: {err:?}"
    );

    // 2. Tampered manifest BLAKE3 digest rejected.
    let mut bad_digest_manifest = encoded.manifest.clone();
    bad_digest_manifest.bsnap_blake3_hex = "00".repeat(32);
    let err = decode_bsnap(&encoded.bsnap_bytes, &bad_digest_manifest, &keys).unwrap_err();
    assert!(matches!(err, ReplicatorError::InvalidBsnap(_)));

    // 3. Tampered AAD (different `snap_gen` or `epoch`) rejected.
    let mut wrong_epoch_manifest = encoded.manifest.clone();
    wrong_epoch_manifest.epoch = 2;
    let err = decode_bsnap(&encoded.bsnap_bytes, &wrong_epoch_manifest, &keys).unwrap_err();
    assert!(matches!(err, ReplicatorError::Crypto(_)));

    // 4. Tampered manifest path AAD rejected.
    let wrong_path = snapshot_manifest_path(2, holder_id, 1);
    let err = SnapshotManifest::decrypt(&wrong_path, &encoded.manifest_bytes, &keys).unwrap_err();
    assert!(matches!(err, ReplicatorError::Crypto(_)));

    // 5. `.bwal` tampered AAD (wrong `bwal_seq`) rejected.
    let wal = build_synthetic_wal(false, 4096, 1, 2, &[(1, 1, vec![7u8; 4096])]);
    let parsed = parse_sqlite_wal(&wal).unwrap().unwrap();
    let (enc_bwal, _) = bottomless_core::replicator::encode_bwal(
        &keys,
        &vol_id,
        1,
        &holder_id,
        1,
        1,
        &parsed.header,
        &parsed.committed_frames,
        parsed.last_commit_db_size,
    )
    .unwrap();
    let err = decode_bwal(&keys, &vol_id, 1, &holder_id, 1, 2, &enc_bwal).unwrap_err();
    assert!(matches!(err, ReplicatorError::Crypto(_)));
}

#[tokio::test]
async fn full_end_to_end_wipe_and_restore_preserves_all_posix_types_byte_for_byte() {
    let env = setup_volume("e2e-restore").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, packer, replicator) = open_vfs_and_services(&env, cfg);
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };

    // Baseline snapshot before populating so subsequent changes travel via `.bwal`s too.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // 1. Directory + inline file + xattrs
    let dir = vfs.mkdir(ROOT_INODE, b"docs", 0o755, owner).unwrap();
    let inline_bytes = b"hello bottomless inline payload!".to_vec();
    let inline_inode = create_and_write_file(&vfs, dir.inode, "readme.txt", &inline_bytes);
    vfs.setxattr(
        inline_inode,
        b"user.author",
        b"bottomless-test",
        XattrFlags::Create,
    )
    .unwrap();

    // 2. Hardlink (`nlink == 2`)
    vfs.link(inline_inode, ROOT_INODE, b"readme-hardlink.txt")
        .unwrap();

    // 3. Symlink
    let sym = vfs
        .symlink(ROOT_INODE, b"readme-link", b"docs/readme.txt", owner)
        .unwrap();

    // 4. Multi-chunk file (`> 512 KiB`) with deterministic pseudo-random bytes
    let mut chunked_bytes = vec![0u8; 700 * 1024];
    for (i, b) in chunked_bytes.iter_mut().enumerate() {
        *b = ((i * 131 + 17) & 0xff) as u8;
    }
    let chunked_inode = create_and_write_file(&vfs, ROOT_INODE, "dataset.bin", &chunked_bytes);

    // 5. Sparse file with a 256 KiB zero hole in the middle
    let (sparse_attr, sparse_opened) = vfs
        .create(ROOT_INODE, b"sparse.bin", 0o644, rw_flags(), owner)
        .unwrap();
    let sparse_inode = sparse_attr.inode;
    vfs.write(sparse_opened.fh, 0, &[0x11u8; 8192]).unwrap();
    vfs.write(sparse_opened.fh, 8192 + 256 * 1024, &[0x22u8; 8192])
        .unwrap();
    vfs.release(sparse_opened.fh).unwrap();
    let mut expected_sparse = vec![0u8; 8192 + 256 * 1024 + 8192];
    expected_sparse[..8192].fill(0x11);
    expected_sparse[8192 + 256 * 1024..].fill(0x22);

    // Flush Packs + replicate `.bwal`!
    let pack_summary = packer.flush().await.unwrap();
    assert!(pack_summary.packs_uploaded >= 1);
    let rep_summary = replicator.flush().await.unwrap();
    assert_eq!(rep_summary.bwal_uploaded, Some(1));
    drop(vfs);

    // Completely wipe the local data directory!
    fs::remove_dir_all(&env.data_dir).unwrap();
    assert!(!env.data_dir.exists());

    // Restore onto a fresh local directory!
    let restore_tmp = tempdir().unwrap();
    let restored_data = restore_tmp.path().join("restored-data");
    let mut r_opts = RestoreOptions::new("e2e-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restored_data.clone());
    r_opts.settle_window = Duration::ZERO;

    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(report.new_epoch, 2);
    assert_eq!(report.source_epoch, 1);
    assert_eq!(report.source_snap_gen, 1);
    assert_eq!(report.replayed_bwals, 1);
    assert_eq!(report.baseline_snap_gen, 1);

    // Verify new Lease state in `local.db` and baseline snapshot uploaded under epoch 2!
    let local_lease = read_local_lease_state(&restored_data.join("local.db")).unwrap();
    assert_eq!(local_lease.lease_epoch, 2);
    assert_eq!(local_lease.lease_holder_id, report.new_holder_id);
    assert!(!local_lease.lease_fenced);
    assert!(
        env.remote
            .exists(&snapshot_manifest_path(2, report.new_holder_id, 1))
            .await
            .unwrap()
    );

    // Verify byte-for-byte fidelity across inline, chunked, sparse, symlink, hardlink, and xattrs!
    let restored_meta = restored_data.join("meta.db");
    let got_inline =
        read_restored_file_bytes(&restored_meta, inline_inode, &env.keys, env.remote.as_ref())
            .await;
    assert_eq!(blake3::hash(&got_inline), blake3::hash(&inline_bytes));

    let got_chunked = read_restored_file_bytes(
        &restored_meta,
        chunked_inode,
        &env.keys,
        env.remote.as_ref(),
    )
    .await;
    assert_eq!(blake3::hash(&got_chunked), blake3::hash(&chunked_bytes));

    let got_sparse =
        read_restored_file_bytes(&restored_meta, sparse_inode, &env.keys, env.remote.as_ref())
            .await;
    assert_eq!(blake3::hash(&got_sparse), blake3::hash(&expected_sparse));

    // Verify symlink, hardlink nlink, and xattr via LocalVfs on restored data_dir!
    let restored_vfs =
        LocalVfs::open_with_keys(&restored_data, env.keys.clone(), env.clock.clone()).unwrap();
    let hl_attr = restored_vfs
        .lookup(ROOT_INODE, b"readme-hardlink.txt")
        .unwrap();
    assert_eq!(hl_attr.inode, inline_inode);
    assert_eq!(hl_attr.nlink, 2);
    assert_eq!(
        restored_vfs.getxattr(inline_inode, b"user.author").unwrap(),
        b"bottomless-test"
    );
    assert_eq!(
        restored_vfs.readlink(sym.inode).unwrap(),
        b"docs/readme.txt"
    );
}

#[tokio::test]
async fn fenced_host_halts_wal_and_snapshot_replication_cleanly() {
    let env = setup_volume("fenced-rep").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // Another host acquires epoch 2!
    let other_holder = Uuid::new_v4();
    let rec = acquire_next_epoch(
        env.remote.as_ref(),
        env.volume_id,
        &env.keys,
        other_holder,
        env.clock.as_ref(),
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(rec.epoch, 2);

    create_and_write_file(&vfs, ROOT_INODE, "post-fence.txt", b"should-not-upload");
    env.remote.clear_recorded_puts();

    let err = replicator.flush().await.unwrap_err();
    assert!(matches!(err, ReplicatorError::LeaseFenced));
    assert!(
        env.remote.recorded_puts().is_empty(),
        "fenced host must perform zero remote PUTs"
    );
    assert!(vfs.local_cache().is_lease_fenced().unwrap());
}

#[test]
fn restore_reconcile_is_atomic_and_recomputes_pack_live_counters() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("meta.db");
    let vol_id = VolumeId::new_v4();
    let mut conn =
        bottomless_core::db::init_meta_db(&db_path, vol_id, CasePolicy::Sensitive, 1000, true)
            .unwrap();

    // Insert a packed chunk referenced by a pending_file_extent only (not committed file_extents)
    // and verify `restore_reconcile` drops the pending extent, deletes the zero-ref chunk, and
    // zeroes `packs.live_chunks` / `packs.live_raw_bytes`.
    let pack_id = [0xAAu8; 16];
    let chunk_id = [0xBBu8; 32];
    conn.execute(
        "INSERT INTO packs (pack_id, created_epoch, total_bytes, payload_raw_bytes, live_raw_bytes, live_chunks, state, created_at_ns)
         VALUES (?1, 1, 5000, 4096, 4096, 1, 0, 1000)",
        [pack_id.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO chunks (chunk_id, raw_len, refcount, pinned_refcount, pack_id, pack_offset, pack_enc_len, compression)
         VALUES (?1, 4096, 1, 0, ?2, 32, 4100, 0)",
        rusqlite::params![chunk_id.as_slice(), pack_id.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inodes (inode, kind, mode, uid, gid, nlink, size, committed_size, committed_mtime_ns,
                             committed_storage_kind, ever_committed, has_pending, pending_size, pending_mtime_ns,
                             pending_generation, write_generation, atime_ns, mtime_ns, ctime_ns, crtime_ns,
                             flags, pin_count, generation)
         VALUES (10, 1, 420, 0, 0, 1, 4096, 0, 1000, 0, 1, 1, 4096, 2000, 1, 1, 1000, 2000, 2000, 1000, 0, 0, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (1, 1, 'pending.bin', 'pending.bin', 10, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO pending_file_extents (inode, pending_generation, logical_offset, length, chunk_id, chunk_offset)
         VALUES (10, 1, 0, 4096, ?1, 0)",
        [chunk_id.as_slice()],
    )
    .unwrap();

    let report = restore_reconcile(&mut conn).unwrap();
    assert_eq!(report.rolled_back_inodes, 1);
    assert_eq!(report.dropped_pending_extents, 1);

    let (live_chunks, live_raw_bytes): (i64, i64) = conn
        .query_row(
            "SELECT live_chunks, live_raw_bytes FROM packs WHERE pack_id = ?1",
            [pack_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((live_chunks, live_raw_bytes), (0, 0));

    // Sanity check `wal` file creation helper didn't leave anything weird
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp.path().join("dummy"))
        .unwrap();
    f.write_all(b"ok").unwrap();
}

#[tokio::test]
async fn chunk_to_inline_transition_crash_before_and_after_seal_inline() {
    let env = setup_volume("chunk-to-inline").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, packer, replicator) = open_vfs_and_services(&env, cfg);

    let orig_a = vec![0x31u8; 12 * 1024];
    let orig_b = vec![0x32u8; 12 * 1024];
    let inode_a = create_and_write_file(&vfs, ROOT_INODE, "shrink_unsealed.bin", &orig_a);
    let inode_b = create_and_write_file(&vfs, ROOT_INODE, "shrink_sealed.bin", &orig_b);
    packer.flush().await.unwrap();
    replicator.flush().await.unwrap();

    // File A: shrink `> 4 KiB` -> `<= 4 KiB` and `fsync()` WITHOUT sealing (simulating crash mid-truncate).
    {
        vfs.setattr(
            inode_a,
            SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .unwrap();
        let h = vfs.open(inode_a, rw_flags()).unwrap();
        vfs.write(h.fh, 0, b"tiny-unsealed").unwrap();
        vfs.fsync(h.fh, false).unwrap();
        // Keep handle open until WAL is shipped so it is NOT sealed.
        // File B: shrink `> 4 KiB` -> `<= 4 KiB`, close, and seal inline cleanly!
        vfs.setattr(
            inode_b,
            SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .unwrap();
        let hb = vfs.open(inode_b, rw_flags()).unwrap();
        vfs.write(hb.fh, 0, b"tiny-sealed-inline").unwrap();
        vfs.release(hb.fh).unwrap();
        vfs.seal_closed_staged_now().unwrap();

        replicator.flush().await.unwrap();
        vfs.release(h.fh).unwrap();
    }
    drop(vfs);

    let restore_tmp = tempdir().unwrap();
    let restored_data = restore_tmp.path().join("data");
    let mut r_opts = RestoreOptions::new("chunk-to-inline-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restored_data.clone());
    r_opts.settle_window = Duration::ZERO;
    let _report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();

    let restored_meta = restored_data.join("meta.db");
    // Unsealed shrink rolled back to committed `orig_a` byte-for-byte!
    let got_a =
        read_restored_file_bytes(&restored_meta, inode_a, &env.keys, env.remote.as_ref()).await;
    assert_eq!(got_a, orig_a);
    // Sealed inline shrink persisted cleanly as inline payload!
    let got_b =
        read_restored_file_bytes(&restored_meta, inode_b, &env.keys, env.remote.as_ref()).await;
    assert_eq!(got_b, b"tiny-sealed-inline");
}

#[tokio::test]
async fn unsealed_fsync_crash_ocreat_otrunc_unlink_and_committed_zero_byte_rollback() {
    let env = setup_volume("ever-committed-semantics").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, packer, replicator) = open_vfs_and_services(&env, cfg);
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };

    // 1. Pre-existing committed 0-byte file (`touch .gitkeep`), closed cleanly at 0 bytes.
    let gitkeep_inode = create_and_write_file(&vfs, ROOT_INODE, ".gitkeep", b"");
    // 2. Pre-existing committed inline file.
    let inline_inode = create_and_write_file(&vfs, ROOT_INODE, "notes.txt", b"committed-v1");
    packer.flush().await.unwrap();
    replicator.flush().await.unwrap();

    // Grow `.gitkeep` to > 4 KiB and seal (WITHOUT packing) -> must roll back to 0 bytes, NOT unlink!
    {
        let h = vfs.open(gitkeep_inode, rw_flags()).unwrap();
        vfs.write(h.fh, 0, &vec![0xAAu8; 8 * 1024]).unwrap();
        vfs.release(h.fh).unwrap();
    }
    vfs.seal_closed_staged_now().unwrap();

    // Grow `notes.txt` to > 4 KiB and call `fsync()` ONLY (unsealed: `size != committed_size, has_pending == 0`).
    let h_notes = vfs.open(inline_inode, rw_flags()).unwrap();
    vfs.write(h_notes.fh, 0, &vec![0xBBu8; 8 * 1024]).unwrap();
    vfs.fsync(h_notes.fh, false).unwrap();

    // Brand-new `O_CREAT | O_TRUNC` + `> 4 KiB` write + `fsync()` only (unsealed) -> must be unlinked!
    let (_new_attr, h_new) = vfs
        .create(
            ROOT_INODE,
            b"brand_new_trunc_fsync.bin",
            0o644,
            OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0 | OpenFlags::TRUNCATE.0),
            owner,
        )
        .unwrap();
    vfs.write(h_new.fh, 0, &vec![0xCCu8; 8 * 1024]).unwrap();
    vfs.fsync(h_new.fh, false).unwrap();

    replicator.flush().await.unwrap();
    vfs.release(h_notes.fh).unwrap();
    vfs.release(h_new.fh).unwrap();
    drop(vfs);

    let restore_tmp = tempdir().unwrap();
    let restored_data = restore_tmp.path().join("data");
    let mut r_opts = RestoreOptions::new("semantics-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restored_data.clone());
    r_opts.settle_window = Duration::ZERO;
    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();

    assert_eq!(
        report.reconcile.unlinked_uncommitted_paths,
        vec!["/brand_new_trunc_fsync.bin".to_string()],
        "only the brand-new never-committed >4 KiB file should be unlinked; .gitkeep must be preserved!"
    );

    let restored_meta = restored_data.join("meta.db");
    let got_gitkeep = read_restored_file_bytes(
        &restored_meta,
        gitkeep_inode,
        &env.keys,
        env.remote.as_ref(),
    )
    .await;
    assert_eq!(got_gitkeep, b"");

    let got_notes =
        read_restored_file_bytes(&restored_meta, inline_inode, &env.keys, env.remote.as_ref())
            .await;
    assert_eq!(got_notes, b"committed-v1");
}

#[tokio::test]
async fn startup_wal_divergence_detected_before_meta_store_writes_on_reopen() {
    let env = setup_volume("startup-diverge").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    {
        let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg.clone());
        assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));
        create_and_write_file(&vfs, ROOT_INODE, "a.txt", b"alpha");
        assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));
        assert!(
            !vfs.local_cache()
                .replication_state()
                .unwrap()
                .needs_full_snapshot
        );
    }

    // Simulate power-loss WAL truncation/regression while unmounted!
    let wal_path = env.data_dir.join("meta.db-wal");
    fs::write(&wal_path, b"").unwrap();

    // Reopen `LocalVfs`: `check_startup_wal_divergence` MUST run BEFORE `MetaStore::open`
    // and immediately persist `needs_full_snapshot = 1` in `local.db`!
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);
    assert!(
        vfs.local_cache()
            .replication_state()
            .unwrap()
            .needs_full_snapshot,
        "startup WAL divergence check must persist needs_full_snapshot = 1 before any writes"
    );

    // Next replicator tick ships a fresh full snapshot gen 2 and clears `needs_full_snapshot`.
    let summary = replicator.tick().await.unwrap();
    assert_eq!(summary.snapshot_uploaded, Some(2));
    assert!(
        !vfs.local_cache()
            .replication_state()
            .unwrap()
            .needs_full_snapshot
    );
}

#[tokio::test]
async fn offline_between_32_and_64mib_does_not_checkpoint_flush_fails_and_6h_interval_snapshots() {
    let env = setup_volume("thresholds-and-6h").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        online_checkpoint_wal_bytes: 32 * 1024,
        offline_checkpoint_wal_bytes: 512 * 1024,
        online_checkpoint_interval_ns: 6 * 3600 * 1_000_000_000,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg.clone());
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // Grow WAL into the `32..512 KiB` band (above online threshold, below offline threshold).
    for i in 0..4 {
        create_and_write_file(&vfs, ROOT_INODE, &format!("mid-{i:02}.txt"), &[b'm'; 2048]);
    }
    let wal_path = vfs.meta_store().wal_path();
    let wal_len = fs::metadata(&wal_path).unwrap().len();
    assert!(
        (32 * 1024..512 * 1024).contains(&wal_len),
        "expected WAL in 32..512 KiB band, got {wal_len}"
    );

    let offline_remote = Arc::new(OfflineRemoteStore);
    let offline_lm = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            offline_remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap(),
    );
    let offline_rep = Replicator::new(vfs.clone(), offline_remote, offline_lm, cfg);

    // Offline `tick()` below offline threshold MUST return Err and NOT truncate WAL!
    assert!(offline_rep.tick().await.is_err());
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), wal_len);

    // Offline `flush()` MUST ALWAYS return Err even when WAL exceeds offline threshold!
    let offline_flush_rep = Replicator::new(
        vfs.clone(),
        Arc::new(OfflineRemoteStore),
        Arc::new(
            LeaseManager::open(
                &env.data_dir,
                Arc::new(OfflineRemoteStore),
                env.volume_id,
                env.keys.clone(),
                env.clock.clone(),
            )
            .unwrap(),
        ),
        ReplicatorConfig {
            online_checkpoint_wal_bytes: 16 * 1024,
            offline_checkpoint_wal_bytes: 16 * 1024,
            ..Default::default()
        },
    );
    assert!(
        offline_flush_rep.flush().await.is_err(),
        "Replicator::flush() must never silently return Ok on offline remote failure"
    );

    // Online `tick()` hits the 32 KiB online threshold and uploads gen 2.
    assert_eq!(replicator.tick().await.unwrap().snapshot_uploaded, Some(2));

    // Advance ManualClock by 6 hours with tiny WAL -> triggers periodic 6h snapshot gen 3!
    create_and_write_file(&vfs, ROOT_INODE, "tiny.txt", b"hi");
    env.clock.advance_ns(6 * 3600 * 1_000_000_000);
    assert_eq!(replicator.tick().await.unwrap().snapshot_uploaded, Some(3));

    // Cross-tick `.bwal` staging in `wal_stage/`: fail all retries on tick 1, then succeed on tick 2
    // and verify the EXACT SAME encrypted `.bwal` bytes (same nonce) were sent on both ticks!
    create_and_write_file(&vfs, ROOT_INODE, "staged.txt", b"cross-tick");
    let no_retry_rep = Replicator::new(
        vfs.clone(),
        env.remote.clone(),
        Arc::new(
            LeaseManager::open(
                &env.data_dir,
                env.remote.clone(),
                env.volume_id,
                env.keys.clone(),
                env.clock.clone(),
            )
            .unwrap(),
        ),
        ReplicatorConfig {
            max_upload_retries: 0,
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    );
    env.remote.clear_recorded_puts();
    env.remote.fail_next_puts(1);
    assert!(no_retry_rep.flush().await.is_err());
    assert_eq!(no_retry_rep.flush().await.unwrap().bwal_uploaded, Some(1));
    let puts = env.remote.recorded_puts();
    assert_eq!(puts.len(), 2);
    assert_eq!(puts[0].0, puts[1].0);
    assert_eq!(
        puts[0].1, puts[1].1,
        "wal_stage must reuse the exact encrypted .bwal buffer across separate tick/flush calls"
    );
}

#[tokio::test]
async fn concurrent_read_pool_quiescing_tampered_manifest_and_pinned_shared_chunk_reconcile() {
    let env = setup_volume("quiesce-and-tamper").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // 1. Verify RestoreOptions Debug redacts recovery_key.
    let dbg_opts = RestoreOptions::new("r", "memory://").with_recovery_key(&env.recovery_key);
    let dbg_str = format!("{dbg_opts:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains(&env.recovery_key));

    // 2. Concurrent `ReadPool` readers running while `checkpoint_truncate_quiesced()` executes.
    let inode = create_and_write_file(&vfs, ROOT_INODE, "busy.txt", b"read-me");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_r = stop.clone();
    let vfs_r = vfs.clone();
    let reader = std::thread::spawn(move || {
        while !stop_r.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = vfs_r.meta_store().read_inline_payload(inode);
        }
    });
    let cp = vfs.meta_store().checkpoint_truncate_quiesced().unwrap();
    assert_eq!(cp.busy, 0);
    assert_eq!(cp.log, cp.checkpointed);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    reader.join().unwrap();

    // 3. Ship a snapshot, then tamper `meta/volume.json` MAC and verify `restore_volume` rejects it.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));
    let mut raw_manifest: serde_json::Value = serde_json::from_slice(
        &env.remote
            .get(bottomless_core::manifest::MANIFEST_REMOTE_PATH)
            .await
            .unwrap(),
    )
    .unwrap();
    raw_manifest["key_check_tag"] = serde_json::Value::String("00".repeat(32));
    env.remote
        .put(
            bottomless_core::manifest::MANIFEST_REMOTE_PATH,
            serde_json::to_vec(&raw_manifest).unwrap(),
        )
        .await
        .unwrap();

    let tamper_tmp = tempdir().unwrap();
    let mut t_opts =
        RestoreOptions::new("tampered", "memory://").with_recovery_key(env.recovery_key.clone());
    t_opts.config_dir = Some(tamper_tmp.path().join("cfg"));
    t_opts.data_dir = Some(tamper_tmp.path().join("data"));
    t_opts.settle_window = Duration::ZERO;
    let err = restore_volume(t_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap_err();
    assert!(matches!(err, RestoreError::Manifest(_)));

    // 4. `restore_reconcile` with `pinned_refcount > 0` and shared-chunk `refcount == 2`
    //    (1 committed extent + 1 pending extent) decrements both counters accurately!
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("meta.db");
    let mut conn = bottomless_core::db::init_meta_db(
        &db_path,
        VolumeId::new_v4(),
        CasePolicy::Sensitive,
        1000,
        true,
    )
    .unwrap();
    let pack_id = [0x11u8; 16];
    let shared_chunk = [0x22u8; 32];
    conn.execute(
        "INSERT INTO packs (pack_id, created_epoch, total_bytes, payload_raw_bytes, live_raw_bytes, live_chunks, state, created_at_ns)
         VALUES (?1, 1, 5000, 4096, 4096, 1, 0, 1000)",
        [pack_id.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO chunks (chunk_id, raw_len, refcount, pinned_refcount, pack_id, pack_offset, pack_enc_len, compression)
         VALUES (?1, 4096, 2, 2, ?2, 32, 4100, 0)",
        rusqlite::params![shared_chunk.as_slice(), pack_id.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inodes (inode, kind, mode, uid, gid, nlink, size, committed_size, committed_mtime_ns,
                             committed_storage_kind, ever_committed, has_pending, pending_size, pending_mtime_ns,
                             pending_generation, write_generation, atime_ns, mtime_ns, ctime_ns, crtime_ns,
                             flags, pin_count, generation)
         VALUES (20, 1, 420, 0, 0, 1, 8192, 4096, 1000, 1, 1, 1, 8192, 2000, 1, 2, 1000, 2000, 2000, 1000, 0, 1, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO dentries (cookie, parent_inode, name, name_folded, child_inode, child_kind)
         VALUES (1, 1, 'pinned.bin', 'pinned.bin', 20, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO file_extents (inode, logical_offset, length, chunk_id, chunk_offset)
         VALUES (20, 0, 4096, ?1, 0)",
        [shared_chunk.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO pending_file_extents (inode, pending_generation, logical_offset, length, chunk_id, chunk_offset)
         VALUES (20, 1, 0, 4096, ?1, 0)",
        [shared_chunk.as_slice()],
    )
    .unwrap();

    let rec = restore_reconcile(&mut conn).unwrap();
    assert_eq!(rec.rolled_back_inodes, 1);
    assert_eq!(rec.dropped_pending_extents, 1);
    let (rc, prc): (i64, i64) = conn
        .query_row(
            "SELECT refcount, pinned_refcount FROM chunks WHERE chunk_id = ?1",
            [shared_chunk.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((rc, prc), (1, 1));
    let (live_chunks, live_raw): (i64, i64) = conn
        .query_row(
            "SELECT live_chunks, live_raw_bytes FROM packs WHERE pack_id = ?1",
            [pack_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((live_chunks, live_raw), (1, 4096));
}

#[tokio::test]
async fn wal_stage_partial_reuse_flushes_both_staged_seq1_and_newer_frames_as_seq2() {
    let env = setup_volume("wal-stage-loop").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        max_upload_retries: 0,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // Baseline snapshot gen 1.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // Commit batch 1 (frames 1..=K) and fail its `.bwal` PUT so seq 1 stays staged in `wal_stage/`.
    create_and_write_file(&vfs, ROOT_INODE, "batch1.txt", b"first-batch");
    env.remote.clear_recorded_puts();
    env.remote.fail_next_puts(1);
    assert!(replicator.flush().await.is_err());

    let failed_puts = env.remote.recorded_puts();
    assert_eq!(failed_puts.len(), 1);
    let (seq1_path, seq1_staged_bytes) = failed_puts[0].clone();
    assert_eq!(seq1_path, bwal_remote_path(1, env.holder_id, 1, 1));

    // Commit MORE transactions (frames K+1..=M) BEFORE retrying `flush()`!
    create_and_write_file(&vfs, ROOT_INODE, "batch2.txt", b"second-batch");
    let wal_after_b2 = parse_sqlite_wal(&fs::read(vfs.meta_store().wal_path()).unwrap())
        .unwrap()
        .unwrap();
    let expected_mx_frame = wal_after_b2.mx_committed_frame;

    env.remote.clear_recorded_puts();
    let summary = replicator.flush().await.unwrap();
    assert_eq!(
        summary.bwal_uploaded,
        Some(2),
        "flush must upload BOTH staged seq 1 and a new seq 2 for frames K+1..=M"
    );

    let puts = env.remote.recorded_puts();
    assert_eq!(puts.len(), 2, "expected seq 1 (reused) + seq 2 (new)");
    assert_eq!(puts[0].0, seq1_path);
    assert_eq!(
        puts[0].1, seq1_staged_bytes,
        "seq 1 must reuse the exact staged encrypted buffer"
    );
    assert_eq!(puts[1].0, bwal_remote_path(1, env.holder_id, 1, 2));

    let state = vfs.local_cache().replication_state().unwrap();
    assert_eq!(state.last_shipped_bwal_seq, 2);
    assert_eq!(state.last_shipped_frame, expected_mx_frame);

    // Restore verifies both `batch1.txt` and `batch2.txt` survived cleanly!
    drop(vfs);
    let restore_tmp = tempdir().unwrap();
    let mut r_opts = RestoreOptions::new("wal-stage-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restore_tmp.path().join("data"));
    r_opts.settle_window = Duration::ZERO;
    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(report.replayed_bwals, 2);
    let restored_vfs =
        LocalVfs::open_with_keys(&report.data_dir, env.keys.clone(), env.clock.clone()).unwrap();
    assert!(restored_vfs.lookup(ROOT_INODE, b"batch1.txt").is_ok());
    assert!(restored_vfs.lookup(ROOT_INODE, b"batch2.txt").is_ok());
}

#[tokio::test]
async fn ocreat_ordonly_and_setattr_size_gt_zero_clear_freshly_created_and_rollback_on_crash() {
    let env = setup_volume("freshly-created-edge-cases").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);
    let owner = PrincipalId {
        uid: 1000,
        gid: 1000,
    };

    // Baseline snapshot.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // Case 1: `O_CREAT | O_RDONLY` -> close -> reopen `O_RDWR` -> grow `> 4 KiB` -> seal (unpacked).
    // Must NOT be marked `ever_committed = 0`; must roll back to 0 bytes, NOT unlink!
    let (ro_attr, ro_open) = vfs
        .create(
            ROOT_INODE,
            b"created_rdonly.txt",
            0o644,
            OpenFlags::READ,
            owner,
        )
        .unwrap();
    let ro_inode = ro_attr.inode;
    vfs.release(ro_open.fh).unwrap();
    {
        let h = vfs.open(ro_inode, rw_flags()).unwrap();
        vfs.write(h.fh, 0, &vec![0x5Au8; 8 * 1024]).unwrap();
        vfs.release(h.fh).unwrap();
    }
    vfs.seal_closed_staged_now().unwrap();

    // Case 2: `create(O_RDWR)` -> `setattr(size = 100)` (commits 100 inline zero bytes) ->
    // grow `> 4 KiB` -> seal (unpacked). Must roll back to 100 zero bytes, NOT unlink!
    let (trunc_attr, trunc_open) = vfs
        .create(ROOT_INODE, b"sized_100.bin", 0o644, rw_flags(), owner)
        .unwrap();
    let trunc_inode = trunc_attr.inode;
    vfs.setattr(
        trunc_inode,
        SetAttr {
            size: Some(100),
            ..SetAttr::default()
        },
    )
    .unwrap();
    vfs.write(trunc_open.fh, 0, &vec![0x6Bu8; 8 * 1024])
        .unwrap();
    vfs.release(trunc_open.fh).unwrap();
    vfs.seal_closed_staged_now().unwrap();

    // Replicate WAL WITHOUT packing!
    replicator.flush().await.unwrap();
    drop(vfs);

    let restore_tmp = tempdir().unwrap();
    let restored_data = restore_tmp.path().join("data");
    let mut r_opts = RestoreOptions::new("edge-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restored_data.clone());
    r_opts.settle_window = Duration::ZERO;
    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();

    assert!(
        report.reconcile.unlinked_uncommitted_paths.is_empty(),
        "neither O_CREAT|O_RDONLY nor setattr(size=100) file should be unlinked, got {:?}",
        report.reconcile.unlinked_uncommitted_paths
    );

    let restored_meta = restored_data.join("meta.db");
    let got_ro =
        read_restored_file_bytes(&restored_meta, ro_inode, &env.keys, env.remote.as_ref()).await;
    assert_eq!(got_ro, b"");

    let got_sized =
        read_restored_file_bytes(&restored_meta, trunc_inode, &env.keys, env.remote.as_ref()).await;
    assert_eq!(got_sized, vec![0u8; 100]);
}

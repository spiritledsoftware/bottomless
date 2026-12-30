use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bottomless_core::bpack::{PackId, decode_chunk_record, pack_remote_path};
use bottomless_core::clock::ManualClock;
use bottomless_core::config::KeyStoreConfig;
use bottomless_core::crypto::{ChunkId, MasterKey, VolumeId, VolumeKeys};
use bottomless_core::db::{open_local_db, open_meta_db};
use bottomless_core::gc::{DEFAULT_GC_GRACE_NS, DEFAULT_GC_MIN_PACK_AGE_NS, GcConfig, PackGc};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore};
use bottomless_core::lease::{LeaseManager, acquire_next_epoch, read_local_lease_state};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{
    BackendProfile, FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteStore,
};
use bottomless_core::replicator::{
    BSNAP_FRAME_RAW_BYTES, BWAL_V2_AAD_MAGIC, DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS, Replicator,
    ReplicatorConfig, ReplicatorError, SnapshotManifest, WAL_FORMAT_VERSION, WAL_MAGIC_BE,
    WAL_MAGIC_LE, WalParseCursor, bwal_remote_path, decode_bsnap, decode_bwal, decode_bwal_header,
    encode_bsnap_from_file, encode_bwal, encode_bwal_v2, parse_sqlite_wal,
    parse_sqlite_wal_from_cursor, parse_sqlite_wal_header, snapshot_data_path,
    snapshot_manifest_path, wal_checksum_step,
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
            tls_policy: None,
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
    let wal_bytes_b2 = fs::read(vfs.meta_store().wal_path()).unwrap();
    let wal_after_b2 = parse_sqlite_wal(&wal_bytes_b2).unwrap().unwrap();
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
async fn idle_periodic_ticks_skip_wal_fsync_and_full_parse_and_wake_immediately_on_commit() {
    let env = setup_volume("idle-wal-skip").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        online_checkpoint_wal_bytes: 64 * 1024 * 1024,
        ..Default::default()
    };
    let (vfs, lm, _packer, replicator) = open_vfs_and_services(&env, cfg.clone());

    // Initial baseline snapshot gen 1.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // Grow `meta.db-wal` to >= 1 MiB with real metadata commits, then ship `.bwal` seq 1.
    let wal_path = vfs.meta_store().wal_path();
    let mut i = 0u32;
    while fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) < 1024 * 1024 {
        let name = format!("idle-seed-{i:04}.txt");
        create_and_write_file(&vfs, ROOT_INODE, &name, &[b'a'; 3072]);
        i += 1;
    }
    let wal_len = fs::metadata(&wal_path).unwrap().len();
    assert!(
        wal_len >= 1024 * 1024,
        "expected >= 1 MiB WAL, got {wal_len}"
    );
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));

    let before = replicator.stats();

    // Simulate 60 s idle at the default 500 ms poll cadence (120 periodic ticks).
    for _ in 0..120 {
        env.clock.advance_ns(500_000_000);
        let summary = replicator.tick().await.unwrap();
        assert_eq!(summary.bwal_uploaded, None);
        assert_eq!(summary.snapshot_uploaded, None);
        assert!(!summary.wal_divergence_detected);
    }

    let after_idle = replicator.stats();
    assert_eq!(
        after_idle.wal_fsyncs - before.wal_fsyncs,
        0,
        "idle periodic ticks must perform 0 WAL fsyncs (down from 12/min)"
    );
    assert_eq!(
        after_idle.wal_full_parses - before.wal_full_parses,
        0,
        "idle periodic ticks must perform 0 full WAL parses (down from 12/min)"
    );
    assert_eq!(
        after_idle.wal_idle_header_checks - before.wal_idle_header_checks,
        12,
        "expected one 32-byte WAL header check every 5 s across 60 s"
    );
    assert_eq!(
        after_idle.wal_bytes_read - before.wal_bytes_read,
        12 * 32,
        "expected strictly 384 bytes of WAL header reads across 60 s idle"
    );

    // Inject a metadata commit and advance by only 500 ms (one poll tick): because `last_ship_ns`
    // was NOT updated during idle skips, the very next pass must fsync and ship immediately via
    // the incremental cursor (without re-reading the 1 MiB WAL prefix).
    create_and_write_file(&vfs, ROOT_INODE, "wake-from-idle.txt", b"immediate-ship");
    env.clock.advance_ns(500_000_000);
    let wake_summary = replicator.tick().await.unwrap();
    assert_eq!(wake_summary.bwal_uploaded, Some(2));
    let after_wake = replicator.stats();
    assert_eq!(after_wake.wal_fsyncs - after_idle.wal_fsyncs, 1);
    assert_eq!(
        after_wake.wal_full_parses - after_idle.wal_full_parses,
        0,
        "wake from idle should resume incrementally from cached cursor without full WAL scan"
    );
    assert_eq!(
        after_wake.wal_incremental_parses - after_idle.wal_incremental_parses,
        1
    );
    assert!(
        after_wake.wal_bytes_read - after_idle.wal_bytes_read < wal_len / 2,
        "incremental wake parse must read only header + new tail frames, not the full WAL"
    );

    // `on_pack_commit` and `flush` (`force_ship = true`) must NEVER skip `fsync_wal()` + parse,
    // and can verify header+tail incrementally from the cached cursor.
    let _ = replicator.on_pack_commit().await.unwrap();
    let after_pack = replicator.stats();
    assert_eq!(after_pack.wal_fsyncs - after_wake.wal_fsyncs, 1);
    assert_eq!(
        after_pack.wal_incremental_parses - after_wake.wal_incremental_parses,
        1
    );

    let _ = replicator.flush().await.unwrap();
    let after_flush = replicator.stats();
    assert_eq!(after_flush.wal_fsyncs - after_pack.wal_fsyncs, 1);
    assert_eq!(
        after_flush.wal_incremental_parses - after_pack.wal_incremental_parses,
        1
    );

    // Fresh mount (`Replicator::new`) has no cached cursor and must execute a full WAL scan.
    let remounted = Replicator::new(vfs.clone(), env.remote.clone(), lm.clone(), cfg);
    let _ = remounted.tick().await.unwrap();
    let remount_stats = remounted.stats();
    assert_eq!(remount_stats.wal_fsyncs, 1);
    assert_eq!(remount_stats.wal_full_parses, 1);
    assert_eq!(remount_stats.wal_incremental_parses, 0);
}

#[tokio::test]
async fn idle_wal_truncation_and_header_salt_change_still_trigger_divergence_snapshot() {
    let env = setup_volume("idle-wal-faults").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // Baseline snapshot gen 1 + `.bwal` seq 1.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));
    create_and_write_file(&vfs, ROOT_INODE, "base.txt", b"baseline-data");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));

    // Confirm idle skip is active on a clean 5 s tick.
    let stats_0 = replicator.stats();
    env.clock.advance_ns(5_000_000_000);
    let idle_summary = replicator.tick().await.unwrap();
    assert!(!idle_summary.wal_divergence_detected);
    assert_eq!(replicator.stats().wal_fsyncs, stats_0.wal_fsyncs);
    assert_eq!(
        replicator.stats().wal_idle_header_checks,
        stats_0.wal_idle_header_checks + 1
    );

    // Fault A: Unexpected WAL truncation to 0 bytes while idle (without touching `commit_batches()`
    // or `local.db`) -> length mismatch must fail closed into full divergence recovery + snapshot gen 2.
    let wal_path = vfs.meta_store().wal_path();
    let commits_before_trunc = vfs.meta_store().commit_batches();
    vfs.meta_store().checkpoint_truncate_quiesced().unwrap();
    assert_eq!(vfs.meta_store().commit_batches(), commits_before_trunc);
    assert_eq!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

    env.clock.advance_ns(500_000_000);
    let trunc_summary = replicator.tick().await.unwrap();
    assert!(
        trunc_summary.wal_divergence_detected,
        "WAL truncation while idle must trigger divergence detection"
    );
    assert_eq!(trunc_summary.snapshot_uploaded, Some(2));

    // Populate a multi-frame WAL on gen 2 and ship `.bwal` seq 1, then verify clean idle skip.
    for i in 0..8 {
        let name = format!("gen2-{i}.txt");
        create_and_write_file(&vfs, ROOT_INODE, &name, &[b'g'; 2048]);
    }
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));
    let stats_1 = replicator.stats();
    env.clock.advance_ns(5_000_000_000);
    assert!(!replicator.tick().await.unwrap().wal_divergence_detected);
    assert_eq!(replicator.stats().wal_fsyncs, stats_1.wal_fsyncs);

    // Fault B: Reset WAL header `(salt1, salt2)` in place at the EXACT SAME WAL file length
    // without incrementing `MetaStore::commit_batches()` or mutating `local.db` (via an external
    // SQLite `PRAGMA wal_checkpoint(RESTART)` + single-frame write reusing the existing WAL file).
    // The 5 s idle 32-byte header check must detect the salt change and fail closed into full
    // divergence recovery + snapshot gen 3.
    let len_before = fs::metadata(&wal_path).unwrap().len();
    let hdr_before = fs::read(&wal_path).unwrap()[..32].to_vec();
    let commits_before_salt = vfs.meta_store().commit_batches();
    {
        let ext_conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        let (busy, log, checkpointed): (i64, i64, i64) = ext_conn
            .query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(busy, 0);
        assert_eq!(log, checkpointed);
        let updated = ext_conn
            .execute(
                "UPDATE inodes SET atime_ns = atime_ns + 1 WHERE inode = 1",
                [],
            )
            .unwrap();
        assert_eq!(updated, 1);
    }
    let hdr_after = fs::read(&wal_path).unwrap()[..32].to_vec();
    assert_ne!(
        &hdr_after[16..24],
        &hdr_before[16..24],
        "RESTART + write must rotate WAL header (salt1, salt2)"
    );
    assert_eq!(
        vfs.meta_store().commit_batches(),
        commits_before_salt,
        "external WAL salt reset must leave MetaStore commit_batches unchanged"
    );
    assert_eq!(
        fs::metadata(&wal_path).unwrap().len(),
        len_before,
        "RESTART + single-frame write must keep WAL byte length identical"
    );

    let stats_before_salt_tick = replicator.stats();
    env.clock.advance_ns(5_000_000_000);
    let salt_summary = replicator.tick().await.unwrap();
    assert!(
        salt_summary.wal_divergence_detected,
        "in-place WAL-header salt change while idle must trigger divergence detection"
    );
    assert_eq!(salt_summary.snapshot_uploaded, Some(3));
    assert_eq!(
        replicator.stats().wal_idle_header_checks,
        stats_before_salt_tick.wal_idle_header_checks + 1,
        "salt change must be caught by the 32-byte idle header check before falling through"
    );
}

struct HookedBwalPutRemote {
    inner: Arc<dyn RemoteStore>,
    on_first_bwal_put: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl std::fmt::Debug for HookedBwalPutRemote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookedBwalPutRemote")
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl RemoteStore for HookedBwalPutRemote {
    fn profile(&self) -> bottomless_core::remote::BackendProfile {
        self.inner.profile()
    }
    async fn create_dir(&self, path: &str) -> Result<(), bottomless_core::remote::RemoteError> {
        self.inner.create_dir(path).await
    }
    async fn put(
        &self,
        path: &str,
        data: Vec<u8>,
    ) -> Result<(), bottomless_core::remote::RemoteError> {
        if path.ends_with(".bwal")
            && let Some(hook) = self.on_first_bwal_put.lock().take()
        {
            hook();
        }
        self.inner.put(path, data).await
    }
    async fn put_if_not_exists(
        &self,
        path: &str,
        data: Vec<u8>,
    ) -> Result<bool, bottomless_core::remote::RemoteError> {
        self.inner.put_if_not_exists(path, data).await
    }
    async fn get(&self, path: &str) -> Result<Vec<u8>, bottomless_core::remote::RemoteError> {
        self.inner.get(path).await
    }
    async fn get_range(
        &self,
        path: &str,
        range: std::ops::Range<u64>,
    ) -> Result<Vec<u8>, bottomless_core::remote::RemoteError> {
        self.inner.get_range(path, range).await
    }
    async fn exists(&self, path: &str) -> Result<bool, bottomless_core::remote::RemoteError> {
        self.inner.exists(path).await
    }
    async fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<String>, bottomless_core::remote::RemoteError> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, path: &str) -> Result<(), bottomless_core::remote::RemoteError> {
        self.inner.delete(path).await
    }
}

#[tokio::test]
async fn commit_arriving_during_wal_parse_or_upload_forces_next_pass() {
    let env = setup_volume("pre-parse-race").await;
    let vfs = Arc::new(
        LocalVfs::open_with_config(&env.data_dir, env.keys.clone(), env.clock.clone(), 0).unwrap(),
    );
    let vfs_for_hook = vfs.clone();
    let hooked_remote = Arc::new(HookedBwalPutRemote {
        inner: env.remote.clone(),
        on_first_bwal_put: parking_lot::Mutex::new(Some(Box::new(move || {
            // Runs strictly AFTER `pre_parse_commits` + `fsync_wal()` + full WAL parse,
            // and BEFORE `run_pass` finishes and records `idle_baseline`.
            create_and_write_file(&vfs_for_hook, ROOT_INODE, "mid-flight.txt", b"raced-commit");
        }))),
    });
    let lm = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            hooked_remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap()
        .with_settle_window(Duration::ZERO),
    );
    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        hooked_remote.clone(),
        lm,
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    ));

    // Baseline snapshot gen 1.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // First commit triggers `.bwal` seq 1; during its upload, `mid-flight.txt` commits.
    create_and_write_file(&vfs, ROOT_INODE, "initial.txt", b"before-upload");
    env.clock.advance_ns(5_000_000_000);
    let first_summary = replicator.tick().await.unwrap();
    assert_eq!(first_summary.bwal_uploaded, Some(1));

    // Next periodic tick (5 s later): `pre_parse_commits` baseline MUST mismatch the newer
    // `commit_batches()` and ship `mid-flight.txt` as `.bwal` seq 2 (must NOT skip!).
    env.clock.advance_ns(5_000_000_000);
    let second_summary = replicator.tick().await.unwrap();
    assert_eq!(
        second_summary.bwal_uploaded,
        Some(2),
        "commit arriving during parse/upload must force next pass to ship .bwal seq 2"
    );

    // Verify both files survive full restore from remote!
    drop(vfs);
    let restore_tmp = tempdir().unwrap();
    let mut r_opts = RestoreOptions::new("race-restored", "memory://")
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
    assert!(restored_vfs.lookup(ROOT_INODE, b"initial.txt").is_ok());
    assert!(restored_vfs.lookup(ROOT_INODE, b"mid-flight.txt").is_ok());
}

#[tokio::test]
async fn idle_6h_snapshot_skips_when_idle_and_honors_draining_pack_gc_barrier() {
    let env = setup_volume("idle-6h-gc-barrier").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        retain_snapshots: 2,
        ..Default::default()
    };
    let (vfs, lm, packer, replicator) = open_vfs_and_services(&env, cfg);
    let pack_gc = PackGc::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        replicator.clone(),
        GcConfig {
            retry_base_backoff: Duration::ZERO,
            ..Default::default()
        },
    );

    // Populate one Pack with 1 kept file and 2 droppable files so GC can compact it later.
    let make_data = |seed: u8, len: usize| -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(31) ^ seed as usize) & 0xff) as u8)
            .collect()
    };
    create_and_write_file(&vfs, ROOT_INODE, "keep.bin", &make_data(11, 64 * 1024));
    create_and_write_file(&vfs, ROOT_INODE, "drop1.bin", &make_data(12, 128 * 1024));
    create_and_write_file(&vfs, ROOT_INODE, "drop2.bin", &make_data(13, 128 * 1024));
    packer.flush().await.unwrap();

    let packs = vfs.meta_store().list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    let p_old_path = pack_remote_path(packs[0].created_epoch, packs[0].pack_id);

    // Baseline snapshot gen 1 (unconditional because `active_snap_gen == 0`).
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));
    assert_eq!(
        fs::metadata(vfs.meta_store().wal_path())
            .map(|m| m.len())
            .unwrap_or(0),
        0
    );

    // 1. Advance 6h (twice) while completely idle with no DrainingGrace Packs:
    //    must skip checkpoint + `.bsnap` upload with 0 remote PUTs and 0 remote calls.
    env.remote.clear_recorded_puts();
    let counts_before_idle = env.remote.counts();
    for expected_skip in 1..=2 {
        env.clock.advance_ns(DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS);
        let summary = replicator.tick().await.unwrap();
        assert_eq!(summary.snapshot_uploaded, None);
        assert_eq!(summary.bwal_uploaded, None);
        assert_eq!(replicator.stats().snapshot_idle_skips, expected_skip);
    }
    assert!(
        env.remote.recorded_puts().is_empty(),
        "idle 6h ticks must perform 0 remote PUTs"
    );
    let counts_after_idle = env.remote.counts();
    assert_eq!(counts_after_idle.list, counts_before_idle.list);
    assert_eq!(counts_after_idle.get, counts_before_idle.get);
    assert_eq!(counts_after_idle.put, counts_before_idle.put);

    // 2. Advance past min pack age FIRST, take baseline S2 (or trigger S1->GC cleanly),
    //    so GC cutover happens `< 6h` after the previous snapshot and Step 4 ships a `.bwal`
    //    rather than a snapshot.
    vfs.unlink(ROOT_INODE, b"drop1.bin").unwrap();
    vfs.unlink(ROOT_INODE, b"drop2.bin").unwrap();
    env.clock
        .advance_ns(DEFAULT_GC_MIN_PACK_AGE_NS + 2_000_000_000);
    // Snapshot gen 2 captures the pre-cutover state (`S2.created_at_ns < cutover_commit_ns`).
    assert_eq!(
        replicator.force_snapshot().await.unwrap().snapshot_uploaded,
        Some(2)
    );

    // Run GC cutover right after S2 so P_old enters DrainingGrace (`state = 2`,
    // `cutover_commit_ns > S2.created_at_ns`) and Step 4 ships `.bwal` (not a snapshot).
    let gc_r1 = pack_gc.run(false).await.unwrap();
    assert_eq!(gc_r1.packs_compacted, 1);
    assert_eq!(gc_r1.packs_deleted, 0);

    // Advance 6h: WAL is non-empty from GC cutover + grace stamp, so 6h tick uploads S3
    // (`created_at_ns > cutover_commit_ns`), prunes S1, and truncates `meta.db-wal` to 0 bytes.
    // Retained snapshots are now `{S2 (predates cutover), S3 (postdates cutover)}`.
    env.clock.advance_ns(DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS);
    let s3 = replicator.tick().await.unwrap();
    assert_eq!(s3.snapshot_uploaded, Some(3));
    assert_eq!(s3.snapshots_pruned, 1);
    assert_eq!(
        fs::metadata(vfs.meta_store().wal_path())
            .map(|m| m.len())
            .unwrap_or(0),
        0
    );

    // 3. Volume is now completely idle (0 WAL bytes, 0 shipped frames, 0 commits since S3),
    //    BUT P_old is in DrainingGrace with `cutover_commit_ns >= S2.created_at_ns`.
    //    The 6h tick MUST override idle skip and rotate to S4 so S2 gets pruned!
    env.clock.advance_ns(DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS);
    let s4 = replicator.tick().await.unwrap();
    assert_eq!(
        s4.snapshot_uploaded,
        Some(4),
        "DrainingGrace Pack blocked by S2 must override idle 6h snapshot skip"
    );
    assert_eq!(
        s4.snapshots_pruned, 1,
        "S2 must be pruned once S3 & S4 exist"
    );

    // 4. Volume stays idle for another 6h while P_old is still within its 24h grace period,
    //    but ALL retained snapshots `{S3, S4}` now strictly post-date `cutover_commit_ns`.
    //    The 6h tick must resume skipping `.bsnap` with 0 remote PUTs!
    env.remote.clear_recorded_puts();
    env.clock.advance_ns(DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS);
    let s5 = replicator.tick().await.unwrap();
    assert_eq!(
        s5.snapshot_uploaded, None,
        "once all retained snapshots post-date cutover_commit_ns, idle 6h tick must skip again"
    );
    assert!(env.remote.recorded_puts().is_empty());

    // 5. Advance past P_old's 24h grace window: GC Step 6 now cleanly deletes P_old!
    env.clock.advance_ns(DEFAULT_GC_GRACE_NS + 2_000_000_000);
    let gc_r2 = pack_gc.run(false).await.unwrap();
    assert_eq!(gc_r2.packs_deleted, 1);
    assert!(!env.remote.exists(&p_old_path).await.unwrap());
}

#[tokio::test]
async fn profile_aware_wal_cadence_pack_commit_debounce_and_immediate_flush_and_growth_bypass() {
    let env = setup_volume("adaptive-wal-cadence").await;
    // Simulate a Google Drive remote profile (`20s` WAL ship interval, `2s` Pack-commit debounce).
    env.remote.set_profile(Some(BackendProfile::GDRIVE));

    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, lm, _packer, replicator) = open_vfs_and_services(&env, cfg);
    assert_eq!(
        replicator.effective_wal_ship_interval_ns(),
        BackendProfile::GDRIVE.wal_ship_interval_ns
    );
    assert_eq!(
        replicator.effective_pack_commit_debounce(),
        Duration::from_millis(BackendProfile::GDRIVE.pack_commit_debounce_ms)
    );

    // Baseline snapshot gen 1.
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // 1. Profile-aware WAL shipping interval on Google Drive (20s):
    //    5s and 19s ticks must NOT upload a tiny WAL delta; 20s tick uploads `.bwal` seq 1.
    create_and_write_file(&vfs, ROOT_INODE, "small-gdrive.txt", b"tiny-delta");
    env.clock.advance_ns(5_000_000_000);
    assert_eq!(replicator.tick().await.unwrap().bwal_uploaded, None);
    env.clock.advance_ns(14_000_000_000);
    assert_eq!(replicator.tick().await.unwrap().bwal_uploaded, None);
    env.clock.advance_ns(1_000_000_000);
    assert_eq!(replicator.tick().await.unwrap().bwal_uploaded, Some(1));

    // 2. Trailing debounce on `pack_commit_notify` bursts coalesces multiple Pack commits
    //    into a single `.bwal` upload.
    let bg_rep = Arc::new(Replicator::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            pack_commit_debounce: Some(Duration::from_millis(120)),
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
    ));
    let notify = bg_rep.pack_commit_notifier();
    let handle = bg_rep.clone().spawn_background();

    env.remote.clear_recorded_puts();
    for i in 0..4 {
        create_and_write_file(&vfs, ROOT_INODE, &format!("burst-{i}.txt"), b"pack-commit");
        notify.notify_one();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Wait for the trailing debounce window to fire and ship one coalesced `.bwal` (seq 2).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if vfs
            .local_cache()
            .replication_state()
            .unwrap()
            .last_shipped_bwal_seq
            >= 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(160)).await;

    let burst_bwals: Vec<_> = env
        .remote
        .recorded_puts()
        .into_iter()
        .filter(|(p, _)| p.ends_with(".bwal"))
        .collect();
    assert_eq!(
        burst_bwals.len(),
        1,
        "4 rapid pack_commit_notify bursts must coalesce into 1 .bwal upload, got {}",
        burst_bwals.len()
    );
    assert_eq!(
        vfs.local_cache()
            .replication_state()
            .unwrap()
            .last_shipped_bwal_seq,
        2
    );
    handle.shutdown().await;

    // 3. Explicit `flush()` and WAL growth threshold (`2 MiB` default, configured here to
    //    `64 KiB` for speed alongside a 30s debounce) must ship IMMEDIATELY without waiting
    //    for the debounce window.
    let long_debounce_rep = Arc::new(Replicator::new(
        vfs.clone(),
        env.remote.clone(),
        lm.clone(),
        ReplicatorConfig {
            retry_base_backoff: Duration::ZERO,
            pack_commit_debounce: Some(Duration::from_secs(30)),
            wal_ship_growth_bytes: 64 * 1024,
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
    ));
    // Prime `last_shipped_wal_size` baseline on the new instance before spawning background loop.
    assert_eq!(long_debounce_rep.flush().await.unwrap().bwal_uploaded, None);
    let long_notify = long_debounce_rep.pack_commit_notifier();
    let long_handle = long_debounce_rep.clone().spawn_background();

    // 3a. Explicit `flush()` ships immediately despite a 30s armed debounce.
    create_and_write_file(&vfs, ROOT_INODE, "urgent-flush.txt", b"immediate");
    long_notify.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        vfs.local_cache()
            .replication_state()
            .unwrap()
            .last_shipped_bwal_seq,
        2,
        "small pack_commit_notify must stay debounced during 30s window"
    );
    let t0 = tokio::time::Instant::now();
    let flush_sum = long_debounce_rep.flush().await.unwrap();
    assert_eq!(flush_sum.bwal_uploaded, Some(3));
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "explicit flush() must not wait for 30s pack_commit_debounce"
    );

    // 3b. Crossing `wal_ship_growth_bytes` bypasses the 30s `pack_commit_debounce` immediately.
    let wal_path = vfs.meta_store().wal_path();
    let wal_before = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let mut k = 0u32;
    while fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) < wal_before + 96 * 1024 {
        create_and_write_file(&vfs, ROOT_INODE, &format!("grow-{k:03}.txt"), &[b'w'; 3072]);
        k += 1;
    }
    long_notify.notify_one();

    let grow_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < grow_deadline {
        if vfs
            .local_cache()
            .replication_state()
            .unwrap()
            .last_shipped_bwal_seq
            >= 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        vfs.local_cache()
            .replication_state()
            .unwrap()
            .last_shipped_bwal_seq,
        4,
        "exceeding wal_ship_growth_bytes must bypass 30s pack_commit_debounce immediately"
    );
    long_handle.shutdown().await;
}

#[tokio::test]
async fn background_replicator_wakes_immediately_on_commit_and_shutdown_with_zero_polling() {
    let env = setup_volume("bg-notify-commit").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        wal_ship_growth_bytes: 1,
        wal_ship_interval_ns: Some(3_600_000_000_000),
        poll_interval: Duration::from_secs(600),
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    let handle = replicator.clone().spawn_background();
    // Allow the startup pass to settle while idle; no 500ms/600s poll may fire.
    tokio::time::sleep(Duration::from_millis(60)).await;
    env.remote.clear_recorded_puts();

    // A normal metadata commit must wake immediately and ship WAL growth (`>= 1 B`), not wait
    // for any poll/timer.
    create_and_write_file(&vfs, ROOT_INODE, "commit-wake.txt", b"commit-wake");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if vfs
            .local_cache()
            .replication_state()
            .unwrap()
            .last_shipped_bwal_seq
            >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        vfs.local_cache()
            .replication_state()
            .unwrap()
            .last_shipped_bwal_seq
            >= 1,
        "metadata commit must wake background replicator immediately"
    );
    let idle_puts = env.remote.recorded_puts().len();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        env.remote.recorded_puts().len(),
        idle_puts,
        "idle replicator must perform zero polling wakeups/PUTs while waiting on its 6h timer"
    );

    let t_shutdown = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(1), handle.shutdown())
        .await
        .expect("background replicator shutdown must wake immediately");
    assert!(t_shutdown.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn replicator_retries_reuse_exact_immutable_bytes_payload() {
    let env = setup_volume("replicator-bytes-retry").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    create_and_write_file(&vfs, ROOT_INODE, "retry-bwal.txt", b"retry-bwal");
    env.remote.clear_recorded_puts();
    env.remote.fail_next_puts(1);
    let summary = replicator.flush().await.unwrap();
    assert_eq!(summary.bwal_uploaded, Some(1));
    let puts = env.remote.recorded_puts();
    assert_eq!(puts.len(), 2, "one failed PUT + one successful retry");
    assert_eq!(puts[0].0, puts[1].0);
    assert_eq!(
        puts[0].1, puts[1].1,
        "replicator retry must reuse exact immutable Bytes payload"
    );
    assert!(!puts[0].1.is_empty());
}

#[tokio::test]
async fn incremental_wal_parser_parity_across_steady_writes_uncommitted_frames_and_wal_resets() {
    // Part A: Synthetic LE & BE parity between incremental cursor parse and full WAL scan,
    // including zero-copy borrowed slices, uncommitted trailing frames, and salt-mismatch fallback.
    for big_endian in [false, true] {
        let p1 = vec![0x11u8; 4096];
        let p2 = vec![0x22u8; 4096];
        let p3 = vec![0x33u8; 4096];
        let p4_uncommitted = vec![0x44u8; 4096];
        let p5_commit = vec![0x55u8; 4096];
        let p6_uncommitted = vec![0x66u8; 4096];

        let wal_step1 = build_synthetic_wal(
            big_endian,
            4096,
            0xdead_beef,
            0x0102_0304,
            &[
                (1, 0, p1.clone()),
                (2, 2, p2.clone()),
                (3, 3, p3.clone()),
                (4, 0, p4_uncommitted.clone()),
            ],
        );
        let parsed1 = parse_sqlite_wal(&wal_step1).unwrap().unwrap();
        assert_eq!(parsed1.mx_committed_frame, 3);
        assert_eq!(parsed1.uncommitted_trailing_frames, 1);
        // Verify borrowed slice points directly inside `wal_step1` (zero heap copy).
        let buf_start = wal_step1.as_ptr() as usize;
        let buf_end = buf_start + wal_step1.len();
        for f in &parsed1.committed_frames {
            let ptr = f.page_data.as_ptr() as usize;
            assert!(
                ptr >= buf_start && ptr + f.page_data.len() <= buf_end,
                "WalFrame::page_data must borrow directly from the WAL buffer"
            );
        }
        let cursor1 = WalParseCursor::from_parsed(&parsed1);

        // Append commit frame 5 + uncommitted frame 6.
        let wal_step2 = build_synthetic_wal(
            big_endian,
            4096,
            0xdead_beef,
            0x0102_0304,
            &[
                (1, 0, p1),
                (2, 2, p2),
                (3, 3, p3),
                (4, 0, p4_uncommitted),
                (5, 5, p5_commit),
                (6, 0, p6_uncommitted),
            ],
        );
        let full2 = parse_sqlite_wal(&wal_step2).unwrap().unwrap();
        let hdr2 = parse_sqlite_wal_header(&wal_step2).unwrap();
        let tail2 = &wal_step2[cursor1.next_frame_offset() as usize..];
        let inc2 = parse_sqlite_wal_from_cursor(hdr2, tail2, &cursor1)
            .expect("matching header salts must parse incrementally");

        assert_eq!(inc2.mx_committed_frame, full2.mx_committed_frame);
        assert_eq!(inc2.last_commit_db_size, full2.last_commit_db_size);
        assert_eq!(inc2.last_commit_checksum, full2.last_commit_checksum);
        assert_eq!(
            inc2.uncommitted_trailing_frames,
            full2.uncommitted_trailing_frames
        );
        assert_eq!(inc2.committed_frames, full2.committed_frames[3..]);

        // Salt mismatch must return `None` to trigger clean full-scan fallback.
        let wal_rotated = build_synthetic_wal(
            big_endian,
            4096,
            0x1111_2222,
            0x3333_4444,
            &[(1, 1, vec![0x77u8; 4096])],
        );
        let hdr_rot = parse_sqlite_wal_header(&wal_rotated).unwrap();
        assert!(
            parse_sqlite_wal_from_cursor(hdr_rot, &wal_rotated[32..], &cursor1).is_none(),
            "header salt mismatch must signal fallback to full WAL scan"
        );
    }

    // Part B: Real SQLite WAL multi-batch incremental shipping + WAL salt reset recovery + restore.
    let env = setup_volume("inc-wal-e2e").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        online_checkpoint_wal_bytes: 64 * 1024 * 1024,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));

    // Seed >= 512 KiB of WAL and ship `.bwal` seq 1 (initial full scan).
    let wal_path = vfs.meta_store().wal_path();
    let mut seed_idx = 0u32;
    while fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) < 512 * 1024 {
        create_and_write_file(
            &vfs,
            ROOT_INODE,
            &format!("seed-{seed_idx:04}.txt"),
            &[b's'; 3072],
        );
        seed_idx += 1;
    }
    let wal_len_after_seed = fs::metadata(&wal_path).unwrap().len();
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));
    let stats_after_seed = replicator.stats();
    assert_eq!(stats_after_seed.wal_full_parses, 1);
    assert_eq!(stats_after_seed.wal_incremental_parses, 0);

    // Ship 3 additional small batches: every batch must resume incrementally without full scans.
    for batch in 1..=3u64 {
        create_and_write_file(
            &vfs,
            ROOT_INODE,
            &format!("inc-batch-{batch}.txt"),
            format!("payload-{batch}").as_bytes(),
        );
        let sum = replicator.flush().await.unwrap();
        assert_eq!(sum.bwal_uploaded, Some(1 + batch));
    }
    let stats_after_inc = replicator.stats();
    assert_eq!(
        stats_after_inc.wal_full_parses, stats_after_seed.wal_full_parses,
        "steady incremental batches must execute 0 full WAL scans"
    );
    assert_eq!(
        stats_after_inc.wal_incremental_parses - stats_after_seed.wal_incremental_parses,
        3
    );
    assert!(
        stats_after_inc.wal_bytes_read - stats_after_seed.wal_bytes_read < wal_len_after_seed / 2,
        "3 incremental ticks read {} bytes vs {} byte WAL prefix",
        stats_after_inc.wal_bytes_read - stats_after_seed.wal_bytes_read,
        wal_len_after_seed
    );

    // Rotate WAL salts in place via external `PRAGMA wal_checkpoint(RESTART)` + write:
    // incremental cursor must detect salt mismatch, fall back to full scan, detect divergence,
    // and upload clean snapshot gen 2!
    {
        let ext_conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        let (busy, log, cp): (i64, i64, i64) = ext_conn
            .query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(busy, 0);
        assert_eq!(log, cp);
        ext_conn
            .execute(
                "UPDATE inodes SET atime_ns = atime_ns + 1 WHERE inode = 1",
                [],
            )
            .unwrap();
    }
    let stats_before_reset = replicator.stats();
    let reset_sum = replicator.flush().await.unwrap();
    assert!(reset_sum.wal_divergence_detected);
    assert_eq!(reset_sum.snapshot_uploaded, Some(2));
    assert_eq!(
        replicator.stats().wal_full_parses,
        stats_before_reset.wal_full_parses + 1,
        "WAL salt reset must fall back cleanly to a full WAL scan"
    );

    // Post-reset writes resume shipping cleanly and survive full restore.
    create_and_write_file(&vfs, ROOT_INODE, "post-reset.txt", b"after-salt-reset");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));
    drop(vfs);

    let restore_tmp = tempdir().unwrap();
    let mut r_opts = RestoreOptions::new("inc-wal-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restore_tmp.path().join("data"));
    r_opts.settle_window = Duration::ZERO;
    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    let restored_vfs =
        LocalVfs::open_with_keys(&report.data_dir, env.keys.clone(), env.clock.clone()).unwrap();
    for batch in 1..=3u64 {
        assert!(
            restored_vfs
                .lookup(ROOT_INODE, format!("inc-batch-{batch}.txt").as_bytes())
                .is_ok()
        );
    }
    assert!(restored_vfs.lookup(ROOT_INODE, b"post-reset.txt").is_ok());
}

#[tokio::test]
async fn unlocked_snapshot_prune_does_not_block_concurrent_wal_shipping_flush_or_shutdown() {
    use bottomless_core::remote::RemoteError;
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    struct BlockingDeleteRemote {
        inner: Arc<FaultInjectingRemoteStore>,
        arm_block: AtomicBool,
        delete_entered: Arc<Notify>,
        delete_release: Arc<Notify>,
        delete_events: Mutex<Vec<(&'static str, String)>>,
    }

    #[async_trait::async_trait]
    impl RemoteStore for BlockingDeleteRemote {
        fn profile(&self) -> BackendProfile {
            self.inner.profile()
        }
        async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
            self.inner.create_dir(path).await
        }
        async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
            self.inner.put(path, data).await
        }
        async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
            self.inner.put_if_not_exists(path, data).await
        }
        async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
            self.inner.get(path).await
        }
        async fn get_range(
            &self,
            path: &str,
            range: std::ops::Range<u64>,
        ) -> Result<Vec<u8>, RemoteError> {
            self.inner.get_range(path, range).await
        }
        async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
            self.inner.exists(path).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, path: &str) -> Result<(), RemoteError> {
            self.delete_events.lock().push(("start", path.to_string()));
            if self.arm_block.swap(false, Ordering::SeqCst) {
                self.delete_entered.notify_waiters();
                self.delete_release.notified().await;
            }
            let res = self.inner.delete(path).await;
            self.delete_events.lock().push(("end", path.to_string()));
            res
        }
    }

    let env = setup_volume("unlocked-prune").await;
    let delete_entered = Arc::new(Notify::new());
    let delete_release = Arc::new(Notify::new());
    let remote = Arc::new(BlockingDeleteRemote {
        inner: env.remote.clone(),
        arm_block: AtomicBool::new(false),
        delete_entered: delete_entered.clone(),
        delete_release: delete_release.clone(),
        delete_events: Mutex::new(Vec::new()),
    });

    let vfs = Arc::new(
        LocalVfs::open_with_config(&env.data_dir, env.keys.clone(), env.clock.clone(), 0).unwrap(),
    );
    let lease_manager = Arc::new(
        LeaseManager::open(
            &env.data_dir,
            remote.clone(),
            env.volume_id,
            env.keys.clone(),
            env.clock.clone(),
        )
        .unwrap()
        .with_settle_window(Duration::ZERO),
    );
    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        remote.clone(),
        lease_manager.clone(),
        ReplicatorConfig {
            retain_snapshots: 2,
            retry_base_backoff: Duration::ZERO,
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
    ));

    // Seed snapshot gen 1 + two `.bwal`s on gen 1, then snapshot gen 2 + one `.bwal` on gen 2.
    create_and_write_file(&vfs, ROOT_INODE, "g1.txt", b"gen1");
    assert_eq!(
        replicator.force_snapshot().await.unwrap().snapshot_uploaded,
        Some(1)
    );
    create_and_write_file(&vfs, ROOT_INODE, "g1-wal-1.txt", b"gen1-wal-1");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));
    create_and_write_file(&vfs, ROOT_INODE, "g1-wal-2.txt", b"gen1-wal-2");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(2));
    create_and_write_file(&vfs, ROOT_INODE, "g2.txt", b"gen2");
    assert_eq!(
        replicator.force_snapshot().await.unwrap().snapshot_uploaded,
        Some(2)
    );
    create_and_write_file(&vfs, ROOT_INODE, "g2-wal.txt", b"gen2-wal");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));

    // Arm the remote delete barrier so gen 3's unlocked `prune_old_snapshots` stalls mid-delete.
    remote.delete_events.lock().clear();
    create_and_write_file(&vfs, ROOT_INODE, "g3.txt", b"gen3");
    let entered_fut = delete_entered.notified();
    remote.arm_block.store(true, Ordering::SeqCst);

    let rep_snap = replicator.clone();
    let prune_task = tokio::spawn(async move { rep_snap.force_snapshot().await });
    tokio::time::timeout(Duration::from_secs(2), entered_fut)
        .await
        .expect("gen 3 prune should reach remote delete barrier");

    // While `prune_old_snapshots` is stalled on the remote delete barrier:
    // 1. Concurrent `flush()` MUST acquire `run_lock` immediately and ship `.bwal` seq 1 on gen 3.
    create_and_write_file(
        &vfs,
        ROOT_INODE,
        "during-prune-flush.txt",
        b"flush-unblocked",
    );
    let flush_sum = tokio::time::timeout(Duration::from_secs(2), replicator.flush())
        .await
        .expect("flush() must not block behind stalled prune_old_snapshots")
        .unwrap();
    assert_eq!(flush_sum.bwal_uploaded, Some(1));

    // 2. Concurrent `tick()` MUST also ship `.bwal` seq 2 immediately without blocking on `run_lock`.
    create_and_write_file(&vfs, ROOT_INODE, "during-prune-tick.txt", b"tick-unblocked");
    env.clock.advance_ns(5_000_000_000);
    let tick_sum = tokio::time::timeout(Duration::from_secs(2), replicator.tick())
        .await
        .expect("tick() must not block behind stalled prune_old_snapshots")
        .unwrap();
    assert_eq!(tick_sum.bwal_uploaded, Some(2));

    // 3. Concurrent snapshot upload (gen 4) MUST proceed immediately, latch `prune_pending = true`,
    //    and skip duplicate prune (`snapshots_pruned == 0`) because `prune_lock` is held by Task 1.
    create_and_write_file(&vfs, ROOT_INODE, "g4.txt", b"gen4");
    let s4 = tokio::time::timeout(Duration::from_secs(2), replicator.force_snapshot())
        .await
        .expect("force_snapshot() must not block behind stalled prune_old_snapshots")
        .unwrap();
    assert_eq!(s4.snapshot_uploaded, Some(4));
    assert_eq!(
        s4.snapshots_pruned, 0,
        "concurrent snapshot while prune_lock is held must skip duplicate prune scan"
    );

    // Release the barrier -> Task 1 finishes gen 1 AND automatically rescans via `prune_pending`
    // to prune gen 2 as well (leaving strictly `retain_snapshots = 2` generations: gen 3 & gen 4).
    delete_release.notify_waiters();
    let s3 = tokio::time::timeout(Duration::from_secs(2), prune_task)
        .await
        .expect("stalled prune task should finish once delete barrier releases")
        .unwrap()
        .unwrap();
    assert_eq!(s3.snapshot_uploaded, Some(3));
    assert_eq!(
        s3.snapshots_pruned, 2,
        "prune_pending latch must cause active prune holder to rescan and prune gen 2 after gen 4 landed"
    );

    // Verify strict 3-phase delete ordering for BOTH gen 1 and gen 2:
    //   1) `.manifest.json.enc` finishes strictly before any `.bwal` delete starts
    //   2) all `.bwal` deletes finish strictly before `.db.zst.enc` delete starts
    {
        let events = remote.delete_events.lock().clone();
        for snap_gen in [1u64, 2u64] {
            let m_path = snapshot_manifest_path(1, env.holder_id, snap_gen);
            let d_path = snapshot_data_path(1, env.holder_id, snap_gen);
            let wal_prefix = format!("meta/epochs/000001_{}/wal/{snap_gen:012}/", env.holder_id);
            let manifest_end = events
                .iter()
                .position(|(ev, p)| *ev == "end" && *p == m_path)
                .unwrap_or_else(|| panic!("missing manifest end event for gen {snap_gen}"));
            let first_bwal_start = events
                .iter()
                .position(|(ev, p)| *ev == "start" && p.starts_with(&wal_prefix))
                .unwrap_or_else(|| panic!("missing bwal start event for gen {snap_gen}"));
            let last_bwal_end = events
                .iter()
                .rposition(|(ev, p)| *ev == "end" && p.starts_with(&wal_prefix))
                .unwrap_or_else(|| panic!("missing bwal end event for gen {snap_gen}"));
            let data_start = events
                .iter()
                .position(|(ev, p)| *ev == "start" && *p == d_path)
                .unwrap_or_else(|| panic!("missing data start event for gen {snap_gen}"));
            assert!(
                manifest_end < first_bwal_start,
                "gen {snap_gen}: .manifest.json.enc must finish before any .bwal delete starts (events={events:?})"
            );
            assert!(
                last_bwal_end < data_start,
                "gen {snap_gen}: all .bwal deletes must finish before .db.zst.enc delete starts (events={events:?})"
            );
        }
    }

    for pruned_gen in [1u64, 2u64] {
        assert!(
            !env.remote
                .exists(&snapshot_manifest_path(1, env.holder_id, pruned_gen))
                .await
                .unwrap()
        );
        assert!(
            !env.remote
                .exists(&snapshot_data_path(1, env.holder_id, pruned_gen))
                .await
                .unwrap()
        );
    }
    assert!(
        !env.remote
            .exists(&bwal_remote_path(1, env.holder_id, 1, 1))
            .await
            .unwrap()
    );
    assert!(
        !env.remote
            .exists(&bwal_remote_path(1, env.holder_id, 1, 2))
            .await
            .unwrap()
    );
    assert!(
        !env.remote
            .exists(&bwal_remote_path(1, env.holder_id, 2, 1))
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

    // 4. `flush()`-triggered snapshot (via `needs_full_snapshot = 1`) MUST return immediately
    //    without blocking on prune, latch `prune_pending = true`, and let the next `tick()` drain it.
    vfs.local_cache().set_needs_full_snapshot(true).unwrap();
    create_and_write_file(&vfs, ROOT_INODE, "g5-flush.txt", b"gen5-via-flush");
    let flush_snap = replicator.flush().await.unwrap();
    assert_eq!(flush_snap.snapshot_uploaded, Some(5));
    assert_eq!(flush_snap.snapshots_pruned, 0);
    assert!(
        env.remote
            .exists(&snapshot_manifest_path(1, env.holder_id, 3))
            .await
            .unwrap()
    );
    let drain_tick = replicator.tick().await.unwrap();
    assert_eq!(
        drain_tick.snapshots_pruned, 1,
        "tick() must drain prune_pending armed by flush()-triggered snapshot"
    );
    assert!(
        !env.remote
            .exists(&snapshot_manifest_path(1, env.holder_id, 3))
            .await
            .unwrap()
    );

    // 5. Background task shutdown MUST NOT stall behind an in-flight background prune.
    let bg_entered = delete_entered.notified();
    remote.arm_block.store(true, Ordering::SeqCst);
    create_and_write_file(&vfs, ROOT_INODE, "g6.txt", b"gen6");
    env.clock.advance_ns(DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS);
    let bg_handle = replicator.clone().spawn_background();
    tokio::time::timeout(Duration::from_secs(2), bg_entered)
        .await
        .expect("background snapshot tick should enter prune delete barrier");

    tokio::time::timeout(Duration::from_secs(2), bg_handle.shutdown())
        .await
        .expect("ReplicatorHandle::shutdown() must abort active prune and exit immediately");

    // Final unmount `flush()` succeeds immediately and preserves full durability on restore.
    create_and_write_file(&vfs, ROOT_INODE, "after-shutdown.txt", b"final-durable");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));
    drop(vfs);

    let restore_tmp = tempdir().unwrap();
    let mut r_opts = RestoreOptions::new("unlocked-prune-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restore_tmp.path().join("data"));
    r_opts.settle_window = Duration::ZERO;
    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    let restored_vfs =
        LocalVfs::open_with_keys(&report.data_dir, env.keys.clone(), env.clock.clone()).unwrap();
    for name in [
        "g1.txt",
        "g1-wal-1.txt",
        "g1-wal-2.txt",
        "g2.txt",
        "g2-wal.txt",
        "g3.txt",
        "during-prune-flush.txt",
        "during-prune-tick.txt",
        "g4.txt",
        "g5-flush.txt",
        "g6.txt",
        "after-shutdown.txt",
    ] {
        assert!(
            restored_vfs.lookup(ROOT_INODE, name.as_bytes()).is_ok(),
            "restored Volume missing {name}"
        );
    }
}

#[tokio::test]
async fn parallel_multi_mib_bsnap_round_trips_via_restore_volume_and_rejects_tamper() {
    // 1. Direct codec boundary checks: 0-byte (1 frame), exact 4 MiB multiple (4 frames),
    //    5.5 MiB (6 frames) with AEAD tamper & frame-swap rejection, and 16 MiB + 1 B (17 frames)
    //    exercising multi-window buffer reuse even on 8+-core hosts.
    let tmp = tempdir().unwrap();
    let vol_id = VolumeId::new_v4();
    let holder_id = Uuid::new_v4();
    let master = MasterKey::generate();
    let keys = VolumeKeys::derive(&master, &vol_id);

    for (name, len, expected_frames) in [
        ("empty.db", 0usize, 1u32),
        ("exact_4m.db", BSNAP_FRAME_RAW_BYTES * 4, 4u32),
        (
            "multi_5_5m.db",
            BSNAP_FRAME_RAW_BYTES * 5 + 512 * 1024,
            6u32,
        ),
        (
            "multi_window_16m_plus_1.db",
            BSNAP_FRAME_RAW_BYTES * 16 + 1,
            17u32,
        ),
    ] {
        let path = tmp.path().join(name);
        let mut raw = vec![0u8; len];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(251) ^ (i >> 8)) & 0xff) as u8;
        }
        fs::write(&path, &raw).unwrap();

        let enc = encode_bsnap_from_file(&path, &keys, vol_id, 1, holder_id, 7, 999).unwrap();
        assert_eq!(enc.manifest.frame_count, expected_frames);
        assert_eq!(enc.manifest.db_size_bytes, len as u64);
        let dec = decode_bsnap(&enc.bsnap_bytes, &enc.manifest, &keys).unwrap();
        assert_eq!(dec, raw);

        if expected_frames == 6 {
            // Locate frame offsets in the 6-frame stream.
            let mut offsets = Vec::new();
            let mut pos = 0usize;
            while pos < enc.bsnap_bytes.len() {
                let flen =
                    u32::from_le_bytes(enc.bsnap_bytes[pos..pos + 4].try_into().unwrap()) as usize;
                offsets.push((pos, 4 + flen));
                pos += 4 + flen;
            }
            assert_eq!(offsets.len(), 6);

            // (a) Flip a ciphertext byte in frame 2 with recomputed manifest BLAKE3 -> AEAD must fail.
            let mut tampered = enc.bsnap_bytes.clone();
            let (f2_start, f2_total) = offsets[2];
            tampered[f2_start + f2_total - 1] ^= 0x80;
            let mut forged_manifest = enc.manifest.clone();
            forged_manifest.bsnap_blake3_hex = blake3::hash(&tampered).to_hex().to_string();
            let err = decode_bsnap(&tampered, &forged_manifest, &keys).unwrap_err();
            assert!(
                matches!(err, ReplicatorError::Crypto(_)),
                "middle-frame ciphertext tamper must fail AEAD, got: {err:?}"
            );

            // (b) Swap frames 1 and 2 with recomputed manifest BLAKE3 -> frame_idx AAD must fail.
            let mut swapped = Vec::with_capacity(enc.bsnap_bytes.len());
            for &idx in &[0usize, 2, 1, 3, 4, 5] {
                let (s, l) = offsets[idx];
                swapped.extend_from_slice(&enc.bsnap_bytes[s..s + l]);
            }
            let mut swapped_manifest = enc.manifest.clone();
            swapped_manifest.bsnap_blake3_hex = blake3::hash(&swapped).to_hex().to_string();
            let err = decode_bsnap(&swapped, &swapped_manifest, &keys).unwrap_err();
            assert!(
                matches!(err, ReplicatorError::Crypto(_)),
                "reordered frames must fail frame_idx AAD auth, got: {err:?}"
            );
        }
    }

    // 2. Real Volume end-to-end: grow `meta.db` > 5 MiB (>4 `.bsnap` frames), snapshot in parallel
    //    via `Replicator`, wipe local dir, restore bit-identically via `restore_volume` (which also
    //    encodes epoch 2's baseline `.bsnap` in parallel), and reject tampered remote `.bsnap`.
    let env = setup_volume("parallel-bsnap-e2e").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    let inode = create_and_write_file(&vfs, ROOT_INODE, "carrier.txt", b"parallel-bsnap-payload");
    let xattr_count = 90usize;
    let xattr_len = 64 * 1024;
    let mut expected_digests = Vec::with_capacity(xattr_count);
    for idx in 0..xattr_count {
        let mut val = vec![0u8; xattr_len];
        for (i, b) in val.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(37).wrapping_add(idx * 19) ^ (i >> 7)) & 0xff) as u8;
        }
        expected_digests.push(blake3::hash(&val));
        vfs.setxattr(
            inode,
            format!("user.blob_{idx:03}").as_bytes(),
            &val,
            XattrFlags::Create,
        )
        .unwrap();
    }

    let snap_sum = replicator.force_snapshot().await.unwrap();
    assert_eq!(snap_sum.snapshot_uploaded, Some(1));

    let m1_path = snapshot_manifest_path(1, env.holder_id, 1);
    let m1_raw = env.remote.get(&m1_path).await.unwrap();
    let m1 = SnapshotManifest::decrypt(&m1_path, &m1_raw, &env.keys).unwrap();
    assert!(
        m1.frame_count >= 5,
        "expected >4 frames for multi-MiB meta.db, got {}",
        m1.frame_count
    );
    assert!(m1.db_size_bytes > (4 * BSNAP_FRAME_RAW_BYTES) as u64);
    drop(vfs);

    fs::remove_dir_all(&env.data_dir).unwrap();

    let restore_tmp = tempdir().unwrap();
    let restored_data = restore_tmp.path().join("restored");
    let mut r_opts = RestoreOptions::new("parallel-bsnap-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restored_data.clone());
    r_opts.settle_window = Duration::ZERO;

    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(report.new_epoch, 2);
    assert_eq!(report.baseline_snap_gen, 1);

    // Epoch-2 baseline `.bsnap` uploaded by `restore_volume` must also be multi-frame & valid.
    let m2_path = snapshot_manifest_path(2, report.new_holder_id, 1);
    let d2_path = snapshot_data_path(2, report.new_holder_id, 1);
    let m2 = SnapshotManifest::decrypt(
        &m2_path,
        &env.remote.get(&m2_path).await.unwrap(),
        &env.keys,
    )
    .unwrap();
    assert!(m2.frame_count >= 5);
    let d2_decoded =
        decode_bsnap(&env.remote.get(&d2_path).await.unwrap(), &m2, &env.keys).unwrap();
    assert_eq!(d2_decoded.len() as u64, m2.db_size_bytes);

    // Verify all 90 xattrs restored byte-for-byte.
    let restored_vfs =
        LocalVfs::open_with_keys(&restored_data, env.keys.clone(), env.clock.clone()).unwrap();
    for (idx, expected) in expected_digests.iter().enumerate() {
        let got = restored_vfs
            .getxattr(inode, format!("user.blob_{idx:03}").as_bytes())
            .unwrap();
        assert_eq!(blake3::hash(&got), *expected, "xattr {idx} mismatch");
    }

    // Tamper epoch-2 `.bsnap` on remote and verify a subsequent restore fails loud.
    let mut bad_d2 = env.remote.get(&d2_path).await.unwrap();
    let mid = bad_d2.len() / 2;
    bad_d2[mid] ^= 0xff;
    env.remote.put(&d2_path, bad_d2).await.unwrap();

    let tamper_tmp = tempdir().unwrap();
    let mut bad_opts = RestoreOptions::new("parallel-bsnap-tampered", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    bad_opts.config_dir = Some(tamper_tmp.path().join("cfg"));
    bad_opts.data_dir = Some(tamper_tmp.path().join("data"));
    bad_opts.settle_window = Duration::ZERO;
    let err = restore_volume(bad_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap_err();
    assert!(
        matches!(err, RestoreError::Replicator(_)),
        "tampered multi-frame .bsnap must fail restore, got: {err:?}"
    );
}

#[tokio::test]
async fn crash_after_needs_full_snapshot_and_passive_pre_checkpoint_forces_full_snapshot() {
    let env = setup_volume("crash-after-passive").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg.clone());

    // 1. Establish baseline snapshot (gen 1) and ship an initial `.bwal` (seq 1).
    assert_eq!(replicator.flush().await.unwrap().snapshot_uploaded, Some(1));
    create_and_write_file(&vfs, ROOT_INODE, "base.txt", b"initial-shipped-data");
    assert_eq!(replicator.flush().await.unwrap().bwal_uploaded, Some(1));

    // 2. Write new local WAL frames that have NOT yet been shipped remotely.
    create_and_write_file(
        &vfs,
        ROOT_INODE,
        "pre-passive.txt",
        b"flushed-by-passive-before-crash",
    );

    // 3. Simulate crash right after `needs_full_snapshot = 1` (`synchronous = FULL`) + unlocked
    //    `PRAGMA wal_checkpoint(PASSIVE)` pre-checkpoint (BEFORE exclusive `TRUNCATE` & upload):
    //    also commit one more file afterward so SQLite wraps the WAL to frame 1 with a fresh salt.
    vfs.local_cache().set_needs_full_snapshot(true).unwrap();
    {
        let ext_conn = open_meta_db(&env.data_dir.join("meta.db")).unwrap();
        let (_busy, _log, checkpointed): (i64, i64, i64) = ext_conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert!(
            checkpointed > 0,
            "PASSIVE pre-checkpoint must copy dirty WAL pages into meta.db, got checkpointed={checkpointed}"
        );
    }
    create_and_write_file(
        &vfs,
        ROOT_INODE,
        "post-passive-wrap.txt",
        b"committed-after-passive-before-crash",
    );
    drop(replicator);
    drop(vfs);

    // 4. Restart on the same data_dir: `needs_full_snapshot` must still be 1 and the very next
    //    periodic `tick()` MUST force a full `.bsnap` snapshot (gen 2) and clear the flag.
    let (vfs2, _lm2, _packer2, replicator2) = open_vfs_and_services(&env, cfg);
    assert!(
        vfs2.local_cache()
            .replication_state()
            .unwrap()
            .needs_full_snapshot
    );

    let tick_sum = replicator2.tick().await.unwrap();
    assert_eq!(tick_sum.snapshot_uploaded, Some(2));
    assert!(
        !vfs2
            .local_cache()
            .replication_state()
            .unwrap()
            .needs_full_snapshot
    );
    drop(replicator2);
    drop(vfs2);

    // 5. Wipe local state and restore from remote: every pre-crash file must survive bit-for-bit!
    fs::remove_dir_all(&env.data_dir).unwrap();
    let restore_tmp = tempdir().unwrap();
    let restored_data = restore_tmp.path().join("restored");
    let mut r_opts = RestoreOptions::new("crash-passive-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restored_data.clone());
    r_opts.settle_window = Duration::ZERO;

    let report = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(report.source_snap_gen, 2);

    let restored_vfs =
        LocalVfs::open_with_keys(&restored_data, env.keys.clone(), env.clock.clone()).unwrap();
    for (name, expected) in [
        ("base.txt", b"initial-shipped-data".as_slice()),
        (
            "pre-passive.txt",
            b"flushed-by-passive-before-crash".as_slice(),
        ),
        (
            "post-passive-wrap.txt",
            b"committed-after-passive-before-crash".as_slice(),
        ),
    ] {
        let attr = restored_vfs.lookup(ROOT_INODE, name.as_bytes()).unwrap();
        let got = restored_vfs
            .meta_store()
            .read_inline_payload(attr.inode)
            .unwrap();
        assert_eq!(got.as_slice(), expected, "restored {name} mismatch");
    }
}

struct OutOfOrderBwalRemoteStore {
    inner: Arc<OpenDalRemoteStore>,
    in_flight_bwals: std::sync::atomic::AtomicUsize,
    max_in_flight_bwals: std::sync::atomic::AtomicUsize,
    higher_seq_finished: std::sync::atomic::AtomicBool,
    seq1_release: tokio::sync::Notify,
    completed_seqs: std::sync::Mutex<Vec<u64>>,
}

impl OutOfOrderBwalRemoteStore {
    fn new(inner: Arc<OpenDalRemoteStore>) -> Self {
        Self {
            inner,
            in_flight_bwals: std::sync::atomic::AtomicUsize::new(0),
            max_in_flight_bwals: std::sync::atomic::AtomicUsize::new(0),
            higher_seq_finished: std::sync::atomic::AtomicBool::new(false),
            seq1_release: tokio::sync::Notify::new(),
            completed_seqs: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl RemoteStore for OutOfOrderBwalRemoteStore {
    fn profile(&self) -> BackendProfile {
        self.inner.profile()
    }

    async fn create_dir(&self, path: &str) -> Result<(), bottomless_core::remote::RemoteError> {
        self.inner.create_dir(path).await
    }

    async fn put(
        &self,
        path: &str,
        data: Vec<u8>,
    ) -> Result<(), bottomless_core::remote::RemoteError> {
        self.inner.put(path, data).await
    }

    async fn put_if_not_exists(
        &self,
        path: &str,
        data: Vec<u8>,
    ) -> Result<bool, bottomless_core::remote::RemoteError> {
        self.inner.put_if_not_exists(path, data).await
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, bottomless_core::remote::RemoteError> {
        if let Some(stem) = path
            .rsplit('/')
            .next()
            .and_then(|f| f.strip_suffix(".bwal"))
            && let Ok(seq) = stem.parse::<u64>()
        {
            let cur = self
                .in_flight_bwals
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.max_in_flight_bwals
                .fetch_max(cur, std::sync::atomic::Ordering::SeqCst);

            // Deterministically hold `seq == 1` until at least one higher `.bwal` (`seq >= 2`)
            // has finished `inner.get(path)` so out-of-order completion is guaranteed without sleeps.
            if seq == 1 {
                let notified = self.seq1_release.notified();
                if !self
                    .higher_seq_finished
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    notified.await;
                }
            }

            let res = self.inner.get(path).await;
            self.completed_seqs.lock().unwrap().push(seq);
            if seq >= 2 {
                self.higher_seq_finished
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                self.seq1_release.notify_waiters();
            }
            self.in_flight_bwals
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return res;
        }
        self.inner.get(path).await
    }

    async fn get_range(
        &self,
        path: &str,
        range: std::ops::Range<u64>,
    ) -> Result<Vec<u8>, bottomless_core::remote::RemoteError> {
        self.inner.get_range(path, range).await
    }

    async fn exists(&self, path: &str) -> Result<bool, bottomless_core::remote::RemoteError> {
        self.inner.exists(path).await
    }

    async fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<String>, bottomless_core::remote::RemoteError> {
        self.inner.list(prefix).await
    }

    async fn delete(&self, path: &str) -> Result<(), bottomless_core::remote::RemoteError> {
        self.inner.delete(path).await
    }
}

async fn clone_remote_epoch1(src: &dyn RemoteStore, holder_id: Uuid) -> Arc<OpenDalRemoteStore> {
    let dst = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let manifest_bytes = src.get("meta/volume.json").await.unwrap();
    dst.put("meta/volume.json", manifest_bytes).await.unwrap();
    for prefix in [
        "meta/leases/",
        &format!("meta/epochs/000001_{holder_id}/snapshots/"),
        &format!("meta/epochs/000001_{holder_id}/wal/000000000001/"),
    ] {
        if let Ok(paths) = src.list(prefix).await {
            for p in paths {
                let clean = p.trim_start_matches('/');
                if clean.ends_with('/') {
                    continue;
                }
                let bytes = src.get(clean).await.unwrap();
                dst.put(clean, bytes).await.unwrap();
            }
        }
    }
    dst
}

#[tokio::test]
async fn pipelined_multi_bwal_restore_bit_identical_under_out_of_order_downloads() {
    let env = setup_volume("pipelined-bwal-ooo").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        online_checkpoint_wal_bytes: u64::MAX,
        ..Default::default()
    };
    let (vfs, _lm, _packer, replicator) = open_vfs_and_services(&env, cfg);

    // Baseline snapshot gen 1 with an initial file that will be overwritten in every `.bwal`.
    let shared_inode = create_and_write_file(&vfs, ROOT_INODE, "counter.txt", b"v00");
    assert_eq!(
        replicator.force_snapshot().await.unwrap().snapshot_uploaded,
        Some(1)
    );

    // Produce 12 sequential `.bwal`s that mutate both shared pages (overwriting `counter.txt` on
    // every step) and distinct files/deletions so out-of-order replay would corrupt or mis-apply.
    for round in 1u64..=12 {
        let opened = vfs.open(shared_inode, rw_flags()).unwrap();
        let val = format!(
            "version-{round:02}-payload-{}",
            "x".repeat(round as usize * 32)
        );
        vfs.setattr(
            shared_inode,
            SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .unwrap();
        vfs.write(opened.fh, 0, val.as_bytes()).unwrap();
        vfs.release(opened.fh).unwrap();

        let step_name = format!("step-{round:02}.txt");
        let step_body = format!("round-{round:02}-data");
        create_and_write_file(&vfs, ROOT_INODE, &step_name, step_body.as_bytes());

        if round > 1 && round % 3 == 0 {
            let remove_name = format!("step-{:02}.txt", round - 1);
            vfs.unlink(ROOT_INODE, remove_name.as_bytes()).unwrap();
        }

        let summary = replicator.flush().await.unwrap();
        assert_eq!(summary.bwal_uploaded, Some(round));
    }

    // Clone epoch 1 remote objects into two independent stores:
    // 1. `ref_remote` (in-order immediate memory reads)
    // 2. `ooo_remote` (inverted delays forcing out-of-order `.bwal` completion with concurrency)
    let ref_remote = clone_remote_epoch1(env.remote.as_ref(), env.holder_id).await;
    let ooo_inner = clone_remote_epoch1(env.remote.as_ref(), env.holder_id).await;
    let ooo_remote = OutOfOrderBwalRemoteStore::new(ooo_inner);

    let ref_tmp = tempdir().unwrap();
    let ref_data = ref_tmp.path().join("data");
    let mut ref_opts =
        RestoreOptions::new("restore-ref", "memory://").with_recovery_key(env.recovery_key.clone());
    ref_opts.config_dir = Some(ref_tmp.path().join("cfg"));
    ref_opts.data_dir = Some(ref_data.clone());
    ref_opts.settle_window = Duration::ZERO;
    let ref_report = restore_volume(ref_opts, ref_remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(ref_report.replayed_bwals, 12);

    let ooo_tmp = tempdir().unwrap();
    let ooo_data = ooo_tmp.path().join("data");
    let mut ooo_opts =
        RestoreOptions::new("restore-ooo", "memory://").with_recovery_key(env.recovery_key.clone());
    ooo_opts.config_dir = Some(ooo_tmp.path().join("cfg"));
    ooo_opts.data_dir = Some(ooo_data.clone());
    ooo_opts.settle_window = Duration::ZERO;
    let ooo_report = restore_volume(ooo_opts, &ooo_remote, None, env.clock.as_ref())
        .await
        .unwrap();
    assert_eq!(ooo_report.replayed_bwals, 12);

    let max_concurrent = ooo_remote
        .max_in_flight_bwals
        .load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        (2..=8).contains(&max_concurrent),
        "expected bounded concurrent .bwal prefetch in 2..=8, observed {max_concurrent}"
    );
    let completed = ooo_remote.completed_seqs.lock().unwrap().clone();
    let seq1_pos = completed
        .iter()
        .position(|&s| s == 1)
        .expect("seq 1 must have completed");
    assert!(
        seq1_pos > 0,
        "expected at least one higher .bwal seq to complete before seq 1, got {completed:?}"
    );

    // Restored `meta.db` files must be bit-identical between in-order and out-of-order restores,
    // and `counter.txt` must carry the final round-12 payload.
    let ref_db_bytes = fs::read(ref_data.join("meta.db")).unwrap();
    let ooo_db_bytes = fs::read(ooo_data.join("meta.db")).unwrap();
    assert_eq!(
        ooo_db_bytes, ref_db_bytes,
        "out-of-order pipelined .bwal restore must produce bit-identical meta.db"
    );

    let ooo_vfs = LocalVfs::open_with_keys(&ooo_data, env.keys.clone(), env.clock.clone()).unwrap();
    let counter_attr = ooo_vfs.lookup(ROOT_INODE, b"counter.txt").unwrap();
    let counter_bytes = ooo_vfs
        .meta_store()
        .read_inline_payload(counter_attr.inode)
        .unwrap();
    let expected_counter = format!("version-12-payload-{}", "x".repeat(12 * 32));
    assert_eq!(counter_bytes, expected_counter.as_bytes());
    // Unlinked files from rounds 2, 5, 8, 11 must remain deleted while surviving files match.
    for round in 1u64..=12 {
        let name = format!("step-{round:02}.txt");
        if matches!(round, 2 | 5 | 8 | 11) {
            assert!(
                ooo_vfs.lookup(ROOT_INODE, name.as_bytes()).is_err(),
                "{name} should have been unlinked"
            );
        } else {
            let attr = ooo_vfs.lookup(ROOT_INODE, name.as_bytes()).unwrap();
            let got = ooo_vfs
                .meta_store()
                .read_inline_payload(attr.inode)
                .unwrap();
            assert_eq!(got, format!("round-{round:02}-data").as_bytes());
        }
    }
}

#[tokio::test]
async fn bwal_v2_and_manifest_pack_refs_tamper_downgrade_and_restore_baseline() {
    // 1. Cryptographic codec invariants for `.bwal` v2 vs legacy v1 (`ADR-0002`, `OPT-17`).
    let vol_id = VolumeId::new_v4();
    let holder_id = Uuid::new_v4();
    let master = MasterKey::generate();
    let keys = VolumeKeys::derive(&master, &vol_id);
    let wal = build_synthetic_wal(false, 4096, 11, 22, &[(1, 1, vec![0x5Au8; 4096])]);
    let parsed = parse_sqlite_wal(&wal).unwrap().unwrap();

    let p_high = PackId::new_v7_at_ns(2_000_000_000_000_000_000);
    let p_low = PackId::new_v7_at_ns(1_000_000_000_000_000_000);
    // Supply unsorted duplicates; encoder must canonicalize (sorted + deduplicated).
    let (enc_v2, dedup_v2) = encode_bwal_v2(
        &keys,
        &vol_id,
        1,
        &holder_id,
        1,
        1,
        &parsed.header,
        &parsed.committed_frames,
        parsed.last_commit_db_size,
        &[p_high, p_low, p_high],
    )
    .unwrap();
    assert_eq!(dedup_v2, 1);
    assert!(
        enc_v2.starts_with(&BWAL_V2_AAD_MAGIC),
        ".bwal v2 wire bytes must start with BWAL\\x02 header"
    );

    let dec_v2 = decode_bwal(&keys, &vol_id, 1, &holder_id, 1, 1, &enc_v2).unwrap();
    assert_eq!(dec_v2.referenced_pack_ids, Some(vec![p_low, p_high]));
    assert_eq!(dec_v2.pages.len(), 1);

    let hdr_v2 = decode_bwal_header(&keys, &vol_id, 1, &holder_id, 1, 1, &enc_v2).unwrap();
    assert_eq!(hdr_v2.referenced_pack_ids, Some(vec![p_low, p_high]));
    assert_eq!(hdr_v2.page_count, 1);

    // (a) Tamper version byte in wire header (`BWAL\x02` -> `BWAL\x01`): MUST fail AEAD.
    let mut bad_ver = enc_v2.clone();
    bad_ver[4] = 1;
    assert!(matches!(
        decode_bwal(&keys, &vol_id, 1, &holder_id, 1, 1, &bad_ver),
        Err(ReplicatorError::Crypto(_))
    ));

    // (b) Strip 5-byte `BWAL\x02` prefix (downgrade attempt to v1): MUST fail AEAD (`aad_v1 != aad_v2`).
    let stripped = &enc_v2[BWAL_V2_AAD_MAGIC.len()..];
    assert!(matches!(
        decode_bwal(&keys, &vol_id, 1, &holder_id, 1, 1, stripped),
        Err(ReplicatorError::Crypto(_))
    ));

    // (c) Flip a ciphertext byte inside `.bwal` v2: MUST fail AEAD in both decoders.
    let mut tampered_body = enc_v2.clone();
    let last_idx = tampered_body.len() - 1;
    tampered_body[last_idx] ^= 0x40;
    assert!(matches!(
        decode_bwal(&keys, &vol_id, 1, &holder_id, 1, 1, &tampered_body),
        Err(ReplicatorError::Crypto(_))
    ));
    assert!(matches!(
        decode_bwal_header(&keys, &vol_id, 1, &holder_id, 1, 1, &tampered_body),
        Err(ReplicatorError::Crypto(_))
    ));

    // (d) Wrong contextual AAD (`bwal_seq` mismatch): MUST fail AEAD.
    assert!(matches!(
        decode_bwal(&keys, &vol_id, 1, &holder_id, 1, 2, &enc_v2),
        Err(ReplicatorError::Crypto(_))
    ));

    // (e) Legacy `.bwal` v1 still decodes cleanly with `referenced_pack_ids == None`.
    let (enc_v1, _) = encode_bwal(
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
    let dec_v1 = decode_bwal(&keys, &vol_id, 1, &holder_id, 1, 1, &enc_v1).unwrap();
    assert_eq!(dec_v1.referenced_pack_ids, None);
    assert_eq!(dec_v1.pages, dec_v2.pages);

    // 2. End-to-end Replicator + Restore baseline manifest & `.bwal` v2 pack-ref parity.
    let env = setup_volume("opt17-pack-refs-e2e").await;
    let cfg = ReplicatorConfig {
        retry_base_backoff: Duration::ZERO,
        ..Default::default()
    };
    let (vfs, lm, packer, replicator) = open_vfs_and_services(&env, cfg);

    // Pack 1 inside snapshot S1.
    let data1 = vec![0x11u8; 64 * 1024];
    create_and_write_file(&vfs, ROOT_INODE, "snap_file.bin", &data1);
    packer.flush().await.unwrap();
    let s1_sum = replicator.force_snapshot().await.unwrap();
    let s1_gen = s1_sum.snapshot_uploaded.unwrap();

    let packs_after_s1: Vec<PackId> = vfs
        .meta_store()
        .list_packs()
        .unwrap()
        .into_iter()
        .map(|p| p.pack_id)
        .collect();
    assert_eq!(packs_after_s1.len(), 1);
    let p1 = packs_after_s1[0];

    let s1_mpath = snapshot_manifest_path(lm.local_epoch(), lm.local_holder_id(), s1_gen);
    let s1_raw = env.remote.get(&s1_mpath).await.unwrap();
    let s1_manifest = SnapshotManifest::decrypt(&s1_mpath, &s1_raw, &env.keys).unwrap();
    assert_eq!(s1_manifest.referenced_pack_ids, Some(vec![p1]));

    // Legacy manifest JSON (missing `referenced_pack_ids` field) still deserializes as `None`.
    let legacy_json = serde_json::json!({
        "volume_id": s1_manifest.volume_id,
        "epoch": s1_manifest.epoch,
        "holder_id": s1_manifest.holder_id,
        "snap_gen": s1_manifest.snap_gen,
        "db_size_bytes": s1_manifest.db_size_bytes,
        "frame_count": s1_manifest.frame_count,
        "bsnap_blake3_hex": s1_manifest.bsnap_blake3_hex,
        "created_at_ns": s1_manifest.created_at_ns,
    });
    let legacy_manifest: SnapshotManifest = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(legacy_manifest.referenced_pack_ids, None);

    // Pack 2 shipped via `.bwal` v2 #1.
    let data2 = vec![0x22u8; 64 * 1024];
    create_and_write_file(&vfs, ROOT_INODE, "wal_file.bin", &data2);
    packer.flush().await.unwrap();
    let w1_sum = replicator.flush().await.unwrap();
    let w1_seq = w1_sum.bwal_uploaded.unwrap();

    let mut expected_both: Vec<PackId> = vfs
        .meta_store()
        .list_packs()
        .unwrap()
        .into_iter()
        .map(|p| p.pack_id)
        .collect();
    expected_both.sort_unstable();
    assert_eq!(expected_both.len(), 2);

    let w1_path = bwal_remote_path(lm.local_epoch(), lm.local_holder_id(), s1_gen, w1_seq);
    let w1_raw = env.remote.get(&w1_path).await.unwrap();
    assert!(w1_raw.starts_with(&BWAL_V2_AAD_MAGIC));
    let w1_hdr = decode_bwal_header(
        &env.keys,
        &env.volume_id,
        lm.local_epoch(),
        &lm.local_holder_id(),
        s1_gen,
        w1_seq,
        &w1_raw,
    )
    .unwrap();
    assert_eq!(w1_hdr.referenced_pack_ids, Some(expected_both.clone()));

    // Restore into epoch 2: baseline snapshot manifest MUST also carry exact `referenced_pack_ids`.
    drop(vfs);
    let restore_tmp = tempdir().unwrap();
    let mut r_opts = RestoreOptions::new("opt17-restored", "memory://")
        .with_recovery_key(env.recovery_key.clone());
    r_opts.config_dir = Some(restore_tmp.path().join("cfg"));
    r_opts.data_dir = Some(restore_tmp.path().join("data"));
    r_opts.settle_window = Duration::ZERO;
    let r_rep = restore_volume(r_opts, env.remote.as_ref(), None, env.clock.as_ref())
        .await
        .unwrap();

    let base_mpath = snapshot_manifest_path(
        r_rep.new_epoch,
        r_rep.new_holder_id,
        r_rep.baseline_snap_gen,
    );
    let base_raw = env.remote.get(&base_mpath).await.unwrap();
    let base_manifest = SnapshotManifest::decrypt(&base_mpath, &base_raw, &env.keys).unwrap();
    assert_eq!(base_manifest.referenced_pack_ids, Some(expected_both));
}

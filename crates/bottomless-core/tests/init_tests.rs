use std::sync::Arc;

use bottomless_core::clock::ManualClock;
use bottomless_core::config::{AppConfig, KeyStoreConfig};
use bottomless_core::crypto::{MasterKey, VolumeKeys};
use bottomless_core::db::{open_local_db, open_meta_db, query_persist_wal};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{EnvKeyStore, InMemoryKeyStore, KeyStore};
use bottomless_core::manifest::{LeaseRecord, MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::remote::{FaultInjectingRemoteStore, OpenDalRemoteStore, RemoteStore};
use bottomless_core::vfs::CasePolicy;
use tempfile::tempdir;

#[tokio::test]
async fn init_volume_end_to_end_with_file_remote() {
    let tmp = tempdir().unwrap();
    let remote_root = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");

    let remote_uri = format!("file://{}", remote_root.display());
    let remote = OpenDalRemoteStore::from_uri(&remote_uri).unwrap();
    let keystore = InMemoryKeyStore::new();
    let clock = ManualClock::new(1_735_000_000_000_000_000);

    let result = init_volume(
        InitOptions {
            name: "work".to_string(),
            remote_uri: remote_uri.clone(),
            config_dir: Some(config_dir.clone()),
            data_dir: Some(data_dir.clone()),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: false,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        &remote,
        Some(&keystore),
        &clock,
    )
    .await
    .expect("init_volume must succeed");

    // 1. Recovery key round-trips and matches persisted key
    let recovered = MasterKey::from_recovery_key(&result.recovery_key).unwrap();
    let stored = keystore.load_master_key(&result.volume_id).unwrap();
    assert_eq!(recovered.as_bytes(), stored.as_bytes());
    let keys = VolumeKeys::derive(&recovered, &result.volume_id);

    // 2. Remote prefixes exist on disk
    for prefix in ["meta", "meta/leases", "meta/epochs", "packs"] {
        assert!(
            remote_root.join(prefix).is_dir(),
            "remote prefix {prefix} must be pre-created"
        );
    }

    // 3. meta/volume.json is MAC-authenticated
    let manifest_bytes = remote.get(MANIFEST_REMOTE_PATH).await.unwrap();
    let manifest: VolumeManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest.volume_id, result.volume_id);
    manifest.verify(&keys).unwrap();

    // 4. Encrypted epoch-1 lease exists and decrypts with exact path AAD
    let leases = remote.list("meta/leases/").await.unwrap();
    let lease_file = leases
        .iter()
        .find(|p| p.ends_with(".json.enc"))
        .expect("epoch-1 lease must exist");
    assert!(lease_file.contains("000001_"));
    let lease_bytes = remote.get(lease_file).await.unwrap();
    let lease = LeaseRecord::decrypt(lease_file, &lease_bytes, &keys).unwrap();
    assert_eq!(lease.epoch, 1);
    assert_eq!(lease.holder_id, result.holder_id);
    assert_eq!(lease.volume_id, result.volume_id);

    // 5. meta.db pragmas (DESIGN.md §3.3), SQLITE_FCNTL_PERSIST_WAL, root inode, and .metadata_never_index
    let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    let journal_mode: String = meta_conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal_mode.to_lowercase(), "wal");
    let autocheckpoint: i64 = meta_conn
        .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
        .unwrap();
    assert_eq!(autocheckpoint, 0);
    let foreign_keys: i64 = meta_conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(foreign_keys, 0);
    let cache_size: i64 = meta_conn
        .query_row("PRAGMA cache_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cache_size, -65536);
    let mmap_size: i64 = meta_conn
        .query_row("PRAGMA mmap_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mmap_size, 268_435_456);
    assert!(
        query_persist_wal(&meta_conn).unwrap(),
        "SQLITE_FCNTL_PERSIST_WAL must be enabled on meta.db"
    );

    let root_nlink: i64 = meta_conn
        .query_row("SELECT nlink FROM inodes WHERE inode = 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(root_nlink, 2);

    let (spot_inode, spot_flags): (i64, i64) = meta_conn
        .query_row(
            "SELECT d.child_inode, i.flags FROM dentries d JOIN inodes i ON d.child_inode = i.inode WHERE d.parent_inode = 1 AND d.name = '.metadata_never_index'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect(".metadata_never_index must be seeded by default");
    assert_eq!(spot_inode, 2);
    assert_eq!(
        spot_flags, 0,
        ".metadata_never_index must be normal/deletable (no immutable flag)"
    );

    // 6. local.db epoch-1 lease state (with needs_full_snapshot = 1)
    let local_conn = open_local_db(&data_dir.join("local.db")).unwrap();
    let sync_mode: i64 = local_conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sync_mode, 2, "local.db must use synchronous = FULL (2)");
    let (epoch, holder, fenced, needs_snap): (i64, String, i64, i64) = local_conn
        .query_row(
            "SELECT lease_epoch, lease_holder_id, lease_fenced, needs_full_snapshot FROM local_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(epoch, 1);
    assert_eq!(holder, result.holder_id.to_string());
    assert_eq!(fenced, 0);
    assert_eq!(needs_snap, 1);

    // 7. config.toml written with zero secrets
    let config_raw = std::fs::read_to_string(&result.config_path).unwrap();
    assert!(!config_raw.contains(&result.recovery_key));
    assert!(!config_raw.contains(&hex::encode(recovered.as_bytes())));
    let parsed = AppConfig::load(&result.config_path).unwrap();
    let entry = parsed
        .volumes
        .get("work")
        .expect("volume entry in config.toml");
    assert_eq!(entry.volume_id, result.volume_id);
    assert_eq!(entry.data_dir, data_dir);

    // 8. Re-initializing same remote fails cleanly
    let err = init_volume(
        InitOptions {
            name: "work2".to_string(),
            remote_uri,
            config_dir: Some(config_dir),
            data_dir: Some(tmp.path().join("data2")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: false,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        &remote,
        Some(&keystore),
        &clock,
    )
    .await;
    assert!(
        err.is_err(),
        "initializing an already-initialized remote must fail"
    );
}

#[tokio::test]
async fn init_volume_keystore_failure_leaves_remote_untouched() {
    let tmp = tempdir().unwrap();
    let remote = OpenDalRemoteStore::in_memory().unwrap();
    let failing_ks = EnvKeyStore::from_value(None); // ReadOnly -> store_master_key fails
    let clock = ManualClock::new(1_735_000_000_000_000_000);
    let data_dir = tmp.path().join("data");

    let err = init_volume(
        InitOptions {
            name: "failvol".to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(tmp.path().join("config")),
            data_dir: Some(data_dir.clone()),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: false,
            key_store_config: KeyStoreConfig::Keychain,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
        },
        &remote,
        Some(&failing_ks),
        &clock,
    )
    .await;

    assert!(err.is_err());
    assert!(
        !remote.exists(MANIFEST_REMOTE_PATH).await.unwrap(),
        "remote must not be touched if KeyStore persistence fails"
    );
    assert!(
        !data_dir.exists(),
        "local data_dir must not be created if KeyStore persistence fails"
    );
}

#[tokio::test]
async fn init_volume_rolls_back_remote_objects_on_lease_put_and_config_save_failure() {
    let tmp = tempdir().unwrap();
    let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
    let remote = FaultInjectingRemoteStore::new(inner);
    let keystore = InMemoryKeyStore::new();
    let clock = ManualClock::new(1_735_000_000_000_000_000);
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");

    let make_opts = || InitOptions {
        name: "rollback-vol".to_string(),
        remote_uri: "memory://".to_string(),
        config_dir: Some(config_dir.clone()),
        data_dir: Some(data_dir.clone()),
        case_policy: CasePolicy::Sensitive,
        allow_spotlight: false,
        key_store_config: KeyStoreConfig::Keychain,
        s3_endpoint: None,
        s3_region: None,
        gdrive_account: None,
        tls_policy: None,
    };

    // 1. Fail epoch-1 Lease put AFTER `meta/volume.json` has been written.
    remote.fail_after_next_puts(1);
    let err = init_volume(make_opts(), &remote, Some(&keystore), &clock)
        .await
        .expect_err("lease put failure must fail init_volume");
    assert!(matches!(err, bottomless_core::init::InitError::Remote(_)));
    assert!(
        !remote.exists(MANIFEST_REMOTE_PATH).await.unwrap(),
        "remote manifest must be rolled back when lease put fails"
    );
    assert!(
        !data_dir.exists(),
        "local data_dir must be rolled back when lease put fails"
    );

    // 2. Fail `app_config.save` after remote manifest + epoch-1 Lease have both landed
    //    by placing a directory at `<config_dir>/config.toml.tmp`.
    remote.clear_put_errors();
    let blocking_tmp = config_dir.join("config.toml.tmp");
    std::fs::create_dir_all(&blocking_tmp).unwrap();
    let err = init_volume(make_opts(), &remote, Some(&keystore), &clock)
        .await
        .expect_err("config save failure must fail init_volume");
    assert!(matches!(err, bottomless_core::init::InitError::Config(_)));
    assert!(
        !remote.exists(MANIFEST_REMOTE_PATH).await.unwrap(),
        "remote manifest must be rolled back when config.toml save fails"
    );
    let leases = remote.list("meta/leases/").await.unwrap_or_default();
    assert!(
        leases.iter().all(|p| !p.ends_with(".json.enc")),
        "remote epoch-1 lease must be rolled back when config.toml save fails: {leases:?}"
    );
    assert!(
        !data_dir.exists(),
        "local data_dir must be rolled back when config.toml save fails"
    );

    // 3. After clearing the blocker, retrying `init_volume` on the same remote succeeds cleanly
    //    (not wedged with `RemoteAlreadyInitialized`).
    std::fs::remove_dir(&blocking_tmp).unwrap();
    let ok = init_volume(make_opts(), &remote, Some(&keystore), &clock)
        .await
        .expect("retry after rollback must succeed");
    assert!(remote.exists(MANIFEST_REMOTE_PATH).await.unwrap());
    assert!(keystore.load_master_key(&ok.volume_id).is_ok());
}

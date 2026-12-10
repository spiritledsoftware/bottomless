use bottomless_core::clock::{Clock, ManualClock};
use bottomless_core::config::{AppConfig, KeyStoreConfig, PlatformPaths};
use bottomless_core::crypto::{MasterKey, VolumeKeys};
use bottomless_core::db::{open_local_db, open_meta_db, query_persist_wal};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{InMemoryKeyStore, KeyStore};
use bottomless_core::manifest::{LeaseRecord, VolumeManifest};
use bottomless_core::remote::{OpenDalRemoteStore, RemoteStore};
use bottomless_core::vfs::{CasePolicy, fold_filename, validate_filename};
use tempfile::tempdir;

#[test]
fn manual_clock_tracks_time() {
    let clock = ManualClock::new(1_000_000);
    assert_eq!(clock.now_ns(), 1_000_000);
    clock.advance_ns(500);
    assert_eq!(clock.now_ns(), 1_000_500);
}

#[test]
fn vfs_filename_validation_and_folding() {
    assert!(validate_filename("README.md").is_ok());
    assert!(validate_filename(".metadata_never_index").is_ok());
    assert!(validate_filename("").is_err());
    assert!(validate_filename(".").is_err());
    assert!(validate_filename("..").is_err());
    assert!(validate_filename("a/b").is_err());
    assert!(validate_filename("a\0b").is_err());

    // NFD "e\u{0301}" normalizes to NFC "\u{00e9}"
    let nfd = "cafe\u{0301}";
    let nfc = "caf\u{00e9}";
    assert_eq!(
        fold_filename(nfd, CasePolicy::Sensitive),
        fold_filename(nfc, CasePolicy::Sensitive)
    );
    assert_ne!(
        fold_filename("Foo", CasePolicy::Sensitive),
        fold_filename("foo", CasePolicy::Sensitive)
    );
    assert_eq!(
        fold_filename("Foo", CasePolicy::Insensitive),
        fold_filename("foo", CasePolicy::Insensitive)
    );
}

#[test]
fn platform_paths_never_use_macos_caches() {
    let vid = bottomless_core::crypto::VolumeId::new_v4();
    let paths = PlatformPaths::resolve(None, None).unwrap();
    let data_dir = paths.volume_data_dir(&vid, None);
    let data_str = data_dir.to_string_lossy();
    assert!(
        !data_str.contains("Library/Caches"),
        "data dir must never live under purgeable macOS Caches: {data_str}"
    );
    let override_dir = std::path::PathBuf::from("/custom/data/dir");
    assert_eq!(
        paths.volume_data_dir(&vid, Some(&override_dir)),
        override_dir
    );
}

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
            persist_key: true,
        },
        &remote,
        &keystore,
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
    let manifest_bytes = remote.get("meta/volume.json").await.unwrap();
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

    // 5. meta.db pragmas, SQLITE_FCNTL_PERSIST_WAL, root inode, and .metadata_never_index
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
    assert_eq!(foreign_keys, 1);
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

    // 6. local.db epoch-1 lease state
    let local_conn = open_local_db(&data_dir.join("local.db")).unwrap();
    let sync_mode: i64 = local_conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sync_mode, 2, "local.db must use synchronous = FULL (2)");
    let (epoch, holder, fenced): (i64, String, i64) = local_conn
        .query_row(
            "SELECT lease_epoch, lease_holder_id, lease_fenced FROM local_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(epoch, 1);
    assert_eq!(holder, result.holder_id.to_string());
    assert_eq!(fenced, 0);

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
            persist_key: true,
        },
        &remote,
        &keystore,
        &clock,
    )
    .await;
    assert!(
        err.is_err(),
        "initializing an already-initialized remote must fail"
    );
}

#[tokio::test]
async fn init_volume_allow_spotlight_omits_marker_and_supports_memory_remote() {
    let tmp = tempdir().unwrap();
    let remote = OpenDalRemoteStore::in_memory().unwrap();
    let keystore = InMemoryKeyStore::new();
    let clock = ManualClock::new(1_735_000_000_000_000_000);
    let data_dir = tmp.path().join("data");

    let result = init_volume(
        InitOptions {
            name: "memvol".to_string(),
            remote_uri: "memory://".to_string(),
            config_dir: Some(tmp.path().join("config")),
            data_dir: Some(data_dir.clone()),
            case_policy: CasePolicy::Insensitive,
            allow_spotlight: true,
            key_store_config: KeyStoreConfig::Env,
            persist_key: false,
        },
        &remote,
        &keystore,
        &clock,
    )
    .await
    .unwrap();

    assert_eq!(result.manifest.case_policy, CasePolicy::Insensitive);

    let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    let count: i64 = meta_conn
        .query_row("SELECT COUNT(*) FROM dentries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        count, 0,
        "--allow-spotlight must not seed .metadata_never_index"
    );
}

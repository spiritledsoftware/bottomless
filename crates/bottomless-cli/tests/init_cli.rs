use std::process::Command;

use bottomless_core::config::AppConfig;
use bottomless_core::crypto::MasterKey;
use bottomless_core::db::{open_local_db, open_meta_db, query_persist_wal};
use bottomless_core::keystore::{KeyStore, KeyfileKeyStore};
use tempfile::tempdir;

fn bottomless_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottomless")
}

fn extract_recovery_key(stdout: &str) -> String {
    stdout
        .split_whitespace()
        .find(|tok| tok.starts_with("bkey1"))
        .map(|s| s.to_string())
        .expect("CLI output must print a bkey1... recovery key")
}

#[test]
fn cli_init_with_file_remote_and_keyfile() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let keyfile = tmp.path().join("dev.key.json");
    let passphrase = "test-passphrase-for-cli";

    let output = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "dev",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "keyfile",
            "--keyfile",
            keyfile.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_KEYFILE_PASSPHRASE", passphrase)
        .output()
        .expect("failed to execute bottomless binary");

    assert!(
        output.status.success(),
        "bottomless init failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let recovery_key = extract_recovery_key(&stdout);
    let printed_master = MasterKey::from_recovery_key(&recovery_key).unwrap();

    // Verify config.toml has zero secrets
    let config_path = config_dir.join("config.toml");
    let config_raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(!config_raw.contains(&recovery_key));
    assert!(!config_raw.contains(passphrase));
    let app_cfg = AppConfig::load(&config_path).unwrap();
    let vol_cfg = app_cfg
        .volumes
        .get("dev")
        .expect("volume 'dev' in config.toml");

    // Verify keyfile decrypts to the printed recovery key
    let kf_store = KeyfileKeyStore::new(keyfile, passphrase);
    let loaded = kf_store.load_master_key(&vol_cfg.volume_id).unwrap();
    assert_eq!(loaded.as_bytes(), printed_master.as_bytes());

    // Verify remote artifacts
    assert!(remote_dir.join("meta/volume.json").is_file());
    assert!(remote_dir.join("meta/leases").is_dir());
    assert!(remote_dir.join("meta/epochs").is_dir());
    assert!(remote_dir.join("packs").is_dir());

    // Verify meta.db and local.db
    let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    assert!(query_persist_wal(&meta_conn).unwrap());
    let marker_count: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM dentries WHERE name = '.metadata_never_index'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(marker_count, 1);

    let local_conn = open_local_db(&data_dir.join("local.db")).unwrap();
    let lease_epoch: i64 = local_conn
        .query_row(
            "SELECT lease_epoch FROM local_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(lease_epoch, 1);
}

#[test]
fn cli_init_allow_spotlight_and_env_keystore() {
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");

    let output = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "spotlight-ok",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "env",
            "--allow-spotlight",
        ])
        .output()
        .expect("failed to execute bottomless binary");

    assert!(
        output.status.success(),
        "bottomless init failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let recovery_key = extract_recovery_key(&stdout);
    assert!(MasterKey::from_recovery_key(&recovery_key).is_ok());

    let meta_conn = open_meta_db(&data_dir.join("meta.db")).unwrap();
    let marker_count: i64 = meta_conn
        .query_row(
            "SELECT COUNT(*) FROM dentries WHERE name = '.metadata_never_index'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(marker_count, 0);
}

#[test]
fn cli_mount_unknown_volume_returns_clear_error() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let mountpoint = tmp.path().join("mnt");

    let output = Command::new(bottomless_bin())
        .args([
            "mount",
            "nonexistent",
            mountpoint.to_str().unwrap(),
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute bottomless binary");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("volume 'nonexistent' not found"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn cli_unmount_non_mountpoint_returns_error() {
    let tmp = tempdir().unwrap();
    let not_mounted = tmp.path().join("not-a-mount");
    std::fs::create_dir_all(&not_mounted).unwrap();

    let output = Command::new(bottomless_bin())
        .args(["unmount", not_mounted.to_str().unwrap()])
        .output()
        .expect("failed to execute bottomless binary");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to unmount"),
        "unexpected stderr: {stderr}"
    );
}

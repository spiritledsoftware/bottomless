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

#[test]
fn cli_mount_and_unmount_e2e() {
    if let Err(reason) = bottomless_fuse::platform::check_mount_prerequisites() {
        eprintln!("skipping CLI mount/unmount E2E test: {reason}");
        return;
    }

    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::symlink;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    fs::create_dir_all(&mountpoint).unwrap();

    // 1. Initialize Volume via CLI
    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "cli-e2e",
            "--remote",
            &format!("file://{}", remote_dir.display()),
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--key-store",
            "env",
        ])
        .output()
        .expect("failed to run bottomless init");
    assert!(
        init_out.status.success(),
        "bottomless init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // 2. Spawn foreground `bottomless mount` with a Drop guard so panics never leak the child
    struct MountChildGuard {
        child: Option<std::process::Child>,
        mountpoint: std::path::PathBuf,
    }
    impl Drop for MountChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = Command::new(bottomless_bin())
                    .args(["unmount", self.mountpoint.to_str().unwrap()])
                    .output();
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mount_child = Command::new(bottomless_bin())
        .args([
            "mount",
            "cli-e2e",
            mountpoint.to_str().unwrap(),
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn bottomless mount");
    let mut guard = MountChildGuard {
        child: Some(mount_child),
        mountpoint: mountpoint.clone(),
    };

    // Wait until `.metadata_never_index` seeded by `init` becomes visible inside the mount
    let marker = mountpoint.join(".metadata_never_index");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() {
        if let Some(status) = guard.child.as_mut().unwrap().try_wait().unwrap() {
            let out = guard.child.take().unwrap().wait_with_output().unwrap();
            panic!(
                "bottomless mount exited early ({status}): stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for bottomless mount at {}",
            mountpoint.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // 3. POSIX ops, symlink, hardlink, flock
    let file = mountpoint.join("hello.txt");
    fs::write(&file, b"cli-e2e-data").unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "cli-e2e-data");
    let hard = mountpoint.join("hello-hard.txt");
    fs::hard_link(&file, &hard).unwrap();
    let sym = mountpoint.join("hello-sym.txt");
    symlink("hello.txt", &sym).unwrap();
    assert_eq!(fs::read_link(&sym).unwrap(), Path::new("hello.txt"));

    let f1 = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file)
        .unwrap();
    let f2 = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(f1.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        unsafe { libc::flock(f2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
    drop(f2);
    drop(f1);

    // 4. Git init + 2 commits (exercising O_APPEND on .git/logs/HEAD) + status
    let repo_dir = mountpoint.join("repo");
    fs::create_dir(&repo_dir).unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "Bottomless Test")
            .env("GIT_AUTHOR_EMAIL", "test@bottomless.local")
            .env("GIT_COMMITTER_NAME", "Bottomless Test")
            .env("GIT_COMMITTER_EMAIL", "test@bottomless.local")
            .output()
            .expect("git failed to spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    // Empty template avoids copying Git's >4 KiB sample hooks before #14 adds chunked files.
    run_git(&["init", "-q", "--template="]);
    fs::write(repo_dir.join("a.txt"), b"v1\n").unwrap();
    run_git(&["add", "a.txt"]);
    run_git(&["commit", "-q", "-m", "first"]);
    fs::write(repo_dir.join("a.txt"), b"v2\n").unwrap();
    run_git(&["add", "a.txt"]);
    run_git(&["commit", "-q", "-m", "second"]);
    assert!(run_git(&["status", "--porcelain"]).trim().is_empty());
    assert_eq!(run_git(&["log", "--oneline"]).lines().count(), 2);

    // 5. Unmount via `bottomless unmount` and confirm foreground `bottomless mount` exits 0
    let unmount_out = Command::new(bottomless_bin())
        .args(["unmount", mountpoint.to_str().unwrap()])
        .output()
        .expect("failed to execute bottomless unmount");
    assert!(
        unmount_out.status.success(),
        "bottomless unmount failed: {}",
        String::from_utf8_lossy(&unmount_out.stderr)
    );

    let mount_out = guard
        .child
        .take()
        .unwrap()
        .wait_with_output()
        .expect("failed waiting for bottomless mount exit");
    assert!(
        mount_out.status.success(),
        "bottomless mount did not exit cleanly: {}",
        String::from_utf8_lossy(&mount_out.stderr)
    );
}

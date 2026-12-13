use std::process::Command;

use bottomless_core::config::AppConfig;
use bottomless_core::crypto::MasterKey;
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
fn cli_live_mounted_volume_ipc_e2e() {
    if let Err(reason) = bottomless_fuse::platform::check_mount_prerequisites() {
        eprintln!("skipping live mounted CLI IPC E2E test: {reason}");
        return;
    }

    use std::fs;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use bottomless_core::config::PlatformPaths;
    use bottomless_core::ipc::StatusReport;

    let runtime_dir = tempfile::Builder::new()
        .prefix("bl-")
        .tempdir_in("/tmp")
        .unwrap();
    let tmp = tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    fs::create_dir_all(&mountpoint).unwrap();

    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "live-ipc",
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
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));

    struct MountGuard {
        child: Option<std::process::Child>,
        mountpoint: std::path::PathBuf,
    }
    impl Drop for MountGuard {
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

    let child = Command::new(bottomless_bin())
        .args([
            "mount",
            "live-ipc",
            mountpoint.to_str().unwrap(),
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .env("TMPDIR", runtime_dir.path())
        .env("XDG_RUNTIME_DIR", runtime_dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn bottomless mount");
    let mut guard = MountGuard {
        child: Some(child),
        mountpoint: mountpoint.clone(),
    };

    let uid = unsafe { libc::geteuid() };
    let sock_path = PlatformPaths::ipc_socket_path_with_env(
        "live-ipc",
        Some(runtime_dir.path()),
        Some(runtime_dir.path()),
        uid,
    );

    // Wait for IPC socket to appear (bound strictly after mount_volume succeeds).
    let deadline = Instant::now() + Duration::from_secs(15);
    while !sock_path.exists() {
        if let Some(status) = guard.child.as_mut().unwrap().try_wait().unwrap() {
            panic!("bottomless mount exited early with {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for IPC socket"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let run_cli = |args: &[&str]| {
        Command::new(bottomless_bin())
            .args(args)
            .env("TMPDIR", runtime_dir.path())
            .env("XDG_RUNTIME_DIR", runtime_dir.path())
            .env("BOTTOMLESS_CONFIG_DIR", &config_dir)
            .output()
            .expect("failed to run bottomless CLI")
    };

    // Write a 200 KiB chunked file through the live FUSE mountpoint.
    let payload = vec![0xCDu8; 200 * 1024];
    fs::write(mountpoint.join("live.bin"), &payload).unwrap();

    // Flush via live daemon IPC, then verify status -> evict -> hydrate -> pin -> unpin -> unmount!
    let flush_out = run_cli(&["flush", "live-ipc"]);
    assert!(
        flush_out.status.success(),
        "flush failed: {}",
        String::from_utf8_lossy(&flush_out.stderr)
    );
    assert!(String::from_utf8_lossy(&flush_out.stdout).contains("via live daemon"));

    let st1: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert!(st1.cache.clean_unpinned_bytes >= 200 * 1024);

    assert!(
        run_cli(&["evict", "live-ipc", "/live.bin"])
            .status
            .success()
    );
    let st2: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert_eq!(st2.cache.clean_unpinned_bytes, 0);

    assert!(
        run_cli(&["hydrate", "live-ipc", "/live.bin"])
            .status
            .success()
    );
    assert!(run_cli(&["pin", "live-ipc", "/live.bin"]).status.success());
    let st3: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert_eq!(st3.pins.direct_pins, 1);
    assert!(st3.cache.clean_pinned_bytes >= 200 * 1024);

    assert!(
        run_cli(&["unpin", "live-ipc", "/live.bin"])
            .status
            .success()
    );
    let st4: StatusReport =
        serde_json::from_slice(&run_cli(&["status", "live-ipc", "--json"]).stdout).unwrap();
    assert_eq!(st4.pins.direct_pins, 0);

    // Unmount by Volume name via live IPC!
    let unmount_out = run_cli(&["unmount", "live-ipc"]);
    assert!(
        unmount_out.status.success(),
        "unmount via IPC failed: {}",
        String::from_utf8_lossy(&unmount_out.stderr)
    );

    let exit = guard.child.take().unwrap().wait().unwrap();
    assert!(exit.success(), "mount daemon exited with {exit}");
}

#[test]
fn cli_gc_and_verify_full_e2e_and_tamper_failure() {
    use bottomless_core::clock::SystemClock;
    use bottomless_core::crypto::VolumeKeys;
    use bottomless_core::local_vfs::LocalVfs;
    use bottomless_core::vfs::{OpenFlags, PrincipalId, ROOT_INODE, Vfs};
    use std::sync::Arc;

    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let remote_dir = tmp.path().join("remote");

    let init_out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "gc-cli-vol",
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
        .expect("failed to execute bottomless init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));
    let app_cfg = AppConfig::load(&config_dir.join("config.toml")).unwrap();
    let vol_id = app_cfg.volumes["gc-cli-vol"].volume_id;
    let master_key = MasterKey::from_recovery_key(&recovery_key).unwrap();
    let keys = VolumeKeys::derive(&master_key, &vol_id);

    // Write two chunked files, flush, then unlink one so Pack has live_chunks=1 (and create a second empty pack).
    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data_dir, keys.clone(), clock, 0).unwrap();
        let owner = PrincipalId {
            uid: 1000,
            gid: 1000,
        };
        let rw = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);
        let (_a, h1) = vfs
            .create(ROOT_INODE, b"keep.bin", 0o644, rw, owner)
            .unwrap();
        vfs.write(h1.fh, 0, &vec![0x5Au8; 16 * 1024]).unwrap();
        vfs.release(h1.fh).unwrap();
        vfs.flush_all_staged().unwrap();
    }

    let flush1 = Command::new(bottomless_bin())
        .args([
            "flush",
            "gc-cli-vol",
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless flush #1");
    assert!(
        flush1.status.success(),
        "flush #1 failed: {}",
        String::from_utf8_lossy(&flush1.stderr)
    );

    // Write + flush + unlink a second file so its Pack has `live_chunks == 0`.
    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data_dir, keys.clone(), clock, 0).unwrap();
        let owner = PrincipalId {
            uid: 1000,
            gid: 1000,
        };
        let rw = OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0);
        let (_a, h2) = vfs
            .create(ROOT_INODE, b"ephemeral.bin", 0o644, rw, owner)
            .unwrap();
        vfs.write(h2.fh, 0, &vec![0xA5u8; 16 * 1024]).unwrap();
        vfs.release(h2.fh).unwrap();
        vfs.flush_all_staged().unwrap();
    }

    let flush2 = Command::new(bottomless_bin())
        .args([
            "flush",
            "gc-cli-vol",
            "--config-dir",
            config_dir.to_str().unwrap(),
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless flush #2");
    assert!(flush2.status.success());

    {
        let clock = Arc::new(SystemClock::new());
        let vfs = LocalVfs::open_with_config(&data_dir, keys, clock, 0).unwrap();
        vfs.unlink(ROOT_INODE, b"ephemeral.bin").unwrap();
    }

    // 1. Run `bottomless gc gc-cli-vol --json` -> drains the empty Pack cleanly.
    let gc_out = Command::new(bottomless_bin())
        .args([
            "gc",
            "gc-cli-vol",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless gc");
    assert!(
        gc_out.status.success(),
        "bottomless gc failed: {}",
        String::from_utf8_lossy(&gc_out.stderr)
    );
    let gc_json: serde_json::Value =
        serde_json::from_slice(&gc_out.stdout).expect("gc --json output must be valid JSON");
    assert_eq!(gc_json["packs_empty_drained"], 1);
    assert_eq!(gc_json["packs_grace_stamped"], 1);

    // 2. Run `bottomless verify gc-cli-vol --full --json` -> passes with exit 0.
    let verify_ok = Command::new(bottomless_bin())
        .args([
            "verify",
            "gc-cli-vol",
            "--full",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless verify --full");
    assert!(
        verify_ok.status.success(),
        "bottomless verify --full failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("verify --json must be valid JSON");
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["manifest_ok"], true);
    assert_eq!(verify_json["lease_ok"], true);
    assert_eq!(verify_json["chunks_verified"], 1);
    assert_eq!(verify_json["bytes_verified"], 16 * 1024);

    // 3. Tamper every remote `.bpack` file and verify `bottomless verify --full` exits non-zero!
    let packs_dir = remote_dir.join("packs");
    for entry in std::fs::read_dir(&packs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("bpack") {
            let mut bytes = std::fs::read(&p).unwrap();
            if bytes.len() > 80 {
                bytes[70] ^= 0xFF;
                std::fs::write(&p, bytes).unwrap();
            }
        }
    }

    let verify_fail = Command::new(bottomless_bin())
        .args([
            "verify",
            "gc-cli-vol",
            "--full",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--json",
        ])
        .env("BOTTOMLESS_RECOVERY_KEY", &recovery_key)
        .output()
        .expect("failed to execute bottomless verify --full (tampered)");
    assert!(
        !verify_fail.status.success(),
        "bottomless verify --full must exit non-zero on tampered Pack"
    );
    let fail_json: serde_json::Value = serde_json::from_slice(&verify_fail.stdout)
        .expect("tampered verify --json must still print JSON");
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["corrupt_chunks"].as_array().unwrap().len(), 1);
}

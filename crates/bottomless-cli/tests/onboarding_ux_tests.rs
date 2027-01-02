use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use bottomless_cli::fskit::{
    DoctorReport, ExtensionStatus, IpcSocketKind, LiveIpcSocket, MACFUSE_FSKIT_EXTENSION_BUNDLE_ID,
    diagnose_linux_fuse_at, find_uninstalled_macfuse_cask_pkg, parse_pluginkit_extension_status,
    probe_keystore_health_with,
};
use bottomless_cli::paths::{
    MountedVolumeInfo, prepare_mountpoint, resolve_cli_volume_and_path_with_cwd,
    resolve_host_path_under_mount, select_best_mounted_volume_for_host_path,
};
use bottomless_cli::service::{
    launchd_label, parse_launchctl_disabled, parse_launchctl_print, parse_systemctl_show,
    remove_service_definition_idempotent, systemd_unit_name, write_service_definition_atomic,
};
use bottomless_cli::setup::{InlineOAuthParams, ensure_gdrive_credentials_for_init_with_reader};
use bottomless_core::clock::SystemClock;
use bottomless_core::config::{AppConfig, KeyStoreConfig, VolumeConfig};
use bottomless_core::crypto::VolumeId;
use bottomless_core::gdrive_auth::load_gdrive_credentials;
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::KeyfileKeyStore;
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::CasePolicy;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn bottomless_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottomless")
}

#[test]
fn service_naming_parsers_atomic_write_and_idempotent_uninstall() {
    assert_eq!(
        launchd_label("my work/vol!"),
        "com.bottomless.mount.my-work-vol"
    );
    assert_eq!(
        systemd_unit_name("my work/vol!"),
        "bottomless-my-work-vol.service"
    );

    let running = parse_launchctl_print(
        "\
gui/501/com.bottomless.mount.work = {
    active count = 1
    state = running
    pid = 4242
    last exit code = 0
}",
    );
    assert!(running.active);
    assert_eq!(running.state.as_deref(), Some("running"));
    assert_eq!(running.pid, Some(4242));
    assert_eq!(running.last_exit_code, Some(0));

    let waiting = parse_launchctl_print("state = waiting\nlast exit code = (never exited)\n");
    assert!(!waiting.active);
    assert_eq!(waiting.pid, None);
    assert_eq!(waiting.last_exit_code, None);

    let disabled_output = r#"disabled services = {
        "com.bottomless.mount.work" => disabled
        "com.bottomless.mount.media" => enabled
        "com.bottomless.mount.legacy-off" => true
        "com.bottomless.mount.legacy-on" => false
    }"#;
    assert_eq!(
        parse_launchctl_disabled(disabled_output, "com.bottomless.mount.work"),
        Some(false)
    );
    assert_eq!(
        parse_launchctl_disabled(disabled_output, "com.bottomless.mount.media"),
        Some(true)
    );
    assert_eq!(
        parse_launchctl_disabled(disabled_output, "com.bottomless.mount.legacy-off"),
        Some(false)
    );
    assert_eq!(
        parse_launchctl_disabled(disabled_output, "com.bottomless.mount.legacy-on"),
        Some(true)
    );
    assert_eq!(
        parse_launchctl_disabled(disabled_output, "com.bottomless.mount.missing"),
        None
    );

    let sysd = parse_systemctl_show(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nMainPID=777\nExecMainStatus=0\n",
    );
    assert_eq!(sysd.is_enabled(), Some(true));
    assert!(sysd.is_active());
    assert_eq!(sysd.main_pid, Some(777));
    assert_eq!(sysd.exec_main_status, Some(0));

    let sysd_stopped = parse_systemctl_show(
        "LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\nSubState=dead\nMainPID=0\nExecMainStatus=1\n",
    );
    assert_eq!(sysd_stopped.is_enabled(), Some(false));
    assert!(!sysd_stopped.is_active());
    assert_eq!(sysd_stopped.main_pid, None);
    assert_eq!(sysd_stopped.exec_main_status, Some(1));

    // Atomic write (0644) and idempotent uninstall leave sibling config untouched.
    let tmp = tempdir().unwrap();
    let cfg_sentinel = tmp.path().join("config.toml");
    fs::write(&cfg_sentinel, "sentinel = true\n").unwrap();
    let def_path = tmp
        .path()
        .join("LaunchAgents/com.bottomless.mount.work.plist");

    write_service_definition_atomic(&def_path, "<plist>v1</plist>").unwrap();
    write_service_definition_atomic(&def_path, "<plist>v2</plist>").unwrap();
    assert_eq!(fs::read_to_string(&def_path).unwrap(), "<plist>v2</plist>");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&def_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    assert!(remove_service_definition_idempotent(&def_path).unwrap());
    assert!(!remove_service_definition_idempotent(&def_path).unwrap());
    assert!(cfg_sentinel.exists());
}

#[test]
fn doctor_macfuse_cask_pkg_pluginkit_linux_fuse_and_keystore_health() {
    let tmp = tempdir().unwrap();

    // Uninstalled Homebrew Caskroom macFUSE .pkg detection (with version-aware sorting so
    // `5.10.0` beats `5.10.0-beta.1` and `5.5.0`, unlike lexicographic path ordering).
    let cask_root = tmp.path().join("Caskroom");
    let pkg_dir = cask_root.join("macfuse/5.5.0/Extras");
    fs::create_dir_all(&pkg_dir).unwrap();
    let pkg = pkg_dir.join("macFUSE 5.5.0.pkg");
    fs::write(&pkg, b"fake-pkg").unwrap();
    assert_eq!(
        find_uninstalled_macfuse_cask_pkg(&[cask_root.as_path()]),
        Some(pkg.clone())
    );
    let beta_dir = cask_root.join("macfuse/5.10.0-beta.1/Extras");
    fs::create_dir_all(&beta_dir).unwrap();
    let beta_pkg = beta_dir.join("macFUSE 5.10.0-beta.1.pkg");
    fs::write(&beta_pkg, b"fake-pkg-beta").unwrap();
    assert_eq!(
        find_uninstalled_macfuse_cask_pkg(&[cask_root.as_path()]),
        Some(beta_pkg)
    );
    let newer_dir = cask_root.join("macfuse/5.10.0/Extras");
    fs::create_dir_all(&newer_dir).unwrap();
    let newer_pkg = newer_dir.join("macFUSE 5.10.0.pkg");
    fs::write(&newer_pkg, b"fake-pkg-newer").unwrap();
    assert_eq!(
        find_uninstalled_macfuse_cask_pkg(&[cask_root.as_path()]),
        Some(newer_pkg)
    );
    assert_eq!(find_uninstalled_macfuse_cask_pkg(&[tmp.path()]), None);

    // pluginkit parsing for io.macfuse.app.fsmodule.macfuse.
    let enabled_out =
        "+    io.macfuse.app.fsmodule.macfuse(5.5.0)\t1234\t/Library/Filesystems/macfuse.fs\n";
    assert_eq!(
        parse_pluginkit_extension_status(enabled_out, MACFUSE_FSKIT_EXTENSION_BUNDLE_ID),
        ExtensionStatus::Enabled {
            bundle_id: MACFUSE_FSKIT_EXTENSION_BUNDLE_ID.to_string()
        }
    );
    let disabled_out =
        "-    io.macfuse.app.fsmodule.macfuse(5.5.0)\t1234\t/Library/Filesystems/macfuse.fs\n";
    assert_eq!(
        parse_pluginkit_extension_status(disabled_out, MACFUSE_FSKIT_EXTENSION_BUNDLE_ID),
        ExtensionStatus::InstalledDisabled {
            bundle_id: MACFUSE_FSKIT_EXTENSION_BUNDLE_ID.to_string()
        }
    );

    // Linux /dev/fuse diagnostics (missing vs R/W + fusermount3).
    let missing_diag = diagnose_linux_fuse_at(&tmp.path().join("no-dev-fuse"), None);
    assert!(!missing_diag.available);
    assert_eq!(missing_diag.dev_fuse_exists, Some(false));

    let fake_dev = tmp.path().join("fake-fuse");
    fs::write(&fake_dev, b"").unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fm3 = bin_dir.join("fusermount3");
    fs::write(&fm3, b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fm3, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ok_diag = diagnose_linux_fuse_at(&fake_dev, Some(bin_dir.as_os_str()));
    assert!(ok_diag.available);
    assert_eq!(ok_diag.dev_fuse_rw, Some(true));
    assert_eq!(ok_diag.fusermount3_path.as_deref(), Some(fm3.as_path()));

    // Non-interactive KeyStoreHealth: keyfile 0600 vs 0644 + Env set vs unset.
    let kf_ok = tmp.path().join("good.key.json");
    let kf_bad = tmp.path().join("bad.key.json");
    fs::write(&kf_ok, b"{}").unwrap();
    fs::write(&kf_bad, b"{}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&kf_ok, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&kf_bad, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut cfg = AppConfig::default();
    cfg.volumes.insert(
        "kf-good".into(),
        VolumeConfig {
            volume_id: VolumeId::new_v4(),
            remote_uri: "file:///tmp/r1".into(),
            data_dir: tmp.path().join("d1"),
            case_policy: CasePolicy::Sensitive,
            key_store: KeyStoreConfig::Keyfile { path: kf_ok },
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            default_backend: None,
            tls_policy: None,
            hydration: None,
            redirects: Vec::new(),
        },
    );
    cfg.volumes.insert(
        "kf-bad".into(),
        VolumeConfig {
            volume_id: VolumeId::new_v4(),
            remote_uri: "file:///tmp/r2".into(),
            data_dir: tmp.path().join("d2"),
            case_policy: CasePolicy::Sensitive,
            key_store: KeyStoreConfig::Keyfile { path: kf_bad },
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            default_backend: None,
            tls_policy: None,
            hydration: None,
            redirects: Vec::new(),
        },
    );
    cfg.volumes.insert(
        "env-vol".into(),
        VolumeConfig {
            volume_id: VolumeId::new_v4(),
            remote_uri: "file:///tmp/r3".into(),
            data_dir: tmp.path().join("d3"),
            case_policy: CasePolicy::Sensitive,
            key_store: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            default_backend: None,
            tls_policy: None,
            hydration: None,
            redirects: Vec::new(),
        },
    );
    let cfg_path = tmp.path().join("config.toml");
    cfg.save(&cfg_path).unwrap();

    let health_unset = probe_keystore_health_with(&cfg_path, false, true, "ok".into());
    assert!(!health_unset.ok);
    assert!(
        health_unset
            .volumes
            .iter()
            .find(|v| v.volume == "kf-good")
            .unwrap()
            .ok
    );
    #[cfg(unix)]
    assert!(
        !health_unset
            .volumes
            .iter()
            .find(|v| v.volume == "kf-bad")
            .unwrap()
            .ok
    );
    assert!(
        !health_unset
            .volumes
            .iter()
            .find(|v| v.volume == "env-vol")
            .unwrap()
            .ok
    );

    let health_set = probe_keystore_health_with(&cfg_path, true, true, "ok".into());
    assert!(
        health_set
            .volumes
            .iter()
            .find(|v| v.volume == "env-vol")
            .unwrap()
            .ok
    );

    // Real CLI `bottomless doctor --json` produces valid DoctorReport JSON.
    let out = Command::new(bottomless_bin())
        .args([
            "doctor",
            "--json",
            "--config-dir",
            tmp.path().to_str().unwrap(),
        ])
        .output()
        .expect("failed to invoke bottomless doctor --json");
    assert!(
        out.status.success(),
        "doctor --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: DoctorReport =
        serde_json::from_slice(&out.stdout).expect("doctor --json must emit valid DoctorReport");
    assert!(!report.platform.is_empty());
    assert_eq!(report.keystore.volumes.len(), 3);
}

#[test]
fn host_path_resolution_and_prepare_mountpoint_invariants() {
    let tmp = tempdir().unwrap();
    let real_base = tmp.path().join("real");
    let vol_mp = real_base.join("vol");
    let nested_mp = vol_mp.join("sub");
    let sibling_mp = real_base.join("vol2");
    fs::create_dir_all(&nested_mp).unwrap();
    fs::create_dir_all(&sibling_mp).unwrap();

    let outside_file = tmp.path().join("outside.txt");
    fs::write(&outside_file, b"secret").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // Symlinked ancestor (mimics /tmp -> /private/tmp on macOS).
        let alias_base = tmp.path().join("alias");
        symlink(&real_base, &alias_base).unwrap();

        // Dangling symlink inside the Volume.
        let dangling = vol_mp.join("dangling-link");
        symlink("/definitely/does/not/exist/target", &dangling).unwrap();

        // Symlink inside the Volume pointing outside the Volume.
        let escape = vol_mp.join("escape-link");
        symlink(&outside_file, &escape).unwrap();

        let cwd = tmp.path();
        assert_eq!(
            resolve_host_path_under_mount(&vol_mp.join("dir/file.bin"), &vol_mp, cwd),
            Some("/dir/file.bin".to_string())
        );
        assert_eq!(
            resolve_host_path_under_mount(&vol_mp, &vol_mp, cwd),
            Some("/".to_string())
        );
        // Through symlinked ancestor:
        assert_eq!(
            resolve_host_path_under_mount(&alias_base.join("vol/a/b.txt"), &vol_mp, cwd),
            Some("/a/b.txt".to_string())
        );
        // Dangling symlink inside Volume stays anchored inside Volume:
        assert_eq!(
            resolve_host_path_under_mount(&alias_base.join("vol/dangling-link"), &vol_mp, cwd),
            Some("/dangling-link".to_string())
        );
        // Symlink pointing outside Volume must NOT escape mountpoint:
        assert_eq!(
            resolve_host_path_under_mount(&alias_base.join("vol/escape-link"), &vol_mp, cwd),
            Some("/escape-link".to_string())
        );
        // Sibling prefix must NOT match:
        assert_eq!(
            resolve_host_path_under_mount(&sibling_mp.join("foo"), &vol_mp, cwd),
            None
        );

        // Longest canonical live mountpoint prefix inference:
        let mounts = vec![
            MountedVolumeInfo {
                volume: "outer".into(),
                mountpoint: vol_mp.clone(),
                canonical_mountpoint: fs::canonicalize(&vol_mp).unwrap(),
                live_socket: LiveIpcSocket {
                    path: PathBuf::from("/tmp/outer.sock"),
                    kind: IpcSocketKind::FuseDaemon,
                },
            },
            MountedVolumeInfo {
                volume: "inner".into(),
                mountpoint: nested_mp.clone(),
                canonical_mountpoint: fs::canonicalize(&nested_mp).unwrap(),
                live_socket: LiveIpcSocket {
                    path: PathBuf::from("/tmp/inner.sock"),
                    kind: IpcSocketKind::FuseDaemon,
                },
            },
        ];
        let picked = select_best_mounted_volume_for_host_path(
            &alias_base.join("vol/sub/data.bin"),
            &mounts,
            cwd,
        )
        .unwrap();
        assert_eq!(picked.volume, "inner");
        assert_eq!(picked.volume_path, "/data.bin");
    }

    // prepare_mountpoint invariants:
    let leaf = tmp.path().join("new-leaf-mp");
    prepare_mountpoint(&leaf).unwrap();
    assert!(leaf.is_dir());
    // Re-running on existing empty directory succeeds.
    prepare_mountpoint(&leaf).unwrap();

    // Missing parent rejected (no unconditional mkdir -p).
    let missing_parent = tmp.path().join("no-such-parent/leaf");
    assert!(prepare_mountpoint(&missing_parent).is_err());

    // Non-empty directory rejected.
    fs::write(leaf.join("existing.txt"), b"x").unwrap();
    assert!(prepare_mountpoint(&leaf).is_err());

    // Regular file rejected.
    assert!(prepare_mountpoint(&outside_file).is_err());

    // Leaf symlink rejected (both with and without trailing slash — POSIX lstat trap).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let empty_dir = tmp.path().join("real-empty");
        fs::create_dir(&empty_dir).unwrap();
        let leaf_symlink = tmp.path().join("link-mp");
        symlink(&empty_dir, &leaf_symlink).unwrap();
        assert!(prepare_mountpoint(&leaf_symlink).is_err());
        let with_trailing_slash = PathBuf::from(format!("{}/", leaf_symlink.display()));
        assert!(prepare_mountpoint(&with_trailing_slash).is_err());
    }
}

#[tokio::test]
async fn resolve_cli_volume_and_path_two_arg_compatibility_when_cwd_inside_mount() {
    let tmp = tempdir().unwrap();
    let mountpoint = tmp.path().join("work-mp");
    let sub_cwd = mountpoint.join("sub");
    fs::create_dir_all(&sub_cwd).unwrap();

    // 2-arg backwards-compatible Volume-relative paths stay Volume-relative even when cwd is inside mount.
    let rel_res = resolve_cli_volume_and_path_with_cwd(
        "work",
        Some("projects/file.bin"),
        Some(tmp.path().to_path_buf()),
        &sub_cwd,
    )
    .await
    .unwrap();
    assert_eq!(rel_res.volume, "work");
    assert_eq!(rel_res.volume_path, "/projects/file.bin");
    assert_eq!(
        rel_res.live_socket, None,
        "unmounted Volume must not fabricate an unverified FuseDaemon live_socket"
    );

    let rooted_res = resolve_cli_volume_and_path_with_cwd(
        "work",
        Some("/projects/file.bin"),
        Some(tmp.path().to_path_buf()),
        &sub_cwd,
    )
    .await
    .unwrap();
    assert_eq!(rooted_res.volume, "work");
    assert_eq!(rooted_res.volume_path, "/projects/file.bin");
    assert_eq!(
        rooted_res.live_socket, None,
        "unmounted Volume must not fabricate an unverified FuseDaemon live_socket"
    );

    // 1-arg path with no mounted Volumes returns a clear actionable error.
    let err = resolve_cli_volume_and_path_with_cwd(
        sub_cwd.join("file.bin").to_str().unwrap(),
        None,
        Some(tmp.path().to_path_buf()),
        &sub_cwd,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("not inside any mounted") || err.contains("no mounted Bottomless Volumes"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn inline_gdrive_oauth_flow_persists_creds_and_non_interactive_init_fails_fast() {
    let tmp = tempdir().unwrap();

    // 1. Non-interactive CLI `bottomless init --remote gdrive://...` without credentials fails fast.
    let out = Command::new(bottomless_bin())
        .args([
            "init",
            "--name",
            "headless-gd",
            "--remote",
            "gdrive://bottomless-test",
            "--config-dir",
            tmp.path().to_str().unwrap(),
            "--key-store",
            "keyfile",
            "--no-browser",
        ])
        .env("BOTTOMLESS_KEYFILE_PASSPHRASE", "test-passphrase")
        .env_remove("BOTTOMLESS_GDRIVE_CLIENT_ID")
        .env_remove("BOTTOMLESS_GDRIVE_CLIENT_SECRET")
        .stdin(Stdio::null())
        .output()
        .expect("failed to run bottomless init");
    assert!(
        !out.status.success(),
        "non-interactive gdrive init must fail fast"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("bottomless auth gdrive"),
        "expected actionable auth hint, got: {stderr}"
    );

    // 2. Injectable mock OAuth token endpoint + real PKCE loopback/stdin flow stores credentials
    // in KeyfileKeyStore and allows `init_volume` to complete end-to-end.
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_addr = token_listener.local_addr().unwrap();
    let token_endpoint = format!("http://{token_addr}/token");

    let token_server = tokio::spawn(async move {
        let (mut stream, _) = token_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(req_text.contains("grant_type=authorization_code"));
        assert!(req_text.contains("code=inline-auth-code"));
        assert!(req_text.contains("code_verifier="));
        let body = r#"{"access_token":"ya29.mock","refresh_token":"1//mock-refresh-token","expires_in":3600}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        let _ = stream.shutdown().await;
    });

    let keyfile_path = tmp.path().join("inline.key.json");
    let keystore = KeyfileKeyStore::new(keyfile_path.clone(), "test-passphrase");

    // Extract the generated CSRF state from the authorization URL and exercise
    // `ensure_gdrive_credentials_for_init_with_reader` (the shared inline init OAuth entry point).
    ensure_gdrive_credentials_for_init_with_reader(
        "gdrive://bottomless-inline",
        "inline-vol",
        Some("inline-vol"),
        Some(&keystore),
        InlineOAuthParams {
            client_id: Some("mock-client-id".into()),
            client_secret: Some("mock-client-secret".into()),
            sync_macos_data_protection_keychain: false,
            no_browser: true,
            auth_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_endpoint,
            interactive: false,
            tls_policy: bottomless_core::tls::TlsPolicy::default(),
        },
        Cursor::new(Vec::<u8>::new()),
        |auth_url, redirect_uri| {
            let query = auth_url.split_once('?').map(|(_, q)| q).unwrap();
            let state = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("state="))
                .unwrap()
                .to_owned();
            let addr = redirect_uri
                .strip_prefix("http://")
                .unwrap()
                .split_once('/')
                .map(|(host_port, _)| host_port.to_owned())
                .unwrap();
            tokio::spawn(async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                let req = format!(
                    "GET /callback?state={state}&code=inline-auth-code HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut sink = Vec::new();
                let _ = stream.read_to_end(&mut sink).await;
            });
        },
    )
    .await
    .unwrap();
    token_server.await.unwrap();

    let stored = load_gdrive_credentials(&keystore, "gdrive:inline-vol").unwrap();
    assert_eq!(stored.client_id, "mock-client-id");
    assert_eq!(stored.client_secret, "mock-client-secret");
    assert_eq!(stored.refresh_token, "1//mock-refresh-token");

    // Complete Volume initialization using the persisted KeyfileKeyStore.
    let remote = Arc::new(OpenDalRemoteStore::from_uri("memory://").unwrap());
    let clock = SystemClock::new();
    let init_res = init_volume(
        InitOptions {
            name: "inline-vol".into(),
            remote_uri: "gdrive://bottomless-inline".into(),
            config_dir: Some(tmp.path().to_path_buf()),
            data_dir: Some(tmp.path().join("vol-data")),
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: false,
            key_store_config: KeyStoreConfig::Keyfile { path: keyfile_path },
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: Some("inline-vol".into()),
            tls_policy: None,
        },
        remote.as_ref(),
        Some(&keystore),
        &clock,
    )
    .await
    .unwrap();
    assert_eq!(init_res.name, "inline-vol");
    assert!(Path::new(&init_res.config_path).exists());
}

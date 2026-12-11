use std::path::PathBuf;
use std::process::Command;

use bottomless_cli::fskit::{
    ExtensionStatus, FSKIT_EXTENSION_BUNDLE_ID_SUFFIX, FskitMountArgsSpec, HostPlatform,
    SelectedBackend, build_fskit_mount_args, extract_file_remote_dir, is_launchservices_invocation,
    parse_macos_major_version, parse_pluginkit_extension_status, resolve_requested_backend,
    select_mount_backend,
};
use bottomless_core::config::MountBackend;
use bottomless_core::macos_sandbox::EntitlementPreflight;

fn bottomless_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottomless")
}

#[test]
fn select_mount_backend_covers_full_platform_entitlement_and_extension_matrix() {
    let ready_ent = EntitlementPreflight::Ready {
        app_group_id: "TEAM123456.bottomless".to_string(),
        keychain_group: "TEAM123456.bottomless".to_string(),
    };
    let missing_ent = EntitlementPreflight::MissingEntitlements("unsigned cargo build".to_string());
    let enabled_ext = ExtensionStatus::Enabled {
        bundle_id: "com.spiritledsoftware.bottomless.BottomlessFS".to_string(),
    };
    let disabled_ext = ExtensionStatus::InstalledDisabled {
        bundle_id: "com.spiritledsoftware.bottomless.BottomlessFS".to_string(),
    };
    let missing_ext = ExtensionStatus::NotInstalled;

    // Linux: Auto & Fuse -> Fuse (no fallback note); Fskit -> clear error.
    let linux_auto = select_mount_backend(
        MountBackend::Auto,
        HostPlatform::Linux,
        &EntitlementPreflight::UnsupportedPlatform,
        &missing_ext,
    )
    .unwrap();
    assert_eq!(linux_auto.backend, SelectedBackend::Fuse);
    assert!(linux_auto.fallback_reason.is_none());

    let linux_fuse = select_mount_backend(
        MountBackend::Fuse,
        HostPlatform::Linux,
        &EntitlementPreflight::UnsupportedPlatform,
        &missing_ext,
    )
    .unwrap();
    assert_eq!(linux_fuse.backend, SelectedBackend::Fuse);
    assert!(linux_fuse.fallback_reason.is_none());

    let linux_fskit_err = select_mount_backend(
        MountBackend::Fskit,
        HostPlatform::Linux,
        &EntitlementPreflight::UnsupportedPlatform,
        &missing_ext,
    )
    .unwrap_err();
    assert!(
        linux_fskit_err.contains("macOS 27.0+"),
        "unexpected error: {linux_fskit_err}"
    );

    // macOS 26: Auto -> Fuse with fallback note; Fskit -> Err; Fuse -> Fuse.
    let mac26_auto = select_mount_backend(
        MountBackend::Auto,
        HostPlatform::Macos { major_version: 26 },
        &ready_ent,
        &enabled_ext,
    )
    .unwrap();
    assert_eq!(mac26_auto.backend, SelectedBackend::Fuse);
    assert!(mac26_auto.fallback_reason.is_some());

    let mac26_fskit_err = select_mount_backend(
        MountBackend::Fskit,
        HostPlatform::Macos { major_version: 26 },
        &ready_ent,
        &enabled_ext,
    )
    .unwrap_err();
    assert!(mac26_fskit_err.contains("26.x"));
    assert!(mac26_fskit_err.contains("--backend fuse"));

    // macOS 27 + entitled + enabled: Auto & Fskit -> Fskit; Fuse -> Fuse.
    let mac27_auto = select_mount_backend(
        MountBackend::Auto,
        HostPlatform::Macos { major_version: 27 },
        &ready_ent,
        &enabled_ext,
    )
    .unwrap();
    assert_eq!(mac27_auto.backend, SelectedBackend::Fskit);
    assert!(mac27_auto.fallback_reason.is_none());

    let mac27_fskit = select_mount_backend(
        MountBackend::Fskit,
        HostPlatform::Macos { major_version: 27 },
        &ready_ent,
        &enabled_ext,
    )
    .unwrap();
    assert_eq!(mac27_fskit.backend, SelectedBackend::Fskit);
    assert!(mac27_fskit.fallback_reason.is_none());

    let mac27_fuse = select_mount_backend(
        MountBackend::Fuse,
        HostPlatform::Macos { major_version: 27 },
        &ready_ent,
        &enabled_ext,
    )
    .unwrap();
    assert_eq!(mac27_fuse.backend, SelectedBackend::Fuse);
    assert!(mac27_fuse.fallback_reason.is_none());

    // macOS 27 + unbundled binary: Auto -> Fuse with fallback note; Fskit -> Err pointing to .app.
    let mac27_unbundled_auto = select_mount_backend(
        MountBackend::Auto,
        HostPlatform::Macos { major_version: 27 },
        &missing_ent,
        &enabled_ext,
    )
    .unwrap();
    assert_eq!(mac27_unbundled_auto.backend, SelectedBackend::Fuse);
    assert!(
        mac27_unbundled_auto
            .fallback_reason
            .as_deref()
            .unwrap_or("")
            .contains("/Applications/Bottomless.app/Contents/MacOS/bottomless")
    );

    let mac27_unbundled_fskit = select_mount_backend(
        MountBackend::Fskit,
        HostPlatform::Macos { major_version: 27 },
        &missing_ent,
        &enabled_ext,
    )
    .unwrap_err();
    assert!(
        mac27_unbundled_fskit.contains("/Applications/Bottomless.app/Contents/MacOS/bottomless")
    );
    assert!(mac27_unbundled_fskit.contains("bottomless doctor"));

    // macOS 27 + entitled + disabled extension: Auto -> Fuse; Fskit -> Err.
    let mac27_disabled_auto = select_mount_backend(
        MountBackend::Auto,
        HostPlatform::Macos { major_version: 27 },
        &ready_ent,
        &disabled_ext,
    )
    .unwrap();
    assert_eq!(mac27_disabled_auto.backend, SelectedBackend::Fuse);
    assert!(mac27_disabled_auto.fallback_reason.is_some());

    let mac27_disabled_fskit = select_mount_backend(
        MountBackend::Fskit,
        HostPlatform::Macos { major_version: 27 },
        &ready_ent,
        &disabled_ext,
    )
    .unwrap_err();
    assert!(mac27_disabled_fskit.contains("disabled"));

    // macOS 27 + entitled + missing extension: Auto -> Fuse; Fskit -> Err.
    let mac27_missing_auto = select_mount_backend(
        MountBackend::Auto,
        HostPlatform::Macos { major_version: 27 },
        &ready_ent,
        &missing_ext,
    )
    .unwrap();
    assert_eq!(mac27_missing_auto.backend, SelectedBackend::Fuse);
    assert!(mac27_missing_auto.fallback_reason.is_some());

    let mac27_missing_fskit = select_mount_backend(
        MountBackend::Fskit,
        HostPlatform::Macos { major_version: 27 },
        &ready_ent,
        &missing_ext,
    )
    .unwrap_err();
    assert!(mac27_missing_fskit.contains("not installed"));

    // Precedence helper: CLI > Volume > App > Auto.
    assert_eq!(
        resolve_requested_backend(
            Some(MountBackend::Fuse),
            Some(MountBackend::Fskit),
            Some(MountBackend::Auto),
        ),
        MountBackend::Fuse
    );
    assert_eq!(
        resolve_requested_backend(None, Some(MountBackend::Fskit), Some(MountBackend::Fuse)),
        MountBackend::Fskit
    );
    assert_eq!(
        resolve_requested_backend(None, None, Some(MountBackend::Fuse)),
        MountBackend::Fuse
    );
    assert_eq!(
        resolve_requested_backend(None, None, None),
        MountBackend::Auto
    );
}

#[test]
fn build_fskit_mount_args_matches_contract_and_never_leaks_secrets() {
    let remote_dir = extract_file_remote_dir("file:///Users/alice/remotes/dev");
    assert_eq!(remote_dir, Some(PathBuf::from("/Users/alice/remotes/dev")));
    assert_eq!(extract_file_remote_dir("s3://example/prefix"), None);

    let spec = FskitMountArgsSpec {
        volume_name: "dev".to_string(),
        data_dir: PathBuf::from("/Users/alice/Library/Application Support/bottomless/volumes/dev"),
        mountpoint: PathBuf::from("/Users/alice/bottomless/dev"),
        config_path: PathBuf::from(
            "/Users/alice/Library/Application Support/bottomless/config.toml",
        ),
        app_group_id: "TEAM123456.bottomless".to_string(),
        keychain_group: "TEAM123456.bottomless.keychain".to_string(),
        file_remote_dir: remote_dir,
        bootstrap_id: Some("deadbeef".to_string()),
        read_only: true,
    };

    let args = build_fskit_mount_args(&spec).unwrap();
    assert_eq!(args[0], "-F");
    assert_eq!(args[1], "-t");
    assert_eq!(args[2], "bottomless");
    assert_eq!(args[3], "-o");

    let tokens: Vec<&str> = args[4].split(',').collect();
    assert!(tokens.contains(&"v=dev"));
    assert!(tokens.contains(&"c=/Users/alice/Library/Application Support/bottomless/config.toml"));
    assert!(tokens.contains(&"g=TEAM123456.bottomless"));
    assert!(tokens.contains(&"k=TEAM123456.bottomless.keychain"));
    assert!(tokens.contains(&"m=/Users/alice/bottomless/dev"));
    assert!(tokens.contains(&"r=/Users/alice/remotes/dev"));
    assert!(tokens.contains(&"b=deadbeef"));
    assert!(
        !tokens.iter().any(|t| t.starts_with("n=")),
        "bootstrap nonce must never appear in mount -F argv (ADR-0011): {:?}",
        args
    );
    assert!(tokens.contains(&"rdonly"));
    assert_eq!(
        args[5],
        "/Users/alice/Library/Application Support/bottomless/volumes/dev"
    );
    assert_eq!(args[6], "/Users/alice/bottomless/dev");

    // Verify no secret-key field names or nonce tokens ever appear in mount argv.
    let joined = args.join(" ");
    for forbidden in [
        "bkey1",
        "AWS_SECRET_ACCESS_KEY",
        "master_key",
        "refresh_token",
        "passphrase",
        "n=",
    ] {
        assert!(
            !joined.contains(forbidden),
            "mount argv must never contain secret token '{forbidden}': {joined}"
        );
    }

    // Without bootstrap, file remote, or readonly: those tokens are omitted cleanly.
    let minimal = FskitMountArgsSpec {
        volume_name: "cloud".to_string(),
        data_dir: PathBuf::from("/tmp/data"),
        mountpoint: PathBuf::from("/tmp/mnt"),
        config_path: PathBuf::from("/tmp/config.toml"),
        app_group_id: "TEAM123456.bottomless".to_string(),
        keychain_group: "TEAM123456.bottomless".to_string(),
        file_remote_dir: None,
        bootstrap_id: None,
        read_only: false,
    };
    let min_args = build_fskit_mount_args(&minimal).unwrap();
    let min_tokens: Vec<&str> = min_args[4].split(',').collect();
    assert!(min_tokens.contains(&"v=cloud"));
    assert!(min_tokens.contains(&"g=TEAM123456.bottomless"));
    assert!(min_tokens.contains(&"k=TEAM123456.bottomless"));
    assert!(!min_tokens.iter().any(|t| t.starts_with("r=")));
    assert!(!min_tokens.iter().any(|t| t.starts_with("b=")));
    assert!(!min_tokens.iter().any(|t| t.starts_with("n=")));
    assert!(!min_tokens.contains(&"rdonly"));
}

#[test]
fn launchservices_invocation_detection_rules() {
    assert!(is_launchservices_invocation(
        &[
            "/Applications/Bottomless.app/Contents/MacOS/bottomless".into(),
            "-psn_0_987654".into()
        ],
        true,
        true,
    ));
    assert!(is_launchservices_invocation(
        &["/Applications/Bottomless.app/Contents/MacOS/bottomless".into()],
        false,
        false,
    ));
    assert!(!is_launchservices_invocation(
        &["bottomless".into()],
        true,
        true,
    ));
    assert!(!is_launchservices_invocation(
        &["bottomless".into()],
        false,
        true,
    ));
    assert!(!is_launchservices_invocation(
        &["bottomless".into(), "status".into(), "dev".into()],
        false,
        false,
    ));
}

#[test]
fn pluginkit_extension_status_parsing() {
    let enabled_out = "\
+    com.spiritledsoftware.bottomless.BottomlessFS(1.0)\tUUID-1\t/Applications/Bottomless.app/Contents/Extensions/BottomlessFS.appex
";
    assert_eq!(
        parse_pluginkit_extension_status(enabled_out, FSKIT_EXTENSION_BUNDLE_ID_SUFFIX),
        ExtensionStatus::Enabled {
            bundle_id: "com.spiritledsoftware.bottomless.BottomlessFS".to_string()
        }
    );

    let disabled_out = "\
-    com.spiritledsoftware.bottomless.BottomlessFS(1.0)\tUUID-1\t/Applications/Bottomless.app/Contents/Extensions/BottomlessFS.appex
";
    assert_eq!(
        parse_pluginkit_extension_status(disabled_out, FSKIT_EXTENSION_BUNDLE_ID_SUFFIX),
        ExtensionStatus::InstalledDisabled {
            bundle_id: "com.spiritledsoftware.bottomless.BottomlessFS".to_string()
        }
    );

    let absent_out = "\
+    com.apple.filesystems.exfat(1.0)\tUUID-2\t/System/Library/ExtensionKit/Extensions/exfat.appex
";
    assert_eq!(
        parse_pluginkit_extension_status(absent_out, FSKIT_EXTENSION_BUNDLE_ID_SUFFIX),
        ExtensionStatus::NotInstalled
    );

    assert_eq!(parse_macos_major_version("27.0.1"), Some(27));
    assert_eq!(parse_macos_major_version("26.4"), Some(26));
    assert_eq!(parse_macos_major_version("invalid"), None);
}

#[test]
fn cli_doctor_exits_cleanly_with_structured_diagnostics() {
    let output = Command::new(bottomless_bin())
        .arg("doctor")
        .output()
        .expect("failed to execute `bottomless doctor`");

    assert!(
        output.status.success(),
        "`bottomless doctor` failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Bottomless Doctor"), "stdout:\n{stdout}");
    assert!(stdout.contains("Platform:"), "stdout:\n{stdout}");
    assert!(stdout.contains("Entitlements:"), "stdout:\n{stdout}");
    assert!(stdout.contains("FSKit Extension:"), "stdout:\n{stdout}");
    assert!(stdout.contains("App Group IPC:"), "stdout:\n{stdout}");
    assert!(stdout.contains("FUSE Fallback:"), "stdout:\n{stdout}");
    assert!(stdout.contains("Auto Backend:"), "stdout:\n{stdout}");
}

#[test]
fn cli_service_template_macos_with_fskit_backend_renders_valid_xml() {
    let output = Command::new(bottomless_bin())
        .args([
            "service",
            "template",
            "--platform",
            "macos",
            "--volume",
            "work",
            "--mountpoint",
            "/Users/alice/bottomless/work",
            "--binary",
            "/Applications/Bottomless.app/Contents/MacOS/bottomless",
            "--backend",
            "fskit",
        ])
        .output()
        .expect("failed to execute `bottomless service template`");

    assert!(
        output.status.success(),
        "`bottomless service template` failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(
        stdout.contains("<string>/Applications/Bottomless.app/Contents/MacOS/bottomless</string>")
    );
    assert!(stdout.contains("<string>--backend</string>"));
    assert!(stdout.contains("<string>fskit</string>"));
    assert!(stdout.contains("<key>RunAtLoad</key>\n    <true/>"));
    assert!(stdout.contains(
        "<key>KeepAlive</key>\n    <dict>\n        <key>SuccessfulExit</key>\n        <false/>\n    </dict>"
    ));
    assert!(stdout.contains("</plist>"));

    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = Command::new("plutil")
            .args(["-lint", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn plutil -lint -");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdout.as_bytes())
            .unwrap();
        let lint = child.wait_with_output().unwrap();
        assert!(
            lint.status.success(),
            "plutil -lint rejected plist:\nstdout: {}\nstderr: {}\nplist:\n{stdout}",
            String::from_utf8_lossy(&lint.stdout),
            String::from_utf8_lossy(&lint.stderr)
        );
    }
}

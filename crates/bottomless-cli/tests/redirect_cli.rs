use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use bottomless_core::config::{
    AppConfig, HydrationConfig, KeyStoreConfig, PlatformPaths, RedirectConfig, VolumeConfig,
};
use bottomless_core::crypto::VolumeId;
use bottomless_core::vfs::CasePolicy;
use tempfile::tempdir;

fn bottomless_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottomless")
}

fn write_test_config(data_dir: &Path, volume_id: VolumeId) -> AppConfig {
    let mut cfg = AppConfig {
        hydration: Some(HydrationConfig {
            adaptive_read_around: true,
            sibling_prefetch: false,
            read_around_max_span_bytes: 8 * 1024 * 1024,
        }),
        ..Default::default()
    };
    cfg.volumes.insert(
        "dev".to_owned(),
        VolumeConfig {
            volume_id,
            remote_uri: "memory://".to_owned(),
            data_dir: data_dir.to_path_buf(),
            case_policy: CasePolicy::Sensitive,
            key_store: KeyStoreConfig::Env,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            default_backend: None,
            tls_policy: None,
            hydration: Some(HydrationConfig {
                adaptive_read_around: false,
                sibling_prefetch: true,
                read_around_max_span_bytes: 2 * 1024 * 1024,
            }),
            redirects: Vec::new(),
        },
    );
    cfg
}

#[test]
fn redirect_cli_add_list_remove_and_config_round_trip() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&mountpoint).unwrap();
    let volume_id = VolumeId::new_v4();
    let cfg = write_test_config(&data_dir, volume_id);
    cfg.save(&config_dir.join("config.toml")).unwrap();

    // 1. Add: creates private 0700 host target and symlink at <mountpoint>/<subdir>.
    let add = Command::new(bottomless_bin())
        .args([
            "redirect",
            "add",
            "target",
            "--volume",
            "dev",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--mountpoint",
            mountpoint.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "redirect add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    let paths = PlatformPaths::resolve_with_cache_override(
        Some(config_dir.clone()),
        None,
        Some(cache_dir.clone()),
    )
    .unwrap();
    let expected_target = paths.redirect_target_dir(&volume_id, "target");
    assert!(
        expected_target.starts_with(cache_dir.join("redirects")),
        "redirect target must live under host-local cache: {}",
        expected_target.display()
    );
    let source = mountpoint.join("target");
    let meta = fs::symlink_metadata(&source).unwrap();
    assert!(meta.file_type().is_symlink());
    assert_eq!(fs::read_link(&source).unwrap(), expected_target);
    assert!(expected_target.is_dir());
    let perms = fs::metadata(&expected_target).unwrap().permissions();
    assert_eq!(perms.mode() & 0o777, 0o700);

    // 2. Config and hydration round-trip through config.toml.
    let loaded = AppConfig::load(&config_dir.join("config.toml")).unwrap();
    assert_eq!(
        loaded.volumes["dev"].redirects,
        vec![RedirectConfig {
            subdir: "target".to_owned(),
            target: expected_target.clone(),
        }]
    );
    assert_eq!(
        loaded.effective_hydration("dev"),
        HydrationConfig {
            adaptive_read_around: false,
            sibling_prefetch: true,
            read_around_max_span_bytes: 2 * 1024 * 1024,
        }
    );
    assert_eq!(loaded.hydration, cfg.hydration);
    let toml_text = fs::read_to_string(config_dir.join("config.toml")).unwrap();
    assert!(toml_text.contains("adaptive_read_around = false"));
    assert!(toml_text.contains("read_around_max_span_bytes"));

    // 3. List --json reports the redirect as active.
    let list = Command::new(bottomless_bin())
        .args([
            "redirect",
            "list",
            "--volume",
            "dev",
            "--json",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--mountpoint",
            mountpoint.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        list.status.success(),
        "redirect list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let entries: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let arr = entries.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["volume"], "dev");
    assert_eq!(arr[0]["subdir"], "target");
    assert_eq!(arr[0]["active"], true);
    assert_eq!(
        arr[0]["target"].as_str().unwrap(),
        expected_target.to_str().unwrap()
    );

    // 4. Remove deletes the symlink and config entry.
    let remove = Command::new(bottomless_bin())
        .args([
            "redirect",
            "remove",
            "target",
            "--volume",
            "dev",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--mountpoint",
            mountpoint.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        remove.status.success(),
        "redirect remove failed: {}",
        String::from_utf8_lossy(&remove.stderr)
    );
    assert!(fs::symlink_metadata(&source).is_err());
    let after = AppConfig::load(&config_dir.join("config.toml")).unwrap();
    assert!(after.volumes["dev"].redirects.is_empty());
}

#[test]
fn redirect_cli_rejects_traversal_and_non_empty_clobber() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&mountpoint).unwrap();
    let cfg = write_test_config(&data_dir, VolumeId::new_v4());
    cfg.save(&config_dir.join("config.toml")).unwrap();

    for bad in ["../escape", "a/../../b", "/absolute", "a//b", "."] {
        let out = Command::new(bottomless_bin())
            .args([
                "redirect",
                "add",
                bad,
                "--volume",
                "dev",
                "--config-dir",
                config_dir.to_str().unwrap(),
                "--mountpoint",
                mountpoint.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "redirect add '{bad}' must fail path validation"
        );
        assert!(
            !cache_dir.exists(),
            "rejected subdir '{bad}' must not create host cache dirs"
        );
    }

    // Non-empty existing directory must not be clobbered.
    let existing = mountpoint.join("node_modules");
    fs::create_dir_all(&existing).unwrap();
    fs::write(existing.join("keep.txt"), b"precious").unwrap();
    let out = Command::new(bottomless_bin())
        .args([
            "redirect",
            "add",
            "node_modules",
            "--volume",
            "dev",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--mountpoint",
            mountpoint.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "must refuse to clobber non-empty dir"
    );
    assert!(existing.is_dir());
    assert_eq!(fs::read(existing.join("keep.txt")).unwrap(), b"precious");
    let loaded = AppConfig::load(&config_dir.join("config.toml")).unwrap();
    assert!(loaded.volumes["dev"].redirects.is_empty());

    // An existing empty directory is replaced with the symlink.
    let empty = mountpoint.join("empty_target");
    fs::create_dir_all(&empty).unwrap();
    let out = Command::new(bottomless_bin())
        .args([
            "redirect",
            "add",
            "empty_target",
            "--volume",
            "dev",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--mountpoint",
            mountpoint.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "empty dir should be replaceable: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fs::symlink_metadata(&empty)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn redirect_cli_rejects_symlink_ancestor_escape() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let mountpoint = tmp.path().join("mnt");
    let cache_dir = tmp.path().join("cache");
    let outside = tmp.path().join("outside");
    let target = tmp.path().join("host-target");
    fs::create_dir_all(&mountpoint).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&outside, mountpoint.join("link")).unwrap();
    std::os::unix::fs::symlink(&target, outside.join("target")).unwrap();

    let mut cfg = write_test_config(&data_dir, VolumeId::new_v4());
    cfg.volumes
        .get_mut("dev")
        .unwrap()
        .redirects
        .push(RedirectConfig {
            subdir: "link/target".to_owned(),
            target: target.clone(),
        });
    cfg.save(&config_dir.join("config.toml")).unwrap();

    let add = Command::new(bottomless_bin())
        .args([
            "redirect",
            "add",
            "link/target",
            "--volume",
            "dev",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--mountpoint",
            mountpoint.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !add.status.success(),
        "add must reject symlink ancestor escape"
    );
    assert!(
        !cache_dir.exists(),
        "rejected add must not create host cache"
    );
    assert_eq!(
        fs::read_link(outside.join("target")).unwrap(),
        target,
        "outside symlink must remain untouched"
    );

    let remove = Command::new(bottomless_bin())
        .args([
            "redirect",
            "remove",
            "link/target",
            "--volume",
            "dev",
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--mountpoint",
            mountpoint.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !remove.status.success(),
        "remove must reject symlink ancestor escape"
    );
    assert_eq!(
        fs::read_link(outside.join("target")).unwrap(),
        target,
        "remove must not unlink outside the mountpoint"
    );
}

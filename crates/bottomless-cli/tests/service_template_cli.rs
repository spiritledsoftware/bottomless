use std::process::Command;

fn bottomless_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bottomless")
}

#[cfg(target_os = "macos")]
fn assert_valid_plist(rendered: &str) {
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
        .write_all(rendered.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "plutil -lint rejected plist:\nstdout: {}\nstderr: {}\nplist:\n{rendered}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn service_template_embeds_xdg_config_home_on_macos_and_linux() {
    let mac_out = Command::new(bottomless_bin())
        .env("XDG_CONFIG_HOME", "/tmp/custom-xdg")
        .env_remove("BOTTOMLESS_CONFIG_DIR")
        .args([
            "service",
            "template",
            "--platform",
            "macos",
            "--volume",
            "dev",
            "--mountpoint",
            "/Users/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
            "--log-file",
            "/Users/alice/Library/Logs/dev.log",
        ])
        .output()
        .expect("run bottomless service template macos");
    assert!(
        mac_out.status.success(),
        "service template macos failed: {}",
        String::from_utf8_lossy(&mac_out.stderr)
    );
    let plist = String::from_utf8_lossy(&mac_out.stdout);
    #[cfg(target_os = "macos")]
    assert_valid_plist(&plist);
    assert!(
        plist.contains(
            "<string>--config-dir</string>\n        <string>/tmp/custom-xdg/bottomless</string>"
        ),
        "expected XDG_CONFIG_HOME config dir in plist:\n{plist}"
    );

    let linux_out = Command::new(bottomless_bin())
        .env("XDG_CONFIG_HOME", "/tmp/custom-xdg")
        .env_remove("BOTTOMLESS_CONFIG_DIR")
        .args([
            "service",
            "template",
            "--platform",
            "linux",
            "--volume",
            "dev",
            "--mountpoint",
            "/home/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
        ])
        .output()
        .expect("run bottomless service template linux");
    assert!(
        linux_out.status.success(),
        "service template linux failed: {}",
        String::from_utf8_lossy(&linux_out.stderr)
    );
    let unit = String::from_utf8_lossy(&linux_out.stdout);
    assert!(
        unit.contains("ExecStart=/usr/local/bin/bottomless mount dev /home/alice/bottomless/dev --config-dir /tmp/custom-xdg/bottomless"),
        "expected XDG_CONFIG_HOME config dir in ExecStart:\n{unit}"
    );
    assert!(
        unit.contains(
            "ExecStop=-/usr/local/bin/bottomless unmount dev --config-dir /tmp/custom-xdg/bottomless"
        ),
        "expected XDG_CONFIG_HOME config dir in ExecStop:\n{unit}"
    );
}

#[test]
fn service_template_embeds_bottomless_config_dir_with_escaping() {
    let custom_cfg = "/tmp/custom & cfg%1";

    let mac_out = Command::new(bottomless_bin())
        .env("BOTTOMLESS_CONFIG_DIR", custom_cfg)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "service",
            "template",
            "--platform",
            "macos",
            "--volume",
            "dev",
            "--mountpoint",
            "/Users/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
            "--log-file",
            "/Users/alice/Library/Logs/dev.log",
        ])
        .output()
        .expect("run bottomless service template macos");
    assert!(
        mac_out.status.success(),
        "service template macos failed: {}",
        String::from_utf8_lossy(&mac_out.stderr)
    );
    let plist = String::from_utf8_lossy(&mac_out.stdout);
    #[cfg(target_os = "macos")]
    assert_valid_plist(&plist);
    assert!(
        plist.contains(
            "<string>--config-dir</string>\n        <string>/tmp/custom &amp; cfg%1</string>"
        ),
        "expected XML-escaped BOTTOMLESS_CONFIG_DIR in plist:\n{plist}"
    );

    let linux_out = Command::new(bottomless_bin())
        .env("BOTTOMLESS_CONFIG_DIR", custom_cfg)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "service",
            "template",
            "--platform",
            "linux",
            "--volume",
            "dev",
            "--mountpoint",
            "/home/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
        ])
        .output()
        .expect("run bottomless service template linux");
    assert!(
        linux_out.status.success(),
        "service template linux failed: {}",
        String::from_utf8_lossy(&linux_out.stderr)
    );
    let unit = String::from_utf8_lossy(&linux_out.stdout);
    assert!(
        unit.contains(
            r#"ExecStart=/usr/local/bin/bottomless mount dev /home/alice/bottomless/dev --config-dir "/tmp/custom & cfg%%1""#
        ),
        "expected systemd-escaped BOTTOMLESS_CONFIG_DIR in ExecStart:\n{unit}"
    );
    assert!(
        unit.contains(
            r#"ExecStop=-/usr/local/bin/bottomless unmount dev --config-dir "/tmp/custom & cfg%%1""#
        ),
        "expected systemd-escaped BOTTOMLESS_CONFIG_DIR in ExecStop:\n{unit}"
    );
}

#[test]
fn service_template_absolutizes_relative_config_dir_flag_and_env() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let canonical_cwd = tmp
        .path()
        .canonicalize()
        .unwrap_or_else(|_| tmp.path().to_path_buf());
    let expected_flag_cfg = canonical_cwd.join("cfg");
    let expected_env_cfg = canonical_cwd.join("env-cfg");

    let mac_out = Command::new(bottomless_bin())
        .current_dir(&canonical_cwd)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("BOTTOMLESS_CONFIG_DIR")
        .args([
            "service",
            "template",
            "--platform",
            "macos",
            "--volume",
            "dev",
            "--mountpoint",
            "/Users/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
            "--log-file",
            "/Users/alice/Library/Logs/dev.log",
            "--config-dir",
            "./cfg",
        ])
        .output()
        .expect("run bottomless service template macos with relative --config-dir");
    assert!(
        mac_out.status.success(),
        "service template macos with relative --config-dir failed: {}",
        String::from_utf8_lossy(&mac_out.stderr)
    );
    let plist = String::from_utf8_lossy(&mac_out.stdout);
    #[cfg(target_os = "macos")]
    assert_valid_plist(&plist);
    assert!(
        plist.contains(&format!(
            "<string>--config-dir</string>\n        <string>{}</string>",
            expected_flag_cfg.display()
        )),
        "expected absolutized --config-dir '{}' in plist:\n{plist}",
        expected_flag_cfg.display()
    );

    let linux_out = Command::new(bottomless_bin())
        .current_dir(&canonical_cwd)
        .env_remove("XDG_CONFIG_HOME")
        .env("BOTTOMLESS_CONFIG_DIR", "./env-cfg")
        .args([
            "service",
            "template",
            "--platform",
            "linux",
            "--volume",
            "dev",
            "--mountpoint",
            "/home/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
        ])
        .output()
        .expect("run bottomless service template linux with relative BOTTOMLESS_CONFIG_DIR");
    assert!(
        linux_out.status.success(),
        "service template linux with relative BOTTOMLESS_CONFIG_DIR failed: {}",
        String::from_utf8_lossy(&linux_out.stderr)
    );
    let unit = String::from_utf8_lossy(&linux_out.stdout);
    assert!(
        unit.contains(&format!("--config-dir {}", expected_env_cfg.display())),
        "expected absolutized BOTTOMLESS_CONFIG_DIR '{}' in unit:\n{unit}",
        expected_env_cfg.display()
    );
}

#[test]
fn service_template_omits_config_dir_when_bare_default() {
    let mac_out = Command::new(bottomless_bin())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("BOTTOMLESS_CONFIG_DIR")
        .args([
            "service",
            "template",
            "--platform",
            "macos",
            "--volume",
            "dev",
            "--mountpoint",
            "/Users/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
            "--log-file",
            "/Users/alice/Library/Logs/dev.log",
        ])
        .output()
        .expect("run bottomless service template macos bare default");
    assert!(
        mac_out.status.success(),
        "service template macos bare default failed: {}",
        String::from_utf8_lossy(&mac_out.stderr)
    );
    let plist = String::from_utf8_lossy(&mac_out.stdout);
    #[cfg(target_os = "macos")]
    assert_valid_plist(&plist);
    assert!(
        !plist.contains("--config-dir"),
        "expected bare default plist to omit --config-dir:\n{plist}"
    );

    let linux_out = Command::new(bottomless_bin())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("BOTTOMLESS_CONFIG_DIR")
        .args([
            "service",
            "template",
            "--platform",
            "linux",
            "--volume",
            "dev",
            "--mountpoint",
            "/home/alice/bottomless/dev",
            "--binary",
            "/usr/local/bin/bottomless",
        ])
        .output()
        .expect("run bottomless service template linux bare default");
    assert!(
        linux_out.status.success(),
        "service template linux bare default failed: {}",
        String::from_utf8_lossy(&linux_out.stderr)
    );
    let unit = String::from_utf8_lossy(&linux_out.stdout);
    assert!(
        !unit.contains("--config-dir"),
        "expected bare default systemd unit to omit --config-dir:\n{unit}"
    );
}

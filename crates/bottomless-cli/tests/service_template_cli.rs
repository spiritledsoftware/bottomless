use std::path::Path;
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

fn run_template(
    platform: &str,
    extra_args: &[&str],
    envs: &[(&str, Option<&str>)],
    cwd: Option<&Path>,
) -> String {
    let mut cmd = Command::new(bottomless_bin());
    cmd.env_remove("XDG_CONFIG_HOME")
        .env_remove("BOTTOMLESS_CONFIG_DIR");
    for (k, v) in envs {
        match v {
            Some(val) => {
                cmd.env(k, val);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut args = vec![
        "service",
        "template",
        "--platform",
        platform,
        "--volume",
        "dev",
        "--binary",
        "/usr/local/bin/bottomless",
    ];
    if platform == "macos" {
        args.extend([
            "--mountpoint",
            "/Users/alice/bottomless/dev",
            "--log-file",
            "/Users/alice/Library/Logs/dev.log",
        ]);
    } else {
        args.extend(["--mountpoint", "/home/alice/bottomless/dev"]);
    }
    args.extend_from_slice(extra_args);

    let output = cmd
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run bottomless service template ({platform}): {e}"));
    assert!(
        output.status.success(),
        "service template ({platform}) failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rendered = String::from_utf8_lossy(&output.stdout).into_owned();
    #[cfg(target_os = "macos")]
    if platform == "macos" {
        assert_valid_plist(&rendered);
    }
    rendered
}

#[test]
fn service_template_embeds_xdg_config_home_on_macos_and_linux() {
    let envs = [("XDG_CONFIG_HOME", Some("/tmp/custom-xdg"))];

    let plist = run_template("macos", &[], &envs, None);
    assert!(
        plist.contains(
            "<string>--config-dir</string>\n        <string>/tmp/custom-xdg/bottomless</string>"
        ),
        "expected XDG_CONFIG_HOME config dir in plist:\n{plist}"
    );

    let unit = run_template("linux", &[], &envs, None);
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
fn service_template_compares_active_xdg_against_target_platform_default() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let fake_home = tmp.path().to_str().unwrap();
    let xdg_dot_config = tmp.path().join(".config");
    let expected_cfg = xdg_dot_config.join("bottomless");
    let envs = [
        ("HOME", Some(fake_home)),
        ("XDG_CONFIG_HOME", Some(xdg_dot_config.to_str().unwrap())),
    ];

    // On macOS target, $HOME/.config/bottomless differs from ~/Library/Application Support/bottomless.
    let plist = run_template("macos", &[], &envs, None);
    assert!(
        plist.contains(&format!(
            "<string>--config-dir</string>\n        <string>{}</string>",
            expected_cfg.display()
        )),
        "expected XDG_CONFIG_HOME=$HOME/.config to embed --config-dir on macOS target:\n{plist}"
    );

    // On Linux target, $HOME/.config/bottomless equals Linux's bare default, so omit --config-dir.
    let unit = run_template("linux", &[], &envs, None);
    assert!(
        !unit.contains("--config-dir"),
        "expected XDG_CONFIG_HOME=$HOME/.config to omit --config-dir on Linux target:\n{unit}"
    );
}

#[test]
fn service_template_embeds_bottomless_config_dir_with_escaping() {
    let envs = [("BOTTOMLESS_CONFIG_DIR", Some("/tmp/custom & cfg%1"))];

    let plist = run_template("macos", &[], &envs, None);
    assert!(
        plist.contains(
            "<string>--config-dir</string>\n        <string>/tmp/custom &amp; cfg%1</string>"
        ),
        "expected XML-escaped BOTTOMLESS_CONFIG_DIR in plist:\n{plist}"
    );

    let unit = run_template("linux", &[], &envs, None);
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
fn service_template_absolutizes_and_normalizes_relative_config_dir_on_both_platforms() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let canonical_root = tmp
        .path()
        .canonicalize()
        .unwrap_or_else(|_| tmp.path().to_path_buf());
    let subdir = canonical_root.join("nested");
    std::fs::create_dir_all(&subdir).expect("create nested cwd");

    let expected_cur = subdir.join("cfg");
    let expected_parent = canonical_root.join("cfg");
    let expected_env_cur = subdir.join("env-cfg");
    let expected_env_parent = canonical_root.join("env-cfg");

    for (flag_val, expected) in [("./cfg", &expected_cur), ("../cfg", &expected_parent)] {
        let plist = run_template("macos", &["--config-dir", flag_val], &[], Some(&subdir));
        assert!(
            plist.contains(&format!(
                "<string>--config-dir</string>\n        <string>{}</string>",
                expected.display()
            )),
            "expected normalized --config-dir '{}' for '{flag_val}' in plist:\n{plist}",
            expected.display()
        );
        assert!(
            !plist.contains(".."),
            "plist must not retain unnormalized '..' for '{flag_val}':\n{plist}"
        );

        let unit = run_template("linux", &["--config-dir", flag_val], &[], Some(&subdir));
        assert!(
            unit.contains(&format!("--config-dir {}", expected.display())),
            "expected normalized --config-dir '{}' for '{flag_val}' in unit:\n{unit}",
            expected.display()
        );
        assert!(
            !unit.contains(".."),
            "unit must not retain unnormalized '..' for '{flag_val}':\n{unit}"
        );
    }

    for (env_val, expected) in [
        ("./env-cfg", &expected_env_cur),
        ("../env-cfg", &expected_env_parent),
    ] {
        let envs = [("BOTTOMLESS_CONFIG_DIR", Some(env_val))];
        let plist = run_template("macos", &[], &envs, Some(&subdir));
        assert!(
            plist.contains(&format!(
                "<string>--config-dir</string>\n        <string>{}</string>",
                expected.display()
            )),
            "expected normalized BOTTOMLESS_CONFIG_DIR '{}' for '{env_val}' in plist:\n{plist}",
            expected.display()
        );

        let unit = run_template("linux", &[], &envs, Some(&subdir));
        assert!(
            unit.contains(&format!("--config-dir {}", expected.display())),
            "expected normalized BOTTOMLESS_CONFIG_DIR '{}' for '{env_val}' in unit:\n{unit}",
            expected.display()
        );
    }
}

#[test]
fn service_template_omits_config_dir_when_bare_default() {
    let plist = run_template("macos", &[], &[], None);
    assert!(
        !plist.contains("--config-dir"),
        "expected bare default plist to omit --config-dir:\n{plist}"
    );

    let unit = run_template("linux", &[], &[], None);
    assert!(
        !unit.contains("--config-dir"),
        "expected bare default systemd unit to omit --config-dir:\n{unit}"
    );
}

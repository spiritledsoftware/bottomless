use std::path::{Path, PathBuf};

use bottomless_core::config::MountBackend;
use clap::ValueEnum;

/// Target service manager platform for `bottomless service template`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServicePlatform {
    /// macOS LaunchAgent (`launchd` plist)
    Macos,
    /// Linux user service (`systemd --user` unit)
    Linux,
}

/// Parameters for rendering a ready-to-install service definition for a single Volume.
///
/// Contains zero secrets: Volume master keys and provider credentials are loaded at runtime
/// from the configured `KeyStore` (OS keychain by default).
#[derive(Debug, Clone)]
pub struct ServiceTemplateOptions {
    pub platform: ServicePlatform,
    pub volume: String,
    pub mountpoint: PathBuf,
    pub binary: PathBuf,
    pub log_file: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub readonly: bool,
    pub backend: Option<MountBackend>,
}

/// Return the host OS's [`ServicePlatform`] (used to compute the host's bare default config dir).
pub fn host_service_platform() -> ServicePlatform {
    #[cfg(target_os = "macos")]
    {
        ServicePlatform::Macos
    }
    #[cfg(not(target_os = "macos"))]
    {
        ServicePlatform::Linux
    }
}

/// Compute the bare platform default configuration directory for a given platform
/// (without `XDG_CONFIG_HOME`, `BOTTOMLESS_CONFIG_DIR`, or `--config-dir` overrides).
pub fn bare_default_config_dir_for_platform(
    platform: ServicePlatform,
    home: Option<&Path>,
) -> Option<PathBuf> {
    let home = home.filter(|p| !p.as_os_str().is_empty())?;
    match platform {
        ServicePlatform::Macos => Some(
            home.join("Library")
                .join("Application Support")
                .join("bottomless"),
        ),
        ServicePlatform::Linux => Some(home.join(".config").join("bottomless")),
    }
}

fn absolutize_with_base(path: &Path, cwd: Option<&Path>) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("config-dir path must not be empty".to_string());
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let base = cwd.ok_or_else(|| {
            format!(
                "cannot absolutize relative config-dir '{}' without a current directory",
                path.display()
            )
        })?;
        if !base.is_absolute() {
            return Err(format!(
                "current directory must be absolute: {}",
                base.display()
            ));
        }
        base.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                // Pop prior normal segments without ever popping past root/prefix.
                if matches!(
                    normalized.components().next_back(),
                    Some(std::path::Component::Normal(_))
                ) {
                    normalized.pop();
                }
            }
            std::path::Component::Prefix(p) => normalized.push(p.as_os_str()),
            std::path::Component::RootDir => normalized.push(comp.as_os_str()),
            std::path::Component::Normal(seg) => normalized.push(seg),
        }
    }
    Ok(normalized)
}

/// Determine whether `--config-dir` should be embedded in a rendered service definition,
/// returning its absolutized, lexically normalized path when needed.
///
/// Embeds `--config-dir <abs_path>` whenever:
/// - An explicit override (`--config-dir` or `BOTTOMLESS_CONFIG_DIR`) was supplied, OR
/// - `XDG_CONFIG_HOME` is active and the resolved path differs from `target_platform`'s bare
///   default config directory, OR
/// - The resolved path differs from the host's bare default config directory.
pub fn resolve_embedded_config_dir(
    resolved_config_dir: &Path,
    explicit_override: bool,
    xdg_config_home_active: bool,
    target_platform: ServicePlatform,
    home: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let abs_resolved = absolutize_with_base(resolved_config_dir, cwd)?;
    if explicit_override {
        return Ok(Some(abs_resolved));
    }
    let comparison_platform = if xdg_config_home_active {
        target_platform
    } else {
        host_service_platform()
    };
    let bare_default = bare_default_config_dir_for_platform(comparison_platform, home);
    let abs_bare_default = bare_default
        .as_deref()
        .map(|p| absolutize_with_base(p, cwd))
        .transpose()?;
    if abs_bare_default.as_deref() != Some(abs_resolved.as_path()) {
        Ok(Some(abs_resolved))
    } else {
        Ok(None)
    }
}

/// Resolve the embedded `--config-dir` using the current process environment (`HOME`,
/// `XDG_CONFIG_HOME`, and `current_dir` only when needed for relative paths).
pub fn resolve_embedded_config_dir_from_env(
    resolved_config_dir: &Path,
    explicit_override: bool,
    target_platform: ServicePlatform,
) -> Result<Option<PathBuf>, String> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_config_home_active = std::env::var_os("XDG_CONFIG_HOME").is_some_and(|v| !v.is_empty());
    let comparison_platform = if xdg_config_home_active {
        target_platform
    } else {
        host_service_platform()
    };
    let bare_default = bare_default_config_dir_for_platform(comparison_platform, home.as_deref());
    let needs_cwd = !resolved_config_dir.is_absolute()
        || bare_default.as_deref().is_some_and(|p| !p.is_absolute());
    let cwd = if needs_cwd {
        Some(
            std::env::current_dir()
                .map_err(|e| format!("failed to resolve current directory: {e}"))?,
        )
    } else {
        None
    };
    resolve_embedded_config_dir(
        resolved_config_dir,
        explicit_override,
        xdg_config_home_active,
        target_platform,
        home.as_deref(),
        cwd.as_deref(),
    )
}

/// Render a ready-to-install `launchd` plist or `systemd --user` unit file.
pub fn render_service_template(opts: &ServiceTemplateOptions) -> Result<String, String> {
    validate_no_control_chars("volume", &opts.volume)?;
    if opts.volume.is_empty() {
        return Err("volume name must not be empty".to_string());
    }
    validate_path("mountpoint", &opts.mountpoint)?;
    validate_path("binary", &opts.binary)?;
    if let Some(ref log_file) = opts.log_file {
        validate_path("log-file", log_file)?;
    }
    if let Some(ref cfg) = opts.config_dir {
        validate_path("config-dir", cfg)?;
    }

    if opts.platform == ServicePlatform::Linux {
        if opts.volume.ends_with('\\') {
            return Err(
                "volume must not end with a trailing backslash in systemd units".to_string(),
            );
        }
        if let Some(ref log_file) = opts.log_file
            && log_file.to_string_lossy().ends_with('\\')
        {
            return Err(
                "log-file path must not end with a trailing backslash in systemd units".to_string(),
            );
        }
    }

    match opts.platform {
        ServicePlatform::Macos => Ok(render_launchd_plist(opts)),
        ServicePlatform::Linux => Ok(render_systemd_unit(opts)),
    }
}

fn validate_no_control_chars(field: &str, value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

fn validate_path(field: &str, path: &Path) -> Result<(), String> {
    let s = path
        .to_str()
        .ok_or_else(|| format!("{field} path must be valid UTF-8: {}", path.display()))?;
    if s.is_empty() {
        return Err(format!("{field} path must not be empty"));
    }
    if !path.is_absolute() {
        return Err(format!("{field} path must be absolute: {}", path.display()));
    }
    validate_no_control_chars(field, s)
}

/// Escape XML special characters for `launchd` plist `<string>` text nodes.
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Derive a safe `launchd` label suffix from a Volume name.
///
/// Collapses consecutive `-` characters, trims leading and trailing `-`, and falls back to
/// `"volume"` if no valid label characters remain.
pub fn sanitize_launchd_label_segment(volume: &str) -> String {
    let mut out = String::with_capacity(volume.len());
    let mut prev_dash = false;
    for c in volume.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_') {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "volume".to_string()
    } else {
        out
    }
}

/// Sanitize text for interpolation inside an XML `<!-- ... -->` comment (XML 1.0 §2.5).
///
/// Guarantees `--` never appears anywhere in the output and the output never ends with `-`,
/// eliminating XML parse errors and `-->` comment breakout.
pub fn sanitize_xml_comment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch == '-' {
            if !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch);
            prev_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Quote and escape a single argument for a `systemd` `ExecStart=` / `ExecStop=` directive.
///
/// Escapes `%` as `%%` and `$` as `$$` so literal percent and dollar signs are never interpreted
/// as systemd specifiers or environment variable expansions, and wraps arguments containing
/// whitespace or shell/systemd metacharacters in double quotes with `\` and `"` backslash-escaped.
pub fn quote_systemd_arg(arg: &str) -> String {
    let specifier_safe = arg.replace('%', "%%").replace('$', "$$");
    let needs_quotes = specifier_safe.is_empty()
        || specifier_safe.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '\\' | ';' | '$' | '`' | '&' | '|' | '<' | '>' | '(' | ')' | '*'
                )
        });
    if !needs_quotes {
        return specifier_safe;
    }
    let mut out = String::with_capacity(specifier_safe.len() + 2);
    out.push('"');
    for ch in specifier_safe.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Escape a literal path value for a systemd key=value directive such as `StandardOutput=append:`.
fn escape_systemd_specifiers(value: &str) -> String {
    value.replace('%', "%%")
}

fn backend_cli_value(backend: MountBackend) -> &'static str {
    match backend {
        MountBackend::Auto => "auto",
        MountBackend::Fskit => "fskit",
        MountBackend::Fuse => "fuse",
    }
}

fn render_launchd_plist(opts: &ServiceTemplateOptions) -> String {
    let label = format!(
        "com.bottomless.mount.{}",
        sanitize_launchd_label_segment(&opts.volume)
    );

    let mut args = vec![
        opts.binary.to_string_lossy().into_owned(),
        "mount".to_string(),
        opts.volume.clone(),
        opts.mountpoint.to_string_lossy().into_owned(),
    ];
    if let Some(ref cfg) = opts.config_dir {
        args.push("--config-dir".to_string());
        args.push(cfg.to_string_lossy().into_owned());
    }
    if let Some(backend) = opts.backend {
        args.push("--backend".to_string());
        args.push(backend_cli_value(backend).to_string());
    }
    if opts.readonly {
        args.push("--readonly".to_string());
    }

    let mut program_args_xml = String::new();
    for arg in &args {
        program_args_xml.push_str("        <string>");
        program_args_xml.push_str(&escape_xml(arg));
        program_args_xml.push_str("</string>\n");
    }

    let log_xml = match opts.log_file {
        Some(ref log_file) => {
            let log_escaped = escape_xml(&log_file.to_string_lossy());
            format!(
                "    <key>StandardOutPath</key>\n    <string>{log_escaped}</string>\n    <key>StandardErrorPath</key>\n    <string>{log_escaped}</string>\n"
            )
        }
        None => String::new(),
    };
    let label_escaped = escape_xml(&label);
    let label_comment = sanitize_xml_comment(&label);
    let vol_comment = sanitize_xml_comment(&opts.volume);

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!--
  Bottomless macOS LaunchAgent for Volume '{vol_comment}'
  Zero secrets are stored in this file; credentials are loaded from the configured KeyStore.

  Install:
    cp {label_comment}.plist ~/Library/LaunchAgents/{label_comment}.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/{label_comment}.plist
-->
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label_escaped}</string>
    <key>ProgramArguments</key>
    <array>
{program_args_xml}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
{log_xml}    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#,
        vol_comment = vol_comment,
        label_comment = label_comment,
        label_escaped = label_escaped,
        program_args_xml = program_args_xml,
        log_xml = log_xml,
    )
}

fn render_systemd_unit(opts: &ServiceTemplateOptions) -> String {
    let bin = quote_systemd_arg(&opts.binary.to_string_lossy());
    let vol = quote_systemd_arg(&opts.volume);
    let mnt = quote_systemd_arg(&opts.mountpoint.to_string_lossy());

    let mut exec_start = format!("{bin} mount {vol} {mnt}");
    let mut exec_stop = format!("{bin} unmount {vol}");
    if let Some(ref cfg) = opts.config_dir {
        let cfg_q = quote_systemd_arg(&cfg.to_string_lossy());
        exec_start.push_str(&format!(" --config-dir {cfg_q}"));
        exec_stop.push_str(&format!(" --config-dir {cfg_q}"));
    }
    if let Some(backend) = opts.backend {
        exec_start.push_str(&format!(" --backend {}", backend_cli_value(backend)));
    }
    if opts.readonly {
        exec_start.push_str(" --readonly");
    }

    let log_directives = match opts.log_file {
        Some(ref log_file) => {
            let log_escaped = escape_systemd_specifiers(&log_file.to_string_lossy());
            format!("StandardOutput=append:{log_escaped}\nStandardError=append:{log_escaped}\n")
        }
        None => String::new(),
    };
    let desc_vol = escape_systemd_specifiers(&opts.volume);

    format!(
        r#"# Bottomless systemd --user unit for Volume '{vol_raw}'
# Zero secrets are stored in this file; credentials are loaded from the configured KeyStore.
#
# Install:
#   mkdir -p ~/.config/systemd/user
#   cp bottomless-{vol_raw}.service ~/.config/systemd/user/
#   systemctl --user daemon-reload
#   systemctl --user enable --now bottomless-{vol_raw}.service

[Unit]
Description=Bottomless Volume ({desc_vol})

[Service]
Type=simple
UMask=0077
ExecStart={exec_start}
ExecStop=-{exec_stop}
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
{log_directives}
[Install]
WantedBy=default.target
"#,
        vol_raw = opts.volume,
        desc_vol = desc_vol,
        exec_start = exec_start,
        exec_stop = exec_stop,
        log_directives = log_directives,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_valid_xml_comment_and_plist(rendered: &str) {
        let start = rendered
            .find("<!--")
            .expect("rendered plist must contain XML comment");
        let after_start = &rendered[start + 4..];
        let end = after_start
            .find("-->")
            .expect("rendered plist must close XML comment");
        let comment_body = &after_start[..end];
        assert!(
            !comment_body.contains("--"),
            "XML comment must not contain '--' (XML 1.0 §2.5): {comment_body:?}"
        );
        assert!(
            !comment_body.ends_with('-'),
            "XML comment must not end with '-': {comment_body:?}"
        );
        // Ensure no second stray comment terminator or injected <key> outside <dict>.
        let after_comment = &after_start[end + 3..];
        assert!(
            !after_comment.contains("-->"),
            "unexpected extra '-->' after XML comment"
        );
        assert!(
            after_comment
                .trim_start()
                .starts_with("<plist version=\"1.0\">"),
            "plist root element must immediately follow comment, got: {:?}",
            &after_comment[..after_comment.len().min(60)]
        );

        #[cfg(target_os = "macos")]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};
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
    }

    #[test]
    fn launchd_plist_escapes_xml_special_characters() {
        let opts = ServiceTemplateOptions {
            platform: ServicePlatform::Macos,
            volume: "dev & <alpha> \"v1\" 'a'".to_string(),
            mountpoint: PathBuf::from("/Users/alice/Volumes/dev & <alpha>"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: Some(PathBuf::from(
                "/Users/alice/Library/Logs/bottomless & <dev>.log",
            )),
            config_dir: Some(PathBuf::from("/Users/alice/.config/bottomless's")),
            readonly: true,
            backend: None,
        };

        let rendered = render_service_template(&opts).unwrap();
        assert_valid_xml_comment_and_plist(&rendered);
        assert!(rendered.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(rendered.contains(
            "<key>Label</key>\n    <string>com.bottomless.mount.dev-alpha-v1-a</string>"
        ));
        assert!(rendered.contains("<key>ProgramArguments</key>"));
        assert!(rendered.contains("<key>RunAtLoad</key>"));
        assert!(rendered.contains("<key>KeepAlive</key>"));
        assert!(rendered.contains("<key>StandardOutPath</key>"));
        assert!(rendered.contains("<key>StandardErrorPath</key>"));
        assert!(rendered.contains("<key>ProcessType</key>\n    <string>Interactive</string>"));
        assert!(
            rendered
                .contains("<string>dev &amp; &lt;alpha&gt; &quot;v1&quot; &apos;a&apos;</string>")
        );
        assert!(rendered.contains("<string>/Users/alice/Volumes/dev &amp; &lt;alpha&gt;</string>"));
        assert!(rendered.contains("<string>/Users/alice/.config/bottomless&apos;s</string>"));
        assert!(rendered.contains("<string>--readonly</string>"));
        assert!(rendered.contains("</plist>"));
    }

    #[test]
    fn launchd_plist_prevents_xml_comment_breakout() {
        let opts = ServiceTemplateOptions {
            platform: ServicePlatform::Macos,
            volume: "a--->b<key>Injected</key>".to_string(),
            mountpoint: PathBuf::from("/Users/alice/Volumes/dev"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: Some(PathBuf::from("/Users/alice/Library/Logs/dev.log")),
            config_dir: None,
            readonly: false,
            backend: None,
        };

        let rendered = render_service_template(&opts).unwrap();
        assert_valid_xml_comment_and_plist(&rendered);
        assert!(rendered.contains("<string>a---&gt;b&lt;key&gt;Injected&lt;/key&gt;</string>"));
        assert_eq!(sanitize_launchd_label_segment("---"), "volume");
        assert_eq!(sanitize_launchd_label_segment("--dev--vol--"), "dev-vol");
        assert_eq!(sanitize_xml_comment("foo---"), "foo");
    }

    #[test]
    fn static_launchd_plist_template_is_valid_xml() {
        let static_plist = include_str!("../../../contrib/launchd/com.bottomless.mount.plist");
        assert_valid_xml_comment_and_plist(static_plist);
    }

    #[test]
    fn systemd_unit_quotes_spaces_quotes_percents_and_dollars() {
        let opts = ServiceTemplateOptions {
            platform: ServicePlatform::Linux,
            volume: "work 100% \"main\" $VAR ${HOME}".to_string(),
            mountpoint: PathBuf::from("/home/alice/my volumes/work%1/$USER"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: Some(PathBuf::from(
                "/home/alice/.local/share/bottomless/work%1.log",
            )),
            config_dir: Some(PathBuf::from("/home/alice/.config/bottomless dir")),
            readonly: false,
            backend: None,
        };

        let rendered = render_service_template(&opts).unwrap();
        assert!(rendered.contains("[Unit]"));
        assert!(!rendered.contains("network-online.target"));
        assert!(rendered.contains("[Service]"));
        assert!(rendered.contains("UMask=0077"));
        assert!(rendered.contains("[Install]\nWantedBy=default.target"));
        assert!(rendered.contains("Restart=on-failure"));
        assert!(rendered.contains("RestartSec=5"));
        assert!(rendered.contains(
            r#"ExecStart=/usr/local/bin/bottomless mount "work 100%% \"main\" $$VAR $${HOME}" "/home/alice/my volumes/work%%1/$$USER" --config-dir "/home/alice/.config/bottomless dir""#
        ));
        assert!(rendered.contains(
            r#"ExecStop=-/usr/local/bin/bottomless unmount "work 100%% \"main\" $$VAR $${HOME}" --config-dir "/home/alice/.config/bottomless dir""#
        ));
        assert!(
            rendered
                .contains("StandardOutput=append:/home/alice/.local/share/bottomless/work%%1.log")
        );
        assert!(
            rendered
                .contains("StandardError=append:/home/alice/.local/share/bottomless/work%%1.log")
        );
    }

    #[test]
    fn systemd_unit_omits_log_directives_when_log_file_is_none() {
        let opts = ServiceTemplateOptions {
            platform: ServicePlatform::Linux,
            volume: "dev".to_string(),
            mountpoint: PathBuf::from("/home/alice/bottomless/dev"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: None,
            config_dir: None,
            readonly: false,
            backend: None,
        };

        let rendered = render_service_template(&opts).unwrap();
        assert!(!rendered.contains("StandardOutput="));
        assert!(!rendered.contains("StandardError="));
        assert!(rendered.contains("UMask=0077"));
        assert!(rendered.contains("ExecStop=-/usr/local/bin/bottomless unmount dev"));
    }

    #[test]
    fn rejects_control_chars_relative_paths_and_trailing_backslash() {
        let base = ServiceTemplateOptions {
            platform: ServicePlatform::Linux,
            volume: "dev".to_string(),
            mountpoint: PathBuf::from("/mnt/dev"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: Some(PathBuf::from("/tmp/dev.log")),
            config_dir: None,
            readonly: false,
            backend: None,
        };

        // Control chars (newline, tab, NUL)
        let mut bad_nl = base.clone();
        bad_nl.volume = "bad\nname".to_string();
        assert!(render_service_template(&bad_nl).is_err());

        let mut bad_tab = base.clone();
        bad_tab.volume = "bad\tname".to_string();
        assert!(render_service_template(&bad_tab).is_err());

        // Relative paths
        let mut rel_mnt = base.clone();
        rel_mnt.mountpoint = PathBuf::from("relative/mnt");
        assert!(render_service_template(&rel_mnt).is_err());

        let mut rel_log = base.clone();
        rel_log.log_file = Some(PathBuf::from("relative/dev.log"));
        assert!(render_service_template(&rel_log).is_err());

        // Trailing backslash in systemd directives
        let mut trail_vol = base.clone();
        trail_vol.volume = "dev\\".to_string();
        assert!(render_service_template(&trail_vol).is_err());

        let mut trail_log = base;
        trail_log.log_file = Some(PathBuf::from("/tmp/dev.log\\"));
        assert!(render_service_template(&trail_log).is_err());
    }

    #[test]
    fn resolve_embedded_config_dir_omits_bare_default_on_macos_and_linux() {
        let home = Path::new("/Users/alice");
        let host_bare =
            bare_default_config_dir_for_platform(host_service_platform(), Some(home)).unwrap();
        // When no env override is active, both macOS and Linux target templates omit --config-dir.
        assert_eq!(
            resolve_embedded_config_dir(
                &host_bare,
                false,
                false,
                ServicePlatform::Macos,
                Some(home),
                None
            )
            .unwrap(),
            None
        );
        assert_eq!(
            resolve_embedded_config_dir(
                &host_bare,
                false,
                false,
                ServicePlatform::Linux,
                Some(home),
                None
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn resolve_embedded_config_dir_embeds_when_xdg_differs_from_target_bare_default() {
        let home = Path::new("/home/alice");
        // XDG_CONFIG_HOME=$HOME/.config -> $HOME/.config/bottomless:
        // differs from macOS bare default (must embed), equals Linux bare default (omit).
        let xdg_dot_config = Path::new("/home/alice/.config/bottomless");
        assert_eq!(
            resolve_embedded_config_dir(
                xdg_dot_config,
                false,
                true,
                ServicePlatform::Macos,
                Some(home),
                None
            )
            .unwrap(),
            Some(PathBuf::from("/home/alice/.config/bottomless"))
        );
        assert_eq!(
            resolve_embedded_config_dir(
                xdg_dot_config,
                false,
                true,
                ServicePlatform::Linux,
                Some(home),
                None
            )
            .unwrap(),
            None
        );

        // Custom XDG_CONFIG_HOME=/tmp/custom-xdg differs from both macOS and Linux bare defaults.
        let custom_xdg = Path::new("/tmp/custom-xdg/bottomless");
        assert_eq!(
            resolve_embedded_config_dir(
                custom_xdg,
                false,
                true,
                ServicePlatform::Macos,
                Some(home),
                None
            )
            .unwrap(),
            Some(PathBuf::from("/tmp/custom-xdg/bottomless"))
        );
        assert_eq!(
            resolve_embedded_config_dir(
                custom_xdg,
                false,
                true,
                ServicePlatform::Linux,
                Some(home),
                None
            )
            .unwrap(),
            Some(PathBuf::from("/tmp/custom-xdg/bottomless"))
        );
    }

    #[test]
    fn resolve_embedded_config_dir_embeds_explicit_override_and_normalizes_relative_paths() {
        let home = Path::new("/Users/alice");
        let mac_bare =
            bare_default_config_dir_for_platform(ServicePlatform::Macos, Some(home)).unwrap();
        // Explicit override equal to bare default is still embedded.
        assert_eq!(
            resolve_embedded_config_dir(
                &mac_bare,
                true,
                false,
                ServicePlatform::Macos,
                Some(home),
                None
            )
            .unwrap(),
            Some(mac_bare)
        );

        // Relative --config-dir ./cfg and ../cfg are absolutized and lexically normalized.
        let cwd = Path::new("/Users/alice/workspace/sub");
        assert_eq!(
            resolve_embedded_config_dir(
                Path::new("./cfg"),
                true,
                false,
                ServicePlatform::Macos,
                Some(home),
                Some(cwd)
            )
            .unwrap(),
            Some(PathBuf::from("/Users/alice/workspace/sub/cfg"))
        );
        assert_eq!(
            resolve_embedded_config_dir(
                Path::new("../cfg"),
                true,
                false,
                ServicePlatform::Linux,
                Some(home),
                Some(cwd)
            )
            .unwrap(),
            Some(PathBuf::from("/Users/alice/workspace/cfg"))
        );
        // Never pops past root.
        assert_eq!(
            resolve_embedded_config_dir(
                Path::new("../../../../../../etc/bottomless"),
                true,
                false,
                ServicePlatform::Linux,
                Some(home),
                Some(cwd)
            )
            .unwrap(),
            Some(PathBuf::from("/etc/bottomless"))
        );

        // Relative XDG_CONFIG_HOME is also absolutized and normalized.
        assert_eq!(
            resolve_embedded_config_dir(
                Path::new("../xdg/bottomless"),
                false,
                true,
                ServicePlatform::Macos,
                Some(home),
                Some(cwd)
            )
            .unwrap(),
            Some(PathBuf::from("/Users/alice/workspace/xdg/bottomless"))
        );

        // Missing HOME (bare_default = None) still embeds the resolved path.
        assert_eq!(
            resolve_embedded_config_dir(
                Path::new("/tmp/custom-cfg"),
                false,
                true,
                ServicePlatform::Macos,
                None,
                None
            )
            .unwrap(),
            Some(PathBuf::from("/tmp/custom-cfg"))
        );

        // Rejects empty path and non-absolute cwd cleanly.
        assert!(
            resolve_embedded_config_dir(
                Path::new(""),
                true,
                false,
                ServicePlatform::Macos,
                Some(home),
                Some(cwd)
            )
            .is_err()
        );
        assert!(
            resolve_embedded_config_dir(
                Path::new("./cfg"),
                true,
                false,
                ServicePlatform::Macos,
                Some(home),
                Some(Path::new("relative/cwd"))
            )
            .is_err()
        );
    }
}

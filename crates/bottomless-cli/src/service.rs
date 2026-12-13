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

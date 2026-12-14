use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command as ProcessCommand;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use bottomless_core::config::{AppConfig, MountBackend, PlatformPaths};
use bottomless_core::ipc::{IpcClient, IpcRequest, StatusReport};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::fskit::probe_live_ipc_socket;
use crate::paths::{absolutize_with_cwd, prepare_mountpoint};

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

/// Detect the current host's supported service manager platform, returning an explicit error on
/// unsupported operating systems (such as Windows).
pub fn detect_current_service_platform() -> Result<ServicePlatform, String> {
    #[cfg(target_os = "macos")]
    {
        Ok(ServicePlatform::Macos)
    }
    #[cfg(target_os = "linux")]
    {
        Ok(ServicePlatform::Linux)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(format!(
            "service management is only supported on macOS (launchd) and Linux (systemd --user), not '{}'",
            std::env::consts::OS
        ))
    }
}

/// Canonical macOS `launchd` label for a Volume (`com.bottomless.mount.<sanitized>`).
pub fn launchd_label(volume: &str) -> String {
    format!(
        "com.bottomless.mount.{}",
        sanitize_launchd_label_segment(volume)
    )
}

/// Canonical Linux `systemd --user` unit filename for a Volume (`bottomless-<sanitized>.service`).
pub fn systemd_unit_name(volume: &str) -> String {
    format!(
        "bottomless-{}.service",
        sanitize_launchd_label_segment(volume)
    )
}

/// Compute the target service definition path for a Volume on the given platform.
pub fn service_definition_path(
    platform: ServicePlatform,
    volume: &str,
    home: &Path,
    xdg_config_home: Option<&Path>,
) -> PathBuf {
    match platform {
        ServicePlatform::Macos => home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", launchd_label(volume))),
        ServicePlatform::Linux => {
            let base = xdg_config_home
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| home.join(".config"));
            base.join("systemd")
                .join("user")
                .join(systemd_unit_name(volume))
        }
    }
}

/// Resolve the host's service definition path from `HOME` and `XDG_CONFIG_HOME`.
pub fn service_definition_path_from_env(
    platform: ServicePlatform,
    volume: &str,
) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "unable to determine HOME directory".to_string())?;
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    Ok(service_definition_path(
        platform,
        volume,
        &home,
        xdg.as_deref(),
    ))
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
    let label = launchd_label(&opts.volume);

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
    let unit_name = systemd_unit_name(&opts.volume);

    format!(
        r#"# Bottomless systemd --user unit for Volume '{vol_raw}'
# Zero secrets are stored in this file; credentials are loaded from the configured KeyStore.
#
# Install:
#   mkdir -p ~/.config/systemd/user
#   cp {unit_name} ~/.config/systemd/user/
#   systemctl --user daemon-reload
#   systemctl --user enable --now {unit_name}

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
        unit_name = unit_name,
        desc_vol = desc_vol,
        exec_start = exec_start,
        exec_stop = exec_stop,
        log_directives = log_directives,
    )
}

/// Parameters for `bottomless service install`.
#[derive(Debug, Clone)]
pub struct ServiceInstallOptions {
    pub volume: String,
    pub mountpoint: Option<PathBuf>,
    pub binary: Option<PathBuf>,
    pub log_file: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub readonly: bool,
    pub backend: Option<MountBackend>,
}

/// Result returned after installing and loading a service definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInstallResult {
    pub volume: String,
    pub platform: String,
    pub service_name: String,
    pub definition_path: PathBuf,
    pub mountpoint: PathBuf,
}

/// Result returned after uninstalling a service definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceUninstallResult {
    pub volume: String,
    pub platform: String,
    pub service_name: String,
    pub definition_path: PathBuf,
    pub removed_definition: bool,
}

/// Live and configured service status for a single Volume (`bottomless service status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusReport {
    pub volume: String,
    pub platform: String,
    pub service_name: String,
    pub definition_path: PathBuf,
    pub installed: bool,
    pub enabled: Option<bool>,
    pub active: bool,
    pub state: String,
    pub pid: Option<u32>,
    pub last_exit_code: Option<i32>,
    pub ipc_live: bool,
    pub ipc_socket: Option<PathBuf>,
    pub mountpoint: Option<String>,
}

/// Parsed fields from `launchctl print gui/<uid>/<label>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LaunchctlPrintInfo {
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub last_exit_code: Option<i32>,
    pub active: bool,
}

/// Parse `launchctl print gui/<uid>/<label>` output into structured service status fields.
pub fn parse_launchctl_print(output: &str) -> LaunchctlPrintInfo {
    let mut info = LaunchctlPrintInfo::default();
    let mut active_count: u32 = 0;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("state =") {
            let val = rest.trim();
            if !val.is_empty() {
                info.state = Some(val.to_string());
                if val.eq_ignore_ascii_case("running") {
                    info.active = true;
                }
            }
        } else if let Some(rest) = line.strip_prefix("pid =") {
            if let Ok(pid) = rest.trim().parse::<u32>()
                && pid > 0
            {
                info.pid = Some(pid);
                info.active = true;
            }
        } else if let Some(rest) = line.strip_prefix("last exit code =") {
            let val = rest.trim();
            if let Ok(code) = val.parse::<i32>() {
                info.last_exit_code = Some(code);
            }
        } else if let Some(rest) = line.strip_prefix("active count =")
            && let Ok(count) = rest.trim().parse::<u32>()
        {
            active_count = count;
        }
    }

    if active_count > 0 {
        info.active = true;
    }

    info
}

/// Parse `launchctl print-disabled gui/<uid>` output for a specific `label`.
///
/// Returns:
/// - `Some(true)` if the label is explicitly enabled (`=> enabled` or `=> false`),
/// - `Some(false)` if the label is explicitly disabled (`=> disabled` or `=> true`),
/// - `None` if the label does not appear in the disabled-override table.
pub fn parse_launchctl_disabled(output: &str, label: &str) -> Option<bool> {
    let quoted_target = format!("\"{label}\"");
    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some((lhs, rhs)) = line.split_once("=>") else {
            continue;
        };
        let key = lhs.trim();
        if key != quoted_target && key != label {
            continue;
        }
        let val = rhs.trim().trim_end_matches(';').trim();
        return match val {
            "enabled" | "false" => Some(true),
            "disabled" | "true" => Some(false),
            _ => None,
        };
    }
    None
}

/// Parsed fields from `systemctl --user show --property=... <unit>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SystemctlShowInfo {
    pub load_state: Option<String>,
    pub unit_file_state: Option<String>,
    pub active_state: Option<String>,
    pub sub_state: Option<String>,
    pub main_pid: Option<u32>,
    pub exec_main_status: Option<i32>,
}

impl SystemctlShowInfo {
    pub fn is_enabled(&self) -> Option<bool> {
        match self.unit_file_state.as_deref() {
            Some("enabled" | "enabled-runtime" | "static" | "indirect" | "alias") => Some(true),
            Some("disabled" | "masked" | "masked-runtime") => Some(false),
            _ => None,
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.active_state.as_deref(),
            Some("active" | "reloading" | "activating")
        )
    }
}

/// Parse `Key=Value` lines emitted by `systemctl --user show`.
pub fn parse_systemctl_show(output: &str) -> SystemctlShowInfo {
    let mut info = SystemctlShowInfo::default();
    for raw_line in output.lines() {
        let Some((key, val)) = raw_line.trim().split_once('=') else {
            continue;
        };
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key.trim() {
            "LoadState" => info.load_state = Some(val.to_string()),
            "UnitFileState" => info.unit_file_state = Some(val.to_string()),
            "ActiveState" => info.active_state = Some(val.to_string()),
            "SubState" => info.sub_state = Some(val.to_string()),
            "MainPID" => {
                if let Ok(pid) = val.parse::<u32>()
                    && pid > 0
                {
                    info.main_pid = Some(pid);
                }
            }
            "ExecMainStatus" => {
                if let Ok(code) = val.parse::<i32>() {
                    info.exec_main_status = Some(code);
                }
            }
            _ => {}
        }
    }
    info
}

/// Atomically write a service definition file (`0644` on Unix) via a sibling temporary file
/// followed by `sync_all` and `rename`.
pub fn write_service_definition_atomic(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("invalid service definition path '{}'", path.display()))?;
    std::fs::create_dir_all(parent).map_err(|e| {
        format!(
            "failed to create service directory '{}': {e}",
            parent.display()
        )
    })?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid service filename '{}'", path.display()))?;
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temporary service file '{}': {err}",
            tmp_path.display()
        ));
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to install service file '{}': {err}",
            path.display()
        ));
    }

    Ok(())
}

/// Idempotently remove a service definition file from disk, returning `true` if a file was removed.
pub fn remove_service_definition_idempotent(path: &Path) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to remove service definition '{}': {err}",
            path.display()
        )),
    }
}

fn default_service_binary() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let app_cli = PathBuf::from(crate::fskit::MACOS_APP_CLI_PATH);
        if app_cli.exists() {
            return app_cli;
        }
    }
    std::env::current_exe()
        .ok()
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin/bottomless"))
}

fn default_service_mountpoint(volume: &str) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "unable to determine HOME directory for default mountpoint".to_string())?;
    Ok(home.join("bottomless").join(volume))
}

fn platform_slug(platform: ServicePlatform) -> &'static str {
    match platform {
        ServicePlatform::Macos => "macos",
        ServicePlatform::Linux => "linux",
    }
}

fn service_name_for_platform(platform: ServicePlatform, volume: &str) -> String {
    match platform {
        ServicePlatform::Macos => launchd_label(volume),
        ServicePlatform::Linux => systemd_unit_name(volume),
    }
}

#[cfg(target_os = "macos")]
fn launchd_domain_target() -> String {
    // SAFETY: `getuid()` is always safe to call on Unix.
    let uid = unsafe { libc::getuid() };
    format!("gui/{uid}")
}

#[cfg(target_os = "macos")]
fn wait_for_launchd_unload(service_target: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let status = ProcessCommand::new("launchctl")
            .args(["print", service_target])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match status {
            Ok(st) if !st.success() => return,
            Err(_) => return,
            Ok(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

#[cfg(target_os = "macos")]
fn launchctl_bootout_and_wait(label: &str) {
    let domain = launchd_domain_target();
    let service_target = format!("{domain}/{label}");
    let bootout = ProcessCommand::new("launchctl")
        .args(["bootout", &service_target])
        .output();
    if let Ok(out) = bootout
        && out.status.success()
    {
        wait_for_launchd_unload(&service_target, Duration::from_secs(5));
    }
}

#[cfg(target_os = "macos")]
fn launchctl_bootstrap_and_enable(label: &str, plist_path: &Path) -> Result<(), String> {
    let domain = launchd_domain_target();
    let service_target = format!("{domain}/{label}");

    // Ensure the service is not blocked in launchd's disabled override map before bootstrap.
    let _ = ProcessCommand::new("launchctl")
        .args(["enable", &service_target])
        .output();

    let bootstrap = ProcessCommand::new("launchctl")
        .args(["bootstrap", &domain])
        .arg(plist_path)
        .output()
        .map_err(|e| format!("failed to run `launchctl bootstrap`: {e}"))?;
    if !bootstrap.status.success() {
        let stderr = String::from_utf8_lossy(&bootstrap.stderr)
            .trim()
            .to_string();
        return Err(format!(
            "`launchctl bootstrap {domain} {}` failed: {}",
            plist_path.display(),
            if stderr.is_empty() {
                bootstrap.status.to_string()
            } else {
                stderr
            }
        ));
    }

    let enable = ProcessCommand::new("launchctl")
        .args(["enable", &service_target])
        .output()
        .map_err(|e| format!("failed to run `launchctl enable`: {e}"))?;
    if !enable.status.success() {
        let stderr = String::from_utf8_lossy(&enable.stderr).trim().to_string();
        return Err(format!(
            "`launchctl enable {service_target}` failed: {}",
            if stderr.is_empty() {
                enable.status.to_string()
            } else {
                stderr
            }
        ));
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn launchctl_unload_idempotent(label: &str) {
    launchctl_bootout_and_wait(label);
    let domain = launchd_domain_target();
    let service_target = format!("{domain}/{label}");
    let _ = ProcessCommand::new("launchctl")
        .args(["disable", &service_target])
        .output();
}

#[cfg(target_os = "linux")]
fn systemctl_stop_best_effort(unit_name: &str) {
    let _ = ProcessCommand::new("systemctl")
        .args(["--user", "stop", unit_name])
        .output();
}

#[cfg(target_os = "linux")]
fn systemctl_load_idempotent(unit_name: &str) -> Result<(), String> {
    for args in [
        vec!["--user", "daemon-reload"],
        vec!["--user", "enable", unit_name],
        vec!["--user", "restart", unit_name],
    ] {
        let out = ProcessCommand::new("systemctl")
            .args(&args)
            .output()
            .map_err(|e| format!("failed to run `systemctl {}`: {e}", args.join(" ")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "`systemctl {}` failed: {}",
                args.join(" "),
                if stderr.is_empty() {
                    out.status.to_string()
                } else {
                    stderr
                }
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn systemctl_unload_idempotent(unit_name: &str) {
    let _ = ProcessCommand::new("systemctl")
        .args(["--user", "disable", "--now", unit_name])
        .output();
}

#[cfg(target_os = "linux")]
fn systemctl_daemon_reload_best_effort() {
    let _ = ProcessCommand::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output();
}

/// Install and idempotently load/reload a login service for a configured Volume on the current host.
pub fn install_service(opts: &ServiceInstallOptions) -> Result<ServiceInstallResult, String> {
    let platform = detect_current_service_platform()?;
    let explicit_config_dir = opts.config_dir.is_some();
    let paths = PlatformPaths::resolve(opts.config_dir.clone(), None).map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;
    let vol_cfg = app_cfg.volumes.get(&opts.volume).ok_or_else(|| {
        format!(
            "volume '{}' not found in {}",
            opts.volume,
            config_path.display()
        )
    })?;

    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to resolve current directory: {e}"))?;
    let mountpoint = match opts.mountpoint.as_deref() {
        Some(mp) => absolutize_with_cwd(mp, &cwd),
        None => {
            let mp = default_service_mountpoint(&opts.volume)?;
            if let Some(parent) = mp.parent()
                && !parent.exists()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create default mountpoint root '{}': {e}",
                        parent.display()
                    )
                })?;
            }
            mp
        }
    };

    let embedded_config_dir =
        resolve_embedded_config_dir_from_env(&paths.config_dir, explicit_config_dir, platform)?;

    let binary = match opts.binary.as_deref() {
        Some(b) => absolutize_with_cwd(b, &cwd),
        None => default_service_binary(),
    };
    let log_file = match opts.log_file.as_deref() {
        Some(p) => Some(absolutize_with_cwd(p, &cwd)),
        None => match platform {
            ServicePlatform::Macos => Some(vol_cfg.data_dir.join("daemon.log")),
            ServicePlatform::Linux => None,
        },
    };

    let rendered = render_service_template(&ServiceTemplateOptions {
        platform,
        volume: opts.volume.clone(),
        mountpoint: mountpoint.clone(),
        binary,
        log_file,
        config_dir: embedded_config_dir,
        readonly: opts.readonly,
        backend: opts.backend,
    })?;

    let definition_path = service_definition_path_from_env(platform, &opts.volume)?;
    let service_name = service_name_for_platform(platform, &opts.volume);

    // If reinstalling/reloading an existing service, unload/stop it BEFORE inspecting
    // `mountpoint` so an active mount of this Volume unmounts cleanly before `prepare_mountpoint`.
    if definition_path.exists() {
        #[cfg(target_os = "macos")]
        launchctl_bootout_and_wait(&service_name);
        #[cfg(target_os = "linux")]
        systemctl_stop_best_effort(&service_name);
    }

    prepare_mountpoint(&mountpoint)?;
    write_service_definition_atomic(&definition_path, &rendered)?;

    #[cfg(target_os = "macos")]
    launchctl_bootstrap_and_enable(&service_name, &definition_path)?;
    #[cfg(target_os = "linux")]
    systemctl_load_idempotent(&service_name)?;

    Ok(ServiceInstallResult {
        volume: opts.volume.clone(),
        platform: platform_slug(platform).to_string(),
        service_name,
        definition_path,
        mountpoint,
    })
}

/// Idempotently stop/unload/disable and remove a Volume's service definition without touching
/// `config.toml` or `Local Cache`.
pub fn uninstall_service(volume: &str) -> Result<ServiceUninstallResult, String> {
    let platform = detect_current_service_platform()?;
    let service_name = service_name_for_platform(platform, volume);
    let definition_path = service_definition_path_from_env(platform, volume)?;

    #[cfg(target_os = "macos")]
    launchctl_unload_idempotent(&service_name);
    #[cfg(target_os = "linux")]
    systemctl_unload_idempotent(&service_name);

    let removed_definition = remove_service_definition_idempotent(&definition_path)?;

    #[cfg(target_os = "linux")]
    if removed_definition {
        systemctl_daemon_reload_best_effort();
    }

    Ok(ServiceUninstallResult {
        volume: volume.to_owned(),
        platform: platform_slug(platform).to_string(),
        service_name,
        definition_path,
        removed_definition,
    })
}

/// Query service installation, enablement, runtime status, and live IPC socket status for a
/// specific Volume or all configured Volumes in `config.toml`.
pub async fn query_service_status(
    volume: Option<&str>,
    config_dir: Option<PathBuf>,
) -> Result<Vec<ServiceStatusReport>, String> {
    let platform = detect_current_service_platform()?;
    let volumes: Vec<String> = if let Some(vol) = volume {
        vec![vol.to_owned()]
    } else {
        let paths = PlatformPaths::resolve(config_dir.clone(), None).map_err(|e| e.to_string())?;
        let config_path = paths.config_file();
        if !config_path.exists() {
            return Ok(Vec::new());
        }
        let app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;
        app_cfg.volumes.keys().cloned().collect()
    };

    let mut reports = Vec::with_capacity(volumes.len());
    for vol in volumes {
        reports.push(query_single_service_status(platform, &vol, config_dir.clone()).await?);
    }
    Ok(reports)
}

struct ServiceManagerQuery {
    enabled: Option<bool>,
    active: bool,
    state: String,
    pid: Option<u32>,
    last_exit_code: Option<i32>,
}

async fn query_single_service_status(
    platform: ServicePlatform,
    volume: &str,
    config_dir: Option<PathBuf>,
) -> Result<ServiceStatusReport, String> {
    let service_name = service_name_for_platform(platform, volume);
    let definition_path = service_definition_path_from_env(platform, volume)?;
    let installed = definition_path.exists();

    let mgr = match platform {
        ServicePlatform::Macos => query_macos_service_manager(&service_name, installed),
        ServicePlatform::Linux => query_linux_service_manager(&service_name, installed),
    };

    let live_socket = probe_live_ipc_socket(config_dir, volume)
        .await
        .ok()
        .flatten();
    let (ipc_live, ipc_socket, mountpoint) = match live_socket {
        Some(live) => {
            let client = IpcClient::new(&live.path);
            let mp = client
                .request(&IpcRequest::Status, |_| {})
                .await
                .ok()
                .and_then(|v| serde_json::from_value::<StatusReport>(v).ok())
                .and_then(|r| r.mountpoint);
            (true, Some(live.path), mp)
        }
        None => (false, None, None),
    };

    Ok(ServiceStatusReport {
        volume: volume.to_owned(),
        platform: platform_slug(platform).to_string(),
        service_name,
        definition_path,
        installed,
        enabled: mgr.enabled,
        active: mgr.active,
        state: mgr.state,
        pid: mgr.pid,
        last_exit_code: mgr.last_exit_code,
        ipc_live,
        ipc_socket,
        mountpoint,
    })
}

fn query_macos_service_manager(label: &str, installed: bool) -> ServiceManagerQuery {
    #[cfg(target_os = "macos")]
    {
        let domain = launchd_domain_target();
        let service_target = format!("{domain}/{label}");

        let disabled_override = ProcessCommand::new("launchctl")
            .args(["print-disabled", &domain])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_launchctl_disabled(&String::from_utf8_lossy(&o.stdout), label));

        let enabled = disabled_override.or(if installed { Some(true) } else { None });

        let print_out = ProcessCommand::new("launchctl")
            .args(["print", &service_target])
            .output()
            .ok();
        if let Some(out) = print_out
            && out.status.success()
        {
            let info = parse_launchctl_print(&String::from_utf8_lossy(&out.stdout));
            let state = info.state.unwrap_or_else(|| {
                if info.active {
                    "running".to_string()
                } else {
                    "loaded".to_string()
                }
            });
            return ServiceManagerQuery {
                enabled,
                active: info.active,
                state,
                pid: info.pid,
                last_exit_code: info.last_exit_code,
            };
        }

        let state = if installed {
            "not-loaded".to_string()
        } else {
            "not-installed".to_string()
        };
        ServiceManagerQuery {
            enabled,
            active: false,
            state,
            pid: None,
            last_exit_code: None,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = label;
        let state = if installed {
            "unknown".to_string()
        } else {
            "not-installed".to_string()
        };
        ServiceManagerQuery {
            enabled: None,
            active: false,
            state,
            pid: None,
            last_exit_code: None,
        }
    }
}

fn query_linux_service_manager(unit_name: &str, installed: bool) -> ServiceManagerQuery {
    #[cfg(target_os = "linux")]
    {
        let out = ProcessCommand::new("systemctl")
            .args([
                "--user",
                "show",
                "--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,ExecMainStatus",
                unit_name,
            ])
            .output()
            .ok();
        if let Some(out) = out
            && out.status.success()
        {
            let info = parse_systemctl_show(&String::from_utf8_lossy(&out.stdout));
            let enabled = info.is_enabled();
            let active = info.is_active();
            let state = match (&info.active_state, &info.sub_state) {
                (Some(a), Some(s)) if !s.is_empty() => format!("{a} ({s})"),
                (Some(a), _) => a.clone(),
                _ if installed => "inactive".to_string(),
                _ => "not-installed".to_string(),
            };
            return ServiceManagerQuery {
                enabled,
                active,
                state,
                pid: info.main_pid,
                last_exit_code: info.exec_main_status,
            };
        }

        let state = if installed {
            "unknown".to_string()
        } else {
            "not-installed".to_string()
        };
        ServiceManagerQuery {
            enabled: None,
            active: false,
            state,
            pid: None,
            last_exit_code: None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = unit_name;
        let state = if installed {
            "unknown".to_string()
        } else {
            "not-installed".to_string()
        };
        ServiceManagerQuery {
            enabled: None,
            active: false,
            state,
            pid: None,
            last_exit_code: None,
        }
    }
}

use std::path::{Path, PathBuf};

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
    pub log_file: PathBuf,
    pub config_dir: Option<PathBuf>,
    pub readonly: bool,
}

/// Render a ready-to-install `launchd` plist or `systemd --user` unit file.
pub fn render_service_template(opts: &ServiceTemplateOptions) -> Result<String, String> {
    validate_no_control_chars("volume", &opts.volume)?;
    if opts.volume.is_empty() {
        return Err("volume name must not be empty".to_string());
    }
    validate_path("mountpoint", &opts.mountpoint)?;
    validate_path("binary", &opts.binary)?;
    validate_path("log-file", &opts.log_file)?;
    if let Some(ref cfg) = opts.config_dir {
        validate_path("config-dir", cfg)?;
    }

    match opts.platform {
        ServicePlatform::Macos => Ok(render_launchd_plist(opts)),
        ServicePlatform::Linux => Ok(render_systemd_unit(opts)),
    }
}

fn validate_no_control_chars(field: &str, value: &str) -> Result<(), String> {
    if value.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Err(format!(
            "{field} must not contain NUL or newline characters"
        ));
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
pub fn sanitize_launchd_label_segment(volume: &str) -> String {
    let sanitized: String = volume
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "default".to_string()
    } else {
        sanitized
    }
}

/// Quote and escape a single argument for a `systemd` `ExecStart=` / `ExecStop=` directive.
///
/// Escapes `%` as `%%` so literal percent signs are never interpreted as systemd specifiers,
/// and wraps arguments containing whitespace or shell/systemd metacharacters in double quotes
/// with `\` and `"` backslash-escaped.
pub fn quote_systemd_arg(arg: &str) -> String {
    let specifier_safe = arg.replace('%', "%%");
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
    if opts.readonly {
        args.push("--readonly".to_string());
    }

    let mut program_args_xml = String::new();
    for arg in &args {
        program_args_xml.push_str("        <string>");
        program_args_xml.push_str(&escape_xml(arg));
        program_args_xml.push_str("</string>\n");
    }

    let log_escaped = escape_xml(&opts.log_file.to_string_lossy());
    let label_escaped = escape_xml(&label);

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!--
  Bottomless macOS LaunchAgent for Volume '{vol_comment}'
  Zero secrets are stored in this file; credentials are loaded from the configured KeyStore.

  Install:
    cp {label}.plist ~/Library/LaunchAgents/{label}.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/{label}.plist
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
    <key>StandardOutPath</key>
    <string>{log_escaped}</string>
    <key>StandardErrorPath</key>
    <string>{log_escaped}</string>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#,
        vol_comment = opts.volume.replace("--", "- -"),
        label = label,
        label_escaped = label_escaped,
        program_args_xml = program_args_xml,
        log_escaped = log_escaped,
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
    if opts.readonly {
        exec_start.push_str(" --readonly");
    }

    let log_escaped = escape_systemd_specifiers(&opts.log_file.to_string_lossy());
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
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exec_start}
ExecStop={exec_stop}
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
StandardOutput=append:{log_escaped}
StandardError=append:{log_escaped}

[Install]
WantedBy=default.target
"#,
        vol_raw = opts.volume,
        desc_vol = desc_vol,
        exec_start = exec_start,
        exec_stop = exec_stop,
        log_escaped = log_escaped,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchd_plist_escapes_xml_special_characters() {
        let opts = ServiceTemplateOptions {
            platform: ServicePlatform::Macos,
            volume: "dev & <alpha> \"v1\" 'a'".to_string(),
            mountpoint: PathBuf::from("/Users/alice/Volumes/dev & <alpha>"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: PathBuf::from("/Users/alice/Library/Logs/bottomless & <dev>.log"),
            config_dir: Some(PathBuf::from("/Users/alice/.config/bottomless's")),
            readonly: true,
        };

        let rendered = render_service_template(&opts).unwrap();
        assert!(rendered.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(rendered.contains("<key>Label</key>"));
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
    fn systemd_unit_quotes_spaces_quotes_and_percents() {
        let opts = ServiceTemplateOptions {
            platform: ServicePlatform::Linux,
            volume: "work 100% \"main\"".to_string(),
            mountpoint: PathBuf::from("/home/alice/my volumes/work%1"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: PathBuf::from("/home/alice/.local/share/bottomless/work%1.log"),
            config_dir: Some(PathBuf::from("/home/alice/.config/bottomless dir")),
            readonly: false,
        };

        let rendered = render_service_template(&opts).unwrap();
        assert!(rendered.contains("[Unit]"));
        assert!(rendered.contains("[Service]"));
        assert!(rendered.contains("[Install]\nWantedBy=default.target"));
        assert!(rendered.contains("Restart=on-failure"));
        assert!(rendered.contains("RestartSec=5"));
        assert!(rendered.contains(
            r#"ExecStart=/usr/local/bin/bottomless mount "work 100%% \"main\"" "/home/alice/my volumes/work%%1" --config-dir "/home/alice/.config/bottomless dir""#
        ));
        assert!(rendered.contains(
            r#"ExecStop=/usr/local/bin/bottomless unmount "work 100%% \"main\"" --config-dir "/home/alice/.config/bottomless dir""#
        ));
        assert!(
            rendered
                .contains("StandardOutput=append:/home/alice/.local/share/bottomless/work%%1.log")
        );
    }

    #[test]
    fn rejects_newlines_in_volume_or_paths() {
        let opts = ServiceTemplateOptions {
            platform: ServicePlatform::Linux,
            volume: "bad\nname".to_string(),
            mountpoint: PathBuf::from("/mnt/dev"),
            binary: PathBuf::from("/usr/local/bin/bottomless"),
            log_file: PathBuf::from("/tmp/dev.log"),
            config_dir: None,
            readonly: false,
        };
        assert!(render_service_template(&opts).is_err());
    }
}

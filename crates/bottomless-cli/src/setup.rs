//! Shared Google Drive OAuth2 PKCE flow (loopback + stdin paste) and interactive
//! `bottomless setup` guided onboarding wizard.

use std::fmt;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::time::Duration;

use bottomless_core::clock::SystemClock;
use bottomless_core::config::{AppConfig, KeyStoreConfig, PlatformPaths};
use bottomless_core::gdrive_auth::{
    BYO_GDRIVE_TESTING_MODE_WARNING, DEFAULT_OAUTH_CALLBACK_TIMEOUT, DRIVE_FILE_AFFINITY_GUIDANCE,
    DRIVE_FILE_DEFAULT_CLIENT_GUIDANCE, GDRIVE_AUTH_ENDPOINT, GDRIVE_TOKEN_ENDPOINT,
    GdriveCredentials, LoopbackRedirectListener, PkceChallenge, build_authorization_url,
    default_gdrive_oauth_client, exchange_authorization_code_with_tls_policy,
    gdrive_keystore_account, generate_oauth_state, load_gdrive_credentials,
    resolve_gdrive_oauth_client, store_gdrive_credentials, wait_for_oauth_code_loopback_or_reader,
    wait_for_oauth_code_loopback_or_stdin,
};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{KeyStore, KeyfileKeyStore, OsKeychainKeyStore};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::tls::TlsPolicy;
use bottomless_core::vfs::CasePolicy;
use zeroize::{Zeroize, Zeroizing};

use crate::fskit::{
    ExtensionStatus, collect_doctor_report, format_doctor_report, open_fskit_extension_settings,
};
use crate::paths::{absolutize_with_cwd, prepare_mountpoint};
use crate::service::{ServiceInstallOptions, install_service};

/// Options for executing the shared Google Drive OAuth2 PKCE flow.
pub struct AuthGdriveFlowOptions {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub account: String,
    pub sync_macos_data_protection_keychain: bool,
    pub no_browser: bool,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub timeout: Duration,
    pub tls_policy: TlsPolicy,
}

impl Drop for AuthGdriveFlowOptions {
    fn drop(&mut self) {
        if let Some(ref mut sec) = self.client_secret {
            sec.zeroize();
        }
    }
}

impl fmt::Debug for AuthGdriveFlowOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthGdriveFlowOptions")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("account", &self.account)
            .field(
                "sync_macos_data_protection_keychain",
                &self.sync_macos_data_protection_keychain,
            )
            .field("no_browser", &self.no_browser)
            .field("auth_endpoint", &self.auth_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("timeout", &self.timeout)
            .field("tls_policy", &self.tls_policy)
            .finish()
    }
}

/// Summary returned after [`run_auth_gdrive_flow`] completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthGdriveFlowResult {
    pub account: String,
    pub used_default_client: bool,
}

/// Returns `true` when standard input is connected to an interactive terminal.
pub fn stdin_is_tty() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `isatty` is always safe to call on `STDIN_FILENO`.
        unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Best-effort attempt to open `url` in the host's default web browser.
pub fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = ProcessCommand::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = ProcessCommand::new("xdg-open").arg(url).spawn();
    #[cfg(not(unix))]
    let _ = url;
}

fn canonical_gdrive_account(account: &str) -> String {
    if account.starts_with("gdrive:") {
        account.to_owned()
    } else {
        gdrive_keystore_account(account)
    }
}

/// Read optional BYO Google Drive OAuth2 credentials strictly from environment variables
/// (`BOTTOMLESS_GDRIVE_CLIENT_ID` / `BOTTOMLESS_GDRIVE_CLIENT_SECRET`), avoiding secret argv flags.
pub fn gdrive_client_from_env() -> (Option<String>, Option<String>) {
    let id = std::env::var("BOTTOMLESS_GDRIVE_CLIENT_ID")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let secret = std::env::var("BOTTOMLESS_GDRIVE_CLIENT_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty());
    (id, secret)
}

struct PreparedOAuthSession {
    client_id: String,
    client_secret: Zeroizing<String>,
    is_default_client: bool,
    listener: LoopbackRedirectListener,
    redirect_uri: String,
    pkce: PkceChallenge,
    state: String,
    auth_url: String,
}

async fn prepare_auth_gdrive_session(
    opts: &AuthGdriveFlowOptions,
) -> Result<PreparedOAuthSession, String> {
    let resolved = resolve_gdrive_oauth_client(opts.client_id.clone(), opts.client_secret.clone())
        .map_err(|e| e.to_string())?;
    let listener = LoopbackRedirectListener::bind()
        .await
        .map_err(|e| format!("failed to bind OAuth2 loopback listener: {e}"))?;
    let redirect_uri = listener.redirect_uri().to_string();
    let pkce = PkceChallenge::generate();
    let state = generate_oauth_state();
    let auth_url = build_authorization_url(
        &opts.auth_endpoint,
        &resolved.client_id,
        &redirect_uri,
        &pkce,
        &state,
    )
    .map_err(|e| e.to_string())?;

    Ok(PreparedOAuthSession {
        client_id: resolved.client_id.clone(),
        client_secret: Zeroizing::new(resolved.client_secret.clone()),
        is_default_client: resolved.is_default_client,
        listener,
        redirect_uri,
        pkce,
        state,
        auth_url,
    })
}

/// Execute the shared Google Drive OAuth2 PKCE (`S256`) flow, racing the loopback redirect
/// listener against stdin callback-URL paste, exchanging the code, and storing credentials in
/// `keystore`.
pub async fn run_auth_gdrive_flow(
    opts: AuthGdriveFlowOptions,
    keystore: &dyn KeyStore,
) -> Result<AuthGdriveFlowResult, String> {
    let session = prepare_auth_gdrive_session(&opts).await?;

    println!("Authorize Bottomless for Google Drive by opening this URL in your browser:");
    println!("  {}", session.auth_url);
    if !opts.no_browser {
        try_open_browser(&session.auth_url);
    }
    println!(
        "Waiting for OAuth2 callback on {} ...",
        session.redirect_uri
    );
    println!("Or paste the redirected callback URL (or query string) here and press Enter:");

    let code = wait_for_oauth_code_loopback_or_stdin(
        session.listener,
        &session.state,
        opts.timeout,
        |msg| {
            eprintln!(
                "Invalid callback input ({msg}). Paste the redirected `/callback?...` URL or complete authorization in your browser:"
            );
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    finish_auth_gdrive_exchange(
        &opts,
        keystore,
        &session.client_id,
        &session.client_secret,
        session.is_default_client,
        &code,
        &session.redirect_uri,
        session.pkce.verifier(),
    )
    .await
}

/// Testable variant of [`run_auth_gdrive_flow`] accepting an injectable `BufRead` for stdin paste
/// and an optional callback invoked with the authorization URL and loopback redirect URI.
pub async fn run_auth_gdrive_flow_with_reader<R, F>(
    opts: AuthGdriveFlowOptions,
    keystore: &dyn KeyStore,
    reader: R,
    on_auth_url: F,
) -> Result<AuthGdriveFlowResult, String>
where
    R: BufRead + Send + 'static,
    F: FnOnce(&str, &str),
{
    let session = prepare_auth_gdrive_session(&opts).await?;
    on_auth_url(&session.auth_url, &session.redirect_uri);

    let code = wait_for_oauth_code_loopback_or_reader(
        session.listener,
        &session.state,
        opts.timeout,
        reader,
        |msg| {
            eprintln!("Invalid callback input ({msg}).");
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    finish_auth_gdrive_exchange(
        &opts,
        keystore,
        &session.client_id,
        &session.client_secret,
        session.is_default_client,
        &code,
        &session.redirect_uri,
        session.pkce.verifier(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_auth_gdrive_exchange(
    opts: &AuthGdriveFlowOptions,
    keystore: &dyn KeyStore,
    client_id: &str,
    client_secret: &str,
    used_default_client: bool,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<AuthGdriveFlowResult, String> {
    let tokens = exchange_authorization_code_with_tls_policy(
        &opts.token_endpoint,
        client_id,
        client_secret,
        code,
        redirect_uri,
        code_verifier,
        opts.tls_policy,
    )
    .await
    .map_err(|e| e.to_string())?;

    let account = canonical_gdrive_account(&opts.account);
    let creds = GdriveCredentials {
        client_id: client_id.to_owned(),
        client_secret: client_secret.to_owned(),
        refresh_token: tokens.refresh_token.clone(),
    };
    store_gdrive_credentials(keystore, &account, &creds).map_err(|e| e.to_string())?;

    #[cfg(target_os = "macos")]
    if opts.sync_macos_data_protection_keychain
        && let bottomless_core::macos_sandbox::EntitlementPreflight::Ready {
            keychain_group, ..
        } = bottomless_core::macos_sandbox::has_fskit_cli_entitlements(None)
    {
        let dp_store = bottomless_core::macos_sandbox::DataProtectionKeyStore::new(&keychain_group);
        store_gdrive_credentials(&dp_store, &account, &creds).map_err(|e| {
            format!(
                "failed to update Google Drive OAuth credentials in Data Protection Keychain: {e}"
            )
        })?;
    }

    drop(creds);
    drop(tokens);

    println!("Stored Google Drive OAuth2 credentials in KeyStore under account '{account}'.");
    println!();
    if used_default_client {
        println!("{DRIVE_FILE_DEFAULT_CLIENT_GUIDANCE}");
    } else {
        println!("{DRIVE_FILE_AFFINITY_GUIDANCE}");
        println!();
        println!("{BYO_GDRIVE_TESTING_MODE_WARNING}");
    }

    Ok(AuthGdriveFlowResult {
        account,
        used_default_client,
    })
}

/// Options for interactive `bottomless setup`.
pub struct SetupOptions {
    pub config_dir: Option<PathBuf>,
    pub no_browser: bool,
    pub gdrive_client_id: Option<String>,
    pub gdrive_client_secret: Option<String>,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub tls_policy: Option<TlsPolicy>,
}

impl Default for SetupOptions {
    fn default() -> Self {
        Self {
            config_dir: None,
            no_browser: false,
            gdrive_client_id: None,
            gdrive_client_secret: None,
            auth_endpoint: GDRIVE_AUTH_ENDPOINT.to_string(),
            token_endpoint: GDRIVE_TOKEN_ENDPOINT.to_string(),
            tls_policy: None,
        }
    }
}

impl Drop for SetupOptions {
    fn drop(&mut self) {
        if let Some(ref mut sec) = self.gdrive_client_secret {
            sec.zeroize();
        }
    }
}

fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String, String> {
    let mut stdout = io::stdout();
    match default {
        Some(d) => write!(stdout, "{prompt} [{d}]: "),
        None => write!(stdout, "{prompt}: "),
    }
    .map_err(|e| format!("failed to write prompt: {e}"))?;
    stdout
        .flush()
        .map_err(|e| format!("failed to flush prompt: {e}"))?;

    let mut line = String::new();
    let n = io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read input: {e}"))?;
    if n == 0 {
        return Err("setup aborted (unexpected EOF on stdin)".to_string());
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_yes_no(prompt: &str, default_yes: bool) -> Result<bool, String> {
    let suffix = if default_yes { "Y/n" } else { "y/N" };
    let answer = prompt_line(&format!("{prompt} ({suffix})"), None)?;
    if answer.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty())
    {
        return PathBuf::from(home).join(rest);
    }
    if raw == "~"
        && let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty())
    {
        return PathBuf::from(home);
    }
    PathBuf::from(raw)
}

/// Run the interactive guided onboarding wizard (`bottomless setup`).
pub async fn run_setup(opts: SetupOptions) -> Result<(), String> {
    if !stdin_is_tty() {
        return Err(
            "`bottomless setup` requires an interactive terminal. For non-interactive setup, run `bottomless doctor`, `bottomless auth gdrive` (if using Google Drive), `bottomless init`, and `bottomless mount` or `bottomless service install`."
                .to_string(),
        );
    }

    let app_tls_policy = PlatformPaths::resolve(opts.config_dir.clone(), None)
        .ok()
        .and_then(|paths| AppConfig::load(&paths.config_file()).ok())
        .and_then(|cfg| cfg.tls_policy);
    let effective_tls_policy =
        TlsPolicy::resolve(opts.tls_policy, None, app_tls_policy).map_err(|e| e.to_string())?;

    println!("Bottomless Guided Setup");
    println!("=======================");
    println!();

    // 1. Host preflight via `doctor`
    println!("[1/5] Checking host prerequisites...");
    let mut doctor = collect_doctor_report(opts.config_dir.clone());
    print!("{}", format_doctor_report(&doctor));
    println!();

    let ext_disabled = matches!(
        doctor.fskit_extension,
        ExtensionStatus::InstalledDisabled { .. }
    ) || matches!(
        doctor.fuse.macfuse_extension,
        Some(ExtensionStatus::InstalledDisabled { .. })
    );
    if ext_disabled && prompt_yes_no("Open File System Extensions in System Settings now?", true)? {
        if let Err(err) = open_fskit_extension_settings() {
            eprintln!("warning: {err}");
        } else {
            let _ = prompt_line(
                "Enable the extension in System Settings, then press Enter to re-check",
                Some("continue"),
            )?;
            doctor = collect_doctor_report(opts.config_dir.clone());
            print!("{}", format_doctor_report(&doctor));
            println!();
        }
    }

    let backend_ready = match doctor.auto_backend.as_str() {
        "fskit" => true,
        "fuse" => doctor.fuse.available,
        _ => false,
    };
    if !backend_ready {
        println!(
            "Warning: no mount backend appears ready yet. You can still initialize your Volume now and mount after installing FUSE."
        );
        if !prompt_yes_no("Continue setup anyway?", false)? {
            return Err("setup paused so you can complete host prerequisites first".to_string());
        }
        println!();
    }

    // 2. Volume & remote configuration
    println!("[2/5] Configure Volume and remote storage");
    let volume_name = prompt_line("Volume name", Some("default"))?;
    if volume_name.is_empty() {
        return Err("volume name must not be empty".to_string());
    }

    println!("Choose a remote storage provider:");
    println!("  1) Google Drive (gdrive://)");
    println!("  2) S3-compatible (AWS S3, Cloudflare R2, MinIO, Tigris)");
    println!("  3) Backblaze B2 (b2://)");
    println!("  4) Local folder (file://)");
    let provider_choice = prompt_line("Provider [1-4]", Some("1"))?;

    let (remote_uri, s3_endpoint, s3_region, gdrive_account) = match provider_choice.as_str() {
        "1" => {
            let folder = prompt_line(
                "Google Drive folder name",
                Some(&format!("bottomless-{volume_name}")),
            )?;
            if folder.is_empty() {
                return Err("Google Drive folder name must not be empty".to_string());
            }
            let uri = if folder.starts_with("gdrive://") {
                folder
            } else {
                format!("gdrive://{}", folder.trim_start_matches('/'))
            };
            (uri, None, None, Some(volume_name.clone()))
        }
        "2" => {
            let bucket_uri = prompt_line("S3 URI (e.g. s3://my-bucket/bottomless)", None)?;
            if !bucket_uri.starts_with("s3://") {
                return Err("S3 URI must start with `s3://`".to_string());
            }
            let endpoint = prompt_line("Custom S3 endpoint URL (blank for AWS S3)", Some(""))?;
            let region = prompt_line("S3 region (e.g. us-east-1 or auto)", Some(""))?;
            (
                bucket_uri,
                (!endpoint.is_empty()).then_some(endpoint),
                (!region.is_empty()).then_some(region),
                None,
            )
        }
        "3" => {
            let b2_uri = prompt_line("Backblaze B2 URI (e.g. b2://my-bucket/bottomless)", None)?;
            if !b2_uri.starts_with("b2://") {
                return Err("Backblaze B2 URI must start with `b2://`".to_string());
            }
            let region = prompt_line("B2 S3 region (e.g. us-west-004)", Some(""))?;
            (b2_uri, None, (!region.is_empty()).then_some(region), None)
        }
        "4" => {
            let default_dir = format!("/tmp/bottomless-remote-{volume_name}");
            let raw_dir = prompt_line("Local remote directory path", Some(&default_dir))?;
            let path = expand_tilde(&raw_dir);
            let cwd = std::env::current_dir()
                .map_err(|e| format!("failed to resolve current directory: {e}"))?;
            let abs = absolutize_with_cwd(&path, &cwd);
            (format!("file://{}", abs.display()), None, None, None)
        }
        other => {
            return Err(format!(
                "invalid provider selection '{other}' (expected 1-4)"
            ));
        }
    };

    let use_keyfile = if doctor.keystore.os_keychain_available {
        !prompt_yes_no("Store encryption keys in your OS Keychain?", true)?
    } else {
        println!(
            "OS Keychain / Secret Service was not detected; using an encrypted local keyfile."
        );
        true
    };

    let mut keyfile_passphrase: Option<Zeroizing<String>> = None;
    let (keystore, key_store_config, sync_dp_keychain): (Box<dyn KeyStore>, KeyStoreConfig, bool) =
        if use_keyfile {
            let paths =
                PlatformPaths::resolve(opts.config_dir.clone(), None).map_err(|e| e.to_string())?;
            let default_kf = paths.config_dir.join(format!("{volume_name}.key.json"));
            let kf_raw = prompt_line("Keyfile path", Some(&default_kf.display().to_string()))?;
            let kf_path = expand_tilde(&kf_raw);
            let passphrase = prompt_secret("Keyfile passphrase")?;
            if passphrase.is_empty() {
                return Err("keyfile passphrase must not be empty".to_string());
            }
            let ks = KeyfileKeyStore::new(kf_path.clone(), (*passphrase).clone());
            keyfile_passphrase = Some(passphrase);
            (
                Box::new(ks),
                KeyStoreConfig::Keyfile { path: kf_path },
                false,
            )
        } else {
            (
                Box::new(OsKeychainKeyStore::new()),
                KeyStoreConfig::Keychain,
                true,
            )
        };
    println!();

    // 3. Inline Google Drive OAuth2 (if gdrive://)
    if remote_uri.starts_with("gdrive://") {
        println!("[3/5] Authenticate Google Drive");
        let resolved_account = OpenDalRemoteStore::resolve_gdrive_keystore_account(
            &remote_uri,
            gdrive_account.as_deref(),
            Some(&volume_name),
        );
        let needs_auth = match load_gdrive_credentials(keystore.as_ref(), &resolved_account) {
            Ok(_) => prompt_yes_no(
                &format!(
                    "Existing Google Drive credentials found for '{resolved_account}'. Re-authenticate?"
                ),
                false,
            )?,
            Err(_) => true,
        };

        if needs_auth {
            let (client_id, client_secret) = if opts.gdrive_client_id.is_some()
                || opts.gdrive_client_secret.is_some()
            {
                (
                    opts.gdrive_client_id.clone(),
                    opts.gdrive_client_secret.clone(),
                )
            } else if default_gdrive_oauth_client().is_some() {
                if prompt_yes_no("Use Bottomless's built-in Google Drive OAuth client?", true)? {
                    (None, None)
                } else {
                    println!("{BYO_GDRIVE_TESTING_MODE_WARNING}");
                    let cid = prompt_line("Google Cloud Desktop OAuth Client ID", None)?;
                    let csec = prompt_secret("Google Cloud Desktop OAuth Client Secret")?;
                    (Some(cid), Some((*csec).clone()))
                }
            } else {
                println!(
                    "This build does not include a built-in Google Drive OAuth client. Enter your Google Cloud Desktop OAuth2 credentials:"
                );
                println!("{BYO_GDRIVE_TESTING_MODE_WARNING}");
                let cid = prompt_line("Google Cloud Desktop OAuth Client ID", None)?;
                let csec = prompt_secret("Google Cloud Desktop OAuth Client Secret")?;
                (Some(cid), Some((*csec).clone()))
            };

            run_auth_gdrive_flow(
                AuthGdriveFlowOptions {
                    client_id,
                    client_secret,
                    account: resolved_account,
                    sync_macos_data_protection_keychain: sync_dp_keychain,
                    no_browser: opts.no_browser,
                    auth_endpoint: opts.auth_endpoint.clone(),
                    token_endpoint: opts.token_endpoint.clone(),
                    timeout: DEFAULT_OAUTH_CALLBACK_TIMEOUT,
                    tls_policy: effective_tls_policy,
                },
                keystore.as_ref(),
            )
            .await?;
        }
        println!();
    } else {
        println!("[3/5] Remote authentication: not required for {remote_uri}");
        println!();
    }

    // 4. Initialize Volume & confirm Recovery Key
    println!("[4/5] Initializing encrypted Volume '{volume_name}'...");
    let remote = OpenDalRemoteStore::from_uri_with_keystore_and_tls(
        &remote_uri,
        Some(keystore.as_ref()),
        s3_endpoint.as_deref(),
        s3_region.as_deref(),
        gdrive_account.as_deref(),
        Some(&volume_name),
        effective_tls_policy,
    )
    .map_err(|e| e.to_string())?;

    let clock = SystemClock::new();
    let result = init_volume(
        InitOptions {
            name: volume_name.clone(),
            remote_uri: remote_uri.clone(),
            config_dir: opts.config_dir.clone(),
            data_dir: None,
            case_policy: CasePolicy::Sensitive,
            allow_spotlight: false,
            key_store_config,
            s3_endpoint,
            s3_region,
            gdrive_account,
            tls_policy: opts.tls_policy,
        },
        &remote,
        Some(keystore.as_ref()),
        &clock,
    )
    .await
    .map_err(|e| e.to_string())?;

    println!("Initialized Bottomless Volume '{}'", result.name);
    println!("  Volume ID:    {}", result.volume_id);
    println!("  Data Dir:     {}", result.data_dir.display());
    println!("  Config File:  {}", result.config_path.display());
    println!();
    println!("IMPORTANT — Save your Recovery Key in a password manager (it cannot be recovered):");
    println!("  {}", result.recovery_key);
    println!();

    loop {
        if prompt_yes_no("Have you saved this Recovery Key securely?", false)? {
            break;
        }
        println!("Please copy and save the Recovery Key above before continuing.");
    }
    println!();

    // 5. Mountpoint prep + mutually exclusive mount option (service install OR mount --daemon)
    println!("[5/5] Mountpoint & startup");
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let default_mp = home.join("bottomless").join(&volume_name);
    let mp_raw = prompt_line(
        "Mountpoint directory",
        Some(&default_mp.display().to_string()),
    )?;
    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to resolve current directory: {e}"))?;
    let mountpoint = absolutize_with_cwd(&expand_tilde(&mp_raw), &cwd);

    // If the user accepted the default `~/bottomless/<vol>` and `~/bottomless` does not yet
    // exist, create the parent `~/bottomless` cleanly before `prepare_mountpoint` creates the leaf.
    if mountpoint == default_mp
        && let Some(parent) = mountpoint.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create default mountpoint root '{}': {e}",
                parent.display()
            )
        })?;
    }
    prepare_mountpoint(&mountpoint)?;

    println!("How would you like to mount '{volume_name}'? (Choose one — never both)");
    println!("  1) Install login service (auto-mount via launchd / systemd --user)");
    println!("  2) Mount now as a background daemon (`bottomless mount --daemon`)");
    println!("  3) Skip mounting for now");
    let mount_choice = prompt_line("Choice [1-3]", Some("1"))?;

    match mount_choice.as_str() {
        "1" => {
            if use_keyfile {
                println!(
                    "Note: this Volume uses a keyfile KeyStore; ensure BOTTOMLESS_KEYFILE_PASSPHRASE is available to your login service environment (or use OS Keychain for unattended login mounts)."
                );
            }
            let installed = install_service(&ServiceInstallOptions {
                volume: volume_name.clone(),
                mountpoint: Some(mountpoint.clone()),
                binary: None,
                log_file: None,
                config_dir: opts.config_dir.clone(),
                readonly: false,
                backend: None,
            })?;
            println!(
                "Installed and loaded {} service '{}' at {}",
                installed.platform,
                installed.service_name,
                installed.definition_path.display()
            );
            println!("  Mountpoint: {}", installed.mountpoint.display());
            println!("Check status anytime with: bottomless service status {volume_name}");
        }
        "2" => {
            let exe = std::env::current_exe()
                .map_err(|e| format!("failed to resolve current executable: {e}"))?;
            let mut cmd = ProcessCommand::new(exe);
            cmd.arg("mount")
                .arg(&volume_name)
                .arg(&mountpoint)
                .arg("--daemon");
            if let Some(ref cfg_dir) = opts.config_dir {
                cmd.arg("--config-dir").arg(cfg_dir);
            }
            if let Some(ref pw) = keyfile_passphrase {
                cmd.env("BOTTOMLESS_KEYFILE_PASSPHRASE", pw.as_str());
            }
            let status = cmd
                .status()
                .map_err(|e| format!("failed to launch `bottomless mount --daemon`: {e}"))?;
            if !status.success() {
                return Err(format!("`bottomless mount --daemon` exited with {status}"));
            }
        }
        _ => {
            println!("Skipped mounting. Mount later with:");
            println!(
                "  bottomless mount {volume_name} {} --daemon",
                mountpoint.display()
            );
            println!("Or install auto-mount at login with:");
            println!(
                "  bottomless service install {volume_name} {}",
                mountpoint.display()
            );
        }
    }

    Ok(())
}

/// Prompt for a secret value on stdin with terminal echo disabled on Unix.
fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    let mut stdout = io::stdout();
    write!(stdout, "{prompt}: ").map_err(|e| format!("failed to write prompt: {e}"))?;
    stdout
        .flush()
        .map_err(|e| format!("failed to flush prompt: {e}"))?;

    #[cfg(unix)]
    struct EchoGuard {
        orig: libc::termios,
        active: bool,
    }
    #[cfg(unix)]
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                // SAFETY: Restoring previously captured `termios` for `STDIN_FILENO`.
                unsafe {
                    let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
                }
            }
        }
    }

    #[cfg(unix)]
    let _echo_guard = {
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: Querying terminal attributes for `STDIN_FILENO`.
        let got = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut term) == 0 };
        if got {
            let orig = term;
            term.c_lflag &= !libc::ECHO;
            // SAFETY: Disabling echo while reading the secret line.
            let disabled =
                unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term) == 0 };
            Some(EchoGuard {
                orig,
                active: disabled,
            })
        } else {
            None
        }
    };

    let mut line = Zeroizing::new(String::new());
    let n = io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read secret input: {e}"))?;
    #[cfg(unix)]
    {
        drop(_echo_guard);
        println!();
    }
    if n == 0 {
        return Err("setup aborted (unexpected EOF on stdin)".to_string());
    }
    let trimmed = line.trim().to_owned();
    Ok(Zeroizing::new(trimmed))
}

/// Bundled parameters for inline Google Drive OAuth during `bottomless init`.
pub struct InlineOAuthParams {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub sync_macos_data_protection_keychain: bool,
    pub no_browser: bool,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub interactive: bool,
    pub tls_policy: TlsPolicy,
}

impl Drop for InlineOAuthParams {
    fn drop(&mut self) {
        if let Some(ref mut sec) = self.client_secret {
            sec.zeroize();
        }
    }
}

/// Ensure Google Drive credentials exist for `bottomless init --remote gdrive://...`, running
/// inline OAuth when credentials are absent and either `stdin` is a TTY or explicit BYO client
/// credentials were provided; fails fast when non-interactive without credentials.
pub async fn ensure_gdrive_credentials_for_init(
    remote_uri: &str,
    volume_name: &str,
    gdrive_account: Option<&str>,
    keystore: Option<&dyn KeyStore>,
    params: InlineOAuthParams,
) -> Result<(), String> {
    let Some((ks, flow_opts)) =
        prepare_inline_init_auth(remote_uri, volume_name, gdrive_account, keystore, &params)?
    else {
        return Ok(());
    };

    println!(
        "No Google Drive credentials found for '{}'; starting inline OAuth2 flow...",
        flow_opts.account
    );
    run_auth_gdrive_flow(flow_opts, ks).await?;
    Ok(())
}

/// Testable variant of [`ensure_gdrive_credentials_for_init`] accepting an injectable `BufRead`
/// and authorization URL observer.
pub async fn ensure_gdrive_credentials_for_init_with_reader<R, F>(
    remote_uri: &str,
    volume_name: &str,
    gdrive_account: Option<&str>,
    keystore: Option<&dyn KeyStore>,
    params: InlineOAuthParams,
    reader: R,
    on_auth_url: F,
) -> Result<(), String>
where
    R: BufRead + Send + 'static,
    F: FnOnce(&str, &str),
{
    let Some((ks, flow_opts)) =
        prepare_inline_init_auth(remote_uri, volume_name, gdrive_account, keystore, &params)?
    else {
        return Ok(());
    };

    run_auth_gdrive_flow_with_reader(flow_opts, ks, reader, on_auth_url).await?;
    Ok(())
}

fn prepare_inline_init_auth<'a>(
    remote_uri: &str,
    volume_name: &str,
    gdrive_account: Option<&str>,
    keystore: Option<&'a dyn KeyStore>,
    params: &InlineOAuthParams,
) -> Result<Option<(&'a dyn KeyStore, AuthGdriveFlowOptions)>, String> {
    if !remote_uri.starts_with("gdrive://") {
        return Ok(None);
    }

    let account = OpenDalRemoteStore::resolve_gdrive_keystore_account(
        remote_uri,
        gdrive_account,
        Some(volume_name),
    );
    let Some(ks) = keystore else {
        return Err(format!(
            "gdrive:// requires a writable KeyStore (keychain or keyfile) to persist OAuth credentials for '{account}'; `--key-store env` is read-only"
        ));
    };

    if load_gdrive_credentials(ks, &account).is_ok() {
        return Ok(None);
    }

    let has_explicit_client = params
        .client_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        && params
            .client_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    if !params.interactive && !has_explicit_client {
        return Err(format!(
            "Google Drive credentials for '{account}' were not found in KeyStore. Run `bottomless auth gdrive --volume {volume_name}` first (or re-run `bottomless init` interactively or with BOTTOMLESS_GDRIVE_CLIENT_ID & BOTTOMLESS_GDRIVE_CLIENT_SECRET set)."
        ));
    }

    Ok(Some((
        ks,
        AuthGdriveFlowOptions {
            client_id: params.client_id.clone(),
            client_secret: params.client_secret.clone(),
            account,
            sync_macos_data_protection_keychain: params.sync_macos_data_protection_keychain,
            no_browser: params.no_browser,
            auth_endpoint: params.auth_endpoint.clone(),
            token_endpoint: params.token_endpoint.clone(),
            timeout: DEFAULT_OAUTH_CALLBACK_TIMEOUT,
            tls_policy: params.tls_policy,
        },
    )))
}

use std::fmt;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use bottomless_core::clock::SystemClock;
use bottomless_core::config::{AppConfig, KeyStoreConfig, PlatformPaths, VolumeConfig};
use bottomless_core::crypto::VolumeKeys;
use bottomless_core::gdrive_auth::{
    DRIVE_FILE_AFFINITY_GUIDANCE, GDRIVE_AUTH_ENDPOINT, GDRIVE_TOKEN_ENDPOINT, GdriveCredentials,
    LoopbackRedirectListener, PkceChallenge, build_authorization_url,
    exchange_authorization_code_default, gdrive_keystore_account, generate_oauth_state,
    store_gdrive_credentials,
};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{
    EnvKeyStore, KeyStore, KeyfileKeyStore, OsKeychainKeyStore, RECOVERY_KEY_ENV_VAR,
};
use bottomless_core::lease::{LeaseError, LeaseManager};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::manifest::{MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{OpenDalRemoteStore, RemoteStore};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{CasePolicy, Vfs};
use bottomless_fuse::platform::unmount_path;
use bottomless_fuse::{MountConfig, mount_volume};
use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroize;

const DEFAULT_PASSPHRASE_ENV: &str = "BOTTOMLESS_KEYFILE_PASSPHRASE";

#[derive(Debug, Parser)]
#[command(
    name = "bottomless",
    version,
    about = "Local-first, object-storage-backed virtual filesystem"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new encrypted Bottomless Volume
    Init(InitArgs),
    /// Authenticate a remote storage provider (credentials stored in KeyStore, never config.toml)
    Auth(AuthArgs),
    /// Mount a Bottomless Volume in the foreground
    Mount(MountArgs),
    /// Unmount a mounted Bottomless Volume
    Unmount(UnmountArgs),
    /// Seal staged writes and upload all Dirty Chunks to remote Packs
    Flush(FlushArgs),
}

#[derive(Debug, Parser)]
struct AuthArgs {
    #[command(subcommand)]
    provider: AuthCommands,
}

#[derive(Debug, Subcommand)]
enum AuthCommands {
    /// Authenticate Google Drive via OAuth2 PKCE (`drive.file` scope)
    Gdrive(AuthGdriveArgs),
}

#[derive(Parser)]
struct AuthGdriveArgs {
    /// OAuth2 client ID (must be reused on future `bottomless restore` for `drive.file` affinity)
    #[arg(long, env = "BOTTOMLESS_GDRIVE_CLIENT_ID")]
    client_id: String,

    /// OAuth2 client secret
    #[arg(long, env = "BOTTOMLESS_GDRIVE_CLIENT_SECRET")]
    client_secret: String,

    /// Volume or profile name under which to store credentials in KeyStore
    #[arg(long, default_value = "default")]
    volume: String,

    /// KeyStore backend used to persist Google Drive OAuth credentials
    #[arg(long, value_enum, default_value_t = KeyStoreArg::Keychain)]
    key_store: KeyStoreArg,

    /// Path to Argon2id-encrypted keyfile (used with --key-store keyfile)
    #[arg(long)]
    keyfile: Option<PathBuf>,

    /// Environment variable holding the keyfile passphrase (used with --key-store keyfile)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Do not attempt to open the system browser automatically; print the authorization URL instead
    #[arg(long, default_value_t = false)]
    no_browser: bool,

    /// Override OAuth2 authorization endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_AUTH_ENDPOINT)]
    auth_endpoint: String,

    /// Override OAuth2 token endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_TOKEN_ENDPOINT)]
    token_endpoint: String,
}

impl Drop for AuthGdriveArgs {
    fn drop(&mut self) {
        self.client_secret.zeroize();
    }
}

impl fmt::Debug for AuthGdriveArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthGdriveArgs")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("volume", &self.volume)
            .field("key_store", &self.key_store)
            .field("keyfile", &self.keyfile)
            .field("passphrase_env", &self.passphrase_env)
            .field("config_dir", &self.config_dir)
            .field("no_browser", &self.no_browser)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CasePolicyArg {
    Sensitive,
    Insensitive,
}

impl From<CasePolicyArg> for CasePolicy {
    fn from(value: CasePolicyArg) -> Self {
        match value {
            CasePolicyArg::Sensitive => Self::Sensitive,
            CasePolicyArg::Insensitive => Self::Insensitive,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyStoreArg {
    Keychain,
    Keyfile,
    Env,
}

#[derive(Debug, Parser)]
struct InitArgs {
    /// Local Volume name in config.toml
    #[arg(long, default_value = "default")]
    name: String,

    /// Remote storage URI (e.g. s3://bucket/prefix, b2://bucket/prefix, gdrive://folder, file:///path, or memory://)
    #[arg(long)]
    remote: String,

    /// Optional S3-compatible endpoint URL override (non-secret; stored in config.toml)
    #[arg(long)]
    s3_endpoint: Option<String>,

    /// Optional S3-compatible region override (non-secret; stored in config.toml)
    #[arg(long)]
    s3_region: Option<String>,

    /// Optional KeyStore account name for Google Drive OAuth credentials (non-secret)
    #[arg(long)]
    gdrive_account: Option<String>,

    /// Override per-Volume local data directory
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Volume filename case sensitivity policy
    #[arg(long, value_enum, default_value_t = CasePolicyArg::Sensitive)]
    case_policy: CasePolicyArg,

    /// Opt out of seeding `.metadata_never_index` at the Volume root
    #[arg(long, default_value_t = false)]
    allow_spotlight: bool,

    /// KeyStore backend used to persist the Volume master key
    #[arg(long, value_enum, default_value_t = KeyStoreArg::Keychain)]
    key_store: KeyStoreArg,

    /// Path to Argon2id-encrypted keyfile (used with --key-store keyfile)
    #[arg(long)]
    keyfile: Option<PathBuf>,

    /// Environment variable holding the keyfile passphrase (used with --key-store keyfile)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,
}

#[derive(Debug, Parser)]
struct MountArgs {
    /// Local Volume name from config.toml
    volume: String,

    /// Directory where the Volume will be mounted
    mountpoint: PathBuf,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Mount the Volume read-only
    #[arg(long, default_value_t = false)]
    readonly: bool,

    /// Environment variable holding the keyfile passphrase (used with keyfile KeyStore)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,
}

#[derive(Debug, Parser)]
struct UnmountArgs {
    /// Mounted directory path to unmount
    mountpoint: PathBuf,
}

#[derive(Debug, Parser)]
struct FlushArgs {
    /// Local Volume name from config.toml
    volume: String,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Environment variable holding the keyfile passphrase (used with keyfile KeyStore)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Init(args) => run_init(args).await,
        Commands::Auth(args) => match args.provider {
            AuthCommands::Gdrive(g) => run_auth_gdrive(g).await,
        },
        Commands::Mount(args) => run_mount(args).await,
        Commands::Unmount(args) => run_unmount(args),
        Commands::Flush(args) => run_flush(args).await,
    }
}

fn build_volume_keystore(
    vol_cfg: &VolumeConfig,
    passphrase_env: &str,
) -> Result<Box<dyn KeyStore>, String> {
    match &vol_cfg.key_store {
        KeyStoreConfig::Keychain => Ok(Box::new(OsKeychainKeyStore::new())),
        KeyStoreConfig::Keyfile { path } => {
            let passphrase = std::env::var(passphrase_env).map_err(|_| {
                format!("keyfile passphrase environment variable '{passphrase_env}' is not set")
            })?;
            if passphrase.is_empty() {
                return Err(format!(
                    "keyfile passphrase environment variable '{passphrase_env}' must not be empty"
                ));
            }
            Ok(Box::new(KeyfileKeyStore::new(path.clone(), passphrase)))
        }
        KeyStoreConfig::Env => Ok(Box::new(EnvKeyStore::from_env())),
    }
}

fn load_volume_keys(vol_cfg: &VolumeConfig, keystore: &dyn KeyStore) -> Result<VolumeKeys, String> {
    let master_key =
        keystore
            .load_master_key(&vol_cfg.volume_id)
            .map_err(|e| match &vol_cfg.key_store {
                KeyStoreConfig::Keychain => {
                    format!("failed to load master key from OS keychain: {e}")
                }
                KeyStoreConfig::Keyfile { path } => format!(
                    "failed to load master key from keyfile '{}': {e}",
                    path.display()
                ),
                KeyStoreConfig::Env => {
                    format!("failed to load master key from {RECOVERY_KEY_ENV_VAR}: {e}")
                }
            })?;
    Ok(VolumeKeys::derive(&master_key, &vol_cfg.volume_id))
}

/// Exclusive non-blocking advisory lock over `<data_dir>/volume.lock` preventing concurrent
/// `bottomless mount` and standalone `bottomless flush` from racing on local databases and
/// working files before IPC lands.
struct VolumeLock {
    _file: File,
}

impl VolumeLock {
    fn acquire(data_dir: &Path, volume_name: &str) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "failed to create volume data dir '{}': {e}",
                data_dir.display()
            )
        })?;
        let lock_path = data_dir.join("volume.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("failed to open lockfile '{}': {e}", lock_path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(format!(
                        "volume '{volume_name}' is currently locked by an active mount or flush (lockfile {})",
                        lock_path.display()
                    ));
                }
                return Err(format!("failed to lock '{}': {err}", lock_path.display()));
            }
        }

        Ok(Self { _file: file })
    }
}

/// Verify the remote `meta/volume.json` manifest's `key_check_tag` MAC against `keys`.
///
/// Always fails loud on MAC mismatch or manifest format/parse error. On `mount` (`allow_offline = true`),
/// transport/offline errors emit a warning and allow local-first offline operation.
async fn verify_remote_manifest(
    remote: &dyn RemoteStore,
    keys: &VolumeKeys,
    allow_offline: bool,
) -> Result<(), String> {
    let raw = match remote.get(MANIFEST_REMOTE_PATH).await {
        Ok(bytes) => bytes,
        Err(err) => {
            if allow_offline && err.is_transport_or_availability() {
                eprintln!(
                    "warning: unable to reach remote manifest '{MANIFEST_REMOTE_PATH}' (starting offline): {err}"
                );
                return Ok(());
            }
            return Err(format!(
                "failed to read remote manifest '{MANIFEST_REMOTE_PATH}': {err}"
            ));
        }
    };
    let manifest: VolumeManifest = serde_json::from_slice(&raw)
        .map_err(|e| format!("failed to parse remote manifest '{MANIFEST_REMOTE_PATH}': {e}"))?;
    manifest
        .verify(keys)
        .map_err(|e| format!("remote manifest verification failed: {e}"))?;
    Ok(())
}

async fn run_auth_gdrive(args: AuthGdriveArgs) -> Result<(), String> {
    let keystore: Box<dyn KeyStore> = match args.key_store {
        KeyStoreArg::Keychain => Box::new(OsKeychainKeyStore::new()),
        KeyStoreArg::Keyfile => {
            let paths =
                PlatformPaths::resolve(args.config_dir.clone(), None).map_err(|e| e.to_string())?;
            let keyfile_path = args
                .keyfile
                .clone()
                .unwrap_or_else(|| paths.config_dir.join(format!("{}.key.json", args.volume)));
            let passphrase = std::env::var(&args.passphrase_env).map_err(|_| {
                format!(
                    "keyfile passphrase environment variable '{}' is not set",
                    args.passphrase_env
                )
            })?;
            if passphrase.is_empty() {
                return Err(format!(
                    "keyfile passphrase environment variable '{}' must not be empty",
                    args.passphrase_env
                ));
            }
            Box::new(KeyfileKeyStore::new(keyfile_path, passphrase))
        }
        KeyStoreArg::Env => {
            return Err(
                "--key-store env is read-only and cannot persist Google Drive OAuth credentials; use --key-store keychain or --key-store keyfile"
                    .to_string(),
            );
        }
    };

    let listener = LoopbackRedirectListener::bind()
        .await
        .map_err(|e| format!("failed to bind OAuth2 loopback listener: {e}"))?;
    let redirect_uri = listener.redirect_uri().to_string();
    let pkce = PkceChallenge::generate();
    let state = generate_oauth_state();
    let auth_url = build_authorization_url(
        &args.auth_endpoint,
        &args.client_id,
        &redirect_uri,
        &pkce,
        &state,
    )
    .map_err(|e| e.to_string())?;

    println!("Authorize Bottomless for Google Drive by opening this URL in your browser:");
    println!("  {auth_url}");
    if !args.no_browser {
        try_open_browser(&auth_url);
    }
    println!("Waiting for OAuth2 callback on {redirect_uri} ...");

    let code = listener
        .wait_for_code(&state)
        .await
        .map_err(|e| e.to_string())?;
    let tokens = exchange_authorization_code_default(
        &args.token_endpoint,
        &args.client_id,
        &args.client_secret,
        &code,
        &redirect_uri,
        pkce.verifier(),
    )
    .await
    .map_err(|e| e.to_string())?;

    let account = gdrive_keystore_account(&args.volume);
    let creds = GdriveCredentials {
        client_id: args.client_id.clone(),
        client_secret: args.client_secret.clone(),
        refresh_token: tokens.refresh_token.clone(),
    };
    store_gdrive_credentials(keystore.as_ref(), &account, &creds).map_err(|e| e.to_string())?;
    drop(creds);
    drop(tokens);

    println!("Stored Google Drive OAuth2 credentials in KeyStore under account '{account}'.");
    println!();
    println!("{DRIVE_FILE_AFFINITY_GUIDANCE}");
    Ok(())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(not(unix))]
    let _ = url;
}

async fn run_init(args: InitArgs) -> Result<(), String> {
    let clock = SystemClock::new();

    let (keystore, key_store_config): (Option<Box<dyn KeyStore>>, KeyStoreConfig) =
        match args.key_store {
            KeyStoreArg::Keychain => (
                Some(Box::new(OsKeychainKeyStore::new())),
                KeyStoreConfig::Keychain,
            ),
            KeyStoreArg::Keyfile => {
                let paths = PlatformPaths::resolve(args.config_dir.clone(), None)
                    .map_err(|e| e.to_string())?;
                let keyfile_path = args
                    .keyfile
                    .unwrap_or_else(|| paths.config_dir.join(format!("{}.key.json", args.name)));
                let passphrase = std::env::var(&args.passphrase_env).map_err(|_| {
                    format!(
                        "keyfile passphrase environment variable '{}' is not set",
                        args.passphrase_env
                    )
                })?;
                if passphrase.is_empty() {
                    return Err(format!(
                        "keyfile passphrase environment variable '{}' must not be empty",
                        args.passphrase_env
                    ));
                }
                (
                    Some(Box::new(KeyfileKeyStore::new(
                        keyfile_path.clone(),
                        passphrase,
                    ))),
                    KeyStoreConfig::Keyfile { path: keyfile_path },
                )
            }
            KeyStoreArg::Env => (None, KeyStoreConfig::Env),
        };

    let env_keystore_fallback = EnvKeyStore::from_env();
    let remote_keystore: Option<&dyn KeyStore> = match keystore.as_deref() {
        Some(ks) => Some(ks),
        None => Some(&env_keystore_fallback),
    };
    let remote = OpenDalRemoteStore::from_uri_with_keystore(
        &args.remote,
        remote_keystore,
        args.s3_endpoint.as_deref(),
        args.s3_region.as_deref(),
        args.gdrive_account.as_deref(),
        Some(&args.name),
    )
    .map_err(|e| e.to_string())?;

    let persist_key = keystore.is_some();
    let result = init_volume(
        InitOptions {
            name: args.name,
            remote_uri: args.remote,
            config_dir: args.config_dir,
            data_dir: args.data_dir,
            case_policy: args.case_policy.into(),
            allow_spotlight: args.allow_spotlight,
            key_store_config,
            s3_endpoint: args.s3_endpoint,
            s3_region: args.s3_region,
            gdrive_account: args.gdrive_account,
        },
        &remote,
        keystore.as_deref(),
        &clock,
    )
    .await
    .map_err(|e| e.to_string())?;

    println!("Initialized Bottomless Volume '{}'", result.name);
    println!("  Volume ID:    {}", result.volume_id);
    println!("  Lease Epoch:  1 (holder {})", result.holder_id);
    println!("  Case Policy:  {}", result.manifest.case_policy);
    println!("  Data Dir:     {}", result.data_dir.display());
    println!("  Config File:  {}", result.config_path.display());
    println!();
    println!("Recovery Key (save this securely — it cannot be recovered if lost):");
    println!("  {}", result.recovery_key);
    if !persist_key {
        println!();
        println!(
            "Note: --key-store env does not persist the key locally; export {RECOVERY_KEY_ENV_VAR} before mounting."
        );
    }

    Ok(())
}

async fn run_mount(args: MountArgs) -> Result<(), String> {
    let paths = PlatformPaths::resolve(args.config_dir, None).map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;

    let vol_cfg = app_cfg.volumes.get(&args.volume).ok_or_else(|| {
        format!(
            "volume '{}' not found in {}",
            args.volume,
            config_path.display()
        )
    })?;

    if !args.mountpoint.exists() {
        std::fs::create_dir_all(&args.mountpoint).map_err(|e| {
            format!(
                "failed to create mountpoint '{}': {e}",
                args.mountpoint.display()
            )
        })?;
    }

    let _volume_lock = VolumeLock::acquire(&vol_cfg.data_dir, &args.volume)?;
    let keystore = build_volume_keystore(vol_cfg, &args.passphrase_env)?;
    let keys = load_volume_keys(vol_cfg, keystore.as_ref())?;
    let remote = Arc::new(
        OpenDalRemoteStore::from_config(vol_cfg, &args.volume, Some(keystore.as_ref()))
            .map_err(|e| e.to_string())?,
    );
    verify_remote_manifest(remote.as_ref(), &keys, true).await?;

    let clock = Arc::new(SystemClock::new());
    let lease_manager = Arc::new(
        LeaseManager::open(
            &vol_cfg.data_dir,
            remote.clone(),
            vol_cfg.volume_id,
            keys.clone(),
            clock.clone(),
        )
        .map_err(|e| e.to_string())?,
    );

    let mut effective_readonly = args.readonly;
    if lease_manager.is_fenced() {
        eprintln!(
            "warning: Volume '{}' Lease is fenced; mounting read-only so local edits remain readable",
            args.volume
        );
        effective_readonly = true;
    } else if !effective_readonly {
        match lease_manager.verify_lease_uncached().await {
            Ok(_) => {}
            Err(LeaseError::Fenced {
                local_epoch,
                winner_epoch,
                winner_holder,
            }) => {
                eprintln!(
                    "warning: Volume '{}' Lease (epoch {local_epoch}) was fenced by epoch {winner_epoch} (holder {winner_holder}); mounting read-only",
                    args.volume
                );
                effective_readonly = true;
            }
            Err(LeaseError::Remote(ref err)) if err.is_transport_or_availability() => {
                eprintln!("warning: unable to verify Lease with remote (starting offline): {err}");
            }
            Err(err) => return Err(format!("failed to verify remote Lease: {err}")),
        }
    }

    let local_vfs = Arc::new(
        LocalVfs::open_with_runtime(
            &vol_cfg.data_dir,
            keys,
            clock.clone(),
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote.clone(),
            SpaceManagerConfig::for_data_dir(&vol_cfg.data_dir),
        )
        .map_err(|e| e.to_string())?,
    );
    let vfs: Arc<dyn Vfs> = local_vfs.clone();

    let evictor_handle = local_vfs.evictor().map(|ev| ev.spawn_background());

    let packer_and_handle = if !effective_readonly {
        let packer = Arc::new(
            Packer::new(
                local_vfs.clone(),
                remote,
                PackerConfig::for_data_dir(&vol_cfg.data_dir),
            )
            .with_lease_manager(Arc::clone(&lease_manager)),
        );
        let handle = packer.clone().spawn_background();
        Some((packer, handle))
    } else {
        None
    };

    let mut mount_cfg = MountConfig::new(args.volume.clone());
    mount_cfg.data_dir = Some(vol_cfg.data_dir.clone());
    mount_cfg.read_only = effective_readonly;
    mount_cfg.fenced_flag = Some(lease_manager.fenced_flag());

    let mounted = match mount_volume(vfs, clock, &args.mountpoint, mount_cfg) {
        Ok(m) => m,
        Err(err) => {
            if let Some((_, handle)) = packer_and_handle {
                handle.shutdown().await;
            }
            if let Some(ev_handle) = evictor_handle {
                ev_handle.shutdown().await;
            }
            return Err(err.to_string());
        }
    };

    for warning in mounted.time_machine_warnings() {
        eprintln!("warning: {warning}");
    }
    if let Some(guidance) = mounted.spotlight_warning() {
        eprintln!("warning: {guidance}");
    }

    println!(
        "Mounted Bottomless Volume '{}' at {} (press Ctrl-C to unmount)",
        args.volume,
        args.mountpoint.display()
    );

    let wait_res = mounted
        .wait_or_shutdown(wait_for_shutdown_signal())
        .await
        .map_err(|e| e.to_string());

    if let Some((packer, handle)) = packer_and_handle {
        handle.shutdown().await;
        if let Err(err) = packer.flush().await {
            eprintln!(
                "warning: best-effort unmount flush failed (dirty data remains safely queued locally): {err}"
            );
        }
    }

    if let Some(ev_handle) = evictor_handle {
        ev_handle.shutdown().await;
    }

    wait_res
}

async fn wait_for_shutdown_signal() -> Result<(), String> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|e| format!("failed to install SIGTERM handler: {e}"))?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.map_err(|e| format!("failed to listen for SIGINT: {e}"))
            }
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .map_err(|e| format!("failed to listen for Ctrl-C: {e}"))
    }
}

fn run_unmount(args: UnmountArgs) -> Result<(), String> {
    unmount_path(&args.mountpoint).map_err(|e| e.to_string())?;
    println!("Unmounted {}", args.mountpoint.display());
    Ok(())
}

async fn run_flush(args: FlushArgs) -> Result<(), String> {
    let paths = PlatformPaths::resolve(args.config_dir, None).map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;

    let vol_cfg = app_cfg.volumes.get(&args.volume).ok_or_else(|| {
        format!(
            "volume '{}' not found in {}",
            args.volume,
            config_path.display()
        )
    })?;

    let _volume_lock = VolumeLock::acquire(&vol_cfg.data_dir, &args.volume)?;
    let keystore = build_volume_keystore(vol_cfg, &args.passphrase_env)?;
    let keys = load_volume_keys(vol_cfg, keystore.as_ref())?;
    let remote = Arc::new(
        OpenDalRemoteStore::from_config(vol_cfg, &args.volume, Some(keystore.as_ref()))
            .map_err(|e| e.to_string())?,
    );
    verify_remote_manifest(remote.as_ref(), &keys, false).await?;

    let clock = Arc::new(SystemClock::new());
    let lease_manager = Arc::new(
        LeaseManager::open(
            &vol_cfg.data_dir,
            remote.clone(),
            vol_cfg.volume_id,
            keys.clone(),
            clock.clone(),
        )
        .map_err(|e| e.to_string())?,
    );
    lease_manager
        .verify_lease_uncached()
        .await
        .map_err(|e| e.to_string())?;

    let vfs = Arc::new(
        LocalVfs::open_with_keys(&vol_cfg.data_dir, keys, clock).map_err(|e| e.to_string())?,
    );

    let packer = Packer::new(vfs, remote, PackerConfig::for_data_dir(&vol_cfg.data_dir))
        .with_lease_manager(lease_manager);
    let summary = packer.flush().await.map_err(|e| e.to_string())?;

    println!(
        "Flushed Bottomless Volume '{}': sealed {} files, uploaded {} packs ({} chunks, {} bytes), promoted {} inodes",
        args.volume,
        summary.sealed_inodes,
        summary.packs_uploaded,
        summary.chunks_packed,
        summary.bytes_uploaded,
        summary.promoted_inodes
    );
    Ok(())
}

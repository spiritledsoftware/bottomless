use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bottomless_core::clock::SystemClock;
use bottomless_core::config::{AppConfig, KeyStoreConfig, PlatformPaths, VolumeConfig};
use bottomless_core::crypto::VolumeKeys;
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{
    EnvKeyStore, KeyStore, KeyfileKeyStore, OsKeychainKeyStore, RECOVERY_KEY_ENV_VAR,
};
use bottomless_core::local_vfs::LocalVfs;
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::{CasePolicy, Vfs};
use bottomless_fuse::platform::unmount_path;
use bottomless_fuse::{MountConfig, mount_volume};
use clap::{Parser, Subcommand, ValueEnum};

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
    /// Mount a Bottomless Volume in the foreground
    Mount(MountArgs),
    /// Unmount a mounted Bottomless Volume
    Unmount(UnmountArgs),
    /// Seal staged writes and upload all Dirty Chunks to remote Packs
    Flush(FlushArgs),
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

    /// Remote storage URI (e.g. file:///path/to/remote or memory://)
    #[arg(long)]
    remote: String,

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
        Commands::Mount(args) => run_mount(args).await,
        Commands::Unmount(args) => run_unmount(args),
        Commands::Flush(args) => run_flush(args).await,
    }
}

fn load_volume_keys(vol_cfg: &VolumeConfig, passphrase_env: &str) -> Result<VolumeKeys, String> {
    let master_key = match &vol_cfg.key_store {
        KeyStoreConfig::Keychain => OsKeychainKeyStore::new()
            .load_master_key(&vol_cfg.volume_id)
            .map_err(|e| format!("failed to load master key from OS keychain: {e}"))?,
        KeyStoreConfig::Keyfile { path } => {
            let passphrase = std::env::var(passphrase_env).map_err(|_| {
                format!("keyfile passphrase environment variable '{passphrase_env}' is not set")
            })?;
            if passphrase.is_empty() {
                return Err(format!(
                    "keyfile passphrase environment variable '{passphrase_env}' must not be empty"
                ));
            }
            KeyfileKeyStore::new(path.clone(), passphrase)
                .load_master_key(&vol_cfg.volume_id)
                .map_err(|e| {
                    format!(
                        "failed to load master key from keyfile '{}': {e}",
                        path.display()
                    )
                })?
        }
        KeyStoreConfig::Env => EnvKeyStore::from_env()
            .load_master_key(&vol_cfg.volume_id)
            .map_err(|e| format!("failed to load master key from {RECOVERY_KEY_ENV_VAR}: {e}"))?,
    };
    Ok(VolumeKeys::derive(&master_key, &vol_cfg.volume_id))
}

async fn run_init(args: InitArgs) -> Result<(), String> {
    let remote = OpenDalRemoteStore::from_uri(&args.remote).map_err(|e| e.to_string())?;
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

    let keys = load_volume_keys(vol_cfg, &args.passphrase_env)?;
    let clock = Arc::new(SystemClock::new());
    let vfs: Arc<dyn Vfs> = Arc::new(
        LocalVfs::open_with_keys(&vol_cfg.data_dir, keys, clock.clone())
            .map_err(|e| e.to_string())?,
    );

    let mut mount_cfg = MountConfig::new(args.volume.clone());
    mount_cfg.data_dir = Some(vol_cfg.data_dir.clone());
    mount_cfg.read_only = args.readonly;

    let mounted =
        mount_volume(vfs, clock, &args.mountpoint, mount_cfg).map_err(|e| e.to_string())?;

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

    mounted
        .wait_or_shutdown(wait_for_shutdown_signal())
        .await
        .map_err(|e| e.to_string())?;

    Ok(())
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

    let keys = load_volume_keys(vol_cfg, &args.passphrase_env)?;
    let remote =
        Arc::new(OpenDalRemoteStore::from_uri(&vol_cfg.remote_uri).map_err(|e| e.to_string())?);
    let clock = Arc::new(SystemClock::new());
    let vfs = Arc::new(
        LocalVfs::open_with_keys(&vol_cfg.data_dir, keys, clock).map_err(|e| e.to_string())?,
    );

    let packer = Packer::new(vfs, remote, PackerConfig::default());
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

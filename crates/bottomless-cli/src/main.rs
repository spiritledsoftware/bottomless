use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bottomless_core::clock::SystemClock;
use bottomless_core::config::{AppConfig, KeyStoreConfig, PlatformPaths};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{
    KeyStore, KeyfileKeyStore, OsKeychainKeyStore, RECOVERY_KEY_ENV_VAR,
};
use bottomless_core::local_vfs::LocalVfs;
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
}

#[derive(Debug, Parser)]
struct UnmountArgs {
    /// Mounted directory path to unmount
    mountpoint: PathBuf,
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
    }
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

    let clock = Arc::new(SystemClock::new());
    let vfs: Arc<dyn Vfs> =
        Arc::new(LocalVfs::open(&vol_cfg.data_dir, clock.clone()).map_err(|e| e.to_string())?);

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

    let (mut unmounter, join_fn) = mounted.into_unmounter_and_join();
    let mut join_handle = tokio::task::spawn_blocking(join_fn);

    tokio::select! {
        res = &mut join_handle => {
            res.map_err(|e| format!("mount session task failed: {e}"))?
                .map_err(|e| format!("mount session exited with error: {e}"))?;
        }
        sig = wait_for_shutdown_signal() => {
            sig?;
            eprintln!("Unmounting {}...", args.mountpoint.display());
            let unmount_res = tokio::task::spawn_blocking(move || unmounter.unmount())
                .await
                .map_err(|e| format!("unmount task failed: {e}"))?;
            if let Err(err) = unmount_res {
                eprintln!("warning: session unmount reported: {err}; falling back to platform unmount");
                let _ = unmount_path(&args.mountpoint);
            }
            join_handle
                .await
                .map_err(|e| format!("mount session task failed: {e}"))?
                .map_err(|e| format!("mount session exited with error: {e}"))?;
        }
    }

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

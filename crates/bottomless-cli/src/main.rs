use std::path::PathBuf;
use std::process::ExitCode;

use bottomless_core::clock::SystemClock;
use bottomless_core::config::{KeyStoreConfig, PlatformPaths};
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::keystore::{
    EnvKeyStore, KeyStore, KeyfileKeyStore, OsKeychainKeyStore, RECOVERY_KEY_ENV_VAR,
};
use bottomless_core::remote::OpenDalRemoteStore;
use bottomless_core::vfs::CasePolicy;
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
    }
}

async fn run_init(args: InitArgs) -> Result<(), String> {
    let remote = OpenDalRemoteStore::from_uri(&args.remote).map_err(|e| e.to_string())?;
    let clock = SystemClock::new();

    let (keystore, key_store_config, persist_key): (Box<dyn KeyStore>, KeyStoreConfig, bool) =
        match args.key_store {
            KeyStoreArg::Keychain => (
                Box::new(OsKeychainKeyStore::new()),
                KeyStoreConfig::Keychain,
                true,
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
                    Box::new(KeyfileKeyStore::new(keyfile_path.clone(), passphrase)),
                    KeyStoreConfig::Keyfile { path: keyfile_path },
                    true,
                )
            }
            KeyStoreArg::Env => (
                Box::new(EnvKeyStore::from_env()),
                KeyStoreConfig::Env,
                false,
            ),
        };

    let result = init_volume(
        InitOptions {
            name: args.name,
            remote_uri: args.remote,
            config_dir: args.config_dir,
            data_dir: args.data_dir,
            case_policy: args.case_policy.into(),
            allow_spotlight: args.allow_spotlight,
            key_store_config,
            persist_key,
        },
        &remote,
        keystore.as_ref(),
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

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bottomless_cli::fskit::{
    ExtensionStatus, FSKIT_EXTENSION_BUNDLE_ID_SUFFIX, HostPlatform, IpcSocketKind, LiveIpcSocket,
    SelectedBackend, detect_host_platform, maybe_handle_macos_app_launch, probe_live_ipc_socket,
    probe_live_ipc_socket_with_fsmonitor, probe_live_ipc_socket_with_status,
    query_fskit_extension_status, resolve_requested_backend, run_doctor, run_mount_fskit,
    select_mount_backend, unmount_fskit_volume,
};
use bottomless_cli::paths::{absolutize_with_cwd, prepare_mountpoint, resolve_cli_volume_and_path};
use bottomless_cli::redirect::{RedirectApplyOutcome, apply_redirect, remove_redirect};
use bottomless_cli::service::{
    ServiceInstallOptions, ServicePlatform, ServiceStatusReport, ServiceTemplateOptions,
    install_service, query_service_status, render_service_template,
    resolve_embedded_config_dir_from_env, uninstall_service,
};
use bottomless_cli::setup::{
    AuthGdriveFlowOptions, InlineOAuthParams, SetupOptions, ensure_gdrive_credentials_for_init,
    gdrive_client_from_env, run_auth_gdrive_flow, run_setup, stdin_is_tty,
};
use bottomless_cli::upgrade::{
    DEFAULT_DOWNLOAD_BASE, DEFAULT_LATEST_URL, UpgradeOptions, format_upgrade_report, run_upgrade,
};
use bottomless_cli::{
    READINESS_POLL_INITIAL, READINESS_POLL_MAX, ReadinessBackoff, compute_fsmonitor_prefix,
    format_fsmonitor_v2_output, resolve_cli_tls_policy,
};
use bottomless_core::clock::SystemClock;
use bottomless_core::config::{
    AppConfig, KeyStoreConfig, MountBackend, PlatformPaths, VolumeConfig, is_redirect_active,
    join_volume_subdir, resolve_app_group_id, validate_redirect_subdir,
};
use bottomless_core::crypto::{VolumeId, VolumeKeys};
use bottomless_core::gc::{GcConfig, GcReport, PackGc};
use bottomless_core::gdrive_auth::{
    DEFAULT_OAUTH_CALLBACK_TIMEOUT, GDRIVE_AUTH_ENDPOINT, GDRIVE_TOKEN_ENDPOINT,
};
use bottomless_core::hydrate::HydrateSettings;
use bottomless_core::init::{InitOptions, init_volume};
use bottomless_core::ipc::{
    EvictReport, FlushReport, HydrateReport, IpcClient, IpcRequest, IpcServer, PinReport,
    ProgressInfo, UnpinReport, VolumeIpcHandler,
};
use bottomless_core::keystore::{
    EnvKeyStore, KeyStore, KeyfileKeyStore, OsKeychainKeyStore, RECOVERY_KEY_ENV_VAR,
};
use bottomless_core::lease::{
    DEFAULT_LEASE_SETTLE_WINDOW, LeaseError, LeaseManager, fetch_winning_lease,
    persist_fence_if_superseded, read_local_lease_state_readonly,
};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::macos_sandbox::has_fskit_cli_entitlements;
use bottomless_core::manifest::{LeaseRecord, MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::packer::{Packer, PackerConfig};
use bottomless_core::remote::{OpenDalRemoteStore, RemoteStore};
use bottomless_core::replicator::{Replicator, ReplicatorConfig};
use bottomless_core::restore::{RestoreOptions, restore_volume};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::tls::TlsPolicy;
use bottomless_core::verify::verify_volume;
use bottomless_core::vfs::{CasePolicy, Vfs};
use bottomless_fuse::platform::unmount_path;
use bottomless_fuse::{MountConfig, mount_volume};
use clap::{Args, Parser, Subcommand, ValueEnum};
use zeroize::Zeroize;

// Install `mimalloc` exclusively in the standalone `bottomless` CLI binary (never in
// `bottomless-fskit-ffi` staticlib, preserving ADR-0010 `.appex` allocator safety).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const DEFAULT_PASSPHRASE_ENV: &str = "BOTTOMLESS_KEYFILE_PASSPHRASE";
const DAEMON_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const DAEMON_LOG_TAIL_BYTES: usize = 4096;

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
    /// Interactive guided onboarding wizard (preflight, auth, init, mount/service)
    Setup(SetupArgs),
    /// Authenticate a remote storage provider (credentials stored in KeyStore, never config.toml)
    Auth(AuthArgs),
    /// Mount a Bottomless Volume in the foreground or as a detached daemon (`--daemon`)
    Mount(MountArgs),
    /// Unmount a mounted Bottomless Volume (by mountpoint path or Volume name)
    Unmount(UnmountArgs),
    /// Seal staged writes and upload all Dirty Chunks and metadata WAL/snapshots to remote storage
    Flush(FlushArgs),
    /// Show live status for a mounted Bottomless Volume
    Status(StatusArgs),
    /// Pin a file or directory subtree so its Chunks stay in Local Cache
    Pin(PinArgs),
    /// Remove a direct Pin from a file or directory subtree
    Unpin(UnpinArgs),
    /// Materialize remote Chunks for a file or directory subtree into Local Cache
    Hydrate(HydrateArgs),
    /// Evict clean unpinned Chunks from Local Cache (by path or target cache byte budget)
    Evict(EvictArgs),
    /// Restore a Bottomless Volume onto this host from remote object storage
    Restore(RestoreArgs),
    /// Compact fragmented/empty remote Packs and optionally sweep unreferenced orphan Packs
    Gc(GcArgs),
    /// Audit remote manifest MAC, Lease state, Pack existence, and optional full Chunk integrity
    Verify(VerifyArgs),
    /// Manage launchd (macOS) and systemd --user (Linux) auto-mount services
    Service(ServiceArgs),
    /// Diagnose OS support, signing entitlements, FSKit/macFUSE/FUSE3, and KeyStore health
    Doctor(DoctorArgs),
    /// Upgrade bottomless to the latest release (or a specific version)
    Upgrade(UpgradeArgs),
    /// Wire host-local symlink redirections for build directories inside a mounted Volume
    Redirect(RedirectArgs),
    /// Git core.fsmonitor Hook v2 backed by MetaStore's in-memory mutation ring
    #[command(
        long_about = "Git core.fsmonitor Hook v2 querying the mounted Bottomless daemon over Unix IPC.\n\n\
            Outputs `<new_token>\\0<path1>\\0<path2>\\0...` to stdout, or `<new_token>\\0/\\0` on ring \
            overflow, daemon restart, or IPC error so `git status` always falls back cleanly to a full scan.",
        after_long_help = "Recommended Git configuration for repositories on a Bottomless Volume:\n\
            \n  git config core.fsmonitor \"bottomless fsmonitor <volume>\"\
            \n  git config feature.manyFiles true\
            \n  git config core.untrackedCache true\
            \n  git config fsmonitor.allowRemote true\
            \n  git config fsmonitor.socketDir \"$HOME/.cache/git-fsmonitor\""
    )]
    Fsmonitor(FsmonitorArgs),
}

#[derive(Debug, Parser)]
struct FsmonitorArgs {
    /// Volume name in config.toml
    volume: String,

    /// Git core.fsmonitor hook protocol version (must be 2)
    version: u32,

    /// Opaque token supplied by Git from the previous fsmonitor query
    #[arg(allow_hyphen_values = true)]
    token: Option<String>,

    /// Optional Volume-relative repository subdirectory prefix (auto-detected from cwd when omitted)
    #[arg(long)]
    prefix: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Direct Unix IPC socket path override (skips config.toml lookup)
    #[arg(long, hide = true)]
    socket: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct DoctorArgs {
    /// Open macOS System Settings -> File System Extensions
    #[arg(long, default_value_t = false)]
    open_settings: bool,

    /// Override configuration directory when checking configured Volume KeyStores
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct SetupArgs {
    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Do not attempt to open the system browser automatically during Google Drive OAuth
    #[arg(long, default_value_t = false)]
    no_browser: bool,

    /// Outbound HTTPS TLS policy (`prefer-pq` or `strict-pq`; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,

    /// Override OAuth2 authorization endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_AUTH_ENDPOINT)]
    auth_endpoint: String,

    /// Override OAuth2 token endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_TOKEN_ENDPOINT)]
    token_endpoint: String,
}

#[derive(Debug, Parser)]
struct UpgradeArgs {
    /// Check whether a newer release is available without modifying anything
    #[arg(long, default_value_t = false)]
    check: bool,

    /// Install a specific release version or tag (e.g. v0.1.1 or 0.1.1)
    #[arg(long, value_name = "TAG")]
    version: Option<String>,

    /// Reinstall even if already on the target version
    #[arg(long, default_value_t = false)]
    force: bool,

    /// Download the prebuilt GitHub Release binary even for Cargo installs
    #[arg(long, default_value_t = false)]
    from_release: bool,

    /// Override configuration directory when checking for live mounted Volumes
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Outbound HTTPS TLS policy (`prefer-pq` or `strict-pq`; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Override latest-release redirect URL (for testing)
    #[arg(long, hide = true, default_value = DEFAULT_LATEST_URL)]
    latest_url: String,

    /// Override release download base URL (for testing)
    #[arg(long, hide = true, default_value = DEFAULT_DOWNLOAD_BASE)]
    download_base_url: String,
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
    /// Optional BYO OAuth2 client ID (defaults to Bottomless's built-in Desktop client when available)
    #[arg(long, env = "BOTTOMLESS_GDRIVE_CLIENT_ID")]
    client_id: Option<String>,

    /// Optional BYO OAuth2 client secret (required when --client-id is specified)
    #[arg(long, env = "BOTTOMLESS_GDRIVE_CLIENT_SECRET")]
    client_secret: Option<String>,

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

    /// Outbound HTTPS TLS policy (`prefer-pq` or `strict-pq`; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,

    /// Override OAuth2 authorization endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_AUTH_ENDPOINT)]
    auth_endpoint: String,

    /// Override OAuth2 token endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_TOKEN_ENDPOINT)]
    token_endpoint: String,
}

impl Drop for AuthGdriveArgs {
    fn drop(&mut self) {
        if let Some(ref mut sec) = self.client_secret {
            sec.zeroize();
        }
    }
}

impl fmt::Debug for AuthGdriveArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthGdriveArgs")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MountBackendArg {
    Auto,
    Fskit,
    Fuse,
}

impl From<MountBackendArg> for MountBackend {
    fn from(value: MountBackendArg) -> Self {
        match value {
            MountBackendArg::Auto => Self::Auto,
            MountBackendArg::Fskit => Self::Fskit,
            MountBackendArg::Fuse => Self::Fuse,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TlsPolicyArg {
    /// TLS 1.3 minimum preferring hybrid post-quantum X25519MLKEM768 with classical fallback
    PreferPq,
    /// TLS 1.3 minimum restricted exclusively to hybrid post-quantum key exchange
    StrictPq,
}

impl From<TlsPolicyArg> for TlsPolicy {
    fn from(value: TlsPolicyArg) -> Self {
        match value {
            TlsPolicyArg::PreferPq => Self::PreferPq,
            TlsPolicyArg::StrictPq => Self::StrictPq,
        }
    }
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

    /// Do not open the system browser automatically if inline Google Drive OAuth runs
    #[arg(long, default_value_t = false)]
    no_browser: bool,

    /// Override OAuth2 authorization endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_AUTH_ENDPOINT)]
    auth_endpoint: String,

    /// Override OAuth2 token endpoint (for testing)
    #[arg(long, hide = true, default_value = GDRIVE_TOKEN_ENDPOINT)]
    token_endpoint: String,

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

    /// Outbound HTTPS TLS policy (`prefer-pq` or `strict-pq`, persisted per Volume in config.toml; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,
}

#[derive(Debug, Parser)]
struct MountArgs {
    /// Local Volume name from config.toml
    volume: String,

    /// Directory where the Volume will be mounted
    #[arg(
        required_unless_present = "mountpoint_flag",
        conflicts_with = "mountpoint_flag"
    )]
    mountpoint: Option<PathBuf>,

    /// Directory where the Volume will be mounted (flag form)
    #[arg(long = "mountpoint", value_name = "PATH")]
    mountpoint_flag: Option<PathBuf>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Mount the Volume read-only
    #[arg(long, default_value_t = false)]
    readonly: bool,

    /// Filesystem adapter backend (`auto`, `fskit`, or `fuse`)
    #[arg(long, value_enum)]
    backend: Option<MountBackendArg>,

    /// Outbound HTTPS TLS policy override (`prefer-pq` or `strict-pq`; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,

    /// Environment variable holding the keyfile passphrase (used with keyfile KeyStore)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,

    /// Detach into a background daemon process and wait until the Volume IPC socket is ready
    #[arg(long, default_value_t = false)]
    daemon: bool,

    /// Log file path for `--daemon` stdout/stderr (defaults to <volume_data_dir>/daemon.log)
    #[arg(long, value_name = "PATH")]
    log_file: Option<PathBuf>,

    /// Internal flag marking the detached daemon child process
    #[arg(long, hide = true, default_value_t = false)]
    daemon_child: bool,
}

impl MountArgs {
    fn resolved_mountpoint(&self) -> Result<PathBuf, String> {
        self.mountpoint
            .clone()
            .or_else(|| self.mountpoint_flag.clone())
            .ok_or_else(|| "missing required mountpoint path".to_string())
    }
}

#[derive(Debug, Parser)]
struct UnmountArgs {
    /// Mounted directory path or configured Volume name to unmount
    target: String,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,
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

    /// Outbound HTTPS TLS policy override (`prefer-pq` or `strict-pq`; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct StatusArgs {
    /// Local Volume name from config.toml
    volume: String,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct RedirectArgs {
    #[command(subcommand)]
    action: RedirectCommands,
}

#[derive(Debug, Subcommand)]
enum RedirectCommands {
    /// Create the host-local target directory and wire `<mountpoint>/<subdir>` as a symlink
    Add(RedirectAddArgs),
    /// Remove a configured redirect symlink from the mounted Volume
    Remove(RedirectRemoveArgs),
    /// List configured host-local build redirections
    List(RedirectListArgs),
}

#[derive(Debug, Args)]
struct RedirectAddArgs {
    /// Volume-relative subdirectory to redirect (e.g. `target` or `node_modules`)
    subdir: String,

    /// Volume name in config.toml (defaults to the only configured Volume)
    #[arg(long)]
    volume: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Override the mounted Volume mountpoint path (defaults to the live daemon report)
    #[arg(long)]
    mountpoint: Option<PathBuf>,

    /// Override host-local redirect cache root (defaults to platform cache dir)
    #[arg(long, env = "BOTTOMLESS_REDIRECT_CACHE_DIR")]
    cache_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RedirectRemoveArgs {
    /// Volume-relative subdirectory redirection to remove
    subdir: String,

    /// Volume name in config.toml (defaults to the only configured Volume)
    #[arg(long)]
    volume: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Override the mounted Volume mountpoint path (defaults to the live daemon report)
    #[arg(long)]
    mountpoint: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RedirectListArgs {
    /// Volume name in config.toml (defaults to all configured Volumes)
    #[arg(long)]
    volume: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Override the mounted Volume mountpoint path (used to report live symlink status)
    #[arg(long)]
    mountpoint: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, serde::Serialize)]
struct RedirectListEntry {
    volume: String,
    subdir: String,
    target: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    active: bool,
}

#[derive(Debug, Parser)]
struct PinArgs {
    /// Volume name (2-arg form) or full host path inside a mounted Volume (1-arg form)
    volume_or_path: String,

    /// Volume-relative path (or host path inside the mountpoint) when <volume> is provided
    path: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct UnpinArgs {
    /// Volume name (2-arg form) or full host path inside a mounted Volume (1-arg form)
    volume_or_path: String,

    /// Volume-relative path (or host path inside the mountpoint) when <volume> is provided
    path: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct HydrateArgs {
    /// Volume name (2-arg form) or full host path inside a mounted Volume (1-arg form)
    volume_or_path: String,

    /// Volume-relative path (or host path inside the mountpoint) when <volume> is provided
    path: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct EvictArgs {
    /// Volume name (2-arg or --target-bytes form) or full host path inside a mounted Volume (1-arg form)
    volume_or_path: String,

    /// Optional Volume-relative or host path to evict (mutually exclusive with --target-bytes)
    #[arg(conflicts_with = "target_bytes")]
    path: Option<String>,

    /// Optional target Local Cache size in bytes (LRU eviction down to target; requires <volume>)
    #[arg(long, conflicts_with = "path")]
    target_bytes: Option<u64>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct RestoreArgs {
    /// Local Volume name to register in config.toml
    #[arg(long, default_value = "default")]
    name: String,

    /// Remote storage URI (e.g. s3://bucket/prefix, b2://bucket/prefix, gdrive://folder, file:///path)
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

    /// KeyStore backend used to store/load the Volume master key
    #[arg(long, value_enum, default_value_t = KeyStoreArg::Keychain)]
    key_store: KeyStoreArg,

    /// Path to Argon2id-encrypted keyfile (used with --key-store keyfile)
    #[arg(long)]
    keyfile: Option<PathBuf>,

    /// Environment variable holding the keyfile passphrase (used with --key-store keyfile)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,

    /// Allow stopping WAL replay at a `.bwal` sequence gap instead of failing
    #[arg(long, default_value_t = false)]
    allow_partial_wal: bool,

    /// Outbound HTTPS TLS policy (`prefer-pq` or `strict-pq`, persisted per Volume in config.toml; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,
}

#[derive(Debug, Parser)]
struct GcArgs {
    /// Local Volume name from config.toml
    volume: String,

    /// Also sweep unreferenced remote `.bpack` objects (`<= local.lease_epoch`, age `> 24h`)
    #[arg(long, default_value_t = false)]
    sweep_orphans: bool,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Environment variable holding the keyfile passphrase (used with keyfile KeyStore)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,

    /// Outbound HTTPS TLS policy override (`prefer-pq` or `strict-pq`; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct VerifyArgs {
    /// Local Volume name from config.toml
    volume: String,

    /// Download and verify every live Chunk's AEAD tag, decompression, and BLAKE3 digest
    #[arg(long, default_value_t = false)]
    full: bool,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Environment variable holding the keyfile passphrase (used with keyfile KeyStore)
    #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
    passphrase_env: String,

    /// Outbound HTTPS TLS policy override (`prefer-pq` or `strict-pq`; honors BOTTOMLESS_TLS_POLICY env)
    #[arg(long, value_enum)]
    tls_policy: Option<TlsPolicyArg>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct ServiceArgs {
    #[command(subcommand)]
    action: ServiceCommands,
}

#[derive(Debug, Subcommand)]
enum ServiceCommands {
    /// Render a ready-to-install launchd (macOS) or systemd --user (Linux) service definition
    Template(ServiceTemplateArgs),
    /// Install and idempotently load/reload a login service for a configured Volume
    Install(ServiceInstallArgs),
    /// Idempotently unload, disable, and remove a Volume's login service
    Uninstall(ServiceUninstallArgs),
    /// Inspect installed/enabled/active service state and live IPC socket status
    Status(ServiceStatusArgs),
}

#[derive(Debug, Parser)]
struct ServiceInstallArgs {
    /// Local Volume name from config.toml
    volume: String,

    /// Directory where the Volume will be mounted (defaults to ~/bottomless/<volume>)
    #[arg(conflicts_with = "mountpoint_flag")]
    mountpoint: Option<PathBuf>,

    /// Directory where the Volume will be mounted (flag form)
    #[arg(long = "mountpoint", value_name = "PATH")]
    mountpoint_flag: Option<PathBuf>,

    /// Path to the bottomless binary (defaults to current executable)
    #[arg(long, value_name = "PATH")]
    binary: Option<PathBuf>,

    /// Path to the daemon log file (defaults to <volume_data_dir>/daemon.log on macOS; journald on Linux)
    #[arg(long, value_name = "PATH")]
    log_file: Option<PathBuf>,

    /// Override configuration directory (embedded as --config-dir when set or non-default)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR", value_name = "PATH")]
    config_dir: Option<PathBuf>,

    /// Mount the Volume read-only
    #[arg(long, default_value_t = false)]
    readonly: bool,

    /// Filesystem adapter backend (`auto`, `fskit`, or `fuse`)
    #[arg(long, value_enum)]
    backend: Option<MountBackendArg>,
}

#[derive(Debug, Parser)]
struct ServiceUninstallArgs {
    /// Local Volume name whose service should be uninstalled
    volume: String,

    /// Override configuration directory (accepted for CLI consistency)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR", value_name = "PATH")]
    config_dir: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct ServiceStatusArgs {
    /// Optional Volume name (omit to inspect all configured Volumes)
    volume: Option<String>,

    /// Override configuration directory (defaults to platform config dir)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR", value_name = "PATH")]
    config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Parser)]
struct ServiceTemplateArgs {
    /// Target service manager platform
    #[arg(long, value_enum)]
    platform: ServicePlatform,

    /// Local Volume name from config.toml
    #[arg(long)]
    volume: String,

    /// Directory where the Volume will be mounted (defaults to ~/bottomless/<volume>)
    #[arg(long, value_name = "PATH")]
    mountpoint: Option<PathBuf>,

    /// Path to the bottomless binary (defaults to current executable)
    #[arg(long, value_name = "PATH")]
    binary: Option<PathBuf>,

    /// Path to the daemon log file (defaults to <volume_data_dir>/daemon.log on macOS; journald on Linux)
    #[arg(long, value_name = "PATH")]
    log_file: Option<PathBuf>,

    /// Override configuration directory (embedded as --config-dir when set or non-default)
    #[arg(long, env = "BOTTOMLESS_CONFIG_DIR", value_name = "PATH")]
    config_dir: Option<PathBuf>,

    /// Mount the Volume read-only
    #[arg(long, default_value_t = false)]
    readonly: bool,

    /// Filesystem adapter backend (`auto`, `fskit`, or `fuse`)
    #[arg(long, value_enum)]
    backend: Option<MountBackendArg>,

    /// Write rendered template to this path instead of stdout
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

fn main() -> ExitCode {
    if let Some(code) = maybe_handle_macos_app_launch() {
        return code;
    }

    let cli = Cli::parse();
    let use_multi_thread = matches!(&cli.command, Commands::Mount(_));
    let rt = if use_multi_thread {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    };
    let rt = match rt {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run(cli)) {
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
        Commands::Setup(args) => {
            let (gdrive_client_id, gdrive_client_secret) = gdrive_client_from_env();
            run_setup(SetupOptions {
                config_dir: args.config_dir,
                no_browser: args.no_browser,
                gdrive_client_id,
                gdrive_client_secret,
                auth_endpoint: args.auth_endpoint,
                token_endpoint: args.token_endpoint,
                tls_policy: args.tls_policy.map(Into::into),
            })
            .await
        }
        Commands::Auth(args) => match args.provider {
            AuthCommands::Gdrive(g) => run_auth_gdrive(g).await,
        },
        Commands::Mount(args) => run_mount(args).await,
        Commands::Unmount(args) => run_unmount(args).await,
        Commands::Flush(args) => run_flush(args).await,
        Commands::Status(args) => run_status(args).await,
        Commands::Pin(args) => run_pin(args).await,
        Commands::Unpin(args) => run_unpin(args).await,
        Commands::Hydrate(args) => run_hydrate(args).await,
        Commands::Evict(args) => run_evict(args).await,
        Commands::Restore(args) => run_restore(args).await,
        Commands::Gc(args) => run_gc(args).await,
        Commands::Verify(args) => run_verify(args).await,
        Commands::Service(args) => match args.action {
            ServiceCommands::Template(t) => run_service_template(t),
            ServiceCommands::Install(i) => run_service_install(i),
            ServiceCommands::Uninstall(u) => run_service_uninstall(u),
            ServiceCommands::Status(s) => run_service_status(s).await,
        },
        Commands::Doctor(args) => run_doctor(args.open_settings, args.config_dir, args.json),
        Commands::Upgrade(args) => run_upgrade_cmd(args).await,
        Commands::Redirect(args) => run_redirect(args).await,
        Commands::Fsmonitor(args) => run_fsmonitor(args).await,
    }
}

async fn run_fsmonitor(args: FsmonitorArgs) -> Result<(), String> {
    if args.version != 2 {
        return Err(format!(
            "unsupported Git core.fsmonitor hook version {} (expected 2)",
            args.version
        ));
    }

    let since_token = args.token.filter(|t| !t.is_empty());
    let explicit_prefix = args.prefix.and_then(|raw| {
        let trimmed = raw.trim_matches('/');
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    });

    let report = if let Some(socket_path) = args.socket {
        IpcClient::new(&socket_path)
            .fsmonitor(since_token, explicit_prefix)
            .await
            .ok()
    } else if explicit_prefix.is_some() {
        probe_live_ipc_socket_with_fsmonitor(
            args.config_dir,
            &args.volume,
            since_token,
            explicit_prefix,
        )
        .await
        .ok()
        .flatten()
        .map(|(_, report)| report)
    } else if let Ok(Some((live, status))) =
        probe_live_ipc_socket_with_status(args.config_dir, &args.volume).await
    {
        let prefix = status.mountpoint.as_deref().and_then(|mp| {
            let cwd = std::env::current_dir().ok()?;
            compute_fsmonitor_prefix(&cwd, Path::new(mp))
        });
        IpcClient::new(&live.path)
            .fsmonitor(since_token, prefix)
            .await
            .ok()
    } else {
        None
    };

    let payload = match report {
        Some(r) => format_fsmonitor_v2_output(&r.token, r.trivial_rescan, &r.paths),
        None => format_fsmonitor_v2_output("0", true, &[]),
    };

    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&payload)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("failed to write fsmonitor response: {e}"))
}

async fn run_upgrade_cmd(args: UpgradeArgs) -> Result<(), String> {
    let opts = UpgradeOptions {
        check_only: args.check,
        target_version: args.version,
        force: args.force,
        from_release: args.from_release,
        json: args.json,
        config_dir: args.config_dir,
        tls_policy: args.tls_policy.map(Into::into),
        latest_url: args.latest_url,
        download_base_url: args.download_base_url,
        ..Default::default()
    };
    let report = run_upgrade(&opts).await?;
    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize upgrade report: {e}"))?;
        println!("{json}");
    } else {
        println!("{}", format_upgrade_report(&report));
    }
    Ok(())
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

fn open_configured_remote(
    vol_cfg: &VolumeConfig,
    app_cfg: &AppConfig,
    volume_name: &str,
    keystore: &dyn KeyStore,
    explicit_tls_policy: Option<TlsPolicyArg>,
    read_only: bool,
) -> Result<OpenDalRemoteStore, String> {
    let tls_policy = TlsPolicy::resolve(
        explicit_tls_policy.map(Into::into),
        vol_cfg.tls_policy,
        app_cfg.tls_policy,
    )
    .map_err(|e| e.to_string())?;
    let store = if read_only {
        OpenDalRemoteStore::from_config_read_only_with_tls_policy(
            vol_cfg,
            volume_name,
            Some(keystore),
            tls_policy,
        )
    } else {
        OpenDalRemoteStore::from_config_with_tls_policy(
            vol_cfg,
            volume_name,
            Some(keystore),
            tls_policy,
        )
    };
    store.map_err(|e| e.to_string())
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

    let tls_policy = resolve_cli_tls_policy(
        args.config_dir.as_deref(),
        Some(&args.volume),
        args.tls_policy.map(Into::into),
    )?;

    run_auth_gdrive_flow(
        AuthGdriveFlowOptions {
            client_id: args.client_id.clone(),
            client_secret: args.client_secret.clone(),
            account: args.volume.clone(),
            sync_macos_data_protection_keychain: matches!(args.key_store, KeyStoreArg::Keychain),
            no_browser: args.no_browser,
            auth_endpoint: args.auth_endpoint.clone(),
            token_endpoint: args.token_endpoint.clone(),
            timeout: DEFAULT_OAUTH_CALLBACK_TIMEOUT,
            tls_policy,
        },
        keystore.as_ref(),
    )
    .await?;
    Ok(())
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
                    .clone()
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

    let effective_tls_policy = resolve_cli_tls_policy(
        args.config_dir.as_deref(),
        None,
        args.tls_policy.map(Into::into),
    )?;

    let (gdrive_client_id, gdrive_client_secret) = gdrive_client_from_env();
    ensure_gdrive_credentials_for_init(
        &args.remote,
        &args.name,
        args.gdrive_account.as_deref(),
        keystore.as_deref(),
        InlineOAuthParams {
            client_id: gdrive_client_id,
            client_secret: gdrive_client_secret,
            sync_macos_data_protection_keychain: matches!(args.key_store, KeyStoreArg::Keychain),
            no_browser: args.no_browser,
            auth_endpoint: args.auth_endpoint.clone(),
            token_endpoint: args.token_endpoint.clone(),
            interactive: stdin_is_tty(),
            tls_policy: effective_tls_policy,
        },
    )
    .await?;

    let env_keystore_fallback = EnvKeyStore::from_env();
    let remote_keystore: Option<&dyn KeyStore> = match keystore.as_deref() {
        Some(ks) => Some(ks),
        None => Some(&env_keystore_fallback),
    };
    let remote = OpenDalRemoteStore::from_uri_with_keystore_and_tls(
        &args.remote,
        remote_keystore,
        args.s3_endpoint.as_deref(),
        args.s3_region.as_deref(),
        args.gdrive_account.as_deref(),
        Some(&args.name),
        effective_tls_policy,
    )
    .map_err(|e| e.to_string())?;

    let persist_key = keystore.is_some();
    let result = init_volume(
        InitOptions {
            name: args.name.clone(),
            remote_uri: args.remote.clone(),
            config_dir: args.config_dir.clone(),
            data_dir: args.data_dir.clone(),
            case_policy: args.case_policy.into(),
            allow_spotlight: args.allow_spotlight,
            key_store_config,
            s3_endpoint: args.s3_endpoint.clone(),
            s3_region: args.s3_region.clone(),
            gdrive_account: args.gdrive_account.clone(),
            tls_policy: args.tls_policy.map(Into::into),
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

/// Parallel cold-start helper for `mount` and standalone `flush`:
/// primes OAuth2 once, then overlaps remote manifest verification, live uncached `Lease`
/// verification, and `LocalVfs::open_with_runtime` concurrently with zero throwaway `local.db`
/// opens. Uses `tokio::join!` so the local VFS open always settles cleanly before returning,
/// and durably persists `lease_fenced = 1` immediately whenever a superseded epoch is observed
/// (`ADR-0001`/`0007`), even if local VFS open or manifest verification fails.
#[allow(clippy::too_many_arguments)]
async fn parallel_cold_start(
    data_dir: &Path,
    volume_id: VolumeId,
    keys: VolumeKeys,
    clock: Arc<SystemClock>,
    remote: Arc<OpenDalRemoteStore>,
    allow_offline: bool,
    check_remote_lease: bool,
    hydration: HydrateSettings,
) -> Result<
    (
        Arc<LocalVfs>,
        Arc<LeaseManager>,
        Option<Result<LeaseRecord, LeaseError>>,
    ),
    String,
> {
    let remote_for_net = remote.clone();
    let keys_for_net = keys.clone();
    let remote_fut = async move {
        if let Err(err) = remote_for_net.prime_auth().await {
            if allow_offline && err.is_transport_or_availability() {
                eprintln!(
                    "warning: unable to reach remote auth endpoint (starting offline): {err}"
                );
                let lease_res = if check_remote_lease {
                    Some(Err(LeaseError::Remote(err)))
                } else {
                    None
                };
                return (Ok(()), lease_res);
            }
            return (
                Err(format!("failed to authenticate with remote storage: {err}")),
                None,
            );
        }

        let manifest_fut =
            verify_remote_manifest(remote_for_net.as_ref(), &keys_for_net, allow_offline);
        let lease_fut = async {
            if check_remote_lease {
                Some(fetch_winning_lease(remote_for_net.as_ref(), volume_id, &keys_for_net).await)
            } else {
                None
            }
        };
        tokio::join!(manifest_fut, lease_fut)
    };

    let data_dir_for_open = data_dir.to_path_buf();
    let keys_for_open = keys.clone();
    let clock_for_open = clock.clone();
    let remote_for_open = remote.clone();
    let local_vfs_fut = tokio::task::spawn_blocking(move || {
        LocalVfs::open_with_runtime_deferred_recovery_with_hydration(
            &data_dir_for_open,
            keys_for_open,
            clock_for_open,
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote_for_open,
            SpaceManagerConfig::for_data_dir(&data_dir_for_open),
            hydration,
        )
    });

    let ((manifest_res, lease_winner_res), local_vfs_join) =
        tokio::join!(remote_fut, local_vfs_fut);

    let local_vfs_res = local_vfs_join
        .map_err(|e| format!("local VFS startup task failed: {e}"))
        .and_then(|res| res.map_err(|e| e.to_string()));

    let local_vfs = match local_vfs_res {
        Ok(vfs) => Arc::new(vfs),
        Err(vfs_err) => {
            if let Some(Ok(ref winner)) = lease_winner_res {
                let _ = persist_fence_if_superseded(data_dir, winner).await;
            }
            return Err(vfs_err);
        }
    };

    let lease_manager = Arc::new(
        LeaseManager::from_local_cache(local_vfs.local_cache(), remote, volume_id, keys, clock)
            .map_err(|e| e.to_string())?,
    );

    if let Err(manifest_err) = manifest_res {
        if let Some(Ok(winner)) = lease_winner_res {
            let _ = lease_manager.apply_live_verify_winner(winner).await;
        }
        return Err(manifest_err);
    }

    Ok((local_vfs, lease_manager, lease_winner_res))
}

async fn run_mount(args: MountArgs) -> Result<(), String> {
    let mountpoint = absolutize_path(&args.resolved_mountpoint()?)?;
    let config_dir = args
        .config_dir
        .as_deref()
        .map(absolutize_path)
        .transpose()?;
    if args.daemon_child {
        let _ = std::env::set_current_dir("/");
    }

    let paths = PlatformPaths::resolve(config_dir, None).map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;

    let vol_cfg = app_cfg.volumes.get(&args.volume).ok_or_else(|| {
        format!(
            "volume '{}' not found in {}",
            args.volume,
            config_path.display()
        )
    })?;

    let tls_policy = TlsPolicy::resolve(
        args.tls_policy.map(Into::into),
        vol_cfg.tls_policy,
        app_cfg.tls_policy,
    )
    .map_err(|e| e.to_string())?;

    if !args.daemon_child {
        let requested = resolve_requested_backend(
            args.backend.map(Into::into),
            vol_cfg.default_backend,
            app_cfg.default_backend,
        );
        let platform = detect_host_platform();
        let entitlements = has_fskit_cli_entitlements(resolve_app_group_id(None).as_deref());
        let extension = match platform {
            HostPlatform::Macos { major_version }
                if major_version >= 27 && requested != MountBackend::Fuse =>
            {
                query_fskit_extension_status(FSKIT_EXTENSION_BUNDLE_ID_SUFFIX)
            }
            _ => ExtensionStatus::Unavailable("skipped".to_string()),
        };

        let selection = select_mount_backend(requested, platform, &entitlements, &extension)?;
        if let Some(reason) = selection.fallback_reason {
            eprintln!("note: {reason}");
        }

        if selection.backend == SelectedBackend::Fskit {
            let effective_hydration = app_cfg.effective_hydration(&args.volume);
            effective_hydration.validate().map_err(|e| e.to_string())?;
            let mut effective_vol_cfg = vol_cfg.clone();
            effective_vol_cfg.tls_policy = Some(tls_policy);
            effective_vol_cfg.hydration = Some(effective_hydration);
            return run_mount_fskit(
                &args.volume,
                &effective_vol_cfg,
                &config_path,
                &mountpoint,
                args.readonly,
                args.daemon,
                &args.passphrase_env,
                DAEMON_STARTUP_TIMEOUT,
                &entitlements,
                wait_for_shutdown_signal(),
            )
            .await;
        }

        if args.daemon {
            prepare_mountpoint(&mountpoint)?;
            return run_mount_daemon(args, mountpoint).await;
        }
    }

    prepare_mountpoint(&mountpoint)?;

    let _volume_lock = VolumeLock::acquire(&vol_cfg.data_dir, &args.volume)?;
    let keystore = build_volume_keystore(vol_cfg, &args.passphrase_env)?;
    let keys = load_volume_keys(vol_cfg, keystore.as_ref())?;
    let remote = Arc::new(
        OpenDalRemoteStore::from_config_with_tls_policy(
            vol_cfg,
            &args.volume,
            Some(keystore.as_ref()),
            tls_policy,
        )
        .map_err(|e| e.to_string())?,
    );
    let clock = Arc::new(SystemClock::new());
    let effective_hydration = app_cfg.effective_hydration(&args.volume);
    effective_hydration.validate().map_err(|e| e.to_string())?;
    let hydration_settings: HydrateSettings = effective_hydration.into();
    let (local_vfs, lease_manager, lease_winner_res) = parallel_cold_start(
        &vol_cfg.data_dir,
        vol_cfg.volume_id,
        keys,
        clock.clone(),
        remote.clone(),
        true,
        !args.readonly,
        hydration_settings,
    )
    .await?;

    let mut effective_readonly = args.readonly;
    let mut initial_offline_err: Option<bottomless_core::remote::RemoteError> = None;
    if lease_manager.is_fenced() {
        eprintln!(
            "warning: Volume '{}' Lease is fenced; mounting read-only so local edits remain readable",
            args.volume
        );
        effective_readonly = true;
    } else if !effective_readonly {
        match lease_winner_res.expect("checked when !args.readonly") {
            Ok(winner) => match lease_manager.apply_live_verify_winner(winner).await {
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
                Err(err) => return Err(format!("failed to verify remote Lease: {err}")),
            },
            Err(LeaseError::Remote(err)) if err.is_transport_or_availability() => {
                eprintln!("warning: unable to verify Lease with remote (starting offline): {err}");
                initial_offline_err = Some(err);
            }
            Err(err) => return Err(format!("failed to verify remote Lease: {err}")),
        }
    }

    // Remote manifest MAC verification (or offline fallback) and Lease check have now settled,
    // so run key-dependent crash recovery (`recover_surviving_work_files` + `reconcile_with_meta`)
    // safely before mounting.
    let vfs_for_recovery = local_vfs.clone();
    tokio::task::spawn_blocking(move || vfs_for_recovery.run_startup_recovery())
        .await
        .map_err(|e| format!("startup recovery task failed: {e}"))?
        .map_err(|e| e.to_string())?;

    let vfs: Arc<dyn Vfs> = local_vfs.clone();

    let hydrator = local_vfs.hydrator();
    let circuit_breaker = hydrator.as_ref().map(|h| h.circuit_breaker().clone());
    let auth_error_slot = hydrator.as_ref().map(|h| h.auth_error_slot());

    if let (Some(cb), Some(err)) = (&circuit_breaker, &initial_offline_err) {
        cb.record_external_remote_error(err);
    }

    let probe_handle = circuit_breaker.as_ref().map(|cb| {
        let lm_probe = Arc::clone(&lease_manager);
        let auth_probe = auth_error_slot.clone();
        cb.clone().spawn_background_probe(move || {
            let lm = Arc::clone(&lm_probe);
            let auth = auth_probe.clone();
            async move {
                match lm.verify_lease_uncached().await {
                    Ok(_) => {
                        if let Some(slot) = auth {
                            *slot.write() = None;
                        }
                        Ok(())
                    }
                    Err(LeaseError::Remote(err)) => {
                        if let bottomless_core::remote::RemoteError::InvalidGrant(ref msg) = err
                            && let Some(slot) = auth
                        {
                            *slot.write() = Some(format!("invalid_grant: {msg}"));
                        }
                        Err(err)
                    }
                    Err(_) => Ok(()),
                }
            }
        })
    });

    local_vfs.attach_remote_runtime(tokio::runtime::Handle::current());
    let evictor_handle = local_vfs.evictor().map(|ev| ev.spawn_background());
    let pin_propagator = local_vfs.pin_propagator();
    let pin_handle = pin_propagator.clone().spawn_background();

    let bg_services = if !effective_readonly {
        let replicator = Arc::new(Replicator::new(
            local_vfs.clone(),
            remote.clone(),
            Arc::clone(&lease_manager),
            ReplicatorConfig::default(),
        ));
        let remote_for_gc = remote.clone();
        let mut packer = Packer::new(
            local_vfs.clone(),
            remote,
            PackerConfig::for_data_dir(&vol_cfg.data_dir),
        )
        .with_lease_manager(Arc::clone(&lease_manager))
        .with_pack_commit_notify(replicator.pack_commit_notifier());
        if let Some(ref cb) = circuit_breaker {
            packer = packer.with_circuit_breaker(Arc::clone(cb));
        }
        if let Some(ref auth) = auth_error_slot {
            packer = packer.with_auth_error(Arc::clone(auth));
        }
        let packer = Arc::new(packer);
        let mut pack_gc = PackGc::new(
            local_vfs.clone(),
            remote_for_gc,
            Arc::clone(&lease_manager),
            Arc::clone(&replicator),
            GcConfig::default(),
        );
        if let Some(ref cb) = circuit_breaker {
            pack_gc = pack_gc.with_circuit_breaker(Arc::clone(cb));
        }
        if let Some(ref auth) = auth_error_slot {
            pack_gc = pack_gc.with_auth_error(Arc::clone(auth));
        }
        let pack_gc = Arc::new(pack_gc);
        let packer_handle = packer.clone().spawn_background();
        let replicator_handle = replicator.clone().spawn_background();
        let pack_gc_handle = pack_gc.clone().spawn_background();
        Some((
            packer,
            packer_handle,
            replicator,
            replicator_handle,
            pack_gc,
            pack_gc_handle,
        ))
    } else {
        None
    };

    let mut mount_cfg = MountConfig::new(args.volume.clone());
    mount_cfg.data_dir = Some(vol_cfg.data_dir.clone());
    mount_cfg.read_only = effective_readonly;
    mount_cfg.fenced_flag = Some(lease_manager.fenced_flag());
    mount_cfg.runtime_handle = Some(tokio::runtime::Handle::current());

    let mp_for_mount = mountpoint.clone();
    let mount_res =
        tokio::task::spawn_blocking(move || mount_volume(vfs, clock, &mp_for_mount, mount_cfg))
            .await
            .map_err(|e| format!("mount task failed: {e}"))
            .and_then(|res| res.map_err(|e| e.to_string()));
    let mounted = match mount_res {
        Ok(m) => m,
        Err(err) => {
            pin_handle.shutdown().await;
            if let Some((_, packer_handle, _, replicator_handle, _, pack_gc_handle)) = bg_services {
                pack_gc_handle.shutdown().await;
                packer_handle.shutdown().await;
                replicator_handle.shutdown().await;
            }
            if let Some(ev_handle) = evictor_handle {
                ev_handle.shutdown().await;
            }
            if let Some(p_handle) = probe_handle {
                p_handle.shutdown().await;
            }
            return Err(err);
        }
    };

    // Bind IPC server strictly AFTER `mount_volume` succeeds so clients never connect to a
    // half-mounted daemon.
    let (ipc_unmount_tx, ipc_unmount_rx) = tokio::sync::mpsc::unbounded_channel();
    let socket_path = paths.ipc_socket_path(&args.volume);
    let mut ipc_handler = VolumeIpcHandler::new(
        args.volume.clone(),
        Some(mountpoint.clone()),
        effective_readonly,
        local_vfs.clone(),
        pin_propagator,
        bg_services.as_ref().map(|(p, _, _, _, _, _)| Arc::clone(p)),
        Some(Arc::clone(&lease_manager)),
        Some(ipc_unmount_tx),
    )
    .with_redirects(vol_cfg.redirects.clone());
    if let Some((_, _, ref replicator, _, ref pack_gc, _)) = bg_services {
        ipc_handler = ipc_handler
            .with_replicator(Arc::clone(replicator))
            .with_pack_gc(Arc::clone(pack_gc));
    }
    let ipc_handler = Arc::new(ipc_handler);
    let ipc_handle = match IpcServer::bind(&socket_path, ipc_handler) {
        Ok(h) => h,
        Err(err) => {
            let _ = tokio::task::spawn_blocking(move || mounted.unmount()).await;
            pin_handle.shutdown().await;
            if let Some((_, packer_handle, _, replicator_handle, _, pack_gc_handle)) = bg_services {
                pack_gc_handle.shutdown().await;
                packer_handle.shutdown().await;
                replicator_handle.shutdown().await;
            }
            if let Some(ev_handle) = evictor_handle {
                ev_handle.shutdown().await;
            }
            if let Some(p_handle) = probe_handle {
                p_handle.shutdown().await;
            }
            return Err(format!(
                "failed to bind IPC socket '{}': {err}",
                socket_path.display()
            ));
        }
    };

    for warning in mounted.time_machine_warnings() {
        eprintln!("warning: {warning}");
    }
    if let Some(guidance) = mounted.spotlight_warning() {
        eprintln!("warning: {guidance}");
    }

    println!(
        "Mounted Bottomless Volume '{}' at {} (IPC: {}, press Ctrl-C to unmount)",
        args.volume,
        mountpoint.display(),
        socket_path.display()
    );

    let unmount_reply_slot: UnmountReplySlot = Arc::new(tokio::sync::Mutex::new(None));
    let wait_res = mounted
        .wait_or_shutdown(wait_for_shutdown_or_ipc(
            ipc_unmount_rx,
            Arc::clone(&unmount_reply_slot),
        ))
        .await
        .map_err(|e| e.to_string());

    pin_handle.shutdown().await;

    if let Some((packer, packer_handle, replicator, replicator_handle, _, pack_gc_handle)) =
        bg_services
    {
        pack_gc_handle.shutdown().await;
        packer_handle.shutdown().await;
        let lease_token = match packer.flush_with_lease_token().await {
            Ok((_, token)) => token,
            Err(err) => {
                eprintln!(
                    "warning: best-effort unmount Pack flush failed (dirty data remains safely queued locally): {err}"
                );
                None
            }
        };
        replicator_handle.shutdown().await;
        if let Err(err) = replicator.flush_with_lease_token(lease_token).await {
            eprintln!(
                "warning: best-effort unmount metadata WAL replication failed (metadata remains safely in local WAL): {err}"
            );
        }
    }

    if let Some(ev_handle) = evictor_handle {
        ev_handle.shutdown().await;
    }
    if let Some(p_handle) = probe_handle {
        p_handle.shutdown().await;
    }

    // Deliver final unmount result (including any EBUSY error) back to `bottomless unmount <vol>`
    // BEFORE shutting down the IPC listener so the client receives the terminal frame.
    if let Some(reply_tx) = unmount_reply_slot.lock().await.take() {
        let _ = reply_tx.send(wait_res.clone());
    }
    ipc_handle.shutdown().await;

    wait_res
}

type UnmountReplySlot =
    Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<Result<(), String>>>>>;

async fn wait_for_shutdown_or_ipc(
    mut ipc_unmount_rx: bottomless_core::ipc::UnmountRequestReceiver,
    reply_slot: UnmountReplySlot,
) -> Result<(), String> {
    tokio::select! {
        res = wait_for_shutdown_signal() => res,
        maybe_reply = ipc_unmount_rx.recv() => {
            if let Some(reply_tx) = maybe_reply {
                *reply_slot.lock().await = Some(reply_tx);
            }
            Ok(())
        }
    }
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

fn emit_progress_stderr(progress: ProgressInfo, suppress: bool) {
    if suppress {
        return;
    }
    if let Some(msg) = progress.message {
        eprintln!("[{}] {msg}", progress.stage);
    } else if progress.total > 0 {
        eprintln!(
            "[{}] {}/{} ({} / {} bytes)",
            progress.stage,
            progress.done,
            progress.total,
            progress.bytes_done,
            progress.bytes_total
        );
    }
}

async fn resolve_live_ipc_socket_or_fallback(
    config_dir: Option<PathBuf>,
    volume: &str,
) -> Result<LiveIpcSocket, String> {
    if let Some(live) = probe_live_ipc_socket(config_dir.clone(), volume).await? {
        return Ok(live);
    }
    let paths = PlatformPaths::resolve(config_dir, None).map_err(|e| e.to_string())?;
    Ok(LiveIpcSocket {
        path: paths.ipc_socket_path(volume),
        kind: IpcSocketKind::FuseDaemon,
    })
}

async fn run_unmount(args: UnmountArgs) -> Result<(), String> {
    // Prefer live Volume IPC when `target` is a bare Volume name (no path separators) with a
    // running daemon or FSKit extension, even if a local directory with the same name exists in CWD.
    let looks_like_path = args.target.contains('/') || args.target.contains('\\');
    if !looks_like_path
        && let Some(live) = probe_live_ipc_socket(args.config_dir.clone(), &args.target).await?
    {
        match live.kind {
            IpcSocketKind::FskitAppGroup => {
                return unmount_fskit_volume(&args.target, &live.path).await;
            }
            IpcSocketKind::FuseDaemon => {
                let client = IpcClient::new(&live.path);
                client
                    .request(&IpcRequest::Unmount, |p| emit_progress_stderr(p, false))
                    .await
                    .map_err(|e| e.to_string())?;
                println!("Unmounted Bottomless Volume '{}'", args.target);
                return Ok(());
            }
        }
    }

    let target_path = PathBuf::from(&args.target);
    let display = target_path.display().to_string();
    tokio::task::spawn_blocking(move || unmount_path(&target_path))
        .await
        .map_err(|e| format!("unmount task failed: {e}"))?
        .map_err(|e| e.to_string())?;
    println!("Unmounted {display}");
    Ok(())
}

async fn run_redirect(args: RedirectArgs) -> Result<(), String> {
    match args.action {
        RedirectCommands::Add(args) => run_redirect_add(args).await,
        RedirectCommands::Remove(args) => run_redirect_remove(args).await,
        RedirectCommands::List(args) => run_redirect_list(args).await,
    }
}

fn resolve_redirect_volume(
    app_cfg: &AppConfig,
    requested: Option<&str>,
    config_path: &Path,
) -> Result<(String, VolumeConfig), String> {
    if let Some(name) = requested {
        let cfg = app_cfg
            .volumes
            .get(name)
            .ok_or_else(|| format!("volume '{name}' not found in {}", config_path.display()))?;
        return Ok((name.to_owned(), cfg.clone()));
    }
    match app_cfg.volumes.len() {
        0 => Err(format!(
            "no Volumes configured in {}; run `bottomless init` first",
            config_path.display()
        )),
        1 => {
            let (name, cfg) = app_cfg.volumes.iter().next().expect("len == 1");
            Ok((name.clone(), cfg.clone()))
        }
        _ => Err(format!(
            "multiple Volumes configured ({}); pass --volume <name>",
            app_cfg
                .volumes
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

async fn resolve_redirect_mountpoint(
    config_dir: Option<PathBuf>,
    volume: &str,
    explicit: Option<PathBuf>,
) -> Result<PathBuf, String> {
    if let Some(mp) = explicit {
        return absolutize_path(&mp);
    }
    if let Some((_, report)) = probe_live_ipc_socket_with_status(config_dir, volume).await?
        && let Some(mp) = report.mountpoint
    {
        return Ok(PathBuf::from(mp));
    }
    Err(format!(
        "Volume '{volume}' is not mounted; mount it first or pass --mountpoint <path>"
    ))
}

async fn run_redirect_add(args: RedirectAddArgs) -> Result<(), String> {
    let subdir = validate_redirect_subdir(&args.subdir).map_err(|e| e.to_string())?;
    let paths = PlatformPaths::resolve_with_cache_override(
        args.config_dir.clone(),
        None,
        args.cache_dir.as_deref().map(absolutize_path).transpose()?,
    )
    .map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let mut app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;
    let (volume, vol_cfg) =
        resolve_redirect_volume(&app_cfg, args.volume.as_deref(), &config_path)?;
    let mountpoint = resolve_redirect_mountpoint(args.config_dir, &volume, args.mountpoint).await?;
    let target = paths.redirect_target_dir(&vol_cfg.volume_id, &subdir);
    let mountpoint_for_apply = mountpoint.clone();
    let subdir_for_apply = subdir.clone();
    let target_for_apply = target.clone();
    let (normalized, outcome) = tokio::task::spawn_blocking(move || {
        apply_redirect(&mountpoint_for_apply, &subdir_for_apply, &target_for_apply)
    })
    .await
    .map_err(|e| format!("redirect task failed: {e}"))??;

    let volume_cfg = app_cfg
        .volumes
        .get_mut(&volume)
        .ok_or_else(|| format!("volume '{volume}' disappeared from configuration"))?;
    if let Some(existing) = volume_cfg
        .redirects
        .iter_mut()
        .find(|r| r.subdir == normalized)
    {
        existing.target = target.clone();
    } else {
        volume_cfg
            .redirects
            .push(bottomless_core::config::RedirectConfig {
                subdir: normalized.clone(),
                target: target.clone(),
            });
        volume_cfg.redirects.sort_by(|a, b| a.subdir.cmp(&b.subdir));
    }
    app_cfg.save(&config_path).map_err(|e| e.to_string())?;

    match outcome {
        RedirectApplyOutcome::Created => {
            println!(
                "Redirected '{volume}:{normalized}' -> {} (symlink at {})",
                target.display(),
                join_volume_subdir(&mountpoint, &normalized).display()
            );
        }
        RedirectApplyOutcome::AlreadyRedirected => {
            println!(
                "Redirect '{volume}:{normalized}' is already wired to {}",
                target.display()
            );
        }
    }
    Ok(())
}

async fn run_redirect_remove(args: RedirectRemoveArgs) -> Result<(), String> {
    let subdir = validate_redirect_subdir(&args.subdir).map_err(|e| e.to_string())?;
    let paths = PlatformPaths::resolve(args.config_dir.clone(), None).map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let mut app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;
    let (volume, vol_cfg) =
        resolve_redirect_volume(&app_cfg, args.volume.as_deref(), &config_path)?;
    let target = vol_cfg
        .redirects
        .iter()
        .find(|r| r.subdir == subdir)
        .map(|r| r.target.clone())
        .ok_or_else(|| format!("no redirect configured for '{subdir}' in Volume '{volume}'"))?;
    let mountpoint = resolve_redirect_mountpoint(args.config_dir, &volume, args.mountpoint).await?;
    let mountpoint_for_remove = mountpoint.clone();
    let subdir_for_remove = subdir.clone();
    let target_for_remove = target.clone();
    let (_normalized, removed) = tokio::task::spawn_blocking(move || {
        remove_redirect(
            &mountpoint_for_remove,
            &subdir_for_remove,
            &target_for_remove,
        )
    })
    .await
    .map_err(|e| format!("redirect task failed: {e}"))??;

    let volume_cfg = app_cfg
        .volumes
        .get_mut(&volume)
        .ok_or_else(|| format!("volume '{volume}' disappeared from configuration"))?;
    volume_cfg.redirects.retain(|r| r.subdir != subdir);
    app_cfg.save(&config_path).map_err(|e| e.to_string())?;

    if removed {
        println!(
            "Removed redirect '{volume}:{subdir}' (symlink at {}; host-local data at {} left intact)",
            join_volume_subdir(&mountpoint, &subdir).display(),
            target.display()
        );
    } else {
        println!(
            "Removed redirect '{volume}:{subdir}' from config (symlink {} was already absent)",
            join_volume_subdir(&mountpoint, &subdir).display()
        );
    }
    Ok(())
}

async fn run_redirect_list(args: RedirectListArgs) -> Result<(), String> {
    let paths = PlatformPaths::resolve(args.config_dir.clone(), None).map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;

    let mut entries = Vec::new();
    let selected: Vec<(String, VolumeConfig)> = match args.volume.as_deref() {
        Some(name) => {
            let (name, cfg) = resolve_redirect_volume(&app_cfg, Some(name), &config_path)?;
            vec![(name, cfg)]
        }
        None => app_cfg
            .volumes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    };
    for (volume, vol_cfg) in selected {
        let mountpoint =
            resolve_redirect_mountpoint(args.config_dir.clone(), &volume, args.mountpoint.clone())
                .await
                .ok();
        for redirect in &vol_cfg.redirects {
            let source = mountpoint.as_ref().map(|mp| {
                join_volume_subdir(mp, &redirect.subdir)
                    .display()
                    .to_string()
            });
            let active = mountpoint
                .as_ref()
                .is_some_and(|mp| is_redirect_active(mp, &redirect.subdir, &redirect.target));
            entries.push(RedirectListEntry {
                volume: volume.clone(),
                subdir: redirect.subdir.clone(),
                target: redirect.target.clone(),
                source,
                active,
            });
        }
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if entries.is_empty() {
        println!("No redirects configured.");
        return Ok(());
    }
    for entry in entries {
        println!(
            "Volume '{}'  {}  ->  {}  ({})",
            entry.volume,
            entry.subdir,
            entry.target.display(),
            if entry.active { "active" } else { "inactive" }
        );
    }
    Ok(())
}

async fn run_status(args: StatusArgs) -> Result<(), String> {
    let report = if let Some((_live, report)) =
        probe_live_ipc_socket_with_status(args.config_dir.clone(), &args.volume).await?
    {
        report
    } else {
        let live = resolve_live_ipc_socket_or_fallback(args.config_dir, &args.volume).await?;
        IpcClient::new(&live.path).status().await.map_err(|e| {
            format!(
                "failed to query live daemon for Volume '{}' ({}): {e}",
                args.volume,
                live.path.display()
            )
        })?
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("Bottomless Volume '{}'", report.volume_name);
    if let Some(mp) = &report.mountpoint {
        println!("  Mountpoint:       {mp}");
    }
    println!(
        "  Mode:             {}",
        if report.read_only {
            "read-only"
        } else {
            "read-write"
        }
    );
    println!(
        "  Local Cache:      total={} B (clean_unpinned={} B, clean_pinned={} B, dirty={} B, cap={} B)",
        report.cache.total_cache_bytes,
        report.cache.clean_unpinned_bytes,
        report.cache.clean_pinned_bytes,
        report.cache.dirty_bytes,
        report.cache.cache_max_bytes
    );
    println!(
        "  Host Free Space:  free={} B (floor={} B)",
        report.cache.host_free_bytes, report.cache.host_free_floor_bytes
    );
    println!(
        "  Circuit Breaker:  {} (consecutive_transport_failures={})",
        report.circuit_breaker.state, report.circuit_breaker.consecutive_transport_failures
    );
    println!(
        "  Lease:            epoch={}, holder={}, fenced={}, verified_at_ns={}",
        report.lease.epoch,
        report.lease.holder_id,
        report.lease.fenced,
        report.lease.verified_at_ns
    );
    println!(
        "  Pins:             direct={}, pending_propagations={}, pin_sync_gen={}",
        report.pins.direct_pins, report.pins.pending_propagations, report.pins.pin_sync_gen
    );
    if let Some(auth_err) = &report.auth_error {
        println!("  Auth Error:       {auth_err}");
    }
    println!(
        "  Hydration:        adaptive_read_around={}, sibling_prefetch={}, read_around_max_span_bytes={}",
        report.hydration.adaptive_read_around,
        report.hydration.sibling_prefetch,
        report.hydration.read_around_max_span_bytes
    );
    if report.redirects.is_empty() {
        println!("  Redirects:        none");
    } else {
        for r in &report.redirects {
            println!(
                "  Redirect:         {} -> {} ({})",
                r.subdir,
                r.target.display(),
                if r.active { "active" } else { "inactive" }
            );
        }
    }
    Ok(())
}

async fn resolve_volume_path_and_socket(
    volume_or_path: &str,
    optional_path: Option<&str>,
    config_dir: Option<PathBuf>,
) -> Result<(LiveIpcSocket, String), String> {
    let resolved =
        resolve_cli_volume_and_path(volume_or_path, optional_path, config_dir.clone()).await?;
    let live = match resolved.live_socket {
        Some(sock) => sock,
        None => resolve_live_ipc_socket_or_fallback(config_dir, &resolved.volume).await?,
    };
    Ok((live, resolved.volume_path))
}

async fn run_pin(args: PinArgs) -> Result<(), String> {
    let (live, volume_path) =
        resolve_volume_path_and_socket(&args.volume_or_path, args.path.as_deref(), args.config_dir)
            .await?;
    let client = IpcClient::new(&live.path);
    let suppress_progress = args.json;
    let data = client
        .request(&IpcRequest::Pin { path: volume_path }, |p| {
            emit_progress_stderr(p, suppress_progress);
        })
        .await
        .map_err(|e| e.to_string())?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let report: PinReport = serde_json::from_value(data).map_err(|e| e.to_string())?;
    if report.already_pinned {
        println!(
            "Path '{}' (inode {}) is already pinned",
            report.path, report.inode
        );
    } else if report.pending_propagation {
        println!(
            "Pinned '{}' (inode {}); subtree propagation queued in background",
            report.path, report.inode
        );
    } else {
        println!(
            "Pinned '{}' (inode {}): {} newly pinned chunks ({} queued for Hydrate)",
            report.path, report.inode, report.chunks_newly_pinned, report.chunks_queued_hydrate
        );
    }
    Ok(())
}

async fn run_unpin(args: UnpinArgs) -> Result<(), String> {
    let (live, volume_path) =
        resolve_volume_path_and_socket(&args.volume_or_path, args.path.as_deref(), args.config_dir)
            .await?;
    let client = IpcClient::new(&live.path);
    let suppress_progress = args.json;
    let data = client
        .request(&IpcRequest::Unpin { path: volume_path }, |p| {
            emit_progress_stderr(p, suppress_progress);
        })
        .await
        .map_err(|e| e.to_string())?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let report: UnpinReport = serde_json::from_value(data).map_err(|e| e.to_string())?;
    if !report.was_pinned {
        println!(
            "Path '{}' (inode {}) was not directly pinned",
            report.path, report.inode
        );
    } else if report.pending_propagation {
        println!(
            "Unpinned '{}' (inode {}); subtree propagation queued in background",
            report.path, report.inode
        );
    } else {
        println!(
            "Unpinned '{}' (inode {}): {} chunks unpinned",
            report.path, report.inode, report.chunks_unpinned
        );
    }
    Ok(())
}

async fn run_hydrate(args: HydrateArgs) -> Result<(), String> {
    let (live, volume_path) =
        resolve_volume_path_and_socket(&args.volume_or_path, args.path.as_deref(), args.config_dir)
            .await?;
    let client = IpcClient::new(&live.path);
    let suppress_progress = args.json;
    let data = client
        .request(&IpcRequest::Hydrate { path: volume_path }, |p| {
            emit_progress_stderr(p, suppress_progress);
        })
        .await
        .map_err(|e| e.to_string())?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let report: HydrateReport = serde_json::from_value(data).map_err(|e| e.to_string())?;
    println!(
        "Hydrated '{}' (inode {}, {} files): {} chunks hydrated ({} bytes), {} already cached",
        report.path,
        report.inode,
        report.files_scanned,
        report.chunks_hydrated,
        report.bytes_hydrated,
        report.chunks_already_cached
    );
    Ok(())
}

async fn run_evict(args: EvictArgs) -> Result<(), String> {
    let (live, evict_path) = if args.target_bytes.is_some() {
        let live =
            resolve_live_ipc_socket_or_fallback(args.config_dir, &args.volume_or_path).await?;
        (live, None)
    } else {
        let (live, volume_path) = resolve_volume_path_and_socket(
            &args.volume_or_path,
            args.path.as_deref(),
            args.config_dir,
        )
        .await?;
        (live, Some(volume_path))
    };

    let client = IpcClient::new(&live.path);
    let suppress_progress = args.json;
    let data = client
        .request(
            &IpcRequest::Evict {
                path: evict_path,
                target_bytes: args.target_bytes,
            },
            |p| emit_progress_stderr(p, suppress_progress),
        )
        .await
        .map_err(|e| e.to_string())?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let report: EvictReport = serde_json::from_value(data).map_err(|e| e.to_string())?;
    println!(
        "Evicted {} chunks ({} bytes freed, {} skipped)",
        report.chunks_evicted, report.bytes_freed, report.chunks_skipped
    );
    Ok(())
}

async fn run_flush(args: FlushArgs) -> Result<(), String> {
    let paths = PlatformPaths::resolve(args.config_dir.clone(), None).map_err(|e| e.to_string())?;

    // Route over live daemon/FSKit IPC when mounted; fall back to standalone offline flush otherwise.
    if let Some(live) = probe_live_ipc_socket(args.config_dir, &args.volume).await? {
        let client = IpcClient::new(&live.path);
        let suppress_progress = args.json;
        let data = client
            .request(&IpcRequest::Flush, |p| {
                emit_progress_stderr(p, suppress_progress);
            })
            .await
            .map_err(|e| e.to_string())?;

        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
            );
            return Ok(());
        }

        let report: FlushReport = serde_json::from_value(data).map_err(|e| e.to_string())?;
        println!(
            "Flushed Bottomless Volume '{}' (via live daemon): sealed {} files, uploaded {} packs ({} chunks, {} bytes), promoted {} inodes",
            args.volume,
            report.sealed_inodes,
            report.packs_uploaded,
            report.chunks_packed,
            report.bytes_uploaded,
            report.promoted_inodes
        );
        return Ok(());
    }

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
    let remote = Arc::new(open_configured_remote(
        vol_cfg,
        &app_cfg,
        &args.volume,
        keystore.as_ref(),
        args.tls_policy,
        false,
    )?);
    let clock = Arc::new(SystemClock::new());
    let effective_hydration = app_cfg.effective_hydration(&args.volume);
    effective_hydration.validate().map_err(|e| e.to_string())?;
    let (vfs, lease_manager, lease_winner_res) = parallel_cold_start(
        &vol_cfg.data_dir,
        vol_cfg.volume_id,
        keys,
        clock,
        remote.clone(),
        false,
        true,
        effective_hydration.into(),
    )
    .await?;
    if lease_manager.is_fenced() {
        lease_manager
            .verify_lease_uncached()
            .await
            .map_err(|e| e.to_string())?;
    } else {
        let winner = lease_winner_res
            .expect("flush always checks remote Lease")
            .map_err(|e| e.to_string())?;
        lease_manager
            .apply_live_verify_winner(winner)
            .await
            .map_err(|e| e.to_string())?;
    }
    let vfs_for_recovery = vfs.clone();
    tokio::task::spawn_blocking(move || vfs_for_recovery.run_startup_recovery())
        .await
        .map_err(|e| format!("startup recovery task failed: {e}"))?
        .map_err(|e| e.to_string())?;
    vfs.attach_remote_runtime(tokio::runtime::Handle::current());

    let packer = Packer::new(
        vfs.clone(),
        remote.clone(),
        PackerConfig::for_data_dir(&vol_cfg.data_dir),
    )
    .with_lease_manager(Arc::clone(&lease_manager));
    let (summary, lease_token) = packer
        .flush_with_lease_token()
        .await
        .map_err(|e| e.to_string())?;

    let replicator = Replicator::new(vfs, remote, lease_manager, ReplicatorConfig::default());
    let rep_summary = replicator
        .flush_with_lease_token(lease_token)
        .await
        .map_err(|e| e.to_string())?;

    if args.json {
        let report = FlushReport {
            sealed_inodes: summary.sealed_inodes,
            packs_uploaded: summary.packs_uploaded,
            chunks_packed: summary.chunks_packed,
            bytes_uploaded: summary.bytes_uploaded,
            promoted_inodes: summary.promoted_inodes,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    println!(
        "Flushed Bottomless Volume '{}': sealed {} files, uploaded {} packs ({} chunks, {} bytes), promoted {} inodes, snapshot={:?}, bwal={:?} ({} frames)",
        args.volume,
        summary.sealed_inodes,
        summary.packs_uploaded,
        summary.chunks_packed,
        summary.bytes_uploaded,
        summary.promoted_inodes,
        rep_summary.snapshot_uploaded,
        rep_summary.bwal_uploaded,
        rep_summary.bwal_frames_shipped,
    );
    Ok(())
}

async fn run_restore(args: RestoreArgs) -> Result<(), String> {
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

    let effective_tls_policy = resolve_cli_tls_policy(
        args.config_dir.as_deref(),
        None,
        args.tls_policy.map(Into::into),
    )?;

    let env_keystore_fallback = EnvKeyStore::from_env();
    let remote_keystore: Option<&dyn KeyStore> = match keystore.as_deref() {
        Some(ks) => Some(ks),
        None => Some(&env_keystore_fallback),
    };
    let remote = OpenDalRemoteStore::from_uri_with_keystore_and_tls(
        &args.remote,
        remote_keystore,
        args.s3_endpoint.as_deref(),
        args.s3_region.as_deref(),
        args.gdrive_account.as_deref(),
        Some(&args.name),
        effective_tls_policy,
    )
    .map_err(|e| e.to_string())?;

    let mut opts = RestoreOptions::new(args.name, args.remote);
    opts.config_dir = args.config_dir;
    opts.data_dir = args.data_dir;
    opts.key_store_config = key_store_config;
    opts.s3_endpoint = args.s3_endpoint;
    opts.s3_region = args.s3_region;
    opts.gdrive_account = args.gdrive_account;
    opts.tls_policy = args.tls_policy.map(Into::into);
    opts.allow_partial_wal = args.allow_partial_wal;
    opts.settle_window = DEFAULT_LEASE_SETTLE_WINDOW;

    let report = restore_volume(opts, &remote, keystore.as_deref(), &clock)
        .await
        .map_err(|e| e.to_string())?;

    println!("Restored Bottomless Volume '{}'", report.name);
    println!("  Volume ID:        {}", report.volume_id);
    println!(
        "  Lease Epoch:      {} (holder {})",
        report.new_epoch, report.new_holder_id
    );
    println!(
        "  Source Snapshot:  epoch {} gen {} ({} .bwal replayed)",
        report.source_epoch, report.source_snap_gen, report.replayed_bwals
    );
    if let Some(gap) = report.wal_gap_stopped_at {
        eprintln!(
            "warning: WAL replay stopped at missing sequence {gap:010}.bwal (--allow-partial-wal)"
        );
    }
    println!(
        "  Reconcile:        rolled_back={}, dropped_pending_extents={}, deleted_unpacked_chunks={}, swept_unlinked={}",
        report.reconcile.rolled_back_inodes,
        report.reconcile.dropped_pending_extents,
        report.reconcile.deleted_unpacked_chunks,
        report.reconcile.swept_unlinked_inodes,
    );
    println!("  Data Dir:         {}", report.data_dir.display());
    println!("  Config File:      {}", report.config_path.display());

    if !report.reconcile.unlinked_uncommitted_paths.is_empty() {
        eprintln!(
            "warning: unlinked {} never-committed file(s) whose Dirty Chunks were never uploaded:",
            report.reconcile.unlinked_uncommitted_paths.len()
        );
        for p in &report.reconcile.unlinked_uncommitted_paths {
            eprintln!("  - {p}");
        }
    }

    Ok(())
}

async fn run_gc(args: GcArgs) -> Result<(), String> {
    let paths = PlatformPaths::resolve(args.config_dir.clone(), None).map_err(|e| e.to_string())?;

    // Route over live daemon/FSKit IPC when mounted; fall back to standalone direct GC otherwise.
    if let Some(live) = probe_live_ipc_socket(args.config_dir, &args.volume).await? {
        let client = IpcClient::new(&live.path);
        let suppress_progress = args.json;
        let data = client
            .request(
                &IpcRequest::Gc {
                    sweep_orphans: args.sweep_orphans,
                },
                |p| emit_progress_stderr(p, suppress_progress),
            )
            .await
            .map_err(|e| e.to_string())?;

        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
            );
            return Ok(());
        }

        let report: GcReport = serde_json::from_value(data).map_err(|e| e.to_string())?;
        print_gc_report(&args.volume, &report, true);
        return Ok(());
    }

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
    let remote = Arc::new(open_configured_remote(
        vol_cfg,
        &app_cfg,
        &args.volume,
        keystore.as_ref(),
        args.tls_policy,
        false,
    )?);
    let clock = Arc::new(SystemClock::new());
    let local_state = read_local_lease_state_readonly(&vol_cfg.data_dir.join("local.db"))
        .map_err(|e| e.to_string())?;
    let lease_manager = Arc::new(LeaseManager::from_local_state_deferred(
        &vol_cfg.data_dir,
        local_state,
        remote.clone(),
        vol_cfg.volume_id,
        keys.clone(),
        clock.clone(),
    ));
    if lease_manager.is_fenced() {
        lease_manager
            .verify_lease_uncached()
            .await
            .map_err(|e| e.to_string())?;
    }

    // Prime OAuth2 once, then overlap read-only remote manifest verification and live uncached
    // Lease verification strictly BEFORE opening `LocalVfs` so a fenced host never mutates
    // `meta.db` via mount-time recovery or GC (ADR-0001/0007).
    remote
        .prime_auth()
        .await
        .map_err(|e| format!("failed to authenticate with remote storage: {e}"))?;
    let (manifest_res, lease_res) = tokio::join!(
        verify_remote_manifest(remote.as_ref(), &keys, false),
        lease_manager.verify_lease_uncached(),
    );
    lease_res.map_err(|e| e.to_string())?;
    manifest_res?;

    let data_dir_for_open = vol_cfg.data_dir.clone();
    let remote_for_open = remote.clone();
    let lm_for_attach = Arc::clone(&lease_manager);
    let vfs = tokio::task::spawn_blocking(move || {
        let vfs = LocalVfs::open_with_runtime(
            &data_dir_for_open,
            keys,
            clock,
            DEFAULT_SEAL_DEBOUNCE_NS,
            remote_for_open,
            SpaceManagerConfig::for_data_dir(&data_dir_for_open),
        )?;
        lm_for_attach.attach_local_cache(vfs.local_cache());
        Ok::<_, bottomless_core::vfs::VfsError>(vfs)
    })
    .await
    .map_err(|e| format!("local VFS startup task failed: {e}"))?
    .map_err(|e| e.to_string())?;
    let vfs = Arc::new(vfs);
    vfs.attach_remote_runtime(tokio::runtime::Handle::current());
    let replicator = Arc::new(Replicator::new(
        vfs.clone(),
        remote.clone(),
        Arc::clone(&lease_manager),
        ReplicatorConfig::default(),
    ));
    let pack_gc = PackGc::new(vfs, remote, lease_manager, replicator, GcConfig::default());
    let report = pack_gc
        .run(args.sweep_orphans)
        .await
        .map_err(|e| e.to_string())?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    print_gc_report(&args.volume, &report, false);
    Ok(())
}

fn print_gc_report(volume: &str, report: &GcReport, via_daemon: bool) {
    let mode = if via_daemon { " (via live daemon)" } else { "" };
    println!(
        "Pack GC complete for Bottomless Volume '{volume}'{mode}: compacted={} empty_drained={} new_packs={} chunks_migrated={} ({} B), grace_stamped={}, deleted={}, deferred_by_snapshot_barrier={}, orphans_swept={}",
        report.packs_compacted,
        report.packs_empty_drained,
        report.new_packs_created,
        report.chunks_migrated,
        report.bytes_migrated,
        report.packs_grace_stamped,
        report.packs_deleted,
        report.packs_deferred_by_snapshot_barrier,
        report.orphans_swept,
    );
}

async fn run_verify(args: VerifyArgs) -> Result<(), String> {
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

    let keystore = build_volume_keystore(vol_cfg, &args.passphrase_env)?;
    let keys = load_volume_keys(vol_cfg, keystore.as_ref())?;
    let remote = open_configured_remote(
        vol_cfg,
        &app_cfg,
        &args.volume,
        keystore.as_ref(),
        args.tls_policy,
        true,
    )?;

    let report = verify_volume(
        &vol_cfg.data_dir,
        &remote,
        vol_cfg.volume_id,
        &keys,
        args.full,
    )
    .await
    .map_err(|e| e.to_string())?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Verify Bottomless Volume '{}': {}",
            args.volume,
            if report.ok { "OK" } else { "FAILED" }
        );
        println!(
            "  Manifest MAC:     {}",
            if report.manifest_ok { "ok" } else { "FAILED" }
        );
        println!(
            "  Lease:            local_epoch={} winner_epoch={:?} fenced={}",
            report.lease_local_epoch, report.lease_winner_epoch, report.lease_fenced
        );
        println!(
            "  Extents:          checked={} dangling={}",
            report.extents_checked, report.dangling_extents
        );
        println!(
            "  Packs:            checked={} missing={} corrupt={}",
            report.packs_checked,
            report.missing_packs.len(),
            report.corrupt_packs.len()
        );
        if report.full_scan {
            println!(
                "  Chunks (--full):  verified={} ({} B) corrupt={}",
                report.chunks_verified,
                report.bytes_verified,
                report.corrupt_chunks.len()
            );
        }
        for err in &report.errors {
            eprintln!("  integrity error: {err}");
        }
    }

    if !report.ok {
        return Err(format!(
            "integrity verification failed for Volume '{}' ({} error(s))",
            args.volume,
            report.errors.len()
        ));
    }
    Ok(())
}

fn absolutize_path(path: &Path) -> Result<PathBuf, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to resolve current directory: {e}"))?;
    Ok(absolutize_with_cwd(path, &cwd))
}

async fn run_mount_daemon(args: MountArgs, abs_mountpoint: PathBuf) -> Result<(), String> {
    let abs_config_dir = args
        .config_dir
        .as_deref()
        .map(absolutize_path)
        .transpose()?;
    let paths = PlatformPaths::resolve(abs_config_dir.clone(), None).map_err(|e| e.to_string())?;
    let config_path = paths.config_file();
    let app_cfg = AppConfig::load(&config_path).map_err(|e| e.to_string())?;
    let vol_cfg = app_cfg.volumes.get(&args.volume).ok_or_else(|| {
        format!(
            "volume '{}' not found in {}",
            args.volume,
            config_path.display()
        )
    })?;

    if let Some(live) = probe_live_ipc_socket(abs_config_dir.clone(), &args.volume).await? {
        return Err(format!(
            "Volume '{}' is already mounted and listening on {}",
            args.volume,
            live.path.display()
        ));
    }
    let socket_path = paths.ipc_socket_path(&args.volume);

    let log_path = match args.log_file.as_deref() {
        Some(p) => absolutize_path(p)?,
        None => absolutize_path(&vol_cfg.data_dir.join("daemon.log"))?,
    };
    let (log_file, log_start_offset) = prepare_daemon_log_file(&log_path, &vol_cfg.data_dir)?;
    let stdout_file = log_file
        .try_clone()
        .map_err(|e| format!("failed to clone daemon log handle: {e}"))?;

    let exe = std::env::current_exe()
        .map_err(|e| format!("failed to resolve current executable for --daemon: {e}"))?;

    let mut cmd = ProcessCommand::new(&exe);
    cmd.arg("mount")
        .arg(&args.volume)
        .arg("--mountpoint")
        .arg(&abs_mountpoint)
        .arg("--backend")
        .arg("fuse")
        .arg("--daemon-child");
    if let Some(ref cfg_dir) = abs_config_dir {
        cmd.arg("--config-dir").arg(cfg_dir);
    }
    if args.readonly {
        cmd.arg("--readonly");
    }
    if args.passphrase_env != DEFAULT_PASSPHRASE_ENV {
        cmd.arg("--passphrase-env").arg(&args.passphrase_env);
    }
    if let Some(policy) = args.tls_policy {
        cmd.arg("--tls-policy")
            .arg(TlsPolicy::from(policy).as_str());
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(log_file));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid()` is async-signal-safe and is executed in the child immediately before
        // `execve`, never forking after starting Tokio/SQLite/macOS frameworks without exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn detached daemon '{}': {e}", exe.display()))?;
    let pid = child.id();

    let client = IpcClient::new(&socket_path);
    let deadline = Instant::now() + DAEMON_STARTUP_TIMEOUT;
    let expected_mountpoint = abs_mountpoint.display().to_string();
    let mut readiness_backoff = ReadinessBackoff::new(READINESS_POLL_INITIAL, READINESS_POLL_MAX);

    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("failed to check daemon child status: {e}"))?
        {
            let tail = read_log_tail(&log_path, log_start_offset, DAEMON_LOG_TAIL_BYTES);
            return Err(format!(
                "daemon process (pid {pid}) exited early with {status}; log ({}):\n{tail}",
                log_path.display()
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero()
            && let Ok(Ok(report)) = tokio::time::timeout(remaining, client.status()).await
        {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| format!("failed to check daemon child status: {e}"))?
            {
                let tail = read_log_tail(&log_path, log_start_offset, DAEMON_LOG_TAIL_BYTES);
                return Err(format!(
                    "daemon process (pid {pid}) exited early with {status}; log ({}):\n{tail}",
                    log_path.display()
                ));
            }

            if report.mountpoint.as_deref() == Some(expected_mountpoint.as_str()) {
                let mode = if report.read_only {
                    "read-only"
                } else {
                    "read-write"
                };
                println!(
                    "Mounted Bottomless Volume '{}' as daemon (pid {}, {}) at {}",
                    args.volume, pid, mode, expected_mountpoint
                );
                println!("  IPC Socket: {}", socket_path.display());
                println!("  Log File:   {}", log_path.display());
                return Ok(());
            }
        }

        if Instant::now() >= deadline {
            let exit_note = terminate_wedged_daemon(&mut child, pid);
            let tail = read_log_tail(&log_path, log_start_offset, DAEMON_LOG_TAIL_BYTES);
            return Err(format!(
                "timed out after {}s waiting for daemon (pid {pid}, {exit_note}) on IPC socket {}; log ({}):\n{tail}",
                DAEMON_STARTUP_TIMEOUT.as_secs(),
                socket_path.display(),
                log_path.display()
            ));
        }

        let sleep_for = readiness_backoff
            .next_delay()
            .min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}

fn terminate_wedged_daemon(child: &mut std::process::Child, pid: u32) -> String {
    match child.try_wait() {
        Ok(Some(status)) => return format!("exited with {status}"),
        Ok(None) => {}
        Err(e) => return format!("status check failed: {e}"),
    }

    #[cfg(unix)]
    {
        if let Ok(raw_pid) = libc::pid_t::try_from(pid) {
            // SAFETY: `raw_pid` is the live child process we spawned and have not yet reaped.
            unsafe {
                libc::kill(raw_pid, libc::SIGTERM);
            }
        }
        let term_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < term_deadline {
            match child.try_wait() {
                Ok(Some(status)) => return format!("terminated on timeout ({status})"),
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => return format!("status check failed after SIGTERM: {e}"),
            }
        }
    }

    let _ = child.kill();
    match child.wait() {
        Ok(status) => format!("killed after timeout ({status})"),
        Err(e) => format!("kill wait failed: {e}"),
    }
}

fn validate_daemon_log_parent(parent: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "failed to stat daemon log directory '{}': {e}",
            parent.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "daemon log directory '{}' must be a real directory (not a symlink)",
            parent.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "daemon log directory '{}' is owned by uid {}, expected uid {euid}",
                parent.display(),
                meta.uid()
            ));
        }
    }
    Ok(())
}

fn prepare_daemon_log_file(log_path: &Path, volume_data_dir: &Path) -> Result<(File, u64), String> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let existed = match std::fs::symlink_metadata(parent) {
            Ok(_) => {
                validate_daemon_log_parent(parent)?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)
                        .map_err(|e| {
                            format!(
                                "failed to create daemon log directory '{}': {e}",
                                parent.display()
                            )
                        })?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "failed to create daemon log directory '{}': {e}",
                            parent.display()
                        )
                    })?;
                }
                validate_daemon_log_parent(parent)?;
                false
            }
            Err(e) => {
                return Err(format!(
                    "failed to inspect daemon log directory '{}': {e}",
                    parent.display()
                ));
            }
        };

        #[cfg(unix)]
        if !existed || parent == volume_data_dir || parent.starts_with(volume_data_dir) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| {
                    format!(
                        "failed to set 0700 permissions on daemon log directory '{}': {e}",
                        parent.display()
                    )
                },
            )?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(log_path)
        .map_err(|e| format!("failed to open daemon log '{}': {e}", log_path.display()))?;

    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat daemon log '{}': {e}", log_path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "daemon log '{}' must be a regular file",
            log_path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "daemon log '{}' is owned by uid {}, expected uid {euid}",
                log_path.display(),
                meta.uid()
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "failed to set 0600 permissions on daemon log '{}': {e}",
                    log_path.display()
                )
            })?;
    }

    let start_offset = meta.len();
    Ok((file, start_offset))
}

fn read_log_tail(log_path: &Path, start_offset: u64, max_bytes: usize) -> String {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let Ok(mut file) = opts.open(log_path) else {
        return "<unable to open log file>".to_string();
    };
    let Ok(meta) = file.metadata() else {
        return "<unable to stat log file>".to_string();
    };
    if !meta.is_file() {
        return "<log path is not a regular file>".to_string();
    }
    let end = meta.len();
    let effective_start = if end > start_offset {
        let new_bytes = end - start_offset;
        if new_bytes > max_bytes as u64 {
            end - max_bytes as u64
        } else {
            start_offset
        }
    } else {
        end.saturating_sub(max_bytes as u64)
    };
    if file.seek(SeekFrom::Start(effective_start)).is_err() {
        return "<unable to seek log file>".to_string();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return "<unable to read log file>".to_string();
    }
    let text = String::from_utf8_lossy(&buf).trim().to_string();
    if text.is_empty() {
        "<empty log>".to_string()
    } else {
        text
    }
}

fn run_service_template(args: ServiceTemplateArgs) -> Result<(), String> {
    let explicit_config_dir = args.config_dir.is_some();
    let paths = PlatformPaths::resolve(args.config_dir.clone(), None).map_err(|e| e.to_string())?;
    let default_data_dir = AppConfig::load(&paths.config_file())
        .ok()
        .and_then(|cfg| cfg.volumes.get(&args.volume).map(|v| v.data_dir.clone()))
        .unwrap_or_else(|| paths.volume_data_dir(&args.volume, None));

    let embedded_config_dir = resolve_embedded_config_dir_from_env(
        &paths.config_dir,
        explicit_config_dir,
        args.platform,
    )?;

    let mountpoint = match args.mountpoint {
        Some(mp) => mp,
        None => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            home.join("bottomless").join(&args.volume)
        }
    };

    let binary = args
        .binary
        .or_else(|| {
            #[cfg(target_os = "macos")]
            {
                let app_cli = PathBuf::from(bottomless_cli::fskit::MACOS_APP_CLI_PATH);
                if app_cli.exists() {
                    return Some(app_cli);
                }
            }
            std::env::current_exe().ok()
        })
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin/bottomless"));

    let log_file = match args.log_file {
        Some(p) => Some(p),
        None => match args.platform {
            ServicePlatform::Macos => Some(default_data_dir.join("daemon.log")),
            ServicePlatform::Linux => None,
        },
    };

    let rendered = render_service_template(&ServiceTemplateOptions {
        platform: args.platform,
        volume: args.volume,
        mountpoint,
        binary,
        log_file,
        config_dir: embedded_config_dir,
        readonly: args.readonly,
        backend: args.backend.map(Into::into),
    })?;

    if let Some(output_path) = args.output {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create output directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
        std::fs::write(&output_path, &rendered).map_err(|e| {
            format!(
                "failed to write service template to '{}': {e}",
                output_path.display()
            )
        })?;
        println!("Wrote service template to {}", output_path.display());
    } else {
        print!("{rendered}");
    }

    Ok(())
}

fn run_service_install(args: ServiceInstallArgs) -> Result<(), String> {
    let mountpoint = args.mountpoint.or(args.mountpoint_flag);
    let result = install_service(&ServiceInstallOptions {
        volume: args.volume,
        mountpoint,
        binary: args.binary,
        log_file: args.log_file,
        config_dir: args.config_dir,
        readonly: args.readonly,
        backend: args.backend.map(Into::into),
    })?;
    println!(
        "Installed and loaded {} service '{}' for Volume '{}'",
        result.platform, result.service_name, result.volume
    );
    println!("  Definition: {}", result.definition_path.display());
    println!("  Mountpoint: {}", result.mountpoint.display());
    Ok(())
}

fn run_service_uninstall(args: ServiceUninstallArgs) -> Result<(), String> {
    let _ = args.config_dir;
    let result = uninstall_service(&args.volume)?;
    if result.removed_definition {
        println!(
            "Uninstalled {} service '{}' for Volume '{}' (removed {})",
            result.platform,
            result.service_name,
            result.volume,
            result.definition_path.display()
        );
    } else {
        println!(
            "Service '{}' for Volume '{}' was already absent (unloaded if running)",
            result.service_name, result.volume
        );
    }
    Ok(())
}

async fn run_service_status(args: ServiceStatusArgs) -> Result<(), String> {
    let reports = query_service_status(args.volume.as_deref(), args.config_dir).await?;
    if args.json {
        if args.volume.is_some()
            && let Some(single) = reports.first()
        {
            println!(
                "{}",
                serde_json::to_string_pretty(single).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&reports).map_err(|e| e.to_string())?
            );
        }
        return Ok(());
    }

    if reports.is_empty() {
        println!("No configured Bottomless Volumes found.");
        return Ok(());
    }

    for (idx, report) in reports.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        print_service_status_report(report);
    }
    Ok(())
}

fn print_service_status_report(report: &ServiceStatusReport) {
    println!(
        "Bottomless Service '{}' ({})",
        report.volume, report.service_name
    );
    println!("  Platform:        {}", report.platform);
    println!("  Definition:      {}", report.definition_path.display());
    println!("  Installed:       {}", report.installed);
    println!(
        "  Enabled:         {}",
        match report.enabled {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    );
    println!(
        "  State:           {} (active={})",
        report.state, report.active
    );
    if let Some(pid) = report.pid {
        println!("  PID:             {pid}");
    }
    if let Some(code) = report.last_exit_code {
        println!("  Last Exit Code:  {code}");
    }
    if report.ipc_live {
        let sock = report
            .ipc_socket
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<live>".to_string());
        if let Some(ref mp) = report.mountpoint {
            println!("  IPC Socket:      live ({sock}, mountpoint={mp})");
        } else {
            println!("  IPC Socket:      live ({sock})");
        }
    } else {
        println!("  IPC Socket:      not running");
    }
}

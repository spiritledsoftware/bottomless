//! End-to-end `bottomless init` workflow.

use std::fs;
use std::path::PathBuf;

use thiserror::Error;
use uuid::Uuid;

use crate::clock::Clock;
use crate::config::{AppConfig, ConfigError, KeyStoreConfig, PlatformPaths, VolumeConfig};
use crate::crypto::{MasterKey, VolumeId, VolumeKeys};
use crate::db::{DbError, init_local_db, init_meta_db};
use crate::keystore::{KeyStore, KeyStoreError};
use crate::manifest::{
    LeaseRecord, MANIFEST_REMOTE_PATH, ManifestError, REMOTE_PREFIXES, VolumeManifest,
};
use crate::remote::{RemoteError, RemoteStore};
use crate::vfs::CasePolicy;

/// Local subdirectories created under `<volume_data_dir>` per DESIGN.md §6.
const LOCAL_DATA_SUBDIRS: [&str; 4] = ["chunks", "tmp", "work", "wal_stage"];

/// Options for [`init_volume`].
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub name: String,
    pub remote_uri: String,
    pub config_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub case_policy: CasePolicy,
    pub allow_spotlight: bool,
    pub key_store_config: KeyStoreConfig,
    /// When `false` (e.g., `--key-store env`), skip persisting the key to `keystore`
    /// and rely on the user saving the printed `BOTTOMLESS_RECOVERY_KEY`.
    pub persist_key: bool,
}

/// Result returned by [`init_volume`].
#[derive(Debug)]
pub struct InitResult {
    pub name: String,
    pub volume_id: VolumeId,
    pub holder_id: Uuid,
    pub recovery_key: String,
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub manifest: VolumeManifest,
}

/// Errors returned by [`init_volume`].
#[derive(Debug, Error)]
pub enum InitError {
    #[error("remote already contains an initialized Volume ({MANIFEST_REMOTE_PATH} exists)")]
    RemoteAlreadyInitialized,
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
    #[error("remote storage error: {0}")]
    Remote(#[from] RemoteError),
    #[error("keystore error: {0}")]
    KeyStore(#[from] KeyStoreError),
    #[error("manifest/lease error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Initialize a brand-new encrypted Bottomless Volume end-to-end.
pub async fn init_volume(
    opts: InitOptions,
    remote: &dyn RemoteStore,
    keystore: &dyn KeyStore,
    clock: &dyn Clock,
) -> Result<InitResult, InitError> {
    validate_volume_name(&opts.name)?;

    let paths = PlatformPaths::resolve(opts.config_dir.clone(), None)?;
    let config_path = paths.config_file();
    let mut app_config = AppConfig::load(&config_path)?;
    if app_config.volumes.contains_key(&opts.name) {
        return Err(ConfigError::DuplicateVolume(opts.name).into());
    }

    if remote.exists(MANIFEST_REMOTE_PATH).await? {
        return Err(InitError::RemoteAlreadyInitialized);
    }

    let now_ns = clock.now_ns();
    let volume_id = VolumeId::new_v4();
    let holder_id = Uuid::new_v4();
    let master_key = MasterKey::generate();
    let keys = VolumeKeys::derive(&master_key, &volume_id);
    let recovery_key = master_key.to_recovery_key();

    // 1. Pre-create remote prefixes (`meta/`, `meta/leases/`, `meta/epochs/`, `packs/`).
    for prefix in REMOTE_PREFIXES {
        remote.create_dir(prefix).await?;
    }

    // 2. Write MAC-authenticated `meta/volume.json`.
    let manifest = VolumeManifest::new(volume_id, opts.case_policy, now_ns, &keys);
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(ManifestError::from)?;
    remote.put(MANIFEST_REMOTE_PATH, manifest_bytes).await?;

    // 3. Write AEAD-encrypted epoch-1 Lease (`meta/leases/000001_<holder_id>.json.enc`).
    let lease = LeaseRecord {
        volume_id,
        epoch: 1,
        holder_id,
        acquired_at_ns: now_ns,
    };
    let (lease_remote_path, lease_bytes) = lease.encrypt(&keys)?;
    remote.put(&lease_remote_path, lease_bytes).await?;

    // 4. Persist master key via KeyStore when requested.
    if opts.persist_key {
        keystore.store_master_key(&volume_id, &master_key)?;
    }

    // 5. Create local data directory layout and initialize `meta.db` and `local.db`.
    let data_dir = paths.volume_data_dir(&volume_id, opts.data_dir.as_deref());
    fs::create_dir_all(&data_dir)?;
    for sub in LOCAL_DATA_SUBDIRS {
        fs::create_dir_all(data_dir.join(sub))?;
    }

    let meta_conn = init_meta_db(
        &data_dir.join("meta.db"),
        volume_id,
        opts.case_policy,
        now_ns,
        opts.allow_spotlight,
    )?;
    drop(meta_conn);

    let local_conn = init_local_db(&data_dir.join("local.db"), holder_id, now_ns)?;
    drop(local_conn);

    // 6. Save secret-free entry in `config.toml`.
    app_config.volumes.insert(
        opts.name.clone(),
        VolumeConfig {
            volume_id,
            remote_uri: opts.remote_uri,
            data_dir: data_dir.clone(),
            case_policy: opts.case_policy,
            key_store: opts.key_store_config,
        },
    );
    app_config.save(&config_path)?;

    Ok(InitResult {
        name: opts.name,
        volume_id,
        holder_id,
        recovery_key,
        data_dir,
        config_path,
        manifest,
    })
}

fn validate_volume_name(name: &str) -> Result<(), ConfigError> {
    if name.trim().is_empty() {
        return Err(ConfigError::InvalidVolumeName(
            "volume name must not be empty".into(),
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(ConfigError::InvalidVolumeName(format!(
            "volume name '{name}' contains invalid path characters"
        )));
    }
    Ok(())
}

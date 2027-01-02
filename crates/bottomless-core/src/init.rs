//! End-to-end `bottomless init` workflow.

use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;
use uuid::Uuid;

use crate::clock::Clock;
use crate::config::{
    AppConfig, ConfigError, KeyStoreConfig, PlatformPaths, VolumeConfig, validate_volume_name,
};
use crate::crypto::{MasterKey, VolumeId, VolumeKeys};
use crate::db::{DbError, init_local_db, init_meta_db};
use crate::keystore::{KeyStore, KeyStoreError};
use crate::manifest::{
    LeaseRecord, MANIFEST_REMOTE_PATH, ManifestError, REMOTE_PREFIXES, VolumeManifest,
};
use crate::remote::{RemoteError, RemoteStore};
use crate::tls::TlsPolicy;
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
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub gdrive_account: Option<String>,
    pub tls_policy: Option<TlsPolicy>,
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
///
/// Pass `keystore = None` for read-only environment-key setups (`--key-store env`)
/// where the caller prints the recovery key for the user to save manually.
///
/// Local state (keystore + `meta.db` + `local.db`) is initialized *before* writing
/// remote objects so a local keychain or disk failure never leaves the remote half-initialized.
pub async fn init_volume(
    opts: InitOptions,
    remote: &dyn RemoteStore,
    keystore: Option<&dyn KeyStore>,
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

    // 1. Persist master key via KeyStore first so a keychain/keyfile failure
    //    cannot leave remote storage half-initialized.
    if let Some(ks) = keystore {
        ks.store_master_key(&volume_id, &master_key)?;
    }

    // 2. Create local data directory layout and initialize `meta.db` and `local.db`.
    let data_dir = paths.volume_data_dir(&opts.name, opts.data_dir.as_deref());
    let data_dir_preexisted = data_dir.exists();
    let local_init_res: Result<(), InitError> = (|| {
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
        Ok(())
    })();

    if let Err(err) = local_init_res {
        InitRollback {
            remote,
            keystore,
            volume_id: &volume_id,
            data_dir: &data_dir,
            data_dir_preexisted,
            lease_path: None,
            delete_manifest: false,
            created_prefixes: &[],
        }
        .run()
        .await;
        return Err(err);
    }

    // 3. Pre-create remote prefixes, write `meta/volume.json`, and write epoch-1 `Lease`.
    let manifest = VolumeManifest::new(volume_id, opts.case_policy, now_ns, &keys);
    let mut created_prefixes: Vec<&'static str> = Vec::new();
    let mut manifest_written = false;
    let mut lease_written_path: Option<String> = None;

    let remote_init_res: Result<(), InitError> = async {
        for prefix in REMOTE_PREFIXES {
            remote.create_dir(prefix).await?;
            created_prefixes.push(prefix);
        }

        let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(ManifestError::from)?;
        manifest_written = true;
        remote.put(MANIFEST_REMOTE_PATH, manifest_bytes).await?;

        let lease = LeaseRecord {
            volume_id,
            epoch: 1,
            holder_id,
            acquired_at_ns: now_ns,
        };
        let (lease_remote_path, lease_bytes) = lease.encrypt(&keys)?;
        lease_written_path = Some(lease_remote_path.clone());
        remote.put(&lease_remote_path, lease_bytes).await?;
        Ok(())
    }
    .await;

    if let Err(err) = remote_init_res {
        InitRollback {
            remote,
            keystore,
            volume_id: &volume_id,
            data_dir: &data_dir,
            data_dir_preexisted,
            lease_path: lease_written_path.as_deref(),
            delete_manifest: manifest_written,
            created_prefixes: &created_prefixes,
        }
        .run()
        .await;
        return Err(err);
    }

    // 4. Save secret-free entry in `config.toml`.
    app_config.volumes.insert(
        opts.name.clone(),
        VolumeConfig {
            volume_id,
            remote_uri: opts.remote_uri,
            data_dir: data_dir.clone(),
            case_policy: opts.case_policy,
            key_store: opts.key_store_config,
            s3_endpoint: opts.s3_endpoint,
            s3_region: opts.s3_region,
            gdrive_account: opts.gdrive_account,
            default_backend: None,
            tls_policy: opts.tls_policy,
            hydration: None,
            redirects: Vec::new(),
        },
    );
    if let Err(err) = app_config.save(&config_path) {
        InitRollback {
            remote,
            keystore,
            volume_id: &volume_id,
            data_dir: &data_dir,
            data_dir_preexisted,
            lease_path: lease_written_path.as_deref(),
            delete_manifest: manifest_written,
            created_prefixes: &created_prefixes,
        }
        .run()
        .await;
        return Err(err.into());
    }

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

struct InitRollback<'a> {
    remote: &'a dyn RemoteStore,
    keystore: Option<&'a dyn KeyStore>,
    volume_id: &'a VolumeId,
    data_dir: &'a Path,
    data_dir_preexisted: bool,
    lease_path: Option<&'a str>,
    delete_manifest: bool,
    created_prefixes: &'a [&'a str],
}

impl InitRollback<'_> {
    async fn run(self) {
        if let Some(path) = self.lease_path {
            let _ = self.remote.delete(path).await;
        }
        if self.delete_manifest {
            let _ = self.remote.delete(MANIFEST_REMOTE_PATH).await;
        }
        for prefix in self.created_prefixes.iter().rev() {
            let _ = self.remote.delete(prefix).await;
        }
        if let Some(ks) = self.keystore {
            let _ = ks.delete_master_key(self.volume_id);
        }
        if !self.data_dir_preexisted {
            let _ = fs::remove_dir_all(self.data_dir);
        }
    }
}

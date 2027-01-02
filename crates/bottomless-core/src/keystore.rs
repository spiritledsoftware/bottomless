//! Cross-platform `KeyStore` seam: OS keychain, Argon2id keyfile, env fallback, and in-memory test store.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{CryptoError, MasterKey, VolumeId, decrypt_aead, encrypt_aead, fill_os_random};

/// Environment variable for headless recovery-key loading.
pub const RECOVERY_KEY_ENV_VAR: &str = "BOTTOMLESS_RECOVERY_KEY";

/// Service name used for OS keychain entries.
pub const KEYCHAIN_SERVICE_NAME: &str = "bottomless";

const KEYFILE_FORMAT_VERSION: u32 = 1;
const KEYFILE_AAD_PREFIX: &[u8] = b"bottomless-keyfile-v1\0";
const SECRETS_FILE_FORMAT_VERSION: u32 = 1;
const SECRETS_FILE_AAD_PREFIX: &[u8] = b"bottomless-secrets-v1\0";

/// Argon2id parameters per DESIGN.md §4: `m = 64 MiB (65536 KiB), t = 3, p = 4`.
pub const ARGON2_M_COST_KIB: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 4;

/// Bounded per-instance KEK cache capacity. Sized so both the primary keyfile salt and
/// companion `.secrets` salt (plus recent rotations) stay resident without thrashing.
const KEK_CACHE_CAPACITY: usize = 8;

/// Errors returned by [`KeyStore`] implementations.
#[derive(Debug, Error)]
pub enum KeyStoreError {
    #[error("master key not found for volume {0}")]
    NotFound(VolumeId),
    #[error("secret not found for account '{0}'")]
    SecretNotFound(String),
    #[error("keystore is read-only and cannot persist keys")]
    ReadOnly,
    #[error("OS keychain error: {0}")]
    Keychain(String),
    #[error("keyfile error: {0}")]
    Keyfile(String),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Explicit seam for persisting and loading a Volume's 32-byte [`MasterKey`] and named OAuth/backend secrets.
pub trait KeyStore: Send + Sync {
    fn store_master_key(&self, volume_id: &VolumeId, key: &MasterKey) -> Result<(), KeyStoreError>;
    fn load_master_key(&self, volume_id: &VolumeId) -> Result<MasterKey, KeyStoreError>;
    fn delete_master_key(&self, volume_id: &VolumeId) -> Result<(), KeyStoreError>;

    /// Persist a named secret (such as Google Drive OAuth credentials) under `account`.
    fn store_secret(&self, account: &str, secret: &str) -> Result<(), KeyStoreError>;
    /// Load a named secret previously stored under `account`.
    fn load_secret(&self, account: &str) -> Result<String, KeyStoreError>;
    /// Delete a named secret stored under `account` (idempotent if missing).
    fn delete_secret(&self, account: &str) -> Result<(), KeyStoreError>;
}

/// OS keychain adapter backed by `keyring` (macOS Keychain, Linux Secret Service, Windows Credential Manager).
#[derive(Debug, Clone)]
pub struct OsKeychainKeyStore {
    service: String,
}

impl Default for OsKeychainKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl OsKeychainKeyStore {
    pub fn new() -> Self {
        Self {
            service: KEYCHAIN_SERVICE_NAME.to_string(),
        }
    }

    fn entry(&self, volume_id: &VolumeId) -> Result<keyring::Entry, KeyStoreError> {
        self.entry_for_account(&volume_id.to_string())
    }

    fn entry_for_account(&self, account: &str) -> Result<keyring::Entry, KeyStoreError> {
        keyring::Entry::new(&self.service, account).map_err(|e| match e {
            keyring::Error::NoDefaultStore => match keyring::Entry::store_status() {
                Err(init_err) => KeyStoreError::Keychain(init_err.to_string()),
                Ok(()) => KeyStoreError::Keychain(e.to_string()),
            },
            other => KeyStoreError::Keychain(other.to_string()),
        })
    }
}

impl KeyStore for OsKeychainKeyStore {
    fn store_master_key(&self, volume_id: &VolumeId, key: &MasterKey) -> Result<(), KeyStoreError> {
        let mut recovery = key.to_recovery_key();
        let res = self
            .entry(volume_id)?
            .set_password(&recovery)
            .map_err(|e| KeyStoreError::Keychain(e.to_string()));
        recovery.zeroize();
        res
    }

    fn load_master_key(&self, volume_id: &VolumeId) -> Result<MasterKey, KeyStoreError> {
        let mut recovery = match self.entry(volume_id)?.get_password() {
            Ok(pw) => pw,
            Err(keyring::Error::NoEntry) => return Err(KeyStoreError::NotFound(*volume_id)),
            Err(e) => return Err(KeyStoreError::Keychain(e.to_string())),
        };
        let key = MasterKey::from_recovery_key(&recovery);
        recovery.zeroize();
        Ok(key?)
    }

    fn delete_master_key(&self, volume_id: &VolumeId) -> Result<(), KeyStoreError> {
        match self.entry(volume_id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(KeyStoreError::Keychain(e.to_string())),
        }
    }

    fn store_secret(&self, account: &str, secret: &str) -> Result<(), KeyStoreError> {
        self.entry_for_account(account)?
            .set_password(secret)
            .map_err(|e| KeyStoreError::Keychain(e.to_string()))
    }

    fn load_secret(&self, account: &str) -> Result<String, KeyStoreError> {
        match self.entry_for_account(account)?.get_password() {
            Ok(secret) => Ok(secret),
            Err(keyring::Error::NoEntry) => Err(KeyStoreError::SecretNotFound(account.to_string())),
            Err(e) => Err(KeyStoreError::Keychain(e.to_string())),
        }
    }

    fn delete_secret(&self, account: &str) -> Result<(), KeyStoreError> {
        match self.entry_for_account(account)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(KeyStoreError::Keychain(e.to_string())),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedSecretsFile {
    version: u32,
    kdf: Argon2ParamsJson,
    salt_hex: String,
    ciphertext_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedKeyfile {
    version: u32,
    volume_id: VolumeId,
    kdf: Argon2ParamsJson,
    salt_hex: String,
    ciphertext_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Argon2ParamsJson {
    algorithm: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KekCacheKey {
    algorithm: Algorithm,
    version: Version,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: Vec<u8>,
}

/// Heap-pinned, zeroized Argon2id KEK handle shared across cache hits without copying key bytes.
type CachedKek = Arc<Zeroizing<[u8; 32]>>;

/// Bounded LRU cache of heap-pinned, zeroized Argon2id KEKs keyed by `(algorithm, version, params, salt)`.
struct KekCache {
    entries: Mutex<Vec<(KekCacheKey, CachedKek)>>,
}

impl KekCache {
    fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::with_capacity(KEK_CACHE_CAPACITY)),
        }
    }

    fn get(&self, key: &KekCacheKey) -> Option<CachedKek> {
        let mut entries = self
            .entries
            .lock()
            .expect("KeyfileKeyStore KEK cache mutex poisoned");
        let idx = entries.iter().position(|(k, _)| k == key)?;
        let last = entries.len() - 1;
        if idx != last {
            let entry = entries.remove(idx);
            entries.push(entry);
        }
        Some(Arc::clone(&entries[last].1))
    }

    fn insert(&self, key: KekCacheKey, kek: CachedKek) {
        let mut entries = self
            .entries
            .lock()
            .expect("KeyfileKeyStore KEK cache mutex poisoned");
        if let Some(idx) = entries.iter().position(|(k, _)| k == &key) {
            entries.remove(idx);
        } else if entries.len() >= KEK_CACHE_CAPACITY {
            // Dropping the evicted `Arc<Zeroizing<[u8; 32]>>` zeroes the single heap-pinned
            // allocation in place once no readers hold a reference.
            entries.remove(0);
        }
        entries.push((key, kek));
    }
}

impl Zeroize for KekCache {
    fn zeroize(&mut self) {
        let entries = self
            .entries
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.clear();
    }
}

/// Passphrase-protected JSON keyfile encrypted with Argon2id (`m=64 MiB, t=3, p=4`)
/// + XChaCha20-Poly1305 (`0600`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyfileKeyStore {
    #[zeroize(skip)]
    path: PathBuf,
    passphrase: String,
    kek_cache: KekCache,
    #[zeroize(skip)]
    secrets_lock: Mutex<()>,
}

impl KeyfileKeyStore {
    /// Create a keyfile store using the spec Argon2id parameters (`m=64 MiB, t=3, p=4`).
    pub fn new(path: PathBuf, passphrase: impl Into<String>) -> Self {
        Self {
            path,
            passphrase: passphrase.into(),
            kek_cache: KekCache::new(),
            secrets_lock: Mutex::new(()),
        }
    }

    fn derive_kek(
        &self,
        salt: &[u8],
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<CachedKek, KeyStoreError> {
        let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
            .map_err(|e| KeyStoreError::Keyfile(format!("invalid Argon2id params: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut kek = Arc::new(Zeroizing::new([0u8; 32]));
        argon2
            .hash_password_into(
                self.passphrase.as_bytes(),
                salt,
                Arc::get_mut(&mut kek)
                    .expect("freshly allocated KEK Arc is unique")
                    .as_mut(),
            )
            .map_err(|e| KeyStoreError::Keyfile(format!("Argon2id derivation failed: {e}")))?;
        Ok(kek)
    }

    fn derive_or_cached_kek(
        &self,
        salt: &[u8],
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<CachedKek, KeyStoreError> {
        let cache_key = KekCacheKey {
            algorithm: Algorithm::Argon2id,
            version: Version::V0x13,
            m_cost_kib,
            t_cost,
            p_cost,
            salt: salt.to_vec(),
        };
        if let Some(cached) = self.kek_cache.get(&cache_key) {
            return Ok(cached);
        }
        let kek = self.derive_kek(salt, m_cost_kib, t_cost, p_cost)?;
        self.kek_cache.insert(cache_key, Arc::clone(&kek));
        Ok(kek)
    }

    /// Construct canonical AAD binding `version`, `volume_id`, KDF parameters, and `salt`
    /// so tampering with any JSON KDF metadata fails AEAD authentication.
    fn aad_for(
        version: u32,
        volume_id: &VolumeId,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        salt: &[u8],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(KEYFILE_AAD_PREFIX.len() + 4 + 16 + 12 + salt.len());
        aad.extend_from_slice(KEYFILE_AAD_PREFIX);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(volume_id.as_bytes());
        aad.extend_from_slice(&m_cost_kib.to_le_bytes());
        aad.extend_from_slice(&t_cost.to_le_bytes());
        aad.extend_from_slice(&p_cost.to_le_bytes());
        aad.extend_from_slice(salt);
        aad
    }

    fn secrets_path(&self) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(".secrets");
        PathBuf::from(os)
    }

    fn ensure_parent_dir(path: &Path) -> Result<(), KeyStoreError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        Ok(())
    }

    fn argon2_params_json() -> Argon2ParamsJson {
        Argon2ParamsJson {
            algorithm: "argon2id".to_string(),
            m_cost_kib: ARGON2_M_COST_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        }
    }

    fn kek_cache_key(salt: &[u8; 16]) -> KekCacheKey {
        KekCacheKey {
            algorithm: Algorithm::Argon2id,
            version: Version::V0x13,
            m_cost_kib: ARGON2_M_COST_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
            salt: salt.to_vec(),
        }
    }

    fn derive_fresh_kek(&self, salt: &[u8; 16]) -> Result<CachedKek, KeyStoreError> {
        self.derive_kek(salt, ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST)
    }

    /// Encrypt `plaintext`, build the JSON payload, atomically write it to `path`, and cache
    /// the derived KEK under `salt`.
    #[allow(clippy::too_many_arguments)]
    fn write_encrypted_payload<T: Serialize>(
        &self,
        path: &Path,
        salt: &[u8; 16],
        kek: CachedKek,
        aad: &[u8],
        plaintext: &[u8],
        tmp_prefix: &str,
        build_payload: impl FnOnce(Argon2ParamsJson, String, String) -> T,
    ) -> Result<(), KeyStoreError> {
        let ciphertext = encrypt_aead(&kek, aad, plaintext)?;
        let payload = build_payload(
            Self::argon2_params_json(),
            hex::encode(salt),
            hex::encode(ciphertext),
        );
        let json = serde_json::to_vec_pretty(&payload)
            .map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp_path = parent.join(format!("{tmp_prefix}{}.tmp", Uuid::new_v4()));
        if let Err(err) = write_new_restricted_file(&tmp_path, &json) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        self.kek_cache.insert(Self::kek_cache_key(salt), kek);
        Ok(())
    }

    fn secrets_aad_for(
        version: u32,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        salt: &[u8],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(SECRETS_FILE_AAD_PREFIX.len() + 4 + 12 + salt.len());
        aad.extend_from_slice(SECRETS_FILE_AAD_PREFIX);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(&m_cost_kib.to_le_bytes());
        aad.extend_from_slice(&t_cost.to_le_bytes());
        aad.extend_from_slice(&p_cost.to_le_bytes());
        aad.extend_from_slice(salt);
        aad
    }

    fn load_secrets_map(&self) -> Result<BTreeMap<String, Zeroizing<String>>, KeyStoreError> {
        let path = self.secrets_path();
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read(&path)?;
        let file: EncryptedSecretsFile =
            serde_json::from_slice(&raw).map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;

        if file.version != SECRETS_FILE_FORMAT_VERSION {
            return Err(KeyStoreError::Keyfile(format!(
                "unsupported secrets file version {}",
                file.version
            )));
        }
        if file.kdf.algorithm != "argon2id" {
            return Err(KeyStoreError::Keyfile(format!(
                "unsupported secrets file kdf '{}'",
                file.kdf.algorithm
            )));
        }

        let salt =
            hex::decode(&file.salt_hex).map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;
        let ciphertext =
            hex::decode(&file.ciphertext_hex).map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;

        let kek = self.derive_or_cached_kek(
            &salt,
            file.kdf.m_cost_kib,
            file.kdf.t_cost,
            file.kdf.p_cost,
        )?;
        let aad = Self::secrets_aad_for(
            file.version,
            file.kdf.m_cost_kib,
            file.kdf.t_cost,
            file.kdf.p_cost,
            &salt,
        );
        let plaintext = Zeroizing::new(decrypt_aead(&kek, &aad, &ciphertext)?);
        let mut raw_map: BTreeMap<String, String> = serde_json::from_slice(&plaintext)
            .map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;
        let mut out = BTreeMap::new();
        for (k, v) in std::mem::take(&mut raw_map) {
            out.insert(k, Zeroizing::new(v));
        }
        Ok(out)
    }

    fn save_secrets_map(
        &self,
        map: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<(), KeyStoreError> {
        let path = self.secrets_path();
        Self::ensure_parent_dir(&path)?;

        let mut salt = [0u8; 16];
        fill_os_random(&mut salt);

        let kek = self.derive_fresh_kek(&salt)?;
        let aad = Self::secrets_aad_for(
            SECRETS_FILE_FORMAT_VERSION,
            ARGON2_M_COST_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
            &salt,
        );
        let plain_ref: BTreeMap<&str, &str> =
            map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&plain_ref).map_err(|e| KeyStoreError::Keyfile(e.to_string()))?,
        );
        self.write_encrypted_payload(
            &path,
            &salt,
            kek,
            &aad,
            &plaintext,
            ".bottomless-secrets-",
            |kdf, salt_hex, ciphertext_hex| EncryptedSecretsFile {
                version: SECRETS_FILE_FORMAT_VERSION,
                kdf,
                salt_hex,
                ciphertext_hex,
            },
        )
    }
}

impl KeyStore for KeyfileKeyStore {
    fn store_master_key(&self, volume_id: &VolumeId, key: &MasterKey) -> Result<(), KeyStoreError> {
        Self::ensure_parent_dir(&self.path)?;

        let mut salt = [0u8; 16];
        fill_os_random(&mut salt);

        let kek = self.derive_fresh_kek(&salt)?;
        let aad = Self::aad_for(
            KEYFILE_FORMAT_VERSION,
            volume_id,
            ARGON2_M_COST_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
            &salt,
        );
        // Write atomically via a brand-new uniquely named 0600 temp file (`create_new(true)`).
        self.write_encrypted_payload(
            &self.path,
            &salt,
            kek,
            &aad,
            key.as_bytes(),
            ".bottomless-key-",
            |kdf, salt_hex, ciphertext_hex| EncryptedKeyfile {
                version: KEYFILE_FORMAT_VERSION,
                volume_id: *volume_id,
                kdf,
                salt_hex,
                ciphertext_hex,
            },
        )
    }

    fn load_master_key(&self, volume_id: &VolumeId) -> Result<MasterKey, KeyStoreError> {
        if !self.path.exists() {
            return Err(KeyStoreError::NotFound(*volume_id));
        }
        let raw = fs::read(&self.path)?;
        let file: EncryptedKeyfile =
            serde_json::from_slice(&raw).map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;

        if file.version != KEYFILE_FORMAT_VERSION {
            return Err(KeyStoreError::Keyfile(format!(
                "unsupported keyfile version {}",
                file.version
            )));
        }
        if file.volume_id != *volume_id {
            return Err(KeyStoreError::Keyfile(format!(
                "keyfile volume_id {} does not match requested {}",
                file.volume_id, volume_id
            )));
        }
        if file.kdf.algorithm != "argon2id" {
            return Err(KeyStoreError::Keyfile(format!(
                "unsupported keyfile kdf '{}'",
                file.kdf.algorithm
            )));
        }

        let salt =
            hex::decode(&file.salt_hex).map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;
        let ciphertext =
            hex::decode(&file.ciphertext_hex).map_err(|e| KeyStoreError::Keyfile(e.to_string()))?;

        let kek = self.derive_or_cached_kek(
            &salt,
            file.kdf.m_cost_kib,
            file.kdf.t_cost,
            file.kdf.p_cost,
        )?;
        let aad = Self::aad_for(
            file.version,
            volume_id,
            file.kdf.m_cost_kib,
            file.kdf.t_cost,
            file.kdf.p_cost,
            &salt,
        );
        let plaintext = Zeroizing::new(decrypt_aead(&kek, &aad, &ciphertext)?);

        if plaintext.len() != 32 {
            return Err(KeyStoreError::Keyfile(
                "decrypted key material has invalid length".into(),
            ));
        }
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        key_bytes.copy_from_slice(&plaintext);
        Ok(MasterKey::from_bytes(*key_bytes))
    }

    fn delete_master_key(&self, _volume_id: &VolumeId) -> Result<(), KeyStoreError> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(KeyStoreError::Io(e)),
        }
    }

    fn store_secret(&self, account: &str, secret: &str) -> Result<(), KeyStoreError> {
        let _guard = self
            .secrets_lock
            .lock()
            .expect("KeyfileKeyStore secrets mutex poisoned");
        let mut map = self.load_secrets_map()?;
        map.insert(account.to_string(), Zeroizing::new(secret.to_string()));
        self.save_secrets_map(&map)
    }

    fn load_secret(&self, account: &str) -> Result<String, KeyStoreError> {
        let _guard = self
            .secrets_lock
            .lock()
            .expect("KeyfileKeyStore secrets mutex poisoned");
        let map = self.load_secrets_map()?;
        map.get(account)
            .map(|v| (**v).clone())
            .ok_or_else(|| KeyStoreError::SecretNotFound(account.to_string()))
    }

    fn delete_secret(&self, account: &str) -> Result<(), KeyStoreError> {
        let _guard = self
            .secrets_lock
            .lock()
            .expect("KeyfileKeyStore secrets mutex poisoned");
        let mut map = self.load_secrets_map()?;
        if map.remove(account).is_some() {
            self.save_secrets_map(&map)?;
        }
        Ok(())
    }
}

fn write_new_restricted_file(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(data)?;
        file.sync_all()?;
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(data)?;
        file.sync_all()?;
    }

    Ok(())
}

/// Environment-variable fallback (`BOTTOMLESS_RECOVERY_KEY`) for headless setups.
#[derive(Debug, Default)]
pub struct EnvKeyStore {
    override_value: Option<Option<String>>,
}

impl EnvKeyStore {
    /// Read from the process environment variable `BOTTOMLESS_RECOVERY_KEY`.
    pub const fn from_env() -> Self {
        Self {
            override_value: None,
        }
    }

    /// Construct with an explicit value (for deterministic tests without mutating process env).
    pub const fn from_value(value: Option<String>) -> Self {
        Self {
            override_value: Some(value),
        }
    }
}

impl KeyStore for EnvKeyStore {
    fn store_master_key(
        &self,
        _volume_id: &VolumeId,
        _key: &MasterKey,
    ) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::ReadOnly)
    }

    fn load_master_key(&self, volume_id: &VolumeId) -> Result<MasterKey, KeyStoreError> {
        let mut raw = match &self.override_value {
            Some(Some(val)) => val.clone(),
            Some(None) => return Err(KeyStoreError::NotFound(*volume_id)),
            None => std::env::var(RECOVERY_KEY_ENV_VAR)
                .map_err(|_| KeyStoreError::NotFound(*volume_id))?,
        };
        let key = MasterKey::from_recovery_key(&raw);
        raw.zeroize();
        Ok(key?)
    }

    fn delete_master_key(&self, _volume_id: &VolumeId) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::ReadOnly)
    }

    fn store_secret(&self, _account: &str, _secret: &str) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::ReadOnly)
    }

    fn load_secret(&self, account: &str) -> Result<String, KeyStoreError> {
        let suffix: String = account
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        let var_name = format!("BOTTOMLESS_SECRET_{suffix}");
        std::env::var(&var_name).map_err(|_| KeyStoreError::SecretNotFound(account.to_string()))
    }

    fn delete_secret(&self, _account: &str) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::ReadOnly)
    }
}

/// In-memory `KeyStore` adapter for unit and integration tests.
#[derive(Default)]
pub struct InMemoryKeyStore {
    keys: Mutex<HashMap<VolumeId, MasterKey>>,
    secrets: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl fmt::Debug for InMemoryKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_count = self.keys.lock().map(|g| g.len()).unwrap_or(0);
        let secret_count = self.secrets.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemoryKeyStore")
            .field("key_count", &key_count)
            .field("secret_count", &secret_count)
            .finish()
    }
}

impl InMemoryKeyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for InMemoryKeyStore {
    fn store_master_key(&self, volume_id: &VolumeId, key: &MasterKey) -> Result<(), KeyStoreError> {
        let mut guard = self.keys.lock().expect("InMemoryKeyStore mutex poisoned");
        guard.insert(*volume_id, key.clone());
        Ok(())
    }

    fn load_master_key(&self, volume_id: &VolumeId) -> Result<MasterKey, KeyStoreError> {
        let guard = self.keys.lock().expect("InMemoryKeyStore mutex poisoned");
        guard
            .get(volume_id)
            .cloned()
            .ok_or(KeyStoreError::NotFound(*volume_id))
    }

    fn delete_master_key(&self, volume_id: &VolumeId) -> Result<(), KeyStoreError> {
        let mut guard = self.keys.lock().expect("InMemoryKeyStore mutex poisoned");
        guard.remove(volume_id);
        Ok(())
    }

    fn store_secret(&self, account: &str, secret: &str) -> Result<(), KeyStoreError> {
        let mut guard = self
            .secrets
            .lock()
            .expect("InMemoryKeyStore mutex poisoned");
        guard.insert(account.to_string(), Zeroizing::new(secret.to_string()));
        Ok(())
    }

    fn load_secret(&self, account: &str) -> Result<String, KeyStoreError> {
        let guard = self
            .secrets
            .lock()
            .expect("InMemoryKeyStore mutex poisoned");
        guard
            .get(account)
            .map(|v| (**v).clone())
            .ok_or_else(|| KeyStoreError::SecretNotFound(account.to_string()))
    }

    fn delete_secret(&self, account: &str) -> Result<(), KeyStoreError> {
        let mut guard = self
            .secrets
            .lock()
            .expect("InMemoryKeyStore mutex poisoned");
        guard.remove(account);
        Ok(())
    }
}

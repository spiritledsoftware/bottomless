//! Remote Volume manifest (`meta/volume.json`) and AEAD-encrypted `Lease` records.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::crypto::{
    CIPHER_SUITE_XCHACHA20_POLY1305, CryptoError, FORMAT_VERSION, VolumeId, VolumeKeys,
    decrypt_aead, encrypt_aead,
};
use crate::vfs::CasePolicy;

/// Remote path of the immutable Volume manifest.
pub const MANIFEST_REMOTE_PATH: &str = "meta/volume.json";

/// Remote prefixes pre-created at `bottomless init`.
pub const REMOTE_PREFIXES: [&str; 4] = ["meta/", "meta/leases/", "meta/epochs/", "packs/"];

/// Errors verifying or decoding manifests and leases.
#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("unsupported format version {0}")]
    UnsupportedFormatVersion(u32),
    #[error("unsupported cipher suite {0}")]
    UnsupportedCipherSuite(u32),
    #[error("manifest MAC verification failed (wrong key or tampered manifest)")]
    MacMismatch,
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Immutable `meta/volume.json` manifest authenticated by `key_check_tag`.
///
/// Contains no user paths, volume names, or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeManifest {
    pub volume_id: VolumeId,
    pub format_version: u32,
    pub cipher_suite: u32,
    pub case_policy: CasePolicy,
    pub created_at_ns: i64,
    pub key_check_tag: String,
}

impl VolumeManifest {
    /// Construct a new MAC-authenticated manifest for `bottomless init`.
    pub fn new(
        volume_id: VolumeId,
        case_policy: CasePolicy,
        created_at_ns: i64,
        keys: &VolumeKeys,
    ) -> Self {
        let mac = keys.compute_manifest_mac(
            &volume_id,
            FORMAT_VERSION,
            CIPHER_SUITE_XCHACHA20_POLY1305,
            case_policy,
        );
        Self {
            volume_id,
            format_version: FORMAT_VERSION,
            cipher_suite: CIPHER_SUITE_XCHACHA20_POLY1305,
            case_policy,
            created_at_ns,
            key_check_tag: mac.to_hex().to_string(),
        }
    }

    /// Verify format/cipher compatibility and constant-time `key_check_tag` MAC.
    pub fn verify(&self, keys: &VolumeKeys) -> Result<(), ManifestError> {
        if self.format_version != FORMAT_VERSION {
            return Err(ManifestError::UnsupportedFormatVersion(self.format_version));
        }
        if self.cipher_suite != CIPHER_SUITE_XCHACHA20_POLY1305 {
            return Err(ManifestError::UnsupportedCipherSuite(self.cipher_suite));
        }
        let valid = keys.verify_manifest_mac(
            &self.volume_id,
            self.format_version,
            self.cipher_suite,
            self.case_policy,
            &self.key_check_tag,
        )?;
        if !valid {
            return Err(ManifestError::MacMismatch);
        }
        Ok(())
    }
}

/// Compute the canonical remote path for a Lease record:
/// `meta/leases/<epoch:06>_<holder_id>.json.enc`.
pub fn lease_path(epoch: u64, holder_id: Uuid) -> String {
    format!("meta/leases/{epoch:06}_{holder_id}.json.enc")
}

/// Immutable AEAD-encrypted fencing Lease record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub volume_id: VolumeId,
    pub epoch: u64,
    pub holder_id: Uuid,
    pub acquired_at_ns: i64,
}

impl LeaseRecord {
    /// Serialize and encrypt this Lease with `meta_enc_key`, binding its exact remote path as AAD.
    pub fn encrypt(&self, keys: &VolumeKeys) -> Result<(String, Vec<u8>), ManifestError> {
        let path = lease_path(self.epoch, self.holder_id);
        let plaintext = serde_json::to_vec(self)?;
        let ciphertext = encrypt_aead(keys.meta_enc_key(), path.as_bytes(), &plaintext)?;
        Ok((path, ciphertext))
    }

    /// Decrypt and authenticate a Lease record from `path` using `meta_enc_key`.
    pub fn decrypt(
        path: &str,
        ciphertext: &[u8],
        keys: &VolumeKeys,
    ) -> Result<Self, ManifestError> {
        let plaintext = decrypt_aead(keys.meta_enc_key(), path.as_bytes(), ciphertext)?;
        let record: Self = serde_json::from_slice(&plaintext)?;
        Ok(record)
    }
}

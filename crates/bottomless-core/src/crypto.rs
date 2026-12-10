//! Client-side AEAD encryption, BLAKE3 KDF hierarchy, and Bech32m recovery keys.

use std::fmt;
use std::str::FromStr;

use bech32::{Bech32m, Hrp};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::vfs::CasePolicy;

/// Current on-disk and remote format version.
pub const FORMAT_VERSION: u32 = 1;

/// Cipher suite identifier for XChaCha20-Poly1305.
pub const CIPHER_SUITE_XCHACHA20_POLY1305: u32 = 1;

/// Bech32m human-readable part for Volume recovery keys (`bkey1...`).
pub const RECOVERY_KEY_HRP: &str = "bkey";

/// Recovery key payload version byte (`[0x01 || master_key[32]]`).
pub const RECOVERY_KEY_VERSION: u8 = 0x01;

/// Nonce length in bytes for XChaCha20-Poly1305 (192 bits).
pub const AEAD_NONCE_LEN: usize = 24;

/// Poly1305 authentication tag length in bytes (128 bits).
pub const AEAD_TAG_LEN: usize = 16;

const KDF_VOLUME_ROOT_CTX: &str = "bottomless v1 volume-root";
const KDF_CHUNK_ID_CTX: &str = "bottomless v1 chunk-id";
const KDF_PACK_ENC_CTX: &str = "bottomless v1 pack-enc";
const KDF_META_ENC_CTX: &str = "bottomless v1 meta-enc";
const KDF_MANIFEST_MAC_CTX: &str = "bottomless v1 manifest-mac";
const MANIFEST_MAC_DOMAIN: &[u8] = b"bottomless-manifest-v1\0";

/// Unique identifier for a Bottomless Volume (UUIDv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VolumeId(Uuid);

impl VolumeId {
    pub fn new_v4() -> Self {
        Self(Uuid::new_v4())
    }

    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    pub const fn as_uuid(&self) -> &Uuid {
        &self.0
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }
}

impl fmt::Display for VolumeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for VolumeId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

/// Cryptographic errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid recovery key encoding: {0}")]
    InvalidRecoveryKey(String),
    #[error("AEAD encryption failed")]
    AeadEncryptFailed,
    #[error("AEAD authentication failed")]
    AeadAuthFailed,
    #[error("invalid MAC encoding: {0}")]
    InvalidMac(String),
}

/// 32-byte Volume master key, zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    /// Generate a fresh 32-byte random master key from OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode as a Bech32m `bkey1...` recovery key: `[0x01 || master_key[32]]`.
    pub fn to_recovery_key(&self) -> String {
        let mut payload = [0u8; 33];
        payload[0] = RECOVERY_KEY_VERSION;
        payload[1..].copy_from_slice(&self.0);
        let hrp = Hrp::parse(RECOVERY_KEY_HRP).expect("static HRP 'bkey' is valid");
        let encoded = bech32::encode::<Bech32m>(hrp, &payload)
            .expect("33-byte payload always encodes to Bech32m");
        payload.zeroize();
        encoded
    }

    /// Decode and validate a Bech32m `bkey1...` recovery key.
    ///
    /// Strictly enforces Bech32m checksums (rejecting legacy Bech32), HRP `bkey`,
    /// 33-byte payload length, and version byte `0x01`.
    pub fn from_recovery_key(encoded: &str) -> Result<Self, CryptoError> {
        let trimmed = encoded.trim();
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32m>(trimmed)
            .map_err(|e| CryptoError::InvalidRecoveryKey(e.to_string()))?;

        if checked.hrp().as_str() != RECOVERY_KEY_HRP {
            return Err(CryptoError::InvalidRecoveryKey(format!(
                "unexpected HRP '{}', expected '{RECOVERY_KEY_HRP}'",
                checked.hrp()
            )));
        }

        let mut payload: Vec<u8> = checked.byte_iter().collect();
        if payload.len() != 33 {
            let len = payload.len();
            payload.zeroize();
            return Err(CryptoError::InvalidRecoveryKey(format!(
                "expected 33 payload bytes, got {len}"
            )));
        }
        if payload[0] != RECOVERY_KEY_VERSION {
            let ver = payload[0];
            payload.zeroize();
            return Err(CryptoError::InvalidRecoveryKey(format!(
                "unsupported recovery key version 0x{ver:02x}"
            )));
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(&payload[1..33]);
        payload.zeroize();
        Ok(Self(key))
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Derived BLAKE3 subkey hierarchy for a single Volume, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VolumeKeys {
    volume_root_key: [u8; 32],
    chunk_id_key: [u8; 32],
    pack_enc_key: [u8; 32],
    meta_enc_key: [u8; 32],
    manifest_mac_key: [u8; 32],
}

impl VolumeKeys {
    /// Derive all Volume-scoped subkeys from `(master_key, volume_id)` per DESIGN.md §4.
    pub fn derive(master_key: &MasterKey, volume_id: &VolumeId) -> Self {
        let mut root_kdf_key = blake3::derive_key(KDF_VOLUME_ROOT_CTX, master_key.as_bytes());
        let volume_root_key: [u8; 32] =
            *blake3::keyed_hash(&root_kdf_key, volume_id.as_bytes()).as_bytes();
        root_kdf_key.zeroize();

        let chunk_id_key = blake3::derive_key(KDF_CHUNK_ID_CTX, &volume_root_key);
        let pack_enc_key = blake3::derive_key(KDF_PACK_ENC_CTX, &volume_root_key);
        let meta_enc_key = blake3::derive_key(KDF_META_ENC_CTX, &volume_root_key);
        let manifest_mac_key = blake3::derive_key(KDF_MANIFEST_MAC_CTX, &volume_root_key);

        Self {
            volume_root_key,
            chunk_id_key,
            pack_enc_key,
            meta_enc_key,
            manifest_mac_key,
        }
    }

    pub const fn volume_root_key(&self) -> &[u8; 32] {
        &self.volume_root_key
    }

    pub const fn chunk_id_key(&self) -> &[u8; 32] {
        &self.chunk_id_key
    }

    pub const fn pack_enc_key(&self) -> &[u8; 32] {
        &self.pack_enc_key
    }

    pub const fn meta_enc_key(&self) -> &[u8; 32] {
        &self.meta_enc_key
    }

    pub const fn manifest_mac_key(&self) -> &[u8; 32] {
        &self.manifest_mac_key
    }

    /// Derive a keyed BLAKE3 Chunk ID from plaintext chunk bytes.
    pub fn chunk_id(&self, plaintext: &[u8]) -> [u8; 32] {
        *blake3::keyed_hash(&self.chunk_id_key, plaintext).as_bytes()
    }

    /// Compute the keyed BLAKE3 `key_check_tag` MAC over canonical
    /// `(volume_id, format_version, cipher_suite, case_policy)`.
    pub fn compute_manifest_mac(
        &self,
        volume_id: &VolumeId,
        format_version: u32,
        cipher_suite: u32,
        case_policy: CasePolicy,
    ) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new_keyed(&self.manifest_mac_key);
        hasher.update(MANIFEST_MAC_DOMAIN);
        hasher.update(volume_id.as_bytes());
        hasher.update(&format_version.to_le_bytes());
        hasher.update(&cipher_suite.to_le_bytes());
        hasher.update(case_policy.as_str().as_bytes());
        hasher.finalize()
    }

    /// Constant-time verification of a hex-encoded `key_check_tag`.
    pub fn verify_manifest_mac(
        &self,
        volume_id: &VolumeId,
        format_version: u32,
        cipher_suite: u32,
        case_policy: CasePolicy,
        tag_hex: &str,
    ) -> Result<bool, CryptoError> {
        let raw = hex::decode(tag_hex).map_err(|e| CryptoError::InvalidMac(e.to_string()))?;
        let expected_bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
            CryptoError::InvalidMac(format!("expected 32-byte MAC, got {} bytes", v.len()))
        })?;
        let expected = blake3::Hash::from_bytes(expected_bytes);
        let computed =
            self.compute_manifest_mac(volume_id, format_version, cipher_suite, case_policy);
        // `blake3::Hash::eq` performs constant-time comparison.
        Ok(expected == computed)
    }
}

impl fmt::Debug for VolumeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeKeys([REDACTED])")
    }
}

/// Encrypt `plaintext` with XChaCha20-Poly1305 using a fresh 192-bit random nonce.
///
/// Output format: `nonce[24] || ciphertext || tag[16]`.
pub fn encrypt_aead(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadEncryptFailed)?;

    let mut out = Vec::with_capacity(AEAD_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt `nonce[24] || ciphertext || tag[16]` with XChaCha20-Poly1305 and AAD.
pub fn decrypt_aead(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
        return Err(CryptoError::AeadAuthFailed);
    }
    let (nonce_bytes, ciphertext) = data.split_at(AEAD_NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(nonce_bytes);

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadAuthFailed)
}

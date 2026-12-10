//! Encrypted `.bpack` Pack binary codec (DESIGN.md §4).
//!
//! Little-endian layout:
//! 1. Header (32 B): `magic[8] | pack_id[16] | cipher_suite:u8 | flags:u8 | reserved[6]`
//! 2. `N` per-Chunk records at `[pack_offset .. pack_offset + pack_enc_len]`:
//!    `nonce[24] | raw_len:u32 | compression:u8 | reserved[3] | ciphertext || tag[16]`
//! 3. Encrypted Footer / Index: `nonce[24] | ciphertext(chunk_count:u32 || N * 52B entries) || tag[16]`
//! 4. Fixed Trailer (32 B):
//!    `footer_offset:u64 | footer_enc_len:u32 | chunk_count:u32 | pack_total_len:u64 | "BPACKEND"`

use std::fmt;
use std::io::{Cursor, Read};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::chunker::CHUNK_MAX_BYTES;
use crate::crypto::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, ChunkId, VolumeKeys, decrypt_aead, encrypt_aead,
};

/// 8-byte `.bpack` header magic (`BPACK\x00\x01\x00`).
pub const BPACK_HEADER_MAGIC: [u8; 8] = *b"BPACK\x00\x01\x00";

/// 8-byte `.bpack` fixed trailer magic (`BPACKEND`).
pub const BPACK_TRAILER_MAGIC: [u8; 8] = *b"BPACKEND";

/// 10-byte AAD domain separator for per-Chunk records.
pub const BPACK_CHUNK_AAD_PREFIX: [u8; 10] = *b"BPACK-CHK\x01";

/// 10-byte AAD domain separator for the encrypted Pack footer.
pub const BPACK_FOOTER_AAD_PREFIX: [u8; 10] = *b"BPACK-FTR\x01";

/// Size of the fixed `.bpack` header in bytes.
pub const BPACK_HEADER_LEN: usize = 32;

/// Size of the fixed `.bpack` trailer in bytes.
pub const BPACK_TRAILER_LEN: usize = 32;

/// Size of the unencrypted per-Chunk record prefix (`nonce[24] | raw_len:u32 | compression:u8 | reserved[3]`).
pub const BPACK_CHUNK_RECORD_HEADER_LEN: usize = 32;

/// Minimum byte length of a valid per-Chunk record (`header[32] + tag[16]`).
pub const BPACK_CHUNK_RECORD_OVERHEAD: usize = BPACK_CHUNK_RECORD_HEADER_LEN + AEAD_TAG_LEN;

/// Size of each plaintext footer index entry in bytes.
pub const BPACK_FOOTER_ENTRY_LEN: usize = 52;

/// Exact byte length of the per-Chunk record AAD.
pub const BPACK_CHUNK_AAD_LEN: usize = 71;

/// Exact byte length of the footer AAD.
pub const BPACK_FOOTER_AAD_LEN: usize = 42;

/// Cipher suite byte stored in the `.bpack` header (`1 = XChaCha20-Poly1305`).
pub const BPACK_CIPHER_SUITE: u8 = 1;

/// Compression codec: uncompressed raw bytes.
pub const COMPRESSION_NONE: u8 = 0;

/// Compression codec: Zstd.
pub const COMPRESSION_ZSTD: u8 = 1;

/// Zstd compression level for full Chunk compression.
pub const ZSTD_COMPRESS_LEVEL: i32 = 3;

/// Zstd compression level for compressibility probing on Chunks `>= 32 KiB`.
pub const ZSTD_PROBE_LEVEL: i32 = 1;

/// Minimum Chunk size (`32 KiB`) that triggers the 8 KiB probe-compress gate.
pub const ZSTD_PROBE_MIN_CHUNK_BYTES: usize = 32 * 1024;

/// Half-window size (`4 KiB`) for the 8 KiB compressibility probe (first 4 KiB + middle 4 KiB).
const ZSTD_PROBE_HALF_BYTES: usize = 4 * 1024;

/// Unique time-ordered identifier for an immutable Pack (UUIDv7).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PackId(Uuid);

impl PackId {
    /// Generate a fresh UUIDv7 [`PackId`] using wall-clock time.
    pub fn new_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Generate a fresh UUIDv7 [`PackId`] whose embedded timestamp matches `now_ns` (nanoseconds
    /// since the Unix epoch), enabling deterministic age checks under `ManualClock`.
    pub fn new_v7_at_ns(now_ns: i64) -> Self {
        let clamped_ns = u64::try_from(now_ns).unwrap_or(0);
        let secs = clamped_ns / 1_000_000_000;
        let subsec_nanos = (clamped_ns % 1_000_000_000) as u32;
        let ts = uuid::Timestamp::from_unix(uuid::NoContext, secs, subsec_nanos);
        Self(Uuid::new_v7(ts))
    }

    /// Extract the embedded UUIDv7 creation timestamp in nanoseconds since the Unix epoch, if
    /// this [`PackId`] carries a valid UUIDv7 timestamp.
    pub fn timestamp_ns(&self) -> Option<i64> {
        let (secs, subsec_nanos) = self.0.get_timestamp()?.to_unix();
        let total_ns = (secs as i128)
            .checked_mul(1_000_000_000)?
            .checked_add(i128::from(subsec_nanos))?;
        i64::try_from(total_ns).ok()
    }

    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    pub const fn as_uuid(&self) -> &Uuid {
        &self.0
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// 32-character lowercase hexadecimal encoding (no hyphens), used in remote Pack paths.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0.as_bytes())
    }

    /// Parse a 32-character lowercase hexadecimal [`PackId`].
    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let raw = hex::decode(s).ok()?;
        let arr: [u8; 16] = raw.try_into().ok()?;
        Some(Self::from_bytes(arr))
    }
}

impl fmt::Display for PackId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for PackId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PackId({})", self.to_hex())
    }
}

/// Format the canonical epoch-prefixed remote object path for a Pack:
/// `packs/<epoch:06>_<pack_id_hex>.bpack` (DESIGN.md §7).
pub fn pack_remote_path(epoch: u64, pack_id: PackId) -> String {
    format!("packs/{epoch:06}_{}.bpack", pack_id.to_hex())
}

/// Parse a canonical remote Pack path `packs/<epoch:06>_<pack_id_hex>.bpack`.
///
/// Rejects non-canonical paths (extra prefixes, uppercase hex, wrong padding, or non-`.bpack`
/// suffixes) by verifying round-trip equality with [`pack_remote_path`].
pub fn parse_pack_remote_path(path: &str) -> Option<(u64, PackId)> {
    let canonical = path.trim_start_matches('/');
    let file_name = canonical.strip_prefix("packs/")?;
    let stem = file_name.strip_suffix(".bpack")?;
    let (epoch_str, pack_hex) = stem.split_once('_')?;
    let epoch = epoch_str.parse::<u64>().ok()?;
    let pack_id = PackId::from_hex(pack_hex)?;
    if pack_remote_path(epoch, pack_id) != canonical {
        return None;
    }
    Some((epoch, pack_id))
}

/// Errors returned by `.bpack` encoding and decoding.
#[derive(Debug, Error)]
pub enum BpackError {
    #[error("pack must contain at least one chunk")]
    EmptyPack,
    #[error("chunk raw_len {0} exceeds maximum {CHUNK_MAX_BYTES} bytes")]
    ChunkTooLarge(u64),
    #[error("invalid bpack header: {0}")]
    InvalidHeader(String),
    #[error("invalid bpack trailer: {0}")]
    InvalidTrailer(String),
    #[error("invalid bpack footer: {0}")]
    InvalidFooter(String),
    #[error("invalid chunk record: {0}")]
    InvalidChunkRecord(String),
    #[error("unsupported compression codec {0}")]
    UnsupportedCompression(u8),
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD authentication failed")]
    AuthFailed,
    #[error("zstd compression failed: {0}")]
    CompressFailed(String),
    #[error("zstd decompression failed: {0}")]
    DecompressFailed(String),
    #[error("decompressed chunk exceeded limit (declared raw_len={raw_len}, max={max_bytes})")]
    DecompressionLimitExceeded { raw_len: u32, max_bytes: u32 },
    #[error("decompressed length {actual} does not match declared raw_len {expected}")]
    RawLengthMismatch { expected: usize, actual: usize },
    #[error("chunk content digest mismatch for {expected}")]
    ChunkDigestMismatch { expected: ChunkId },
}

/// Single Chunk index entry stored in the encrypted `.bpack` footer and in `meta.db`'s `chunks` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackChunkEntry {
    pub chunk_id: ChunkId,
    pub pack_offset: u64,
    pub pack_enc_len: u32,
    pub raw_len: u32,
    pub compression: u8,
}

/// Result of encoding an immutable `.bpack` object into memory.
#[derive(Debug, Clone)]
pub struct EncodedPack {
    pub pack_id: PackId,
    pub bytes: Vec<u8>,
    pub entries: Vec<PackChunkEntry>,
    pub payload_raw_bytes: u64,
}

/// Parsed `.bpack` header + footer index returned by [`decode_pack_footer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackIndex {
    pub pack_id: PackId,
    pub cipher_suite: u8,
    pub flags: u8,
    pub footer_offset: u64,
    pub footer_enc_len: u32,
    pub pack_total_len: u64,
    pub entries: Vec<PackChunkEntry>,
}

/// Construct the 71-byte AAD for a per-Chunk record:
/// `b"BPACK-CHK\x01" || pack_id[16] || chunk_id[32] || pack_offset:u64 (LE) || raw_len:u32 (LE) || compression:u8`.
pub fn chunk_record_aad(
    pack_id: PackId,
    chunk_id: ChunkId,
    pack_offset: u64,
    raw_len: u32,
    compression: u8,
) -> [u8; BPACK_CHUNK_AAD_LEN] {
    let mut aad = [0u8; BPACK_CHUNK_AAD_LEN];
    aad[0..10].copy_from_slice(&BPACK_CHUNK_AAD_PREFIX);
    aad[10..26].copy_from_slice(pack_id.as_bytes());
    aad[26..58].copy_from_slice(chunk_id.as_bytes());
    aad[58..66].copy_from_slice(&pack_offset.to_le_bytes());
    aad[66..70].copy_from_slice(&raw_len.to_le_bytes());
    aad[70] = compression;
    aad
}

/// Construct the 42-byte AAD for the encrypted Pack footer:
/// `b"BPACK-FTR\x01" || pack_id[16] || footer_offset:u64 (LE) || footer_enc_len:u32 (LE) || chunk_count:u32 (LE)`.
pub fn footer_aad(
    pack_id: PackId,
    footer_offset: u64,
    footer_enc_len: u32,
    chunk_count: u32,
) -> [u8; BPACK_FOOTER_AAD_LEN] {
    let mut aad = [0u8; BPACK_FOOTER_AAD_LEN];
    aad[0..10].copy_from_slice(&BPACK_FOOTER_AAD_PREFIX);
    aad[10..26].copy_from_slice(pack_id.as_bytes());
    aad[26..34].copy_from_slice(&footer_offset.to_le_bytes());
    aad[34..38].copy_from_slice(&footer_enc_len.to_le_bytes());
    aad[38..42].copy_from_slice(&chunk_count.to_le_bytes());
    aad
}

/// Compress a Chunk payload using Zstd level 3 with the DESIGN.md §4 compressibility gate:
/// - For Chunks `>= 32 KiB`, probe-compress an 8 KiB sample (first 4 KiB + middle 4 KiB) at level 1
///   and skip full compression if probe output `>= 95%` of 8 KiB.
/// - Discard full compressed output if `>= 95%` of `raw_len` (store raw with `COMPRESSION_NONE`).
pub fn compress_chunk_payload(plaintext: &[u8]) -> Result<(Vec<u8>, u8), BpackError> {
    if plaintext.is_empty() {
        return Ok((Vec::new(), COMPRESSION_NONE));
    }

    if plaintext.len() >= ZSTD_PROBE_MIN_CHUNK_BYTES {
        let mut sample = [0u8; ZSTD_PROBE_HALF_BYTES * 2];
        let mid = plaintext.len() / 2;
        sample[..ZSTD_PROBE_HALF_BYTES].copy_from_slice(&plaintext[..ZSTD_PROBE_HALF_BYTES]);
        sample[ZSTD_PROBE_HALF_BYTES..]
            .copy_from_slice(&plaintext[mid..mid + ZSTD_PROBE_HALF_BYTES]);

        let probe = zstd::bulk::compress(&sample, ZSTD_PROBE_LEVEL)
            .map_err(|e| BpackError::CompressFailed(e.to_string()))?;
        if probe.len() * 100 >= 95 * sample.len() {
            return Ok((plaintext.to_vec(), COMPRESSION_NONE));
        }
    }

    let compressed = zstd::bulk::compress(plaintext, ZSTD_COMPRESS_LEVEL)
        .map_err(|e| BpackError::CompressFailed(e.to_string()))?;
    if compressed.len() * 100 >= 95 * plaintext.len() {
        Ok((plaintext.to_vec(), COMPRESSION_NONE))
    } else {
        Ok((compressed, COMPRESSION_ZSTD))
    }
}

/// Encode one or more `(ChunkId, plaintext)` items into an immutable, encrypted `.bpack` buffer.
///
/// Generates fresh 192-bit CSPRNG nonces for each Chunk record and for the encrypted footer.
/// Callers retrying remote uploads MUST reuse `EncodedPack::bytes` verbatim without re-encoding.
pub fn encode_pack(
    keys: &VolumeKeys,
    pack_id: PackId,
    chunks: &[(ChunkId, &[u8])],
) -> Result<EncodedPack, BpackError> {
    if chunks.is_empty() {
        return Err(BpackError::EmptyPack);
    }
    let chunk_count = u32::try_from(chunks.len())
        .map_err(|_| BpackError::InvalidFooter("chunk_count exceeds u32::MAX".into()))?;

    let mut payload_raw_bytes: u64 = 0;
    for &(_, data) in chunks {
        if data.len() > CHUNK_MAX_BYTES as usize {
            return Err(BpackError::ChunkTooLarge(data.len() as u64));
        }
        payload_raw_bytes = payload_raw_bytes.saturating_add(data.len() as u64);
    }

    let estimated_cap = BPACK_HEADER_LEN
        + payload_raw_bytes as usize
        + chunks.len() * (BPACK_CHUNK_RECORD_OVERHEAD + BPACK_FOOTER_ENTRY_LEN)
        + AEAD_NONCE_LEN
        + AEAD_TAG_LEN
        + BPACK_TRAILER_LEN
        + 64;
    let mut out = Vec::with_capacity(estimated_cap);

    // 1. Header (32 B)
    out.extend_from_slice(&BPACK_HEADER_MAGIC);
    out.extend_from_slice(pack_id.as_bytes());
    out.push(BPACK_CIPHER_SUITE);
    out.push(0u8); // flags
    out.extend_from_slice(&[0u8; 6]); // reserved
    debug_assert_eq!(out.len(), BPACK_HEADER_LEN);

    // 2. Per-Chunk records
    let cipher = XChaCha20Poly1305::new(keys.pack_enc_key().into());
    let mut entries = Vec::with_capacity(chunks.len());

    for &(chunk_id, plaintext) in chunks {
        let raw_len = plaintext.len() as u32;
        let pack_offset = out.len() as u64;
        let (payload, compression) = compress_chunk_payload(plaintext)?;

        let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = chunk_record_aad(pack_id, chunk_id, pack_offset, raw_len, compression);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &payload,
                    aad: &aad,
                },
            )
            .map_err(|_| BpackError::EncryptFailed)?;

        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&raw_len.to_le_bytes());
        out.push(compression);
        out.extend_from_slice(&[0u8; 3]); // reserved
        out.extend_from_slice(&ciphertext);

        let pack_enc_len = u32::try_from(out.len() as u64 - pack_offset)
            .map_err(|_| BpackError::InvalidChunkRecord("record length exceeds u32::MAX".into()))?;
        entries.push(PackChunkEntry {
            chunk_id,
            pack_offset,
            pack_enc_len,
            raw_len,
            compression,
        });
    }

    // 3. Encrypted Footer / Index
    let footer_offset = out.len() as u64;
    let mut footer_plain = Vec::with_capacity(4 + entries.len() * BPACK_FOOTER_ENTRY_LEN);
    footer_plain.extend_from_slice(&chunk_count.to_le_bytes());
    for entry in &entries {
        footer_plain.extend_from_slice(entry.chunk_id.as_bytes());
        footer_plain.extend_from_slice(&entry.pack_offset.to_le_bytes());
        footer_plain.extend_from_slice(&entry.pack_enc_len.to_le_bytes());
        footer_plain.extend_from_slice(&entry.raw_len.to_le_bytes());
        footer_plain.push(entry.compression);
        footer_plain.extend_from_slice(&[0u8; 3]); // reserved
    }

    let footer_enc_len = u32::try_from(AEAD_NONCE_LEN + footer_plain.len() + AEAD_TAG_LEN)
        .map_err(|_| BpackError::InvalidFooter("footer_enc_len exceeds u32::MAX".into()))?;
    let f_aad = footer_aad(pack_id, footer_offset, footer_enc_len, chunk_count);
    let footer_enc = encrypt_aead(keys.pack_enc_key(), &f_aad, &footer_plain)
        .map_err(|_| BpackError::EncryptFailed)?;
    debug_assert_eq!(footer_enc.len(), footer_enc_len as usize);
    out.extend_from_slice(&footer_enc);

    // 4. Fixed Trailer (32 B)
    let pack_total_len = out.len() as u64 + BPACK_TRAILER_LEN as u64;
    out.extend_from_slice(&footer_offset.to_le_bytes());
    out.extend_from_slice(&footer_enc_len.to_le_bytes());
    out.extend_from_slice(&chunk_count.to_le_bytes());
    out.extend_from_slice(&pack_total_len.to_le_bytes());
    out.extend_from_slice(&BPACK_TRAILER_MAGIC);
    debug_assert_eq!(out.len() as u64, pack_total_len);

    Ok(EncodedPack {
        pack_id,
        bytes: out,
        entries,
        payload_raw_bytes,
    })
}

/// Decode, authenticate, decompress (bounded to `<= 2 MiB`), and digest-verify a single `.bpack`
/// Chunk record hydrated via a single Range-GET `[pack_offset .. pack_offset + pack_enc_len]`.
pub fn decode_chunk_record(
    keys: &VolumeKeys,
    pack_id: PackId,
    chunk_id: ChunkId,
    pack_offset: u64,
    record: &[u8],
) -> Result<Vec<u8>, BpackError> {
    if record.len() < BPACK_CHUNK_RECORD_OVERHEAD {
        return Err(BpackError::InvalidChunkRecord(format!(
            "record length {} is smaller than minimum {}",
            record.len(),
            BPACK_CHUNK_RECORD_OVERHEAD
        )));
    }

    let nonce = XNonce::from_slice(&record[0..AEAD_NONCE_LEN]);
    let raw_len = u32::from_le_bytes(record[24..28].try_into().expect("4 bytes"));
    let compression = record[28];
    let reserved = &record[29..32];
    let ciphertext = &record[BPACK_CHUNK_RECORD_HEADER_LEN..];

    // Authenticate AEAD (including AAD binding pack_id, chunk_id, pack_offset, raw_len, compression)
    // BEFORE branching on any unauthenticated header fields.
    let aad = chunk_record_aad(pack_id, chunk_id, pack_offset, raw_len, compression);
    let cipher = XChaCha20Poly1305::new(keys.pack_enc_key().into());
    let decrypted = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| BpackError::AuthFailed)?;

    if reserved != [0u8; 3] {
        return Err(BpackError::InvalidChunkRecord(
            "non-zero reserved bytes in chunk record header".into(),
        ));
    }
    if compression != COMPRESSION_NONE && compression != COMPRESSION_ZSTD {
        return Err(BpackError::UnsupportedCompression(compression));
    }
    // Enforce raw_len <= 2 MiB strictly BEFORE decompression.
    if raw_len > CHUNK_MAX_BYTES {
        return Err(BpackError::ChunkTooLarge(u64::from(raw_len)));
    }

    let plaintext = match compression {
        COMPRESSION_NONE => {
            if decrypted.len() != raw_len as usize {
                return Err(BpackError::RawLengthMismatch {
                    expected: raw_len as usize,
                    actual: decrypted.len(),
                });
            }
            decrypted
        }
        COMPRESSION_ZSTD => {
            let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(&decrypted))
                .map_err(|e| BpackError::DecompressFailed(e.to_string()))?;
            // Cap Zstd decompression window to 2 MiB (2^21 bytes) to bound memory allocation.
            decoder
                .window_log_max(21)
                .map_err(|e| BpackError::DecompressFailed(e.to_string()))?;
            let max_limit = u64::from(raw_len).min(u64::from(CHUNK_MAX_BYTES));
            let mut bounded = decoder.take(max_limit + 1);
            let mut out = Vec::with_capacity(raw_len as usize);
            bounded
                .read_to_end(&mut out)
                .map_err(|e| BpackError::DecompressFailed(e.to_string()))?;
            if out.len() > raw_len as usize {
                return Err(BpackError::DecompressionLimitExceeded {
                    raw_len,
                    max_bytes: CHUNK_MAX_BYTES,
                });
            }
            if out.len() != raw_len as usize {
                return Err(BpackError::RawLengthMismatch {
                    expected: raw_len as usize,
                    actual: out.len(),
                });
            }
            out
        }
        other => return Err(BpackError::UnsupportedCompression(other)),
    };

    let computed = keys.chunk_id(&plaintext);
    if computed != chunk_id {
        return Err(BpackError::ChunkDigestMismatch { expected: chunk_id });
    }

    Ok(plaintext)
}

/// Verify and decode a `.bpack` header, trailer, and encrypted footer index.
pub fn decode_pack_footer(keys: &VolumeKeys, pack_bytes: &[u8]) -> Result<PackIndex, BpackError> {
    if pack_bytes.len() < BPACK_HEADER_LEN + BPACK_TRAILER_LEN {
        return Err(BpackError::InvalidHeader(format!(
            "pack size {} is smaller than header + trailer ({})",
            pack_bytes.len(),
            BPACK_HEADER_LEN + BPACK_TRAILER_LEN
        )));
    }

    // 1. Verify Header (32 B)
    let header = &pack_bytes[..BPACK_HEADER_LEN];
    if header[0..8] != BPACK_HEADER_MAGIC {
        return Err(BpackError::InvalidHeader("bad header magic".into()));
    }
    let pack_id = PackId::from_bytes(header[8..24].try_into().expect("16 bytes"));
    let cipher_suite = header[24];
    let flags = header[25];
    let reserved = &header[26..32];
    if cipher_suite != BPACK_CIPHER_SUITE {
        return Err(BpackError::InvalidHeader(format!(
            "unsupported cipher_suite {cipher_suite}"
        )));
    }
    if flags != 0 {
        return Err(BpackError::InvalidHeader(format!(
            "unsupported header flags 0x{flags:02x}"
        )));
    }
    if reserved != [0u8; 6] {
        return Err(BpackError::InvalidHeader(
            "non-zero reserved bytes in header".into(),
        ));
    }

    // 2. Verify Fixed Trailer (32 B)
    let trailer_start = pack_bytes.len() - BPACK_TRAILER_LEN;
    let trailer = &pack_bytes[trailer_start..];
    if trailer[24..32] != BPACK_TRAILER_MAGIC {
        return Err(BpackError::InvalidTrailer("bad trailer magic".into()));
    }
    let footer_offset = u64::from_le_bytes(trailer[0..8].try_into().expect("8 bytes"));
    let footer_enc_len = u32::from_le_bytes(trailer[8..12].try_into().expect("4 bytes"));
    let chunk_count = u32::from_le_bytes(trailer[12..16].try_into().expect("4 bytes"));
    let pack_total_len = u64::from_le_bytes(trailer[16..24].try_into().expect("8 bytes"));

    if pack_total_len != pack_bytes.len() as u64 {
        return Err(BpackError::InvalidTrailer(format!(
            "pack_total_len {pack_total_len} does not match buffer length {}",
            pack_bytes.len()
        )));
    }
    if footer_offset < BPACK_HEADER_LEN as u64 {
        return Err(BpackError::InvalidTrailer(format!(
            "footer_offset {footer_offset} overlaps header"
        )));
    }
    let footer_end = footer_offset
        .checked_add(u64::from(footer_enc_len))
        .ok_or_else(|| BpackError::InvalidTrailer("footer range overflow".into()))?;
    if footer_end != trailer_start as u64 {
        return Err(BpackError::InvalidTrailer(format!(
            "footer end {footer_end} does not meet trailer start {trailer_start}"
        )));
    }

    if chunk_count == 0 {
        return Err(BpackError::InvalidFooter(
            "pack footer must contain at least one chunk".into(),
        ));
    }

    // 3. Decrypt & authenticate Footer
    let footer_slice = &pack_bytes[footer_offset as usize..footer_end as usize];
    let f_aad = footer_aad(pack_id, footer_offset, footer_enc_len, chunk_count);
    let footer_plain = decrypt_aead(keys.pack_enc_key(), &f_aad, footer_slice)
        .map_err(|_| BpackError::AuthFailed)?;

    let entries_bytes = (chunk_count as usize)
        .checked_mul(BPACK_FOOTER_ENTRY_LEN)
        .ok_or_else(|| BpackError::InvalidFooter("footer length overflow".into()))?;
    let expected_plain_len = 4usize
        .checked_add(entries_bytes)
        .ok_or_else(|| BpackError::InvalidFooter("footer length overflow".into()))?;
    if footer_plain.len() != expected_plain_len {
        return Err(BpackError::InvalidFooter(format!(
            "footer plaintext length {} does not match expected {}",
            footer_plain.len(),
            expected_plain_len
        )));
    }

    let body_count = u32::from_le_bytes(footer_plain[0..4].try_into().expect("4 bytes"));
    if body_count != chunk_count {
        return Err(BpackError::InvalidFooter(format!(
            "footer chunk_count {body_count} disagrees with trailer {chunk_count}"
        )));
    }

    let mut entries = Vec::with_capacity(chunk_count as usize);
    for i in 0..chunk_count as usize {
        let base = 4 + i * BPACK_FOOTER_ENTRY_LEN;
        let e = &footer_plain[base..base + BPACK_FOOTER_ENTRY_LEN];
        let chunk_id = ChunkId::from_bytes(e[0..32].try_into().expect("32 bytes"));
        let pack_offset = u64::from_le_bytes(e[32..40].try_into().expect("8 bytes"));
        let pack_enc_len = u32::from_le_bytes(e[40..44].try_into().expect("4 bytes"));
        let raw_len = u32::from_le_bytes(e[44..48].try_into().expect("4 bytes"));
        let compression = e[48];
        let entry_reserved = &e[49..52];

        if entry_reserved != [0u8; 3] {
            return Err(BpackError::InvalidFooter(
                "non-zero reserved bytes in footer entry".into(),
            ));
        }
        if compression != COMPRESSION_NONE && compression != COMPRESSION_ZSTD {
            return Err(BpackError::UnsupportedCompression(compression));
        }
        if raw_len > CHUNK_MAX_BYTES {
            return Err(BpackError::ChunkTooLarge(u64::from(raw_len)));
        }
        if (pack_enc_len as usize) < BPACK_CHUNK_RECORD_OVERHEAD {
            return Err(BpackError::InvalidFooter(format!(
                "entry {i} pack_enc_len {pack_enc_len} smaller than record overhead"
            )));
        }
        if pack_offset < BPACK_HEADER_LEN as u64 {
            return Err(BpackError::InvalidFooter(format!(
                "entry {i} pack_offset {pack_offset} overlaps header"
            )));
        }
        let rec_end = pack_offset
            .checked_add(u64::from(pack_enc_len))
            .ok_or_else(|| BpackError::InvalidFooter("entry range overflow".into()))?;
        if rec_end > footer_offset {
            return Err(BpackError::InvalidFooter(format!(
                "entry {i} end {rec_end} exceeds footer_offset {footer_offset}"
            )));
        }

        entries.push(PackChunkEntry {
            chunk_id,
            pack_offset,
            pack_enc_len,
            raw_len,
            compression,
        });
    }

    Ok(PackIndex {
        pack_id,
        cipher_suite,
        flags,
        footer_offset,
        footer_enc_len,
        pack_total_len,
        entries,
    })
}

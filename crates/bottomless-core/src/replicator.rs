//! Encrypted SQLite WAL (`.bwal`) shipper, crash-safe online/offline checkpointing,
//! and 1 MiB AEAD-framed `.bsnap` snapshot replication (DESIGN.md §4, §8).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::crypto::{CryptoError, VolumeId, VolumeKeys, decrypt_aead, encrypt_aead};
use crate::lease::{LeaseError, LeaseManager, list_verified_leases};
use crate::local_cache::{LocalCache, LocalReplicationState};
use crate::local_vfs::LocalVfs;
use crate::manifest::epoch_prefix;
use crate::remote::{RemoteError, RemoteLane, RemoteStore, with_remote_lane};
use crate::vfs::VfsError;

/// SQLite WAL header magic for little-endian frame checksums (`0x377f0682`).
pub const WAL_MAGIC_LE: u32 = 0x377f_0682;

/// SQLite WAL header magic for big-endian frame checksums (`0x377f0683`).
pub const WAL_MAGIC_BE: u32 = 0x377f_0683;

/// Expected SQLite WAL file format version (`3007000`).
pub const WAL_FORMAT_VERSION: u32 = 3_007_000;

/// SQLite WAL header size in bytes.
pub const WAL_HEADER_SIZE: usize = 32;

/// SQLite WAL frame header size in bytes.
pub const WAL_FRAME_HEADER_SIZE: usize = 24;

/// AAD magic prefix for incremental `.bwal` objects (`DESIGN.md` §4).
pub const BWAL_AAD_MAGIC: [u8; 5] = *b"BWAL\x01";

/// AAD magic prefix for 1 MiB `.bsnap` snapshot frames (`DESIGN.md` §4).
pub const BSNP_AAD_MAGIC: [u8; 5] = *b"BSNP\x01";

/// Uncompressed frame size for `.bsnap` streaming (`1 MiB`, `DESIGN.md` §4 & §8).
pub const BSNAP_FRAME_RAW_BYTES: usize = 1024 * 1024;

/// Zstd compression level used for `.bwal` and `.bsnap` payloads (`DESIGN.md` §4).
pub const REPLICATION_ZSTD_LEVEL: i32 = 3;

/// Safety cap on a single decompressed `.bwal` batch (`128 MiB`) to prevent decompression bombs.
pub const MAX_BWAL_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// Default incremental `.bwal` shipping interval (`5s`, `DESIGN.md` §8).
pub const DEFAULT_WAL_SHIP_INTERVAL_NS: i64 = 5_000_000_000;

/// Default WAL growth threshold triggering incremental `.bwal` shipping (`2 MiB`, `DESIGN.md` §8).
pub const DEFAULT_WAL_SHIP_GROWTH_BYTES: u64 = 2 * 1024 * 1024;

/// Default online WAL size threshold triggering a quiesced checkpoint + `.bsnap` snapshot (`32 MiB`).
pub const DEFAULT_ONLINE_CHECKPOINT_WAL_BYTES: u64 = 32 * 1024 * 1024;

/// Default online elapsed interval triggering a quiesced checkpoint + `.bsnap` snapshot (`6h`).
pub const DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS: i64 = 6 * 3600 * 1_000_000_000;

/// Default offline WAL size threshold triggering a local crash-safe checkpoint (`64 MiB`).
pub const DEFAULT_OFFLINE_CHECKPOINT_WAL_BYTES: u64 = 64 * 1024 * 1024;

/// Default number of latest complete snapshot generations retained per epoch (`2`, `DESIGN.md` §8).
pub const DEFAULT_RETAIN_SNAPSHOTS: usize = 2;

/// Default maximum upload retries for immutable `.bwal`/`.bsnap` buffers.
pub const DEFAULT_REPLICATOR_MAX_RETRIES: usize = 3;

/// Default base retry backoff between upload attempts.
pub const DEFAULT_REPLICATOR_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// Default poll interval for the background replicator task.
pub const DEFAULT_REPLICATOR_POLL_INTERVAL: Duration = Duration::from_millis(500);

const BG_ERROR_BACKOFF_MIN: Duration = Duration::from_millis(500);
const BG_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Errors returned by WAL/snapshot parsing, encoding, and [`Replicator`] operations.
#[derive(Debug, Error)]
pub enum ReplicatorError {
    #[error("vfs/metadata error: {0}")]
    Vfs(#[from] VfsError),
    #[error("remote store error: {0}")]
    Remote(#[from] RemoteError),
    #[error("lease error: {0}")]
    Lease(#[from] LeaseError),
    #[error("volume lease is fenced; metadata replication halted")]
    LeaseFenced,
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid SQLite WAL file: {0}")]
    InvalidWal(String),
    #[error("invalid .bwal payload: {0}")]
    InvalidBwal(String),
    #[error("invalid .bsnap payload: {0}")]
    InvalidBsnap(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
}

// ---------------------------------------------------------------------------
// Canonical remote paths & AAD construction
// ---------------------------------------------------------------------------

/// Canonical remote prefix for an epoch's snapshots:
/// `meta/epochs/<epoch:06>_<holder_id>/snapshots/`.
pub fn snapshots_prefix(epoch: u64, holder_id: Uuid) -> String {
    format!("{}snapshots/", epoch_prefix(epoch, holder_id))
}

/// Canonical remote path for a snapshot's encrypted `.bsnap` stream:
/// `meta/epochs/<epoch:06>_<holder_id>/snapshots/<snap_gen:012>.db.zst.enc`.
pub fn snapshot_data_path(epoch: u64, holder_id: Uuid, snap_gen: u64) -> String {
    format!(
        "{}{snap_gen:012}.db.zst.enc",
        snapshots_prefix(epoch, holder_id)
    )
}

/// Canonical remote path for a snapshot's AEAD-encrypted manifest:
/// `meta/epochs/<epoch:06>_<holder_id>/snapshots/<snap_gen:012>.manifest.json.enc`.
pub fn snapshot_manifest_path(epoch: u64, holder_id: Uuid, snap_gen: u64) -> String {
    format!(
        "{}{snap_gen:012}.manifest.json.enc",
        snapshots_prefix(epoch, holder_id)
    )
}

/// Canonical remote prefix for `.bwal` files belonging to `(epoch, holder_id, snap_gen)`:
/// `meta/epochs/<epoch:06>_<holder_id>/wal/<snap_gen:012>/`.
pub fn bwal_dir_prefix(epoch: u64, holder_id: Uuid, snap_gen: u64) -> String {
    format!("{}wal/{snap_gen:012}/", epoch_prefix(epoch, holder_id))
}

/// Canonical remote path for an incremental `.bwal` batch:
/// `meta/epochs/<epoch:06>_<holder_id>/wal/<snap_gen:012>/<bwal_seq:010>.bwal`.
pub fn bwal_remote_path(epoch: u64, holder_id: Uuid, snap_gen: u64, bwal_seq: u64) -> String {
    format!(
        "{}{bwal_seq:010}.bwal",
        bwal_dir_prefix(epoch, holder_id, snap_gen)
    )
}

/// Parse `<snap_gen:012>.manifest.json.enc` under `snapshots_prefix(epoch, holder_id)`.
pub fn parse_snapshot_manifest_gen(epoch: u64, holder_id: Uuid, path: &str) -> Option<u64> {
    let canonical = path.trim_start_matches('/');
    let prefix = snapshots_prefix(epoch, holder_id);
    let file_name = canonical.strip_prefix(&prefix)?;
    let gen_str = file_name.strip_suffix(".manifest.json.enc")?;
    let snap_gen = gen_str.parse::<u64>().ok()?;
    if snapshot_manifest_path(epoch, holder_id, snap_gen) != canonical {
        return None;
    }
    Some(snap_gen)
}

/// Parse `<snap_gen:012>.db.zst.enc` under `snapshots_prefix(epoch, holder_id)`.
pub fn parse_snapshot_data_gen(epoch: u64, holder_id: Uuid, path: &str) -> Option<u64> {
    let canonical = path.trim_start_matches('/');
    let prefix = snapshots_prefix(epoch, holder_id);
    let file_name = canonical.strip_prefix(&prefix)?;
    let gen_str = file_name.strip_suffix(".db.zst.enc")?;
    let snap_gen = gen_str.parse::<u64>().ok()?;
    if snapshot_data_path(epoch, holder_id, snap_gen) != canonical {
        return None;
    }
    Some(snap_gen)
}

/// Parse `<bwal_seq:010>.bwal` under `bwal_dir_prefix(epoch, holder_id, snap_gen)`.
pub fn parse_bwal_seq(epoch: u64, holder_id: Uuid, snap_gen: u64, path: &str) -> Option<u64> {
    let canonical = path.trim_start_matches('/');
    let prefix = bwal_dir_prefix(epoch, holder_id, snap_gen);
    let file_name = canonical.strip_prefix(&prefix)?;
    let seq_str = file_name.strip_suffix(".bwal")?;
    let seq = seq_str.parse::<u64>().ok()?;
    if bwal_remote_path(epoch, holder_id, snap_gen, seq) != canonical {
        return None;
    }
    Some(seq)
}

/// Build the 66-byte contextual AAD for `.bwal` and `.bsnap` AEAD frames (`DESIGN.md` §4):
/// `(magic[5], volume_id[16], epoch: u64 LE, holder_id[16], snap_gen: u64 LE, bwal_seq_or_0: u64 LE, frame_idx: u32 LE, is_eof: u8)`.
#[allow(clippy::too_many_arguments)]
pub fn build_replication_aad(
    magic: &[u8; 5],
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq_or_0: u64,
    frame_idx: u32,
    is_eof: u8,
) -> [u8; 66] {
    let mut aad = [0u8; 66];
    aad[0..5].copy_from_slice(magic);
    aad[5..21].copy_from_slice(volume_id.as_bytes());
    aad[21..29].copy_from_slice(&epoch.to_le_bytes());
    aad[29..45].copy_from_slice(holder_id.as_bytes());
    aad[45..53].copy_from_slice(&snap_gen.to_le_bytes());
    aad[53..61].copy_from_slice(&bwal_seq_or_0.to_le_bytes());
    aad[61..65].copy_from_slice(&frame_idx.to_le_bytes());
    aad[65] = is_eof;
    aad
}

// ---------------------------------------------------------------------------
// SQLite WAL binary parser & cumulative checksum verifier
// ---------------------------------------------------------------------------

/// Parsed and checksum-verified 32-byte SQLite WAL header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalHeader {
    pub big_endian_checksums: bool,
    pub page_size: u32,
    pub checkpoint_seq: u32,
    pub salt1: u32,
    pub salt2: u32,
    pub checksum_s0: u32,
    pub checksum_s1: u32,
}

/// A single validated SQLite WAL frame (1-based `frame_no`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalFrame {
    pub frame_no: u32,
    pub pgno: u32,
    pub db_size_after_commit: u32,
    pub page_data: Vec<u8>,
}

/// Result of parsing and verifying a SQLite WAL file up to its last complete commit frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWal {
    pub header: WalHeader,
    /// Validated frames `1..=mx_committed_frame` (any uncommitted trailing frames are excluded).
    pub committed_frames: Vec<WalFrame>,
    /// 1-based index of the last complete commit frame (`0` if no committed frames exist).
    pub mx_committed_frame: u32,
    /// `db_size_after_commit` (in pages) from frame `mx_committed_frame` (`0` if none).
    pub last_commit_db_size: u32,
    /// Number of valid uncommitted trailing frames ignored after `mx_committed_frame`.
    pub uncommitted_trailing_frames: u32,
}

/// SQLite WAL cumulative checksum step over an 8-byte-aligned slice.
pub fn wal_checksum_step(data: &[u8], init: (u32, u32), big_endian: bool) -> (u32, u32) {
    debug_assert_eq!(data.len() % 8, 0);
    let (mut s0, mut s1) = init;
    let (chunks, _) = data.as_chunks::<8>();
    for chunk in chunks {
        let x0 = if big_endian {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let x1 = if big_endian {
            u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        } else {
            u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

/// Parse and checksum-verify a 32-byte SQLite WAL header.
fn parse_wal_header(bytes: &[u8]) -> Result<WalHeader, ReplicatorError> {
    if bytes.len() < WAL_HEADER_SIZE {
        return Err(ReplicatorError::InvalidWal(format!(
            "truncated WAL header: {} bytes",
            bytes.len()
        )));
    }

    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let big_endian_checksums = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        other => {
            return Err(ReplicatorError::InvalidWal(format!(
                "invalid WAL magic 0x{other:08x}"
            )));
        }
    };

    let format_version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if format_version != WAL_FORMAT_VERSION {
        return Err(ReplicatorError::InvalidWal(format!(
            "unsupported WAL format version {format_version}"
        )));
    }

    let page_size = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if !page_size.is_power_of_two() || !(512..=65536).contains(&page_size) {
        return Err(ReplicatorError::InvalidWal(format!(
            "invalid WAL page_size {page_size}"
        )));
    }

    let checkpoint_seq = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let salt1 = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let salt2 = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let header_s0 = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    let header_s1 = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);

    let (calc_s0, calc_s1) = wal_checksum_step(&bytes[0..24], (0, 0), big_endian_checksums);
    if (calc_s0, calc_s1) != (header_s0, header_s1) {
        return Err(ReplicatorError::InvalidWal(format!(
            "WAL header checksum mismatch: expected ({header_s0:#010x}, {header_s1:#010x}), got ({calc_s0:#010x}, {calc_s1:#010x})"
        )));
    }

    Ok(WalHeader {
        big_endian_checksums,
        page_size,
        checkpoint_seq,
        salt1,
        salt2,
        checksum_s0: header_s0,
        checksum_s1: header_s1,
    })
}

/// Parse and verify a SQLite WAL file (supporting both LE `0x377f0682` and BE `0x377f0683`
/// checksums), returning only frames up to the last complete commit frame (`db_size_after_commit > 0`).
///
/// Returns `Ok(None)` if `bytes` is empty (0 bytes, e.g. immediately after `wal_checkpoint(TRUNCATE)`).
pub fn parse_sqlite_wal(bytes: &[u8]) -> Result<Option<ParsedWal>, ReplicatorError> {
    if bytes.is_empty() {
        return Ok(None);
    }

    let header = parse_wal_header(bytes)?;
    let big_endian_checksums = header.big_endian_checksums;
    let page_size = header.page_size;
    let salt1 = header.salt1;
    let salt2 = header.salt2;
    let header_s0 = header.checksum_s0;
    let header_s1 = header.checksum_s1;

    let frame_stride = WAL_FRAME_HEADER_SIZE + page_size as usize;
    let mut offset = WAL_HEADER_SIZE;
    let mut prev_cksum = (header_s0, header_s1);
    let mut all_valid_frames: Vec<WalFrame> = Vec::new();
    let mut last_commit_frame_count: usize = 0;
    let mut last_commit_db_size: u32 = 0;
    let mut frame_no: u32 = 0;

    while offset + frame_stride <= bytes.len() {
        let frame_hdr = &bytes[offset..offset + WAL_FRAME_HEADER_SIZE];
        let page_slice = &bytes[offset + WAL_FRAME_HEADER_SIZE..offset + frame_stride];

        let pgno = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let db_size_after_commit =
            u32::from_be_bytes([frame_hdr[4], frame_hdr[5], frame_hdr[6], frame_hdr[7]]);
        let f_salt1 =
            u32::from_be_bytes([frame_hdr[8], frame_hdr[9], frame_hdr[10], frame_hdr[11]]);
        let f_salt2 =
            u32::from_be_bytes([frame_hdr[12], frame_hdr[13], frame_hdr[14], frame_hdr[15]]);
        let f_s0 = u32::from_be_bytes([frame_hdr[16], frame_hdr[17], frame_hdr[18], frame_hdr[19]]);
        let f_s1 = u32::from_be_bytes([frame_hdr[20], frame_hdr[21], frame_hdr[22], frame_hdr[23]]);

        // SQLite terminates the valid WAL prefix at the first frame with mismatched salts,
        // pgno == 0, or a checksum mismatch (normal for stale recycled frames after checkpoint).
        if pgno == 0 || f_salt1 != salt1 || f_salt2 != salt2 {
            break;
        }

        let step1 = wal_checksum_step(&frame_hdr[0..8], prev_cksum, big_endian_checksums);
        let step2 = wal_checksum_step(page_slice, step1, big_endian_checksums);
        if step2 != (f_s0, f_s1) {
            break;
        }

        frame_no += 1;
        prev_cksum = step2;
        all_valid_frames.push(WalFrame {
            frame_no,
            pgno,
            db_size_after_commit,
            page_data: page_slice.to_vec(),
        });

        if db_size_after_commit > 0 {
            last_commit_frame_count = all_valid_frames.len();
            last_commit_db_size = db_size_after_commit;
        }

        offset += frame_stride;
    }

    let uncommitted_trailing_frames = (all_valid_frames
        .len()
        .saturating_sub(last_commit_frame_count)) as u32;
    all_valid_frames.truncate(last_commit_frame_count);

    Ok(Some(ParsedWal {
        header,
        committed_frames: all_valid_frames,
        mx_committed_frame: last_commit_frame_count as u32,
        last_commit_db_size,
        uncommitted_trailing_frames,
    }))
}

/// Startup WAL divergence check called BEFORE `MetaStore::open` / mount crash recovery writes
/// anything to `meta.db-wal` (DESIGN.md §8).
///
/// If `local.db` records `last_shipped_frame > 0` and `meta.db-wal` is missing/empty, has an
/// invalid header, has mismatched `(wal_salt1, wal_salt2)`, or has `mx_committed_frame < last_shipped_frame`,
/// immediately persists `needs_full_snapshot = 1` in `local.db` (`PRAGMA synchronous = FULL`)
/// and returns `Ok(true)`.
pub fn check_startup_wal_divergence(
    data_dir: &Path,
    local_cache: &LocalCache,
) -> Result<bool, VfsError> {
    let state = local_cache.replication_state()?;
    if state.last_shipped_frame == 0 || state.needs_full_snapshot {
        return Ok(false);
    }

    let wal_path = data_dir.join("meta.db-wal");
    let wal_bytes = match fs::read(&wal_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(VfsError::Io(format!(
                "startup WAL divergence read({}) failed: {e}",
                wal_path.display()
            )));
        }
    };

    let diverged = match parse_sqlite_wal(&wal_bytes) {
        Ok(Some(parsed)) => {
            parsed.header.salt1 != state.last_shipped_wal_salt1
                || parsed.header.salt2 != state.last_shipped_wal_salt2
                || parsed.mx_committed_frame < state.last_shipped_frame
        }
        Ok(None) | Err(_) => true,
    };

    if diverged {
        local_cache.set_needs_full_snapshot(true)?;
    }
    Ok(diverged)
}

// ---------------------------------------------------------------------------
// `.bwal` deduplicated batch codec
// ---------------------------------------------------------------------------

/// Decoded contents of an authenticated incremental `.bwal` batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBwal {
    pub page_size: u32,
    pub db_size_after_commit: u32,
    pub first_frame: u32,
    pub last_frame: u32,
    pub wal_salt1: u32,
    pub wal_salt2: u32,
    /// Deduplicated `(pgno, page_bytes)` pairs sorted by `pgno` ascending.
    pub pages: Vec<(u32, Vec<u8>)>,
}

/// Deduplicate pages in `frames` (keeping the latest page image per `pgno`), compress with
/// Zstd level 3, and AEAD-encrypt with the full contextual `.bwal` AAD (`is_eof = 1`).
#[allow(clippy::too_many_arguments)]
pub fn encode_bwal(
    keys: &VolumeKeys,
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq: u64,
    header: &WalHeader,
    frames: &[WalFrame],
    db_size_after_commit: u32,
) -> Result<(Vec<u8>, usize), ReplicatorError> {
    if frames.is_empty() {
        return Err(ReplicatorError::InvalidBwal(
            "cannot encode empty .bwal frame batch".into(),
        ));
    }

    let first_frame = frames.first().expect("non-empty").frame_no;
    let last_frame = frames.last().expect("non-empty").frame_no;
    let page_size = header.page_size as usize;

    // Deduplicate repeated writes to the same `pgno` within the batch, keeping only the latest image.
    let mut dedup: BTreeMap<u32, &[u8]> = BTreeMap::new();
    for frame in frames {
        if frame.page_data.len() != page_size {
            return Err(ReplicatorError::InvalidBwal(format!(
                "frame {} page size {} != header page size {page_size}",
                frame.frame_no,
                frame.page_data.len()
            )));
        }
        dedup.insert(frame.pgno, frame.page_data.as_slice());
    }

    let dedup_count = dedup.len();
    let mut plaintext = Vec::with_capacity(28 + dedup_count * (4 + page_size));
    plaintext.extend_from_slice(&header.page_size.to_le_bytes());
    plaintext.extend_from_slice(&db_size_after_commit.to_le_bytes());
    plaintext.extend_from_slice(&first_frame.to_le_bytes());
    plaintext.extend_from_slice(&last_frame.to_le_bytes());
    plaintext.extend_from_slice(&header.salt1.to_le_bytes());
    plaintext.extend_from_slice(&header.salt2.to_le_bytes());
    plaintext.extend_from_slice(&(dedup_count as u32).to_le_bytes());
    for (pgno, page_bytes) in dedup {
        plaintext.extend_from_slice(&pgno.to_le_bytes());
        plaintext.extend_from_slice(page_bytes);
    }

    let compressed = zstd::bulk::compress(&plaintext, REPLICATION_ZSTD_LEVEL)
        .map_err(|e| ReplicatorError::InvalidBwal(format!("zstd compress failed: {e}")))?;
    let aad = build_replication_aad(
        &BWAL_AAD_MAGIC,
        volume_id,
        epoch,
        holder_id,
        snap_gen,
        bwal_seq,
        0,
        1,
    );
    let encrypted = encrypt_aead(keys.meta_enc_key(), &aad, &compressed)?;
    Ok((encrypted, dedup_count))
}

/// Authenticate, decrypt, decompress (bounded), and parse an incremental `.bwal` batch.
#[allow(clippy::too_many_arguments)]
pub fn decode_bwal(
    keys: &VolumeKeys,
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq: u64,
    ciphertext: &[u8],
) -> Result<DecodedBwal, ReplicatorError> {
    let aad = build_replication_aad(
        &BWAL_AAD_MAGIC,
        volume_id,
        epoch,
        holder_id,
        snap_gen,
        bwal_seq,
        0,
        1,
    );
    let compressed = decrypt_aead(keys.meta_enc_key(), &aad, ciphertext)?;
    let plaintext = decompress_zstd_bounded(&compressed, MAX_BWAL_DECOMPRESSED_BYTES)
        .map_err(ReplicatorError::InvalidBwal)?;

    if plaintext.len() < 28 {
        return Err(ReplicatorError::InvalidBwal(format!(
            "truncated .bwal header: {} bytes",
            plaintext.len()
        )));
    }

    let page_size = u32::from_le_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
    if !page_size.is_power_of_two() || !(512..=65536).contains(&page_size) {
        return Err(ReplicatorError::InvalidBwal(format!(
            "invalid .bwal page_size {page_size}"
        )));
    }
    let db_size_after_commit =
        u32::from_le_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]);
    let first_frame =
        u32::from_le_bytes([plaintext[8], plaintext[9], plaintext[10], plaintext[11]]);
    let last_frame =
        u32::from_le_bytes([plaintext[12], plaintext[13], plaintext[14], plaintext[15]]);
    let wal_salt1 =
        u32::from_le_bytes([plaintext[16], plaintext[17], plaintext[18], plaintext[19]]);
    let wal_salt2 =
        u32::from_le_bytes([plaintext[20], plaintext[21], plaintext[22], plaintext[23]]);
    let page_count =
        u32::from_le_bytes([plaintext[24], plaintext[25], plaintext[26], plaintext[27]]) as usize;

    let stride = 4 + page_size as usize;
    let expected_len = 28usize
        .checked_add(page_count.saturating_mul(stride))
        .ok_or_else(|| ReplicatorError::InvalidBwal("page_count overflow".into()))?;
    if plaintext.len() != expected_len {
        return Err(ReplicatorError::InvalidBwal(format!(
            ".bwal payload size mismatch: expected {expected_len}, got {}",
            plaintext.len()
        )));
    }

    let mut pages = Vec::with_capacity(page_count);
    let mut pos = 28usize;
    for _ in 0..page_count {
        let pgno = u32::from_le_bytes([
            plaintext[pos],
            plaintext[pos + 1],
            plaintext[pos + 2],
            plaintext[pos + 3],
        ]);
        if pgno == 0 {
            return Err(ReplicatorError::InvalidBwal(
                "invalid pgno 0 in .bwal payload".into(),
            ));
        }
        pos += 4;
        let page_bytes = plaintext[pos..pos + page_size as usize].to_vec();
        pos += page_size as usize;
        pages.push((pgno, page_bytes));
    }

    Ok(DecodedBwal {
        page_size,
        db_size_after_commit,
        first_frame,
        last_frame,
        wal_salt1,
        wal_salt2,
        pages,
    })
}

// ---------------------------------------------------------------------------
// `.bsnap` 1 MiB AEAD-framed snapshot codec & manifest
// ---------------------------------------------------------------------------

/// AEAD-encrypted snapshot manifest stored at
/// `meta/epochs/<epoch:06>_<holder_id>/snapshots/<snap_gen:012>.manifest.json.enc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub volume_id: VolumeId,
    pub epoch: u64,
    pub holder_id: Uuid,
    pub snap_gen: u64,
    pub db_size_bytes: u64,
    pub frame_count: u32,
    pub bsnap_blake3_hex: String,
    pub created_at_ns: i64,
}

impl SnapshotManifest {
    /// Serialize and AEAD-encrypt this manifest using `meta_enc_key`, binding its exact
    /// remote object path as AAD.
    pub fn encrypt(&self, keys: &VolumeKeys) -> Result<(String, Vec<u8>), ReplicatorError> {
        let path = snapshot_manifest_path(self.epoch, self.holder_id, self.snap_gen);
        let plaintext = serde_json::to_vec(self)?;
        let ciphertext = encrypt_aead(keys.meta_enc_key(), path.as_bytes(), &plaintext)?;
        Ok((path, ciphertext))
    }

    /// Decrypt and authenticate a snapshot manifest from `path` using `meta_enc_key`.
    pub fn decrypt(
        path: &str,
        ciphertext: &[u8],
        keys: &VolumeKeys,
    ) -> Result<Self, ReplicatorError> {
        let canonical = path.trim_start_matches('/');
        let plaintext = decrypt_aead(keys.meta_enc_key(), canonical.as_bytes(), ciphertext)?;
        let manifest: Self = serde_json::from_slice(&plaintext)?;
        Ok(manifest)
    }
}

/// Encoded `.bsnap` stream and its companion [`SnapshotManifest`].
#[derive(Debug, Clone)]
pub struct EncodedSnapshot {
    pub data_path: String,
    pub bsnap_bytes: Vec<u8>,
    pub manifest: SnapshotManifest,
    pub manifest_path: String,
    pub manifest_bytes: Vec<u8>,
}

/// Stream a frozen `meta.db` file into 1 MiB Zstd-3 compressed, AEAD-framed `.bsnap` bytes
/// with full contextual AAD binding and a BLAKE3 stream digest manifest.
#[allow(clippy::too_many_arguments)]
pub fn encode_bsnap_from_file(
    meta_db_path: &Path,
    keys: &VolumeKeys,
    volume_id: VolumeId,
    epoch: u64,
    holder_id: Uuid,
    snap_gen: u64,
    created_at_ns: i64,
) -> Result<EncodedSnapshot, ReplicatorError> {
    let mut file = File::open(meta_db_path)?;
    let db_size_bytes = file.metadata()?.len();

    let mut bsnap_bytes: Vec<u8> = Vec::new();
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; BSNAP_FRAME_RAW_BYTES];
    let mut remaining = db_size_bytes;
    let mut frame_idx: u32 = 0;

    loop {
        let to_read = (remaining as usize).min(BSNAP_FRAME_RAW_BYTES);
        let mut filled = 0usize;
        while filled < to_read {
            let n = file.read(&mut buf[filled..to_read])?;
            if n == 0 {
                return Err(ReplicatorError::InvalidBsnap(format!(
                    "unexpected EOF reading {} after {} bytes (expected {})",
                    meta_db_path.display(),
                    db_size_bytes - remaining + filled as u64,
                    db_size_bytes
                )));
            }
            filled += n;
        }
        remaining -= filled as u64;
        let is_eof: u8 = if remaining == 0 { 1 } else { 0 };

        let compressed = zstd::bulk::compress(&buf[..filled], REPLICATION_ZSTD_LEVEL)
            .map_err(|e| ReplicatorError::InvalidBsnap(format!("zstd compress failed: {e}")))?;
        let aad = build_replication_aad(
            &BSNP_AAD_MAGIC,
            &volume_id,
            epoch,
            &holder_id,
            snap_gen,
            0,
            frame_idx,
            is_eof,
        );
        let frame_aead = encrypt_aead(keys.meta_enc_key(), &aad, &compressed)?;
        let frame_len = u32::try_from(frame_aead.len())
            .map_err(|_| ReplicatorError::InvalidBsnap("encrypted frame exceeds u32".into()))?;
        let len_bytes = frame_len.to_le_bytes();

        hasher.update(&len_bytes);
        hasher.update(&frame_aead);
        bsnap_bytes.extend_from_slice(&len_bytes);
        bsnap_bytes.extend_from_slice(&frame_aead);

        frame_idx = frame_idx
            .checked_add(1)
            .ok_or_else(|| ReplicatorError::InvalidBsnap("snapshot frame_count overflow".into()))?;

        if is_eof == 1 {
            break;
        }
    }

    let bsnap_blake3_hex = hasher.finalize().to_hex().to_string();
    let manifest = SnapshotManifest {
        volume_id,
        epoch,
        holder_id,
        snap_gen,
        db_size_bytes,
        frame_count: frame_idx,
        bsnap_blake3_hex,
        created_at_ns,
    };
    let (manifest_path, manifest_bytes) = manifest.encrypt(keys)?;
    let data_path = snapshot_data_path(epoch, holder_id, snap_gen);

    Ok(EncodedSnapshot {
        data_path,
        bsnap_bytes,
        manifest,
        manifest_path,
        manifest_bytes,
    })
}

/// Verify the BLAKE3 digest, per-frame AEAD AAD (`BSNP\x01`, `frame_idx`, `is_eof`), frame count,
/// and exact byte length of a `.bsnap` stream, returning the reconstructed `meta.db` bytes.
pub fn decode_bsnap(
    bsnap_bytes: &[u8],
    manifest: &SnapshotManifest,
    keys: &VolumeKeys,
) -> Result<Vec<u8>, ReplicatorError> {
    let actual_digest = blake3::hash(bsnap_bytes).to_hex().to_string();
    if actual_digest != manifest.bsnap_blake3_hex {
        return Err(ReplicatorError::InvalidBsnap(format!(
            "BLAKE3 digest mismatch: manifest={}, actual={actual_digest}",
            manifest.bsnap_blake3_hex
        )));
    }
    if manifest.frame_count == 0 {
        return Err(ReplicatorError::InvalidBsnap(
            "manifest frame_count must be >= 1".into(),
        ));
    }

    let expected_cap = usize::try_from(manifest.db_size_bytes)
        .map_err(|_| ReplicatorError::InvalidBsnap("db_size_bytes exceeds usize".into()))?;
    let mut out = Vec::with_capacity(expected_cap.min(64 * 1024 * 1024));
    let mut pos = 0usize;
    let mut frame_idx: u32 = 0;
    let mut saw_eof = false;

    while pos < bsnap_bytes.len() {
        if pos + 4 > bsnap_bytes.len() {
            return Err(ReplicatorError::InvalidBsnap(
                "truncated .bsnap frame length prefix".into(),
            ));
        }
        let frame_len = u32::from_le_bytes([
            bsnap_bytes[pos],
            bsnap_bytes[pos + 1],
            bsnap_bytes[pos + 2],
            bsnap_bytes[pos + 3],
        ]) as usize;
        pos += 4;
        if pos + frame_len > bsnap_bytes.len() {
            return Err(ReplicatorError::InvalidBsnap(format!(
                "truncated .bsnap frame {frame_idx}: need {frame_len} bytes, {} remain",
                bsnap_bytes.len() - pos
            )));
        }
        let frame_aead = &bsnap_bytes[pos..pos + frame_len];
        pos += frame_len;

        let is_eof: u8 = if pos == bsnap_bytes.len() { 1 } else { 0 };
        let aad = build_replication_aad(
            &BSNP_AAD_MAGIC,
            &manifest.volume_id,
            manifest.epoch,
            &manifest.holder_id,
            manifest.snap_gen,
            0,
            frame_idx,
            is_eof,
        );
        let compressed = decrypt_aead(keys.meta_enc_key(), &aad, frame_aead)?;
        let raw = decompress_zstd_bounded(&compressed, BSNAP_FRAME_RAW_BYTES)
            .map_err(ReplicatorError::InvalidBsnap)?;
        out.extend_from_slice(&raw);

        frame_idx = frame_idx
            .checked_add(1)
            .ok_or_else(|| ReplicatorError::InvalidBsnap("frame_idx overflow".into()))?;
        if is_eof == 1 {
            saw_eof = true;
            break;
        }
    }

    if !saw_eof {
        return Err(ReplicatorError::InvalidBsnap(
            "snapshot stream missing terminal is_eof == 1 frame".into(),
        ));
    }
    if frame_idx != manifest.frame_count {
        return Err(ReplicatorError::InvalidBsnap(format!(
            "snapshot frame_count mismatch: manifest={}, decoded={frame_idx}",
            manifest.frame_count
        )));
    }
    if out.len() as u64 != manifest.db_size_bytes {
        return Err(ReplicatorError::InvalidBsnap(format!(
            "snapshot db_size_bytes mismatch: manifest={}, decoded={}",
            manifest.db_size_bytes,
            out.len()
        )));
    }

    Ok(out)
}

fn decompress_zstd_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|e| format!("zstd decoder init failed: {e}"))?;
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("zstd decompress failed: {e}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "decompressed payload exceeds safety bound ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Replicator configuration, summary, handle & runtime engine
// ---------------------------------------------------------------------------

/// Configuration for [`Replicator`] cadence, checkpoint thresholds, and retention.
#[derive(Debug, Clone)]
pub struct ReplicatorConfig {
    pub wal_ship_interval_ns: i64,
    pub wal_ship_growth_bytes: u64,
    pub online_checkpoint_wal_bytes: u64,
    pub online_checkpoint_interval_ns: i64,
    pub offline_checkpoint_wal_bytes: u64,
    pub retain_snapshots: usize,
    pub max_upload_retries: usize,
    pub retry_base_backoff: Duration,
    pub poll_interval: Duration,
}

impl Default for ReplicatorConfig {
    fn default() -> Self {
        Self {
            wal_ship_interval_ns: DEFAULT_WAL_SHIP_INTERVAL_NS,
            wal_ship_growth_bytes: DEFAULT_WAL_SHIP_GROWTH_BYTES,
            online_checkpoint_wal_bytes: DEFAULT_ONLINE_CHECKPOINT_WAL_BYTES,
            online_checkpoint_interval_ns: DEFAULT_ONLINE_CHECKPOINT_INTERVAL_NS,
            offline_checkpoint_wal_bytes: DEFAULT_OFFLINE_CHECKPOINT_WAL_BYTES,
            retain_snapshots: DEFAULT_RETAIN_SNAPSHOTS,
            max_upload_retries: DEFAULT_REPLICATOR_MAX_RETRIES,
            retry_base_backoff: DEFAULT_REPLICATOR_RETRY_BACKOFF,
            poll_interval: DEFAULT_REPLICATOR_POLL_INTERVAL,
        }
    }
}

/// Summary returned by [`Replicator`] passes (`tick`, `flush`, `on_pack_commit`, `force_snapshot`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReplicatorRunSummary {
    pub snapshot_uploaded: Option<u64>,
    pub snapshots_pruned: usize,
    pub bwal_uploaded: Option<u64>,
    pub bwal_frames_shipped: u32,
    pub bwal_pages_deduplicated: usize,
    pub offline_checkpoint_performed: bool,
    pub wal_divergence_detected: bool,
}

/// Handle to a running background [`Replicator`] Tokio task.
pub struct ReplicatorHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl ReplicatorHandle {
    /// Signal the background replicator task to stop and await its clean exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Cumulative runtime WAL I/O and idle-skip counters for [`Replicator`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReplicatorStats {
    /// Number of incremental-path `fdatasync(meta.db-wal)` calls executed.
    pub wal_fsyncs: u64,
    /// Number of full-WAL reads and `parse_sqlite_wal()` passes executed.
    pub wal_full_parses: u64,
    /// Total WAL bytes read (full WAL reads plus 32-byte idle header checks).
    pub wal_bytes_read: u64,
    /// Number of cheap 32-byte WAL-header salt checks executed on the 5 s idle cadence.
    pub wal_idle_header_checks: u64,
    /// Number of periodic ticks that skipped full WAL fsync/read/parse while idle.
    pub wal_idle_skips: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdleWalBaseline {
    /// `MetaStore::commit_batches()` captured BEFORE the last full WAL parse (or checkpoint).
    commit_batches: u64,
    /// Exact synced WAL byte length observed by that parse (or `0` after quiesced checkpoint).
    wal_size: u64,
    active_snap_gen: u64,
    last_shipped_frame: u32,
    last_shipped_wal_salt1: u32,
    last_shipped_wal_salt2: u32,
    /// `(checkpoint_seq, salt1, salt2)` from the last parsed WAL header, or `None` for 0-byte WAL.
    wal_header_identity: Option<(u32, u32, u32)>,
}

impl IdleWalBaseline {
    fn matches(&self, current_commits: u64, wal_size: u64, state: &LocalReplicationState) -> bool {
        self.commit_batches == current_commits
            && self.wal_size == wal_size
            && self.active_snap_gen == state.active_snap_gen
            && self.last_shipped_frame == state.last_shipped_frame
            && self.last_shipped_wal_salt1 == state.last_shipped_wal_salt1
            && self.last_shipped_wal_salt2 == state.last_shipped_wal_salt2
    }
}

/// Cheap 32-byte WAL-header check used on the 5 s idle periodic cadence so in-place
/// WAL resets, salt changes, or corruption still fail closed into full divergence recovery
/// without fsyncing or reading the entire WAL file.
///
/// Returns `(header_matches, bytes_read)`.
fn verify_idle_wal_header(
    wal_path: &Path,
    state: &LocalReplicationState,
    baseline: &IdleWalBaseline,
) -> (bool, u64) {
    let mut file = match File::open(wal_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let empty_expected = state.last_shipped_frame == 0
                && baseline.wal_size == 0
                && baseline.wal_header_identity.is_none();
            return (empty_expected, 0);
        }
        Err(_) => return (false, 0),
    };

    let mut buf = [0u8; WAL_HEADER_SIZE];
    let mut filled = 0usize;
    while filled < WAL_HEADER_SIZE {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return (false, filled as u64),
        }
    }

    let bytes_read = filled as u64;
    if filled == 0 {
        let empty_expected = state.last_shipped_frame == 0
            && baseline.wal_size == 0
            && baseline.wal_header_identity.is_none();
        return (empty_expected, 0);
    }
    if filled < WAL_HEADER_SIZE {
        return (false, bytes_read);
    }

    let Ok(header) = parse_wal_header(&buf) else {
        return (false, bytes_read);
    };

    if state.last_shipped_frame > 0
        && (header.salt1 != state.last_shipped_wal_salt1
            || header.salt2 != state.last_shipped_wal_salt2)
    {
        return (false, bytes_read);
    }

    if baseline.wal_header_identity != Some((header.checkpoint_seq, header.salt1, header.salt2)) {
        return (false, bytes_read);
    }

    (true, bytes_read)
}

#[derive(Debug, Default, Clone, Copy)]
struct ReplicatorRuntimeState {
    last_ship_ns: Option<i64>,
    last_snapshot_ns: Option<i64>,
    last_shipped_wal_size: u64,
    idle_baseline: Option<IdleWalBaseline>,
    last_idle_header_check_ns: Option<i64>,
    stats: ReplicatorStats,
}

/// Encrypted SQLite WAL shipper and crash-safe `.bsnap` snapshot replicator.
pub struct Replicator {
    vfs: Arc<LocalVfs>,
    remote: Arc<dyn RemoteStore>,
    lease_manager: Arc<LeaseManager>,
    config: ReplicatorConfig,
    /// Serializes all replication/checkpoint/snapshot passes so `meta.db` is never
    /// checkpointed while a `.bsnap` stream is being read.
    run_lock: AsyncMutex<()>,
    runtime: Mutex<ReplicatorRuntimeState>,
    pack_commit_notify: Arc<Notify>,
}

impl std::fmt::Debug for Replicator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replicator")
            .field("config", &self.config)
            .field("epoch", &self.lease_manager.local_epoch())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BwalStageMeta {
    snap_gen: u64,
    bwal_seq: u64,
    first_frame: u32,
    last_frame: u32,
    wal_salt1: u32,
    wal_salt2: u32,
    frames_shipped: u32,
    dedup_pages: usize,
}

fn wal_stage_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("wal_stage")
}

fn bwal_stage_paths(data_dir: &Path, snap_gen: u64, bwal_seq: u64) -> (PathBuf, PathBuf) {
    let dir = wal_stage_dir(data_dir);
    (
        dir.join(format!("{snap_gen:012}_{bwal_seq:010}.bwal")),
        dir.join(format!("{snap_gen:012}_{bwal_seq:010}.meta.json")),
    )
}

#[allow(clippy::too_many_arguments)]
fn load_staged_bwal(
    data_dir: &Path,
    snap_gen: u64,
    bwal_seq: u64,
    salt1: u32,
    salt2: u32,
    last_shipped_frame: u32,
    mx_committed_frame: u32,
) -> Option<(Vec<u8>, BwalStageMeta)> {
    let (data_path, meta_path) = bwal_stage_paths(data_dir, snap_gen, bwal_seq);
    let meta_bytes = fs::read(&meta_path).ok()?;
    let meta: BwalStageMeta = serde_json::from_slice(&meta_bytes).ok()?;
    if meta.snap_gen != snap_gen
        || meta.bwal_seq != bwal_seq
        || meta.wal_salt1 != salt1
        || meta.wal_salt2 != salt2
        || meta.first_frame != last_shipped_frame.saturating_add(1)
        || meta.last_frame <= last_shipped_frame
        || meta.last_frame > mx_committed_frame
    {
        return None;
    }
    let encrypted = fs::read(&data_path).ok()?;
    Some((encrypted, meta))
}

fn save_staged_bwal(
    data_dir: &Path,
    encrypted: &[u8],
    meta: &BwalStageMeta,
) -> Result<(), ReplicatorError> {
    let dir = wal_stage_dir(data_dir);
    fs::create_dir_all(&dir)?;
    let (data_path, meta_path) = bwal_stage_paths(data_dir, meta.snap_gen, meta.bwal_seq);
    write_stage_file_atomic(&data_path, encrypted)?;
    let meta_bytes = serde_json::to_vec(meta)?;
    write_stage_file_atomic(&meta_path, &meta_bytes)?;
    Ok(())
}

fn write_stage_file_atomic(dst: &Path, bytes: &[u8]) -> Result<(), ReplicatorError> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst.file_name().and_then(|s| s.to_str()).unwrap_or("stage");
    let tmp = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    let write_res: Result<(), io::Error> = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_data()?;
        drop(f);
        fs::rename(&tmp, dst)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res?;
    Ok(())
}

fn remove_staged_bwal(data_dir: &Path, snap_gen: u64, bwal_seq: u64) {
    let (data_path, meta_path) = bwal_stage_paths(data_dir, snap_gen, bwal_seq);
    let _ = fs::remove_file(data_path);
    let _ = fs::remove_file(meta_path);
}

fn sweep_wal_stage_dir(data_dir: &Path) {
    let dir = wal_stage_dir(data_dir);
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    }
}

impl Replicator {
    pub fn new(
        vfs: Arc<LocalVfs>,
        remote: Arc<dyn RemoteStore>,
        lease_manager: Arc<LeaseManager>,
        config: ReplicatorConfig,
    ) -> Self {
        lease_manager.attach_local_cache(vfs.local_cache());
        let init_now_ns = vfs.clock().now_ns();
        Self {
            vfs,
            remote,
            lease_manager,
            config,
            run_lock: AsyncMutex::new(()),
            runtime: Mutex::new(ReplicatorRuntimeState {
                last_ship_ns: None,
                last_snapshot_ns: Some(init_now_ns),
                last_shipped_wal_size: 0,
                idle_baseline: None,
                last_idle_header_check_ns: None,
                stats: ReplicatorStats::default(),
            }),
            pack_commit_notify: Arc::new(Notify::new()),
        }
    }

    /// Return the notifier handle that wakes the background replicator immediately after a Pack commit.
    pub fn pack_commit_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.pack_commit_notify)
    }

    pub fn config(&self) -> &ReplicatorConfig {
        &self.config
    }

    /// Snapshot cumulative WAL fsync, parse, byte-read, and idle-skip counters.
    pub fn stats(&self) -> ReplicatorStats {
        self.runtime.lock().stats
    }

    /// Execute one periodic replication evaluation using the Volume's `Clock`:
    /// - If `needs_full_snapshot` or `active_snap_gen == 0` or online checkpoint threshold
    ///   (`32 MiB` WAL / `6h` elapsed) is hit -> checkpoint & upload full `.bsnap` + manifest.
    /// - If offline (transport/availability error) and WAL `>= 64 MiB` -> perform crash-safe
    ///   local `wal_checkpoint(TRUNCATE)` leaving `needs_full_snapshot = 1`.
    /// - Otherwise, if `5s` elapsed or WAL grew by `>= 2 MiB` -> `fdatasync(meta.db-wal)`,
    ///   parse/verify WAL, and ship deduplicated `.bwal` batch.
    pub async fn tick(&self) -> Result<ReplicatorRunSummary, ReplicatorError> {
        let _guard = self.run_lock.lock().await;
        self.run_pass(false, false, true).await
    }

    /// Trigger immediate metadata replication after a `Pack` commit (`DESIGN.md` §8).
    pub async fn on_pack_commit(&self) -> Result<ReplicatorRunSummary, ReplicatorError> {
        let _guard = self.run_lock.lock().await;
        self.run_pass(true, false, false).await
    }

    /// Explicit flush/unmount replication: uncached Lease verification + ships any pending
    /// `.bwal` (or full snapshot if `needs_full_snapshot == 1` or `active_snap_gen == 0`).
    /// Always returns `Err` on remote failure (never silently succeeds via offline checkpoint).
    pub async fn flush(&self) -> Result<ReplicatorRunSummary, ReplicatorError> {
        let _guard = self.run_lock.lock().await;
        self.run_pass(true, true, false).await
    }

    /// Force an immediate online quiesced checkpoint + full `.bsnap` snapshot upload.
    pub async fn force_snapshot(&self) -> Result<ReplicatorRunSummary, ReplicatorError> {
        let _guard = self.run_lock.lock().await;
        self.ensure_not_fenced().await?;
        let mut summary = ReplicatorRunSummary::default();
        let mut checkpointed = false;
        let mut completed = false;
        self.run_online_checkpoint_and_snapshot(&mut summary, &mut checkpointed, &mut completed)
            .await?;
        Ok(summary)
    }

    /// Spawn a background Tokio task periodically invoking [`Self::tick`] until shutdown,
    /// halting permanently if fenced and applying exponential backoff (`500ms..30s`) on errors.
    pub fn spawn_background(self: Arc<Self>) -> ReplicatorHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let poll_interval = self.config.poll_interval;
        let join_handle = tokio::spawn(async move {
            let mut next_delay = poll_interval;
            let mut consecutive_errors: u32 = 0;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = self.pack_commit_notify.notified() => {
                        match self.on_pack_commit().await {
                            Ok(_) => {
                                consecutive_errors = 0;
                                next_delay = poll_interval;
                            }
                            Err(ReplicatorError::LeaseFenced) => {
                                break;
                            }
                            Err(_) => {
                                self.lease_manager.invalidate_verify_cache();
                                let shift = consecutive_errors.min(10);
                                let backoff = BG_ERROR_BACKOFF_MIN
                                    .saturating_mul(1u32 << shift)
                                    .min(BG_ERROR_BACKOFF_MAX);
                                consecutive_errors = consecutive_errors.saturating_add(1);
                                next_delay = backoff;
                            }
                        }
                    }
                    _ = tokio::time::sleep(next_delay) => {
                        match self.tick().await {
                            Ok(_) => {
                                consecutive_errors = 0;
                                next_delay = poll_interval;
                            }
                            Err(ReplicatorError::LeaseFenced) => {
                                break;
                            }
                            Err(_) => {
                                self.lease_manager.invalidate_verify_cache();
                                let shift = consecutive_errors.min(10);
                                let backoff = BG_ERROR_BACKOFF_MIN
                                    .saturating_mul(1u32 << shift)
                                    .min(BG_ERROR_BACKOFF_MAX);
                                consecutive_errors = consecutive_errors.saturating_add(1);
                                next_delay = backoff;
                            }
                        }
                    }
                }
            }
        });
        ReplicatorHandle {
            shutdown_tx,
            join_handle,
        }
    }

    async fn run_pass(
        &self,
        force_ship: bool,
        uncached_lease: bool,
        allow_offline_checkpoint: bool,
    ) -> Result<ReplicatorRunSummary, ReplicatorError> {
        self.ensure_not_fenced().await?;
        let mut summary = ReplicatorRunSummary::default();
        let now_ns = self.vfs.clock().now_ns();
        let state = self.read_replication_state().await?;
        let wal_size = self.current_wal_size().await?;

        let (
            last_ship_ns,
            last_snapshot_ns,
            last_shipped_wal_size,
            idle_baseline,
            last_idle_header_check_ns,
        ) = {
            let rt = self.runtime.lock();
            (
                rt.last_ship_ns,
                rt.last_snapshot_ns,
                rt.last_shipped_wal_size,
                rt.idle_baseline,
                rt.last_idle_header_check_ns,
            )
        };

        let snapshot_interval_due = state.active_snap_gen > 0
            && last_snapshot_ns.is_some_and(|ts| {
                now_ns.saturating_sub(ts) >= self.config.online_checkpoint_interval_ns
            });
        let online_wal_threshold_hit = wal_size >= self.config.online_checkpoint_wal_bytes;
        let offline_wal_threshold_hit = wal_size >= self.config.offline_checkpoint_wal_bytes;

        let needs_snapshot = state.needs_full_snapshot
            || state.active_snap_gen == 0
            || online_wal_threshold_hit
            || snapshot_interval_due;

        if needs_snapshot {
            let mut checkpointed = false;
            let mut completed = false;
            match self
                .run_online_checkpoint_and_snapshot(&mut summary, &mut checkpointed, &mut completed)
                .await
            {
                Ok(()) => return Ok(summary),
                Err(ReplicatorError::Remote(err))
                    if allow_offline_checkpoint
                        && !completed
                        && err.is_transport_or_availability()
                        && offline_wal_threshold_hit =>
                {
                    if checkpointed {
                        // Online pass already persisted `needs_full_snapshot = 1` and truncated
                        // `meta.db-wal` before the remote upload failed; do not checkpoint twice.
                        let mut rt = self.runtime.lock();
                        rt.last_shipped_wal_size = 0;
                        rt.idle_baseline = None;
                        rt.last_idle_header_check_ns = None;
                        summary.offline_checkpoint_performed = true;
                        return Ok(summary);
                    }
                    // Offline `>= 64 MiB` local checkpoint fallback (DESIGN.md §8):
                    // persist `needs_full_snapshot = 1` BEFORE touching `meta.db-wal`,
                    // run quiesced `wal_checkpoint(TRUNCATE)`, and leave `needs_full_snapshot = 1`
                    // so reconnect verifies Lease and ships a fresh full snapshot.
                    self.run_offline_local_checkpoint(&mut summary).await?;
                    return Ok(summary);
                }
                Err(err) => return Err(err),
            }
        }

        // Incremental `.bwal` cadence: `5s`, `2 MiB` WAL growth, Pack commit, flush, or unmount.
        let interval_due = last_ship_ns
            .map(|ts| now_ns.saturating_sub(ts) >= self.config.wal_ship_interval_ns)
            .unwrap_or(true);
        let growth_due =
            wal_size.saturating_sub(last_shipped_wal_size) >= self.config.wal_ship_growth_bytes;

        if !force_ship && !interval_due && !growth_due {
            return Ok(summary);
        }

        // Idle fast-path (ordinary periodic `tick()` only): when `commit_batches()`, WAL byte
        // length, and `local.db` replication cursor are all unchanged since the last completed
        // full parse/ship (or snapshot), skip `fdatasync(meta.db-wal)` and full-WAL read/parse.
        // Retain a cheap 32-byte WAL-header salt/checksum check on the `wal_ship_interval_ns`
        // (5 s) cadence so in-place WAL resets/salt changes still fail closed into full
        // divergence recovery, and never update `last_ship_ns` when skipping so the very next
        // pass after a new commit ships immediately.
        if !force_ship && let Some(baseline) = idle_baseline {
            let current_commits = self.vfs.meta_store().commit_batches();
            if baseline.matches(current_commits, wal_size, &state) {
                let header_check_due = last_idle_header_check_ns
                    .map(|ts| now_ns.saturating_sub(ts) >= self.config.wal_ship_interval_ns)
                    .unwrap_or(true);
                if !header_check_due {
                    self.runtime.lock().stats.wal_idle_skips += 1;
                    return Ok(summary);
                }

                let wal_path = self.vfs.meta_store().wal_path();
                let (header_ok, bytes_read) = spawn_blocking_rep(move || {
                    Ok(verify_idle_wal_header(&wal_path, &state, &baseline))
                })
                .await?;

                let mut rt = self.runtime.lock();
                rt.stats.wal_idle_header_checks += 1;
                rt.stats.wal_bytes_read = rt.stats.wal_bytes_read.saturating_add(bytes_read);
                if header_ok {
                    rt.stats.wal_idle_skips += 1;
                    rt.last_idle_header_check_ns = Some(now_ns);
                    return Ok(summary);
                }
                // Header mismatch/corruption/missing file: fall through to full path so existing
                // divergence handling runs unchanged.
            }
        }

        // Capture `commit_batches()` BEFORE `fsync_wal()` and full WAL read/parse so any commit
        // arriving during fsync, read, parse, or upload invalidates the idle baseline and forces
        // a full pass next time.
        let pre_parse_commits = self.vfs.meta_store().commit_batches();

        // Mandatory pre-upload durability: `fdatasync(meta.db-wal)` on the writer thread returns
        // the exact `synced_len`, and we read strictly `0..synced_len` so unsynced tail frames
        // written concurrently after `sync_data()` can NEVER be shipped or recorded in `local.db`.
        let vfs = self.vfs.clone();
        let (synced_len, bytes_read, did_full_parse, parse_res) = spawn_blocking_rep(move || {
            let synced_len = vfs.meta_store().fsync_wal()?;
            if synced_len == 0 {
                return Ok((0u64, 0u64, false, Ok(None)));
            }
            let wal_path = vfs.meta_store().wal_path();
            let wal_bytes = match File::open(&wal_path) {
                Ok(file) => {
                    let mut buf = Vec::with_capacity(synced_len.min(64 * 1024 * 1024) as usize);
                    file.take(synced_len).read_to_end(&mut buf)?;
                    buf
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(ReplicatorError::Io(e)),
            };
            let read_len = wal_bytes.len() as u64;
            Ok((read_len, read_len, true, parse_sqlite_wal(&wal_bytes)))
        })
        .await?;

        {
            let mut rt = self.runtime.lock();
            rt.stats.wal_fsyncs += 1;
            if did_full_parse {
                rt.stats.wal_full_parses += 1;
            }
            rt.stats.wal_bytes_read = rt.stats.wal_bytes_read.saturating_add(bytes_read);
        }

        let parsed_opt = match parse_res {
            Ok(p) => p,
            Err(_) if state.last_shipped_frame > 0 => {
                // Corrupt or unexpectedly reset WAL header after shipping frames -> force full snapshot.
                summary.wal_divergence_detected = true;
                self.persist_needs_full_snapshot(true).await?;
                let mut checkpointed = false;
                let mut completed = false;
                self.run_online_checkpoint_and_snapshot(
                    &mut summary,
                    &mut checkpointed,
                    &mut completed,
                )
                .await?;
                return Ok(summary);
            }
            Err(e) => return Err(e),
        };

        let Some(parsed) = parsed_opt else {
            if state.last_shipped_frame > 0 {
                // WAL vanished or truncated unexpectedly while we had shipped frames -> force full snapshot.
                summary.wal_divergence_detected = true;
                self.persist_needs_full_snapshot(true).await?;
                let mut checkpointed = false;
                let mut completed = false;
                self.run_online_checkpoint_and_snapshot(
                    &mut summary,
                    &mut checkpointed,
                    &mut completed,
                )
                .await?;
                return Ok(summary);
            }
            let mut rt = self.runtime.lock();
            rt.last_ship_ns = Some(now_ns);
            rt.last_shipped_wal_size = 0;
            rt.idle_baseline = Some(IdleWalBaseline {
                commit_batches: pre_parse_commits,
                wal_size: 0,
                active_snap_gen: state.active_snap_gen,
                last_shipped_frame: state.last_shipped_frame,
                last_shipped_wal_salt1: state.last_shipped_wal_salt1,
                last_shipped_wal_salt2: state.last_shipped_wal_salt2,
                wal_header_identity: None,
            });
            rt.last_idle_header_check_ns = Some(now_ns);
            return Ok(summary);
        };

        // Detect unexpected `(wal_salt1, wal_salt2)` mismatch or `mxFrame < last_shipped_frame`.
        if state.last_shipped_frame > 0
            && (parsed.header.salt1 != state.last_shipped_wal_salt1
                || parsed.header.salt2 != state.last_shipped_wal_salt2
                || parsed.mx_committed_frame < state.last_shipped_frame)
        {
            summary.wal_divergence_detected = true;
            self.persist_needs_full_snapshot(true).await?;
            let mut checkpointed = false;
            let mut completed = false;
            self.run_online_checkpoint_and_snapshot(
                &mut summary,
                &mut checkpointed,
                &mut completed,
            )
            .await?;
            return Ok(summary);
        }

        let header_identity = Some((
            parsed.header.checkpoint_seq,
            parsed.header.salt1,
            parsed.header.salt2,
        ));

        if parsed.mx_committed_frame <= state.last_shipped_frame {
            let mut rt = self.runtime.lock();
            rt.last_ship_ns = Some(now_ns);
            rt.last_shipped_wal_size = synced_len;
            rt.idle_baseline = Some(IdleWalBaseline {
                commit_batches: pre_parse_commits,
                wal_size: synced_len,
                active_snap_gen: state.active_snap_gen,
                last_shipped_frame: state.last_shipped_frame,
                last_shipped_wal_salt1: state.last_shipped_wal_salt1,
                last_shipped_wal_salt2: state.last_shipped_wal_salt2,
                wal_header_identity: header_identity,
            });
            rt.last_idle_header_check_ns = Some(now_ns);
            return Ok(summary);
        }

        // Verify Lease BEFORE shipping `.bwal`.
        self.verify_lease(uncached_lease).await?;

        let epoch = self.lease_manager.local_epoch();
        let holder_id = self.lease_manager.local_holder_id();
        let volume_id = self.vfs.meta_store().volume_id();
        let snap_gen = state.active_snap_gen;
        let parsed = Arc::new(parsed);
        let mut cur_bwal_seq = state.last_shipped_bwal_seq;
        let mut cur_last_shipped_frame = state.last_shipped_frame;

        // Loop until all committed frames up to `parsed.mx_committed_frame` are shipped:
        // if a previously staged `.bwal` only covered `1..=K` while newer frames `K+1..=M`
        // have since committed, we upload the exact staged `seq` first, then immediately
        // encode and upload `seq + 1` covering `K+1..=M`.
        while cur_last_shipped_frame < parsed.mx_committed_frame {
            let bwal_seq = cur_bwal_seq.saturating_add(1);
            let vfs = self.vfs.clone();
            let parsed_for_encode = Arc::clone(&parsed);
            let base_shipped_frame = cur_last_shipped_frame;

            let (encrypted_bwal, stage_meta) = spawn_blocking_rep(move || {
                let data_dir = vfs.local_cache().data_dir();
                if let Some(reused) = load_staged_bwal(
                    data_dir,
                    snap_gen,
                    bwal_seq,
                    parsed_for_encode.header.salt1,
                    parsed_for_encode.header.salt2,
                    base_shipped_frame,
                    parsed_for_encode.mx_committed_frame,
                ) {
                    return Ok(reused);
                }

                let start_idx = base_shipped_frame as usize;
                let new_frames = &parsed_for_encode.committed_frames[start_idx..];
                let (encrypted, dedup_pages) = encode_bwal(
                    vfs.keys(),
                    &volume_id,
                    epoch,
                    &holder_id,
                    snap_gen,
                    bwal_seq,
                    &parsed_for_encode.header,
                    new_frames,
                    parsed_for_encode.last_commit_db_size,
                )?;
                let meta = BwalStageMeta {
                    snap_gen,
                    bwal_seq,
                    first_frame: base_shipped_frame.saturating_add(1),
                    last_frame: parsed_for_encode.mx_committed_frame,
                    wal_salt1: parsed_for_encode.header.salt1,
                    wal_salt2: parsed_for_encode.header.salt2,
                    frames_shipped: new_frames.len() as u32,
                    dedup_pages,
                };
                save_staged_bwal(data_dir, &encrypted, &meta)?;
                Ok((encrypted, meta))
            })
            .await?;

            let remote_path = bwal_remote_path(epoch, holder_id, snap_gen, bwal_seq);
            self.upload_with_retries(&remote_path, encrypted_bwal)
                .await?;

            // Durably advance `local.db` (`PRAGMA synchronous = FULL`) AFTER remote PUT succeeds,
            // then unlink the staged `.bwal` buffer.
            let vfs = self.vfs.clone();
            let mx_frame = stage_meta.last_frame;
            let salt1 = stage_meta.wal_salt1;
            let salt2 = stage_meta.wal_salt2;
            spawn_blocking_rep(move || {
                vfs.local_cache()
                    .advance_bwal_progress(bwal_seq, mx_frame, salt1, salt2)?;
                remove_staged_bwal(vfs.local_cache().data_dir(), snap_gen, bwal_seq);
                Ok(())
            })
            .await?;

            cur_bwal_seq = bwal_seq;
            cur_last_shipped_frame = stage_meta.last_frame;
            summary.bwal_uploaded = Some(bwal_seq);
            summary.bwal_frames_shipped = summary
                .bwal_frames_shipped
                .saturating_add(stage_meta.frames_shipped);
            summary.bwal_pages_deduplicated = summary
                .bwal_pages_deduplicated
                .saturating_add(stage_meta.dedup_pages);
        }

        {
            let mut rt = self.runtime.lock();
            rt.last_ship_ns = Some(now_ns);
            rt.last_shipped_wal_size = synced_len;
            rt.idle_baseline = Some(IdleWalBaseline {
                commit_batches: pre_parse_commits,
                wal_size: synced_len,
                active_snap_gen: snap_gen,
                last_shipped_frame: cur_last_shipped_frame,
                last_shipped_wal_salt1: parsed.header.salt1,
                last_shipped_wal_salt2: parsed.header.salt2,
                wal_header_identity: header_identity,
            });
            rt.last_idle_header_check_ns = Some(now_ns);
        }

        Ok(summary)
    }

    /// Strict crash-safe online checkpoint + 1 MiB AEAD-framed `.bsnap` upload sequence (DESIGN.md §8):
    /// 1. Uncached Lease verification.
    /// 2. Allocate strictly monotonic `next_snap_gen = max(active_snap_gen, max_remote_snap_gen) + 1`.
    /// 3. Persist `needs_full_snapshot = 1` in `local.db` (`synchronous = FULL`) BEFORE touching WAL.
    /// 4. Quiesced `PRAGMA wal_checkpoint(TRUNCATE)` asserting `busy == 0 && log == checkpointed`.
    /// 5. Reset WAL shipping cursor in `local.db` (keeping `needs_full_snapshot = 1`).
    /// 6. Stream frozen `meta.db` in 1 MiB AEAD frames -> upload `.db.zst.enc`.
    /// 7. Upload AEAD-encrypted `.manifest.json.enc` ONLY AFTER `.db.zst.enc` lands.
    /// 8. Clear `needs_full_snapshot = 0` & advance `active_snap_gen` ONLY AFTER manifest lands.
    /// 9. Prune older snapshot generations beyond `retain_snapshots` (`2`) via `delete_batch_checked`.
    async fn run_online_checkpoint_and_snapshot(
        &self,
        summary: &mut ReplicatorRunSummary,
        checkpointed: &mut bool,
        completed: &mut bool,
    ) -> Result<(), ReplicatorError> {
        self.verify_lease(true).await?;

        let epoch = self.lease_manager.local_epoch();
        let holder_id = self.lease_manager.local_holder_id();
        let state = self.read_replication_state().await?;

        // Strictly monotonic `snap_gen`: inspect remote `snapshots/` under this epoch so a
        // crash between `.manifest.json.enc` PUT and `complete_snapshot` can NEVER overwrite a
        // live complete snapshot generation's `.db.zst.enc` in place.
        let max_remote_gen = self.max_remote_snap_gen(epoch, holder_id).await?;
        let next_snap_gen = state.active_snap_gen.max(max_remote_gen).saturating_add(1);

        // Step 1: Persist `needs_full_snapshot = 1` BEFORE touching `meta.db-wal`.
        self.persist_needs_full_snapshot(true).await?;

        // Step 2: Quiesced `PRAGMA wal_checkpoint(TRUNCATE)` asserting `busy == 0 && log == checkpointed`.
        // Step 3: Reset WAL cursor in `local.db` while keeping `needs_full_snapshot = 1`.
        // Capture `commit_batches()` before checkpointing so any commit landing during the
        // snapshot stream/upload forces a full WAL parse on the next eligible pass.
        let pre_checkpoint_commits = self.vfs.meta_store().commit_batches();
        let vfs = self.vfs.clone();
        let checkpoint_ts_ns = spawn_blocking_rep(move || {
            let cp = vfs.meta_store().checkpoint_truncate_quiesced()?;
            vfs.local_cache()
                .reset_wal_progress_keep_needs_snapshot(cp.checkpoint_ts_ns)?;
            sweep_wal_stage_dir(vfs.local_cache().data_dir());
            Ok(cp.checkpoint_ts_ns)
        })
        .await?;
        *checkpointed = true;
        {
            let mut rt = self.runtime.lock();
            rt.idle_baseline = None;
            rt.last_idle_header_check_ns = None;
        }

        // Step 4: Stream frozen `meta.db` into 1 MiB AEAD frames (`wal_autocheckpoint = 0` + `run_lock`
        // keeps `meta.db` untouched while concurrent writes go into a fresh `meta.db-wal`).
        // Stamp `SnapshotManifest.created_at_ns` with the exact monotonic writer-thread
        // `checkpoint_ts_ns` so every snapshot is strictly totally ordered against Pack GC cutovers.
        let volume_id = self.vfs.meta_store().volume_id();
        let vfs = self.vfs.clone();

        let encoded = spawn_blocking_rep(move || {
            encode_bsnap_from_file(
                vfs.meta_store().meta_db_path(),
                vfs.keys(),
                volume_id,
                epoch,
                holder_id,
                next_snap_gen,
                checkpoint_ts_ns,
            )
        })
        .await?;

        // Step 5: Upload `.db.zst.enc` first, reusing exact encrypted buffer on retries.
        self.upload_with_retries(&encoded.data_path, encoded.bsnap_bytes)
            .await?;

        // Step 6: Upload `.manifest.json.enc` ONLY AFTER `.db.zst.enc` is durable remotely.
        self.upload_with_retries(&encoded.manifest_path, encoded.manifest_bytes)
            .await?;

        // Step 7: Clear `needs_full_snapshot = 0` and advance `active_snap_gen` ONLY AFTER manifest lands.
        let vfs = self.vfs.clone();
        spawn_blocking_rep(move || {
            vfs.local_cache().complete_snapshot(next_snap_gen)?;
            sweep_wal_stage_dir(vfs.local_cache().data_dir());
            Ok(())
        })
        .await?;
        *completed = true;

        let now_ns = self.vfs.clock().now_ns();
        {
            let mut rt = self.runtime.lock();
            rt.last_snapshot_ns = Some(now_ns);
            rt.last_ship_ns = Some(now_ns);
            rt.last_shipped_wal_size = 0;
            rt.idle_baseline = Some(IdleWalBaseline {
                commit_batches: pre_checkpoint_commits,
                wal_size: 0,
                active_snap_gen: next_snap_gen,
                last_shipped_frame: 0,
                last_shipped_wal_salt1: 0,
                last_shipped_wal_salt2: 0,
                wal_header_identity: None,
            });
            rt.last_idle_header_check_ns = Some(now_ns);
        }

        summary.snapshot_uploaded = Some(next_snap_gen);

        // Step 8: Retain the latest `retain_snapshots` (`2`) complete generations; prune older ones
        // and their obsolete `.bwal`s via `LeaseManager::delete_batch_checked` (uncached Lease verify).
        // Non-fenced transient prune failures are non-fatal because the new snapshot is already durable.
        match self.prune_old_snapshots(epoch, holder_id).await {
            Ok(pruned) => {
                summary.snapshots_pruned = pruned;
            }
            Err(ReplicatorError::LeaseFenced) => return Err(ReplicatorError::LeaseFenced),
            Err(_) => {}
        }

        Ok(())
    }

    async fn max_remote_snap_gen(
        &self,
        epoch: u64,
        holder_id: Uuid,
    ) -> Result<u64, ReplicatorError> {
        let snap_prefix = snapshots_prefix(epoch, holder_id);
        let paths =
            match with_remote_lane(RemoteLane::Foreground, self.remote.list(&snap_prefix)).await {
                Ok(p) => p,
                Err(RemoteError::NotFound(_)) => return Ok(0),
                Err(e) => return Err(ReplicatorError::Remote(e)),
            };
        let mut max_gen = 0u64;
        for path in &paths {
            if let Some(g) = parse_snapshot_manifest_gen(epoch, holder_id, path)
                .or_else(|| parse_snapshot_data_gen(epoch, holder_id, path))
            {
                max_gen = max_gen.max(g);
            }
        }
        Ok(max_gen)
    }

    async fn run_offline_local_checkpoint(
        &self,
        summary: &mut ReplicatorRunSummary,
    ) -> Result<(), ReplicatorError> {
        // Persist `needs_full_snapshot = 1` BEFORE touching `meta.db-wal`.
        self.persist_needs_full_snapshot(true).await?;
        let vfs = self.vfs.clone();
        spawn_blocking_rep(move || {
            let cp = vfs.meta_store().checkpoint_truncate_quiesced()?;
            vfs.local_cache()
                .reset_wal_progress_keep_needs_snapshot(cp.checkpoint_ts_ns)?;
            sweep_wal_stage_dir(vfs.local_cache().data_dir());
            Ok(())
        })
        .await?;
        {
            let mut rt = self.runtime.lock();
            rt.last_shipped_wal_size = 0;
            rt.idle_baseline = None;
            rt.last_idle_header_check_ns = None;
        }
        summary.offline_checkpoint_performed = true;
        Ok(())
    }

    async fn prune_old_snapshots(
        &self,
        epoch: u64,
        holder_id: Uuid,
    ) -> Result<usize, ReplicatorError> {
        let retain = self.config.retain_snapshots.max(1);
        let snap_prefix = snapshots_prefix(epoch, holder_id);
        let paths =
            match with_remote_lane(RemoteLane::Background, self.remote.list(&snap_prefix)).await {
                Ok(p) => p,
                Err(RemoteError::NotFound(_)) => return Ok(0),
                Err(e) => return Err(ReplicatorError::Remote(e)),
            };

        let mut manifest_gens: BTreeSet<u64> = BTreeSet::new();
        let mut all_data_gens: BTreeSet<u64> = BTreeSet::new();
        for path in &paths {
            if let Some(snap_gen) = parse_snapshot_manifest_gen(epoch, holder_id, path) {
                manifest_gens.insert(snap_gen);
            } else if let Some(snap_gen) = parse_snapshot_data_gen(epoch, holder_id, path) {
                all_data_gens.insert(snap_gen);
            }
        }

        // Only count generations that have BOTH `.manifest.json.enc` AND `.db.zst.enc` as complete.
        let complete_gens: BTreeSet<u64> = manifest_gens
            .intersection(&all_data_gens)
            .copied()
            .collect();

        if complete_gens.len() < retain {
            return Ok(0);
        }

        let mut delete_paths: Vec<String> = Vec::new();
        let mut pruned_complete_count = 0usize;

        if complete_gens.len() > retain {
            let complete_vec: Vec<u64> = complete_gens.iter().copied().collect();
            let cutoff_idx = complete_vec.len() - retain;
            let oldest_retained = complete_vec[cutoff_idx];
            let old_complete: Vec<u64> = complete_vec[..cutoff_idx].to_vec();
            pruned_complete_count += old_complete.len();

            let mut gens_to_delete: BTreeSet<u64> = old_complete.iter().copied().collect();
            // Also sweep any incomplete `.db.zst.enc` or orphaned `.manifest.json.enc` older than the
            // oldest retained complete generation.
            for snap_gen in all_data_gens.union(&manifest_gens) {
                if *snap_gen < oldest_retained {
                    gens_to_delete.insert(*snap_gen);
                }
            }

            for &snap_gen in &gens_to_delete {
                delete_paths.push(snapshot_manifest_path(epoch, holder_id, snap_gen));
                delete_paths.push(snapshot_data_path(epoch, holder_id, snap_gen));

                let wal_prefix = bwal_dir_prefix(epoch, holder_id, snap_gen);
                match with_remote_lane(RemoteLane::Background, self.remote.list(&wal_prefix)).await
                {
                    Ok(bwal_paths) => {
                        for p in bwal_paths {
                            if let Some(seq) = parse_bwal_seq(epoch, holder_id, snap_gen, &p) {
                                delete_paths
                                    .push(bwal_remote_path(epoch, holder_id, snap_gen, seq));
                            }
                        }
                    }
                    Err(RemoteError::NotFound(_)) => {}
                    Err(e) => return Err(ReplicatorError::Remote(e)),
                }
            }
        }

        // Once the current epoch has `>= retain_snapshots` complete snapshots, also prune
        // superseded older-epoch (`lease.epoch < epoch`) snapshot manifests, `.bsnap`s, and
        // `.bwal`s so Step 6 and orphan sweep do not retain pre-restore Packs forever.
        let volume_id = self.vfs.meta_store().volume_id();
        let older_leases = list_verified_leases(self.remote.as_ref(), volume_id, self.vfs.keys())
            .await
            .map_err(map_lease_error)?;
        for old_lease in older_leases.into_iter().filter(|l| l.epoch < epoch) {
            let old_prefix = snapshots_prefix(old_lease.epoch, old_lease.holder_id);
            let old_paths =
                match with_remote_lane(RemoteLane::Background, self.remote.list(&old_prefix)).await
                {
                    Ok(p) => p,
                    Err(RemoteError::NotFound(_)) => continue,
                    Err(e) => return Err(ReplicatorError::Remote(e)),
                };
            let mut old_manifest_gens: BTreeSet<u64> = BTreeSet::new();
            let mut old_data_gens: BTreeSet<u64> = BTreeSet::new();
            for p in &old_paths {
                if let Some(g) =
                    parse_snapshot_manifest_gen(old_lease.epoch, old_lease.holder_id, p)
                {
                    old_manifest_gens.insert(g);
                } else if let Some(g) =
                    parse_snapshot_data_gen(old_lease.epoch, old_lease.holder_id, p)
                {
                    old_data_gens.insert(g);
                }
            }
            pruned_complete_count += old_manifest_gens.intersection(&old_data_gens).count();

            let old_all_gens: BTreeSet<u64> =
                old_manifest_gens.union(&old_data_gens).copied().collect();
            for snap_gen in old_all_gens {
                if old_manifest_gens.contains(&snap_gen) {
                    delete_paths.push(snapshot_manifest_path(
                        old_lease.epoch,
                        old_lease.holder_id,
                        snap_gen,
                    ));
                }
                if old_data_gens.contains(&snap_gen) {
                    delete_paths.push(snapshot_data_path(
                        old_lease.epoch,
                        old_lease.holder_id,
                        snap_gen,
                    ));
                }
                let wal_prefix = bwal_dir_prefix(old_lease.epoch, old_lease.holder_id, snap_gen);
                match with_remote_lane(RemoteLane::Background, self.remote.list(&wal_prefix)).await
                {
                    Ok(bwal_paths) => {
                        for p in bwal_paths {
                            if let Some(seq) =
                                parse_bwal_seq(old_lease.epoch, old_lease.holder_id, snap_gen, &p)
                            {
                                delete_paths.push(bwal_remote_path(
                                    old_lease.epoch,
                                    old_lease.holder_id,
                                    snap_gen,
                                    seq,
                                ));
                            }
                        }
                    }
                    Err(RemoteError::NotFound(_)) => {}
                    Err(e) => return Err(ReplicatorError::Remote(e)),
                }
            }
        }

        if delete_paths.is_empty() {
            return Ok(0);
        }

        let refs: Vec<&str> = delete_paths.iter().map(String::as_str).collect();
        self.lease_manager
            .delete_batch_checked(&refs)
            .await
            .map_err(map_lease_error)?;
        Ok(pruned_complete_count)
    }

    async fn ensure_not_fenced(&self) -> Result<(), ReplicatorError> {
        if self.lease_manager.is_fenced() {
            return Err(ReplicatorError::LeaseFenced);
        }
        let vfs = self.vfs.clone();
        let fenced = spawn_blocking_rep(move || Ok(vfs.local_cache().is_lease_fenced()?)).await?;
        if fenced {
            return Err(ReplicatorError::LeaseFenced);
        }
        Ok(())
    }

    async fn verify_lease(&self, uncached: bool) -> Result<(), ReplicatorError> {
        let res = if uncached {
            self.lease_manager.verify_lease_uncached().await.map(|_| ())
        } else {
            self.lease_manager.verify_lease_for_upload().await
        };
        res.map_err(map_lease_error)
    }

    async fn read_replication_state(&self) -> Result<LocalReplicationState, ReplicatorError> {
        let vfs = self.vfs.clone();
        spawn_blocking_rep(move || Ok(vfs.local_cache().replication_state()?)).await
    }

    async fn persist_needs_full_snapshot(&self, needs: bool) -> Result<(), ReplicatorError> {
        let vfs = self.vfs.clone();
        spawn_blocking_rep(move || {
            vfs.local_cache().set_needs_full_snapshot(needs)?;
            Ok(())
        })
        .await
    }

    async fn current_wal_size(&self) -> Result<u64, ReplicatorError> {
        let wal_path = self.vfs.meta_store().wal_path();
        spawn_blocking_rep(move || Ok(fs::metadata(wal_path).map(|m| m.len()).unwrap_or(0))).await
    }

    /// Upload an immutable pre-encrypted buffer, reusing the exact same bytes/nonce on retries
    /// and re-verifying Lease uncached before each retry after a transport failure.
    async fn upload_with_retries(
        &self,
        remote_path: &str,
        immutable_bytes: Vec<u8>,
    ) -> Result<(), ReplicatorError> {
        let mut attempt = 0usize;
        let max_retries = self.config.max_upload_retries;
        let mut buf = Some(immutable_bytes);

        loop {
            if attempt > 0 {
                self.verify_lease(true).await?;
            }
            let payload = if attempt < max_retries {
                buf.as_ref().expect("buffer present").clone()
            } else {
                buf.take().expect("buffer present on final attempt")
            };

            match with_remote_lane(
                RemoteLane::Background,
                self.remote.put(remote_path, payload),
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(RemoteError::Unsupported(msg)) => {
                    return Err(ReplicatorError::Remote(RemoteError::Unsupported(msg)));
                }
                Err(err) => {
                    self.lease_manager.invalidate_verify_cache();
                    if attempt >= max_retries {
                        return Err(ReplicatorError::Remote(err));
                    }
                    let shift = attempt.min(10) as u32;
                    let delay = self.config.retry_base_backoff.saturating_mul(1u32 << shift);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    attempt += 1;
                }
            }
        }
    }
}

fn map_lease_error(err: LeaseError) -> ReplicatorError {
    match err {
        LeaseError::Fenced { .. } => ReplicatorError::LeaseFenced,
        LeaseError::Remote(e) => ReplicatorError::Remote(e),
        other => ReplicatorError::Lease(other),
    }
}

async fn spawn_blocking_rep<T, F>(f: F) -> Result<T, ReplicatorError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ReplicatorError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ReplicatorError::Vfs(VfsError::Io(format!("blocking task failed: {e}"))))?
}

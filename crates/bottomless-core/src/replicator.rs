//! Encrypted SQLite WAL (`.bwal`) shipper, crash-safe online/offline checkpointing,
//! and 1 MiB AEAD-framed `.bsnap` snapshot replication (DESIGN.md §4, §8).

use bytes::Bytes;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::bpack::PackId;
use crate::crypto::{CryptoError, VolumeId, VolumeKeys, decrypt_aead, encrypt_aead};
use crate::lease::{LeaseError, LeaseManager, LeaseVerificationToken, list_verified_leases};

#[derive(Debug, Clone, Copy)]
enum LeaseCheckMode {
    Uncached,
    UncachedOrToken(Option<LeaseVerificationToken>),
    BurstCached,
}
use crate::local_cache::{LocalCache, LocalReplicationState};
use crate::local_vfs::LocalVfs;
use crate::manifest::epoch_prefix;
use crate::remote::{BackendProfile, RemoteError, RemoteLane, RemoteStore, with_remote_lane};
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

/// AAD magic prefix for legacy incremental `.bwal` v1 objects (`DESIGN.md` §4).
pub const BWAL_AAD_MAGIC: [u8; 5] = *b"BWAL\x01";

/// Wire header and AAD magic prefix for `.bwal` v2 objects carrying authenticated
/// `referenced_pack_ids` (`OPT-17`, `ADR-0002`).
pub const BWAL_V2_AAD_MAGIC: [u8; 5] = *b"BWAL\x02";

/// AAD magic prefix for 1 MiB `.bsnap` snapshot frames (`DESIGN.md` §4).
pub const BSNP_AAD_MAGIC: [u8; 5] = *b"BSNP\x01";

/// Uncompressed frame size for `.bsnap` streaming (`1 MiB`, `DESIGN.md` §4 & §8).
pub const BSNAP_FRAME_RAW_BYTES: usize = 1024 * 1024;

/// Zstd compression level used for `.bwal` and `.bsnap` payloads (`DESIGN.md` §4).
pub const REPLICATION_ZSTD_LEVEL: i32 = 3;

/// Maximum number of 1 MiB raw `.bsnap` frames buffered per parallel codec window (`<= 16 MiB`),
/// keeping peak RAM strictly bounded even on large `meta.db` snapshots (`OPT-21`).
const BSNAP_MAX_WINDOW_FRAMES: usize = 16;

thread_local! {
    /// Persistent per-thread Zstd level-3 compressor reused across `.bwal` and parallel `.bsnap`
    /// frames on [`crate::codec_pool::codec_pool`] worker threads.
    static REPLICATION_ZSTD_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
}

fn compress_replication_zstd(data: &[u8]) -> Result<Vec<u8>, io::Error> {
    REPLICATION_ZSTD_COMPRESSOR.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if borrow.is_none() {
            *borrow = Some(zstd::bulk::Compressor::new(REPLICATION_ZSTD_LEVEL)?);
        }
        borrow.as_mut().expect("initialized").compress(data)
    })
}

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

/// A single validated SQLite WAL frame (1-based `frame_no`) borrowing its page slice directly
/// from the WAL buffer without per-frame heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalFrame<'a> {
    pub frame_no: u32,
    pub pgno: u32,
    pub db_size_after_commit: u32,
    pub page_data: &'a [u8],
}

/// Result of parsing and verifying a SQLite WAL file (or incremental tail) up to its last
/// complete commit frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWal<'a> {
    pub header: WalHeader,
    /// Validated committed frames parsed in this pass (frames `1..=mx_committed_frame` for a
    /// full scan, or `(cursor.frame_no + 1)..=mx_committed_frame` for an incremental scan).
    pub committed_frames: Vec<WalFrame<'a>>,
    /// 1-based index of the last complete commit frame (`0` if no committed frames exist).
    pub mx_committed_frame: u32,
    /// `db_size_after_commit` (in pages) from frame `mx_committed_frame` (`0` if none).
    pub last_commit_db_size: u32,
    /// Cumulative SQLite WAL checksum `(s0, s1)` at `mx_committed_frame` (or `(header.checksum_s0,
    /// header.checksum_s1)` when `mx_committed_frame == 0`).
    pub last_commit_checksum: (u32, u32),
    /// Number of valid uncommitted trailing frames ignored after `mx_committed_frame`.
    pub uncommitted_trailing_frames: u32,
}

/// Cached SQLite WAL incremental parse cursor anchored at the last verified committed frame.
///
/// Subsequent ticks verify the 32-byte WAL header salts and seek directly to
/// [`Self::next_frame_offset`] instead of re-reading and re-checksumming frames `1..=frame_no`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalParseCursor {
    pub frame_no: u32,
    pub s0: u32,
    pub s1: u32,
    pub salt1: u32,
    pub salt2: u32,
    pub checkpoint_seq: u32,
    pub page_size: u32,
    pub big_endian_checksums: bool,
    pub last_commit_db_size: u32,
}

impl WalParseCursor {
    /// Capture an incremental cursor from the terminal committed frame of a [`ParsedWal`].
    pub fn from_parsed(parsed: &ParsedWal<'_>) -> Self {
        Self {
            frame_no: parsed.mx_committed_frame,
            s0: parsed.last_commit_checksum.0,
            s1: parsed.last_commit_checksum.1,
            salt1: parsed.header.salt1,
            salt2: parsed.header.salt2,
            checkpoint_seq: parsed.header.checkpoint_seq,
            page_size: parsed.header.page_size,
            big_endian_checksums: parsed.header.big_endian_checksums,
            last_commit_db_size: parsed.last_commit_db_size,
        }
    }

    /// Return `true` iff `header` belongs to the exact same WAL generation (salts, checkpoint
    /// sequence, page size, and checksum endianness).
    pub fn matches_header(&self, header: &WalHeader) -> bool {
        self.salt1 == header.salt1
            && self.salt2 == header.salt2
            && self.checkpoint_seq == header.checkpoint_seq
            && self.page_size == header.page_size
            && self.big_endian_checksums == header.big_endian_checksums
    }

    /// Byte offset in `meta.db-wal` where frame `self.frame_no + 1` starts.
    pub fn next_frame_offset(&self) -> u64 {
        let frame_stride = WAL_FRAME_HEADER_SIZE as u64 + self.page_size as u64;
        WAL_HEADER_SIZE as u64 + (self.frame_no as u64).saturating_mul(frame_stride)
    }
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
pub fn parse_sqlite_wal_header(bytes: &[u8]) -> Result<WalHeader, ReplicatorError> {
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

fn parse_wal_frames_slice<'a>(
    header: WalHeader,
    frames_bytes: &'a [u8],
    start_frame_no: u32,
    init_cksum: (u32, u32),
    init_commit_db_size: u32,
) -> (ParsedWal<'a>, bool) {
    let big_endian_checksums = header.big_endian_checksums;
    let page_size = header.page_size;
    let salt1 = header.salt1;
    let salt2 = header.salt2;

    let frame_stride = WAL_FRAME_HEADER_SIZE + page_size as usize;
    let mut offset = 0usize;
    let mut prev_cksum = init_cksum;
    let mut all_valid_frames: Vec<WalFrame<'a>> = Vec::new();
    let mut last_commit_frame_count: usize = 0;
    let mut last_commit_frame_no: u32 = start_frame_no;
    let mut last_commit_db_size: u32 = init_commit_db_size;
    let mut last_commit_checksum: (u32, u32) = init_cksum;
    let mut frame_no: u32 = start_frame_no;
    let mut first_frame_cksum_mismatch = false;

    while offset + frame_stride <= frames_bytes.len() {
        let frame_hdr = &frames_bytes[offset..offset + WAL_FRAME_HEADER_SIZE];
        let page_slice = &frames_bytes[offset + WAL_FRAME_HEADER_SIZE..offset + frame_stride];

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
            if offset == 0 {
                first_frame_cksum_mismatch = true;
            }
            break;
        }

        frame_no = frame_no.saturating_add(1);
        prev_cksum = step2;
        all_valid_frames.push(WalFrame {
            frame_no,
            pgno,
            db_size_after_commit,
            page_data: page_slice,
        });

        if db_size_after_commit > 0 {
            last_commit_frame_count = all_valid_frames.len();
            last_commit_frame_no = frame_no;
            last_commit_db_size = db_size_after_commit;
            last_commit_checksum = prev_cksum;
        }

        offset += frame_stride;
    }

    let uncommitted_trailing_frames = (all_valid_frames
        .len()
        .saturating_sub(last_commit_frame_count)) as u32;
    all_valid_frames.truncate(last_commit_frame_count);

    (
        ParsedWal {
            header,
            committed_frames: all_valid_frames,
            mx_committed_frame: last_commit_frame_no,
            last_commit_db_size,
            last_commit_checksum,
            uncommitted_trailing_frames,
        },
        first_frame_cksum_mismatch,
    )
}

/// Parse and verify a SQLite WAL file (supporting both LE `0x377f0682` and BE `0x377f0683`
/// checksums), borrowing frame page slices directly from `bytes` and returning only frames up to
/// the last complete commit frame (`db_size_after_commit > 0`).
///
/// Returns `Ok(None)` if `bytes` is empty (0 bytes, e.g. immediately after `wal_checkpoint(TRUNCATE)`).
pub fn parse_sqlite_wal(bytes: &[u8]) -> Result<Option<ParsedWal<'_>>, ReplicatorError> {
    if bytes.is_empty() {
        return Ok(None);
    }

    let header = parse_sqlite_wal_header(bytes)?;
    let (parsed, _) = parse_wal_frames_slice(
        header,
        &bytes[WAL_HEADER_SIZE..],
        0,
        (header.checksum_s0, header.checksum_s1),
        0,
    );
    Ok(Some(parsed))
}

/// Parse and verify incremental SQLite WAL frames from `tail_bytes` starting immediately at
/// `cursor.next_frame_offset()` after validating the 32-byte `header` against `cursor`.
///
/// Returns `None` if `header` does not match `cursor` (salt, checkpoint sequence, page size, or
/// endianness changed) or if the first frame in `tail_bytes` has matching salts yet fails
/// checksum verification, signaling the caller to fall back cleanly to a full [`parse_sqlite_wal`] scan.
pub fn parse_sqlite_wal_from_cursor<'a>(
    header: WalHeader,
    tail_bytes: &'a [u8],
    cursor: &WalParseCursor,
) -> Option<ParsedWal<'a>> {
    if !cursor.matches_header(&header) {
        return None;
    }
    let (parsed, first_frame_cksum_mismatch) = parse_wal_frames_slice(
        header,
        tail_bytes,
        cursor.frame_no,
        (cursor.s0, cursor.s1),
        cursor.last_commit_db_size,
    );
    if first_frame_cksum_mismatch {
        return None;
    }
    Some(parsed)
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

/// Decoded contents of an authenticated incremental `.bwal` batch (v1 or v2).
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
    /// Canonically sorted `PackId`s authenticated inside `.bwal` v2 (`None` for legacy v1).
    pub referenced_pack_ids: Option<Vec<PackId>>,
}

/// Authenticated metadata and optional `referenced_pack_ids` decoded from a `.bwal` batch
/// without copying per-page payloads (used by `Pack` GC Step 6 and orphan sweeps).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBwalHeader {
    pub page_size: u32,
    pub db_size_after_commit: u32,
    pub first_frame: u32,
    pub last_frame: u32,
    pub wal_salt1: u32,
    pub wal_salt2: u32,
    pub page_count: usize,
    /// Canonically sorted `PackId`s authenticated inside `.bwal` v2 (`None` for legacy v1).
    pub referenced_pack_ids: Option<Vec<PackId>>,
}

/// Deduplicate pages in `frames` (keeping the latest page image per `pgno`), compress with
/// Zstd level 3, and AEAD-encrypt as a legacy `.bwal` v1 object (`BWAL\x01` contextual AAD,
/// `is_eof = 1`).
#[allow(clippy::too_many_arguments)]
pub fn encode_bwal(
    keys: &VolumeKeys,
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq: u64,
    header: &WalHeader,
    frames: &[WalFrame<'_>],
    db_size_after_commit: u32,
) -> Result<(Vec<u8>, usize), ReplicatorError> {
    encode_bwal_inner(
        keys,
        volume_id,
        epoch,
        holder_id,
        snap_gen,
        bwal_seq,
        header,
        frames,
        db_size_after_commit,
        None,
    )
}

/// Deduplicate pages in `frames` (keeping the latest page image per `pgno`), embed canonically
/// sorted `referenced_pack_ids`, compress with Zstd level 3, and AEAD-encrypt as a `.bwal` v2
/// object prefixed with `BWAL\x02` and authenticated under the 66-byte `BWAL\x02` contextual AAD
/// (`ADR-0002`, `OPT-17`).
#[allow(clippy::too_many_arguments)]
pub fn encode_bwal_v2(
    keys: &VolumeKeys,
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq: u64,
    header: &WalHeader,
    frames: &[WalFrame<'_>],
    db_size_after_commit: u32,
    referenced_pack_ids: &[PackId],
) -> Result<(Vec<u8>, usize), ReplicatorError> {
    encode_bwal_inner(
        keys,
        volume_id,
        epoch,
        holder_id,
        snap_gen,
        bwal_seq,
        header,
        frames,
        db_size_after_commit,
        Some(referenced_pack_ids),
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_bwal_inner(
    keys: &VolumeKeys,
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq: u64,
    header: &WalHeader,
    frames: &[WalFrame<'_>],
    db_size_after_commit: u32,
    referenced_pack_ids: Option<&[PackId]>,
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
        dedup.insert(frame.pgno, frame.page_data);
    }

    let dedup_count = dedup.len();
    let canonical_packs: Option<Vec<PackId>> = referenced_pack_ids.map(|ids| {
        let unique: BTreeSet<PackId> = ids.iter().copied().collect();
        unique.into_iter().collect()
    });
    let pack_section_len = canonical_packs
        .as_ref()
        .map_or(0, |ids| 4 + ids.len().saturating_mul(16));

    let mut plaintext = Vec::with_capacity(28 + pack_section_len + dedup_count * (4 + page_size));
    plaintext.extend_from_slice(&header.page_size.to_le_bytes());
    plaintext.extend_from_slice(&db_size_after_commit.to_le_bytes());
    plaintext.extend_from_slice(&first_frame.to_le_bytes());
    plaintext.extend_from_slice(&last_frame.to_le_bytes());
    plaintext.extend_from_slice(&header.salt1.to_le_bytes());
    plaintext.extend_from_slice(&header.salt2.to_le_bytes());
    plaintext.extend_from_slice(&(dedup_count as u32).to_le_bytes());

    if let Some(ref pack_ids) = canonical_packs {
        let pack_count = u32::try_from(pack_ids.len()).map_err(|_| {
            ReplicatorError::InvalidBwal("referenced_pack_ids count overflow".into())
        })?;
        plaintext.extend_from_slice(&pack_count.to_le_bytes());
        for pid in pack_ids {
            plaintext.extend_from_slice(pid.as_bytes());
        }
    }

    for (pgno, page_bytes) in dedup {
        plaintext.extend_from_slice(&pgno.to_le_bytes());
        plaintext.extend_from_slice(page_bytes);
    }

    if plaintext.len() > MAX_BWAL_DECOMPRESSED_BYTES {
        return Err(ReplicatorError::InvalidBwal(format!(
            ".bwal plaintext size {} exceeds maximum decodable limit {MAX_BWAL_DECOMPRESSED_BYTES}",
            plaintext.len()
        )));
    }

    let compressed = compress_replication_zstd(&plaintext)
        .map_err(|e| ReplicatorError::InvalidBwal(format!("zstd compress failed: {e}")))?;

    if canonical_packs.is_some() {
        let aad = build_replication_aad(
            &BWAL_V2_AAD_MAGIC,
            volume_id,
            epoch,
            holder_id,
            snap_gen,
            bwal_seq,
            0,
            1,
        );
        let aead_bytes = encrypt_aead(keys.meta_enc_key(), &aad, &compressed)?;
        let mut wire = Vec::with_capacity(BWAL_V2_AAD_MAGIC.len() + aead_bytes.len());
        wire.extend_from_slice(&BWAL_V2_AAD_MAGIC);
        wire.extend_from_slice(&aead_bytes);
        Ok((wire, dedup_count))
    } else {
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
}

/// Authenticate, decrypt, decompress (bounded), and parse an incremental `.bwal` batch (v1 or v2).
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
    let (hdr, pages) = decode_bwal_inner(
        keys, volume_id, epoch, holder_id, snap_gen, bwal_seq, ciphertext, true,
    )?;
    Ok(DecodedBwal {
        page_size: hdr.page_size,
        db_size_after_commit: hdr.db_size_after_commit,
        first_frame: hdr.first_frame,
        last_frame: hdr.last_frame,
        wal_salt1: hdr.wal_salt1,
        wal_salt2: hdr.wal_salt2,
        pages,
        referenced_pack_ids: hdr.referenced_pack_ids,
    })
}

/// Authenticate, decrypt, validate, and extract header metadata plus optional
/// `referenced_pack_ids` from a `.bwal` batch (v1 or v2) without copying per-page payloads.
#[allow(clippy::too_many_arguments)]
pub fn decode_bwal_header(
    keys: &VolumeKeys,
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq: u64,
    ciphertext: &[u8],
) -> Result<DecodedBwalHeader, ReplicatorError> {
    let (hdr, _) = decode_bwal_inner(
        keys, volume_id, epoch, holder_id, snap_gen, bwal_seq, ciphertext, false,
    )?;
    Ok(hdr)
}

type DecodedBwalPages = Vec<(u32, Vec<u8>)>;

#[allow(clippy::too_many_arguments)]
fn decode_bwal_inner(
    keys: &VolumeKeys,
    volume_id: &VolumeId,
    epoch: u64,
    holder_id: &Uuid,
    snap_gen: u64,
    bwal_seq: u64,
    ciphertext: &[u8],
    include_pages: bool,
) -> Result<(DecodedBwalHeader, DecodedBwalPages), ReplicatorError> {
    let (is_v2, compressed) = if let Some(v2_payload) = ciphertext.strip_prefix(&BWAL_V2_AAD_MAGIC)
    {
        let aad_v2 = build_replication_aad(
            &BWAL_V2_AAD_MAGIC,
            volume_id,
            epoch,
            holder_id,
            snap_gen,
            bwal_seq,
            0,
            1,
        );
        match decrypt_aead(keys.meta_enc_key(), &aad_v2, v2_payload) {
            Ok(c) => (true, c),
            Err(v2_err) => {
                // Only fall back to v1 in the 1-in-2^40 case where a legacy v1 random 24-byte
                // nonce happened to begin with `BWAL\x02`. Any tampered or downgraded v2 object
                // also fails v1 AEAD authentication (`aad_v1 != aad_v2`).
                let aad_v1 = build_replication_aad(
                    &BWAL_AAD_MAGIC,
                    volume_id,
                    epoch,
                    holder_id,
                    snap_gen,
                    bwal_seq,
                    0,
                    1,
                );
                match decrypt_aead(keys.meta_enc_key(), &aad_v1, ciphertext) {
                    Ok(c) => (false, c),
                    Err(_) => return Err(ReplicatorError::Crypto(v2_err)),
                }
            }
        }
    } else {
        let aad_v1 = build_replication_aad(
            &BWAL_AAD_MAGIC,
            volume_id,
            epoch,
            holder_id,
            snap_gen,
            bwal_seq,
            0,
            1,
        );
        let c = decrypt_aead(keys.meta_enc_key(), &aad_v1, ciphertext)?;
        (false, c)
    };

    let plaintext = decompress_zstd_bounded(&compressed, MAX_BWAL_DECOMPRESSED_BYTES)
        .map_err(ReplicatorError::InvalidBwal)?;

    let min_header_len = if is_v2 { 32 } else { 28 };
    if plaintext.len() < min_header_len {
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

    let mut pos = 28usize;
    let referenced_pack_ids = if is_v2 {
        let pack_id_count =
            u32::from_le_bytes([plaintext[28], plaintext[29], plaintext[30], plaintext[31]])
                as usize;
        pos = 32;
        let pack_bytes_len = pack_id_count
            .checked_mul(16)
            .ok_or_else(|| ReplicatorError::InvalidBwal("pack_id_count overflow".into()))?;
        let pack_end = pos
            .checked_add(pack_bytes_len)
            .ok_or_else(|| ReplicatorError::InvalidBwal("pack_id section overflow".into()))?;
        if pack_end > plaintext.len() {
            return Err(ReplicatorError::InvalidBwal(format!(
                "truncated .bwal v2 referenced_pack_ids: need {pack_end}, got {}",
                plaintext.len()
            )));
        }
        let mut pack_ids = Vec::with_capacity(pack_id_count);
        let (chunks, _) = plaintext[pos..pack_end].as_chunks::<16>();
        for &arr in chunks {
            pack_ids.push(PackId::from_bytes(arr));
        }
        pos = pack_end;
        Some(pack_ids)
    } else {
        None
    };

    let stride = 4 + page_size as usize;
    let pages_bytes_len = page_count
        .checked_mul(stride)
        .ok_or_else(|| ReplicatorError::InvalidBwal("page_count overflow".into()))?;
    let expected_len = pos
        .checked_add(pages_bytes_len)
        .ok_or_else(|| ReplicatorError::InvalidBwal("page section overflow".into()))?;
    if plaintext.len() != expected_len {
        return Err(ReplicatorError::InvalidBwal(format!(
            ".bwal payload size mismatch: expected {expected_len}, got {}",
            plaintext.len()
        )));
    }

    let mut pages = if include_pages {
        Vec::with_capacity(page_count)
    } else {
        Vec::new()
    };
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
        if include_pages {
            let page_bytes = plaintext[pos..pos + page_size as usize].to_vec();
            pages.push((pgno, page_bytes));
        }
        pos += page_size as usize;
    }

    Ok((
        DecodedBwalHeader {
            page_size,
            db_size_after_commit,
            first_frame,
            last_frame,
            wal_salt1,
            wal_salt2,
            page_count,
            referenced_pack_ids,
        },
        pages,
    ))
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
    /// Optional AEAD-authenticated, canonically sorted set of `PackId`s referenced by the
    /// snapshotted `meta.db` (`packs` UNION `chunks`). `None` for legacy manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_pack_ids: Option<Vec<PackId>>,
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

#[derive(Debug, Clone, Copy)]
struct BsnapFrameSpec {
    frame_idx: u32,
    is_eof: u8,
    start: usize,
    end: usize,
}

/// Stream a frozen `meta.db` file into 1 MiB Zstd-3 compressed, AEAD-framed `.bsnap` bytes
/// with full contextual AAD binding and a BLAKE3 stream digest manifest (legacy `referenced_pack_ids: None`).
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
    encode_bsnap_from_file_with_pack_ids(
        meta_db_path,
        keys,
        volume_id,
        epoch,
        holder_id,
        snap_gen,
        created_at_ns,
        None,
    )
}

/// Stream a frozen `meta.db` file into 1 MiB Zstd-3 compressed, AEAD-framed `.bsnap` bytes
/// with full contextual AAD binding, a BLAKE3 stream digest manifest, and optional
/// AEAD-authenticated `referenced_pack_ids` (`OPT-17`, `ADR-0002`).
///
/// Reads bounded windows of 1 MiB frames (at most `min(2 * codec_pool_workers, 16)` frames at a
/// time so raw RAM remains bounded even on multi-hundred-MiB databases), compresses and
/// AEAD-encrypts frames in parallel on the persistent [`crate::codec_pool::codec_pool`], and feeds
/// the BLAKE3 hasher and output buffer strictly in ascending `frame_idx` order (`ADR-0002`).
#[allow(clippy::too_many_arguments)]
pub fn encode_bsnap_from_file_with_pack_ids(
    meta_db_path: &Path,
    keys: &VolumeKeys,
    volume_id: VolumeId,
    epoch: u64,
    holder_id: Uuid,
    snap_gen: u64,
    created_at_ns: i64,
    referenced_pack_ids: Option<Vec<PackId>>,
) -> Result<EncodedSnapshot, ReplicatorError> {
    let mut file = File::open(meta_db_path)?;
    let db_size_bytes = file.metadata()?.len();

    let total_frames_u64 = if db_size_bytes == 0 {
        1
    } else {
        db_size_bytes.div_ceil(BSNAP_FRAME_RAW_BYTES as u64)
    };
    let expected_frame_count = u32::try_from(total_frames_u64)
        .map_err(|_| ReplicatorError::InvalidBsnap("snapshot frame_count overflow".into()))?;

    let pool = crate::codec_pool::codec_pool();
    let window_frames = (pool.worker_count().saturating_mul(2))
        .clamp(1, BSNAP_MAX_WINDOW_FRAMES)
        .min(expected_frame_count as usize);
    let max_window_bytes = db_size_bytes
        .min((window_frames as u64).saturating_mul(BSNAP_FRAME_RAW_BYTES as u64))
        as usize;

    let mut bsnap_bytes: Vec<u8> = Vec::new();
    let mut hasher = blake3::Hasher::new();
    let mut raw_window = vec![0u8; max_window_bytes];
    let mut frame_specs: Vec<BsnapFrameSpec> = Vec::with_capacity(window_frames);
    let mut remaining = db_size_bytes;
    let mut frame_idx: u32 = 0;

    loop {
        frame_specs.clear();
        let mut window_offset = 0usize;

        while frame_specs.len() < window_frames {
            let to_read = remaining.min(BSNAP_FRAME_RAW_BYTES as u64) as usize;
            let mut filled = 0usize;
            while filled < to_read {
                let n =
                    file.read(&mut raw_window[window_offset + filled..window_offset + to_read])?;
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
            frame_specs.push(BsnapFrameSpec {
                frame_idx,
                is_eof,
                start: window_offset,
                end: window_offset + filled,
            });
            window_offset += filled;

            frame_idx = frame_idx.checked_add(1).ok_or_else(|| {
                ReplicatorError::InvalidBsnap("snapshot frame_count overflow".into())
            })?;

            if is_eof == 1 {
                break;
            }
        }

        let raw_slice = &raw_window[..window_offset];
        let encoded_frames: Vec<Vec<u8>> = pool.par_try_map(&frame_specs, |spec| {
            let compressed = compress_replication_zstd(&raw_slice[spec.start..spec.end])
                .map_err(|e| ReplicatorError::InvalidBsnap(format!("zstd compress failed: {e}")))?;
            let aad = build_replication_aad(
                &BSNP_AAD_MAGIC,
                &volume_id,
                epoch,
                &holder_id,
                snap_gen,
                0,
                spec.frame_idx,
                spec.is_eof,
            );
            encrypt_aead(keys.meta_enc_key(), &aad, &compressed).map_err(ReplicatorError::from)
        })?;

        for frame_aead in encoded_frames {
            let frame_len = u32::try_from(frame_aead.len())
                .map_err(|_| ReplicatorError::InvalidBsnap("encrypted frame exceeds u32".into()))?;
            let len_bytes = frame_len.to_le_bytes();

            hasher.update(&len_bytes);
            hasher.update(&frame_aead);
            bsnap_bytes.extend_from_slice(&len_bytes);
            bsnap_bytes.extend_from_slice(&frame_aead);
        }

        if remaining == 0 {
            break;
        }
    }

    let bsnap_blake3_hex = hasher.finalize().to_hex().to_string();
    let canonical_pack_ids = referenced_pack_ids.map(|mut ids| {
        ids.sort_unstable();
        ids.dedup();
        ids
    });
    let manifest = SnapshotManifest {
        volume_id,
        epoch,
        holder_id,
        snap_gen,
        db_size_bytes,
        frame_count: frame_idx,
        bsnap_blake3_hex,
        created_at_ns,
        referenced_pack_ids: canonical_pack_ids,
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
    /// Optional explicit override for incremental `.bwal` shipping interval.
    /// When `None`, adapts automatically to `remote.profile().wal_ship_interval_ns`
    /// (`5s` local/S3, `10s` B2, `20s` Google Drive).
    pub wal_ship_interval_ns: Option<i64>,
    pub wal_ship_growth_bytes: u64,
    /// Optional explicit override for trailing debounce coalescing `Pack`-commit notifications.
    /// When `None`, adapts automatically to `remote.profile().pack_commit_debounce_ms`
    /// (`500ms` local, `1s` S3/B2, `2s` Google Drive).
    pub pack_commit_debounce: Option<Duration>,
    pub online_checkpoint_wal_bytes: u64,
    pub online_checkpoint_interval_ns: i64,
    pub offline_checkpoint_wal_bytes: u64,
    pub retain_snapshots: usize,
    pub max_upload_retries: usize,
    pub retry_base_backoff: Duration,
    /// Legacy poll interval kept for configuration compatibility; the background loop now wakes
    /// via metadata/pack-commit/flush notifications and computed deadlines (no fixed polling).
    pub poll_interval: Duration,
}

impl Default for ReplicatorConfig {
    fn default() -> Self {
        Self {
            wal_ship_interval_ns: None,
            wal_ship_growth_bytes: DEFAULT_WAL_SHIP_GROWTH_BYTES,
            pack_commit_debounce: None,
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

impl ReplicatorConfig {
    /// Construct a concrete configuration pinned to a specific [`BackendProfile`].
    pub fn for_profile(profile: BackendProfile) -> Self {
        Self {
            wal_ship_interval_ns: Some(profile.wal_ship_interval_ns),
            pack_commit_debounce: Some(Duration::from_millis(profile.pack_commit_debounce_ms)),
            ..Self::default()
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
    /// Number of full-WAL reads and `parse_sqlite_wal()` scans from frame 1 executed.
    pub wal_full_parses: u64,
    /// Number of incremental WAL tail parses resumed from the cached checksum cursor.
    pub wal_incremental_parses: u64,
    /// Total WAL bytes read (full scans, incremental header+tail reads, and 32-byte idle header checks).
    pub wal_bytes_read: u64,
    /// Number of cheap 32-byte WAL-header salt checks executed on the idle cadence.
    pub wal_idle_header_checks: u64,
    /// Number of periodic ticks that skipped WAL fsync/read/parse while idle.
    pub wal_idle_skips: u64,
    /// Number of 6-hour online `.bsnap` ticks skipped because the Volume was idle with no
    /// `DrainingGrace` Pack awaiting snapshot rotation.
    pub snapshot_idle_skips: u64,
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

    let Ok(header) = parse_sqlite_wal_header(&buf) else {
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
    last_snapshot_commit_batches: u64,
    last_shipped_wal_size: u64,
    idle_baseline: Option<IdleWalBaseline>,
    last_idle_header_check_ns: Option<i64>,
    wal_cursor: Option<WalParseCursor>,
    stats: ReplicatorStats,
}

#[derive(Debug, Clone, Copy)]
struct ParsedWalFrameRef {
    frame_no: u32,
    pgno: u32,
    db_size_after_commit: u32,
    page_offset: usize,
}

/// Owned representation of newly committed WAL frames (strictly `> state.last_shipped_frame`)
/// backed by a single contiguous byte buffer so already-shipped frames are never cloned.
struct ParsedWalOwned {
    header: WalHeader,
    mx_committed_frame: u32,
    last_commit_db_size: u32,
    last_commit_checksum: (u32, u32),
    /// Contiguous bytes backing `new_frames` (empty when no new frames need shipping).
    new_frames_buf: Arc<Vec<u8>>,
    /// Frame metadata for committed frames strictly after `state.last_shipped_frame`.
    new_frames: Vec<ParsedWalFrameRef>,
    /// Canonically sorted `PackId`s referenced in `meta.db` at the exact synced WAL prefix.
    referenced_pack_ids: Vec<PackId>,
}

impl ParsedWalOwned {
    fn to_cursor(&self) -> WalParseCursor {
        WalParseCursor {
            frame_no: self.mx_committed_frame,
            s0: self.last_commit_checksum.0,
            s1: self.last_commit_checksum.1,
            salt1: self.header.salt1,
            salt2: self.header.salt2,
            checkpoint_seq: self.header.checkpoint_seq,
            page_size: self.header.page_size,
            big_endian_checksums: self.header.big_endian_checksums,
            last_commit_db_size: self.last_commit_db_size,
        }
    }
}

struct WalReadParseOutput {
    synced_len: u64,
    bytes_read: u64,
    did_full_parse: bool,
    did_incremental_parse: bool,
    parse_res: Result<Option<ParsedWalOwned>, ReplicatorError>,
}

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> Result<usize, io::Error> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn build_owned_from_incremental(
    header: WalHeader,
    tail_buf: Vec<u8>,
    cursor: &WalParseCursor,
    referenced_pack_ids: Vec<PackId>,
) -> Option<ParsedWalOwned> {
    let parsed = parse_sqlite_wal_from_cursor(header, &tail_buf, cursor)?;
    let mx_committed_frame = parsed.mx_committed_frame;
    let last_commit_db_size = parsed.last_commit_db_size;
    let last_commit_checksum = parsed.last_commit_checksum;
    let page_size = header.page_size as usize;
    let frame_stride = WAL_FRAME_HEADER_SIZE + page_size;

    if parsed.committed_frames.is_empty() {
        return Some(ParsedWalOwned {
            header,
            mx_committed_frame,
            last_commit_db_size,
            last_commit_checksum,
            new_frames_buf: Arc::new(Vec::new()),
            new_frames: Vec::new(),
            referenced_pack_ids,
        });
    }

    let mut new_frames = Vec::with_capacity(parsed.committed_frames.len());
    for (idx, frame) in parsed.committed_frames.iter().enumerate() {
        let page_offset = idx * frame_stride + WAL_FRAME_HEADER_SIZE;
        debug_assert_eq!(
            &tail_buf[page_offset..page_offset + page_size],
            frame.page_data
        );
        new_frames.push(ParsedWalFrameRef {
            frame_no: frame.frame_no,
            pgno: frame.pgno,
            db_size_after_commit: frame.db_size_after_commit,
            page_offset,
        });
    }

    Some(ParsedWalOwned {
        header,
        mx_committed_frame,
        last_commit_db_size,
        last_commit_checksum,
        new_frames_buf: Arc::new(tail_buf),
        new_frames,
        referenced_pack_ids,
    })
}

fn build_owned_from_full(
    wal_bytes: Vec<u8>,
    state: &LocalReplicationState,
    referenced_pack_ids: Vec<PackId>,
) -> Result<Option<ParsedWalOwned>, ReplicatorError> {
    let Some(parsed) = parse_sqlite_wal(&wal_bytes)? else {
        return Ok(None);
    };
    let header = parsed.header;
    let mx_committed_frame = parsed.mx_committed_frame;
    let last_commit_db_size = parsed.last_commit_db_size;
    let last_commit_checksum = parsed.last_commit_checksum;
    let page_size = header.page_size as usize;
    let frame_stride = WAL_FRAME_HEADER_SIZE + page_size;

    let salt_diverged = state.last_shipped_frame > 0
        && (header.salt1 != state.last_shipped_wal_salt1
            || header.salt2 != state.last_shipped_wal_salt2);

    if salt_diverged || mx_committed_frame <= state.last_shipped_frame {
        return Ok(Some(ParsedWalOwned {
            header,
            mx_committed_frame,
            last_commit_db_size,
            last_commit_checksum,
            new_frames_buf: Arc::new(Vec::new()),
            new_frames: Vec::new(),
            referenced_pack_ids,
        }));
    }

    let start_idx = state.last_shipped_frame as usize;
    let total_committed = parsed.committed_frames.len();
    let new_slice = &parsed.committed_frames[start_idx..total_committed];

    if start_idx == 0 {
        let mut new_frames = Vec::with_capacity(new_slice.len());
        for (idx, frame) in new_slice.iter().enumerate() {
            let page_offset = WAL_HEADER_SIZE + idx * frame_stride + WAL_FRAME_HEADER_SIZE;
            debug_assert_eq!(
                &wal_bytes[page_offset..page_offset + page_size],
                frame.page_data
            );
            new_frames.push(ParsedWalFrameRef {
                frame_no: frame.frame_no,
                pgno: frame.pgno,
                db_size_after_commit: frame.db_size_after_commit,
                page_offset,
            });
        }
        Ok(Some(ParsedWalOwned {
            header,
            mx_committed_frame,
            last_commit_db_size,
            last_commit_checksum,
            new_frames_buf: Arc::new(wal_bytes),
            new_frames,
            referenced_pack_ids,
        }))
    } else {
        // Copy only the contiguous tail covering newly shipped frames `> last_shipped_frame`
        // so already-shipped WAL bytes are dropped immediately.
        let tail_start = WAL_HEADER_SIZE + start_idx * frame_stride;
        let tail_end = WAL_HEADER_SIZE + total_committed * frame_stride;
        let mut new_frames = Vec::with_capacity(new_slice.len());
        for (rel_idx, frame) in new_slice.iter().enumerate() {
            let page_offset = rel_idx * frame_stride + WAL_FRAME_HEADER_SIZE;
            new_frames.push(ParsedWalFrameRef {
                frame_no: frame.frame_no,
                pgno: frame.pgno,
                db_size_after_commit: frame.db_size_after_commit,
                page_offset,
            });
        }
        let tail_buf = wal_bytes[tail_start..tail_end].to_vec();
        Ok(Some(ParsedWalOwned {
            header,
            mx_committed_frame,
            last_commit_db_size,
            last_commit_checksum,
            new_frames_buf: Arc::new(tail_buf),
            new_frames,
            referenced_pack_ids,
        }))
    }
}

/// Fsync `meta.db-wal` and parse committed WAL frames, capping reads strictly to
/// `min(wal_file_len, committed_end)` captured atomically alongside `referenced_pack_ids` on the
/// `MetaStore` writer thread so concurrent commits overwriting uncommitted trailing frames
/// in-place can never enter `.bwal` v2 pages without appearing in `referenced_pack_ids`.
fn read_and_parse_wal_blocking(
    vfs: &LocalVfs,
    state: &LocalReplicationState,
    cached_cursor: Option<WalParseCursor>,
) -> Result<WalReadParseOutput, ReplicatorError> {
    let (wal_file_len, committed_end, referenced_pack_ids) =
        vfs.meta_store().fsync_wal_with_pack_refs()?;
    read_wal_capped_blocking(
        &vfs.meta_store().wal_path(),
        wal_file_len,
        committed_end,
        state,
        cached_cursor,
        referenced_pack_ids,
    )
}

fn read_wal_capped_blocking(
    wal_path: &Path,
    wal_file_len: u64,
    committed_end: Option<u64>,
    state: &LocalReplicationState,
    cached_cursor: Option<WalParseCursor>,
    referenced_pack_ids: Vec<PackId>,
) -> Result<WalReadParseOutput, ReplicatorError> {
    if wal_file_len == 0 {
        return Ok(WalReadParseOutput {
            synced_len: 0,
            bytes_read: 0,
            did_full_parse: false,
            did_incremental_parse: false,
            parse_res: Ok(None),
        });
    }

    let read_limit = committed_end.map_or(wal_file_len, |end| wal_file_len.min(end));
    let mut file = match File::open(wal_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(WalReadParseOutput {
                synced_len: 0,
                bytes_read: 0,
                did_full_parse: false,
                did_incremental_parse: false,
                parse_res: Ok(None),
            });
        }
        Err(e) => return Err(ReplicatorError::Io(e)),
    };

    let mut prior_bytes_read = 0u64;
    let usable_cursor = cached_cursor.filter(|c| {
        c.frame_no == state.last_shipped_frame
            && (state.last_shipped_frame == 0
                || (c.salt1 == state.last_shipped_wal_salt1
                    && c.salt2 == state.last_shipped_wal_salt2))
    });

    if let Some(cursor) = usable_cursor
        && read_limit >= WAL_HEADER_SIZE as u64
    {
        let mut hdr_buf = [0u8; WAL_HEADER_SIZE];
        let hdr_read = read_exact_or_eof(&mut file, &mut hdr_buf)?;
        prior_bytes_read = prior_bytes_read.saturating_add(hdr_read as u64);

        if hdr_read == WAL_HEADER_SIZE
            && let Ok(header) = parse_sqlite_wal_header(&hdr_buf)
            && cursor.matches_header(&header)
        {
            let resume_offset = cursor.next_frame_offset();
            if read_limit >= resume_offset {
                let tail_expected = read_limit - resume_offset;
                if tail_expected == 0 {
                    let owned = ParsedWalOwned {
                        header,
                        mx_committed_frame: cursor.frame_no,
                        last_commit_db_size: cursor.last_commit_db_size,
                        last_commit_checksum: (cursor.s0, cursor.s1),
                        new_frames_buf: Arc::new(Vec::new()),
                        new_frames: Vec::new(),
                        referenced_pack_ids,
                    };
                    return Ok(WalReadParseOutput {
                        synced_len: wal_file_len,
                        bytes_read: prior_bytes_read,
                        did_full_parse: false,
                        did_incremental_parse: true,
                        parse_res: Ok(Some(owned)),
                    });
                }

                file.seek(SeekFrom::Start(resume_offset))?;
                let mut tail_buf = Vec::with_capacity(tail_expected.min(64 * 1024 * 1024) as usize);
                (&file).take(tail_expected).read_to_end(&mut tail_buf)?;
                prior_bytes_read = prior_bytes_read.saturating_add(tail_buf.len() as u64);

                if tail_buf.len() as u64 == tail_expected
                    && let Some(owned) = build_owned_from_incremental(
                        header,
                        tail_buf,
                        &cursor,
                        referenced_pack_ids.clone(),
                    )
                {
                    return Ok(WalReadParseOutput {
                        synced_len: wal_file_len,
                        bytes_read: prior_bytes_read,
                        did_full_parse: false,
                        did_incremental_parse: true,
                        parse_res: Ok(Some(owned)),
                    });
                }
            }
        }

        // Salt/header/truncation/checksum mismatch: rewind cleanly for a full WAL scan.
        file.seek(SeekFrom::Start(0))?;
    }

    let mut wal_bytes = Vec::with_capacity(read_limit.min(64 * 1024 * 1024) as usize);
    (&file).take(read_limit).read_to_end(&mut wal_bytes)?;
    let read_len = wal_bytes.len() as u64;
    let total_bytes_read = prior_bytes_read.saturating_add(read_len);
    let synced_len = if read_len < read_limit {
        read_len
    } else {
        wal_file_len
    };

    let parse_res = build_owned_from_full(wal_bytes, state, referenced_pack_ids);

    Ok(WalReadParseOutput {
        synced_len,
        bytes_read: total_bytes_read,
        did_full_parse: true,
        did_incremental_parse: false,
        parse_res,
    })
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
    /// Serializes obsolete snapshot/WAL pruning AFTER `run_lock` is released so concurrent
    /// `flush()`, WAL shipping, and unmount never stall behind pruning hundreds of `.bwal`s.
    prune_lock: AsyncMutex<()>,
    /// Latch set whenever a snapshot completes (including inside `flush()`) or a transient prune
    /// error occurs, so the active `prune_lock` holder rescans before releasing `prune_lock` and
    /// subsequent ticks drain any deferred prune without leaving `> retain_snapshots` remotely.
    prune_pending: AtomicBool,
    runtime: Mutex<ReplicatorRuntimeState>,
    pack_commit_notify: Arc<Notify>,
    /// Wakes the background loop immediately to recompute its next deadline after an explicit
    /// `tick`/`flush`/`force_snapshot` or external state change.
    wake_notify: Arc<Notify>,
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
        let init_commits = vfs.meta_store().commit_batches();
        Self {
            vfs,
            remote,
            lease_manager,
            config,
            run_lock: AsyncMutex::new(()),
            prune_lock: AsyncMutex::new(()),
            prune_pending: AtomicBool::new(false),
            runtime: Mutex::new(ReplicatorRuntimeState {
                last_ship_ns: None,
                last_snapshot_ns: Some(init_now_ns),
                last_snapshot_commit_batches: init_commits,
                last_shipped_wal_size: 0,
                idle_baseline: None,
                last_idle_header_check_ns: None,
                wal_cursor: None,
                stats: ReplicatorStats::default(),
            }),
            pack_commit_notify: Arc::new(Notify::new()),
            wake_notify: Arc::new(Notify::new()),
        }
    }

    /// Return the notifier handle that wakes the background replicator after a Pack commit.
    pub fn pack_commit_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.pack_commit_notify)
    }

    /// Return the notifier handle that wakes the background replicator to recompute deadlines.
    pub fn wake_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.wake_notify)
    }

    /// Notify the background replicator to recompute its deadline after external state changes.
    pub fn notify_wake(&self) {
        self.wake_notify.notify_waiters();
    }

    pub fn config(&self) -> &ReplicatorConfig {
        &self.config
    }

    /// Effective incremental `.bwal` shipping interval (honoring explicit config override or the
    /// active `RemoteStore`'s [`BackendProfile`]).
    pub fn effective_wal_ship_interval_ns(&self) -> i64 {
        self.config
            .wal_ship_interval_ns
            .unwrap_or_else(|| self.remote.profile().wal_ship_interval_ns)
    }

    /// Effective trailing debounce window applied to `pack_commit_notify` bursts (honoring
    /// explicit config override or the active `RemoteStore`'s [`BackendProfile`]).
    pub fn effective_pack_commit_debounce(&self) -> Duration {
        self.config
            .pack_commit_debounce
            .unwrap_or_else(|| Duration::from_millis(self.remote.profile().pack_commit_debounce_ms))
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
        let (mut summary, prune_target) = self
            .run_pass_locked(false, LeaseCheckMode::BurstCached, true)
            .await?;
        if let Some((epoch, holder_id)) = prune_target {
            self.run_prune_unlocked(epoch, holder_id, &mut summary)
                .await?;
        } else if self.prune_pending.load(Ordering::Acquire) {
            let epoch = self.lease_manager.local_epoch();
            let holder_id = self.lease_manager.local_holder_id();
            self.run_prune_unlocked(epoch, holder_id, &mut summary)
                .await?;
        }
        self.notify_wake();
        Ok(summary)
    }

    /// Trigger immediate metadata replication after a `Pack` commit (`DESIGN.md` §8).
    pub async fn on_pack_commit(&self) -> Result<ReplicatorRunSummary, ReplicatorError> {
        let (mut summary, prune_target) = self
            .run_pass_locked(true, LeaseCheckMode::BurstCached, false)
            .await?;
        if let Some((epoch, holder_id)) = prune_target {
            self.run_prune_unlocked(epoch, holder_id, &mut summary)
                .await?;
        } else if self.prune_pending.load(Ordering::Acquire) {
            let epoch = self.lease_manager.local_epoch();
            let holder_id = self.lease_manager.local_holder_id();
            self.run_prune_unlocked(epoch, holder_id, &mut summary)
                .await?;
        }
        self.notify_wake();
        Ok(summary)
    }

    /// Explicit flush/unmount replication: uncached Lease verification + ships any pending
    /// `.bwal` (or full snapshot if `needs_full_snapshot == 1` or `active_snap_gen == 0`).
    /// Always returns `Err` on remote failure (never silently succeeds via offline checkpoint).
    ///
    /// Releases `run_lock` immediately after durability completes and never blocks behind
    /// obsolete snapshot/WAL pruning (`prune_old_snapshots`); if a snapshot completed,
    /// `prune_pending` is latched so any active or subsequent prune drains obsolete generations.
    pub async fn flush(&self) -> Result<ReplicatorRunSummary, ReplicatorError> {
        self.flush_with_lease_token(None).await
    }

    /// Explicit flush replication reusing a fresh [`LeaseVerificationToken`] obtained from an
    /// immediately preceding `Packer::flush_cancellable_with_lease_token` inside the same `flush`.
    ///
    /// If `token` is `None`, stale (`>= verify_cache_ttl_ns`), invalidated by a retry/error, or
    /// belongs to a different `LeaseManager`, transparently performs a full live uncached Lease
    /// verification before mutating remote objects (`ADR-0001`/`0007`).
    pub async fn flush_with_lease_token(
        &self,
        lease_token: Option<LeaseVerificationToken>,
    ) -> Result<ReplicatorRunSummary, ReplicatorError> {
        let (summary, _prune_target) = self
            .run_pass_locked(true, LeaseCheckMode::UncachedOrToken(lease_token), false)
            .await?;
        self.notify_wake();
        Ok(summary)
    }

    /// Force an immediate online quiesced checkpoint + full `.bsnap` snapshot upload.
    pub async fn force_snapshot(&self) -> Result<ReplicatorRunSummary, ReplicatorError> {
        let (mut summary, (epoch, holder_id)) = {
            let _guard = self.run_lock.lock().await;
            self.ensure_not_fenced().await?;
            let mut summary = ReplicatorRunSummary::default();
            let mut checkpointed = false;
            let mut completed = false;
            let target = self
                .run_online_checkpoint_and_snapshot(
                    LeaseCheckMode::Uncached,
                    &mut summary,
                    &mut checkpointed,
                    &mut completed,
                )
                .await?;
            (summary, target)
        };
        self.run_prune_unlocked(epoch, holder_id, &mut summary)
            .await?;
        self.notify_wake();
        Ok(summary)
    }

    async fn run_pass_locked(
        &self,
        force_ship: bool,
        lease_mode: LeaseCheckMode,
        allow_offline_checkpoint: bool,
    ) -> Result<(ReplicatorRunSummary, Option<(u64, Uuid)>), ReplicatorError> {
        let _guard = self.run_lock.lock().await;
        self.run_pass(force_ship, lease_mode, allow_offline_checkpoint)
            .await
    }

    /// Run `prune_old_snapshots` AFTER `run_lock` has been released, guarded by `try_lock` on
    /// `prune_lock` so concurrent ticks never pile up duplicate prune scans.
    ///
    /// Loops on `self.prune_pending.swap(false, Ordering::AcqRel)` before releasing `prune_lock`
    /// (and re-checks after drop to close lost-wakeup races) so snapshots completed while pruning
    /// was busy — or inside `flush()` — are never left unpruned on remote storage.
    ///
    /// Non-fenced transient prune errors re-arm `prune_pending` and return `Ok(())` because the
    /// new snapshot is already durably committed remotely.
    async fn run_prune_unlocked(
        &self,
        epoch: u64,
        holder_id: Uuid,
        summary: &mut ReplicatorRunSummary,
    ) -> Result<(), ReplicatorError> {
        let mut total_pruned = 0usize;
        loop {
            let Ok(prune_guard) = self.prune_lock.try_lock() else {
                summary.snapshots_pruned = total_pruned;
                return Ok(());
            };
            while self.prune_pending.swap(false, Ordering::AcqRel) {
                match self.prune_old_snapshots(epoch, holder_id).await {
                    Ok(pruned) => {
                        total_pruned += pruned;
                    }
                    Err(ReplicatorError::LeaseFenced) => return Err(ReplicatorError::LeaseFenced),
                    Err(_) => {
                        self.prune_pending.store(true, Ordering::Release);
                        summary.snapshots_pruned = total_pruned;
                        return Ok(());
                    }
                }
            }
            drop(prune_guard);
            if !self.prune_pending.load(Ordering::Acquire) {
                break;
            }
        }
        summary.snapshots_pruned = total_pruned;
        Ok(())
    }

    /// Spawn a background Tokio task running [`Self::tick`] logic on deadline-driven timers,
    /// halting permanently if fenced and applying exponential backoff (`500ms..30s`) on errors.
    ///
    /// Wakes immediately on non-Pack metadata commits, [`Self::pack_commit_notifier`], explicit
    /// `flush`/`tick`/`force_snapshot` ([`Self::wake_notifier`]), `ManualClock` jumps, shutdown, or
    /// the next computed deadline (WAL ship interval / idle 32-byte header check / 6h snapshot).
    /// Rapid bursts on `pack_commit_notifier` are coalesced using a bounded trailing debounce
    /// ([`Self::effective_pack_commit_debounce`]), bypassing debounce immediately when WAL growth
    /// reaches `wal_ship_growth_bytes` or `online_checkpoint_wal_bytes`. Idle Volumes perform
    /// zero 500ms polling wakeups.
    ///
    /// Obsolete snapshot/WAL pruning runs asynchronously under `prune_lock` AFTER `run_lock` is
    /// released, so ongoing pruning never blocks WAL shipping, `flush()`, or clean shutdown.
    pub fn spawn_background(self: Arc<Self>) -> ReplicatorHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let meta_notify = self.vfs.meta_store().commit_notifier();
        let pack_notify = Arc::clone(&self.pack_commit_notify);
        let wake_notify = self.wake_notifier();
        let clock_notify = self.vfs.clock().change_notifier();
        let join_handle = tokio::spawn(async move {
            let mut consecutive_errors: u32 = 0;
            let mut consecutive_timer_refresh_errors: u32 = 0;
            let mut retry_at: Option<tokio::time::Instant> = None;
            let mut pack_debounce_deadline: Option<tokio::time::Instant> = None;
            let mut pack_debounce_first_at: Option<tokio::time::Instant> = None;
            let mut active_prune: Option<JoinHandle<()>> = None;
            let mut stop = false;
            let mut initialized = false;
            // Only an initial baseline snapshot / pending full-snapshot latch bypasses the timer
            // immediately; otherwise let the profile-aware WAL ship interval (or an explicit
            // commit/flush notification) drive the first periodic pass.
            let mut pending_periodic = false;
            let mut pending_forced = false;
            let mut pending_pack_notify = false;
            let mut pending_refresh_timer = false;
            let mut next_periodic_timer: Option<tokio::time::Instant> = None;

            loop {
                // Enable ALL waiters BEFORE any initial-state read, deadline computation, pass,
                // or auxiliary `.await` so `notify_waiters()` signals can NEVER be missed and
                // dropped when a `select!` arm finishes.
                let meta_notified = meta_notify.notified();
                tokio::pin!(meta_notified);
                meta_notified.as_mut().enable();
                let wake_notified = wake_notify.notified();
                tokio::pin!(wake_notified);
                wake_notified.as_mut().enable();
                let pack_notified = pack_notify.notified();
                tokio::pin!(pack_notified);
                pack_notified.as_mut().enable();
                let mut clock_notified = clock_notify.as_ref().map(|n| Box::pin(n.notified()));
                if let Some(fut) = clock_notified.as_mut() {
                    fut.as_mut().enable();
                }

                if !initialized {
                    initialized = true;
                    let initial_state = self.read_replication_state().await.ok();
                    pending_periodic = initial_state
                        .as_ref()
                        .is_none_or(|s| s.active_snap_gen == 0 || s.needs_full_snapshot);
                    if !pending_periodic {
                        next_periodic_timer = self
                            .refresh_periodic_timer(&mut consecutive_timer_refresh_errors)
                            .await;
                    }
                }

                loop {
                    if pending_pack_notify {
                        pending_pack_notify = false;
                        let debounce = self.effective_pack_commit_debounce();
                        let max_debounce = debounce.saturating_mul(4);
                        let now = tokio::time::Instant::now();
                        let cap_reached = pack_debounce_first_at.is_some_and(|first| {
                            now.saturating_duration_since(first) >= max_debounce
                        });
                        let immediate = debounce.is_zero()
                            || cap_reached
                            || self.should_bypass_pack_debounce().await;
                        if immediate {
                            pack_debounce_deadline = None;
                            pack_debounce_first_at = None;
                            pending_forced = true;
                        } else {
                            let first = *pack_debounce_first_at.get_or_insert(now);
                            let max_deadline = first + max_debounce;
                            pack_debounce_deadline = Some((now + debounce).min(max_deadline));
                        }
                    }
                    if pending_refresh_timer {
                        pending_refresh_timer = false;
                        next_periodic_timer = self
                            .refresh_periodic_timer(&mut consecutive_timer_refresh_errors)
                            .await;
                    }
                    let now_inst = tokio::time::Instant::now();
                    if retry_at.is_some_and(|t| now_inst < t) {
                        break;
                    }
                    if pending_forced {
                        pending_forced = false;
                        pending_periodic = false;
                        stop = self
                            .run_background_pass(
                                true,
                                &mut consecutive_errors,
                                &mut retry_at,
                                &mut active_prune,
                            )
                            .await;
                        if stop {
                            break;
                        }
                        next_periodic_timer = self
                            .refresh_periodic_timer(&mut consecutive_timer_refresh_errors)
                            .await;
                        continue;
                    }
                    if pending_periodic {
                        pending_periodic = false;
                        stop = self
                            .run_background_pass(
                                false,
                                &mut consecutive_errors,
                                &mut retry_at,
                                &mut active_prune,
                            )
                            .await;
                        if stop {
                            break;
                        }
                        next_periodic_timer = self
                            .refresh_periodic_timer(&mut consecutive_timer_refresh_errors)
                            .await;
                        continue;
                    }
                    break;
                }

                if stop {
                    break;
                }

                let timer_deadline = match (retry_at, pack_debounce_deadline) {
                    (Some(r), Some(d)) => Some(r.min(d)),
                    (Some(r), None) => Some(r),
                    (None, Some(d)) => Some(d),
                    (None, None) => next_periodic_timer,
                };

                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = &mut pack_notified => {
                        // Defer the async debounce bypass check to the loop top after waiters
                        // are re-enabled; select arms must remain synchronous so sibling
                        // `notify_waiters()` futures are not dropped before being polled.
                        pending_pack_notify = true;
                    }
                    _ = &mut meta_notified => {
                        // Coalesce metadata commits into an armed Pack-commit debounce window;
                        // otherwise run a periodic evaluation immediately.
                        if pack_debounce_deadline.is_none() {
                            pending_periodic = true;
                        }
                    }
                    _ = &mut wake_notified => {
                        // Explicit tick/flush/force_snapshot already updated runtime state;
                        // refresh the next deadline at the loop top with waiters enabled.
                        pending_refresh_timer = true;
                    }
                    _ = async {
                        match clock_notified.as_mut() {
                            Some(f) => f.as_mut().await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        pending_periodic = true;
                    }
                    _ = tokio::time::sleep_until(
                        timer_deadline.unwrap_or_else(tokio::time::Instant::now)
                    ), if timer_deadline.is_some() => {
                        let now = tokio::time::Instant::now();
                        if let Some(deadline) = pack_debounce_deadline
                            && now >= deadline
                        {
                            pack_debounce_deadline = None;
                            pack_debounce_first_at = None;
                            pending_forced = true;
                        }
                        if retry_at.is_some_and(|t| now >= t)
                            || (pack_debounce_deadline.is_none()
                                && next_periodic_timer.is_some_and(|t| now >= t))
                        {
                            pending_periodic = true;
                        }
                    }
                }
            }

            if let Some(handle) = active_prune {
                handle.abort();
                let _ = handle.await;
            }
        });
        ReplicatorHandle {
            shutdown_tx,
            join_handle,
        }
    }

    fn maybe_spawn_prune_bg(
        self: &Arc<Self>,
        active_prune: &mut Option<JoinHandle<()>>,
        prune_target: Option<(u64, Uuid)>,
    ) {
        if active_prune.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let target = match prune_target {
            Some(target) => Some(target),
            None if self.prune_pending.load(Ordering::Acquire) => Some((
                self.lease_manager.local_epoch(),
                self.lease_manager.local_holder_id(),
            )),
            None => None,
        };
        let Some((epoch, holder_id)) = target else {
            return;
        };
        let rep_bg = Arc::clone(self);
        *active_prune = Some(tokio::spawn(async move {
            let mut dummy = ReplicatorRunSummary::default();
            let _ = rep_bg
                .run_prune_unlocked(epoch, holder_id, &mut dummy)
                .await;
        }));
    }

    /// Execute one background pass and update error backoff state. Returns `true` if fenced.
    async fn run_background_pass(
        self: &Arc<Self>,
        force_ship: bool,
        consecutive_errors: &mut u32,
        retry_at: &mut Option<tokio::time::Instant>,
        active_prune: &mut Option<JoinHandle<()>>,
    ) -> bool {
        match self
            .run_pass_locked(force_ship, LeaseCheckMode::BurstCached, !force_ship)
            .await
        {
            Ok((_, prune_target)) => {
                self.maybe_spawn_prune_bg(active_prune, prune_target);
                *consecutive_errors = 0;
                *retry_at = None;
                false
            }
            Err(ReplicatorError::LeaseFenced) => true,
            Err(_) => {
                self.lease_manager.invalidate_verify_cache();
                let shift = (*consecutive_errors).min(10);
                let backoff = BG_ERROR_BACKOFF_MIN
                    .saturating_mul(1u32 << shift)
                    .min(BG_ERROR_BACKOFF_MAX);
                *consecutive_errors = (*consecutive_errors).saturating_add(1);
                *retry_at = Some(tokio::time::Instant::now() + backoff);
                false
            }
        }
    }

    /// Compute the next Volume-clock deadline (ns) for the periodic background pass.
    async fn next_background_wake_ns(&self) -> Result<Option<i64>, ReplicatorError> {
        let (last_ship_ns, last_snapshot_ns, idle_baseline, last_idle_header_check_ns) = {
            let rt = self.runtime.lock();
            (
                rt.last_ship_ns,
                rt.last_snapshot_ns,
                rt.idle_baseline.is_some(),
                rt.last_idle_header_check_ns,
            )
        };
        let state = self.read_replication_state().await?;
        let now_ns = self.vfs.clock().now_ns();
        let wal_interval_ns = self.effective_wal_ship_interval_ns();
        let wal_deadline = if idle_baseline {
            last_idle_header_check_ns
                .or(last_ship_ns)
                .unwrap_or(now_ns)
                .saturating_add(wal_interval_ns)
        } else {
            last_ship_ns
                .map(|ts| ts.saturating_add(wal_interval_ns))
                .unwrap_or_else(|| now_ns.saturating_add(wal_interval_ns))
        };
        let snapshot_deadline = if state.active_snap_gen == 0 || state.needs_full_snapshot {
            now_ns
        } else {
            last_snapshot_ns
                .map(|ts| ts.saturating_add(self.config.online_checkpoint_interval_ns))
                .unwrap_or(now_ns)
        };
        let deadline = wal_deadline.min(snapshot_deadline);
        let deadline = if deadline <= now_ns {
            now_ns.saturating_add(1_000_000)
        } else {
            deadline
        };
        Ok(Some(deadline))
    }

    async fn refresh_periodic_timer(
        &self,
        consecutive_refresh_errors: &mut u32,
    ) -> Option<tokio::time::Instant> {
        match self.next_background_wake_ns().await {
            Ok(Some(deadline_ns)) => {
                *consecutive_refresh_errors = 0;
                let now_ns = self.vfs.clock().now_ns();
                Some(volume_deadline_to_instant(now_ns, deadline_ns))
            }
            Ok(None) => {
                *consecutive_refresh_errors = 0;
                None
            }
            Err(err) => {
                let shift = (*consecutive_refresh_errors).min(10);
                let backoff = BG_ERROR_BACKOFF_MIN
                    .saturating_mul(1u32 << shift)
                    .min(BG_ERROR_BACKOFF_MAX);
                *consecutive_refresh_errors = (*consecutive_refresh_errors).saturating_add(1);
                tracing::warn!(
                    error = %err,
                    backoff_ms = backoff.as_millis() as u64,
                    "failed to compute next background replication wake deadline; scheduling retry"
                );
                Some(tokio::time::Instant::now() + backoff)
            }
        }
    }

    async fn should_bypass_pack_debounce(&self) -> bool {
        let Ok(wal_size) = self.current_wal_size().await else {
            return false;
        };
        let last_shipped_wal_size = self.runtime.lock().last_shipped_wal_size;
        wal_size >= self.config.online_checkpoint_wal_bytes
            || wal_size.saturating_sub(last_shipped_wal_size) >= self.config.wal_ship_growth_bytes
    }

    /// Return `true` iff any `DrainingGrace` (`packs.state = 2`) Pack in `meta.db` still requires
    /// snapshot rotation to unblock Pack GC Step 6 (`gc.rs` retained-snapshot barrier).
    ///
    /// Queries local `meta.db` first so truly idle Volumes with no `DrainingGrace` Packs incur
    /// zero remote network calls.
    async fn draining_pack_needs_snapshot_rotation(&self) -> Result<bool, ReplicatorError> {
        let vfs = self.vfs.clone();
        let Some(max_cutover_ns) =
            spawn_blocking_rep(move || Ok(vfs.meta_store().max_draining_cutover_commit_ns()?))
                .await?
        else {
            return Ok(false);
        };

        let epoch = self.lease_manager.local_epoch();
        let holder_id = self.lease_manager.local_holder_id();
        let snap_prefix = snapshots_prefix(epoch, holder_id);
        let paths =
            match with_remote_lane(RemoteLane::Background, self.remote.list(&snap_prefix)).await {
                Ok(p) => p,
                Err(RemoteError::NotFound(_)) => return Ok(true),
                Err(e) => return Err(ReplicatorError::Remote(e)),
            };

        let mut manifest_gens: BTreeSet<u64> = BTreeSet::new();
        let mut data_gens: BTreeSet<u64> = BTreeSet::new();
        for p in &paths {
            if let Some(g) = parse_snapshot_manifest_gen(epoch, holder_id, p) {
                manifest_gens.insert(g);
            } else if let Some(g) = parse_snapshot_data_gen(epoch, holder_id, p) {
                data_gens.insert(g);
            }
        }

        let complete_gens: Vec<u64> = manifest_gens.intersection(&data_gens).copied().collect();
        if complete_gens.is_empty() {
            return Ok(true);
        }

        let mut oldest_retained_snap_ts = i64::MAX;
        for snap_gen in &complete_gens {
            let manifest_path = snapshot_manifest_path(epoch, holder_id, *snap_gen);
            let raw =
                match with_remote_lane(RemoteLane::Background, self.remote.get(&manifest_path))
                    .await
                {
                    Ok(b) => b,
                    Err(RemoteError::NotFound(_)) => return Ok(true),
                    Err(e) => return Err(ReplicatorError::Remote(e)),
                };
            let manifest = SnapshotManifest::decrypt(&manifest_path, &raw, self.vfs.keys())?;
            oldest_retained_snap_ts = oldest_retained_snap_ts.min(manifest.created_at_ns);
        }

        // Exact complement of `gc.rs` Step 6: every retained snapshot in the current epoch/holder
        // must strictly post-date `cutover_commit_ns` (`oldest_retained_snap_ts > max_cutover_ns`).
        if max_cutover_ns >= oldest_retained_snap_ts {
            return Ok(true);
        }

        // Also ensure superseded older-epoch snapshots are rotated out if any remain.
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
            let mut old_m: BTreeSet<u64> = BTreeSet::new();
            let mut old_d: BTreeSet<u64> = BTreeSet::new();
            for p in &old_paths {
                if let Some(g) =
                    parse_snapshot_manifest_gen(old_lease.epoch, old_lease.holder_id, p)
                {
                    old_m.insert(g);
                } else if let Some(g) =
                    parse_snapshot_data_gen(old_lease.epoch, old_lease.holder_id, p)
                {
                    old_d.insert(g);
                }
            }
            if old_m.intersection(&old_d).next().is_some() {
                return Ok(true);
            }
        }

        Ok(false)
    }

    async fn run_pass(
        &self,
        force_ship: bool,
        lease_mode: LeaseCheckMode,
        allow_offline_checkpoint: bool,
    ) -> Result<(ReplicatorRunSummary, Option<(u64, Uuid)>), ReplicatorError> {
        self.ensure_not_fenced().await?;
        let mut summary = ReplicatorRunSummary::default();
        let now_ns = self.vfs.clock().now_ns();
        let state = self.read_replication_state().await?;
        let wal_size = self.current_wal_size().await?;

        let (
            last_ship_ns,
            last_snapshot_ns,
            last_snapshot_commit_batches,
            last_shipped_wal_size,
            idle_baseline,
            last_idle_header_check_ns,
            cached_wal_cursor,
        ) = {
            let rt = self.runtime.lock();
            (
                rt.last_ship_ns,
                rt.last_snapshot_ns,
                rt.last_snapshot_commit_batches,
                rt.last_shipped_wal_size,
                rt.idle_baseline,
                rt.last_idle_header_check_ns,
                rt.wal_cursor,
            )
        };

        let snapshot_interval_due = state.active_snap_gen > 0
            && last_snapshot_ns.is_some_and(|ts| {
                now_ns.saturating_sub(ts) >= self.config.online_checkpoint_interval_ns
            });
        let online_wal_threshold_hit = wal_size >= self.config.online_checkpoint_wal_bytes;
        let offline_wal_threshold_hit = wal_size >= self.config.offline_checkpoint_wal_bytes;

        // Unconditional snapshot triggers (ADR-0007): initial baseline, `needs_full_snapshot`,
        // and online WAL size threshold (`32 MiB`) are NEVER gated on idle detection.
        let unconditional_snapshot =
            state.needs_full_snapshot || state.active_snap_gen == 0 || online_wal_threshold_hit;

        let mut needs_snapshot = unconditional_snapshot;
        if !needs_snapshot && snapshot_interval_due {
            let current_commits = self.vfs.meta_store().commit_batches();
            let commits_changed = current_commits != last_snapshot_commit_batches;
            let has_wal_or_commit_activity =
                state.last_shipped_frame > 0 || wal_size > 0 || commits_changed;
            if has_wal_or_commit_activity || self.draining_pack_needs_snapshot_rotation().await? {
                needs_snapshot = true;
            } else {
                // Truly idle Volume with no `DrainingGrace` Pack needing rotation: skip the
                // 6-hour stop-the-world checkpoint + `.bsnap` upload and advance the window.
                let mut rt = self.runtime.lock();
                rt.last_snapshot_ns = Some(now_ns);
                rt.stats.snapshot_idle_skips += 1;
            }
        }

        if needs_snapshot {
            let mut checkpointed = false;
            let mut completed = false;
            let snap_lease_mode = match lease_mode {
                LeaseCheckMode::UncachedOrToken(tok) => LeaseCheckMode::UncachedOrToken(tok),
                LeaseCheckMode::Uncached | LeaseCheckMode::BurstCached => LeaseCheckMode::Uncached,
            };
            match self
                .run_online_checkpoint_and_snapshot(
                    snap_lease_mode,
                    &mut summary,
                    &mut checkpointed,
                    &mut completed,
                )
                .await
            {
                Ok(prune_target) => return Ok((summary, Some(prune_target))),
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
                        rt.wal_cursor = None;
                        summary.offline_checkpoint_performed = true;
                        return Ok((summary, None));
                    }
                    // Offline `>= 64 MiB` local checkpoint fallback (DESIGN.md §8):
                    // persist `needs_full_snapshot = 1` BEFORE touching `meta.db-wal`,
                    // run quiesced `wal_checkpoint(TRUNCATE)`, and leave `needs_full_snapshot = 1`
                    // so reconnect verifies Lease and ships a fresh full snapshot.
                    self.run_offline_local_checkpoint(&mut summary).await?;
                    return Ok((summary, None));
                }
                Err(err) => return Err(err),
            }
        }

        // Incremental `.bwal` cadence: profile-aware interval (`5s` local/S3, `10s` B2, `20s`
        // Google Drive), `2 MiB` WAL growth, Pack commit, flush, or unmount.
        let wal_ship_interval_ns = self.effective_wal_ship_interval_ns();
        let interval_due = last_ship_ns
            .map(|ts| now_ns.saturating_sub(ts) >= wal_ship_interval_ns)
            .unwrap_or(true);
        let growth_due =
            wal_size.saturating_sub(last_shipped_wal_size) >= self.config.wal_ship_growth_bytes;

        if !force_ship && !interval_due && !growth_due {
            return Ok((summary, None));
        }

        // Idle fast-path (ordinary periodic `tick()` only): when `commit_batches()`, WAL byte
        // length, and `local.db` replication cursor are all unchanged since the last completed
        // parse/ship (or snapshot), skip `fdatasync(meta.db-wal)` and WAL read/parse.
        // Retain a cheap 32-byte WAL-header salt/checksum check on the `wal_ship_interval_ns`
        // cadence so in-place WAL resets/salt changes still fail closed into full divergence
        // recovery, and never update `last_ship_ns` when skipping so the very next pass after a
        // new commit ships immediately.
        if !force_ship && let Some(baseline) = idle_baseline {
            let current_commits = self.vfs.meta_store().commit_batches();
            if baseline.matches(current_commits, wal_size, &state) {
                let header_check_due = last_idle_header_check_ns
                    .map(|ts| now_ns.saturating_sub(ts) >= wal_ship_interval_ns)
                    .unwrap_or(true);
                if !header_check_due {
                    self.runtime.lock().stats.wal_idle_skips += 1;
                    return Ok((summary, None));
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
                    return Ok((summary, None));
                }
                // Header mismatch/corruption/missing file: fall through to full path so existing
                // divergence handling runs unchanged.
                rt.wal_cursor = None;
            }
        }

        // Capture `commit_batches()` BEFORE `fsync_wal()` and WAL read/parse so any commit
        // arriving during fsync, read, parse, or upload invalidates the idle baseline and forces
        // a parse on the next pass.
        let pre_parse_commits = self.vfs.meta_store().commit_batches();

        // Mandatory pre-upload durability: `fdatasync(meta.db-wal)` on the writer thread returns
        // the exact `synced_len`, and we read strictly within `0..synced_len` so unsynced tail
        // frames written concurrently after `sync_data()` can NEVER be shipped or recorded in `local.db`.
        let vfs = self.vfs.clone();
        let state_for_parse = state;
        let read_out = spawn_blocking_rep(move || {
            read_and_parse_wal_blocking(&vfs, &state_for_parse, cached_wal_cursor)
        })
        .await?;

        {
            let mut rt = self.runtime.lock();
            rt.stats.wal_fsyncs += 1;
            if read_out.did_full_parse {
                rt.stats.wal_full_parses += 1;
            }
            if read_out.did_incremental_parse {
                rt.stats.wal_incremental_parses += 1;
            }
            rt.stats.wal_bytes_read = rt.stats.wal_bytes_read.saturating_add(read_out.bytes_read);
        }

        let synced_len = read_out.synced_len;
        let parsed_opt = match read_out.parse_res {
            Ok(p) => p,
            Err(_) if state.last_shipped_frame > 0 => {
                // Corrupt or unexpectedly reset WAL header after shipping frames -> force full snapshot.
                self.runtime.lock().wal_cursor = None;
                summary.wal_divergence_detected = true;
                self.persist_needs_full_snapshot(true).await?;
                let mut checkpointed = false;
                let mut completed = false;
                let prune_target = self
                    .run_online_checkpoint_and_snapshot(
                        LeaseCheckMode::Uncached,
                        &mut summary,
                        &mut checkpointed,
                        &mut completed,
                    )
                    .await?;
                return Ok((summary, Some(prune_target)));
            }
            Err(e) => return Err(e),
        };

        let Some(parsed) = parsed_opt else {
            if state.last_shipped_frame > 0 {
                // WAL vanished or truncated unexpectedly while we had shipped frames -> force full snapshot.
                self.runtime.lock().wal_cursor = None;
                summary.wal_divergence_detected = true;
                self.persist_needs_full_snapshot(true).await?;
                let mut checkpointed = false;
                let mut completed = false;
                let prune_target = self
                    .run_online_checkpoint_and_snapshot(
                        LeaseCheckMode::Uncached,
                        &mut summary,
                        &mut checkpointed,
                        &mut completed,
                    )
                    .await?;
                return Ok((summary, Some(prune_target)));
            }
            let mut rt = self.runtime.lock();
            rt.last_ship_ns = Some(now_ns);
            rt.last_shipped_wal_size = 0;
            rt.wal_cursor = None;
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
            return Ok((summary, None));
        };

        // Detect unexpected `(wal_salt1, wal_salt2)` mismatch or `mxFrame < last_shipped_frame`.
        if state.last_shipped_frame > 0
            && (parsed.header.salt1 != state.last_shipped_wal_salt1
                || parsed.header.salt2 != state.last_shipped_wal_salt2
                || parsed.mx_committed_frame < state.last_shipped_frame)
        {
            self.runtime.lock().wal_cursor = None;
            summary.wal_divergence_detected = true;
            self.persist_needs_full_snapshot(true).await?;
            let mut checkpointed = false;
            let mut completed = false;
            let prune_target = self
                .run_online_checkpoint_and_snapshot(
                    LeaseCheckMode::Uncached,
                    &mut summary,
                    &mut checkpointed,
                    &mut completed,
                )
                .await?;
            return Ok((summary, Some(prune_target)));
        }

        let header_identity = Some((
            parsed.header.checkpoint_seq,
            parsed.header.salt1,
            parsed.header.salt2,
        ));
        let final_cursor = parsed.to_cursor();

        if parsed.mx_committed_frame <= state.last_shipped_frame {
            let mut rt = self.runtime.lock();
            rt.last_ship_ns = Some(now_ns);
            rt.last_shipped_wal_size = synced_len;
            rt.wal_cursor = Some(final_cursor);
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
            return Ok((summary, None));
        }

        // Verify Lease BEFORE shipping `.bwal`.
        self.verify_lease(lease_mode).await?;

        let epoch = self.lease_manager.local_epoch();
        let holder_id = self.lease_manager.local_holder_id();
        let volume_id = self.vfs.meta_store().volume_id();
        let snap_gen = state.active_snap_gen;
        let initial_shipped_frame = state.last_shipped_frame;
        let parsed = Arc::new(parsed);
        let mut cur_bwal_seq = state.last_shipped_bwal_seq;
        let mut cur_last_shipped_frame = initial_shipped_frame;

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

                let skip = (base_shipped_frame - initial_shipped_frame) as usize;
                let page_size = parsed_for_encode.header.page_size as usize;
                let new_frames: Vec<WalFrame<'_>> = parsed_for_encode.new_frames[skip..]
                    .iter()
                    .map(|f| WalFrame {
                        frame_no: f.frame_no,
                        pgno: f.pgno,
                        db_size_after_commit: f.db_size_after_commit,
                        page_data: &parsed_for_encode.new_frames_buf
                            [f.page_offset..f.page_offset + page_size],
                    })
                    .collect();
                let (encrypted, dedup_pages) = encode_bwal_v2(
                    vfs.keys(),
                    &volume_id,
                    epoch,
                    &holder_id,
                    snap_gen,
                    bwal_seq,
                    &parsed_for_encode.header,
                    &new_frames,
                    parsed_for_encode.last_commit_db_size,
                    &parsed_for_encode.referenced_pack_ids,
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
            self.upload_with_retries(&remote_path, Bytes::from(encrypted_bwal))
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

            // Invalidate any stale cursor while advancing mid-loop; the exact terminal cursor
            // `final_cursor` is installed once all batches up to `mx_committed_frame` succeed.
            self.runtime.lock().wal_cursor = None;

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
            rt.wal_cursor = Some(final_cursor);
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

        Ok((summary, None))
    }

    /// Strict crash-safe online checkpoint + 1 MiB AEAD-framed `.bsnap` upload sequence (DESIGN.md §8):
    /// 1. Uncached Lease verification.
    /// 2. Allocate strictly monotonic `next_snap_gen = max(active_snap_gen, max_remote_snap_gen) + 1`.
    /// 3. Persist `needs_full_snapshot = 1` in `local.db` (`synchronous = FULL`) BEFORE touching WAL.
    /// 4. Unlocked `PRAGMA wal_checkpoint(PASSIVE)` pre-checkpoint followed by quiesced
    ///    `PRAGMA wal_checkpoint(TRUNCATE)` asserting `busy == 0 && log == checkpointed`.
    /// 5. Reset WAL shipping cursor in `local.db` (keeping `needs_full_snapshot = 1`).
    /// 6. Stream frozen `meta.db` in 1 MiB AEAD frames -> upload `.db.zst.enc`.
    /// 7. Upload AEAD-encrypted `.manifest.json.enc` ONLY AFTER `.db.zst.enc` lands.
    /// 8. Clear `needs_full_snapshot = 0` & advance `active_snap_gen` ONLY AFTER manifest lands.
    ///
    /// Returns `(epoch, holder_id)` so the caller can release `run_lock` before pruning older
    /// snapshot generations under `prune_lock` via [`Self::run_prune_unlocked`].
    async fn run_online_checkpoint_and_snapshot(
        &self,
        lease_mode: LeaseCheckMode,
        summary: &mut ReplicatorRunSummary,
        checkpointed: &mut bool,
        completed: &mut bool,
    ) -> Result<(u64, Uuid), ReplicatorError> {
        self.verify_lease(lease_mode).await?;

        let epoch = self.lease_manager.local_epoch();
        let holder_id = self.lease_manager.local_holder_id();
        let state = self.read_replication_state().await?;

        // Strictly monotonic `snap_gen`: inspect remote `snapshots/` under this epoch so a
        // crash between `.manifest.json.enc` PUT and `complete_snapshot` can NEVER overwrite a
        // live complete snapshot generation's `.db.zst.enc` in place.
        let max_remote_gen = self.max_remote_snap_gen(epoch, holder_id).await?;
        let next_snap_gen = state.active_snap_gen.max(max_remote_gen).saturating_add(1);

        // Step 1: Persist `needs_full_snapshot = 1` (`synchronous = FULL`) BEFORE touching
        // `meta.db-wal` (even before the unlocked `PASSIVE` pre-checkpoint, ADR-0007).
        self.persist_needs_full_snapshot(true).await?;

        // Step 2: Unlocked `PRAGMA wal_checkpoint(PASSIVE)` pre-checkpoint followed by quiesced
        // `PRAGMA wal_checkpoint(TRUNCATE)` asserting `busy == 0 && log == checkpointed`.
        // Step 3: Reset WAL cursor in `local.db` while keeping `needs_full_snapshot = 1`.
        // Capture `commit_batches()` before checkpointing so any commit landing during the
        // snapshot stream/upload forces a full WAL parse on the next eligible pass.
        let pre_checkpoint_commits = self.vfs.meta_store().commit_batches();
        let vfs = self.vfs.clone();
        let (checkpoint_ts_ns, referenced_pack_ids) =
            spawn_blocking_rep(move || checkpoint_truncate_and_reset_wal(&vfs, "online")).await?;
        *checkpointed = true;
        {
            let mut rt = self.runtime.lock();
            rt.idle_baseline = None;
            rt.last_idle_header_check_ns = None;
            rt.wal_cursor = None;
        }

        // Step 4: Stream frozen `meta.db` into 1 MiB AEAD frames (`wal_autocheckpoint = 0` + `run_lock`
        // keeps `meta.db` untouched while concurrent writes go into a fresh `meta.db-wal`).
        // Stamp `SnapshotManifest.created_at_ns` with the exact monotonic writer-thread
        // `checkpoint_ts_ns` so every snapshot is strictly totally ordered against Pack GC cutovers,
        // and embed AEAD-authenticated `referenced_pack_ids` captured at the exact checkpoint point.
        let volume_id = self.vfs.meta_store().volume_id();
        let vfs = self.vfs.clone();

        let encoded = spawn_blocking_rep(move || {
            encode_bsnap_from_file_with_pack_ids(
                vfs.meta_store().meta_db_path(),
                vfs.keys(),
                volume_id,
                epoch,
                holder_id,
                next_snap_gen,
                checkpoint_ts_ns,
                Some(referenced_pack_ids),
            )
        })
        .await?;

        // Step 5: Upload `.db.zst.enc` first, reusing exact encrypted buffer on retries.
        self.upload_with_retries(&encoded.data_path, Bytes::from(encoded.bsnap_bytes))
            .await?;

        // Step 6: Upload `.manifest.json.enc` ONLY AFTER `.db.zst.enc` is durable remotely.
        self.upload_with_retries(&encoded.manifest_path, Bytes::from(encoded.manifest_bytes))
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
            rt.last_snapshot_commit_batches = pre_checkpoint_commits;
            rt.last_ship_ns = Some(now_ns);
            rt.last_shipped_wal_size = 0;
            rt.wal_cursor = None;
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

        // Arm the prune latch whenever obsolete generations or superseded older-epoch snapshots
        // can exist (`next_snap_gen > retain` or `epoch > 1 && next_snap_gen >= retain`), so any
        // active `prune_lock` holder rescans before releasing `prune_lock` and `flush()`-triggered
        // snapshots are drained on the next tick without blocking `flush()` or adding wasted LISTs
        // on initial baseline snapshots.
        let retain = self.config.retain_snapshots.max(1) as u64;
        if next_snap_gen > retain || (epoch > 1 && next_snap_gen >= retain) {
            self.prune_pending.store(true, Ordering::Release);
        }
        summary.snapshot_uploaded = Some(next_snap_gen);
        Ok((epoch, holder_id))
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
            checkpoint_truncate_and_reset_wal(&vfs, "offline")?;
            Ok(())
        })
        .await?;
        {
            let mut rt = self.runtime.lock();
            rt.last_shipped_wal_size = 0;
            rt.idle_baseline = None;
            rt.last_idle_header_check_ns = None;
            rt.wal_cursor = None;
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

        let mut manifest_deletes: Vec<String> = Vec::new();
        let mut bwal_deletes: Vec<String> = Vec::new();
        let mut data_deletes: Vec<String> = Vec::new();
        let mut pruned_complete_count = 0usize;

        // Read the committed local `active_snap_gen` so unlocked pruning can NEVER delete the
        // currently active snapshot generation or anything newer than what is committed locally.
        let active_snap_gen = self.read_replication_state().await?.active_snap_gen;

        if complete_gens.len() > retain {
            let complete_vec: Vec<u64> = complete_gens.iter().copied().collect();
            let cutoff_idx = complete_vec.len() - retain;
            let oldest_retained = if active_snap_gen > 0 {
                complete_vec[cutoff_idx].min(active_snap_gen)
            } else {
                complete_vec[cutoff_idx]
            };
            let old_complete: Vec<u64> = complete_vec
                .iter()
                .copied()
                .filter(|&g| g < oldest_retained)
                .collect();
            pruned_complete_count += old_complete.len();

            let mut gens_to_delete: BTreeSet<u64> = old_complete.into_iter().collect();
            // Also sweep any incomplete `.db.zst.enc` or orphaned `.manifest.json.enc` older than the
            // oldest retained complete generation.
            for snap_gen in all_data_gens.union(&manifest_gens) {
                if *snap_gen < oldest_retained {
                    gens_to_delete.insert(*snap_gen);
                }
            }

            // Partition deletes into three strict sequential phases:
            //   1) `.manifest.json.enc` completes first (so `restore`/`gc` treat obsolete gens as incomplete),
            //   2) all `.bwal` files complete second,
            //   3) `.db.zst.enc` completes last (so interruption during phase 2 leaves `.db.zst.enc`
            //      discoverable under `snapshots/` to sweep any remaining `.bwal`s on retry).
            for &snap_gen in &gens_to_delete {
                if manifest_gens.contains(&snap_gen) {
                    manifest_deletes.push(snapshot_manifest_path(epoch, holder_id, snap_gen));
                }

                let wal_prefix = bwal_dir_prefix(epoch, holder_id, snap_gen);
                match with_remote_lane(RemoteLane::Background, self.remote.list(&wal_prefix)).await
                {
                    Ok(bwal_paths) => {
                        for p in bwal_paths {
                            if let Some(seq) = parse_bwal_seq(epoch, holder_id, snap_gen, &p) {
                                bwal_deletes
                                    .push(bwal_remote_path(epoch, holder_id, snap_gen, seq));
                            }
                        }
                    }
                    Err(RemoteError::NotFound(_)) => {}
                    Err(e) => return Err(ReplicatorError::Remote(e)),
                }

                if all_data_gens.contains(&snap_gen) {
                    data_deletes.push(snapshot_data_path(epoch, holder_id, snap_gen));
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
                    manifest_deletes.push(snapshot_manifest_path(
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
                                bwal_deletes.push(bwal_remote_path(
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
                if old_data_gens.contains(&snap_gen) {
                    data_deletes.push(snapshot_data_path(
                        old_lease.epoch,
                        old_lease.holder_id,
                        snap_gen,
                    ));
                }
            }
        }

        if manifest_deletes.is_empty() && bwal_deletes.is_empty() && data_deletes.is_empty() {
            return Ok(0);
        }

        for phase in [&manifest_deletes, &bwal_deletes, &data_deletes] {
            if phase.is_empty() {
                continue;
            }
            let refs: Vec<&str> = phase.iter().map(String::as_str).collect();
            self.lease_manager
                .delete_batch_checked(&refs)
                .await
                .map_err(map_lease_error)?;
        }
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

    async fn verify_lease(&self, mode: LeaseCheckMode) -> Result<(), ReplicatorError> {
        let res = match mode {
            LeaseCheckMode::Uncached => {
                self.lease_manager.verify_lease_uncached().await.map(|_| ())
            }
            LeaseCheckMode::UncachedOrToken(token) => {
                self.lease_manager
                    .verify_lease_uncached_or_reuse(token)
                    .await
            }
            LeaseCheckMode::BurstCached => self.lease_manager.verify_lease_for_upload().await,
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
        immutable_bytes: Bytes,
    ) -> Result<(), ReplicatorError> {
        let mut attempt = 0usize;
        let max_retries = self.config.max_upload_retries;

        loop {
            if attempt > 0 {
                self.verify_lease(LeaseCheckMode::Uncached).await?;
            }
            // `Bytes::clone()` is an O(1) refcount bump: retries reuse exact immutable bytes.
            let payload = immutable_bytes.clone();

            match with_remote_lane(
                RemoteLane::Background,
                self.remote.put_bytes(remote_path, payload),
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(err) if !err.is_transport_or_availability() => {
                    return Err(ReplicatorError::Remote(err));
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

fn volume_deadline_to_instant(now_ns: i64, deadline_ns: i64) -> tokio::time::Instant {
    let remaining_ns = deadline_ns.saturating_sub(now_ns).max(1) as u64;
    tokio::time::Instant::now() + Duration::from_nanos(remaining_ns)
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

fn checkpoint_truncate_and_reset_wal(
    vfs: &LocalVfs,
    mode: &str,
) -> Result<(i64, Vec<PackId>), ReplicatorError> {
    let cp = vfs.meta_store().checkpoint_truncate_quiesced()?;
    let pause = cp.exclusive_pause;
    vfs.metrics().record_wal_checkpoint_pause(pause);
    tracing::debug!(
        mode,
        pause_ms = pause.as_millis() as u64,
        checkpoint_ts_ns = cp.checkpoint_ts_ns,
        "WAL checkpoint truncate completed"
    );
    vfs.local_cache()
        .reset_wal_progress_keep_needs_snapshot(cp.checkpoint_ts_ns)?;
    sweep_wal_stage_dir(vfs.local_cache().data_dir());
    Ok((cp.checkpoint_ts_ns, cp.referenced_pack_ids))
}

#[cfg(test)]
mod trailing_wal_race_tests {
    use super::*;
    use crate::bpack::PackChunkEntry;
    use crate::clock::{Clock, ManualClock};
    use crate::crypto::{MasterKey, VolumeId, VolumeKeys};
    use crate::db::{init_local_db, init_meta_db};
    use crate::meta_store::{CommitPackRequest, collect_referenced_pack_ids_from_conn};
    use crate::vfs::{CasePolicy, OpenFlags, PrincipalId, ROOT_INODE, Vfs};

    fn apply_decoded_bwal_to_db(db_path: &Path, decoded: &DecodedBwal) {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(db_path)
            .unwrap();
        let ps = u64::from(decoded.page_size);
        for (pgno, page_data) in &decoded.pages {
            let offset = u64::from(*pgno - 1) * ps;
            f.seek(SeekFrom::Start(offset)).unwrap();
            f.write_all(page_data).unwrap();
        }
        f.set_len(u64::from(decoded.db_size_after_commit) * ps)
            .unwrap();
    }

    #[test]
    fn fsync_wal_with_pack_refs_caps_read_against_trailing_wal_commit_pack_race() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("vol");
        fs::create_dir_all(&data_dir).unwrap();

        let volume_id = VolumeId::new_v4();
        let holder_id = Uuid::new_v4();
        let master = MasterKey::generate();
        let keys = VolumeKeys::derive(&master, &volume_id);
        let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
        let owner = PrincipalId {
            uid: 1000,
            gid: 1000,
        };

        drop(
            init_meta_db(
                &data_dir.join("meta.db"),
                volume_id,
                CasePolicy::Sensitive,
                clock.now_ns(),
                true,
            )
            .unwrap(),
        );
        drop(init_local_db(&data_dir.join("local.db"), holder_id, clock.now_ns()).unwrap());

        let snap_copy = tmp.path().join("snap_copy.db");
        let p_base = PackId::new_v7_at_ns(clock.now_ns());
        let p_wal1 = PackId::new_v7_at_ns(clock.now_ns() + 1_000);
        let p_race = PackId::new_v7_at_ns(clock.now_ns() + 2_000);

        // 1. Seed `p_base` into a clean checkpointed baseline snapshot copy, then commit `p_wal1`
        //    into `meta.db-wal`.
        let wal_path = data_dir.join("meta.db-wal");
        {
            let vfs = LocalVfs::open_with_keys(&data_dir, keys.clone(), clock.clone()).unwrap();
            let (attr0, open0) = vfs
                .create(
                    ROOT_INODE,
                    b"base.bin",
                    0o644,
                    OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
                    owner,
                )
                .unwrap();
            vfs.write(open0.fh, 0, &[0x11u8; 8192]).unwrap();
            vfs.release(open0.fh).unwrap();
            let base_cids: Vec<_> = vfs
                .meta_store()
                .read_extents(attr0.inode)
                .unwrap()
                .into_iter()
                .filter_map(|e| e.chunk_id)
                .collect();
            vfs.meta_store()
                .commit_pack(CommitPackRequest {
                    pack_id: p_base,
                    created_epoch: 1,
                    total_bytes: 8192,
                    payload_raw_bytes: 8192,
                    created_at_ns: clock.now_ns(),
                    entries: base_cids
                        .into_iter()
                        .map(|cid| PackChunkEntry {
                            chunk_id: cid,
                            pack_offset: 32,
                            pack_enc_len: 8200,
                            raw_len: 8192,
                            compression: 0,
                        })
                        .collect(),
                })
                .unwrap();
            vfs.meta_store().checkpoint_truncate_quiesced().unwrap();
            fs::copy(data_dir.join("meta.db"), &snap_copy).unwrap();

            let (attr1, open1) = vfs
                .create(
                    ROOT_INODE,
                    b"wal1.bin",
                    0o644,
                    OpenFlags(OpenFlags::READ.0 | OpenFlags::WRITE.0),
                    owner,
                )
                .unwrap();
            vfs.write(open1.fh, 0, &[0x22u8; 8192]).unwrap();
            vfs.release(open1.fh).unwrap();
            let wal1_cids: Vec<_> = vfs
                .meta_store()
                .read_extents(attr1.inode)
                .unwrap()
                .into_iter()
                .filter_map(|e| e.chunk_id)
                .collect();
            vfs.meta_store()
                .commit_pack(CommitPackRequest {
                    pack_id: p_wal1,
                    created_epoch: 1,
                    total_bytes: 8192,
                    payload_raw_bytes: 8192,
                    created_at_ns: clock.now_ns() + 1_000,
                    entries: wal1_cids
                        .into_iter()
                        .map(|cid| PackChunkEntry {
                            chunk_id: cid,
                            pack_offset: 32,
                            pack_enc_len: 8200,
                            raw_len: 8192,
                            compression: 0,
                        })
                        .collect(),
                })
                .unwrap();
        }

        // 2. Append 24 uncommitted trailing frames (zeroed, matching a pre-allocated / rolled-back
        //    WAL tail under `PERSIST_WAL = 1`) so `st_size > committed_end` even after any
        //    mount-time reconciliation commits.
        let committed_wal_before = fs::read(&wal_path).unwrap();
        let parsed_before = parse_sqlite_wal(&committed_wal_before).unwrap().unwrap();
        let frame_stride = WAL_FRAME_HEADER_SIZE + parsed_before.header.page_size as usize;
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(&vec![0u8; 24 * frame_stride]).unwrap();
            f.sync_data().unwrap();
        }

        // 3. Reopen `LocalVfs`, call `fsync_wal_with_pack_refs()`, and THEN inject a concurrent
        //    `CommitPack(p_race)` right before reading `meta.db-wal`. SQLite overwrites the
        //    trailing frames IN-PLACE strictly inside `0..wal_file_len`.
        let vfs = LocalVfs::open_with_keys(&data_dir, keys.clone(), clock.clone()).unwrap();
        let wal_after_open = fs::read(&wal_path).unwrap();
        let parsed_after_open = parse_sqlite_wal(&wal_after_open).unwrap().unwrap();
        let expected_committed_end = WAL_HEADER_SIZE as u64
            + (parsed_after_open.mx_committed_frame as u64) * frame_stride as u64;

        let (wal_file_len, committed_end, pack_refs_before) =
            vfs.meta_store().fsync_wal_with_pack_refs().unwrap();
        assert_eq!(committed_end, Some(expected_committed_end));
        assert!(
            expected_committed_end < wal_file_len,
            "trailing uncommitted WAL bytes must make wal_file_len > committed_end"
        );
        assert!(pack_refs_before.contains(&p_base));
        assert!(pack_refs_before.contains(&p_wal1));
        assert!(!pack_refs_before.contains(&p_race));

        // Concurrent `CommitPack(p_race)` lands right after `fsync_wal_with_pack_refs()`!
        vfs.meta_store()
            .commit_pack(CommitPackRequest {
                pack_id: p_race,
                created_epoch: 1,
                total_bytes: 4096,
                payload_raw_bytes: 4096,
                created_at_ns: clock.now_ns() + 2_000,
                entries: Vec::new(),
            })
            .unwrap();

        // Prove the race is real: reading the uncapped `0..wal_file_len` slice WOULD observe
        // `p_race`'s frames written in-place beyond `parsed_after_open.mx_committed_frame`.
        let uncapped_bytes = fs::read(&wal_path).unwrap();
        assert!(uncapped_bytes.len() as u64 <= wal_file_len);
        let uncapped_parsed = parse_sqlite_wal(&uncapped_bytes[..wal_file_len as usize])
            .unwrap()
            .unwrap();
        assert!(
            uncapped_parsed.mx_committed_frame > parsed_after_open.mx_committed_frame,
            "concurrent CommitPack must have overwritten trailing frames in-place inside 0..wal_file_len"
        );

        // 4. Production capped reader MUST stop strictly at `committed_end`, so `.bwal` v2 #1
        //    never includes `p_race` in its pages without including `p_race` in `referenced_pack_ids`.
        let init_state = LocalReplicationState {
            needs_full_snapshot: false,
            active_snap_gen: 1,
            last_shipped_bwal_seq: 0,
            last_shipped_frame: 0,
            last_shipped_wal_salt1: 0,
            last_shipped_wal_salt2: 0,
            last_checkpoint_ts_ns: 0,
        };
        let out1 = read_wal_capped_blocking(
            &wal_path,
            wal_file_len,
            committed_end,
            &init_state,
            None,
            pack_refs_before.clone(),
        )
        .unwrap();
        assert_eq!(out1.synced_len, wal_file_len);
        let parsed1 = out1.parse_res.unwrap().unwrap();
        assert_eq!(
            parsed1.mx_committed_frame,
            parsed_after_open.mx_committed_frame
        );

        let page_size = parsed1.header.page_size as usize;
        let frames1: Vec<WalFrame<'_>> = parsed1
            .new_frames
            .iter()
            .map(|f| WalFrame {
                frame_no: f.frame_no,
                pgno: f.pgno,
                db_size_after_commit: f.db_size_after_commit,
                page_data: &parsed1.new_frames_buf[f.page_offset..f.page_offset + page_size],
            })
            .collect();
        let (bwal1_bytes, _) = encode_bwal_v2(
            &keys,
            &volume_id,
            1,
            &holder_id,
            1,
            1,
            &parsed1.header,
            &frames1,
            parsed1.last_commit_db_size,
            &parsed1.referenced_pack_ids,
        )
        .unwrap();
        let dec1 = decode_bwal(&keys, &volume_id, 1, &holder_id, 1, 1, &bwal1_bytes).unwrap();
        apply_decoded_bwal_to_db(&snap_copy, &dec1);
        let replayed1 = {
            let conn = rusqlite::Connection::open_with_flags(
                &snap_copy,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            collect_referenced_pack_ids_from_conn(&conn).unwrap()
        };
        assert!(
            !replayed1.contains(&p_race),
            "p_race must NOT leak into .bwal v2 #1 pages when absent from referenced_pack_ids"
        );
        assert_eq!(dec1.referenced_pack_ids, Some(replayed1));

        // 5. The subsequent `fsync_wal_with_pack_refs()` + incremental read captures `p_race`
        //    in BOTH `.bwal` v2 #2's replayed pages AND its authenticated `referenced_pack_ids`.
        let cursor1 = parsed1.to_cursor();
        let state2 = LocalReplicationState {
            last_shipped_bwal_seq: 1,
            last_shipped_frame: parsed1.mx_committed_frame,
            last_shipped_wal_salt1: parsed1.header.salt1,
            last_shipped_wal_salt2: parsed1.header.salt2,
            ..init_state
        };
        let (wal_file_len2, committed_end2, pack_refs2) =
            vfs.meta_store().fsync_wal_with_pack_refs().unwrap();
        assert!(pack_refs2.contains(&p_race));
        let out2 = read_wal_capped_blocking(
            &wal_path,
            wal_file_len2,
            committed_end2,
            &state2,
            Some(cursor1),
            pack_refs2,
        )
        .unwrap();
        let parsed2 = out2.parse_res.unwrap().unwrap();
        assert_eq!(
            parsed2.mx_committed_frame,
            uncapped_parsed.mx_committed_frame
        );
        let frames2: Vec<WalFrame<'_>> = parsed2
            .new_frames
            .iter()
            .map(|f| WalFrame {
                frame_no: f.frame_no,
                pgno: f.pgno,
                db_size_after_commit: f.db_size_after_commit,
                page_data: &parsed2.new_frames_buf[f.page_offset..f.page_offset + page_size],
            })
            .collect();
        let (bwal2_bytes, _) = encode_bwal_v2(
            &keys,
            &volume_id,
            1,
            &holder_id,
            1,
            2,
            &parsed2.header,
            &frames2,
            parsed2.last_commit_db_size,
            &parsed2.referenced_pack_ids,
        )
        .unwrap();
        let dec2 = decode_bwal(&keys, &volume_id, 1, &holder_id, 1, 2, &bwal2_bytes).unwrap();
        apply_decoded_bwal_to_db(&snap_copy, &dec2);
        let replayed2 = {
            let conn = rusqlite::Connection::open_with_flags(
                &snap_copy,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            collect_referenced_pack_ids_from_conn(&conn).unwrap()
        };
        assert!(replayed2.contains(&p_race));
        assert_eq!(dec2.referenced_pack_ids, Some(replayed2));
    }

    #[tokio::test]
    async fn upload_with_retries_fails_fast_on_non_transport_errors_and_retries_transient() {
        use crate::config::KeyStoreConfig;
        use crate::init::{InitOptions, init_volume};
        use crate::keystore::{InMemoryKeyStore, KeyStore};
        use crate::remote::{FaultInjectingRemoteStore, OpenDalRemoteStore};

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
        let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let remote = Arc::new(FaultInjectingRemoteStore::new(inner));
        let keystore = InMemoryKeyStore::new();

        let init = init_volume(
            InitOptions {
                name: "rep-retry".to_string(),
                remote_uri: "memory://".to_string(),
                config_dir: Some(tmp.path().join("config")),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: true,
                key_store_config: KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                tls_policy: None,
            },
            remote.as_ref(),
            Some(&keystore),
            clock.as_ref(),
        )
        .await
        .unwrap();
        let master = keystore.load_master_key(&init.volume_id).unwrap();
        let keys = VolumeKeys::derive(&master, &init.volume_id);
        let vfs =
            Arc::new(LocalVfs::open_with_keys(&data_dir, keys.clone(), clock.clone()).unwrap());
        let lm = Arc::new(
            LeaseManager::open(
                &data_dir,
                remote.clone(),
                init.volume_id,
                keys.clone(),
                clock.clone(),
            )
            .unwrap(),
        );
        let rep = Replicator::new(
            vfs,
            remote.clone(),
            lm,
            ReplicatorConfig {
                max_upload_retries: 3,
                retry_base_backoff: Duration::ZERO,
                ..ReplicatorConfig::default()
            },
        );

        let non_retryable = [
            RemoteError::InvalidGrant("revoked".into()),
            RemoteError::PermissionDenied("forbidden".into()),
            RemoteError::NotFound("missing".into()),
            RemoteError::Permanent("quota".into()),
            RemoteError::AlreadyExists("dup".into()),
            RemoteError::Unsupported("nope".into()),
        ];
        for err in non_retryable {
            remote.reset_counts();
            remote.queue_put_errors([err]);
            let res = rep
                .upload_with_retries("meta/epochs/000001/test.bwal", Bytes::from_static(b"data"))
                .await;
            assert!(res.is_err());
            assert_eq!(
                remote.counts().put,
                1,
                "non-transport RemoteError must fail fast on attempt 1 without retries"
            );
        }

        // Transient transport/rate-limit errors must retry and succeed once remote recovers.
        remote.reset_counts();
        remote.queue_put_errors([
            RemoteError::Backend("transient 503".into()),
            RemoteError::RateLimited {
                message: "429".into(),
                retry_after_secs: Some(1),
            },
        ]);
        rep.upload_with_retries("meta/epochs/000001/test.bwal", Bytes::from_static(b"data"))
            .await
            .expect("transient errors must retry until success");
        assert_eq!(remote.counts().put, 3);
    }

    #[tokio::test]
    async fn refresh_periodic_timer_schedules_backoff_on_local_db_error_and_recovers() {
        use crate::config::KeyStoreConfig;
        use crate::init::{InitOptions, init_volume};
        use crate::keystore::{InMemoryKeyStore, KeyStore};
        use crate::remote::OpenDalRemoteStore;

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000_000_000));
        let remote = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let keystore = InMemoryKeyStore::new();

        let init = init_volume(
            InitOptions {
                name: "rep-timer".to_string(),
                remote_uri: "memory://".to_string(),
                config_dir: Some(tmp.path().join("config")),
                data_dir: Some(data_dir.clone()),
                case_policy: CasePolicy::Sensitive,
                allow_spotlight: true,
                key_store_config: KeyStoreConfig::Env,
                s3_endpoint: None,
                s3_region: None,
                gdrive_account: None,
                tls_policy: None,
            },
            remote.as_ref(),
            Some(&keystore),
            clock.as_ref(),
        )
        .await
        .unwrap();
        let master = keystore.load_master_key(&init.volume_id).unwrap();
        let keys = VolumeKeys::derive(&master, &init.volume_id);
        let vfs =
            Arc::new(LocalVfs::open_with_keys(&data_dir, keys.clone(), clock.clone()).unwrap());
        let lm = Arc::new(
            LeaseManager::open(
                &data_dir,
                remote.clone(),
                init.volume_id,
                keys.clone(),
                clock.clone(),
            )
            .unwrap(),
        );
        let rep = Replicator::new(vfs, remote, lm, ReplicatorConfig::default());

        // Temporarily rename `local_state` so `read_replication_state()` fails with a SQLite error.
        let conn = crate::db::open_local_db(&data_dir.join("local.db")).unwrap();
        conn.execute_batch("ALTER TABLE local_state RENAME TO local_state_hidden;")
            .unwrap();

        let mut errs = 0u32;
        let t1 = rep.refresh_periodic_timer(&mut errs).await;
        assert!(
            t1.is_some(),
            "local DB error must schedule a retry timer instead of killing the periodic loop"
        );
        assert_eq!(errs, 1);

        let before_t2 = tokio::time::Instant::now();
        let t2 = rep.refresh_periodic_timer(&mut errs).await.unwrap();
        assert_eq!(errs, 2);
        assert!(
            t2.saturating_duration_since(before_t2) >= BG_ERROR_BACKOFF_MIN,
            "repeated refresh errors must back off"
        );

        // Restore `local_state` and verify error counter resets cleanly on recovery.
        conn.execute_batch("ALTER TABLE local_state_hidden RENAME TO local_state;")
            .unwrap();
        let recovered = rep.refresh_periodic_timer(&mut errs).await;
        assert!(recovered.is_some());
        assert_eq!(errs, 0);
    }
}

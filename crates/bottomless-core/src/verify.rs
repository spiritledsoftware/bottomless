//! Remote integrity auditing for `bottomless verify [--full]` (DESIGN.md §4, §7, §10).
//!
//! Checks:
//! 1. `meta/volume.json` exists, parses, matches `volume_id`, and passes constant-time
//!    `key_check_tag` MAC verification (`VolumeManifest::verify`).
//! 2. Remote `Lease` state under `meta/leases/`: AEAD-verifies all Lease records, identifies the
//!    deterministic winner `(epoch, holder_id)`, compares against `local.db`, and reports `fenced`.
//! 3. Metadata & remote `Pack` existence: verifies every non-null `file_extents.chunk_id` exists
//!    in `chunks` with `pack_id IS NOT NULL`, and checks remote existence via a single
//!    `list("packs/")` call (falling back to `exists()` only for `<= 2` `Pack`s or unsupported
//!    backends).
//! 4. With `full = true`: skips `exists()` and downloads every referenced `.bpack` with bounded
//!    concurrency (`4..=8`), verifying header/trailer/footer AAD and every live `Chunk`'s
//!    XChaCha20-Poly1305 AEAD tag, bounded decompression, and keyed BLAKE3 `ChunkId` digest.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use futures::StreamExt;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bpack::{
    COMPRESSION_NONE, COMPRESSION_ZSTD, PackId, decode_chunk_record, decode_pack_footer,
    pack_remote_path,
};
use crate::crypto::{ChunkId, VolumeId, VolumeKeys};
use crate::lease::{list_verified_leases, read_local_lease_state_readonly, select_lease_winner};
use crate::manifest::{MANIFEST_REMOTE_PATH, VolumeManifest};
use crate::meta_store::PACK_STATE_DRAINING_GRACE;
use crate::remote::{RemoteError, RemoteLane, RemoteStore, with_remote_lane};

/// Errors returned when `verify_volume` cannot open local metadata or encounters a fatal setup failure.
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("sqlite error opening meta.db: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("local Lease state error: {0}")]
    Lease(#[from] crate::lease::LeaseError),
    #[error("blocking task join error: {0}")]
    Join(String),
}

/// Structured integrity audit report returned by [`verify_volume`] and `bottomless verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub manifest_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_error: Option<String>,
    pub lease_ok: bool,
    pub lease_local_epoch: u64,
    pub lease_local_holder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_winner_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_winner_holder: Option<String>,
    pub lease_fenced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_error: Option<String>,
    pub extents_checked: u64,
    pub dangling_extents: u64,
    pub packs_checked: u64,
    pub missing_packs: Vec<String>,
    pub full_scan: bool,
    pub chunks_verified: u64,
    pub bytes_verified: u64,
    pub corrupt_packs: Vec<String>,
    pub corrupt_chunks: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
struct LiveChunkMeta {
    chunk_id: ChunkId,
    pack_offset: u64,
    pack_enc_len: u32,
    raw_len: u32,
    compression: u8,
}

#[derive(Debug)]
struct MetaAuditSnapshot {
    extents_checked: u64,
    dangling_extents: u64,
    /// Distinct Packs referenced by live chunks: `pack_id -> created_epoch`.
    referenced_packs: BTreeMap<PackId, u64>,
    /// Live packed chunks grouped by `pack_id`.
    chunks_by_pack: HashMap<PackId, Vec<LiveChunkMeta>>,
    /// Any structural metadata anomalies (e.g. chunk pointing to missing `packs` row).
    meta_errors: Vec<String>,
}

/// Run a full or metadata+HEAD integrity audit against a Volume's local `meta.db`/`local.db`
/// and its remote object store.
pub async fn verify_volume(
    data_dir: &Path,
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
    full: bool,
) -> Result<VerifyReport, VerifyError> {
    let local_db_path = data_dir.join("local.db");
    let local_lease =
        tokio::task::spawn_blocking(move || read_local_lease_state_readonly(&local_db_path))
            .await
            .map_err(|e| VerifyError::Join(e.to_string()))??;

    let mut report = VerifyReport {
        ok: false,
        manifest_ok: false,
        manifest_error: None,
        lease_ok: false,
        lease_local_epoch: local_lease.lease_epoch,
        lease_local_holder: local_lease.lease_holder_id.to_string(),
        lease_winner_epoch: None,
        lease_winner_holder: None,
        lease_fenced: local_lease.lease_fenced,
        lease_error: None,
        extents_checked: 0,
        dangling_extents: 0,
        packs_checked: 0,
        missing_packs: Vec::new(),
        full_scan: full,
        chunks_verified: 0,
        bytes_verified: 0,
        corrupt_packs: Vec::new(),
        corrupt_chunks: Vec::new(),
        errors: Vec::new(),
    };

    // 1. Verify `meta/volume.json` exists, parses, matches `volume_id`, and passes MAC check.
    match with_remote_lane(RemoteLane::Foreground, remote.get(MANIFEST_REMOTE_PATH)).await {
        Ok(raw) => match serde_json::from_slice::<VolumeManifest>(&raw) {
            Ok(manifest) => {
                if manifest.volume_id != volume_id {
                    let msg = format!(
                        "remote volume_id {} does not match local volume_id {}",
                        manifest.volume_id, volume_id
                    );
                    report.manifest_error = Some(msg.clone());
                    report.errors.push(format!("manifest: {msg}"));
                } else if let Err(err) = manifest.verify(keys) {
                    let msg = err.to_string();
                    report.manifest_error = Some(msg.clone());
                    report.errors.push(format!("manifest: {msg}"));
                } else {
                    report.manifest_ok = true;
                }
            }
            Err(err) => {
                let msg = format!("invalid manifest JSON: {err}");
                report.manifest_error = Some(msg.clone());
                report.errors.push(format!("manifest: {msg}"));
            }
        },
        Err(err) => {
            let msg = format!("failed to download {MANIFEST_REMOTE_PATH}: {err}");
            report.manifest_error = Some(msg.clone());
            report.errors.push(format!("manifest: {msg}"));
        }
    }

    // 2. Verify remote `Lease` records under `meta/leases/` and compare against `local.db`.
    match list_verified_leases(remote, volume_id, keys).await {
        Ok(records) => match select_lease_winner(&records) {
            Some(winner) => {
                report.lease_winner_epoch = Some(winner.epoch);
                report.lease_winner_holder = Some(winner.holder_id.to_string());
                let remote_fenced = winner.epoch != local_lease.lease_epoch
                    || winner.holder_id != local_lease.lease_holder_id;
                report.lease_fenced = local_lease.lease_fenced || remote_fenced;
                if report.lease_fenced {
                    report.lease_ok = false;
                    let msg = format!(
                        "local Lease (epoch={}, holder={}, local_fenced={}) is fenced by remote winner (epoch={}, holder={})",
                        local_lease.lease_epoch,
                        local_lease.lease_holder_id,
                        local_lease.lease_fenced,
                        winner.epoch,
                        winner.holder_id
                    );
                    report.lease_error = Some(msg.clone());
                    report.errors.push(format!("lease: {msg}"));
                } else {
                    report.lease_ok = true;
                }
            }
            None => {
                let msg = "no valid AEAD-authenticated Lease records found under meta/leases/"
                    .to_string();
                report.lease_error = Some(msg.clone());
                report.errors.push(format!("lease: {msg}"));
            }
        },
        Err(err) => {
            let msg = err.to_string();
            report.lease_error = Some(msg.clone());
            report.errors.push(format!("lease: {msg}"));
        }
    }

    // 3. Inspect `meta.db` read-only for extent->chunk invariants and live Pack references.
    let meta_db_path = data_dir.join("meta.db");
    let snapshot = tokio::task::spawn_blocking(move || audit_meta_db(&meta_db_path))
        .await
        .map_err(|e| VerifyError::Join(e.to_string()))??;

    report.extents_checked = snapshot.extents_checked;
    report.dangling_extents = snapshot.dangling_extents;
    if snapshot.dangling_extents > 0 {
        report.errors.push(format!(
            "found {} dangling file_extents rows missing packed chunks",
            snapshot.dangling_extents
        ));
    }
    report.errors.extend(snapshot.meta_errors);

    // 4. Verify remote existence of every referenced Pack, and if `full`, download & verify
    //    `.bpack` header/trailer/footer + every live Chunk AEAD + BLAKE3 digest with bounded
    //    concurrency (skipping `exists()`).
    if !full {
        verify_packs_metadata_only(remote, &snapshot.referenced_packs, &mut report).await;
    } else {
        verify_packs_full(
            remote,
            keys,
            &snapshot.referenced_packs,
            &snapshot.chunks_by_pack,
            &mut report,
        )
        .await?;
    }

    report.ok = report.manifest_ok
        && report.lease_ok
        && !report.lease_fenced
        && report.dangling_extents == 0
        && report.missing_packs.is_empty()
        && report.corrupt_packs.is_empty()
        && report.corrupt_chunks.is_empty()
        && report.errors.is_empty();

    Ok(report)
}

async fn verify_packs_metadata_only(
    remote: &dyn RemoteStore,
    referenced_packs: &BTreeMap<PackId, u64>,
    report: &mut VerifyReport,
) {
    if referenced_packs.is_empty() {
        return;
    }

    if referenced_packs.len() > 2 {
        match with_remote_lane(RemoteLane::Foreground, remote.list("packs/")).await {
            Ok(entries) => {
                let existing: HashSet<String> = entries
                    .into_iter()
                    .map(|p| p.trim_start_matches('/').to_string())
                    .collect();
                for (pack_id, created_epoch) in referenced_packs {
                    report.packs_checked += 1;
                    let path = pack_remote_path(*created_epoch, *pack_id);
                    if !existing.contains(&path) {
                        report.missing_packs.push(path.clone());
                        report.errors.push(format!("missing remote Pack '{path}'"));
                    }
                }
                return;
            }
            Err(RemoteError::NotFound(_)) => {
                for (pack_id, created_epoch) in referenced_packs {
                    report.packs_checked += 1;
                    let path = pack_remote_path(*created_epoch, *pack_id);
                    report.missing_packs.push(path.clone());
                    report.errors.push(format!("missing remote Pack '{path}'"));
                }
                return;
            }
            Err(RemoteError::Unsupported(_)) => {
                // Fall back to per-Pack `exists()` below.
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("failed to list remote Packs under 'packs/': {err}"));
                return;
            }
        }
    }

    for (pack_id, created_epoch) in referenced_packs {
        let path = pack_remote_path(*created_epoch, *pack_id);
        match with_remote_lane(RemoteLane::Foreground, remote.exists(&path)).await {
            Ok(true) => {
                report.packs_checked += 1;
            }
            Ok(false) | Err(RemoteError::NotFound(_)) => {
                report.packs_checked += 1;
                report.missing_packs.push(path.clone());
                report.errors.push(format!("missing remote Pack '{path}'"));
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("failed to stat remote Pack '{path}': {err}"));
            }
        }
    }
}

enum PackFullResult {
    Missing {
        path: String,
    },
    DownloadError {
        path: String,
        err: RemoteError,
    },
    Checked {
        path: String,
        outcome: PackVerifyOutcome,
    },
}

async fn verify_packs_full(
    remote: &dyn RemoteStore,
    keys: &VolumeKeys,
    referenced_packs: &BTreeMap<PackId, u64>,
    chunks_by_pack: &HashMap<PackId, Vec<LiveChunkMeta>>,
    report: &mut VerifyReport,
) -> Result<(), VerifyError> {
    if referenced_packs.is_empty() {
        return Ok(());
    }

    let concurrency = remote.profile().max_hydrates.clamp(1, 8);
    let tasks: Vec<(usize, PackId, String, Vec<LiveChunkMeta>)> = referenced_packs
        .iter()
        .enumerate()
        .map(|(idx, (pack_id, created_epoch))| {
            let path = pack_remote_path(*created_epoch, *pack_id);
            let live_chunks = chunks_by_pack.get(pack_id).cloned().unwrap_or_default();
            (idx, *pack_id, path, live_chunks)
        })
        .collect();

    let mut results: Vec<(usize, PackFullResult)> = Vec::with_capacity(tasks.len());
    let mut stream = futures::stream::iter(tasks)
        .map(|(idx, pack_id, path, live_chunks)| async move {
            let pack_bytes = match with_remote_lane(RemoteLane::Foreground, remote.get(&path)).await
            {
                Ok(b) => b,
                Err(RemoteError::NotFound(_)) => {
                    return Ok::<(usize, PackFullResult), VerifyError>((
                        idx,
                        PackFullResult::Missing { path },
                    ));
                }
                Err(err) => {
                    return Ok((idx, PackFullResult::DownloadError { path, err }));
                }
            };

            let keys_clone = keys.clone();
            let path_clone = path.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                verify_pack_bytes(&keys_clone, pack_id, &path_clone, &pack_bytes, &live_chunks)
            })
            .await
            .map_err(|e| VerifyError::Join(e.to_string()))?;

            Ok((idx, PackFullResult::Checked { path, outcome }))
        })
        .buffer_unordered(concurrency);

    while let Some(res) = stream.next().await {
        results.push(res?);
    }

    // Fold in deterministic `PackId` order regardless of download completion order.
    results.sort_by_key(|(idx, _)| *idx);
    for (_, res) in results {
        match res {
            PackFullResult::Missing { path } => {
                report.packs_checked += 1;
                report.missing_packs.push(path.clone());
                report.errors.push(format!("missing remote Pack '{path}'"));
            }
            PackFullResult::DownloadError { path, err } => {
                report
                    .errors
                    .push(format!("failed to download remote Pack '{path}': {err}"));
            }
            PackFullResult::Checked { path, outcome } => {
                report.packs_checked += 1;
                report.chunks_verified += outcome.chunks_verified;
                report.bytes_verified =
                    report.bytes_verified.saturating_add(outcome.bytes_verified);
                if outcome.pack_corrupt {
                    report.corrupt_packs.push(path);
                }
                report.corrupt_chunks.extend(outcome.corrupt_chunks);
                report.errors.extend(outcome.errors);
            }
        }
    }

    Ok(())
}

#[derive(Default)]
struct PackVerifyOutcome {
    pack_corrupt: bool,
    chunks_verified: u64,
    bytes_verified: u64,
    corrupt_chunks: Vec<String>,
    errors: Vec<String>,
}

fn verify_pack_bytes(
    keys: &VolumeKeys,
    expected_pack_id: PackId,
    path: &str,
    pack_bytes: &[u8],
    live_chunks: &[LiveChunkMeta],
) -> PackVerifyOutcome {
    let mut out = PackVerifyOutcome::default();

    let index = match decode_pack_footer(keys, pack_bytes) {
        Ok(idx) => idx,
        Err(err) => {
            out.pack_corrupt = true;
            out.errors.push(format!(
                "corrupt .bpack header/trailer/footer in '{path}': {err}"
            ));
            return out;
        }
    };

    if index.pack_id != expected_pack_id {
        out.pack_corrupt = true;
        out.errors.push(format!(
            "pack_id mismatch in '{path}': header has {}, expected {}",
            index.pack_id, expected_pack_id
        ));
        return out;
    }

    // Index authenticated footer entries before verifying individual chunks so any chunk whose
    // metadata disagrees with the footer is counted ONLY in `corrupt_chunks` (never `chunks_verified`).
    let footer_map: HashMap<ChunkId, (u64, u32, u32, u8)> = index
        .entries
        .iter()
        .map(|e| {
            (
                e.chunk_id,
                (e.pack_offset, e.pack_enc_len, e.raw_len, e.compression),
            )
        })
        .collect();

    for chunk in live_chunks {
        let footer_matches = matches!(
            footer_map.get(&chunk.chunk_id),
            Some(&(off, enc_len, raw_len, comp))
                if off == chunk.pack_offset
                    && enc_len == chunk.pack_enc_len
                    && raw_len == chunk.raw_len
                    && comp == chunk.compression
        );
        if !footer_matches {
            let hex_id = chunk.chunk_id.to_hex();
            out.corrupt_chunks.push(hex_id.clone());
            out.errors.push(format!(
                "chunk {hex_id} metadata in meta.db disagrees with authenticated footer in '{path}'"
            ));
            continue;
        }

        let start = chunk.pack_offset as usize;
        let end = match start.checked_add(chunk.pack_enc_len as usize) {
            Some(e) if e <= pack_bytes.len() => e,
            _ => {
                out.corrupt_chunks.push(chunk.chunk_id.to_hex());
                out.errors.push(format!(
                    "chunk {} range [{}..+{}) out of bounds for Pack '{path}' (len {})",
                    chunk.chunk_id.to_hex(),
                    chunk.pack_offset,
                    chunk.pack_enc_len,
                    pack_bytes.len()
                ));
                continue;
            }
        };

        let record = &pack_bytes[start..end];
        match decode_chunk_record(
            keys,
            expected_pack_id,
            chunk.chunk_id,
            chunk.pack_offset,
            record,
        ) {
            Ok(plaintext) => {
                if plaintext.len() != chunk.raw_len as usize {
                    out.corrupt_chunks.push(chunk.chunk_id.to_hex());
                    out.errors.push(format!(
                        "chunk {} raw_len mismatch in '{path}': meta={}, decoded={}",
                        chunk.chunk_id.to_hex(),
                        chunk.raw_len,
                        plaintext.len()
                    ));
                } else {
                    out.chunks_verified += 1;
                    out.bytes_verified = out.bytes_verified.saturating_add(plaintext.len() as u64);
                }
            }
            Err(err) => {
                out.corrupt_chunks.push(chunk.chunk_id.to_hex());
                out.errors.push(format!(
                    "chunk {} failed AEAD/BLAKE3 verification in '{path}': {err}",
                    chunk.chunk_id.to_hex()
                ));
            }
        }
    }

    out
}

fn audit_meta_db(meta_db_path: &Path) -> Result<MetaAuditSnapshot, VerifyError> {
    let conn = Connection::open_with_flags(
        meta_db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(5_000))?;

    // Run all audit queries inside a single read transaction for snapshot consistency against live mounts.
    let tx = conn.unchecked_transaction()?;

    let extents_checked: i64 = tx.query_row(
        "SELECT COUNT(*) FROM file_extents WHERE chunk_id IS NOT NULL",
        [],
        |r| r.get(0),
    )?;

    let dangling_extents: i64 = tx.query_row(
        "SELECT COUNT(*)
         FROM file_extents fe
         LEFT JOIN chunks c ON c.chunk_id = fe.chunk_id
         WHERE fe.chunk_id IS NOT NULL
           AND (c.chunk_id IS NULL OR c.pack_id IS NULL OR c.refcount <= 0)",
        [],
        |r| r.get(0),
    )?;

    let dangling_pending_extents: i64 = tx.query_row(
        "SELECT COUNT(*)
         FROM pending_file_extents pfe
         LEFT JOIN chunks c ON c.chunk_id = pfe.chunk_id
         WHERE pfe.chunk_id IS NOT NULL
           AND (c.chunk_id IS NULL OR c.refcount <= 0)",
        [],
        |r| r.get(0),
    )?;

    let mut meta_errors = Vec::new();
    if dangling_pending_extents > 0 {
        meta_errors.push(format!(
            "found {dangling_pending_extents} dangling pending_file_extents rows missing live chunks"
        ));
    }
    let mut referenced_packs: BTreeMap<PackId, u64> = BTreeMap::new();
    let mut chunks_by_pack: HashMap<PackId, Vec<LiveChunkMeta>> = HashMap::new();

    // Check every live packed chunk (`refcount > 0 AND pack_id IS NOT NULL`) has a matching `packs`
    // row and is not pointing into a `DrainingGrace` (`state = 2`) Pack.
    let mut stmt = tx.prepare(
        "SELECT c.chunk_id, c.pack_id, p.created_epoch, p.state, c.pack_offset, c.pack_enc_len,
                c.raw_len, c.compression
         FROM chunks c
         LEFT JOIN packs p ON p.pack_id = c.pack_id
         WHERE c.refcount > 0 AND c.pack_id IS NOT NULL",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, i64>(7)?,
        ))
    })?;

    for row in rows {
        let (cid_blob, pid_blob, epoch_opt, state_opt, off_opt, enc_opt, raw_len, comp) = row?;
        let Ok(cid_arr): Result<[u8; 32], _> = cid_blob.try_into() else {
            meta_errors.push("invalid chunk_id byte length in chunks table".into());
            continue;
        };
        let chunk_id = ChunkId::from_bytes(cid_arr);
        let Ok(pid_arr): Result<[u8; 16], _> = pid_blob.try_into() else {
            meta_errors.push(format!(
                "invalid pack_id byte length for chunk {}",
                chunk_id.to_hex()
            ));
            continue;
        };
        let pack_id = PackId::from_bytes(pid_arr);

        let Some(created_epoch_i64) = epoch_opt else {
            meta_errors.push(format!(
                "live chunk {} references missing Pack {} in packs table",
                chunk_id.to_hex(),
                pack_id.to_hex()
            ));
            continue;
        };
        if state_opt == Some(PACK_STATE_DRAINING_GRACE) {
            meta_errors.push(format!(
                "live chunk {} references DrainingGrace Pack {} in packs table",
                chunk_id.to_hex(),
                pack_id.to_hex()
            ));
        }
        let (Some(pack_offset_i64), Some(pack_enc_len_i64)) = (off_opt, enc_opt) else {
            meta_errors.push(format!(
                "live packed chunk {} is missing pack_offset/pack_enc_len",
                chunk_id.to_hex()
            ));
            continue;
        };

        let Ok(created_epoch) = u64::try_from(created_epoch_i64) else {
            meta_errors.push(format!(
                "live chunk {} references Pack {} with invalid negative created_epoch {created_epoch_i64}",
                chunk_id.to_hex(),
                pack_id.to_hex()
            ));
            continue;
        };
        let Ok(pack_offset) = u64::try_from(pack_offset_i64) else {
            meta_errors.push(format!(
                "live chunk {} has invalid negative pack_offset {pack_offset_i64}",
                chunk_id.to_hex()
            ));
            continue;
        };
        let Ok(pack_enc_len) = u32::try_from(pack_enc_len_i64) else {
            meta_errors.push(format!(
                "live chunk {} has out-of-range pack_enc_len {pack_enc_len_i64}",
                chunk_id.to_hex()
            ));
            continue;
        };
        let Ok(raw_len) = u32::try_from(raw_len) else {
            meta_errors.push(format!(
                "live chunk {} has out-of-range raw_len {raw_len}",
                chunk_id.to_hex()
            ));
            continue;
        };
        let Ok(compression) = u8::try_from(comp) else {
            meta_errors.push(format!(
                "live chunk {} has out-of-range compression {comp}",
                chunk_id.to_hex()
            ));
            continue;
        };
        if !matches!(compression, COMPRESSION_NONE | COMPRESSION_ZSTD) {
            meta_errors.push(format!(
                "live chunk {} has unsupported compression {compression}",
                chunk_id.to_hex()
            ));
            continue;
        }

        referenced_packs.insert(pack_id, created_epoch);
        chunks_by_pack
            .entry(pack_id)
            .or_default()
            .push(LiveChunkMeta {
                chunk_id,
                pack_offset,
                pack_enc_len,
                raw_len,
                compression,
            });
    }
    drop(stmt);
    tx.finish()?;

    Ok(MetaAuditSnapshot {
        extents_checked: extents_checked.max(0) as u64,
        dangling_extents: dangling_extents.max(0) as u64,
        referenced_packs,
        chunks_by_pack,
        meta_errors,
    })
}

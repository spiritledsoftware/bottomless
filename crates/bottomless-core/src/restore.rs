//! Crash-safe `bottomless restore` workflow and transactional `restore_reconcile(meta.db)`
//! (DESIGN.md §4, §7, §8).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::config::{
    AppConfig, ConfigError, KeyStoreConfig, PlatformPaths, VolumeConfig, validate_volume_name,
};
use crate::crypto::{CryptoError, MasterKey, VolumeId, VolumeKeys};
use crate::db::{DbError, open_local_db, open_meta_db};
use crate::keystore::{EnvKeyStore, KeyStore, KeyStoreError};
use crate::lease::{
    DEFAULT_LEASE_SETTLE_WINDOW, LeaseError, acquire_next_epoch, list_verified_leases,
};
use crate::manifest::{MANIFEST_REMOTE_PATH, ManifestError, VolumeManifest};
use crate::meta_store::collect_referenced_pack_ids_from_conn;
use crate::remote::{RemoteError, RemoteLane, RemoteStore, with_remote_lane};
use crate::replicator::{
    DecodedBwal, ReplicatorError, SnapshotManifest, bwal_dir_prefix, bwal_remote_path,
    decode_bsnap, decode_bwal, encode_bsnap_from_file_with_pack_ids, parse_bwal_seq,
    parse_snapshot_data_gen, parse_snapshot_manifest_gen, snapshot_data_path,
    snapshot_manifest_path, snapshots_prefix,
};
use crate::tls::TlsPolicy;
use crate::vfs::{NodeKind, ROOT_INODE};

const LOCAL_DATA_SUBDIRS: [&str; 4] = ["chunks", "tmp", "work", "wal_stage"];
const BASELINE_UPLOAD_MAX_RETRIES: usize = 3;
const BASELINE_UPLOAD_RETRY_BACKOFF: Duration = Duration::from_millis(100);
const MAX_COALESCE_WRITE_BYTES: usize = 4 * 1024 * 1024;

/// Errors returned by [`restore_volume`] and [`restore_reconcile`].
#[derive(Debug, Error)]
pub enum RestoreError {
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
    #[error("remote storage error: {0}")]
    Remote(#[from] RemoteError),
    #[error("keystore error: {0}")]
    KeyStore(#[from] KeyStoreError),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("lease error: {0}")]
    Lease(#[from] LeaseError),
    #[error("replication codec error: {0}")]
    Replicator(#[from] ReplicatorError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("target data directory '{0}' already contains existing meta.db or local.db")]
    TargetDataDirNotEmpty(PathBuf),
    #[error("no complete authenticated snapshot found under meta/epochs/")]
    NoCompleteSnapshot,
    #[error("snapshot manifest metadata mismatch: {0}")]
    SnapshotManifestMismatch(String),
    #[error(
        ".bwal sequence gap detected: expected {expected:010}.bwal, found {found:010}.bwal (pass --allow-partial-wal to stop replay at the gap)"
    )]
    WalSequenceGap { expected: u64, found: u64 },
    #[error("invalid .bwal replay continuity: {0}")]
    InvalidWalContinuity(String),
    #[error("recovered meta.db failed PRAGMA quick_check: {0}")]
    QuickCheckFailed(String),
    #[error(
        "baseline snapshot checkpoint incomplete: busy={busy}, log={log}, checkpointed={checkpointed}"
    )]
    CheckpointIncomplete {
        busy: i64,
        log: i64,
        checkpointed: i64,
    },
}

/// Options for [`restore_volume`].
#[derive(Clone)]
pub struct RestoreOptions {
    pub name: String,
    pub remote_uri: String,
    pub config_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub key_store_config: KeyStoreConfig,
    /// Optional explicit Bech32m `bkey1...` recovery key (zeroized on drop; falls back to
    /// `keystore` / `BOTTOMLESS_RECOVERY_KEY`).
    pub recovery_key: Option<Zeroizing<String>>,
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub gdrive_account: Option<String>,
    pub tls_policy: Option<TlsPolicy>,
    /// If `false` (default), any `.bwal` sequence gap fails loud. If `true`, stops WAL replay at the gap.
    pub allow_partial_wal: bool,
    /// Settle window for Lease acquisition on backends without conditional PUTs (default `2s`).
    pub settle_window: Duration,
}

impl fmt::Debug for RestoreOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreOptions")
            .field("name", &self.name)
            .field("remote_uri", &self.remote_uri)
            .field("config_dir", &self.config_dir)
            .field("data_dir", &self.data_dir)
            .field("key_store_config", &self.key_store_config)
            .field(
                "recovery_key",
                &self.recovery_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_region", &self.s3_region)
            .field("gdrive_account", &self.gdrive_account)
            .field("tls_policy", &self.tls_policy)
            .field("allow_partial_wal", &self.allow_partial_wal)
            .field("settle_window", &self.settle_window)
            .finish()
    }
}

impl RestoreOptions {
    pub fn new(name: impl Into<String>, remote_uri: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            remote_uri: remote_uri.into(),
            config_dir: None,
            data_dir: None,
            key_store_config: KeyStoreConfig::Keychain,
            recovery_key: None,
            s3_endpoint: None,
            s3_region: None,
            gdrive_account: None,
            tls_policy: None,
            allow_partial_wal: false,
            settle_window: DEFAULT_LEASE_SETTLE_WINDOW,
        }
    }

    /// Supply an explicit Bech32m `bkey1...` recovery key (wrapped in [`Zeroizing`]).
    pub fn with_recovery_key(mut self, key: impl Into<String>) -> Self {
        self.recovery_key = Some(Zeroizing::new(key.into()));
        self
    }
}

/// Summary of transactional [`restore_reconcile`] cleanup on `meta.db`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RestoreReconcileReport {
    pub rolled_back_inodes: usize,
    pub dropped_pending_extents: usize,
    pub deleted_unpacked_chunks: usize,
    pub unlinked_uncommitted_paths: Vec<String>,
    pub swept_unlinked_inodes: usize,
}

/// Full summary returned by [`restore_volume`].
#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub name: String,
    pub volume_id: VolumeId,
    pub new_epoch: u64,
    pub new_holder_id: Uuid,
    pub source_epoch: u64,
    pub source_holder_id: Uuid,
    pub source_snap_gen: u64,
    pub replayed_bwals: usize,
    pub wal_gap_stopped_at: Option<u64>,
    pub baseline_snap_gen: u64,
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub manifest: VolumeManifest,
    pub reconcile: RestoreReconcileReport,
}

/// Execute transactional `restore_reconcile(meta.db)` in a single atomic `BEGIN IMMEDIATE ... COMMIT`
/// transaction per `DESIGN.md` §8:
/// 1. Roll back all `has_pending = 1` and unsealed (`size != committed_size`) inodes to `committed_*`,
///    leaving `inline_payloads` and `file_extents` intact.
/// 2. Drop all `pending_file_extents`, decrementing `chunks.refcount` / `pinned_refcount` for
///    dropped pending chunk refs, and delete all unpacked chunks (`chunks WHERE pack_id IS NULL`).
/// 3. Unlink brand-new never-committed live files (`ever_committed = 0 AND nlink > 0`) and report
///    their paths.
/// 4. Sweep all `nlink = 0` open-unlinked inodes cleanly.
/// 5. Reconcile `packs.live_chunks` / `packs.live_raw_bytes` and `inodes.nlink` consistency.
pub fn restore_reconcile(conn: &mut Connection) -> Result<RestoreReconcileReport, RestoreError> {
    let mut report = RestoreReconcileReport::default();

    conn.execute_batch("BEGIN IMMEDIATE")?;
    let res: Result<(), RestoreError> = (|| {
        // 1. Roll back all `has_pending = 1` AND unsealed (`size != committed_size`) inodes to `committed_*`.
        report.rolled_back_inodes = conn.execute(
            "UPDATE inodes
             SET size = committed_size,
                 mtime_ns = committed_mtime_ns,
                 has_pending = 0,
                 pending_size = 0,
                 pending_mtime_ns = 0,
                 pending_generation = 0
             WHERE has_pending != 0 OR size != committed_size",
            [],
        )?;

        // 2. Collect chunk refs from `pending_file_extents`, drop all pending extents,
        //    decrement `chunks.refcount` / `pinned_refcount`, and delete unpacked chunks.
        let pending_refs: Vec<(Vec<u8>, i64)> = {
            let mut stmt = conn.prepare(
                "SELECT p.chunk_id, COALESCE(i.pin_count, 0)
                 FROM pending_file_extents p
                 LEFT JOIN inodes i ON i.inode = p.inode
                 WHERE p.chunk_id IS NOT NULL",
            )?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        report.dropped_pending_extents = conn.execute("DELETE FROM pending_file_extents", [])?;

        decrement_chunk_refs(conn, &pending_refs)?;

        report.deleted_unpacked_chunks =
            conn.execute("DELETE FROM chunks WHERE pack_id IS NULL", [])?;

        // 3. Unlink brand-new never-committed live files (`ever_committed = 0 AND nlink > 0`)
        //    and collect their paths before sweeping `nlink = 0` open-unlinked inodes.
        let uncommitted_inodes: Vec<(i64, i64)> = {
            let mut stmt = conn.prepare(
                "SELECT inode, pin_count FROM inodes
                 WHERE ever_committed = 0 AND nlink > 0
                 ORDER BY inode ASC",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        for (inode_id, pin_count) in uncommitted_inodes {
            let paths = resolve_inode_paths(conn, inode_id)?;
            if paths.is_empty() {
                report
                    .unlinked_uncommitted_paths
                    .push(format!("<inode:{inode_id}>"));
            } else {
                report.unlinked_uncommitted_paths.extend(paths);
            }
            delete_inode_rows(conn, inode_id, pin_count)?;
        }
        report.unlinked_uncommitted_paths.sort();

        // 4. Sweep all `nlink = 0` open-unlinked inodes cleanly.
        let unlinked_inodes: Vec<(i64, i64)> = {
            let mut stmt = conn.prepare(
                "SELECT inode, pin_count FROM inodes WHERE nlink = 0 ORDER BY inode ASC",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        for (inode_id, pin_count) in unlinked_inodes {
            delete_inode_rows(conn, inode_id, pin_count)?;
            report.swept_unlinked_inodes += 1;
        }

        // 5. Delete any zero-refcount chunks and reconcile `packs.live_chunks` / `packs.live_raw_bytes`
        //    and `inodes.nlink` counts cleanly.
        conn.execute("DELETE FROM chunks WHERE refcount <= 0", [])?;

        conn.execute(
            "UPDATE packs
             SET live_chunks = COALESCE((SELECT COUNT(*) FROM chunks c WHERE c.pack_id = packs.pack_id), 0),
                 live_raw_bytes = COALESCE((SELECT SUM(c.raw_len) FROM chunks c WHERE c.pack_id = packs.pack_id), 0)",
            [],
        )?;

        // Reconcile directory `nlink` (2 + child directory dentries) and non-directory `nlink` (dentry count).
        let dir_kind = NodeKind::Directory.as_db_i64();
        conn.execute(
            "UPDATE inodes
             SET nlink = 2 + COALESCE((
                 SELECT COUNT(*) FROM dentries d
                 WHERE d.parent_inode = inodes.inode AND d.child_kind = ?1
             ), 0)
             WHERE kind = ?1",
            params![dir_kind],
        )?;
        conn.execute(
            "UPDATE inodes
             SET nlink = COALESCE((
                 SELECT COUNT(*) FROM dentries d WHERE d.child_inode = inodes.inode
             ), 0)
             WHERE kind != ?1",
            params![dir_kind],
        )?;

        Ok(())
    })();

    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(report)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

fn decrement_chunk_refs(conn: &Connection, refs: &[(Vec<u8>, i64)]) -> Result<(), RestoreError> {
    if refs.is_empty() {
        return Ok(());
    }
    let mut stmt = conn.prepare_cached(
        "UPDATE chunks
         SET refcount = refcount - 1,
             pinned_refcount = MAX(0, pinned_refcount - ?2)
         WHERE chunk_id = ?1",
    )?;
    for (chunk_id, pin_count) in refs {
        let pin_delta: i64 = if *pin_count > 0 { 1 } else { 0 };
        stmt.execute(params![chunk_id.as_slice(), pin_delta])?;
    }
    Ok(())
}

fn delete_inode_rows(conn: &Connection, inode_id: i64, pin_count: i64) -> Result<(), RestoreError> {
    let ext_refs: Vec<(Vec<u8>, i64)> = {
        let mut stmt = conn.prepare_cached(
            "SELECT chunk_id FROM file_extents WHERE inode = ?1 AND chunk_id IS NOT NULL",
        )?;
        let rows = stmt.query_map([inode_id], |r| Ok((r.get::<_, Vec<u8>>(0)?, pin_count)))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    decrement_chunk_refs(conn, &ext_refs)?;

    conn.execute("DELETE FROM dentries WHERE child_inode = ?1", [inode_id])?;
    conn.execute("DELETE FROM xattrs WHERE inode = ?1", [inode_id])?;
    conn.execute("DELETE FROM inline_payloads WHERE inode = ?1", [inode_id])?;
    conn.execute("DELETE FROM symlinks WHERE inode = ?1", [inode_id])?;
    conn.execute("DELETE FROM file_extents WHERE inode = ?1", [inode_id])?;
    conn.execute("DELETE FROM pins WHERE inode = ?1", [inode_id])?;
    conn.execute(
        "DELETE FROM pending_pin_propagations WHERE root_inode = ?1",
        [inode_id],
    )?;
    conn.execute("DELETE FROM inodes WHERE inode = ?1", [inode_id])?;
    Ok(())
}

/// Reconstruct all POSIX paths for `inode_id` by walking `dentries` up to `ROOT_INODE` (`1`).
fn resolve_inode_paths(conn: &Connection, inode_id: i64) -> Result<Vec<String>, RestoreError> {
    let direct_parents: Vec<(i64, String)> = {
        let mut stmt = conn.prepare_cached(
            "SELECT parent_inode, name FROM dentries WHERE child_inode = ?1 ORDER BY cookie ASC",
        )?;
        let rows = stmt.query_map([inode_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    let mut parent_stmt = conn.prepare_cached(
        "SELECT parent_inode, name FROM dentries WHERE child_inode = ?1 ORDER BY cookie ASC LIMIT 1",
    )?;

    let mut out = Vec::with_capacity(direct_parents.len());
    for (mut parent, name) in direct_parents {
        let mut path_components = vec![name];
        let mut depth = 0usize;
        while parent != ROOT_INODE.0 as i64 && depth < 1024 {
            let next: Option<(i64, String)> = parent_stmt
                .query_row([parent], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            match next {
                Some((gp, pname)) => {
                    path_components.push(pname);
                    parent = gp;
                }
                None => break,
            }
            depth += 1;
        }
        path_components.reverse();
        out.push(format!("/{}", path_components.join("/")));
    }
    Ok(out)
}

/// End-to-end crash-safe `bottomless restore` workflow (`DESIGN.md` §8):
/// 1. Load & verify `meta/volume.json` (`key_check_tag` MAC).
/// 2. Acquire `new_epoch = max_seen_epoch + 1` via [`acquire_next_epoch`].
/// 3. Discover the highest complete snapshot generation across `meta/epochs/`.
/// 4. Hydrate & verify `.manifest.json.enc` + `.db.zst.enc` (BLAKE3 digest + per-frame AEAD AAD + `is_eof == 1`).
/// 5. Replay contiguous `.bwal` batches (failing loud on sequence gaps unless `allow_partial_wal`).
/// 6. Run `PRAGMA quick_check` asserting `"ok"`.
/// 7. Execute transactional [`restore_reconcile`].
/// 8. Initialize fresh `local.db`, upload baseline `<new_epoch>` snapshot, and register Volume in `config.toml`.
pub async fn restore_volume(
    opts: RestoreOptions,
    remote: &dyn RemoteStore,
    keystore: Option<&dyn KeyStore>,
    clock: &dyn Clock,
) -> Result<RestoreReport, RestoreError> {
    validate_volume_name(&opts.name)?;

    let paths = PlatformPaths::resolve(opts.config_dir.clone(), None)?;
    let config_path = paths.config_file();
    let mut app_config = AppConfig::load(&config_path)?;
    if app_config.volumes.contains_key(&opts.name) {
        return Err(ConfigError::DuplicateVolume(opts.name).into());
    }

    let data_dir = paths.volume_data_dir(&opts.name, opts.data_dir.as_deref());
    if data_dir.join("meta.db").exists() || data_dir.join("local.db").exists() {
        return Err(RestoreError::TargetDataDirNotEmpty(data_dir));
    }

    // 1. Load & verify `meta/volume.json`.
    let raw_manifest =
        with_remote_lane(RemoteLane::Foreground, remote.get(MANIFEST_REMOTE_PATH)).await?;
    let manifest: VolumeManifest =
        serde_json::from_slice(&raw_manifest).map_err(ManifestError::from)?;

    let master_key = resolve_master_key(&opts, keystore, &manifest.volume_id)?;
    let keys = VolumeKeys::derive(&master_key, &manifest.volume_id);
    manifest.verify(&keys)?;

    // 2. Acquire `new_epoch = max_seen_epoch + 1` (respecting `.claim` / `2s` settle window / Contention).
    let new_holder_id = Uuid::new_v4();
    let new_lease = acquire_next_epoch(
        remote,
        manifest.volume_id,
        &keys,
        new_holder_id,
        clock,
        opts.settle_window,
    )
    .await?;
    let new_epoch = new_lease.epoch;

    // 3. Discover highest complete snapshot generation across verified prior epochs.
    let (source_epoch, source_holder_id, source_snap_gen, snap_manifest) =
        discover_latest_complete_snapshot(remote, manifest.volume_id, &keys, new_epoch).await?;

    // 4. Download & verify `.db.zst.enc` against `snap_manifest` (digest + per-frame AEAD + `is_eof == 1`).
    let snap_data_path = snapshot_data_path(source_epoch, source_holder_id, source_snap_gen);
    let bsnap_bytes = with_remote_lane(RemoteLane::Foreground, remote.get(&snap_data_path)).await?;

    let data_dir_preexisted = data_dir.exists();
    let restore_res: Result<RestoreReport, RestoreError> = async {
        // Offload `.bsnap` decode, directory setup, stale sidecar removal, and atomic `meta.db`
        // write in parallel with listing `.bwal` objects under `wal/<snap_gen:012>/`.
        let meta_db_path = data_dir.join("meta.db");
        let setup_data_dir = data_dir.clone();
        let setup_meta_path = meta_db_path.clone();
        let setup_keys = keys.clone();
        let setup_manifest = snap_manifest.clone();
        let decode_fut = spawn_blocking_restore(move || {
            let recovered_db_bytes = decode_bsnap(&bsnap_bytes, &setup_manifest, &setup_keys)?;
            fs::create_dir_all(&setup_data_dir)?;
            for sub in LOCAL_DATA_SUBDIRS {
                fs::create_dir_all(setup_data_dir.join(sub))?;
            }
            remove_stale_db_sidecars(&setup_data_dir);
            write_file_atomic(&setup_meta_path, &recovered_db_bytes)?;
            read_sqlite_header_page_size(&setup_meta_path)
        });
        let wal_prefix = bwal_dir_prefix(source_epoch, source_holder_id, source_snap_gen);
        let list_wal_fut = async {
            match with_remote_lane(RemoteLane::Foreground, remote.list(&wal_prefix)).await {
                Ok(paths) => Ok(paths),
                Err(RemoteError::NotFound(_)) => Ok(Vec::new()),
                Err(e) => Err(RestoreError::Remote(e)),
            }
        };
        let (decode_res, list_wal_res) = tokio::join!(decode_fut, list_wal_fut);
        let db_page_size = decode_res?;
        let wal_paths = list_wal_res?;

        // 5. Prefetch and replay contiguous `.bwal` files strictly in ascending sequence order
        //    over one `meta.db` handle with coalesced adjacent writes and a single final `sync_data()`.
        let (replayed_bwals, wal_gap_stopped_at) = replay_bwals(
            remote,
            wal_paths,
            &meta_db_path,
            db_page_size,
            &keys,
            manifest.volume_id,
            source_epoch,
            source_holder_id,
            source_snap_gen,
            opts.allow_partial_wal,
        )
        .await?;

        // 6–8. Offload `PRAGMA quick_check`, transactional `restore_reconcile`, clean checkpoint,
        //      fresh `local.db` initialization, and baseline `<new_epoch>` snapshot encoding.
        let now_ns = clock.now_ns();
        let local_db_path = data_dir.join("local.db");
        let baseline_snap_gen = 1u64;
        let rec_meta_path = meta_db_path.clone();
        let rec_local_path = local_db_path.clone();
        let rec_keys = keys.clone();
        let rec_volume_id = manifest.volume_id;

        let (reconcile, baseline) = spawn_blocking_restore(move || {
            let mut meta_conn = open_meta_db(&rec_meta_path)?;
            verify_quick_check(&meta_conn)?;
            let reconcile = restore_reconcile(&mut meta_conn)?;

            // Flush reconciled state into `meta.db` and truncate WAL cleanly before baseline snapshot.
            let (busy, log, checkpointed): (i64, i64, i64) =
                meta_conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            if busy != 0 || log != checkpointed {
                return Err(RestoreError::CheckpointIncomplete {
                    busy,
                    log,
                    checkpointed,
                });
            }
            let baseline_pack_ids = collect_referenced_pack_ids_from_conn(&meta_conn)?;
            drop(meta_conn);

            init_restored_local_db(&rec_local_path, new_epoch, new_holder_id, now_ns)?;
            let baseline = encode_bsnap_from_file_with_pack_ids(
                &rec_meta_path,
                &rec_keys,
                rec_volume_id,
                new_epoch,
                new_holder_id,
                baseline_snap_gen,
                now_ns,
                Some(baseline_pack_ids),
            )?;
            Ok((reconcile, baseline))
        })
        .await?;

        // Upload baseline `<new_epoch>` snapshot with immutable-buffer retries on Foreground lane.
        upload_foreground_with_retries(
            remote,
            &baseline.data_path,
            Bytes::from(baseline.bsnap_bytes),
        )
        .await?;
        upload_foreground_with_retries(
            remote,
            &baseline.manifest_path,
            Bytes::from(baseline.manifest_bytes),
        )
        .await?;

        // Mark baseline snapshot complete in `local.db` (`PRAGMA synchronous = FULL`) ONLY AFTER
        // `.manifest.json.enc` is durable remotely.
        let done_local_path = local_db_path.clone();
        spawn_blocking_restore(move || {
            let local_conn = open_local_db(&done_local_path)?;
            local_conn.execute(
                "UPDATE local_state
                 SET needs_full_snapshot = 0,
                     active_snap_gen = ?1,
                     last_shipped_bwal_seq = 0,
                     last_shipped_frame = 0,
                     last_shipped_wal_salt1 = 0,
                     last_shipped_wal_salt2 = 0
                 WHERE id = 1",
                params![baseline_snap_gen as i64],
            )?;
            Ok(())
        })
        .await?;

        // Persist master key into writable KeyStore (if provided).
        if let Some(ks) = keystore {
            match ks.store_master_key(&manifest.volume_id, &master_key) {
                Ok(()) | Err(KeyStoreError::ReadOnly) => {}
                Err(e) => return Err(RestoreError::KeyStore(e)),
            }
        }

        // Register restored Volume in `config.toml` (zero secrets).
        app_config.volumes.insert(
            opts.name.clone(),
            VolumeConfig {
                volume_id: manifest.volume_id,
                remote_uri: opts.remote_uri.clone(),
                data_dir: data_dir.clone(),
                case_policy: manifest.case_policy,
                key_store: opts.key_store_config.clone(),
                s3_endpoint: opts.s3_endpoint.clone(),
                s3_region: opts.s3_region.clone(),
                gdrive_account: opts.gdrive_account.clone(),
                default_backend: None,
                tls_policy: opts.tls_policy,
                hydration: None,
                redirects: Vec::new(),
            },
        );
        app_config.save(&config_path)?;

        Ok(RestoreReport {
            name: opts.name.clone(),
            volume_id: manifest.volume_id,
            new_epoch,
            new_holder_id,
            source_epoch,
            source_holder_id,
            source_snap_gen,
            replayed_bwals,
            wal_gap_stopped_at,
            baseline_snap_gen,
            data_dir: data_dir.clone(),
            config_path,
            manifest,
            reconcile,
        })
    }
    .await;

    if restore_res.is_err() && !data_dir_preexisted {
        let _ = fs::remove_dir_all(&data_dir);
    }

    restore_res
}

fn resolve_master_key(
    opts: &RestoreOptions,
    keystore: Option<&dyn KeyStore>,
    volume_id: &VolumeId,
) -> Result<MasterKey, RestoreError> {
    if let Some(ref rk) = opts.recovery_key {
        return Ok(MasterKey::from_recovery_key(rk.as_str())?);
    }
    if let Some(ks) = keystore {
        match ks.load_master_key(volume_id) {
            Ok(key) => return Ok(key),
            Err(KeyStoreError::NotFound(_)) => {}
            Err(e) => return Err(RestoreError::KeyStore(e)),
        }
    }
    let env_ks = EnvKeyStore::from_env();
    Ok(env_ks.load_master_key(volume_id)?)
}

/// Discover the highest complete snapshot generation across verified Lease epochs `< new_epoch`,
/// ordered by `(epoch desc, holder_id asc)` (deterministic Lease winner order) and highest `snap_gen`.
async fn discover_latest_complete_snapshot(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
    new_epoch: u64,
) -> Result<(u64, Uuid, u64, SnapshotManifest), RestoreError> {
    let mut leases = list_verified_leases(remote, volume_id, keys).await?;
    leases.retain(|l| l.epoch < new_epoch);
    leases.sort_by_key(|l| (Reverse(l.epoch), l.holder_id));

    for lease in leases {
        let prefix = snapshots_prefix(lease.epoch, lease.holder_id);
        let paths = match with_remote_lane(RemoteLane::Foreground, remote.list(&prefix)).await {
            Ok(p) => p,
            Err(RemoteError::NotFound(_)) => continue,
            Err(e) => return Err(RestoreError::Remote(e)),
        };

        let mut manifest_gens: BTreeSet<u64> = BTreeSet::new();
        let mut data_gens: BTreeSet<u64> = BTreeSet::new();
        for p in &paths {
            if let Some(snap_gen) = parse_snapshot_manifest_gen(lease.epoch, lease.holder_id, p) {
                manifest_gens.insert(snap_gen);
            } else if let Some(snap_gen) = parse_snapshot_data_gen(lease.epoch, lease.holder_id, p)
            {
                data_gens.insert(snap_gen);
            }
        }

        // Only complete generations (both `.manifest.json.enc` AND `.db.zst.enc` present),
        // highest `snap_gen` first.
        for &snap_gen in manifest_gens.iter().rev() {
            if !data_gens.contains(&snap_gen) {
                continue;
            }
            let manifest_path = snapshot_manifest_path(lease.epoch, lease.holder_id, snap_gen);
            let raw =
                match with_remote_lane(RemoteLane::Foreground, remote.get(&manifest_path)).await {
                    Ok(b) => b,
                    Err(RemoteError::NotFound(_)) => continue,
                    Err(e) => return Err(RestoreError::Remote(e)),
                };
            let snap_manifest = SnapshotManifest::decrypt(&manifest_path, &raw, keys)?;
            if snap_manifest.volume_id != volume_id
                || snap_manifest.epoch != lease.epoch
                || snap_manifest.holder_id != lease.holder_id
                || snap_manifest.snap_gen != snap_gen
            {
                return Err(RestoreError::SnapshotManifestMismatch(format!(
                    "manifest at '{manifest_path}' fields do not match path/volume"
                )));
            }
            return Ok((lease.epoch, lease.holder_id, snap_gen, snap_manifest));
        }
    }

    Err(RestoreError::NoCompleteSnapshot)
}

enum WalApplyMsg {
    Batch { seq: u64, decoded: DecodedBwal },
    Finish,
}

#[allow(clippy::too_many_arguments)]
async fn replay_bwals(
    remote: &dyn RemoteStore,
    wal_paths: Vec<String>,
    meta_db_path: &Path,
    db_page_size: u32,
    keys: &VolumeKeys,
    volume_id: VolumeId,
    source_epoch: u64,
    source_holder_id: Uuid,
    source_snap_gen: u64,
    allow_partial_wal: bool,
) -> Result<(usize, Option<u64>), RestoreError> {
    let mut seq_to_path: BTreeMap<u64, String> = BTreeMap::new();
    for p in wal_paths {
        if let Some(seq) = parse_bwal_seq(source_epoch, source_holder_id, source_snap_gen, &p) {
            seq_to_path.insert(
                seq,
                bwal_remote_path(source_epoch, source_holder_id, source_snap_gen, seq),
            );
        }
    }

    if seq_to_path.is_empty() {
        return Ok((0, None));
    }

    let mut contiguous: Vec<(u64, String)> = Vec::with_capacity(seq_to_path.len());
    let mut wal_gap_stopped_at = None;
    for (expected_seq, (seq, path)) in (1u64..).zip(seq_to_path) {
        if seq != expected_seq {
            if !allow_partial_wal {
                return Err(RestoreError::WalSequenceGap {
                    expected: expected_seq,
                    found: seq,
                });
            }
            wal_gap_stopped_at = Some(expected_seq);
            break;
        }
        contiguous.push((seq, path));
    }

    if contiguous.is_empty() {
        return Ok((0, wal_gap_stopped_at));
    }

    let prefetch_window = remote.profile().max_hydrates.clamp(1, 8);
    let (tx, mut rx) = mpsc::channel::<WalApplyMsg>(2);

    let apply_path = meta_db_path.to_path_buf();
    let applier_handle = tokio::task::spawn_blocking(move || -> Result<usize, RestoreError> {
        let mut db_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&apply_path)?;
        let mut prev_last_frame: u32 = 0;
        let mut expected_salts: Option<(u32, u32)> = None;
        let mut replayed = 0usize;
        let mut coalesce_buf = Vec::new();
        let mut finished = false;

        while let Some(msg) = rx.blocking_recv() {
            match msg {
                WalApplyMsg::Batch { seq, decoded } => {
                    if decoded.page_size != db_page_size {
                        return Err(RestoreError::InvalidWalContinuity(format!(
                            ".bwal seq {seq} page_size {} != meta.db page_size {db_page_size}",
                            decoded.page_size
                        )));
                    }
                    if decoded.db_size_after_commit == 0 {
                        return Err(RestoreError::InvalidWalContinuity(format!(
                            ".bwal seq {seq} has db_size_after_commit == 0"
                        )));
                    }
                    if decoded.last_frame < decoded.first_frame {
                        return Err(RestoreError::InvalidWalContinuity(format!(
                            ".bwal seq {seq} has last_frame {} < first_frame {}",
                            decoded.last_frame, decoded.first_frame
                        )));
                    }
                    let expected_first = if seq == 1 {
                        1
                    } else {
                        prev_last_frame.saturating_add(1)
                    };
                    if decoded.first_frame != expected_first {
                        return Err(RestoreError::InvalidWalContinuity(format!(
                            ".bwal seq {seq} expected first_frame {expected_first}, got {}",
                            decoded.first_frame
                        )));
                    }
                    let salts = (decoded.wal_salt1, decoded.wal_salt2);
                    if let Some(prev_salts) = expected_salts
                        && salts != prev_salts
                    {
                        return Err(RestoreError::InvalidWalContinuity(format!(
                            ".bwal seq {seq} WAL salt mismatch: expected {prev_salts:?}, got {salts:?}"
                        )));
                    }

                    let page_size = u64::from(decoded.page_size);
                    write_coalesced_pages(
                        &mut db_file,
                        &decoded.pages,
                        page_size,
                        &mut coalesce_buf,
                    )?;

                    let target_len = u64::from(decoded.db_size_after_commit)
                        .checked_mul(page_size)
                        .ok_or_else(|| {
                            RestoreError::InvalidWalContinuity(
                                "target db_size_after_commit overflow".into(),
                            )
                        })?;
                    db_file.set_len(target_len)?;

                    prev_last_frame = decoded.last_frame;
                    expected_salts = Some(salts);
                    replayed += 1;
                }
                WalApplyMsg::Finish => {
                    finished = true;
                    break;
                }
            }
        }

        if finished && replayed > 0 {
            db_file.sync_data()?;
        }
        Ok(replayed)
    });

    // `buffered(prefetch_window)` downloads & decodes up to `prefetch_window` `.bwal`s
    // concurrently while yielding results strictly in ascending `seq` order.
    let mut stream = futures::stream::iter(contiguous)
        .map(|(seq, path)| async move {
            let ciphertext = with_remote_lane(RemoteLane::Foreground, remote.get(&path)).await?;
            let decode_keys = keys.clone();
            let decoded = spawn_blocking_restore(move || {
                decode_bwal(
                    &decode_keys,
                    &volume_id,
                    source_epoch,
                    &source_holder_id,
                    source_snap_gen,
                    seq,
                    &ciphertext,
                )
                .map_err(RestoreError::from)
            })
            .await?;
            Ok::<(u64, DecodedBwal), RestoreError>((seq, decoded))
        })
        .buffered(prefetch_window);

    let mut stream_err: Option<RestoreError> = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok((seq, decoded)) => {
                if tx.send(WalApplyMsg::Batch { seq, decoded }).await.is_err() {
                    break;
                }
            }
            Err(err) => {
                stream_err = Some(err);
                break;
            }
        }
    }
    drop(stream);
    if stream_err.is_none() {
        let _ = tx.send(WalApplyMsg::Finish).await;
    }
    drop(tx);

    let applier_res = applier_handle.await.map_err(|e| {
        RestoreError::Io(io::Error::other(format!(
            "blocking restore task failed: {e}"
        )))
    })?;
    let replayed = applier_res?;
    if let Some(err) = stream_err {
        return Err(err);
    }

    Ok((replayed, wal_gap_stopped_at))
}

fn write_coalesced_pages(
    db_file: &mut File,
    pages: &[(u32, Vec<u8>)],
    page_size: u64,
    coalesce_buf: &mut Vec<u8>,
) -> Result<(), RestoreError> {
    let page_size_usize = page_size as usize;
    let mut idx = 0usize;
    while idx < pages.len() {
        let start_pgno = pages[idx].0;
        let page_idx = start_pgno.checked_sub(1).ok_or_else(|| {
            RestoreError::InvalidWalContinuity("invalid pgno 0 in .bwal payload".into())
        })?;
        let mut end_idx = idx + 1;
        let mut prev_pgno = start_pgno;
        while end_idx < pages.len()
            && prev_pgno.checked_add(1) == Some(pages[end_idx].0)
            && (end_idx - idx + 1).saturating_mul(page_size_usize) <= MAX_COALESCE_WRITE_BYTES
        {
            prev_pgno = pages[end_idx].0;
            end_idx += 1;
        }

        let offset = u64::from(page_idx).checked_mul(page_size).ok_or_else(|| {
            RestoreError::InvalidWalContinuity(format!(
                "page offset overflow for pgno {start_pgno}"
            ))
        })?;

        if end_idx == idx + 1 {
            let page_bytes = &pages[idx].1;
            if page_bytes.len() != page_size_usize {
                return Err(RestoreError::InvalidWalContinuity(format!(
                    "page {start_pgno} byte length {} != page_size {page_size_usize}",
                    page_bytes.len()
                )));
            }
            db_file.seek(SeekFrom::Start(offset))?;
            db_file.write_all(page_bytes)?;
        } else {
            coalesce_buf.clear();
            let run_bytes = (end_idx - idx).saturating_mul(page_size_usize);
            if coalesce_buf.capacity() < run_bytes {
                coalesce_buf.reserve(run_bytes - coalesce_buf.len());
            }
            for (pgno, page_bytes) in &pages[idx..end_idx] {
                if page_bytes.len() != page_size_usize {
                    return Err(RestoreError::InvalidWalContinuity(format!(
                        "page {pgno} byte length {} != page_size {page_size_usize}",
                        page_bytes.len()
                    )));
                }
                coalesce_buf.extend_from_slice(page_bytes);
            }
            db_file.seek(SeekFrom::Start(offset))?;
            db_file.write_all(coalesce_buf)?;
        }

        idx = end_idx;
    }
    Ok(())
}

async fn upload_foreground_with_retries(
    remote: &dyn RemoteStore,
    path: &str,
    immutable_bytes: Bytes,
) -> Result<(), RestoreError> {
    let mut attempt = 0usize;

    loop {
        // `Bytes::clone()` is an O(1) refcount bump: retries reuse exact immutable bytes.
        let payload = immutable_bytes.clone();

        match with_remote_lane(RemoteLane::Foreground, remote.put_bytes(path, payload)).await {
            Ok(()) => return Ok(()),
            Err(err) if !err.is_transport_or_availability() => {
                return Err(RestoreError::Remote(err));
            }
            Err(err) => {
                if attempt >= BASELINE_UPLOAD_MAX_RETRIES {
                    return Err(RestoreError::Remote(err));
                }
                let delay = BASELINE_UPLOAD_RETRY_BACKOFF.saturating_mul(1u32 << attempt.min(10));
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                attempt += 1;
            }
        }
    }
}

fn read_sqlite_header_page_size(meta_db_path: &Path) -> Result<u32, RestoreError> {
    let mut f = File::open(meta_db_path)?;
    let mut hdr = [0u8; 18];
    f.read_exact(&mut hdr)?;
    let raw = u16::from_be_bytes([hdr[16], hdr[17]]);
    let page_size = if raw == 1 { 65536u32 } else { u32::from(raw) };
    if !page_size.is_power_of_two() || !(512..=65536).contains(&page_size) {
        return Err(RestoreError::InvalidWalContinuity(format!(
            "invalid SQLite header page_size {page_size}"
        )));
    }
    Ok(page_size)
}

fn remove_stale_db_sidecars(data_dir: &Path) {
    for name in ["meta.db-wal", "meta.db-shm", "local.db-wal", "local.db-shm"] {
        let _ = fs::remove_file(data_dir.join(name));
    }
}

fn write_file_atomic(dst: &Path, bytes: &[u8]) -> Result<(), RestoreError> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".meta.db.restore.{}.tmp", std::process::id()));
    let write_res: Result<(), io::Error> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_data()?;
        drop(file);
        fs::rename(&tmp, dst)?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res?;
    Ok(())
}

fn verify_quick_check(conn: &Connection) -> Result<(), RestoreError> {
    let mut stmt = conn.prepare("PRAGMA quick_check")?;
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.len() == 1 && rows[0].eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(RestoreError::QuickCheckFailed(rows.join("; ")))
    }
}

fn init_restored_local_db(
    path: &Path,
    new_epoch: u64,
    new_holder_id: Uuid,
    now_ns: i64,
) -> Result<(), RestoreError> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let conn = crate::db::ensure_local_db(path, now_ns)?;
    conn.execute(
        "UPDATE local_state
         SET lease_epoch = ?1,
             lease_holder_id = ?2,
             lease_verified_at_ns = ?3,
             lease_fenced = 0,
             needs_full_snapshot = 1,
             active_snap_gen = 0,
             last_shipped_bwal_seq = 0,
             last_shipped_frame = 0,
             last_shipped_wal_salt1 = 0,
             last_shipped_wal_salt2 = 0,
             pin_sync_gen = 0,
             last_checkpoint_ts_ns = ?3
         WHERE id = 1",
        params![new_epoch as i64, new_holder_id.to_string(), now_ns],
    )?;
    Ok(())
}

async fn spawn_blocking_restore<T, F>(f: F) -> Result<T, RestoreError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RestoreError> + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        RestoreError::Io(io::Error::other(format!(
            "blocking restore task failed: {e}"
        )))
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::remote::{FaultInjectingRemoteStore, OpenDalRemoteStore};

    #[tokio::test]
    async fn upload_foreground_with_retries_fails_fast_on_non_transport_errors() {
        let inner = Arc::new(OpenDalRemoteStore::in_memory().unwrap());
        let remote = FaultInjectingRemoteStore::new(inner);

        let non_retryable = [
            RemoteError::InvalidGrant("revoked".into()),
            RemoteError::PermissionDenied("forbidden".into()),
            RemoteError::NotFound("missing".into()),
            RemoteError::Permanent("quota".into()),
            RemoteError::AlreadyExists("dup".into()),
            RemoteError::Unsupported("unsupported".into()),
        ];

        for err in non_retryable {
            remote.reset_counts();
            remote.queue_put_errors([err]);
            let res = upload_foreground_with_retries(
                &remote,
                "meta/epochs/000001/snap.bsnap",
                Bytes::from_static(b"payload"),
            )
            .await;
            assert!(res.is_err());
            assert_eq!(
                remote.counts().put,
                1,
                "non-transport RemoteError must fail fast without retrying"
            );
        }

        // Transient transport failure retries and succeeds on next attempt.
        remote.reset_counts();
        remote.queue_put_errors([RemoteError::Backend("transient 503".into())]);
        upload_foreground_with_retries(
            &remote,
            "meta/epochs/000001/snap.bsnap",
            Bytes::from_static(b"payload"),
        )
        .await
        .expect("transient error must retry and succeed");
        assert_eq!(remote.counts().put, 2);
    }
}

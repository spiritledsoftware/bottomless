//! High-throughput direct Google Drive API v3 client for [`crate::remote::OpenDalRemoteStore`].
//!
//! Eliminates OpenDAL `services-gdrive`'s 12-RTT-per-upload overhead (full ancestor cache wipes on
//! new-file misses + 4 MiB resumable chunk slicing) by maintaining a persistent `path -> file_id`
//! cache, singleflight OAuth2 token refresh, 1-RTT `multipart/related` uploads for payloads
//! `<= 5 MiB`, 2-RTT single-PUT resumable uploads for larger Packs, and direct Range-GETs — all
//! routed through [`crate::remote::PriorityHttpTransport`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE,
};
use http::{Method, Request, StatusCode};
use lru::LruCache;
use opendal::{Buffer, HttpTransporter};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::json;
use smallvec::SmallVec;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::db::open_local_db_normal;
use crate::gdrive_auth::{
    CachedGdriveAccessToken, GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS, GdriveCredentials,
    decrypt_cached_access_token, encrypt_cached_access_token, is_invalid_grant_error,
};
use crate::metrics::VolumeMetrics;
use crate::remote::{
    BypassTransportRetries, GdriveErrorClass, ListedObject, PriorityLimiterConfig, RemoteError,
    RemoteLane, classify_gdrive_error_body, compute_jittered_backoff,
    mark_transport_retries_exhausted, parse_retry_after, with_default_remote_lane,
    with_remote_lane, with_retry_exhaustion_tracker,
};

const OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DRIVE_FILES_API: &str = "https://www.googleapis.com/drive/v3/files";
const DRIVE_GENERATE_IDS_API: &str = "https://www.googleapis.com/drive/v3/files/generateIds";
const DRIVE_UPLOAD_API: &str = "https://www.googleapis.com/upload/drive/v3/files";
const DRIVE_CHANGES_API: &str = "https://www.googleapis.com/drive/v3/changes";
const DRIVE_CHANGES_START_PAGE_TOKEN_API: &str =
    "https://www.googleapis.com/drive/v3/changes/startPageToken";
const FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";

/// Default maximum number of Google Drive file path entries kept in the bounded RAM LRU cache.
pub const DEFAULT_GDRIVE_PATH_CACHE_CAPACITY: usize = 32_768;

/// Maximum number of Google Drive folder path entries kept in the separate bounded folder LRU
/// cache so file churn never evicts hot Volume directory IDs (`""`, `"packs"`, `"meta"`).
const DEFAULT_GDRIVE_FOLDER_CACHE_CAPACITY: usize = 1_024;

/// Minimum upper bound on persisted `is_folder = 0` file rows per scope in `local.db` (`CS-03`).
const MIN_PERSISTED_FILE_ROWS: usize = 131_072;

/// Amortized write interval before checking/pruning excess `is_folder = 0` rows in `local.db`.
const PERSISTED_PRUNE_WRITE_INTERVAL: usize = 256;

/// Upper bound on `changes.list` pages consumed during startup delta sync before falling back
/// cleanly to a full scope wipe + 1-RTT `startPageToken` re-seed.
const MAX_CHANGES_LIST_PAGES: usize = 32;

/// Cooldown before retrying startup `changes.list` / `startPageToken` after a transient failure.
const DELTA_SYNC_RETRY_COOLDOWN: Duration = Duration::from_secs(5);

/// Payloads `<= 5 MiB` upload in a single 1-RTT `multipart/related` POST (Google Drive API limit).
const MULTIPART_UPLOAD_MAX_BYTES: usize = 5 * 1024 * 1024;

/// Number of pre-generated Google Drive file IDs fetched per `files.generateIds` call.
const GENERATE_IDS_BATCH_COUNT: usize = 100;

/// Google Drive resumable upload chunk alignment granularity (`256 KiB`).
const RESUMABLE_CHUNK_GRANULARITY: usize = 256 * 1024;

/// HTTP `308 Resume Incomplete` status code returned by Google Drive resumable upload probes.
const STATUS_RESUME_INCOMPLETE: u16 = 308;

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct DriveFileItem {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "mimeType", default)]
    mime_type: String,
    #[serde(default)]
    trashed: bool,
}

#[derive(Debug, Deserialize)]
struct DriveFileList {
    #[serde(default)]
    files: Vec<DriveFileItem>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DriveIdOnly {
    id: String,
}

#[derive(Debug, Deserialize)]
struct DriveGeneratedIds {
    #[serde(default)]
    ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DriveCompletedFile {
    id: String,
    #[serde(default)]
    size: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DriveFileVerifyCheck {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    trashed: bool,
}

#[derive(Debug, Deserialize)]
struct DriveStartPageTokenResponse {
    #[serde(rename = "startPageToken", default)]
    start_page_token: String,
}

#[derive(Debug, Deserialize)]
struct DriveChangeFile {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    trashed: bool,
    #[serde(rename = "mimeType", default)]
    mime_type: String,
}

#[derive(Debug, Deserialize)]
struct DriveChange {
    #[serde(rename = "fileId", default)]
    file_id: Option<String>,
    #[serde(default)]
    removed: bool,
    #[serde(default)]
    file: Option<DriveChangeFile>,
}

#[derive(Debug, Deserialize)]
struct DriveChangeList {
    #[serde(default)]
    changes: Vec<DriveChange>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
    #[serde(rename = "newStartPageToken", default)]
    new_start_page_token: Option<String>,
}

enum ChangesListOutcome {
    Synced {
        changes: Vec<DriveChange>,
        new_start_page_token: String,
    },
    TokenExpired,
}

enum ListedChild {
    Folder(String),
    Files(SmallVec<[String; 1]>),
    Ambiguous,
}

enum ResumableTarget<'a> {
    Create {
        parent_id: &'a str,
        name: &'a str,
        pregen_id: Option<String>,
    },
    Patch {
        existing_id: &'a str,
    },
}

enum ResumableInitOutcome {
    SessionUri(String),
    AlreadyCreated(String),
}

enum ResumableStep {
    InitSession,
    Upload { session_uri: String, offset: usize },
    Probe { session_uri: String },
}

enum ResumableAction {
    Done(String),
    Next(ResumableStep),
}

#[derive(Debug, Clone)]
struct CachedFileEntry {
    ids: SmallVec<[String; 1]>,
    /// `true` ONLY when populated by a full Drive `list()` / `resolve_file_id()` scan in the
    /// current session across which no `put_bytes()` overlapped (`in_flight_puts == 0` before &
    /// after and `put_generation` unchanged). Only `complete_for_delete == true` entries may skip
    /// live `files.list` in `delete()`. Entries reloaded from `local.db` ALWAYS have
    /// `complete_for_delete = false` so `delete()` discovers any external duplicates.
    complete_for_delete: bool,
}

impl CachedFileEntry {
    fn from_put(id: String) -> Self {
        let mut ids = SmallVec::new();
        ids.push(id);
        Self {
            ids,
            complete_for_delete: false,
        }
    }
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_path_in_subtree(path: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return true;
    }
    path == dir || (path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/'))
}

fn subtree_bounds(dir: &str) -> (String, String) {
    // `'/'` is ASCII 0x2F and `'0'` is ASCII 0x30, so `[dir + "/", dir + "0")` matches
    // strictly all descendants under `dir/` under SQLite's default binary collation.
    (format!("{dir}/"), format!("{dir}0"))
}

struct PersistedSyncMeta {
    page_token: Option<String>,
    mydrive_root_id: Option<String>,
    root_ancestors: Vec<(String, String)>,
    preloaded_token: Option<(Zeroizing<String>, Instant)>,
}

#[derive(Default, Clone)]
struct CooldownOverlay {
    removed_paths: HashSet<String>,
    removed_subtrees: HashSet<String>,
    live_folders: HashMap<String, String>,
    live_files: HashMap<String, SmallVec<[String; 1]>>,
    root_ancestors: Vec<(String, String)>,
}

impl CooldownOverlay {
    fn is_empty_mutations(&self) -> bool {
        self.removed_paths.is_empty()
            && self.removed_subtrees.is_empty()
            && self.live_folders.is_empty()
            && self.live_files.is_empty()
    }
}

enum DbOp {
    GetFolder {
        rel: String,
        reply: oneshot::Sender<Result<Option<String>, rusqlite::Error>>,
    },
    GetFile {
        rel: String,
        reply: oneshot::Sender<Result<SmallVec<[String; 1]>, rusqlite::Error>>,
    },
    PutFolder {
        rel: String,
        id: String,
        root_ancestors: Option<Vec<(String, String)>>,
    },
    AppendFile {
        rel: String,
        id: String,
    },
    MergeScannedFileIds {
        rel: String,
        scanned_ids: Vec<String>,
        scan_is_complete: bool,
    },
    ApplyListedBatch {
        listed_entries: HashMap<String, ListedChild>,
        scan_is_complete: bool,
    },
    RemovePath {
        rel: String,
        reply: oneshot::Sender<Result<(), rusqlite::Error>>,
    },
    RemoveSubtree {
        rel_dir: String,
        reply: oneshot::Sender<Result<(), rusqlite::Error>>,
    },
    ClearScope {
        reply: oneshot::Sender<Result<(), rusqlite::Error>>,
    },
    SeedFreshToken {
        token: String,
        mydrive_root_id: Option<String>,
        overlay: CooldownOverlay,
        reply: oneshot::Sender<Result<(), rusqlite::Error>>,
    },
    ApplyChangesAndPreload {
        root_segments: Vec<String>,
        root_is_mydrive: bool,
        mydrive_root_id: Option<String>,
        persisted_root_ancestors: Vec<(String, String)>,
        changes: Vec<DriveChange>,
        new_start_page_token: String,
        overlay: CooldownOverlay,
        file_capacity: usize,
        folder_capacity: usize,
        reply: oneshot::Sender<Result<DeltaApplyOutcome, rusqlite::Error>>,
    },
    FlushOverlay {
        overlay: CooldownOverlay,
        reply: oneshot::Sender<Result<(), rusqlite::Error>>,
    },
    PutAccessToken {
        ciphertext: Vec<u8>,
    },
    DeleteAccessToken,
}

/// Dedicated single-threaded FIFO worker owning [`LocalCacheDb`].
///
/// Every SQLite operation is enqueued while holding `path_cache.lock()` and drained strictly in
/// FIFO order off Tokio async worker threads, eliminating L2 resurrection TOCTOU races and
/// out-of-order SQLite write inversions. On `Drop`, closing the channel drains all pending writes
/// cleanly before joining the worker thread.
struct LocalDbWorker {
    tx: Option<mpsc::Sender<DbOp>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalDbWorker {
    fn spawn(mut db: LocalCacheDb) -> Result<Self, std::io::Error> {
        let (tx, rx) = mpsc::channel::<DbOp>();
        let handle = thread::Builder::new()
            .name("bottomless-gdrive-db".to_string())
            .spawn(move || {
                while let Ok(op) = rx.recv() {
                    db.execute_op(op);
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    fn send(&self, op: DbOp) -> bool {
        self.tx.as_ref().is_some_and(|tx| tx.send(op).is_ok())
    }
}

impl Drop for LocalDbWorker {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct InvalidatedEntry {
    rel_path: String,
    file_ids: SmallVec<[String; 1]>,
    is_folder: bool,
}

struct DeltaApplyOutcome {
    wiped_scope: bool,
    invalidated: Vec<InvalidatedEntry>,
    preload_folders: Vec<(String, String)>,
    preload_files: Vec<(String, SmallVec<[String; 1]>)>,
    effective_root_ancestors: Vec<(String, String)>,
}

fn matches_mydrive_root(parent_id: &str, mydrive_root_id: Option<&str>) -> bool {
    parent_id == "root" || mydrive_root_id.is_some_and(|id| id == parent_id)
}

fn delete_db_subtree(conn: &Connection, scope: &str, rel_dir: &str) -> Result<(), rusqlite::Error> {
    if rel_dir.is_empty() {
        conn.execute(
            "DELETE FROM gdrive_path_cache WHERE scope = ?1",
            params![scope],
        )?;
    } else {
        let (lo, hi) = subtree_bounds(rel_dir);
        conn.execute(
            "DELETE FROM gdrive_path_cache
             WHERE scope = ?1 AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))",
            params![scope, rel_dir, &lo, &hi],
        )?;
    }
    Ok(())
}

fn change_invalidates_root_ancestors(
    root_segments: &[String],
    root_ancestors: &[(String, String)],
    mydrive_root_id: Option<&str>,
    change: &DriveChange,
    file_id: &str,
) -> bool {
    if root_segments.is_empty() {
        return false;
    }
    let alive_file = if !change.removed {
        change.file.as_ref().filter(|f| !f.trashed)
    } else {
        None
    };

    for (depth, (seg_name, seg_id)) in root_ancestors.iter().enumerate() {
        if file_id == seg_id {
            let Some(file) = alive_file else {
                return true;
            };
            if file.mime_type != FOLDER_MIME_TYPE || file.name != *seg_name {
                return true;
            }
            let parent_matches = if depth == 0 {
                file.parents
                    .iter()
                    .any(|p| matches_mydrive_root(p, mydrive_root_id))
            } else {
                let expected_parent = &root_ancestors[depth - 1].1;
                file.parents.iter().any(|p| p == expected_parent)
            };
            if !parent_matches {
                return true;
            }
        } else if let Some(file) = alive_file
            && file.name == *seg_name
        {
            let parent_matches = if depth == 0 {
                file.parents
                    .iter()
                    .any(|p| matches_mydrive_root(p, mydrive_root_id))
            } else {
                let expected_parent = &root_ancestors[depth - 1].1;
                file.parents.iter().any(|p| p == expected_parent)
            };
            if parent_matches {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn apply_single_change(
    tx: &rusqlite::Transaction<'_>,
    scope: &str,
    root_segments: &[String],
    root_ancestors_complete: bool,
    root_is_mydrive: bool,
    mydrive_root_id: Option<&str>,
    change: &DriveChange,
    file_id: &str,
    invalidated: &mut Vec<InvalidatedEntry>,
) -> Result<(), rusqlite::Error> {
    let matched_rows: Vec<(String, bool)> = {
        let mut stmt = tx.prepare_cached(
            "SELECT rel_path, is_folder FROM gdrive_path_cache
             WHERE scope = ?1 AND file_id = ?2",
        )?;
        stmt.query_map(params![scope, file_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };

    let alive_file = if !change.removed {
        change.file.as_ref().filter(|f| !f.trashed)
    } else {
        None
    };

    match alive_file {
        None => {
            // Removed, trashed, or missing metadata: invalidate every matching entry
            // (and entire subtree if it was a cached folder).
            for (rel_path, is_folder) in matched_rows {
                if is_folder {
                    delete_db_subtree(tx, scope, &rel_path)?;
                } else {
                    tx.execute(
                        "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
                        params![scope, &rel_path],
                    )?;
                }
                let mut ids = SmallVec::new();
                ids.push(file_id.to_string());
                invalidated.push(InvalidatedEntry {
                    rel_path,
                    file_ids: ids,
                    is_folder,
                });
            }
        }
        Some(file) => {
            let is_folder = file.mime_type == FOLDER_MIME_TYPE;

            // 1. Verify any cached path(s) currently pointing to `file_id`.
            //    Keep entries whose kind, name, and parent still match (so own-session uploads
            //    are retained on reopen), and invalidate renamed/moved/kind-changed entries.
            for (rel_path, cached_is_folder) in matched_rows {
                let still_matches = if cached_is_folder != is_folder {
                    false
                } else if rel_path.is_empty() {
                    if root_is_mydrive {
                        false
                    } else if root_segments.len() == 1 {
                        is_folder
                            && root_segments[0] == file.name
                            && file
                                .parents
                                .iter()
                                .any(|p| matches_mydrive_root(p, mydrive_root_id))
                    } else {
                        // Multi-segment root: keep only when the full ancestor chain was already
                        // validated by `change_invalidates_root_ancestors` (fail-closed otherwise).
                        root_ancestors_complete
                            && is_folder
                            && root_segments
                                .last()
                                .is_some_and(|expected| expected == &file.name)
                            && !file.parents.is_empty()
                    }
                } else {
                    let (parent_rel, cached_name) = split_parent_name(&rel_path);
                    if file.name != cached_name {
                        false
                    } else if parent_rel.is_empty() && root_is_mydrive {
                        file.parents
                            .iter()
                            .any(|p| matches_mydrive_root(p, mydrive_root_id))
                    } else {
                        let expected_parent_id: Option<String> = tx
                            .query_row(
                                "SELECT file_id FROM gdrive_path_cache
                                 WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1
                                 LIMIT 1",
                                params![scope, parent_rel],
                                |r| r.get(0),
                            )
                            .optional()?;
                        expected_parent_id.is_some_and(|pid| file.parents.iter().any(|p| p == &pid))
                    }
                };

                if !still_matches {
                    if cached_is_folder {
                        delete_db_subtree(tx, scope, &rel_path)?;
                    } else {
                        tx.execute(
                            "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
                            params![scope, &rel_path],
                        )?;
                    }
                    let mut ids = SmallVec::new();
                    ids.push(file_id.to_string());
                    invalidated.push(InvalidatedEntry {
                        rel_path,
                        file_ids: ids,
                        is_folder: cached_is_folder,
                    });
                }
            }

            // 2. Check for name collisions inside any cached parent folder (including My Drive
            //    root when `root_is_mydrive`), invalidating colliding cached paths.
            if !file.name.is_empty() {
                for parent_id in &file.parents {
                    let mut parent_rels: Vec<String> = {
                        let mut stmt = tx.prepare_cached(
                            "SELECT rel_path FROM gdrive_path_cache
                             WHERE scope = ?1 AND file_id = ?2 AND is_folder = 1",
                        )?;
                        stmt.query_map(params![scope, parent_id], |r| r.get::<_, String>(0))?
                            .collect::<Result<Vec<_>, _>>()?
                    };
                    if root_is_mydrive
                        && matches_mydrive_root(parent_id, mydrive_root_id)
                        && !parent_rels.iter().any(|p| p.is_empty())
                    {
                        parent_rels.push(String::new());
                    }
                    for parent_rel in parent_rels {
                        let child_rel = if parent_rel.is_empty() {
                            file.name.clone()
                        } else {
                            format!("{parent_rel}/{}", file.name)
                        };
                        if is_lease_file_path(&child_rel) {
                            continue;
                        }
                        let existing: Vec<(String, bool)> = {
                            let mut stmt = tx.prepare_cached(
                                "SELECT file_id, is_folder FROM gdrive_path_cache
                                 WHERE scope = ?1 AND rel_path = ?2",
                            )?;
                            stmt.query_map(params![scope, &child_rel], |r| {
                                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
                            })?
                            .collect::<Result<Vec<_>, _>>()?
                        };
                        if existing.is_empty() {
                            continue;
                        }
                        let exact_match = existing
                            .iter()
                            .any(|(eid, e_is_folder)| eid == file_id && *e_is_folder == is_folder);
                        if !exact_match {
                            let was_folder = existing.iter().any(|(_, e_is_folder)| *e_is_folder);
                            if was_folder {
                                delete_db_subtree(tx, scope, &child_rel)?;
                            } else {
                                tx.execute(
                                    "DELETE FROM gdrive_path_cache
                                     WHERE scope = ?1 AND rel_path = ?2",
                                    params![scope, &child_rel],
                                )?;
                            }
                            let existing_ids: SmallVec<[String; 1]> =
                                existing.into_iter().map(|(id, _)| id).collect();
                            invalidated.push(InvalidatedEntry {
                                rel_path: child_rel,
                                file_ids: existing_ids,
                                is_folder: was_folder,
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn flush_cooldown_overlay_tx(
    tx: &rusqlite::Transaction<'_>,
    scope: &str,
    overlay: &CooldownOverlay,
    invalidated_file_ids: &HashSet<String>,
    now: i64,
) -> Result<(), rusqlite::Error> {
    for rel_dir in &overlay.removed_subtrees {
        delete_db_subtree(tx, scope, rel_dir)?;
    }
    for rel in &overlay.removed_paths {
        tx.execute(
            "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
            params![scope, rel],
        )?;
    }
    for (rel, id) in &overlay.live_folders {
        if is_lease_file_path(rel) || invalidated_file_ids.contains(id) {
            continue;
        }
        tx.execute(
            "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
            params![scope, rel],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO gdrive_path_cache
             (scope, rel_path, file_id, is_folder, updated_at_ns)
             VALUES (?1, ?2, ?3, 1, ?4)",
            params![scope, rel, id, now],
        )?;
    }
    for (rel, ids) in &overlay.live_files {
        if is_lease_file_path(rel) {
            continue;
        }
        let valid_ids: SmallVec<[&str; 1]> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| !invalidated_file_ids.contains(*id))
            .collect();
        if valid_ids.is_empty() {
            continue;
        }
        tx.execute(
            "DELETE FROM gdrive_path_cache
             WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1",
            params![scope, rel],
        )?;
        let mut ins = tx.prepare_cached(
            "INSERT OR REPLACE INTO gdrive_path_cache
             (scope, rel_path, file_id, is_folder, updated_at_ns)
             VALUES (?1, ?2, ?3, 0, ?4)",
        )?;
        for id in valid_ids {
            ins.execute(params![scope, rel, id, now])?;
        }
    }
    Ok(())
}

#[allow(clippy::type_complexity)]
fn load_preload_rows_tx(
    tx: &rusqlite::Transaction<'_>,
    scope: &str,
    file_capacity: usize,
    folder_capacity: usize,
) -> Result<(Vec<(String, String)>, Vec<(String, SmallVec<[String; 1]>)>), rusqlite::Error> {
    let mut preload_folders = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT rel_path, file_id FROM gdrive_path_cache
             WHERE scope = ?1 AND is_folder = 1
             ORDER BY updated_at_ns DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![scope, folder_capacity as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (rel, id) = row?;
            if !is_lease_file_path(&rel) && !id.is_empty() {
                preload_folders.push((rel, id));
            }
        }
    }

    let mut preload_files: Vec<(String, SmallVec<[String; 1]>)> = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT rel_path, file_id FROM gdrive_path_cache
             WHERE scope = ?1 AND is_folder = 0
             ORDER BY updated_at_ns DESC",
        )?;
        let rows = stmt.query_map(params![scope], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut index_by_path: HashMap<String, usize> = HashMap::new();
        for row in rows {
            let (rel, id) = row?;
            if is_lease_file_path(&rel) || id.is_empty() {
                continue;
            }
            if let Some(&idx) = index_by_path.get(&rel) {
                let ids = &mut preload_files[idx].1;
                if !ids.iter().any(|existing| existing == &id) {
                    ids.push(id);
                }
            } else if preload_files.len() < file_capacity {
                let idx = preload_files.len();
                let mut ids = SmallVec::new();
                ids.push(id);
                preload_files.push((rel.clone(), ids));
                index_by_path.insert(rel, idx);
            } else {
                break;
            }
        }
    }

    Ok((preload_folders, preload_files))
}

/// Dedicated `PRAGMA synchronous = NORMAL` SQLite persistence layer for `gdrive_path_cache` and
/// `gdrive_change_state`, owned exclusively by [`LocalDbWorker`] and drained strictly FIFO off
/// Tokio async worker threads.
struct LocalCacheDb {
    conn: Connection,
    scope: String,
    max_persisted_file_rows: usize,
    writes_since_prune: usize,
    /// Latched `true` if a destructive invalidation or overlay flush fails on SQLite so
    /// subsequent queued L2 reads never serve un-invalidated rows.
    reads_disabled: bool,
}

impl LocalCacheDb {
    fn open(
        path: &std::path::Path,
        scope: String,
        root_segments: &[String],
        max_persisted_file_rows: usize,
        credentials: &GdriveCredentials,
    ) -> Result<(Self, PersistedSyncMeta), crate::db::DbError> {
        let mut conn = open_local_db_normal(path)?;
        let preloaded_token = {
            let ct_opt: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT ciphertext FROM gdrive_token_cache WHERE scope = ?1",
                    params![&scope],
                    |r| r.get(0),
                )
                .optional()?;
            match ct_opt {
                Some(ct) => match decrypt_cached_access_token(credentials, &scope, &ct) {
                    Ok(cached) => match cached.remaining_ttl_at(now_unix_secs()) {
                        Some(ttl) => Some((
                            Zeroizing::new(cached.access_token.clone()),
                            Instant::now() + ttl,
                        )),
                        None => {
                            let _ = conn.execute(
                                "DELETE FROM gdrive_token_cache WHERE scope = ?1",
                                params![&scope],
                            );
                            None
                        }
                    },
                    Err(_) => {
                        let _ = conn.execute(
                            "DELETE FROM gdrive_token_cache WHERE scope = ?1",
                            params![&scope],
                        );
                        None
                    }
                },
                None => None,
            }
        };
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT page_token, mydrive_root_id, root_ancestors_json
                 FROM gdrive_change_state
                 WHERE scope = ?1",
                params![&scope],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let has_cached_rows: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM gdrive_path_cache WHERE scope = ?1)",
            params![&scope],
            |r| r.get(0),
        )?;

        let (page_token, mydrive_root_id, root_ancestors) = match row {
            Some((tok, root_id, anc_json)) if !tok.is_empty() => {
                let root_id_opt = (!root_id.is_empty()).then_some(root_id);
                let ancestors: Vec<(String, String)> =
                    serde_json::from_str(&anc_json).unwrap_or_default();
                let ancestors_invalid = !root_segments.is_empty()
                    && has_cached_rows
                    && (ancestors.len() != root_segments.len()
                        || ancestors
                            .iter()
                            .zip(root_segments.iter())
                            .any(|((seg, id), expected)| seg != expected || id.is_empty()));
                if ancestors_invalid {
                    // Fail closed on legacy/incomplete `root_ancestors_json`: wipe persisted rows
                    // and reset change state so startup re-seeds cleanly with a full ancestor chain.
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute(
                        "DELETE FROM gdrive_path_cache WHERE scope = ?1",
                        params![&scope],
                    )?;
                    tx.execute(
                        "DELETE FROM gdrive_change_state WHERE scope = ?1",
                        params![&scope],
                    )?;
                    tx.commit()?;
                    (None, None, Vec::new())
                } else {
                    (Some(tok), root_id_opt, ancestors)
                }
            }
            _ => {
                // Without a saved change token we cannot delta-sync leftover rows; wipe them
                // cleanly or fall back to RAM-only if the wipe fails.
                conn.execute(
                    "DELETE FROM gdrive_path_cache WHERE scope = ?1",
                    params![&scope],
                )?;
                (None, None, Vec::new())
            }
        };

        Ok((
            Self {
                conn,
                scope,
                max_persisted_file_rows,
                writes_since_prune: 0,
                reads_disabled: false,
            },
            PersistedSyncMeta {
                page_token,
                mydrive_root_id,
                root_ancestors,
                preloaded_token,
            },
        ))
    }

    fn execute_op(&mut self, op: DbOp) {
        match op {
            DbOp::GetFolder { rel, reply } => {
                let res = if self.reads_disabled {
                    Ok(None)
                } else {
                    self.get_folder(&rel)
                };
                let _ = reply.send(res);
            }
            DbOp::GetFile { rel, reply } => {
                let res = if self.reads_disabled {
                    Ok(SmallVec::new())
                } else {
                    self.get_file(&rel)
                };
                let _ = reply.send(res);
            }
            DbOp::PutFolder {
                rel,
                id,
                root_ancestors,
            } => {
                if !self.reads_disabled
                    && let Err(e) = self.put_folder(&rel, &id, root_ancestors.as_deref())
                {
                    tracing::warn!(error = %e, "failed to persist Drive folder ID in local.db");
                }
            }
            DbOp::AppendFile { rel, id } => {
                if !self.reads_disabled
                    && let Err(e) = self.append_file(&rel, &id)
                {
                    tracing::warn!(error = %e, "failed to persist Drive file ID in local.db");
                }
            }
            DbOp::MergeScannedFileIds {
                rel,
                scanned_ids,
                scan_is_complete,
            } => {
                if !self.reads_disabled
                    && let Err(e) =
                        self.merge_scanned_file_ids(&rel, &scanned_ids, scan_is_complete)
                {
                    tracing::warn!(
                        error = %e,
                        "failed to persist scanned Drive file IDs in local.db"
                    );
                }
            }
            DbOp::ApplyListedBatch {
                listed_entries,
                scan_is_complete,
            } => {
                if !self.reads_disabled
                    && let Err(e) = self.apply_listed_batch(&listed_entries, scan_is_complete)
                {
                    tracing::warn!(
                        error = %e,
                        "failed to persist listed Drive entries in local.db"
                    );
                }
            }
            DbOp::RemovePath { rel, reply } => {
                let res = self.remove_path(&rel);
                if res.is_err() {
                    self.reads_disabled = true;
                }
                let _ = reply.send(res);
            }
            DbOp::RemoveSubtree { rel_dir, reply } => {
                let res = self.remove_subtree(&rel_dir);
                if res.is_err() {
                    self.reads_disabled = true;
                }
                let _ = reply.send(res);
            }
            DbOp::ClearScope { reply } => {
                let res = self.clear_persisted_scope();
                let _ = reply.send(res);
            }
            DbOp::SeedFreshToken {
                token,
                mydrive_root_id,
                overlay,
                reply,
            } => {
                let res = self.seed_fresh_token(&token, mydrive_root_id.as_deref(), &overlay);
                let _ = reply.send(res);
            }
            DbOp::ApplyChangesAndPreload {
                root_segments,
                root_is_mydrive,
                mydrive_root_id,
                persisted_root_ancestors,
                changes,
                new_start_page_token,
                overlay,
                file_capacity,
                folder_capacity,
                reply,
            } => {
                let res = self.apply_changes_and_preload(
                    &root_segments,
                    root_is_mydrive,
                    mydrive_root_id.as_deref(),
                    &persisted_root_ancestors,
                    &changes,
                    &new_start_page_token,
                    &overlay,
                    file_capacity,
                    folder_capacity,
                );
                let _ = reply.send(res);
            }
            DbOp::FlushOverlay { overlay, reply } => {
                let res = self.flush_overlay(&overlay);
                if res.is_err() {
                    self.reads_disabled = true;
                }
                let _ = reply.send(res);
            }
            DbOp::PutAccessToken { ciphertext } => {
                if let Err(e) = self.put_access_token(&ciphertext) {
                    tracing::warn!(error = %e, "failed to persist encrypted Drive access token in local.db");
                }
            }
            DbOp::DeleteAccessToken => {
                if let Err(e) = self.delete_access_token() {
                    tracing::warn!(error = %e, "failed to delete Drive access token from local.db");
                }
            }
        }
    }

    fn put_access_token(&mut self, ciphertext: &[u8]) -> Result<(), rusqlite::Error> {
        let now = now_unix_ns();
        self.conn.execute(
            "INSERT OR REPLACE INTO gdrive_token_cache (scope, ciphertext, updated_at_ns)
             VALUES (?1, ?2, ?3)",
            params![&self.scope, ciphertext, now],
        )?;
        Ok(())
    }

    fn delete_access_token(&mut self) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM gdrive_token_cache WHERE scope = ?1",
            params![&self.scope],
        )?;
        Ok(())
    }

    fn get_folder(&self, rel: &str) -> Result<Option<String>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT file_id FROM gdrive_path_cache
                 WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1
                 LIMIT 1",
                params![&self.scope, rel],
                |r| r.get(0),
            )
            .optional()
    }

    fn get_file(&self, rel: &str) -> Result<SmallVec<[String; 1]>, rusqlite::Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT file_id FROM gdrive_path_cache
             WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 0",
        )?;
        let rows = stmt.query_map(params![&self.scope, rel], |r| r.get::<_, String>(0))?;
        let mut ids: SmallVec<[String; 1]> = SmallVec::new();
        for id in rows.flatten() {
            if !id.is_empty() && !ids.iter().any(|existing| existing == &id) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    fn maybe_prune_file_rows(&mut self, force_check: bool) -> Result<(), rusqlite::Error> {
        self.writes_since_prune = self.writes_since_prune.saturating_add(1);
        if !force_check && self.writes_since_prune < PERSISTED_PRUNE_WRITE_INTERVAL {
            return Ok(());
        }
        self.writes_since_prune = 0;
        let has_excess: bool = self.conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM gdrive_path_cache
                 WHERE scope = ?1 AND is_folder = 0
                 ORDER BY updated_at_ns DESC
                 LIMIT 1 OFFSET ?2
             )",
            params![&self.scope, self.max_persisted_file_rows as i64],
            |r| r.get(0),
        )?;
        if has_excess {
            self.conn.execute(
                "DELETE FROM gdrive_path_cache
                 WHERE scope = ?1 AND is_folder = 0
                   AND (rel_path, file_id) IN (
                       SELECT rel_path, file_id FROM gdrive_path_cache
                       WHERE scope = ?1 AND is_folder = 0
                       ORDER BY updated_at_ns DESC
                       LIMIT -1 OFFSET ?2
                   )",
                params![&self.scope, self.max_persisted_file_rows as i64],
            )?;
        }
        Ok(())
    }

    fn put_folder(
        &mut self,
        rel: &str,
        id: &str,
        root_ancestors: Option<&[(String, String)]>,
    ) -> Result<(), rusqlite::Error> {
        let now = now_unix_ns();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
            params![&self.scope, rel],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO gdrive_path_cache
             (scope, rel_path, file_id, is_folder, updated_at_ns)
             VALUES (?1, ?2, ?3, 1, ?4)",
            params![&self.scope, rel, id, now],
        )?;
        if let Some(ancestors) = root_ancestors
            && let Ok(anc_json) = serde_json::to_string(ancestors)
        {
            tx.execute(
                "UPDATE gdrive_change_state
                 SET root_ancestors_json = ?2, updated_at_ns = ?3
                 WHERE scope = ?1",
                params![&self.scope, &anc_json, now],
            )?;
        }
        tx.commit()
    }

    fn append_file(&mut self, rel: &str, id: &str) -> Result<(), rusqlite::Error> {
        let now = now_unix_ns();
        {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM gdrive_path_cache
                 WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1",
                params![&self.scope, rel],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO gdrive_path_cache
                 (scope, rel_path, file_id, is_folder, updated_at_ns)
                 VALUES (?1, ?2, ?3, 0, ?4)",
                params![&self.scope, rel, id, now],
            )?;
            tx.commit()?;
        }
        self.maybe_prune_file_rows(false)
    }

    fn merge_scanned_file_ids(
        &mut self,
        rel: &str,
        scanned_ids: &[String],
        scan_is_complete: bool,
    ) -> Result<(), rusqlite::Error> {
        let now = now_unix_ns();
        {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            if scan_is_complete {
                tx.execute(
                    "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
                    params![&self.scope, rel],
                )?;
            } else {
                tx.execute(
                    "DELETE FROM gdrive_path_cache
                     WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1",
                    params![&self.scope, rel],
                )?;
            }
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO gdrive_path_cache
                 (scope, rel_path, file_id, is_folder, updated_at_ns)
                 VALUES (?1, ?2, ?3, 0, ?4)",
            )?;
            for id in scanned_ids {
                ins.execute(params![&self.scope, rel, id, now])?;
            }
            drop(ins);
            tx.commit()?;
        }
        self.maybe_prune_file_rows(false)
    }

    fn apply_listed_batch(
        &mut self,
        listed_entries: &HashMap<String, ListedChild>,
        scan_is_complete: bool,
    ) -> Result<(), rusqlite::Error> {
        let now = now_unix_ns();
        let force_prune = listed_entries.len() >= 64;
        {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut del_all = tx.prepare_cached(
                "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
            )?;
            let mut del_folders = tx.prepare_cached(
                "DELETE FROM gdrive_path_cache
                 WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1",
            )?;
            let mut ins = tx.prepare_cached(
                "INSERT OR REPLACE INTO gdrive_path_cache
                 (scope, rel_path, file_id, is_folder, updated_at_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (child_rel, entry) in listed_entries {
                if is_lease_file_path(child_rel) {
                    continue;
                }
                match entry {
                    ListedChild::Folder(id) => {
                        del_all.execute(params![&self.scope, child_rel])?;
                        ins.execute(params![&self.scope, child_rel, id, 1i64, now])?;
                    }
                    ListedChild::Files(ids) => {
                        if scan_is_complete {
                            del_all.execute(params![&self.scope, child_rel])?;
                        } else {
                            del_folders.execute(params![&self.scope, child_rel])?;
                        }
                        for id in ids {
                            ins.execute(params![&self.scope, child_rel, id, 0i64, now])?;
                        }
                    }
                    ListedChild::Ambiguous => {
                        del_all.execute(params![&self.scope, child_rel])?;
                    }
                }
            }
            drop(del_all);
            drop(del_folders);
            drop(ins);
            tx.commit()?;
        }
        self.maybe_prune_file_rows(force_prune)
    }

    fn remove_path(&mut self, rel: &str) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
            params![&self.scope, rel],
        )?;
        Ok(())
    }

    fn remove_subtree(&mut self, rel_dir: &str) -> Result<(), rusqlite::Error> {
        delete_db_subtree(&self.conn, &self.scope, rel_dir)
    }

    fn flush_overlay(&mut self, overlay: &CooldownOverlay) -> Result<(), rusqlite::Error> {
        if overlay.is_empty_mutations() && overlay.root_ancestors.is_empty() {
            return Ok(());
        }
        let now = now_unix_ns();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let empty_inv = HashSet::new();
        flush_cooldown_overlay_tx(&tx, &self.scope, overlay, &empty_inv, now)?;
        if !overlay.root_ancestors.is_empty()
            && let Ok(anc_json) = serde_json::to_string(&overlay.root_ancestors)
        {
            tx.execute(
                "UPDATE gdrive_change_state
                 SET root_ancestors_json = ?2, updated_at_ns = ?3
                 WHERE scope = ?1",
                params![&self.scope, &anc_json, now],
            )?;
        }
        tx.commit()?;
        self.maybe_prune_file_rows(false)
    }

    fn clear_persisted_scope(&mut self) -> Result<(), rusqlite::Error> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM gdrive_path_cache WHERE scope = ?1",
            params![&self.scope],
        )?;
        tx.execute(
            "DELETE FROM gdrive_change_state WHERE scope = ?1",
            params![&self.scope],
        )?;
        tx.commit()
    }

    fn seed_fresh_token(
        &mut self,
        token: &str,
        mydrive_root_id: Option<&str>,
        overlay: &CooldownOverlay,
    ) -> Result<(), rusqlite::Error> {
        let now = now_unix_ns();
        let anc_json =
            serde_json::to_string(&overlay.root_ancestors).unwrap_or_else(|_| "[]".to_string());
        {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT OR REPLACE INTO gdrive_change_state
                 (scope, page_token, mydrive_root_id, root_ancestors_json, updated_at_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    &self.scope,
                    token,
                    mydrive_root_id.unwrap_or(""),
                    &anc_json,
                    now
                ],
            )?;
            let empty_inv = HashSet::new();
            flush_cooldown_overlay_tx(&tx, &self.scope, overlay, &empty_inv, now)?;
            tx.commit()?;
        }
        self.maybe_prune_file_rows(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_changes_and_preload(
        &mut self,
        root_segments: &[String],
        root_is_mydrive: bool,
        mydrive_root_id: Option<&str>,
        persisted_root_ancestors: &[(String, String)],
        changes: &[DriveChange],
        new_start_page_token: &str,
        overlay: &CooldownOverlay,
        file_capacity: usize,
        folder_capacity: usize,
    ) -> Result<DeltaApplyOutcome, rusqlite::Error> {
        let now = now_unix_ns();
        let mut wiped_scope = false;
        let mut invalidated: Vec<InvalidatedEntry> = Vec::new();
        let mut effective_root_ancestors = persisted_root_ancestors.to_vec();

        let (preload_folders, preload_files) = {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;

            // Fail closed if non-root persisted rows exist without a valid complete ancestor chain.
            if !root_segments.is_empty() {
                let has_rows: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM gdrive_path_cache WHERE scope = ?1)",
                    params![&self.scope],
                    |r| r.get(0),
                )?;
                let ancestors_valid = effective_root_ancestors.len() == root_segments.len()
                    && effective_root_ancestors
                        .iter()
                        .zip(root_segments.iter())
                        .all(|((seg, id), expected)| seg == expected && !id.is_empty());
                if has_rows && !ancestors_valid {
                    delete_db_subtree(&tx, &self.scope, "")?;
                    effective_root_ancestors.clear();
                    wiped_scope = true;
                }
            }

            if !wiped_scope {
                for change in changes {
                    let effective_id =
                        change
                            .file_id
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                change
                                    .file
                                    .as_ref()
                                    .map(|f| f.id.as_str())
                                    .filter(|s| !s.is_empty())
                            });
                    let Some(file_id) = effective_id else {
                        continue;
                    };

                    if change_invalidates_root_ancestors(
                        root_segments,
                        &effective_root_ancestors,
                        mydrive_root_id,
                        change,
                        file_id,
                    ) {
                        delete_db_subtree(&tx, &self.scope, "")?;
                        effective_root_ancestors.clear();
                        wiped_scope = true;
                        break;
                    }

                    let root_ancestors_complete = !root_segments.is_empty()
                        && effective_root_ancestors.len() == root_segments.len();
                    apply_single_change(
                        &tx,
                        &self.scope,
                        root_segments,
                        root_ancestors_complete,
                        root_is_mydrive,
                        mydrive_root_id,
                        change,
                        file_id,
                        &mut invalidated,
                    )?;
                }
            }

            // Flush any own-session tombstones and live RAM entries written during `!db_synced`.
            let invalidated_ids: HashSet<String> = invalidated
                .iter()
                .flat_map(|e| e.file_ids.iter().cloned())
                .collect();
            if !wiped_scope {
                flush_cooldown_overlay_tx(&tx, &self.scope, overlay, &invalidated_ids, now)?;
                if !overlay.root_ancestors.is_empty() {
                    effective_root_ancestors = overlay.root_ancestors.clone();
                }
            }

            // Defense in depth: remove any Lease file rows (`meta/leases/*`) if externally
            // injected into `local.db`, while preserving immutable ancestor folder `meta/leases`.
            let (lease_lo, lease_hi) = subtree_bounds("meta/leases");
            tx.execute(
                "DELETE FROM gdrive_path_cache
                 WHERE scope = ?1 AND rel_path >= ?2 AND rel_path < ?3",
                params![&self.scope, &lease_lo, &lease_hi],
            )?;

            let anc_json = serde_json::to_string(&effective_root_ancestors)
                .unwrap_or_else(|_| "[]".to_string());
            tx.execute(
                "INSERT OR REPLACE INTO gdrive_change_state
                 (scope, page_token, mydrive_root_id, root_ancestors_json, updated_at_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    &self.scope,
                    new_start_page_token,
                    mydrive_root_id.unwrap_or(""),
                    &anc_json,
                    now
                ],
            )?;

            // When `changes.is_empty()` and the scope was not wiped, skip scanning the full
            // `gdrive_path_cache` table into RAM: indexed L2 `local.db` lookups promote hot
            // folders and files lazily on demand with zero extra HTTP RTTs.
            let preloaded = if changes.is_empty() && !wiped_scope {
                (Vec::new(), Vec::new())
            } else {
                load_preload_rows_tx(&tx, &self.scope, file_capacity, folder_capacity)?
            };
            tx.commit()?;
            preloaded
        };

        if !changes.is_empty() || wiped_scope || !overlay.is_empty_mutations() {
            let _ = self.maybe_prune_file_rows(true);
        }

        Ok(DeltaApplyOutcome {
            wiped_scope,
            invalidated,
            preload_folders,
            preload_files,
            effective_root_ancestors,
        })
    }
}

/// Fast in-memory bounded RAM LRU cache (NEVER holds SQLite connection or blocks on disk I/O).
struct RamPathCache {
    root_is_mydrive: bool,
    file_capacity: usize,
    folder_capacity: usize,
    /// Bounded RAM LRU for file entries (`rel_path -> CachedFileEntry`).
    files: LruCache<String, CachedFileEntry>,
    /// Bounded RAM LRU for folder entries (`rel_path -> folder_id`), kept separate from files so
    /// high-churn `.bpack`/`.bwal` lookups never evict core Volume folder IDs.
    folders: LruCache<String, String>,
    /// Canonical opaque My Drive root folder ID (`GET /drive/v3/files/root?fields=id`).
    mydrive_root_id: Option<String>,
    /// Ordered `(segment_name, folder_id)` chain for all `root_segments`.
    root_ancestors: Vec<(String, String)>,
    /// `mutation_gen` at which `root_ancestors` was last populated via `put_folder` (reset to `0`
    /// on `reset_ram` / `clear_cooldown_overlay`) so `drain_concurrent_overlay_after` only exports
    /// `root_ancestors` that actually changed after `since_gen`.
    root_ancestors_gen: u64,
    /// `true` once startup `changes.list` delta sync (or fresh `startPageToken` seed) has
    /// succeeded. While `false`, persisted `local.db` rows are NEVER read or mutated so transient
    /// startup errors cannot serve unverified stale Drive IDs.
    db_synced: bool,
    /// `true` ONLY while a `LocalDbWorker` is attached and awaiting initial delta sync / seed.
    /// Always `false` in RAM-only mode, after sync finishes, or after persistence is disabled so
    /// `unsynced_*` overlays never grow unboundedly.
    record_cooldown_overlay: bool,
    /// Persisted `changes.list` page token loaded from `local.db` on open, awaiting delta sync.
    pending_page_token: Option<String>,
    /// Timestamp of the last failed startup sync attempt (for transient retry cooldown).
    last_sync_failure: Option<Instant>,
    /// Monotonic counter bumped on every RAM mutation/removal so concurrent L2 reads never
    /// promote stale rows after a concurrent invalidation and cooldown overlays capture only
    /// post-snapshot mutations.
    mutation_gen: u64,
    /// Paths removed/written while `record_cooldown_overlay && !db_synced`, tagged with the
    /// `mutation_gen` at which they were recorded.
    unsynced_removed_paths: HashMap<String, u64>,
    unsynced_removed_subtrees: HashMap<String, u64>,
    unsynced_live_folders: HashMap<String, (String, u64)>,
    unsynced_live_files: HashMap<String, (SmallVec<[String; 1]>, u64)>,
}

impl RamPathCache {
    fn new(
        root_is_mydrive: bool,
        file_capacity: usize,
        has_local_db: bool,
        sync_meta: PersistedSyncMeta,
    ) -> Self {
        let file_cap = file_capacity.max(1);
        let folder_cap = DEFAULT_GDRIVE_FOLDER_CACHE_CAPACITY;
        let mut folders = LruCache::new(NonZeroUsize::new(folder_cap).expect("folder_cap >= 1"));
        if root_is_mydrive {
            folders.put(String::new(), "root".to_string());
        }
        Self {
            root_is_mydrive,
            file_capacity: file_cap,
            folder_capacity: folder_cap,
            files: LruCache::new(NonZeroUsize::new(file_cap).expect("file_cap >= 1")),
            folders,
            mydrive_root_id: sync_meta.mydrive_root_id,
            root_ancestors: sync_meta.root_ancestors,
            root_ancestors_gen: 0,
            db_synced: false,
            record_cooldown_overlay: has_local_db,
            pending_page_token: sync_meta.page_token,
            last_sync_failure: None,
            mutation_gen: 0,
            unsynced_removed_paths: HashMap::new(),
            unsynced_removed_subtrees: HashMap::new(),
            unsynced_live_folders: HashMap::new(),
            unsynced_live_files: HashMap::new(),
        }
    }

    fn clear_cooldown_overlay(&mut self) {
        self.root_ancestors_gen = 0;
        self.unsynced_removed_paths.clear();
        self.unsynced_removed_subtrees.clear();
        self.unsynced_live_folders.clear();
        self.unsynced_live_files.clear();
    }

    fn disable_persistence(&mut self) {
        self.db_synced = false;
        self.record_cooldown_overlay = false;
        self.pending_page_token = None;
        self.clear_cooldown_overlay();
    }

    fn reset_ram(&mut self) {
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        self.files.clear();
        self.folders.clear();
        self.root_ancestors.clear();
        self.root_ancestors_gen = 0;
        if self.root_is_mydrive {
            self.folders.put(String::new(), "root".to_string());
        }
    }

    fn get_folder_l1(&mut self, rel: &str) -> (Option<String>, bool, u64) {
        if is_lease_file_path(rel) {
            return (None, false, self.mutation_gen);
        }
        if let Some(id) = self.folders.get(rel) {
            return (Some(id.clone()), false, self.mutation_gen);
        }
        (None, self.db_synced, self.mutation_gen)
    }

    fn get_file_l1(&mut self, rel: &str) -> (Option<String>, bool, u64) {
        if is_lease_file_path(rel) {
            return (None, false, self.mutation_gen);
        }
        if let Some(entry) = self.files.get(rel) {
            return (entry.ids.first().cloned(), false, self.mutation_gen);
        }
        (None, self.db_synced, self.mutation_gen)
    }

    fn promote_folder_from_l2(&mut self, rel: String, id: String, expected_gen: u64) {
        if self.db_synced && self.mutation_gen == expected_gen && !is_lease_file_path(&rel) {
            self.folders.put(rel, id);
        }
    }

    fn promote_file_from_l2(&mut self, rel: String, ids: SmallVec<[String; 1]>, expected_gen: u64) {
        if self.db_synced && self.mutation_gen == expected_gen && !is_lease_file_path(&rel) {
            self.files.put(
                rel,
                CachedFileEntry {
                    ids,
                    complete_for_delete: false,
                },
            );
        }
    }

    fn put_folder(
        &mut self,
        rel: String,
        id: String,
        root_ancestors: Option<Vec<(String, String)>>,
    ) -> bool {
        if is_lease_file_path(&rel) {
            return false;
        }
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        let mgen = self.mutation_gen;
        self.files.pop(&rel);
        self.folders.put(rel.clone(), id.clone());
        if let Some(ancestors) = root_ancestors {
            self.root_ancestors = ancestors;
            self.root_ancestors_gen = mgen;
        }
        if !self.db_synced {
            if self.record_cooldown_overlay {
                self.unsynced_removed_paths.remove(&rel);
                self.unsynced_live_files.remove(&rel);
                self.unsynced_live_folders.insert(rel, (id, mgen));
            }
            return false;
        }
        true
    }

    fn downgrade_for_put(&mut self, rel: &str) {
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        if let Some(entry) = self.files.peek_mut(rel) {
            entry.complete_for_delete = false;
        }
    }

    fn append_file_from_put(&mut self, rel: String, id: String) -> bool {
        if is_lease_file_path(&rel) {
            return false;
        }
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        let mgen = self.mutation_gen;
        self.folders.pop(&rel);
        let merged_ids = if let Some(entry) = self.files.get_mut(&rel) {
            if !entry.ids.iter().any(|existing| existing == &id) {
                entry.ids.push(id.clone());
            }
            // A `put_bytes()` cannot prove no earlier failed/retried upload left another
            // duplicate ID on Drive; require a full listing before skipping `files.list`.
            entry.complete_for_delete = false;
            entry.ids.clone()
        } else {
            let entry = CachedFileEntry::from_put(id.clone());
            let ids = entry.ids.clone();
            self.files.put(rel.clone(), entry);
            ids
        };
        if !self.db_synced {
            if self.record_cooldown_overlay {
                self.unsynced_removed_paths.remove(&rel);
                self.unsynced_live_folders.remove(&rel);
                self.unsynced_live_files.insert(rel, (merged_ids, mgen));
            }
            return false;
        }
        true
    }

    fn merge_scanned_file_ids_ram(
        &mut self,
        rel: &str,
        scanned_ids: SmallVec<[String; 1]>,
        scan_is_complete: bool,
    ) -> SmallVec<[String; 1]> {
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        self.folders.pop(rel);
        if scan_is_complete {
            let ids = scanned_ids.clone();
            self.files.put(
                rel.to_string(),
                CachedFileEntry {
                    ids: scanned_ids,
                    complete_for_delete: true,
                },
            );
            return ids;
        }
        // Overlapping `put_bytes()` may have appended newer ID(s): union scanned IDs with any
        // existing cached file IDs and force `complete_for_delete = false` so `delete()` runs a
        // live `files.list` lookup rather than missing an unenumerated duplicate.
        if let Some(entry) = self.files.get_mut(rel) {
            for id in scanned_ids {
                if !entry.ids.iter().any(|existing| existing == &id) {
                    entry.ids.push(id);
                }
            }
            entry.complete_for_delete = false;
            entry.ids.clone()
        } else {
            let ids = scanned_ids.clone();
            self.files.put(
                rel.to_string(),
                CachedFileEntry {
                    ids: scanned_ids,
                    complete_for_delete: false,
                },
            );
            ids
        }
    }

    fn merge_scanned_file_ids(
        &mut self,
        rel: String,
        scanned_ids: SmallVec<[String; 1]>,
        scan_is_complete: bool,
    ) -> bool {
        if is_lease_file_path(&rel) {
            return false;
        }
        let merged = self.merge_scanned_file_ids_ram(&rel, scanned_ids, scan_is_complete);
        let mgen = self.mutation_gen;
        if !self.db_synced {
            if self.record_cooldown_overlay {
                self.unsynced_removed_paths.remove(&rel);
                self.unsynced_live_folders.remove(&rel);
                self.unsynced_live_files.insert(rel, (merged, mgen));
            }
            return false;
        }
        true
    }

    fn apply_listed_batch(
        &mut self,
        listed_entries: &HashMap<String, ListedChild>,
        scan_is_complete: bool,
    ) -> bool {
        if listed_entries.is_empty() {
            return false;
        }
        for (child_rel, entry) in listed_entries {
            if is_lease_file_path(child_rel) {
                continue;
            }
            match entry {
                ListedChild::Folder(id) => {
                    self.mutation_gen = self.mutation_gen.wrapping_add(1);
                    let mgen = self.mutation_gen;
                    self.files.pop(child_rel);
                    self.folders.put(child_rel.clone(), id.clone());
                    if !self.db_synced && self.record_cooldown_overlay {
                        self.unsynced_removed_paths.remove(child_rel);
                        self.unsynced_live_files.remove(child_rel);
                        self.unsynced_live_folders
                            .insert(child_rel.clone(), (id.clone(), mgen));
                    }
                }
                ListedChild::Files(ids) => {
                    let merged =
                        self.merge_scanned_file_ids_ram(child_rel, ids.clone(), scan_is_complete);
                    let mgen = self.mutation_gen;
                    if !self.db_synced && self.record_cooldown_overlay {
                        self.unsynced_removed_paths.remove(child_rel);
                        self.unsynced_live_folders.remove(child_rel);
                        self.unsynced_live_files
                            .insert(child_rel.clone(), (merged, mgen));
                    }
                }
                ListedChild::Ambiguous => {
                    self.mutation_gen = self.mutation_gen.wrapping_add(1);
                    let mgen = self.mutation_gen;
                    self.files.pop(child_rel);
                    self.folders.pop(child_rel);
                    if !self.db_synced && self.record_cooldown_overlay {
                        self.unsynced_live_files.remove(child_rel);
                        self.unsynced_live_folders.remove(child_rel);
                        self.unsynced_removed_paths.insert(child_rel.clone(), mgen);
                    }
                }
            }
        }
        self.db_synced
    }

    fn remove_path(&mut self, rel: &str) -> (Option<CachedFileEntry>, bool) {
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        let mgen = self.mutation_gen;
        self.folders.pop(rel);
        let removed_file = self.files.pop(rel);
        if !self.db_synced {
            if self.record_cooldown_overlay {
                self.unsynced_live_files.remove(rel);
                self.unsynced_live_folders.remove(rel);
                self.unsynced_removed_paths.insert(rel.to_string(), mgen);
            }
            return (removed_file, false);
        }
        (removed_file, true)
    }

    fn remove_subtree_ram(&mut self, rel_dir: &str) {
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        if rel_dir.is_empty() {
            self.reset_ram();
            return;
        }
        let file_keys: Vec<String> = self
            .files
            .iter()
            .filter(|(k, _)| is_path_in_subtree(k, rel_dir))
            .map(|(k, _)| k.clone())
            .collect();
        for k in file_keys {
            self.files.pop(&k);
        }
        let folder_keys: Vec<String> = self
            .folders
            .iter()
            .filter(|(k, _)| is_path_in_subtree(k, rel_dir))
            .map(|(k, _)| k.clone())
            .collect();
        for k in folder_keys {
            self.folders.pop(&k);
        }
    }

    fn remove_subtree(&mut self, rel_dir: &str) -> bool {
        self.remove_subtree_ram(rel_dir);
        let mgen = self.mutation_gen;
        if !self.db_synced {
            if self.record_cooldown_overlay {
                self.unsynced_live_files
                    .retain(|k, _| !is_path_in_subtree(k, rel_dir));
                self.unsynced_live_folders
                    .retain(|k, _| !is_path_in_subtree(k, rel_dir));
                self.unsynced_removed_subtrees
                    .insert(rel_dir.to_string(), mgen);
            }
            return false;
        }
        true
    }

    /// Snapshot (clone without draining) the current cooldown overlay plus `mutation_gen` so a
    /// failed SQLite sync/seed never discards recorded cooldown mutations.
    fn snapshot_cooldown_overlay(&self) -> (CooldownOverlay, u64) {
        let overlay = CooldownOverlay {
            removed_paths: self.unsynced_removed_paths.keys().cloned().collect(),
            removed_subtrees: self.unsynced_removed_subtrees.keys().cloned().collect(),
            live_folders: self
                .unsynced_live_folders
                .iter()
                .map(|(k, (v, _))| (k.clone(), v.clone()))
                .collect(),
            live_files: self
                .unsynced_live_files
                .iter()
                .map(|(k, (v, _))| (k.clone(), v.clone()))
                .collect(),
            root_ancestors: self.root_ancestors.clone(),
        };
        (overlay, self.mutation_gen)
    }

    /// Drain all cooldown entries and return ONLY mutations recorded strictly after `since_gen`
    /// (concurrent mutations that arrived while the DB worker was executing sync/seed).
    fn drain_concurrent_overlay_after(&mut self, since_gen: u64) -> CooldownOverlay {
        let removed_paths: HashSet<String> = self
            .unsynced_removed_paths
            .drain()
            .filter_map(|(k, g)| (g > since_gen).then_some(k))
            .collect();
        let removed_subtrees: HashSet<String> = self
            .unsynced_removed_subtrees
            .drain()
            .filter_map(|(k, g)| (g > since_gen).then_some(k))
            .collect();
        let live_folders: HashMap<String, String> = self
            .unsynced_live_folders
            .drain()
            .filter_map(|(k, (v, g))| (g > since_gen).then_some((k, v)))
            .collect();
        let live_files: HashMap<String, SmallVec<[String; 1]>> = self
            .unsynced_live_files
            .drain()
            .filter_map(|(k, (v, g))| (g > since_gen).then_some((k, v)))
            .collect();
        let root_ancestors = if self.root_ancestors_gen > since_gen {
            self.root_ancestors.clone()
        } else {
            Vec::new()
        };
        self.root_ancestors_gen = 0;
        CooldownOverlay {
            removed_paths,
            removed_subtrees,
            live_folders,
            live_files,
            root_ancestors,
        }
    }

    fn finish_delta_sync(
        &mut self,
        outcome: DeltaApplyOutcome,
        mydrive_root_id: Option<String>,
        since_gen: u64,
    ) -> CooldownOverlay {
        let mut concurrent_overlay = self.drain_concurrent_overlay_after(since_gen);
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        if let Some(id) = mydrive_root_id {
            self.mydrive_root_id = Some(id);
        }

        if outcome.wiped_scope {
            // Scope was wiped by root-ancestor invalidation: discard any pre-wipe concurrent
            // overlay rather than resurrecting stale root ancestors or paths into RAM / `local.db`.
            self.reset_ram();
            self.pending_page_token = None;
            self.record_cooldown_overlay = false;
            self.db_synced = true;
            self.last_sync_failure = None;
            return CooldownOverlay::default();
        }

        let invalidated_ids: HashSet<String> = outcome
            .invalidated
            .iter()
            .flat_map(|e| e.file_ids.iter().cloned())
            .collect();
        if !invalidated_ids.is_empty() {
            concurrent_overlay
                .live_folders
                .retain(|_, id| !invalidated_ids.contains(id));
            concurrent_overlay.live_files.retain(|_, ids| {
                ids.retain(|id| !invalidated_ids.contains(id));
                !ids.is_empty()
            });
        }

        // Only pop RAM entries whose `file_id` actually matches the invalidated ID (so a
        // fresh own-session replacement uploaded during cooldown is not mistakenly evicted).
        for inv in outcome.invalidated {
            if inv.is_folder {
                let should_remove = self.folders.peek(&inv.rel_path).is_some_and(|cur_id| {
                    inv.file_ids.is_empty() || inv.file_ids.iter().any(|id| id == cur_id)
                });
                if should_remove {
                    self.remove_subtree_ram(&inv.rel_path);
                }
            } else {
                let should_remove = self.files.peek(&inv.rel_path).is_some_and(|entry| {
                    inv.file_ids.is_empty()
                        || entry
                            .ids
                            .iter()
                            .any(|cur_id| inv.file_ids.iter().any(|id| id == cur_id))
                });
                if should_remove {
                    self.files.pop(&inv.rel_path);
                }
            }
        }
        if concurrent_overlay.root_ancestors.is_empty() {
            self.root_ancestors = outcome.effective_root_ancestors;
        }

        let is_concurrently_removed = |rel: &str| {
            concurrent_overlay.removed_paths.contains(rel)
                || concurrent_overlay
                    .removed_subtrees
                    .iter()
                    .any(|dir| is_path_in_subtree(rel, dir))
        };

        // Insert oldest-first so the most recently updated rows land at the MRU head, never
        // resurrecting paths deleted concurrently while the DB worker was running.
        for (rel, id) in outcome.preload_folders.into_iter().rev() {
            if !self.folders.contains(&rel) && !is_concurrently_removed(&rel) {
                self.folders.put(rel, id);
            }
        }
        for (rel, ids) in outcome.preload_files.into_iter().rev() {
            if !self.files.contains(&rel) && !is_concurrently_removed(&rel) {
                self.files.put(
                    rel,
                    CachedFileEntry {
                        ids,
                        complete_for_delete: false,
                    },
                );
            }
        }

        self.pending_page_token = None;
        self.record_cooldown_overlay = false;
        self.db_synced = true;
        self.last_sync_failure = None;
        concurrent_overlay
    }

    fn finish_fresh_seed(
        &mut self,
        mydrive_root_id: Option<String>,
        since_gen: u64,
    ) -> CooldownOverlay {
        let concurrent_overlay = self.drain_concurrent_overlay_after(since_gen);
        self.mutation_gen = self.mutation_gen.wrapping_add(1);
        if let Some(id) = mydrive_root_id {
            self.mydrive_root_id = Some(id);
        }
        self.pending_page_token = None;
        self.record_cooldown_overlay = false;
        self.db_synced = true;
        self.last_sync_failure = None;
        concurrent_overlay
    }
}

struct PutGenerationGuard<'a> {
    in_flight_puts: &'a AtomicUsize,
    put_generation: &'a AtomicU64,
}

impl<'a> PutGenerationGuard<'a> {
    fn enter(in_flight_puts: &'a AtomicUsize, put_generation: &'a AtomicU64) -> Self {
        in_flight_puts.fetch_add(1, Ordering::SeqCst);
        put_generation.fetch_add(1, Ordering::SeqCst);
        Self {
            in_flight_puts,
            put_generation,
        }
    }
}

impl Drop for PutGenerationGuard<'_> {
    fn drop(&mut self) {
        self.put_generation.fetch_add(1, Ordering::SeqCst);
        self.in_flight_puts.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Direct Google Drive v3 client routed through a caller-supplied [`HttpTransporter`]
/// (typically wrapped in [`crate::remote::PriorityHttpTransport`]).
pub(crate) struct DirectGdriveClient {
    root_display: String,
    root_segments: Vec<String>,
    credentials: GdriveCredentials,
    transport: HttpTransporter,
    limiter_config: PriorityLimiterConfig,
    token: AsyncMutex<Option<(Zeroizing<String>, Instant)>>,
    /// Bounded RAM LRU relative-path -> Google Drive file/folder ID(s) cache, preserving
    /// duplicate file IDs (`SmallVec<[String; 1]>`). Never holds SQLite I/O locks.
    /// Lease files (`meta/leases/*`) are strictly excluded (`ADR-0001`/`0007`), while immutable
    /// ancestor folder IDs (`""`, `"meta"`, `"meta/leases"`) may be cached and self-heal on
    /// `404` or empty live listings.
    path_cache: Mutex<RamPathCache>,
    /// Optional dedicated single-threaded FIFO worker owning the `PRAGMA synchronous = NORMAL`
    /// SQLite persistence connection for `local.db`. Every op is enqueued while holding
    /// `path_cache.lock()` and drained strictly FIFO off Tokio async worker threads.
    local_db: Option<LocalDbWorker>,
    /// Fast-path atomic flag set once startup `changes.list` delta sync (or `startPageToken`
    /// seeding) has completed (or immediately `true` when `local_db_path` is `None`).
    delta_synced: AtomicBool,
    /// Singleflight lock serializing startup `changes.list` / `startPageToken` sync.
    sync_lock: AsyncMutex<()>,
    /// Monotonic counter bumped on every `put_bytes()` entry and exit so concurrent `list()` /
    /// `resolve_file_id()` scans detect overlapping uploads and fall back to union + `complete_for_delete = false`.
    put_generation: AtomicU64,
    /// Active concurrent `put_bytes()` count, paired with `put_generation` to detect scans
    /// completely enclosed inside a single long-running upload.
    in_flight_puts: AtomicUsize,
    /// Serializes folder-creation walks so concurrent uploads never create duplicate folders.
    dir_lock: AsyncMutex<()>,
    /// Pool of pre-generated Google Drive file IDs (`files.generateIds`) for duplicate-free
    /// resumable upload session re-initialization.
    id_pool: Mutex<VecDeque<String>>,
    /// Serializes `files.generateIds` refills so concurrent uploads share a single batch fetch.
    id_refill_lock: AsyncMutex<()>,
    /// Latched to `false` when the endpoint does not support `files.generateIds` (clean fallback).
    generate_ids_supported: AtomicBool,
    metrics: Arc<VolumeMetrics>,
}

impl std::fmt::Debug for DirectGdriveClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectGdriveClient")
            .field("root", &self.root_display)
            .finish_non_exhaustive()
    }
}

fn normalize_root(raw: &str) -> (String, Vec<String>) {
    let segs: Vec<String> = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let display = if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}/", segs.join("/"))
    };
    (display, segs)
}

fn normalize_rel_path(path: &str) -> String {
    path.trim_matches('/').to_string()
}

fn split_parent_name(rel_path: &str) -> (&str, &str) {
    match rel_path.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", rel_path),
    }
}

fn escape_drive_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\\' || ch == '\'' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// `Lease` file paths (`meta/leases/*`) MUST NEVER use `path_cache` (`ADR-0001`/`0007`).
///
/// Immutable ancestor folder IDs (`""`, `"meta"`, `"meta/leases"`) ARE cacheable (and self-heal
/// on `404` / empty listing) so `verify_lease_uncached()` executes a live `files.list` + direct
/// `download_media_by_id` in `<= 2` RTTs.
fn is_lease_file_path(rel_path: &str) -> bool {
    rel_path.starts_with("meta/leases/")
}

/// `Lease` directory or file paths (`meta/leases` or `meta/leases/*`) that MUST NEVER block on
/// or trigger `changes.list` / `startPageToken` delta sync (`ADR-0001`/`0007`).
fn is_lease_dir_or_file_path(rel_path: &str) -> bool {
    rel_path == "meta/leases" || rel_path.starts_with("meta/leases/")
}

/// Immutable write-once Bottomless object paths that never overwrite an existing file,
/// allowing uploads to skip the pre-upload `files.list` existence check (0 lookup RTTs).
fn is_immutable_path(rel_path: &str) -> bool {
    (rel_path.starts_with("packs/") && rel_path.ends_with(".bpack"))
        || rel_path.starts_with("meta/leases/")
        || (rel_path.starts_with("meta/epochs/")
            && (rel_path.ends_with(".bwal")
                || rel_path.ends_with(".bsnap")
                || rel_path.ends_with(".db.zst.enc")
                || rel_path.ends_with(".manifest.json.enc")))
}

/// Parse a `308 Resume Incomplete` `Range: bytes=0-<last>` header into the next 256 KiB-aligned
/// byte offset strictly below `total_len` (or `0` when no `Range` header is present).
fn parse_resumable_range_offset(headers: &http::HeaderMap, total_len: usize) -> usize {
    let Some(raw) = headers.get(RANGE).and_then(|v| v.to_str().ok()) else {
        return 0;
    };
    let trimmed = raw.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("bytes=") {
        r
    } else if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bytes=") {
        &trimmed[6..]
    } else {
        return 0;
    };
    let first_range = rest.split(',').next().unwrap_or("").trim();
    let Some((start_str, end_str)) = first_range.split_once('-') else {
        return 0;
    };
    if start_str.trim() != "0" {
        return 0;
    }
    let Ok(last_byte) = end_str.trim().parse::<usize>() else {
        return 0;
    };
    let next_byte = last_byte.saturating_add(1);
    if next_byte >= total_len {
        return (total_len.saturating_sub(1) / RESUMABLE_CHUNK_GRANULARITY)
            * RESUMABLE_CHUNK_GRANULARITY;
    }
    (next_byte / RESUMABLE_CHUNK_GRANULARITY) * RESUMABLE_CHUNK_GRANULARITY
}

fn parse_completed_file(
    resp_bytes: &[u8],
    target: &ResumableTarget<'_>,
    total_len: usize,
    context: &str,
) -> Result<String, RemoteError> {
    if resp_bytes.is_empty() {
        return Err(RemoteError::Backend(format!(
            "{context} returned empty 2xx response body"
        )));
    }

    let parsed: DriveCompletedFile = serde_json::from_slice(resp_bytes).map_err(|e| {
        RemoteError::Backend(format!("parse {context} 2xx response JSON failed: {e}"))
    })?;
    if parsed.id.is_empty() {
        return Err(RemoteError::Backend(format!(
            "{context} 2xx response missing file id"
        )));
    }
    let expected_id = match target {
        ResumableTarget::Create { pregen_id, .. } => pregen_id.as_deref(),
        ResumableTarget::Patch { existing_id } => Some(*existing_id),
    };
    if let Some(expected) = expected_id
        && parsed.id != expected
    {
        return Err(RemoteError::Backend(format!(
            "{context} 2xx response file id '{}' did not match expected '{expected}'",
            parsed.id
        )));
    }

    match parsed.size.as_deref() {
        Some(size_str) => {
            let actual_len = size_str.parse::<usize>().map_err(|e| {
                RemoteError::Backend(format!(
                    "parse {context} 2xx response size '{size_str}' failed: {e}"
                ))
            })?;
            if actual_len != total_len {
                return Err(RemoteError::Backend(format!(
                    "{context} 2xx response size mismatch (expected {total_len}, got {actual_len})"
                )));
            }
        }
        None if total_len > 0 => {
            return Err(RemoteError::Backend(format!(
                "{context} 2xx response missing size for {total_len}-byte payload"
            )));
        }
        None => {}
    }

    Ok(parsed.id)
}

impl DirectGdriveClient {
    pub(crate) fn new(
        root: &str,
        credentials: GdriveCredentials,
        transport: HttpTransporter,
        limiter_config: PriorityLimiterConfig,
        metrics: Arc<VolumeMetrics>,
        local_db_path: Option<PathBuf>,
        path_cache_capacity: Option<usize>,
    ) -> Self {
        let (root_display, root_segments) = normalize_root(root);
        let capacity = path_cache_capacity
            .unwrap_or(DEFAULT_GDRIVE_PATH_CACHE_CAPACITY)
            .max(1);
        let max_persisted_file_rows = capacity.saturating_mul(4).max(MIN_PERSISTED_FILE_ROWS);

        let (local_db, mut sync_meta) = match local_db_path {
            Some(path) => match LocalCacheDb::open(
                &path,
                root_display.clone(),
                &root_segments,
                max_persisted_file_rows,
                &credentials,
            ) {
                Ok((db, meta)) => match LocalDbWorker::spawn(db) {
                    Ok(worker) => (Some(worker), meta),
                    Err(e) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %e,
                            "failed to spawn Google Drive local.db worker thread; falling back to RAM-only LRU"
                        );
                        (
                            None,
                            PersistedSyncMeta {
                                page_token: None,
                                mydrive_root_id: None,
                                root_ancestors: Vec::new(),
                                preloaded_token: None,
                            },
                        )
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to open local.db for Google Drive path cache; falling back to RAM-only LRU"
                    );
                    (
                        None,
                        PersistedSyncMeta {
                            page_token: None,
                            mydrive_root_id: None,
                            root_ancestors: Vec::new(),
                            preloaded_token: None,
                        },
                    )
                }
            },
            None => (
                None,
                PersistedSyncMeta {
                    page_token: None,
                    mydrive_root_id: None,
                    root_ancestors: Vec::new(),
                    preloaded_token: None,
                },
            ),
        };

        let preloaded_token = sync_meta.preloaded_token.take();
        let has_local_db = local_db.is_some();
        let delta_synced = !has_local_db;
        let ram_cache =
            RamPathCache::new(root_segments.is_empty(), capacity, has_local_db, sync_meta);
        Self {
            root_display,
            root_segments,
            credentials,
            transport,
            limiter_config,
            token: AsyncMutex::new(preloaded_token),
            path_cache: Mutex::new(ram_cache),
            local_db,
            delta_synced: AtomicBool::new(delta_synced),
            sync_lock: AsyncMutex::new(()),
            put_generation: AtomicU64::new(0),
            in_flight_puts: AtomicUsize::new(0),
            dir_lock: AsyncMutex::new(()),
            id_pool: Mutex::new(VecDeque::new()),
            id_refill_lock: AsyncMutex::new(()),
            generate_ids_supported: AtomicBool::new(true),
            metrics,
        }
    }

    pub(crate) fn root(&self) -> &str {
        &self.root_display
    }

    /// Eagerly prime the cached OAuth2 access token once before fanning out concurrent requests
    /// during Volume cold startup. When `local.db` holds a persisted `changes.list` page token,
    /// also runs the fast 1-RTT delta sync (skipping full SQLite preload when `changes.is_empty()`)
    /// so subsequent parallel `meta/volume.json` and `meta/leases/` verification safely reuse
    /// delta-validated L2 folder/file IDs without ever trusting unverified/trashed entries.
    pub(crate) async fn prime_auth(&self) -> Result<(), RemoteError> {
        self.access_token(None).await?;
        let has_pending_delta = !self.delta_synced.load(Ordering::Acquire)
            && self.path_cache.lock().pending_page_token.is_some();
        if has_pending_delta {
            self.ensure_delta_synced().await?;
        }
        Ok(())
    }

    async fn fetch_mydrive_root_id(&self) -> Result<Option<String>, RemoteError> {
        let uri = format!("{DRIVE_FILES_API}/root?fields=id&supportsAllDrives=true");
        let (status, headers, bytes) = self
            .send_authed(Method::GET, &uri, &[], Buffer::new())
            .await?;
        if !status.is_success() {
            let err = Self::map_http_error(status, &headers, &bytes, "drive files.get root");
            if matches!(err, RemoteError::InvalidGrant(_)) || err.is_transport_or_availability() {
                return Err(err);
            }
            return Ok(None);
        }
        let parsed: DriveIdOnly = serde_json::from_slice(&bytes)
            .map_err(|e| RemoteError::Backend(format!("parse drive files.get root failed: {e}")))?;
        Ok((!parsed.id.is_empty()).then_some(parsed.id))
    }

    async fn fetch_start_page_token(&self) -> Result<String, RemoteError> {
        let uri = format!("{DRIVE_CHANGES_START_PAGE_TOKEN_API}?supportsAllDrives=true");
        let (status, headers, bytes) = self
            .send_authed(Method::GET, &uri, &[], Buffer::new())
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(
                status,
                &headers,
                &bytes,
                "drive changes.getStartPageToken",
            ));
        }
        let parsed: DriveStartPageTokenResponse = serde_json::from_slice(&bytes).map_err(|e| {
            RemoteError::Backend(format!("parse drive changes.getStartPageToken failed: {e}"))
        })?;
        if parsed.start_page_token.is_empty() {
            return Err(RemoteError::Backend(
                "drive changes.getStartPageToken returned empty startPageToken".into(),
            ));
        }
        Ok(parsed.start_page_token)
    }

    async fn fetch_changes_since(
        &self,
        start_token: &str,
    ) -> Result<ChangesListOutcome, RemoteError> {
        let mut all_changes = Vec::new();
        let mut page_token = start_token.to_string();
        let mut pages_fetched = 0usize;

        loop {
            let uri = {
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("pageToken", &page_token)
                    .append_pair("pageSize", "1000")
                    .append_pair("spaces", "drive")
                    .append_pair("includeItemsFromAllDrives", "true")
                    .append_pair("supportsAllDrives", "true")
                    .append_pair(
                        "fields",
                        "nextPageToken,newStartPageToken,changes(fileId,removed,file(id,name,parents,trashed,mimeType))",
                    );
                format!("{DRIVE_CHANGES_API}?{}", ser.finish())
            };

            let (status, headers, bytes) = self
                .send_authed(Method::GET, &uri, &[], Buffer::new())
                .await?;
            if matches!(
                status,
                StatusCode::GONE | StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
            ) {
                return Ok(ChangesListOutcome::TokenExpired);
            }
            if !status.is_success() {
                return Err(Self::map_http_error(
                    status,
                    &headers,
                    &bytes,
                    "drive changes.list",
                ));
            }
            let parsed: DriveChangeList = serde_json::from_slice(&bytes).map_err(|e| {
                RemoteError::Backend(format!("parse drive changes.list failed: {e}"))
            })?;
            all_changes.extend(parsed.changes);
            pages_fetched += 1;

            if let Some(next) = parsed.next_page_token.filter(|t| !t.is_empty()) {
                if pages_fetched >= MAX_CHANGES_LIST_PAGES {
                    tracing::info!(
                        root = %self.root_display,
                        pages_fetched,
                        "Google Drive changes.list exceeded page cap; resetting persisted path cache"
                    );
                    return Ok(ChangesListOutcome::TokenExpired);
                }
                page_token = next;
                continue;
            }
            if let Some(new_start) = parsed.new_start_page_token.filter(|t| !t.is_empty()) {
                return Ok(ChangesListOutcome::Synced {
                    changes: all_changes,
                    new_start_page_token: new_start,
                });
            }
            return Err(RemoteError::Backend(
                "drive changes.list response missing both nextPageToken and newStartPageToken"
                    .into(),
            ));
        }
    }

    fn enqueue_db_op_locked(&self, cache: &mut RamPathCache, op: DbOp) -> bool {
        if self.local_db.as_ref().is_some_and(|w| w.send(op)) {
            true
        } else {
            cache.disable_persistence();
            false
        }
    }

    async fn await_invalidation_reply(
        &self,
        rx: Option<oneshot::Receiver<Result<(), rusqlite::Error>>>,
        context: &str,
    ) {
        let Some(rx) = rx else {
            return;
        };
        if !matches!(rx.await, Ok(Ok(()))) {
            tracing::warn!(
                context,
                "failed to invalidate Drive path cache in local.db; disabling local.db persistence"
            );
            self.path_cache.lock().disable_persistence();
        }
    }

    /// Singleflight startup sync applying Google Drive `changes.list` deltas to persisted
    /// `local.db` path entries (or seeding an initial `startPageToken` + canonical My Drive root
    /// ID on first open).
    ///
    /// - NEVER invoked for `meta/leases` or `meta/leases/*` (`ADR-0001`/`0007`).
    /// - All `rusqlite` I/O runs strictly FIFO on the dedicated [`LocalDbWorker`] thread off Tokio
    ///   async workers and never while holding `path_cache.lock()`.
    /// - Cooldown overlays are snapshotted (never drained before SQLite commit), and any concurrent
    ///   mutations that arrive during sync are flushed into the FIFO queue BEFORE releasing
    ///   `path_cache.lock()` with `db_synced = true` so no subsequent L2 read observes stale rows.
    /// - On HTTP `410`/`400`/`404` invalid token or excessive pagination drift: wipes persisted
    ///   scope + stale token + cooldown overlay, re-seeds `startPageToken`, and falls back cleanly
    ///   to on-demand `files.list`. If SQLite wipe fails, `db_synced` stays `false`.
    /// - On transient network/5xx/429 failure: leaves `db_synced = false` so unverified persisted
    ///   entries in `local.db` are NEVER served, preserving `local.db` for retry once online.
    async fn ensure_delta_synced(&self) -> Result<(), RemoteError> {
        if self.delta_synced.load(Ordering::Acquire) {
            return Ok(());
        }
        let _sync_guard = self.sync_lock.lock().await;
        if self.delta_synced.load(Ordering::Acquire) {
            return Ok(());
        }

        if self.local_db.is_none() {
            self.delta_synced.store(true, Ordering::Release);
            return Ok(());
        }

        let (
            pending_token,
            mut mydrive_root_id,
            persisted_ancestors,
            file_cap,
            folder_cap,
            in_cooldown,
        ) = {
            let cache = self.path_cache.lock();
            let in_cooldown = cache
                .last_sync_failure
                .is_some_and(|t| t.elapsed() < DELTA_SYNC_RETRY_COOLDOWN);
            (
                cache.pending_page_token.clone(),
                cache.mydrive_root_id.clone(),
                cache.root_ancestors.clone(),
                cache.file_capacity,
                cache.folder_capacity,
                in_cooldown,
            )
        };
        if in_cooldown {
            return Ok(());
        }

        // Isolate delta sync inside its own retry-exhaustion tracker so transient sync failures
        // never leak `TRANSPORT_RETRIES_EXHAUSTED` into caller retry loops.
        let (sync_res, _) = with_retry_exhaustion_tracker(with_default_remote_lane(
            RemoteLane::Foreground,
            async {
                if mydrive_root_id.is_none() {
                    mydrive_root_id = self.fetch_mydrive_root_id().await?;
                }

                if let Some(ref token) = pending_token {
                    match self.fetch_changes_since(token).await? {
                        ChangesListOutcome::Synced {
                            changes,
                            new_start_page_token,
                        } => {
                            let (snapshot_gen, reply_rx) = {
                                let mut cache = self.path_cache.lock();
                                let (overlay, mgen) = cache.snapshot_cooldown_overlay();
                                let (tx, rx) = oneshot::channel();
                                let sent = self.enqueue_db_op_locked(
                                    &mut cache,
                                    DbOp::ApplyChangesAndPreload {
                                        root_segments: self.root_segments.clone(),
                                        root_is_mydrive: self.root_segments.is_empty(),
                                        mydrive_root_id: mydrive_root_id.clone(),
                                        persisted_root_ancestors: persisted_ancestors,
                                        changes,
                                        new_start_page_token,
                                        overlay,
                                        file_capacity: file_cap,
                                        folder_capacity: folder_cap,
                                        reply: tx,
                                    },
                                );
                                (mgen, sent.then_some(rx))
                            };

                            let outcome_res = match reply_rx {
                                Some(rx) => rx.await,
                                None => {
                                    self.delta_synced.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            };

                            match outcome_res {
                                Ok(Ok(outcome)) => {
                                    let flush_rx = {
                                        let mut cache = self.path_cache.lock();
                                        let concurrent_overlay = cache.finish_delta_sync(
                                            outcome,
                                            mydrive_root_id,
                                            snapshot_gen,
                                        );
                                        if !concurrent_overlay.is_empty_mutations()
                                            || !concurrent_overlay.root_ancestors.is_empty()
                                        {
                                            let (tx, rx) = oneshot::channel();
                                            let sent = self.enqueue_db_op_locked(
                                                &mut cache,
                                                DbOp::FlushOverlay {
                                                    overlay: concurrent_overlay,
                                                    reply: tx,
                                                },
                                            );
                                            sent.then_some(rx)
                                        } else {
                                            None
                                        }
                                    };
                                    self.await_invalidation_reply(
                                        flush_rx,
                                        "post-delta-sync overlay flush",
                                    )
                                    .await;
                                    self.delta_synced.store(true, Ordering::Release);
                                    return Ok(());
                                }
                                Ok(Err(e)) => {
                                    tracing::warn!(
                                        error = %e,
                                        "failed to apply Drive changes to local.db; bypassing persisted cache"
                                    );
                                    self.path_cache.lock().last_sync_failure = Some(Instant::now());
                                    return Ok(());
                                }
                                Err(_) => {
                                    tracing::warn!(
                                        "Drive local.db worker disconnected during delta sync; disabling persistence"
                                    );
                                    self.path_cache.lock().disable_persistence();
                                    self.delta_synced.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            }
                        }
                        ChangesListOutcome::TokenExpired => {
                            tracing::info!(
                                root = %self.root_display,
                                "Google Drive changes.list pageToken expired/invalid; clearing persisted path cache and re-seeding"
                            );
                            let clear_rx = {
                                let mut cache = self.path_cache.lock();
                                let (tx, rx) = oneshot::channel();
                                self.enqueue_db_op_locked(&mut cache, DbOp::ClearScope { reply: tx })
                                    .then_some(rx)
                            };
                            let clear_res = match clear_rx {
                                Some(rx) => rx.await,
                                None => {
                                    self.delta_synced.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            };
                            match clear_res {
                                Ok(Ok(())) => {
                                    let mut cache = self.path_cache.lock();
                                    cache.reset_ram();
                                    cache.clear_cooldown_overlay();
                                    cache.pending_page_token = None;
                                    cache.db_synced = false;
                                }
                                Ok(Err(e)) => {
                                    tracing::warn!(
                                        error = %e,
                                        "failed to clear expired Drive cache scope in local.db; keeping local.db bypassed"
                                    );
                                    let mut cache = self.path_cache.lock();
                                    cache.reset_ram();
                                    cache.db_synced = false;
                                    cache.last_sync_failure = Some(Instant::now());
                                    return Ok(());
                                }
                                Err(_) => {
                                    tracing::warn!(
                                        "Drive local.db worker disconnected during scope clear; disabling persistence"
                                    );
                                    self.path_cache.lock().disable_persistence();
                                    self.delta_synced.store(true, Ordering::Release);
                                    return Ok(());
                                }
                            }
                        }
                    }
                }

                // Fresh open or post-410 reset: fetch and persist a new `startPageToken`.
                let fresh_token = self.fetch_start_page_token().await?;
                let (snapshot_gen, seed_rx) = {
                    let mut cache = self.path_cache.lock();
                    let (overlay, mgen) = cache.snapshot_cooldown_overlay();
                    let (tx, rx) = oneshot::channel();
                    let sent = self.enqueue_db_op_locked(
                        &mut cache,
                        DbOp::SeedFreshToken {
                            token: fresh_token,
                            mydrive_root_id: mydrive_root_id.clone(),
                            overlay,
                            reply: tx,
                        },
                    );
                    (mgen, sent.then_some(rx))
                };
                let seed_res = match seed_rx {
                    Some(rx) => rx.await,
                    None => {
                        self.delta_synced.store(true, Ordering::Release);
                        return Ok(());
                    }
                };

                match seed_res {
                    Ok(Ok(())) => {
                        let flush_rx = {
                            let mut cache = self.path_cache.lock();
                            let concurrent_overlay =
                                cache.finish_fresh_seed(mydrive_root_id, snapshot_gen);
                            if !concurrent_overlay.is_empty_mutations()
                                || !concurrent_overlay.root_ancestors.is_empty()
                            {
                                let (tx, rx) = oneshot::channel();
                                let sent = self.enqueue_db_op_locked(
                                    &mut cache,
                                    DbOp::FlushOverlay {
                                        overlay: concurrent_overlay,
                                        reply: tx,
                                    },
                                );
                                sent.then_some(rx)
                            } else {
                                None
                            }
                        };
                        self.await_invalidation_reply(flush_rx, "post-seed overlay flush")
                            .await;
                        self.delta_synced.store(true, Ordering::Release);
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "failed to persist Drive startPageToken in local.db");
                        self.path_cache.lock().last_sync_failure = Some(Instant::now());
                    }
                    Err(_) => {
                        tracing::warn!("Drive local.db worker disconnected during token seed");
                        self.path_cache.lock().disable_persistence();
                        self.delta_synced.store(true, Ordering::Release);
                    }
                }
                Ok::<(), RemoteError>(())
            },
        ))
        .await;

        match sync_res {
            Ok(()) => Ok(()),
            Err(RemoteError::InvalidGrant(msg)) => Err(RemoteError::InvalidGrant(msg)),
            Err(err) => {
                tracing::warn!(
                    root = %self.root_display,
                    error = %err,
                    "Google Drive startup delta sync failed; bypassing unverified persisted path cache"
                );
                self.path_cache.lock().last_sync_failure = Some(Instant::now());
                Ok(())
            }
        }
    }

    fn delete_persisted_access_token(&self) {
        if let Some(ref db) = self.local_db {
            let _ = db.send(DbOp::DeleteAccessToken);
        }
    }

    fn persist_access_token(&self, access_token: &str, raw_expires_in_secs: u64) {
        if raw_expires_in_secs < GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS {
            return;
        }
        let Some(ref db) = self.local_db else {
            return;
        };
        let cached = CachedGdriveAccessToken {
            access_token: access_token.to_string(),
            expires_at_unix_secs: now_unix_secs().saturating_add(raw_expires_in_secs),
        };
        match encrypt_cached_access_token(&self.credentials, &self.root_display, &cached) {
            Ok(ciphertext) => {
                let _ = db.send(DbOp::PutAccessToken { ciphertext });
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to encrypt Drive access token for local.db cache");
            }
        }
    }

    async fn access_token(&self, failed_token: Option<&str>) -> Result<String, RemoteError> {
        let mut guard = self.token.lock().await;
        if let Some((ref tok, expires_at)) = *guard
            && Instant::now() < expires_at
            && failed_token.is_none_or(|failed| failed != tok.as_str())
        {
            return Ok((**tok).clone());
        }

        // Clear any rejected or expired token before refreshing so a failed refresh (e.g.
        // `invalid_grant`) never leaves a known-dead token cached in RAM or `local.db`.
        *guard = None;
        self.delete_persisted_access_token();

        let form_body = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.credentials.client_id)
            .append_pair("client_secret", &self.credentials.client_secret)
            .append_pair("refresh_token", &self.credentials.refresh_token)
            .append_pair("grant_type", "refresh_token")
            .finish();

        let req = Request::builder()
            .method(Method::POST)
            .uri(OAUTH_TOKEN_URL)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Buffer::from(Bytes::from(form_body)))
            .map_err(|e| RemoteError::Backend(format!("build OAuth token request failed: {e}")))?;

        // Always execute OAuth2 token refreshes in the Foreground lane so a background upload
        // holding `self.token.lock()` cannot priority-invert foreground requests behind
        // background rate-limit waiters.
        let resp = with_remote_lane(RemoteLane::Foreground, self.transport.send(req))
            .await
            .map_err(RemoteError::from)?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body_bytes = resp.into_body().to_bytes();

        if !status.is_success() {
            let text = String::from_utf8_lossy(&body_bytes).into_owned();
            if is_invalid_grant_error(&text) {
                return Err(RemoteError::InvalidGrant(text));
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                return Err(RemoteError::RateLimited {
                    message: format!("Google OAuth token refresh failed ({status}): {text}"),
                    retry_after_secs: parse_retry_after(&headers).map(|d| d.as_secs()),
                });
            }
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                return Err(RemoteError::PermissionDenied(format!(
                    "Google OAuth token refresh failed ({status}): {text}"
                )));
            }
            return Err(RemoteError::Backend(format!(
                "Google OAuth token refresh failed ({status}): {text}"
            )));
        }

        let parsed: TokenResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
            RemoteError::Backend(format!("parse Google OAuth token response failed: {e}"))
        })?;
        let raw_expires_in = parsed.expires_in.unwrap_or(3600);
        let ttl_secs = raw_expires_in
            .saturating_sub(GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS)
            .max(30);
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs);
        self.persist_access_token(&parsed.access_token, raw_expires_in);
        *guard = Some((Zeroizing::new(parsed.access_token.clone()), expires_at));
        Ok(parsed.access_token)
    }

    async fn send_authed(
        &self,
        method: Method,
        uri: &str,
        extra_headers: &[(&str, String)],
        body: Buffer,
    ) -> Result<(StatusCode, http::HeaderMap, Bytes), RemoteError> {
        let mut failed_token: Option<String> = None;
        for attempt in 0..2 {
            let tok = self.access_token(failed_token.as_deref()).await?;
            let mut builder = Request::builder()
                .method(method.clone())
                .uri(uri)
                .header(AUTHORIZATION, format!("Bearer {tok}"));
            for (k, v) in extra_headers {
                builder = builder.header(*k, v.as_str());
            }
            let req = builder.body(body.clone()).map_err(|e| {
                RemoteError::Backend(format!("build Drive HTTP request failed: {e}"))
            })?;

            let resp = self.transport.send(req).await.map_err(RemoteError::from)?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = resp.into_body().to_bytes();

            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                failed_token = Some(tok);
                continue;
            }
            return Ok((status, headers, bytes));
        }
        unreachable!()
    }

    fn map_http_error(
        status: StatusCode,
        headers: &http::HeaderMap,
        body: &[u8],
        context: &str,
    ) -> RemoteError {
        let text = String::from_utf8_lossy(body);
        let retry_after_secs = parse_retry_after(headers).map(|d| d.as_secs());
        match classify_gdrive_error_body(body) {
            GdriveErrorClass::InvalidGrant => {
                return RemoteError::InvalidGrant(format!("{context} ({status}): {text}"));
            }
            GdriveErrorClass::PermanentQuota(reason) => {
                return RemoteError::Permanent(format!(
                    "{context} ({status}, reason={reason}): {text}"
                ));
            }
            GdriveErrorClass::RateLimit(reason) => {
                return RemoteError::RateLimited {
                    message: format!("{context} ({status}, reason={reason}): {text}"),
                    retry_after_secs,
                };
            }
            GdriveErrorClass::BackendError => {
                return RemoteError::Backend(format!(
                    "{context} ({status}, reason=backendError): {text}"
                ));
            }
            GdriveErrorClass::Other => {}
        }
        match status {
            StatusCode::NOT_FOUND => RemoteError::NotFound(format!("{context}: {text}")),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                RemoteError::PermissionDenied(format!("{context} ({status}): {text}"))
            }
            StatusCode::TOO_MANY_REQUESTS => RemoteError::RateLimited {
                message: format!("{context} ({status}): {text}"),
                retry_after_secs,
            },
            StatusCode::NOT_IMPLEMENTED => {
                RemoteError::Unsupported(format!("{context} ({status}): {text}"))
            }
            s if s.is_client_error() && s != StatusCode::REQUEST_TIMEOUT => {
                RemoteError::Permanent(format!("{context} ({status}): {text}"))
            }
            _ => RemoteError::Backend(format!("{context} ({status}): {text}")),
        }
    }

    async fn find_child_in_parent(
        &self,
        parent_id: &str,
        name: &str,
        folders_only: Option<bool>,
    ) -> Result<Vec<DriveFileItem>, RemoteError> {
        let mut q = format!(
            "name = '{}' and '{}' in parents and trashed = false",
            escape_drive_query(name),
            escape_drive_query(parent_id),
        );
        match folders_only {
            Some(true) => q.push_str(&format!(" and mimeType = '{FOLDER_MIME_TYPE}'")),
            Some(false) => q.push_str(&format!(" and mimeType != '{FOLDER_MIME_TYPE}'")),
            None => {}
        }

        let mut all_files = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let uri = {
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("q", &q)
                    .append_pair("pageSize", "100")
                    .append_pair("fields", "nextPageToken,files(id,name,mimeType)")
                    .append_pair("supportsAllDrives", "true")
                    .append_pair("includeItemsFromAllDrives", "true");
                if let Some(ref tok) = page_token {
                    ser.append_pair("pageToken", tok);
                }
                format!("{DRIVE_FILES_API}?{}", ser.finish())
            };

            let (status, headers, bytes) = self
                .send_authed(Method::GET, &uri, &[], Buffer::new())
                .await?;
            if !status.is_success() {
                return Err(Self::map_http_error(
                    status,
                    &headers,
                    &bytes,
                    "drive files.list",
                ));
            }
            let parsed: DriveFileList = serde_json::from_slice(&bytes)
                .map_err(|e| RemoteError::Backend(format!("parse drive files.list failed: {e}")))?;
            all_files.extend(parsed.files);
            match parsed.next_page_token {
                Some(tok) if !tok.is_empty() => page_token = Some(tok),
                _ => break,
            }
        }
        Ok(all_files)
    }

    async fn create_folder_in_parent(
        &self,
        parent_id: &str,
        name: &str,
    ) -> Result<String, RemoteError> {
        let payload = json!({
            "name": name,
            "mimeType": FOLDER_MIME_TYPE,
            "parents": [parent_id],
        })
        .to_string();
        let uri = format!("{DRIVE_FILES_API}?fields=id&supportsAllDrives=true");
        let (status, headers, bytes) = self
            .send_authed(
                Method::POST,
                &uri,
                &[(CONTENT_TYPE.as_str(), "application/json".to_string())],
                Buffer::from(Bytes::from(payload)),
            )
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(
                status,
                &headers,
                &bytes,
                "drive create folder",
            ));
        }
        let parsed: DriveIdOnly = serde_json::from_slice(&bytes)
            .map_err(|e| RemoteError::Backend(format!("parse drive create folder failed: {e}")))?;
        Ok(parsed.id)
    }

    async fn lookup_folder_cache(&self, rel: &str) -> Option<String> {
        let hit = self.cached_folder_id(rel).await;
        if hit.is_some() {
            self.metrics.record_path_cache_hit();
        } else {
            self.metrics.record_path_cache_miss();
        }
        hit
    }

    async fn lookup_file_cache(&self, rel: &str) -> Option<String> {
        let hit = self.cached_file_id(rel).await;
        if hit.is_some() {
            self.metrics.record_path_cache_hit();
        } else {
            self.metrics.record_path_cache_miss();
        }
        hit
    }

    async fn cached_folder_id(&self, rel: &str) -> Option<String> {
        if is_lease_file_path(rel) {
            return None;
        }
        let (l1_hit, l2_rx, gen_before) = {
            let mut cache = self.path_cache.lock();
            let (hit, can_query_l2, gen_before) = cache.get_folder_l1(rel);
            if hit.is_some() || !can_query_l2 {
                (hit, None, gen_before)
            } else {
                let (tx, rx) = oneshot::channel();
                let sent = self.enqueue_db_op_locked(
                    &mut cache,
                    DbOp::GetFolder {
                        rel: rel.to_string(),
                        reply: tx,
                    },
                );
                (None, sent.then_some(rx), gen_before)
            }
        };
        if l1_hit.is_some() {
            return l1_hit;
        }
        let found = l2_rx?.await.ok()?.ok()??;
        self.path_cache
            .lock()
            .promote_folder_from_l2(rel.to_string(), found.clone(), gen_before);
        Some(found)
    }

    async fn cached_file_id(&self, rel: &str) -> Option<String> {
        if is_lease_file_path(rel) {
            return None;
        }
        let (l1_hit, l2_rx, gen_before) = {
            let mut cache = self.path_cache.lock();
            let (hit, can_query_l2, gen_before) = cache.get_file_l1(rel);
            if hit.is_some() || !can_query_l2 {
                (hit, None, gen_before)
            } else {
                let (tx, rx) = oneshot::channel();
                let sent = self.enqueue_db_op_locked(
                    &mut cache,
                    DbOp::GetFile {
                        rel: rel.to_string(),
                        reply: tx,
                    },
                );
                (None, sent.then_some(rx), gen_before)
            }
        };
        if l1_hit.is_some() {
            return l1_hit;
        }
        let ids = l2_rx?.await.ok()?.ok()?;
        let first = ids.first().cloned()?;
        self.path_cache
            .lock()
            .promote_file_from_l2(rel.to_string(), ids, gen_before);
        Some(first)
    }

    fn cache_folder_id(
        &self,
        rel: String,
        id: String,
        root_ancestors: Option<Vec<(String, String)>>,
    ) {
        if is_lease_file_path(&rel) {
            return;
        }
        let mut cache = self.path_cache.lock();
        let should_persist = cache.put_folder(rel.clone(), id.clone(), root_ancestors.clone());
        if should_persist {
            self.enqueue_db_op_locked(
                &mut cache,
                DbOp::PutFolder {
                    rel,
                    id,
                    root_ancestors,
                },
            );
        }
    }

    fn cache_append_file_id_from_put(&self, rel: String, id: String) {
        if is_lease_file_path(&rel) {
            return;
        }
        let mut cache = self.path_cache.lock();
        let should_persist = cache.append_file_from_put(rel.clone(), id.clone());
        if should_persist {
            self.enqueue_db_op_locked(&mut cache, DbOp::AppendFile { rel, id });
        }
    }

    async fn cache_remove_path(&self, rel: &str) -> Option<CachedFileEntry> {
        let (removed, reply_rx) = {
            let mut cache = self.path_cache.lock();
            let (removed, should_persist) = cache.remove_path(rel);
            let rx = if should_persist {
                let (tx, rx) = oneshot::channel();
                self.enqueue_db_op_locked(
                    &mut cache,
                    DbOp::RemovePath {
                        rel: rel.to_string(),
                        reply: tx,
                    },
                )
                .then_some(rx)
            } else {
                None
            };
            (removed, rx)
        };
        self.await_invalidation_reply(reply_rx, "remove_path").await;
        removed
    }

    async fn cache_remove_subtree(&self, rel_dir: &str) {
        let reply_rx = {
            let mut cache = self.path_cache.lock();
            let should_persist = cache.remove_subtree(rel_dir);
            if should_persist {
                let (tx, rx) = oneshot::channel();
                self.enqueue_db_op_locked(
                    &mut cache,
                    DbOp::RemoveSubtree {
                        rel_dir: rel_dir.to_string(),
                        reply: tx,
                    },
                )
                .then_some(rx)
            } else {
                None
            }
        };
        self.await_invalidation_reply(reply_rx, "remove_subtree")
            .await;
    }

    fn snapshot_put_state(&self) -> (u64, usize) {
        let put_gen = self.put_generation.load(Ordering::SeqCst);
        let in_flight = self.in_flight_puts.load(Ordering::SeqCst);
        (put_gen, in_flight)
    }

    fn scan_had_no_overlapping_puts(&self, before: (u64, usize)) -> bool {
        let in_flight_after = self.in_flight_puts.load(Ordering::SeqCst);
        let gen_after = self.put_generation.load(Ordering::SeqCst);
        before.1 == 0 && in_flight_after == 0 && before.0 == gen_after
    }

    async fn resolve_existing_root(
        &self,
        bypass_cache: bool,
    ) -> Result<Option<(String, bool)>, RemoteError> {
        if !bypass_cache && let Some(id) = self.lookup_folder_cache("").await {
            return Ok(Some((id, true)));
        }
        let mut cur_id = "root".to_string();
        let mut ancestors: Vec<(String, String)> = Vec::with_capacity(self.root_segments.len());
        let mut unambiguous = true;
        for seg in &self.root_segments {
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            if found.len() > 1 {
                unambiguous = false;
            }
            let Some(item) = found.into_iter().next() else {
                self.cache_remove_subtree("").await;
                return Ok(None);
            };
            cur_id = item.id;
            ancestors.push((seg.clone(), cur_id.clone()));
        }
        if unambiguous {
            let anc_opt = (!ancestors.is_empty()).then_some(ancestors);
            self.cache_folder_id(String::new(), cur_id.clone(), anc_opt);
        } else {
            self.cache_remove_subtree("").await;
        }
        Ok(Some((cur_id, false)))
    }

    async fn ensure_root_locked(&self, bypass_cache: bool) -> Result<(String, bool), RemoteError> {
        if !bypass_cache && let Some(id) = self.lookup_folder_cache("").await {
            return Ok((id, true));
        }
        let mut cur_id = "root".to_string();
        let mut ancestors: Vec<(String, String)> = Vec::with_capacity(self.root_segments.len());
        let mut unambiguous = true;
        for seg in &self.root_segments {
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            if found.len() > 1 {
                unambiguous = false;
            }
            cur_id = if let Some(item) = found.into_iter().next() {
                item.id
            } else {
                self.create_folder_in_parent(&cur_id, seg).await?
            };
            ancestors.push((seg.clone(), cur_id.clone()));
        }
        if unambiguous {
            let anc_opt = (!ancestors.is_empty()).then_some(ancestors);
            self.cache_folder_id(String::new(), cur_id.clone(), anc_opt);
        } else {
            self.cache_remove_subtree("").await;
        }
        Ok((cur_id, false))
    }

    /// Resolve ALL matching folder IDs for `rel_dir` (used for `meta/leases` paths so duplicate
    /// sibling `root`/`meta`/`leases` folders on Google Drive never hide a newer fencing `Lease`
    /// record). Only caches the single-ID fast path when every traversed ancestor is unambiguous
    /// (`len == 1`), and NEVER reads unsynced `local.db` rows before `ensure_delta_synced()`.
    async fn resolve_existing_folder_ids_all(
        &self,
        rel_dir: &str,
        bypass_cache: bool,
    ) -> Result<(Vec<String>, bool), RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        if !bypass_cache && let Some(id) = self.lookup_folder_cache(&rel).await {
            return Ok((vec![id], true));
        }

        let mut cur_parents = vec!["root".to_string()];
        let mut ancestors: Vec<(String, String)> = Vec::with_capacity(self.root_segments.len());
        let mut unambiguous = true;

        for seg in &self.root_segments {
            let mut next_parents = Vec::new();
            for pid in &cur_parents {
                let found = self.find_child_in_parent(pid, seg, Some(true)).await?;
                for item in found {
                    if !item.id.is_empty() && !next_parents.iter().any(|id| id == &item.id) {
                        next_parents.push(item.id);
                    }
                }
            }
            if next_parents.is_empty() {
                self.cache_remove_subtree("").await;
                return Ok((Vec::new(), false));
            }
            if next_parents.len() != 1 {
                unambiguous = false;
            } else if unambiguous {
                ancestors.push((seg.clone(), next_parents[0].clone()));
            }
            cur_parents = next_parents;
        }
        if unambiguous {
            let anc_opt = (!ancestors.is_empty()).then_some(ancestors);
            self.cache_folder_id(String::new(), cur_parents[0].clone(), anc_opt);
        } else {
            self.cache_remove_subtree("").await;
        }

        if rel.is_empty() {
            return Ok((cur_parents, false));
        }

        let mut prefix = String::new();
        for seg in rel.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            let mut next_parents = Vec::new();
            for pid in &cur_parents {
                let found = self.find_child_in_parent(pid, seg, Some(true)).await?;
                for item in found {
                    if !item.id.is_empty() && !next_parents.iter().any(|id| id == &item.id) {
                        next_parents.push(item.id);
                    }
                }
            }
            if next_parents.is_empty() {
                self.cache_remove_subtree(&prefix).await;
                return Ok((Vec::new(), false));
            }
            if next_parents.len() != 1 {
                unambiguous = false;
            }
            if unambiguous {
                self.cache_folder_id(prefix.clone(), next_parents[0].clone(), None);
            } else {
                self.cache_remove_subtree(&prefix).await;
            }
            cur_parents = next_parents;
        }

        Ok((cur_parents, false))
    }

    async fn resolve_existing_folder_inner(
        &self,
        rel_dir: &str,
        bypass_cache: bool,
    ) -> Result<Option<(String, bool)>, RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        let mut force_live = bypass_cache;

        for attempt in 0..2 {
            if !force_live && let Some(id) = self.lookup_folder_cache(&rel).await {
                return Ok(Some((id, true)));
            }
            let Some((mut cur_id, mut used_cache)) = self.resolve_existing_root(force_live).await?
            else {
                return Ok(None);
            };
            if rel.is_empty() {
                return Ok(Some((cur_id, used_cache)));
            }

            let mut prefix = String::new();
            let mut retry_live = false;
            let mut unambiguous = true;
            for seg in rel.split('/').filter(|s| !s.is_empty()) {
                let parent_prefix = prefix.clone();
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if !force_live && let Some(cached) = self.cached_folder_id(&prefix).await {
                    cur_id = cached;
                    used_cache = true;
                    continue;
                }
                let found = match self.find_child_in_parent(&cur_id, seg, Some(true)).await {
                    Ok(items) => items,
                    Err(RemoteError::NotFound(_)) if used_cache && !force_live && attempt == 0 => {
                        self.cache_remove_subtree(&parent_prefix).await;
                        retry_live = true;
                        break;
                    }
                    Err(err) => return Err(err),
                };
                if found.len() > 1 {
                    unambiguous = false;
                }
                let Some(item) = found.into_iter().next() else {
                    self.cache_remove_subtree(&prefix).await;
                    return Ok(None);
                };
                cur_id = item.id;
                used_cache = false;
                if unambiguous {
                    self.cache_folder_id(prefix.clone(), cur_id.clone(), None);
                } else {
                    self.cache_remove_subtree(&prefix).await;
                }
            }
            if retry_live {
                force_live = true;
                continue;
            }
            return Ok(Some((cur_id, used_cache)));
        }
        Ok(None)
    }

    async fn ensure_folder_inner(
        &self,
        rel_dir: &str,
        bypass_cache: bool,
    ) -> Result<(String, bool), RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        if !bypass_cache && let Some(id) = self.lookup_folder_cache(&rel).await {
            return Ok((id, true));
        }
        let _guard = self.dir_lock.lock().await;
        let mut force_live = bypass_cache;
        for attempt in 0..2 {
            if !force_live && let Some(id) = self.cached_folder_id(&rel).await {
                return Ok((id, true));
            }
            let (mut cur_id, mut used_cache) = self.ensure_root_locked(force_live).await?;
            if rel.is_empty() {
                return Ok((cur_id, used_cache));
            }

            let mut prefix = String::new();
            let mut retry_live = false;
            let mut unambiguous = true;
            for seg in rel.split('/').filter(|s| !s.is_empty()) {
                let parent_prefix = prefix.clone();
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if !force_live && let Some(cached) = self.cached_folder_id(&prefix).await {
                    cur_id = cached;
                    used_cache = true;
                    continue;
                }
                let found = match self.find_child_in_parent(&cur_id, seg, Some(true)).await {
                    Ok(items) => items,
                    Err(RemoteError::NotFound(_)) if used_cache && !force_live && attempt == 0 => {
                        self.cache_remove_subtree(&parent_prefix).await;
                        retry_live = true;
                        break;
                    }
                    Err(err) => return Err(err),
                };
                if found.len() > 1 {
                    unambiguous = false;
                }
                cur_id = if let Some(item) = found.into_iter().next() {
                    item.id
                } else {
                    match self.create_folder_in_parent(&cur_id, seg).await {
                        Ok(id) => id,
                        Err(RemoteError::NotFound(_))
                            if used_cache && !force_live && attempt == 0 =>
                        {
                            self.cache_remove_subtree(&parent_prefix).await;
                            retry_live = true;
                            break;
                        }
                        Err(err) => return Err(err),
                    }
                };
                used_cache = false;
                if unambiguous {
                    self.cache_folder_id(prefix.clone(), cur_id.clone(), None);
                } else {
                    self.cache_remove_subtree(&prefix).await;
                }
            }
            if retry_live {
                force_live = true;
                continue;
            }
            return Ok((cur_id, used_cache));
        }
        unreachable!("ensure_folder_inner loop returns within 2 attempts")
    }

    async fn resolve_file_id(
        &self,
        rel_path: &str,
        bypass_cache: bool,
    ) -> Result<Option<String>, RemoteError> {
        let lease_file = is_lease_file_path(rel_path);
        if !bypass_cache
            && !lease_file
            && let Some(id) = self.lookup_file_cache(rel_path).await
        {
            return Ok(Some(id));
        }
        let (parent, name) = split_parent_name(rel_path);
        if name.is_empty() {
            return Ok(None);
        }

        let mut bypass_folder = bypass_cache;
        for attempt in 0..2 {
            let (parent_ids, used_cached_folder) = if lease_file {
                self.resolve_existing_folder_ids_all(parent, bypass_folder)
                    .await?
            } else {
                match self
                    .resolve_existing_folder_inner(parent, bypass_folder)
                    .await?
                {
                    Some((id, used)) => (vec![id], used),
                    None => (Vec::new(), false),
                }
            };
            if parent_ids.is_empty() {
                return Ok(None);
            }
            let put_before = self.snapshot_put_state();
            let mut found = Vec::new();
            let mut retry_stale = false;
            for parent_id in &parent_ids {
                match self
                    .find_child_in_parent(parent_id, name, Some(false))
                    .await
                {
                    Ok(items) => found.extend(items),
                    Err(RemoteError::NotFound(_)) if used_cached_folder && attempt == 0 => {
                        self.cache_remove_subtree(parent).await;
                        retry_stale = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            if retry_stale {
                bypass_folder = true;
                continue;
            }
            if found.is_empty() {
                if lease_file && used_cached_folder && attempt == 0 {
                    self.cache_remove_subtree(parent).await;
                    bypass_folder = true;
                    continue;
                }
                if !lease_file {
                    // T3 #100 TOCTOU invariant: acquire `path_cache.lock()` FIRST, then check
                    // `scan_had_no_overlapping_puts` and enqueue DB removal under the same lock.
                    let reply_rx = {
                        let mut cache = self.path_cache.lock();
                        if self.scan_had_no_overlapping_puts(put_before) {
                            let (_, should_persist) = cache.remove_path(rel_path);
                            if should_persist {
                                let (tx, rx) = oneshot::channel();
                                self.enqueue_db_op_locked(
                                    &mut cache,
                                    DbOp::RemovePath {
                                        rel: rel_path.to_string(),
                                        reply: tx,
                                    },
                                )
                                .then_some(rx)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    self.await_invalidation_reply(reply_rx, "resolve_file_id empty")
                        .await;
                }
                return Ok(None);
            }
            let mut ids: SmallVec<[String; 1]> = SmallVec::new();
            for item in found {
                if !ids.iter().any(|existing| existing == &item.id) {
                    ids.push(item.id);
                }
            }
            let first_id = ids[0].clone();
            if !lease_file {
                // T3 #100 TOCTOU invariant: acquire `path_cache.lock()` FIRST, then compute
                // `scan_is_complete` and perform RAM merge + FIFO DB enqueue under the same lock.
                let mut cache = self.path_cache.lock();
                let scan_is_complete = self.scan_had_no_overlapping_puts(put_before);
                let should_persist = cache.merge_scanned_file_ids(
                    rel_path.to_string(),
                    ids.clone(),
                    scan_is_complete,
                );
                if should_persist {
                    self.enqueue_db_op_locked(
                        &mut cache,
                        DbOp::MergeScannedFileIds {
                            rel: rel_path.to_string(),
                            scanned_ids: ids.into_iter().collect(),
                            scan_is_complete,
                        },
                    );
                }
            }
            return Ok(Some(first_id));
        }
        Ok(None)
    }

    pub(crate) async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, async {
            let rel = normalize_rel_path(path);
            let lease_any = is_lease_dir_or_file_path(&rel);
            if !lease_any {
                self.ensure_delta_synced().await?;
            }
            let _ = self.ensure_folder_inner(&rel, false).await?;
            Ok(())
        })
        .await
    }

    async fn patch_existing_file(
        &self,
        existing_id: &str,
        data: Bytes,
    ) -> Result<Option<StatusCode>, RemoteError> {
        if data.len() <= MULTIPART_UPLOAD_MAX_BYTES {
            let uri = format!(
                "{DRIVE_UPLOAD_API}/{existing_id}?uploadType=media&fields=id&supportsAllDrives=true"
            );
            let (status, headers, bytes) = self
                .send_authed(
                    Method::PATCH,
                    &uri,
                    &[(
                        CONTENT_TYPE.as_str(),
                        "application/octet-stream".to_string(),
                    )],
                    Buffer::from(data),
                )
                .await?;
            if status.is_success() {
                return Ok(None);
            }
            if status == StatusCode::NOT_FOUND {
                return Ok(Some(StatusCode::NOT_FOUND));
            }
            return Err(Self::map_http_error(
                status,
                &headers,
                &bytes,
                "drive media PATCH",
            ));
        }

        // Payloads > 5 MiB must use resumable PATCH (Google Drive v3 5 MiB `uploadType=media` cap).
        match self
            .execute_resumable_upload(ResumableTarget::Patch { existing_id }, data)
            .await
        {
            Ok(_) => Ok(None),
            Err(RemoteError::NotFound(_)) => Ok(Some(StatusCode::NOT_FOUND)),
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn put_bytes(&self, path: &str, data: Bytes) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, async {
            let rel = normalize_rel_path(path);
            let lease_file = is_lease_file_path(&rel);
            let lease_any = is_lease_dir_or_file_path(&rel);
            if !lease_any {
                self.ensure_delta_synced().await?;
            }
            let _put_guard = PutGenerationGuard::enter(&self.in_flight_puts, &self.put_generation);
            if !lease_file {
                self.path_cache.lock().downgrade_for_put(&rel);
            }
            let (parent, name) = split_parent_name(&rel);
            if name.is_empty() {
                return Err(RemoteError::Permanent(format!(
                    "cannot put empty path '{path}'"
                )));
            }
            let (mut parent_id, mut used_cached_parent) =
                self.ensure_folder_inner(parent, false).await?;

            // For mutable paths (e.g. `meta/volume.json`), overwrite existing file via PATCH.
            // If a cached file ID returns 404, re-resolve once bypassing cache before falling
            // back to POST so we never create duplicate same-named files on Google Drive.
            if !is_immutable_path(&rel) {
                let mut bypass_cache = lease_file;
                for attempt in 0..2 {
                    let Some(existing_id) = self.resolve_file_id(&rel, bypass_cache).await? else {
                        break;
                    };
                    match self.patch_existing_file(&existing_id, data.clone()).await? {
                        None => return Ok(()),
                        Some(StatusCode::NOT_FOUND) => {
                            if !lease_file {
                                let _ = self.cache_remove_path(&rel).await;
                            }
                            if attempt == 0 && !bypass_cache {
                                bypass_cache = true;
                                continue;
                            }
                            break;
                        }
                        Some(_) => break,
                    }
                }
            }

            let file_id = loop {
                let upload_res = if data.len() <= MULTIPART_UPLOAD_MAX_BYTES {
                    self.upload_multipart(&parent_id, name, data.clone()).await
                } else {
                    self.upload_resumable_single_put(&parent_id, name, data.clone())
                        .await
                };
                match upload_res {
                    Ok(id) => break id,
                    Err(RemoteError::NotFound(_)) if used_cached_parent => {
                        self.cache_remove_subtree(parent).await;
                        let (fresh_parent, _) = self.ensure_folder_inner(parent, true).await?;
                        parent_id = fresh_parent;
                        used_cached_parent = false;
                    }
                    Err(err) => return Err(err),
                }
            };
            self.cache_append_file_id_from_put(rel, file_id);
            Ok(())
        })
        .await
    }

    async fn upload_multipart(
        &self,
        parent_id: &str,
        name: &str,
        data: Bytes,
    ) -> Result<String, RemoteError> {
        let mut rng_bytes = [0u8; 16];
        crate::crypto::fill_os_random(&mut rng_bytes);
        let boundary = format!("bl_mp_{}", hex::encode(rng_bytes));
        let metadata = json!({
            "name": name,
            "parents": [parent_id],
        })
        .to_string();

        let prefix = format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let suffix = format!("\r\n--{boundary}--\r\n");

        let body = Buffer::from_iter([Bytes::from(prefix), data, Bytes::from(suffix)]);
        let uri =
            format!("{DRIVE_UPLOAD_API}?uploadType=multipart&fields=id&supportsAllDrives=true");
        let content_type = format!("multipart/related; boundary={boundary}");

        let (status, headers, bytes) = self
            .send_authed(
                Method::POST,
                &uri,
                &[(CONTENT_TYPE.as_str(), content_type)],
                body,
            )
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(
                status,
                &headers,
                &bytes,
                "drive multipart upload",
            ));
        }
        let parsed: DriveIdOnly = serde_json::from_slice(&bytes).map_err(|e| {
            RemoteError::Backend(format!("parse drive multipart upload response failed: {e}"))
        })?;
        Ok(parsed.id)
    }

    async fn next_generated_id(&self) -> Result<Option<String>, RemoteError> {
        if !self.generate_ids_supported.load(Ordering::Acquire) {
            return Ok(None);
        }
        if let Some(id) = self.id_pool.lock().pop_front() {
            return Ok(Some(id));
        }

        let _refill_guard = self.id_refill_lock.lock().await;
        if !self.generate_ids_supported.load(Ordering::Acquire) {
            return Ok(None);
        }
        if let Some(id) = self.id_pool.lock().pop_front() {
            return Ok(Some(id));
        }

        let uri = format!(
            "{DRIVE_GENERATE_IDS_API}?count={GENERATE_IDS_BATCH_COUNT}&space=drive&fields=ids"
        );
        // Isolate `generateIds` inside its own retry-exhaustion tracker so a transient failure
        // here never leaks `TRANSPORT_RETRIES_EXHAUSTED` into an outer `Packer` retry loop.
        let (send_res, _ignored_exhausted) =
            with_retry_exhaustion_tracker(self.send_authed(Method::GET, &uri, &[], Buffer::new()))
                .await;
        let (status, headers, bytes) = match send_res {
            Ok(resp) => resp,
            Err(RemoteError::InvalidGrant(msg)) => return Err(RemoteError::InvalidGrant(msg)),
            Err(_) => {
                // Clean transient fallback: keep `generate_ids_supported = true` for future
                // uploads and proceed without a pre-generated ID on this upload.
                return Ok(None);
            }
        };

        if !status.is_success() {
            let err = Self::map_http_error(status, &headers, &bytes, "drive files.generateIds");
            if matches!(err, RemoteError::InvalidGrant(_)) {
                return Err(err);
            }
            if !err.is_transport_or_availability() {
                self.generate_ids_supported.store(false, Ordering::Release);
            }
            return Ok(None);
        }

        let Ok(parsed) = serde_json::from_slice::<DriveGeneratedIds>(&bytes) else {
            self.generate_ids_supported.store(false, Ordering::Release);
            return Ok(None);
        };
        let mut iter = parsed.ids.into_iter().filter(|id| !id.is_empty());
        let Some(first) = iter.next() else {
            self.generate_ids_supported.store(false, Ordering::Release);
            return Ok(None);
        };
        self.id_pool.lock().extend(iter);
        Ok(Some(first))
    }

    async fn verify_existing_pregenerated_file(
        &self,
        file_id: &str,
        expected_parent_id: &str,
        expected_name: &str,
        expected_len: usize,
    ) -> Result<String, RemoteError> {
        let uri = format!(
            "{DRIVE_FILES_API}/{file_id}?fields=id,name,parents,size,trashed&supportsAllDrives=true"
        );
        let (status, headers, bytes) = self
            .send_authed(Method::GET, &uri, &[], Buffer::new())
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(
                status,
                &headers,
                &bytes,
                "drive verify pre-generated file",
            ));
        }
        let item: DriveFileVerifyCheck = serde_json::from_slice(&bytes).map_err(|e| {
            RemoteError::Backend(format!("parse drive pre-generated file check failed: {e}"))
        })?;
        if item.id != file_id {
            return Err(RemoteError::AlreadyExists(format!(
                "drive pre-generated file id mismatch (expected '{file_id}', got '{}')",
                item.id
            )));
        }
        if item.trashed {
            return Err(RemoteError::AlreadyExists(format!(
                "drive pre-generated file '{file_id}' already exists in trash"
            )));
        }
        if item.name != expected_name {
            return Err(RemoteError::AlreadyExists(format!(
                "drive pre-generated file '{file_id}' name mismatch (expected '{expected_name}', got '{}')",
                item.name
            )));
        }
        if !item.parents.iter().any(|p| p == expected_parent_id) {
            return Err(RemoteError::AlreadyExists(format!(
                "drive pre-generated file '{file_id}' parent mismatch (expected '{expected_parent_id}')"
            )));
        }
        match item.size.as_deref() {
            Some(size_str) => {
                let actual_len = size_str.parse::<usize>().map_err(|e| {
                    RemoteError::AlreadyExists(format!(
                        "drive pre-generated file '{file_id}' invalid size '{size_str}': {e}"
                    ))
                })?;
                if actual_len != expected_len {
                    return Err(RemoteError::AlreadyExists(format!(
                        "drive pre-generated file '{file_id}' size mismatch (expected {expected_len}, got {actual_len})"
                    )));
                }
            }
            None if expected_len > 0 => {
                return Err(RemoteError::AlreadyExists(format!(
                    "drive pre-generated file '{file_id}' missing size metadata (expected {expected_len})"
                )));
            }
            None => {}
        }
        Ok(item.id)
    }

    async fn send_resumable_init_once(
        &self,
        target: &ResumableTarget<'_>,
        total_len: usize,
    ) -> Result<(StatusCode, http::HeaderMap, Bytes), RemoteError> {
        let (method, init_uri, headers, body) = match target {
            ResumableTarget::Create {
                parent_id,
                name,
                pregen_id,
            } => {
                let metadata = match pregen_id.as_deref() {
                    Some(id) => json!({
                        "id": id,
                        "name": name,
                        "parents": [parent_id],
                    })
                    .to_string(),
                    None => json!({
                        "name": name,
                        "parents": [parent_id],
                    })
                    .to_string(),
                };
                (
                    Method::POST,
                    format!(
                        "{DRIVE_UPLOAD_API}?uploadType=resumable&fields=id,size&supportsAllDrives=true"
                    ),
                    vec![
                        (
                            CONTENT_TYPE.as_str(),
                            "application/json; charset=UTF-8".to_string(),
                        ),
                        (
                            "x-upload-content-type",
                            "application/octet-stream".to_string(),
                        ),
                        ("x-upload-content-length", total_len.to_string()),
                    ],
                    Buffer::from(Bytes::from(metadata)),
                )
            }
            ResumableTarget::Patch { existing_id } => (
                Method::PATCH,
                format!(
                    "{DRIVE_UPLOAD_API}/{existing_id}?uploadType=resumable&fields=id,size&supportsAllDrives=true"
                ),
                vec![
                    (
                        "x-upload-content-type",
                        "application/octet-stream".to_string(),
                    ),
                    ("x-upload-content-length", total_len.to_string()),
                ],
                Buffer::new(),
            ),
        };
        self.send_authed(method, &init_uri, &headers, body).await
    }

    async fn initiate_resumable_session(
        &self,
        target: &mut ResumableTarget<'_>,
        total_len: usize,
    ) -> Result<ResumableInitOutcome, RemoteError> {
        let context = match target {
            ResumableTarget::Create { .. } => "drive resumable initiate",
            ResumableTarget::Patch { .. } => "drive resumable PATCH initiate",
        };
        let (mut init_status, mut init_headers, mut init_bytes) =
            self.send_resumable_init_once(target, total_len).await?;

        // Google Shared Drives reject client-supplied pre-generated IDs with HTTP 400 or a
        // non-rate-limit/non-quota 403 (`GdriveErrorClass::Other`). Retry initiation once without
        // `"id"`; if that succeeds, latch `generate_ids_supported = false` and clear the pool.
        if let ResumableTarget::Create {
            parent_id,
            name,
            pregen_id: Some(_),
        } = *target
            && (init_status == StatusCode::BAD_REQUEST
                || (init_status == StatusCode::FORBIDDEN
                    && classify_gdrive_error_body(&init_bytes) == GdriveErrorClass::Other))
        {
            let fallback_target = ResumableTarget::Create {
                parent_id,
                name,
                pregen_id: None,
            };
            let (fb_status, fb_headers, fb_bytes) = self
                .send_resumable_init_once(&fallback_target, total_len)
                .await?;
            if fb_status.is_success() {
                self.generate_ids_supported.store(false, Ordering::Release);
                self.id_pool.lock().clear();
                *target = fallback_target;
                init_status = fb_status;
                init_headers = fb_headers;
                init_bytes = fb_bytes;
            } else {
                return Err(Self::map_http_error(
                    fb_status,
                    &fb_headers,
                    &fb_bytes,
                    context,
                ));
            }
        }

        if init_status == StatusCode::CONFLICT
            && let ResumableTarget::Create {
                parent_id,
                name,
                pregen_id: Some(ref id),
            } = *target
        {
            let verified_id = self
                .verify_existing_pregenerated_file(id, parent_id, name, total_len)
                .await?;
            return Ok(ResumableInitOutcome::AlreadyCreated(verified_id));
        }

        if !init_status.is_success() {
            return Err(Self::map_http_error(
                init_status,
                &init_headers,
                &init_bytes,
                context,
            ));
        }

        let location = init_headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| RemoteError::Backend(format!("{context} missing Location header")))?
            .to_string();
        Ok(ResumableInitOutcome::SessionUri(location))
    }

    async fn sleep_resumable_backoff(
        &self,
        recovery_attempts: &mut usize,
        max_recoveries: usize,
        retry_after: Option<Duration>,
    ) -> bool {
        if *recovery_attempts >= max_recoveries {
            if max_recoveries > 0 {
                mark_transport_retries_exhausted();
            }
            return false;
        }
        let delay = compute_jittered_backoff(
            self.limiter_config.base_backoff,
            self.limiter_config.max_backoff,
            retry_after,
            *recovery_attempts,
        );
        *recovery_attempts += 1;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_resumable_put_response(
        &self,
        is_probe: bool,
        current_offset: usize,
        session_uri: String,
        status: StatusCode,
        resp_headers: &http::HeaderMap,
        resp_bytes: &[u8],
        target: &ResumableTarget<'_>,
        total_len: usize,
        recovery_attempts: &mut usize,
        max_recoveries: usize,
        progress_steps: &mut usize,
        max_progress_steps: usize,
    ) -> Result<ResumableAction, RemoteError> {
        let context = if is_probe {
            "drive resumable status probe"
        } else {
            "drive resumable PUT"
        };

        if status.is_success() {
            let id = parse_completed_file(resp_bytes, target, total_len, context)?;
            return Ok(ResumableAction::Done(id));
        }

        if status.as_u16() == STATUS_RESUME_INCOMPLETE {
            let next_offset = parse_resumable_range_offset(resp_headers, total_len);
            if is_probe {
                return Ok(ResumableAction::Next(ResumableStep::Upload {
                    session_uri,
                    offset: next_offset,
                }));
            }
            if next_offset > current_offset && *progress_steps < max_progress_steps {
                *progress_steps += 1;
                return Ok(ResumableAction::Next(ResumableStep::Upload {
                    session_uri,
                    offset: next_offset,
                }));
            }
            let err = RemoteError::Backend(
                "drive resumable PUT returned 308 without forward progress".into(),
            );
            if !self
                .sleep_resumable_backoff(
                    recovery_attempts,
                    max_recoveries,
                    parse_retry_after(resp_headers),
                )
                .await
            {
                return Err(err);
            }
            return Ok(ResumableAction::Next(ResumableStep::Upload {
                session_uri,
                offset: next_offset,
            }));
        }

        if status == StatusCode::UNAUTHORIZED {
            *self.token.lock().await = None;
            self.delete_persisted_access_token();
            if classify_gdrive_error_body(resp_bytes) == GdriveErrorClass::InvalidGrant {
                return Err(Self::map_http_error(
                    status,
                    resp_headers,
                    resp_bytes,
                    context,
                ));
            }
            let err = Self::map_http_error(status, resp_headers, resp_bytes, context);
            if !self
                .sleep_resumable_backoff(
                    recovery_attempts,
                    max_recoveries,
                    parse_retry_after(resp_headers),
                )
                .await
            {
                return Err(err);
            }
            return Ok(ResumableAction::Next(ResumableStep::InitSession));
        }

        if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            if is_probe {
                return Ok(ResumableAction::Next(ResumableStep::InitSession));
            }
            let text = String::from_utf8_lossy(resp_bytes);
            let err = RemoteError::Backend(format!(
                "drive resumable PUT session expired ({status}): {text}"
            ));
            if !self
                .sleep_resumable_backoff(recovery_attempts, max_recoveries, None)
                .await
            {
                return Err(err);
            }
            return Ok(ResumableAction::Next(ResumableStep::InitSession));
        }

        if status == StatusCode::CONFLICT {
            if let ResumableTarget::Create {
                parent_id,
                name,
                pregen_id: Some(ref id),
            } = *target
            {
                match self
                    .verify_existing_pregenerated_file(id, parent_id, name, total_len)
                    .await
                {
                    Ok(verified_id) => return Ok(ResumableAction::Done(verified_id)),
                    // Scotty returns 409 while an in-flight PUT from a dropped socket is still
                    // finalizing; if lookup returns 404 (or transient error), backoff and probe.
                    Err(RemoteError::NotFound(_)) => {
                        let err = RemoteError::Backend(format!(
                            "{context} 409 conflict while pre-generated file '{id}' not yet finalized"
                        ));
                        if !self
                            .sleep_resumable_backoff(
                                recovery_attempts,
                                max_recoveries,
                                parse_retry_after(resp_headers),
                            )
                            .await
                        {
                            return Err(err);
                        }
                        return Ok(ResumableAction::Next(ResumableStep::Probe { session_uri }));
                    }
                    Err(err) if err.is_transport_or_availability() => {
                        if !self
                            .sleep_resumable_backoff(
                                recovery_attempts,
                                max_recoveries,
                                parse_retry_after(resp_headers),
                            )
                            .await
                        {
                            return Err(err);
                        }
                        return Ok(ResumableAction::Next(ResumableStep::Probe { session_uri }));
                    }
                    Err(err) => return Err(err),
                }
            }
            let text = String::from_utf8_lossy(resp_bytes);
            let err = RemoteError::Backend(format!("{context} 409 in-flight conflict: {text}"));
            if !self
                .sleep_resumable_backoff(
                    recovery_attempts,
                    max_recoveries,
                    parse_retry_after(resp_headers),
                )
                .await
            {
                return Err(err);
            }
            return Ok(ResumableAction::Next(ResumableStep::Probe { session_uri }));
        }

        let err = Self::map_http_error(status, resp_headers, resp_bytes, context);
        if !err.is_transport_or_availability() {
            return Err(err);
        }
        if !self
            .sleep_resumable_backoff(
                recovery_attempts,
                max_recoveries,
                parse_retry_after(resp_headers),
            )
            .await
        {
            return Err(err);
        }
        Ok(ResumableAction::Next(ResumableStep::Probe { session_uri }))
    }

    async fn execute_resumable_upload(
        &self,
        mut target: ResumableTarget<'_>,
        data: Bytes,
    ) -> Result<String, RemoteError> {
        let total_len = data.len();
        let max_recoveries = self.limiter_config.max_retries;
        let max_progress_steps = total_len
            .div_ceil(RESUMABLE_CHUNK_GRANULARITY)
            .saturating_add(max_recoveries)
            .saturating_add(4);

        let mut step = ResumableStep::InitSession;
        let mut recovery_attempts = 0usize;
        let mut progress_steps = 0usize;

        loop {
            match step {
                ResumableStep::InitSession => {
                    let (init_res, init_transport_exhausted) = with_retry_exhaustion_tracker(
                        self.initiate_resumable_session(&mut target, total_len),
                    )
                    .await;
                    match init_res {
                        Ok(ResumableInitOutcome::AlreadyCreated(id)) => return Ok(id),
                        Ok(ResumableInitOutcome::SessionUri(session_uri)) => {
                            step = ResumableStep::Upload {
                                session_uri,
                                offset: 0,
                            };
                        }
                        Err(err) => {
                            if init_transport_exhausted {
                                mark_transport_retries_exhausted();
                                return Err(err);
                            }
                            if !err.is_transport_or_availability() {
                                return Err(err);
                            }
                            let retry_after = match err {
                                RemoteError::RateLimited {
                                    retry_after_secs, ..
                                } => retry_after_secs.map(Duration::from_secs),
                                _ => None,
                            };
                            if !self
                                .sleep_resumable_backoff(
                                    &mut recovery_attempts,
                                    max_recoveries,
                                    retry_after,
                                )
                                .await
                            {
                                return Err(err);
                            }
                            step = ResumableStep::InitSession;
                        }
                    }
                }

                ResumableStep::Upload {
                    session_uri,
                    offset,
                } => {
                    let chunk = data.slice(offset..);
                    let chunk_len = chunk.len();
                    let mut req_builder = Request::builder()
                        .method(Method::PUT)
                        .uri(&session_uri)
                        .extension(BypassTransportRetries)
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .header(CONTENT_LENGTH, chunk_len.to_string());
                    if total_len > 0 {
                        req_builder = req_builder.header(
                            CONTENT_RANGE,
                            format!("bytes {offset}-{}/{total_len}", total_len - 1),
                        );
                    }
                    let put_req = req_builder.body(Buffer::from(chunk)).map_err(|e| {
                        RemoteError::Backend(format!("build resumable PUT failed: {e}"))
                    })?;

                    let resp = match self.transport.send(put_req).await {
                        Ok(r) => r,
                        Err(opendal_err) => {
                            let err = RemoteError::from(opendal_err);
                            if !err.is_transport_or_availability() {
                                return Err(err);
                            }
                            if !self
                                .sleep_resumable_backoff(
                                    &mut recovery_attempts,
                                    max_recoveries,
                                    None,
                                )
                                .await
                            {
                                return Err(err);
                            }
                            step = ResumableStep::Probe { session_uri };
                            continue;
                        }
                    };

                    let status = resp.status();
                    let resp_headers = resp.headers().clone();
                    let resp_bytes = resp.into_body().to_bytes();
                    match self
                        .handle_resumable_put_response(
                            false,
                            offset,
                            session_uri,
                            status,
                            &resp_headers,
                            &resp_bytes,
                            &target,
                            total_len,
                            &mut recovery_attempts,
                            max_recoveries,
                            &mut progress_steps,
                            max_progress_steps,
                        )
                        .await?
                    {
                        ResumableAction::Done(id) => return Ok(id),
                        ResumableAction::Next(next_step) => step = next_step,
                    }
                }

                ResumableStep::Probe { session_uri } => {
                    let probe_req = Request::builder()
                        .method(Method::PUT)
                        .uri(&session_uri)
                        .extension(BypassTransportRetries)
                        .header(CONTENT_LENGTH, "0")
                        .header(CONTENT_RANGE, format!("bytes */{total_len}"))
                        .body(Buffer::new())
                        .map_err(|e| {
                            RemoteError::Backend(format!(
                                "build resumable status probe failed: {e}"
                            ))
                        })?;

                    let resp = match self.transport.send(probe_req).await {
                        Ok(r) => r,
                        Err(opendal_err) => {
                            let err = RemoteError::from(opendal_err);
                            if !err.is_transport_or_availability() {
                                return Err(err);
                            }
                            if !self
                                .sleep_resumable_backoff(
                                    &mut recovery_attempts,
                                    max_recoveries,
                                    None,
                                )
                                .await
                            {
                                return Err(err);
                            }
                            step = ResumableStep::Probe { session_uri };
                            continue;
                        }
                    };

                    let status = resp.status();
                    let resp_headers = resp.headers().clone();
                    let resp_bytes = resp.into_body().to_bytes();
                    match self
                        .handle_resumable_put_response(
                            true,
                            0,
                            session_uri,
                            status,
                            &resp_headers,
                            &resp_bytes,
                            &target,
                            total_len,
                            &mut recovery_attempts,
                            max_recoveries,
                            &mut progress_steps,
                            max_progress_steps,
                        )
                        .await?
                    {
                        ResumableAction::Done(id) => return Ok(id),
                        ResumableAction::Next(next_step) => step = next_step,
                    }
                }
            }
        }
    }

    async fn upload_resumable_single_put(
        &self,
        parent_id: &str,
        name: &str,
        data: Bytes,
    ) -> Result<String, RemoteError> {
        let pregen_id = self.next_generated_id().await?;
        self.execute_resumable_upload(
            ResumableTarget::Create {
                parent_id,
                name,
                pregen_id,
            },
            data,
        )
        .await
    }

    /// Download a Google Drive object directly by its `file_id` (1 RTT, zero path/folder lookup).
    ///
    /// Used by `verify_lease_uncached()` with the `file_id` returned by a live `list_with_ids`
    /// call and by the cold-mount manifest fast path.
    pub(crate) async fn download_media_by_id(
        &self,
        file_id: &str,
        range: Option<Range<u64>>,
    ) -> Result<Vec<u8>, RemoteError> {
        if let Some(ref r) = range
            && r.start >= r.end
        {
            return Ok(Vec::new());
        }
        with_default_remote_lane(RemoteLane::Foreground, async {
            let uri = format!("{DRIVE_FILES_API}/{file_id}?alt=media&supportsAllDrives=true");
            // ADR-0002: Packs are already compressed + AEAD-encrypted; force identity transfer so
            // proxies or HTTP stacks never re-encode or shift Range-GET byte offsets.
            let mut headers: Vec<(&str, String)> =
                vec![(ACCEPT_ENCODING.as_str(), "identity".to_string())];
            if let Some(ref r) = range {
                headers.push((RANGE.as_str(), format!("bytes={}-{}", r.start, r.end - 1)));
            }

            let (status, resp_headers, bytes) = self
                .send_authed(Method::GET, &uri, &headers, Buffer::new())
                .await?;
            if !status.is_success() {
                return Err(Self::map_http_error(
                    status,
                    &resp_headers,
                    &bytes,
                    "drive media GET",
                ));
            }
            Ok(bytes.to_vec())
        })
        .await
    }

    async fn download_media(
        &self,
        path: &str,
        range: Option<Range<u64>>,
    ) -> Result<Vec<u8>, RemoteError> {
        if let Some(ref r) = range
            && r.start >= r.end
        {
            return Ok(Vec::new());
        }
        let rel = normalize_rel_path(path);
        let lease_file = is_lease_file_path(&rel);
        let lease_any = is_lease_dir_or_file_path(&rel);
        if !lease_any {
            self.ensure_delta_synced().await?;
        }
        let mut bypass_cache = false;

        for attempt in 0..2 {
            let Some(file_id) = self.resolve_file_id(&rel, bypass_cache).await? else {
                return Err(RemoteError::NotFound(rel));
            };
            match self.download_media_by_id(&file_id, range.clone()).await {
                Ok(bytes) => return Ok(bytes),
                Err(RemoteError::NotFound(_)) if attempt == 0 && !bypass_cache => {
                    if !lease_file {
                        let _ = self.cache_remove_path(&rel).await;
                    }
                    bypass_cache = true;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(RemoteError::NotFound(rel))
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        with_default_remote_lane(RemoteLane::Foreground, self.download_media(path, None)).await
    }

    pub(crate) async fn get_range(
        &self,
        path: &str,
        range: Range<u64>,
    ) -> Result<Vec<u8>, RemoteError> {
        with_default_remote_lane(
            RemoteLane::Foreground,
            self.download_media(path, Some(range)),
        )
        .await
    }

    pub(crate) async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
        with_default_remote_lane(RemoteLane::Foreground, async {
            let rel = normalize_rel_path(path);
            let lease_file = is_lease_file_path(&rel);
            let lease_any = is_lease_dir_or_file_path(&rel);
            if !lease_any {
                self.ensure_delta_synced().await?;
            }
            let cached_id = if lease_file {
                None
            } else {
                self.lookup_file_cache(&rel).await
            };
            if let Some(cached_id) = cached_id {
                let uri = format!(
                    "{DRIVE_FILES_API}/{cached_id}?fields=id,trashed&supportsAllDrives=true"
                );
                let (status, headers, bytes) = self
                    .send_authed(Method::GET, &uri, &[], Buffer::new())
                    .await?;
                if status.is_success() {
                    if let Ok(item) = serde_json::from_slice::<DriveFileItem>(&bytes)
                        && !item.trashed
                    {
                        return Ok(true);
                    }
                    let _ = self.cache_remove_path(&rel).await;
                } else if status == StatusCode::NOT_FOUND {
                    let _ = self.cache_remove_path(&rel).await;
                } else {
                    return Err(Self::map_http_error(
                        status,
                        &headers,
                        &bytes,
                        "drive exists GET",
                    ));
                }
            }
            Ok(self.resolve_file_id(&rel, true).await?.is_some())
        })
        .await
    }

    pub(crate) async fn list_with_ids(
        &self,
        prefix: &str,
    ) -> Result<Vec<ListedObject>, RemoteError> {
        with_default_remote_lane(RemoteLane::Foreground, async {
            let rel_dir = normalize_rel_path(prefix);
            let is_lease_dir = is_lease_dir_or_file_path(&rel_dir);
            if !is_lease_dir {
                self.ensure_delta_synced().await?;
            }
            let mut attempt = 0usize;

            loop {
                let bypass_folder = attempt > 0;
                let (folder_ids, used_cached_folder) = if is_lease_dir {
                    self.resolve_existing_folder_ids_all(&rel_dir, bypass_folder)
                        .await?
                } else {
                    match self
                        .resolve_existing_folder_inner(&rel_dir, bypass_folder)
                        .await?
                    {
                        Some((id, used)) => (vec![id], used),
                        None => (Vec::new(), false),
                    }
                };
                if folder_ids.is_empty() {
                    return Ok(Vec::new());
                }

                let put_before = self.snapshot_put_state();
                let mut out = Vec::new();
                let mut seen = HashSet::new();
                let mut listed_entries: HashMap<String, ListedChild> = HashMap::new();
                let mut retry_stale_folder = false;

                'folders: for folder_id in &folder_ids {
                    let q = format!(
                        "'{}' in parents and trashed = false",
                        escape_drive_query(folder_id)
                    );
                    let mut page_token: Option<String> = None;

                    loop {
                        let uri = {
                            let mut ser = form_urlencoded::Serializer::new(String::new());
                            ser.append_pair("q", &q)
                                .append_pair("pageSize", "1000")
                                .append_pair("fields", "nextPageToken,files(id,name,mimeType)")
                                .append_pair("supportsAllDrives", "true")
                                .append_pair("includeItemsFromAllDrives", "true");
                            if let Some(ref tok) = page_token {
                                ser.append_pair("pageToken", tok);
                            }
                            format!("{DRIVE_FILES_API}?{}", ser.finish())
                        };

                        let (status, headers, bytes) = self
                            .send_authed(Method::GET, &uri, &[], Buffer::new())
                            .await?;
                        if status == StatusCode::NOT_FOUND {
                            self.cache_remove_subtree(&rel_dir).await;
                            if attempt == 0 && used_cached_folder {
                                retry_stale_folder = true;
                                break 'folders;
                            }
                            if folder_ids.len() == 1 {
                                return Ok(Vec::new());
                            }
                            break;
                        }
                        if !status.is_success() {
                            return Err(Self::map_http_error(
                                status,
                                &headers,
                                &bytes,
                                "drive list",
                            ));
                        }

                        let parsed: DriveFileList =
                            serde_json::from_slice(&bytes).map_err(|e| {
                                RemoteError::Backend(format!("parse drive list failed: {e}"))
                            })?;
                        for item in parsed.files {
                            let child_rel = if rel_dir.is_empty() {
                                item.name
                            } else {
                                format!("{rel_dir}/{}", item.name)
                            };
                            let is_folder = item.mime_type == FOLDER_MIME_TYPE;
                            if !is_lease_file_path(&child_rel) {
                                match listed_entries.entry(child_rel.clone()) {
                                    std::collections::hash_map::Entry::Vacant(e) => {
                                        if is_folder {
                                            e.insert(ListedChild::Folder(item.id.clone()));
                                        } else {
                                            let mut ids = SmallVec::new();
                                            ids.push(item.id.clone());
                                            e.insert(ListedChild::Files(ids));
                                        }
                                    }
                                    std::collections::hash_map::Entry::Occupied(mut e) => {
                                        match e.get_mut() {
                                            ListedChild::Folder(existing_id) if is_folder => {
                                                if existing_id != &item.id {
                                                    *e.get_mut() = ListedChild::Ambiguous;
                                                }
                                            }
                                            ListedChild::Files(ids) if !is_folder => {
                                                if !ids.iter().any(|existing| existing == &item.id)
                                                {
                                                    ids.push(item.id.clone());
                                                }
                                            }
                                            _ => {
                                                *e.get_mut() = ListedChild::Ambiguous;
                                            }
                                        }
                                    }
                                }
                            }
                            if !is_folder {
                                let dedup_key = if is_lease_file_path(&child_rel) {
                                    (child_rel.clone(), item.id.clone())
                                } else {
                                    (child_rel.clone(), String::new())
                                };
                                if seen.insert(dedup_key) {
                                    let object_id = (!item.id.is_empty()).then_some(item.id);
                                    out.push(ListedObject {
                                        path: child_rel,
                                        object_id,
                                    });
                                }
                            }
                        }

                        match parsed.next_page_token {
                            Some(tok) if !tok.is_empty() => page_token = Some(tok),
                            _ => break,
                        }
                    }
                }

                // On Google Drive, querying a stale/trashed folder ID with `files.list` often
                // returns `200 OK` with `files: []` rather than `404`. Because `meta/leases/`
                // always holds at least one Lease record on an initialized Volume, self-heal
                // cached `meta/leases` folder IDs on an empty listing as well as on `404`.
                if retry_stale_folder
                    || (is_lease_dir && out.is_empty() && attempt == 0 && used_cached_folder)
                {
                    if !retry_stale_folder {
                        self.cache_remove_subtree(&rel_dir).await;
                    }
                    attempt += 1;
                    continue;
                }

                if !listed_entries.is_empty() {
                    // T3 #100 TOCTOU invariant: acquire `path_cache.lock()` FIRST, then compute
                    // `scan_is_complete` and perform RAM merge + FIFO DB enqueue under the same lock.
                    let mut cache = self.path_cache.lock();
                    let scan_is_complete = self.scan_had_no_overlapping_puts(put_before);
                    let should_persist =
                        cache.apply_listed_batch(&listed_entries, scan_is_complete);
                    if should_persist {
                        self.enqueue_db_op_locked(
                            &mut cache,
                            DbOp::ApplyListedBatch {
                                listed_entries,
                                scan_is_complete,
                            },
                        );
                    }
                }
                return Ok(out);
            }
        })
        .await
    }

    pub(crate) async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        let objects = self.list_with_ids(prefix).await?;
        let mut seen = HashSet::with_capacity(objects.len());
        let mut out = Vec::with_capacity(objects.len());
        for obj in objects {
            if seen.insert(obj.path.clone()) {
                out.push(obj.path);
            }
        }
        Ok(out)
    }

    async fn delete_file_id(&self, file_id: &str) -> Result<(), RemoteError> {
        let uri = format!("{DRIVE_FILES_API}/{file_id}?supportsAllDrives=true");
        let (status, headers, bytes) = self
            .send_authed(Method::DELETE, &uri, &[], Buffer::new())
            .await?;
        if !status.is_success() && status != StatusCode::NOT_FOUND {
            return Err(Self::map_http_error(
                status,
                &headers,
                &bytes,
                "drive delete",
            ));
        }
        Ok(())
    }

    pub(crate) async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, async {
            let rel = normalize_rel_path(path);
            let lease_file = is_lease_file_path(&rel);
            let lease_any = is_lease_dir_or_file_path(&rel);
            if !lease_any {
                self.ensure_delta_synced().await?;
            }
            let cached_entry = if lease_file {
                None
            } else {
                self.cache_remove_path(&rel).await
            };
            let (parent, name) = split_parent_name(&rel);
            if name.is_empty() {
                return Ok(());
            }

            // Consume cached file ID(s) directly ONLY when populated by a complete scan in the
            // current session (`complete_for_delete == true`), strictly excluding `meta/leases/*`
            // (`ADR-0001`/`0007`), entries reloaded from `local.db`, and single-PUT entries.
            if !lease_file
                && let Some(entry) = cached_entry
                && entry.complete_for_delete
                && !entry.ids.is_empty()
            {
                self.metrics.record_path_cache_hit();
                for id in entry.ids {
                    self.delete_file_id(&id).await?;
                }
                return Ok(());
            }
            if !lease_file {
                self.metrics.record_path_cache_miss();
            }

            // Cache miss, reloaded/incomplete entry, ambiguity, or `meta/leases/*` file:
            // fall back to live Drive lookup so all duplicate IDs are discovered and deleted,
            // while still reusing cached ancestor folder IDs (self-healing on 404).
            let mut bypass_folder = false;
            for attempt in 0..2 {
                let (parent_ids, used_cached_folder) = if lease_file {
                    self.resolve_existing_folder_ids_all(parent, bypass_folder)
                        .await?
                } else {
                    match self
                        .resolve_existing_folder_inner(parent, bypass_folder)
                        .await?
                    {
                        Some((id, used)) => (vec![id], used),
                        None => (Vec::new(), false),
                    }
                };
                if parent_ids.is_empty() {
                    return Ok(());
                }
                let mut matches = Vec::new();
                let mut retry_stale = false;
                for parent_id in &parent_ids {
                    match self
                        .find_child_in_parent(parent_id, name, Some(false))
                        .await
                    {
                        Ok(items) => matches.extend(items),
                        Err(RemoteError::NotFound(_)) if used_cached_folder && attempt == 0 => {
                            self.cache_remove_subtree(parent).await;
                            retry_stale = true;
                            break;
                        }
                        Err(err) => return Err(err),
                    }
                }
                if retry_stale {
                    bypass_folder = true;
                    continue;
                }
                for item in matches {
                    self.delete_file_id(&item.id).await?;
                }
                return Ok(());
            }
            Ok(())
        })
        .await
    }
}

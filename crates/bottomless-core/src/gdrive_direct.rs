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
use tokio::sync::Mutex as AsyncMutex;
use url::form_urlencoded;

use crate::db::open_local_db_normal;
use crate::gdrive_auth::{GdriveCredentials, is_invalid_grant_error};
use crate::metrics::VolumeMetrics;
use crate::remote::{
    BypassTransportRetries, GdriveErrorClass, PriorityLimiterConfig, RemoteError, RemoteLane,
    classify_gdrive_error_body, compute_jittered_backoff, mark_transport_retries_exhausted,
    parse_retry_after, with_default_remote_lane, with_remote_lane, with_retry_exhaustion_tracker,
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

struct PathCacheInner {
    scope: String,
    root_is_mydrive: bool,
    file_capacity: usize,
    folder_capacity: usize,
    /// Bounded RAM LRU for file entries (`rel_path -> CachedFileEntry`).
    files: LruCache<String, CachedFileEntry>,
    /// Bounded RAM LRU for folder entries (`rel_path -> folder_id`), kept separate from files so
    /// high-churn `.bpack`/`.bwal` lookups never evict core Volume folder IDs.
    folders: LruCache<String, String>,
    /// Optional dedicated `PRAGMA synchronous = NORMAL` SQLite connection to `local.db` for
    /// rebuildable persistence across Volume reopens (never contends with `local_state`'s `FULL`).
    local_db: Option<Connection>,
    /// `true` once startup `changes.list` delta sync (or fresh `startPageToken` seed) has
    /// succeeded. While `false`, persisted `local.db` rows are NEVER read or mutated so transient
    /// startup errors cannot serve unverified stale Drive IDs.
    db_synced: bool,
    /// Persisted `changes.list` page token loaded from `local.db` on open, awaiting delta sync.
    pending_page_token: Option<String>,
    /// Timestamp of the last failed startup sync attempt (for transient retry cooldown).
    last_sync_failure: Option<Instant>,
}

impl PathCacheInner {
    fn new(
        scope: String,
        root_is_mydrive: bool,
        file_capacity: usize,
        local_db_path: Option<PathBuf>,
    ) -> Self {
        let file_cap = file_capacity.max(1);
        let folder_cap = DEFAULT_GDRIVE_FOLDER_CACHE_CAPACITY;
        let mut folders = LruCache::new(NonZeroUsize::new(folder_cap).expect("folder_cap >= 1"));
        if root_is_mydrive {
            folders.put(String::new(), "root".to_string());
        }

        let (local_db, pending_page_token) = match local_db_path {
            Some(path) => match open_local_db_normal(&path) {
                Ok(conn) => {
                    let token: Option<String> = conn
                        .query_row(
                            "SELECT page_token FROM gdrive_change_state WHERE scope = ?1",
                            params![&scope],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()
                        .ok()
                        .flatten()
                        .filter(|t| !t.is_empty());
                    if token.is_none() {
                        // Without a saved change token we cannot delta-sync leftover rows; wipe them.
                        let _ = conn.execute(
                            "DELETE FROM gdrive_path_cache WHERE scope = ?1",
                            params![&scope],
                        );
                    }
                    (Some(conn), token)
                }
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to open local.db for Google Drive path cache; falling back to RAM-only LRU"
                    );
                    (None, None)
                }
            },
            None => (None, None),
        };

        Self {
            scope,
            root_is_mydrive,
            file_capacity: file_cap,
            folder_capacity: folder_cap,
            files: LruCache::new(NonZeroUsize::new(file_cap).expect("file_cap >= 1")),
            folders,
            local_db,
            db_synced: false,
            pending_page_token,
            last_sync_failure: None,
        }
    }

    fn reset_ram(&mut self) {
        self.files.clear();
        self.folders.clear();
        if self.root_is_mydrive {
            self.folders.put(String::new(), "root".to_string());
        }
    }

    fn get_folder(&mut self, rel: &str) -> Option<String> {
        if is_lease_path(rel) {
            return None;
        }
        if let Some(id) = self.folders.get(rel) {
            return Some(id.clone());
        }
        if !self.db_synced {
            return None;
        }
        let db = self.local_db.as_ref()?;
        let found: Option<String> = db
            .query_row(
                "SELECT file_id FROM gdrive_path_cache
                 WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1
                 LIMIT 1",
                params![&self.scope, rel],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if let Some(id) = found {
            self.folders.put(rel.to_string(), id.clone());
            return Some(id);
        }
        None
    }

    fn get_file(&mut self, rel: &str) -> Option<String> {
        if is_lease_path(rel) {
            return None;
        }
        if let Some(entry) = self.files.get(rel) {
            return entry.ids.first().cloned();
        }
        if !self.db_synced {
            return None;
        }
        let db = self.local_db.as_ref()?;
        let Ok(mut stmt) = db.prepare_cached(
            "SELECT file_id FROM gdrive_path_cache
             WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 0",
        ) else {
            return None;
        };
        let Ok(rows) = stmt.query_map(params![&self.scope, rel], |r| r.get::<_, String>(0)) else {
            return None;
        };
        let mut ids: SmallVec<[String; 1]> = SmallVec::new();
        for id in rows.flatten() {
            if !id.is_empty() && !ids.iter().any(|existing| existing == &id) {
                ids.push(id);
            }
        }
        if ids.is_empty() {
            return None;
        }
        let first = ids[0].clone();
        self.files.put(
            rel.to_string(),
            CachedFileEntry {
                ids,
                complete_for_delete: false,
            },
        );
        Some(first)
    }

    fn put_folder(&mut self, rel: String, id: String) {
        if is_lease_path(&rel) {
            return;
        }
        self.files.pop(&rel);
        self.folders.put(rel.clone(), id.clone());
        if self.db_synced
            && let Some(ref mut db) = self.local_db
        {
            let now = now_unix_ns();
            let res: Result<(), rusqlite::Error> = (|| {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute(
                    "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
                    params![&self.scope, &rel],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO gdrive_path_cache
                     (scope, rel_path, file_id, is_folder, updated_at_ns)
                     VALUES (?1, ?2, ?3, 1, ?4)",
                    params![&self.scope, &rel, &id, now],
                )?;
                tx.commit()
            })();
            if let Err(e) = res {
                tracing::warn!(error = %e, "failed to persist Drive folder ID in local.db");
            }
        }
    }

    fn downgrade_for_put(&mut self, rel: &str) {
        if let Some(entry) = self.files.peek_mut(rel) {
            entry.complete_for_delete = false;
        }
    }

    fn append_file_from_put(&mut self, rel: String, id: String) {
        if is_lease_path(&rel) {
            return;
        }
        self.folders.pop(&rel);
        if let Some(entry) = self.files.get_mut(&rel) {
            if !entry.ids.iter().any(|existing| existing == &id) {
                entry.ids.push(id.clone());
            }
            // A `put_bytes()` cannot prove no earlier failed/retried upload left another
            // duplicate ID on Drive; require a full listing before skipping `files.list`.
            entry.complete_for_delete = false;
        } else {
            self.files
                .put(rel.clone(), CachedFileEntry::from_put(id.clone()));
        }

        if self.db_synced
            && let Some(ref mut db) = self.local_db
        {
            let now = now_unix_ns();
            let res: Result<(), rusqlite::Error> = (|| {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute(
                    "DELETE FROM gdrive_path_cache
                     WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1",
                    params![&self.scope, &rel],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO gdrive_path_cache
                     (scope, rel_path, file_id, is_folder, updated_at_ns)
                     VALUES (?1, ?2, ?3, 0, ?4)",
                    params![&self.scope, &rel, &id, now],
                )?;
                tx.commit()
            })();
            if let Err(e) = res {
                tracing::warn!(error = %e, "failed to persist Drive file ID in local.db");
            }
        }
    }

    fn merge_scanned_file_ids_ram(
        &mut self,
        rel: &str,
        scanned_ids: SmallVec<[String; 1]>,
        scan_is_complete: bool,
    ) {
        self.folders.pop(rel);
        if scan_is_complete {
            self.files.put(
                rel.to_string(),
                CachedFileEntry {
                    ids: scanned_ids,
                    complete_for_delete: true,
                },
            );
            return;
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
        } else {
            self.files.put(
                rel.to_string(),
                CachedFileEntry {
                    ids: scanned_ids,
                    complete_for_delete: false,
                },
            );
        }
    }

    fn merge_scanned_file_ids(
        &mut self,
        rel: String,
        scanned_ids: SmallVec<[String; 1]>,
        scan_is_complete: bool,
    ) {
        if is_lease_path(&rel) {
            return;
        }
        self.merge_scanned_file_ids_ram(&rel, scanned_ids.clone(), scan_is_complete);
        if self.db_synced
            && let Some(ref mut db) = self.local_db
        {
            let now = now_unix_ns();
            let res: Result<(), rusqlite::Error> = (|| {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                if scan_is_complete {
                    tx.execute(
                        "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
                        params![&self.scope, &rel],
                    )?;
                } else {
                    tx.execute(
                        "DELETE FROM gdrive_path_cache
                         WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1",
                        params![&self.scope, &rel],
                    )?;
                }
                let mut ins = tx.prepare_cached(
                    "INSERT OR REPLACE INTO gdrive_path_cache
                     (scope, rel_path, file_id, is_folder, updated_at_ns)
                     VALUES (?1, ?2, ?3, 0, ?4)",
                )?;
                for id in &scanned_ids {
                    ins.execute(params![&self.scope, &rel, id, now])?;
                }
                drop(ins);
                tx.commit()
            })();
            if let Err(e) = res {
                tracing::warn!(error = %e, "failed to persist scanned Drive file IDs in local.db");
            }
        }
    }

    fn apply_listed_batch(
        &mut self,
        listed_entries: HashMap<String, ListedChild>,
        scan_is_complete: bool,
    ) {
        if listed_entries.is_empty() {
            return;
        }
        for (child_rel, entry) in &listed_entries {
            if is_lease_path(child_rel) {
                continue;
            }
            match entry {
                ListedChild::Folder(id) => {
                    self.files.pop(child_rel);
                    self.folders.put(child_rel.clone(), id.clone());
                }
                ListedChild::Files(ids) => {
                    self.merge_scanned_file_ids_ram(child_rel, ids.clone(), scan_is_complete);
                }
                ListedChild::Ambiguous => {
                    self.files.pop(child_rel);
                    self.folders.pop(child_rel);
                }
            }
        }

        if self.db_synced
            && let Some(ref mut db) = self.local_db
        {
            let now = now_unix_ns();
            let res: Result<(), rusqlite::Error> = (|| {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
                for (child_rel, entry) in &listed_entries {
                    if is_lease_path(child_rel) {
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
                tx.commit()
            })();
            if let Err(e) = res {
                tracing::warn!(error = %e, "failed to persist listed Drive entries in local.db");
            }
        }
    }

    fn remove_path(&mut self, rel: &str) -> Option<CachedFileEntry> {
        self.folders.pop(rel);
        let removed_file = self.files.pop(rel);
        if self.db_synced
            && let Some(ref db) = self.local_db
            && let Err(e) = db.execute(
                "DELETE FROM gdrive_path_cache WHERE scope = ?1 AND rel_path = ?2",
                params![&self.scope, rel],
            )
        {
            tracing::warn!(
                error = %e,
                "failed to invalidate Drive path in local.db; disabling local.db cache reads"
            );
            self.db_synced = false;
        }
        removed_file
    }

    fn remove_subtree_ram(&mut self, rel_dir: &str) {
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

    fn remove_subtree(&mut self, rel_dir: &str) {
        self.remove_subtree_ram(rel_dir);
        if self.db_synced
            && let Some(ref db) = self.local_db
        {
            let res = if rel_dir.is_empty() {
                db.execute(
                    "DELETE FROM gdrive_path_cache WHERE scope = ?1",
                    params![&self.scope],
                )
            } else {
                let (lo, hi) = subtree_bounds(rel_dir);
                db.execute(
                    "DELETE FROM gdrive_path_cache
                     WHERE scope = ?1 AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))",
                    params![&self.scope, rel_dir, &lo, &hi],
                )
            };
            if let Err(e) = res {
                tracing::warn!(
                    error = %e,
                    "failed to invalidate Drive subtree in local.db; disabling local.db cache reads"
                );
                self.db_synced = false;
            }
        }
    }

    fn clear_persisted_scope_and_ram(&mut self) {
        self.reset_ram();
        self.pending_page_token = None;
        self.db_synced = false;
        if let Some(ref mut db) = self.local_db {
            let res: Result<(), rusqlite::Error> = (|| {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute(
                    "DELETE FROM gdrive_path_cache WHERE scope = ?1",
                    params![&self.scope],
                )?;
                tx.execute(
                    "DELETE FROM gdrive_change_state WHERE scope = ?1",
                    params![&self.scope],
                )?;
                tx.commit()
            })();
            if let Err(e) = res {
                tracing::warn!(error = %e, "failed to clear expired Drive cache scope in local.db");
            }
        }
    }

    fn seed_fresh_token(&mut self, token: &str) -> bool {
        let Some(ref db) = self.local_db else {
            return false;
        };
        let now = now_unix_ns();
        match db.execute(
            "INSERT OR REPLACE INTO gdrive_change_state (scope, page_token, updated_at_ns)
             VALUES (?1, ?2, ?3)",
            params![&self.scope, token, now],
        ) {
            Ok(_) => {
                self.pending_page_token = None;
                self.db_synced = true;
                self.last_sync_failure = None;
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to persist Drive startPageToken in local.db");
                false
            }
        }
    }

    fn delete_db_subtree(
        tx: &rusqlite::Transaction<'_>,
        scope: &str,
        rel_dir: &str,
    ) -> Result<(), rusqlite::Error> {
        if rel_dir.is_empty() {
            tx.execute(
                "DELETE FROM gdrive_path_cache WHERE scope = ?1",
                params![scope],
            )?;
        } else {
            let (lo, hi) = subtree_bounds(rel_dir);
            tx.execute(
                "DELETE FROM gdrive_path_cache
                 WHERE scope = ?1 AND (rel_path = ?2 OR (rel_path >= ?3 AND rel_path < ?4))",
                params![scope, rel_dir, &lo, &hi],
            )?;
        }
        Ok(())
    }

    fn apply_changes_and_preload(
        &mut self,
        root_segments: &[String],
        changes: &[DriveChange],
        new_start_page_token: &str,
    ) -> Result<(), rusqlite::Error> {
        let Some(ref mut db) = self.local_db else {
            return Ok(());
        };
        let scope = self.scope.clone();
        let root_is_mydrive = self.root_is_mydrive;
        let file_capacity = self.file_capacity;
        let folder_capacity = self.folder_capacity;
        let now = now_unix_ns();

        let mut invalidated_paths: Vec<(String, bool)> = Vec::new();
        let mut preload_folders: Vec<(String, String)> = Vec::new();
        let mut preload_files: Vec<(String, SmallVec<[String; 1]>)> = Vec::new();

        {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;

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

                let matched_rows: Vec<(String, bool)> = {
                    let mut stmt = tx.prepare_cached(
                        "SELECT rel_path, is_folder FROM gdrive_path_cache
                         WHERE scope = ?1 AND file_id = ?2",
                    )?;
                    stmt.query_map(params![&scope, file_id], |r| {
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
                                Self::delete_db_subtree(&tx, &scope, &rel_path)?;
                            } else {
                                tx.execute(
                                    "DELETE FROM gdrive_path_cache
                                     WHERE scope = ?1 AND rel_path = ?2",
                                    params![&scope, &rel_path],
                                )?;
                            }
                            invalidated_paths.push((rel_path, is_folder));
                        }
                    }
                    Some(file) => {
                        let is_folder = file.mime_type == FOLDER_MIME_TYPE;

                        // 1. Verify any cached path(s) currently pointing to `file_id`.
                        //    Keep entries whose kind, name, and parent still match (so our own
                        //    uploads from the previous session are NOT needlessly wiped on reopen),
                        //    and invalidate anything renamed, moved, or changed in kind.
                        for (rel_path, cached_is_folder) in matched_rows {
                            let still_matches = if cached_is_folder != is_folder {
                                false
                            } else if rel_path.is_empty() {
                                is_folder
                                    && !root_is_mydrive
                                    && root_segments
                                        .last()
                                        .is_some_and(|expected| expected == &file.name)
                                    && !file.parents.is_empty()
                            } else {
                                let (parent_rel, cached_name) = split_parent_name(&rel_path);
                                if file.name != cached_name {
                                    false
                                } else {
                                    let expected_parent_id: Option<String> = if parent_rel
                                        .is_empty()
                                        && root_is_mydrive
                                    {
                                        Some("root".to_string())
                                    } else {
                                        tx.query_row(
                                                "SELECT file_id FROM gdrive_path_cache
                                                 WHERE scope = ?1 AND rel_path = ?2 AND is_folder = 1
                                                 LIMIT 1",
                                                params![&scope, parent_rel],
                                                |r| r.get(0),
                                            )
                                            .optional()?
                                    };
                                    expected_parent_id
                                        .is_some_and(|pid| file.parents.iter().any(|p| p == &pid))
                                }
                            };

                            if !still_matches {
                                if cached_is_folder {
                                    Self::delete_db_subtree(&tx, &scope, &rel_path)?;
                                } else {
                                    tx.execute(
                                        "DELETE FROM gdrive_path_cache
                                         WHERE scope = ?1 AND rel_path = ?2",
                                        params![&scope, &rel_path],
                                    )?;
                                }
                                invalidated_paths.push((rel_path, cached_is_folder));
                            }
                        }

                        // 2. Check for name collisions inside any cached parent folder (e.g. a
                        //    replacement or duplicate file/folder created with a new `fileId`).
                        if !file.name.is_empty() {
                            for parent_id in &file.parents {
                                let mut parent_rels: Vec<String> = {
                                    let mut stmt = tx.prepare_cached(
                                        "SELECT rel_path FROM gdrive_path_cache
                                         WHERE scope = ?1 AND file_id = ?2 AND is_folder = 1",
                                    )?;
                                    stmt.query_map(params![&scope, parent_id], |r| {
                                        r.get::<_, String>(0)
                                    })?
                                    .collect::<Result<Vec<_>, _>>()?
                                };
                                if root_is_mydrive
                                    && parent_id == "root"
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
                                    if is_lease_path(&child_rel) {
                                        continue;
                                    }
                                    let existing: Vec<(String, bool)> = {
                                        let mut stmt = tx.prepare_cached(
                                            "SELECT file_id, is_folder FROM gdrive_path_cache
                                             WHERE scope = ?1 AND rel_path = ?2",
                                        )?;
                                        stmt.query_map(params![&scope, &child_rel], |r| {
                                            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
                                        })?
                                        .collect::<Result<Vec<_>, _>>()?
                                    };
                                    if existing.is_empty() {
                                        continue;
                                    }
                                    let exact_match = existing.iter().any(|(eid, e_is_folder)| {
                                        eid == file_id && *e_is_folder == is_folder
                                    });
                                    if !exact_match {
                                        let was_folder =
                                            existing.iter().any(|(_, e_is_folder)| *e_is_folder);
                                        if was_folder {
                                            Self::delete_db_subtree(&tx, &scope, &child_rel)?;
                                        } else {
                                            tx.execute(
                                                "DELETE FROM gdrive_path_cache
                                                 WHERE scope = ?1 AND rel_path = ?2",
                                                params![&scope, &child_rel],
                                            )?;
                                        }
                                        invalidated_paths.push((child_rel, was_folder));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Defense in depth: remove any Lease paths if externally injected into `local.db`.
            tx.execute(
                "DELETE FROM gdrive_path_cache
                 WHERE scope = ?1 AND (rel_path = 'meta/leases' OR rel_path LIKE 'meta/leases/%')",
                params![&scope],
            )?;

            tx.execute(
                "INSERT OR REPLACE INTO gdrive_change_state (scope, page_token, updated_at_ns)
                 VALUES (?1, ?2, ?3)",
                params![&scope, new_start_page_token, now],
            )?;

            // Preload bounded folders and hottest files ordered by recency.
            {
                let mut stmt = tx.prepare_cached(
                    "SELECT rel_path, file_id FROM gdrive_path_cache
                     WHERE scope = ?1 AND is_folder = 1
                     ORDER BY updated_at_ns DESC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![&scope, folder_capacity as i64], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (rel, id) = row?;
                    if !is_lease_path(&rel) && !id.is_empty() {
                        preload_folders.push((rel, id));
                    }
                }
            }

            {
                let mut stmt = tx.prepare_cached(
                    "SELECT rel_path, file_id FROM gdrive_path_cache
                     WHERE scope = ?1 AND is_folder = 0
                     ORDER BY updated_at_ns DESC",
                )?;
                let rows = stmt.query_map(params![&scope], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                let mut index_by_path: HashMap<String, usize> = HashMap::new();
                for row in rows {
                    let (rel, id) = row?;
                    if is_lease_path(&rel) || id.is_empty() {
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

            tx.commit()?;
        }

        // Apply invalidations to any pre-existing RAM entries (e.g. after transient cooldown).
        for (rel_path, is_folder) in invalidated_paths {
            if is_folder {
                self.remove_subtree_ram(&rel_path);
            } else {
                self.files.pop(&rel_path);
                self.folders.pop(&rel_path);
            }
        }

        // Insert oldest-first so the most recently updated rows land at the MRU head.
        for (rel, id) in preload_folders.into_iter().rev() {
            if !self.folders.contains(&rel) {
                self.folders.put(rel, id);
            }
        }
        for (rel, ids) in preload_files.into_iter().rev() {
            if !self.files.contains(&rel) {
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
        self.db_synced = true;
        self.last_sync_failure = None;
        Ok(())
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
    token: AsyncMutex<Option<(String, Instant)>>,
    /// Bounded RAM LRU + optional `local.db` (`synchronous = NORMAL`) relative-path -> Google Drive
    /// file/folder ID(s) cache, preserving duplicate file IDs (`SmallVec<[String; 1]>`).
    /// `meta/leases` and `meta/leases/*` are strictly excluded (`ADR-0001`/`0007`).
    path_cache: Mutex<PathCacheInner>,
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

/// `Lease` paths (`meta/leases` and `meta/leases/*`) MUST NEVER use `path_cache` (`ADR-0001`/`0007`).
fn is_lease_path(rel_path: &str) -> bool {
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
        let cache_inner = PathCacheInner::new(
            root_display.clone(),
            root_segments.is_empty(),
            capacity,
            local_db_path,
        );
        let delta_synced = cache_inner.local_db.is_none();
        Self {
            root_display,
            root_segments,
            credentials,
            transport,
            limiter_config,
            token: AsyncMutex::new(None),
            path_cache: Mutex::new(cache_inner),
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
    /// during Volume cold startup.
    pub(crate) async fn prime_auth(&self) -> Result<(), RemoteError> {
        self.access_token(None).await.map(|_| ())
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

        loop {
            let uri = {
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("pageToken", &page_token)
                    .append_pair("pageSize", "1000")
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

            if let Some(next) = parsed.next_page_token.filter(|t| !t.is_empty()) {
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

    /// Singleflight startup sync applying Google Drive `changes.list` deltas to persisted
    /// `local.db` path entries (or seeding an initial `startPageToken` on first open).
    ///
    /// - NEVER invoked for `meta/leases` or `meta/leases/*` (`ADR-0001`/`0007`).
    /// - On HTTP `410`/`400`/`404` invalid token: wipes persisted scope + stale token, re-seeds
    ///   `startPageToken`, and falls back cleanly to on-demand `files.list`.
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

        let (has_db, pending_token, in_cooldown) = {
            let cache = self.path_cache.lock();
            let in_cooldown = cache
                .last_sync_failure
                .is_some_and(|t| t.elapsed() < DELTA_SYNC_RETRY_COOLDOWN);
            (
                cache.local_db.is_some(),
                cache.pending_page_token.clone(),
                in_cooldown,
            )
        };
        if !has_db {
            self.delta_synced.store(true, Ordering::Release);
            return Ok(());
        }
        if in_cooldown {
            return Ok(());
        }

        // Isolate delta sync inside its own retry-exhaustion tracker so transient sync failures
        // never leak `TRANSPORT_RETRIES_EXHAUSTED` into caller retry loops.
        let (sync_res, _) = with_retry_exhaustion_tracker(with_default_remote_lane(
            RemoteLane::Foreground,
            async {
                if let Some(ref token) = pending_token {
                    match self.fetch_changes_since(token).await? {
                        ChangesListOutcome::Synced {
                            changes,
                            new_start_page_token,
                        } => {
                            let mut cache = self.path_cache.lock();
                            match cache.apply_changes_and_preload(
                                &self.root_segments,
                                &changes,
                                &new_start_page_token,
                            ) {
                                Ok(()) => {
                                    self.delta_synced.store(true, Ordering::Release);
                                    return Ok(());
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        error = %e,
                                        "failed to apply Drive changes to local.db; bypassing persisted cache"
                                    );
                                    cache.last_sync_failure = Some(Instant::now());
                                    return Ok(());
                                }
                            }
                        }
                        ChangesListOutcome::TokenExpired => {
                            tracing::info!(
                                root = %self.root_display,
                                "Google Drive changes.list pageToken expired/invalid; clearing persisted path cache and re-seeding"
                            );
                            self.path_cache.lock().clear_persisted_scope_and_ram();
                        }
                    }
                }

                // Fresh open or post-410 reset: fetch and persist a new `startPageToken`.
                let fresh_token = self.fetch_start_page_token().await?;
                let mut cache = self.path_cache.lock();
                if cache.seed_fresh_token(&fresh_token) {
                    self.delta_synced.store(true, Ordering::Release);
                } else {
                    cache.last_sync_failure = Some(Instant::now());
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

    async fn access_token(&self, failed_token: Option<&str>) -> Result<String, RemoteError> {
        let mut guard = self.token.lock().await;
        if let Some((ref tok, expires_at)) = *guard
            && Instant::now() < expires_at
            && failed_token.is_none_or(|failed| failed != tok.as_str())
        {
            return Ok(tok.clone());
        }

        // Clear any rejected or expired token before refreshing so a failed refresh (e.g.
        // `invalid_grant`) never leaves a known-dead token cached for subsequent callers.
        *guard = None;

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
        let ttl_secs = parsed
            .expires_in
            .unwrap_or(3600)
            .saturating_sub(120)
            .max(30);
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs);
        *guard = Some((parsed.access_token.clone(), expires_at));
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

    #[inline]
    fn lookup_folder_cache(&self, rel: &str) -> Option<String> {
        let hit = self.cached_folder_id(rel);
        if hit.is_some() {
            self.metrics.record_path_cache_hit();
        } else {
            self.metrics.record_path_cache_miss();
        }
        hit
    }

    #[inline]
    fn lookup_file_cache(&self, rel: &str) -> Option<String> {
        let hit = self.cached_file_id(rel);
        if hit.is_some() {
            self.metrics.record_path_cache_hit();
        } else {
            self.metrics.record_path_cache_miss();
        }
        hit
    }

    fn cached_folder_id(&self, rel: &str) -> Option<String> {
        if is_lease_path(rel) {
            return None;
        }
        self.path_cache.lock().get_folder(rel)
    }

    fn cached_file_id(&self, rel: &str) -> Option<String> {
        if is_lease_path(rel) {
            return None;
        }
        self.path_cache.lock().get_file(rel)
    }

    fn cache_folder_id(&self, rel: String, id: String) {
        if is_lease_path(&rel) {
            return;
        }
        self.path_cache.lock().put_folder(rel, id);
    }

    fn cache_append_file_id_from_put(&self, rel: String, id: String) {
        if is_lease_path(&rel) {
            return;
        }
        self.path_cache.lock().append_file_from_put(rel, id);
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
    ) -> Result<Option<String>, RemoteError> {
        if !bypass_cache && let Some(id) = self.lookup_folder_cache("") {
            return Ok(Some(id));
        }
        let mut cur_id = "root".to_string();
        for seg in &self.root_segments {
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            let Some(item) = found.into_iter().next() else {
                return Ok(None);
            };
            cur_id = item.id;
        }
        if !bypass_cache {
            self.cache_folder_id(String::new(), cur_id.clone());
        }
        Ok(Some(cur_id))
    }

    async fn ensure_root_locked(&self, bypass_cache: bool) -> Result<String, RemoteError> {
        if !bypass_cache && let Some(id) = self.lookup_folder_cache("") {
            return Ok(id);
        }
        let mut cur_id = "root".to_string();
        for seg in &self.root_segments {
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            cur_id = if let Some(item) = found.into_iter().next() {
                item.id
            } else {
                self.create_folder_in_parent(&cur_id, seg).await?
            };
        }
        if !bypass_cache {
            self.cache_folder_id(String::new(), cur_id.clone());
        }
        Ok(cur_id)
    }

    async fn resolve_existing_folder_inner(
        &self,
        rel_dir: &str,
        bypass_cache: bool,
    ) -> Result<Option<String>, RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        let bypass = bypass_cache || is_lease_path(&rel);
        if !bypass && let Some(id) = self.lookup_folder_cache(&rel) {
            return Ok(Some(id));
        }
        let Some(mut cur_id) = self.resolve_existing_root(bypass).await? else {
            return Ok(None);
        };
        if rel.is_empty() {
            return Ok(Some(cur_id));
        }

        let mut prefix = String::new();
        for seg in rel.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if !bypass && let Some(cached) = self.cached_folder_id(&prefix) {
                cur_id = cached;
                continue;
            }
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            let Some(item) = found.into_iter().next() else {
                return Ok(None);
            };
            cur_id = item.id;
            if !bypass {
                self.cache_folder_id(prefix.clone(), cur_id.clone());
            }
        }
        Ok(Some(cur_id))
    }

    async fn ensure_folder_inner(
        &self,
        rel_dir: &str,
        bypass_cache: bool,
    ) -> Result<String, RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        let bypass = bypass_cache || is_lease_path(&rel);
        if !bypass && let Some(id) = self.lookup_folder_cache(&rel) {
            return Ok(id);
        }
        let _guard = self.dir_lock.lock().await;
        if !bypass && let Some(id) = self.cached_folder_id(&rel) {
            return Ok(id);
        }
        let mut cur_id = self.ensure_root_locked(bypass).await?;
        if rel.is_empty() {
            return Ok(cur_id);
        }

        let mut prefix = String::new();
        for seg in rel.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if !bypass && let Some(cached) = self.cached_folder_id(&prefix) {
                cur_id = cached;
                continue;
            }
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            cur_id = if let Some(item) = found.into_iter().next() {
                item.id
            } else {
                self.create_folder_in_parent(&cur_id, seg).await?
            };
            if !bypass {
                self.cache_folder_id(prefix.clone(), cur_id.clone());
            }
        }
        Ok(cur_id)
    }

    async fn resolve_file_id(
        &self,
        rel_path: &str,
        bypass_cache: bool,
    ) -> Result<Option<String>, RemoteError> {
        let lease = is_lease_path(rel_path);
        let bypass = bypass_cache || lease;
        if !bypass && let Some(id) = self.lookup_file_cache(rel_path) {
            return Ok(Some(id));
        }
        let (parent, name) = split_parent_name(rel_path);
        if name.is_empty() {
            return Ok(None);
        }
        let Some(parent_id) = self.resolve_existing_folder_inner(parent, lease).await? else {
            return Ok(None);
        };
        let put_before = self.snapshot_put_state();
        let found = self
            .find_child_in_parent(&parent_id, name, Some(false))
            .await?;
        if found.is_empty() {
            if !lease {
                let mut cache = self.path_cache.lock();
                if self.scan_had_no_overlapping_puts(put_before) {
                    cache.remove_path(rel_path);
                }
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
        if !lease {
            let mut cache = self.path_cache.lock();
            let scan_is_complete = self.scan_had_no_overlapping_puts(put_before);
            cache.merge_scanned_file_ids(rel_path.to_string(), ids, scan_is_complete);
        }
        Ok(Some(first_id))
    }

    pub(crate) async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, async {
            let rel = normalize_rel_path(path);
            let lease = is_lease_path(&rel);
            if !lease {
                self.ensure_delta_synced().await?;
            }
            let _ = self.ensure_folder_inner(&rel, lease).await?;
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
            let lease = is_lease_path(&rel);
            if !lease {
                self.ensure_delta_synced().await?;
            }
            let _put_guard = PutGenerationGuard::enter(&self.in_flight_puts, &self.put_generation);
            if !lease {
                self.path_cache.lock().downgrade_for_put(&rel);
            }
            let (parent, name) = split_parent_name(&rel);
            if name.is_empty() {
                return Err(RemoteError::Permanent(format!(
                    "cannot put empty path '{path}'"
                )));
            }
            let parent_id = self.ensure_folder_inner(parent, lease).await?;

            // For mutable paths (e.g. `meta/volume.json`), overwrite existing file via PATCH.
            // If a cached file ID returns 404, re-resolve once bypassing cache before falling
            // back to POST so we never create duplicate same-named files on Google Drive.
            if !is_immutable_path(&rel) {
                let mut bypass_cache = lease;
                for attempt in 0..2 {
                    let Some(existing_id) = self.resolve_file_id(&rel, bypass_cache).await? else {
                        break;
                    };
                    match self.patch_existing_file(&existing_id, data.clone()).await? {
                        None => return Ok(()),
                        Some(StatusCode::NOT_FOUND) => {
                            if !lease {
                                self.path_cache.lock().remove_path(&rel);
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

            let file_id = if data.len() <= MULTIPART_UPLOAD_MAX_BYTES {
                self.upload_multipart(&parent_id, name, data).await?
            } else {
                self.upload_resumable_single_put(&parent_id, name, data)
                    .await?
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
            if classify_gdrive_error_body(resp_bytes) == GdriveErrorClass::InvalidGrant {
                return Err(Self::map_http_error(
                    status,
                    resp_headers,
                    resp_bytes,
                    context,
                ));
            }
            *self.token.lock().await = None;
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
        let lease = is_lease_path(&rel);
        if !lease {
            self.ensure_delta_synced().await?;
        }
        let mut bypass_cache = lease;

        for attempt in 0..2 {
            let Some(file_id) = self.resolve_file_id(&rel, bypass_cache).await? else {
                return Err(RemoteError::NotFound(rel));
            };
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
            if status == StatusCode::NOT_FOUND && attempt == 0 && !bypass_cache {
                self.path_cache.lock().remove_path(&rel);
                bypass_cache = true;
                continue;
            }
            if !status.is_success() {
                return Err(Self::map_http_error(
                    status,
                    &resp_headers,
                    &bytes,
                    "drive media GET",
                ));
            }
            return Ok(bytes.to_vec());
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
            let lease = is_lease_path(&rel);
            if !lease {
                self.ensure_delta_synced().await?;
            }
            let cached_id = if lease {
                None
            } else {
                self.lookup_file_cache(&rel)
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
                    self.path_cache.lock().remove_path(&rel);
                } else if status == StatusCode::NOT_FOUND {
                    self.path_cache.lock().remove_path(&rel);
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

    pub(crate) async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        with_default_remote_lane(RemoteLane::Foreground, async {
            let rel_dir = normalize_rel_path(prefix);
            let lease = is_lease_path(&rel_dir);
            if !lease {
                self.ensure_delta_synced().await?;
            }
            let mut attempt = 0usize;

            loop {
                let Some(folder_id) = self.resolve_existing_folder_inner(&rel_dir, lease).await?
                else {
                    return Ok(Vec::new());
                };

                let put_before = self.snapshot_put_state();
                let q = format!(
                    "'{}' in parents and trashed = false",
                    escape_drive_query(&folder_id)
                );
                let mut out = Vec::new();
                let mut seen = HashSet::new();
                let mut listed_entries: HashMap<String, ListedChild> = HashMap::new();
                let mut page_token: Option<String> = None;
                let mut retry_stale_folder = false;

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
                        if !lease {
                            self.path_cache.lock().remove_subtree(&rel_dir);
                        }
                        if attempt == 0 {
                            retry_stale_folder = true;
                            break;
                        }
                        return Ok(Vec::new());
                    }
                    if !status.is_success() {
                        return Err(Self::map_http_error(status, &headers, &bytes, "drive list"));
                    }

                    let parsed: DriveFileList = serde_json::from_slice(&bytes).map_err(|e| {
                        RemoteError::Backend(format!("parse drive list failed: {e}"))
                    })?;
                    for item in parsed.files {
                        let child_rel = if rel_dir.is_empty() {
                            item.name
                        } else {
                            format!("{rel_dir}/{}", item.name)
                        };
                        let is_folder = item.mime_type == FOLDER_MIME_TYPE;
                        if !is_lease_path(&child_rel) {
                            match listed_entries.entry(child_rel.clone()) {
                                std::collections::hash_map::Entry::Vacant(e) => {
                                    if is_folder {
                                        e.insert(ListedChild::Folder(item.id));
                                    } else {
                                        let mut ids = SmallVec::new();
                                        ids.push(item.id);
                                        e.insert(ListedChild::Files(ids));
                                    }
                                }
                                std::collections::hash_map::Entry::Occupied(mut e) => {
                                    match e.get_mut() {
                                        ListedChild::Folder(_) if is_folder => {}
                                        ListedChild::Files(ids) if !is_folder => {
                                            if !ids.iter().any(|existing| existing == &item.id) {
                                                ids.push(item.id);
                                            }
                                        }
                                        _ => {
                                            *e.get_mut() = ListedChild::Ambiguous;
                                        }
                                    }
                                }
                            }
                        }
                        if !is_folder && seen.insert(child_rel.clone()) {
                            out.push(child_rel);
                        }
                    }

                    match parsed.next_page_token {
                        Some(tok) if !tok.is_empty() => page_token = Some(tok),
                        _ => break,
                    }
                }

                if retry_stale_folder {
                    attempt += 1;
                    continue;
                }

                if !listed_entries.is_empty() {
                    let mut cache = self.path_cache.lock();
                    let scan_is_complete = self.scan_had_no_overlapping_puts(put_before);
                    cache.apply_listed_batch(listed_entries, scan_is_complete);
                }
                return Ok(out);
            }
        })
        .await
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
            let lease = is_lease_path(&rel);
            if !lease {
                self.ensure_delta_synced().await?;
            }
            let cached_entry = if lease {
                None
            } else {
                self.path_cache.lock().remove_path(&rel)
            };
            let (parent, name) = split_parent_name(&rel);
            if name.is_empty() {
                return Ok(());
            }

            // Consume cached file ID(s) directly ONLY when populated by a complete scan in the
            // current session (`complete_for_delete == true`), strictly excluding `meta/leases/*`
            // (`ADR-0001`/`0007`), entries reloaded from `local.db`, and single-PUT entries.
            if !lease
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
            if !lease {
                self.metrics.record_path_cache_miss();
            }

            // Cache miss, reloaded/incomplete entry, ambiguity, or `meta/leases/` path:
            // fall back to live Drive lookup so all duplicate IDs are discovered and deleted.
            let Some(parent_id) = self.resolve_existing_folder_inner(parent, lease).await? else {
                return Ok(());
            };
            let matches = self
                .find_child_in_parent(&parent_id, name, Some(false))
                .await?;
            for item in matches {
                self.delete_file_id(&item.id).await?;
            }
            Ok(())
        })
        .await
    }
}

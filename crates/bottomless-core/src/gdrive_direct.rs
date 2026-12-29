//! High-throughput direct Google Drive API v3 client for [`crate::remote::OpenDalRemoteStore`].
//!
//! Eliminates OpenDAL `services-gdrive`'s 12-RTT-per-upload overhead (full ancestor cache wipes on
//! new-file misses + 4 MiB resumable chunk slicing) by maintaining a persistent `path -> file_id`
//! cache, singleflight OAuth2 token refresh, 1-RTT `multipart/related` uploads for payloads
//! `<= 5 MiB`, 2-RTT single-PUT resumable uploads for larger Packs, and direct Range-GETs — all
//! routed through [`crate::remote::PriorityHttpTransport`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE,
};
use http::{Method, Request, StatusCode};
use opendal::{Buffer, HttpTransporter};
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::json;
use smallvec::SmallVec;
use tokio::sync::Mutex as AsyncMutex;
use url::form_urlencoded;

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
const FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";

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
struct CachedDriveEntry {
    ids: SmallVec<[String; 1]>,
    is_folder: bool,
    /// `true` ONLY when populated by a full Drive `list()` / `resolve_file_id()` scan across
    /// which no `put_bytes()` overlapped (`in_flight_puts == 0` before & after and `put_generation`
    /// unchanged). Only `complete_for_delete == true` entries may skip live `files.list` in `delete()`.
    complete_for_delete: bool,
}

impl CachedDriveEntry {
    fn folder(id: String) -> Self {
        let mut ids = SmallVec::new();
        ids.push(id);
        Self {
            ids,
            is_folder: true,
            complete_for_delete: false,
        }
    }

    fn file_from_put(id: String) -> Self {
        let mut ids = SmallVec::new();
        ids.push(id);
        Self {
            ids,
            is_folder: false,
            complete_for_delete: false,
        }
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
    /// Persistent relative-path (`""`, `"packs"`, `"packs/000001_....bpack"`) -> Google Drive
    /// file/folder ID(s), preserving duplicate file IDs on the same path (`SmallVec<[String; 1]>`).
    /// `meta/leases` and `meta/leases/*` are strictly excluded (`ADR-0001`/`0007`).
    path_cache: RwLock<HashMap<String, CachedDriveEntry>>,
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
    ) -> Self {
        let (root_display, root_segments) = normalize_root(root);
        let mut initial_cache = HashMap::new();
        if root_segments.is_empty() {
            initial_cache.insert(String::new(), CachedDriveEntry::folder("root".to_string()));
        }
        Self {
            root_display,
            root_segments,
            credentials,
            transport,
            limiter_config,
            token: AsyncMutex::new(None),
            path_cache: RwLock::new(initial_cache),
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
        let cache = self.path_cache.read();
        let entry = cache.get(rel)?;
        if entry.is_folder {
            entry.ids.first().cloned()
        } else {
            None
        }
    }

    fn cached_file_id(&self, rel: &str) -> Option<String> {
        if is_lease_path(rel) {
            return None;
        }
        let cache = self.path_cache.read();
        let entry = cache.get(rel)?;
        if !entry.is_folder {
            entry.ids.first().cloned()
        } else {
            None
        }
    }

    fn cache_folder_id(&self, rel: String, id: String) {
        if is_lease_path(&rel) {
            return;
        }
        self.path_cache
            .write()
            .insert(rel, CachedDriveEntry::folder(id));
    }

    fn merge_scanned_file_ids_locked(
        cache: &mut HashMap<String, CachedDriveEntry>,
        rel: String,
        scanned_ids: SmallVec<[String; 1]>,
        scan_is_complete: bool,
    ) {
        if scan_is_complete {
            cache.insert(
                rel,
                CachedDriveEntry {
                    ids: scanned_ids,
                    is_folder: false,
                    complete_for_delete: true,
                },
            );
            return;
        }
        // Overlapping `put_bytes()` may have appended newer ID(s): union scanned IDs with any
        // existing cached file IDs and force `complete_for_delete = false` so `delete()` runs a
        // live `files.list` lookup rather than missing an unenumerated duplicate.
        match cache.get_mut(&rel) {
            Some(entry) if !entry.is_folder => {
                for id in scanned_ids {
                    if !entry.ids.iter().any(|existing| existing == &id) {
                        entry.ids.push(id);
                    }
                }
                entry.complete_for_delete = false;
            }
            _ => {
                cache.insert(
                    rel,
                    CachedDriveEntry {
                        ids: scanned_ids,
                        is_folder: false,
                        complete_for_delete: false,
                    },
                );
            }
        }
    }

    fn cache_append_file_id_from_put(&self, rel: String, id: String) {
        if is_lease_path(&rel) {
            return;
        }
        let mut cache = self.path_cache.write();
        match cache.get_mut(&rel) {
            Some(entry) if !entry.is_folder => {
                if !entry.ids.iter().any(|existing| existing == &id) {
                    entry.ids.push(id);
                }
                // A `put_bytes()` cannot prove no earlier failed/retried upload left another
                // duplicate ID on Drive; require a full listing before skipping `files.list`.
                entry.complete_for_delete = false;
            }
            _ => {
                cache.insert(rel, CachedDriveEntry::file_from_put(id));
            }
        }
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

    async fn resolve_existing_root(&self) -> Result<Option<String>, RemoteError> {
        if let Some(id) = self.lookup_folder_cache("") {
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
        self.cache_folder_id(String::new(), cur_id.clone());
        Ok(Some(cur_id))
    }

    async fn ensure_root_locked(&self) -> Result<String, RemoteError> {
        if let Some(id) = self.lookup_folder_cache("") {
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
        self.cache_folder_id(String::new(), cur_id.clone());
        Ok(cur_id)
    }

    async fn resolve_existing_folder(&self, rel_dir: &str) -> Result<Option<String>, RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        if let Some(id) = self.lookup_folder_cache(&rel) {
            return Ok(Some(id));
        }
        let Some(mut cur_id) = self.resolve_existing_root().await? else {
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
            if let Some(cached) = self.cached_folder_id(&prefix) {
                cur_id = cached;
                continue;
            }
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            let Some(item) = found.into_iter().next() else {
                return Ok(None);
            };
            cur_id = item.id;
            self.cache_folder_id(prefix.clone(), cur_id.clone());
        }
        Ok(Some(cur_id))
    }

    async fn ensure_folder(&self, rel_dir: &str) -> Result<String, RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        if let Some(id) = self.lookup_folder_cache(&rel) {
            return Ok(id);
        }
        let _guard = self.dir_lock.lock().await;
        if let Some(id) = self.cached_folder_id(&rel) {
            return Ok(id);
        }
        let mut cur_id = self.ensure_root_locked().await?;
        if rel.is_empty() {
            return Ok(cur_id);
        }

        let mut prefix = String::new();
        for seg in rel.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if let Some(cached) = self.cached_folder_id(&prefix) {
                cur_id = cached;
                continue;
            }
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            cur_id = if let Some(item) = found.into_iter().next() {
                item.id
            } else {
                self.create_folder_in_parent(&cur_id, seg).await?
            };
            self.cache_folder_id(prefix.clone(), cur_id.clone());
        }
        Ok(cur_id)
    }

    async fn resolve_file_id(
        &self,
        rel_path: &str,
        bypass_cache: bool,
    ) -> Result<Option<String>, RemoteError> {
        let bypass = bypass_cache || is_lease_path(rel_path);
        if !bypass && let Some(id) = self.lookup_file_cache(rel_path) {
            return Ok(Some(id));
        }
        let (parent, name) = split_parent_name(rel_path);
        if name.is_empty() {
            return Ok(None);
        }
        let Some(parent_id) = self.resolve_existing_folder(parent).await? else {
            return Ok(None);
        };
        let put_before = self.snapshot_put_state();
        let found = self
            .find_child_in_parent(&parent_id, name, Some(false))
            .await?;
        if found.is_empty() {
            let mut cache = self.path_cache.write();
            if self.scan_had_no_overlapping_puts(put_before) {
                cache.remove(rel_path);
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
        if !is_lease_path(rel_path) {
            let mut cache = self.path_cache.write();
            let scan_is_complete = self.scan_had_no_overlapping_puts(put_before);
            Self::merge_scanned_file_ids_locked(
                &mut cache,
                rel_path.to_string(),
                ids,
                scan_is_complete,
            );
        }
        Ok(Some(first_id))
    }

    pub(crate) async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, async {
            let _ = self.ensure_folder(path).await?;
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
            let _put_guard = PutGenerationGuard::enter(&self.in_flight_puts, &self.put_generation);
            let rel = normalize_rel_path(path);
            if let Some(entry) = self.path_cache.write().get_mut(&rel) {
                entry.complete_for_delete = false;
            }
            let (parent, name) = split_parent_name(&rel);
            if name.is_empty() {
                return Err(RemoteError::Permanent(format!(
                    "cannot put empty path '{path}'"
                )));
            }
            let parent_id = self.ensure_folder(parent).await?;

            // For mutable paths (e.g. `meta/volume.json`), overwrite existing file via PATCH.
            // If a cached file ID returns 404, re-resolve once bypassing cache before falling
            // back to POST so we never create duplicate same-named files on Google Drive.
            if !is_immutable_path(&rel) {
                let mut bypass_cache = false;
                for attempt in 0..2 {
                    let Some(existing_id) = self.resolve_file_id(&rel, bypass_cache).await? else {
                        break;
                    };
                    match self.patch_existing_file(&existing_id, data.clone()).await? {
                        None => return Ok(()),
                        Some(StatusCode::NOT_FOUND) => {
                            self.path_cache.write().remove(&rel);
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
        let mut bypass_cache = is_lease_path(&rel);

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
                self.path_cache.write().remove(&rel);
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
            let cached_id = self.lookup_file_cache(&rel);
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
                    self.path_cache.write().remove(&rel);
                } else if status == StatusCode::NOT_FOUND {
                    self.path_cache.write().remove(&rel);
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
        enum ListedChild {
            Folder(String),
            Files(SmallVec<[String; 1]>),
            Ambiguous,
        }

        with_default_remote_lane(RemoteLane::Foreground, async {
            let rel_dir = normalize_rel_path(prefix);
            let mut attempt = 0usize;

            loop {
                let Some(folder_id) = self.resolve_existing_folder(&rel_dir).await? else {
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
                        self.path_cache.write().remove(&rel_dir);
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
                    let mut cache = self.path_cache.write();
                    let scan_is_complete = self.scan_had_no_overlapping_puts(put_before);
                    for (child_rel, entry) in listed_entries {
                        match entry {
                            ListedChild::Folder(id) => {
                                cache.insert(child_rel, CachedDriveEntry::folder(id));
                            }
                            ListedChild::Files(ids) => {
                                Self::merge_scanned_file_ids_locked(
                                    &mut cache,
                                    child_rel,
                                    ids,
                                    scan_is_complete,
                                );
                            }
                            ListedChild::Ambiguous => {
                                cache.remove(&child_rel);
                            }
                        }
                    }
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
            let cached_entry = self.path_cache.write().remove(&rel);
            let (parent, name) = split_parent_name(&rel);
            if name.is_empty() {
                return Ok(());
            }

            // Consume cached file ID(s) directly ONLY when populated by a complete scan
            // (`complete_for_delete == true`), strictly excluding `meta/leases/*` (`ADR-0001`/`0007`)
            // and ambiguous/folder/single-PUT entries.
            if !is_lease_path(&rel)
                && let Some(entry) = cached_entry
                && entry.complete_for_delete
                && !entry.is_folder
                && !entry.ids.is_empty()
            {
                self.metrics.record_path_cache_hit();
                for id in entry.ids {
                    self.delete_file_id(&id).await?;
                }
                return Ok(());
            }
            if !is_lease_path(&rel) {
                self.metrics.record_path_cache_miss();
            }

            // Cache miss, incomplete single-PUT entry, ambiguity, or `meta/leases/` path:
            // fall back to live Drive lookup so all duplicate IDs are discovered and deleted.
            let Some(parent_id) = self.resolve_existing_folder(parent).await? else {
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

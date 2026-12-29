//! High-throughput direct Google Drive API v3 client for [`crate::remote::OpenDalRemoteStore`].
//!
//! Eliminates OpenDAL `services-gdrive`'s 12-RTT-per-upload overhead (full ancestor cache wipes on
//! new-file misses + 4 MiB resumable chunk slicing) by maintaining a persistent `path -> file_id`
//! cache, singleflight OAuth2 token refresh, 1-RTT `multipart/related` uploads for payloads
//! `<= 5 MiB`, 2-RTT single-PUT resumable uploads for larger Packs, and direct Range-GETs — all
//! routed through [`crate::remote::PriorityHttpTransport`].

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, RANGE};
use http::{Method, Request, StatusCode};
use opendal::{Buffer, HttpTransporter};
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Mutex as AsyncMutex;
use url::form_urlencoded;

use crate::gdrive_auth::{GdriveCredentials, is_invalid_grant_error};
use crate::remote::{
    GdriveErrorClass, RemoteError, RemoteLane, classify_gdrive_error_body, parse_retry_after,
    with_default_remote_lane, with_remote_lane,
};

const OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DRIVE_FILES_API: &str = "https://www.googleapis.com/drive/v3/files";
const DRIVE_UPLOAD_API: &str = "https://www.googleapis.com/upload/drive/v3/files";
const FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";

/// Payloads `<= 5 MiB` upload in a single 1-RTT `multipart/related` POST (Google Drive API limit).
const MULTIPART_UPLOAD_MAX_BYTES: usize = 5 * 1024 * 1024;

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

/// Direct Google Drive v3 client routed through a caller-supplied [`HttpTransporter`]
/// (typically wrapped in [`crate::remote::PriorityHttpTransport`]).
pub(crate) struct DirectGdriveClient {
    root_display: String,
    root_segments: Vec<String>,
    credentials: GdriveCredentials,
    transport: HttpTransporter,
    token: AsyncMutex<Option<(String, Instant)>>,
    /// Persistent relative-path (`""`, `"packs"`, `"packs/000001_....bpack"`) -> Google Drive file ID.
    path_cache: RwLock<HashMap<String, String>>,
    /// Serializes folder-creation walks so concurrent uploads never create duplicate folders.
    dir_lock: AsyncMutex<()>,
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

impl DirectGdriveClient {
    pub(crate) fn new(
        root: &str,
        credentials: GdriveCredentials,
        transport: HttpTransporter,
    ) -> Self {
        let (root_display, root_segments) = normalize_root(root);
        let mut initial_cache = HashMap::new();
        if root_segments.is_empty() {
            initial_cache.insert(String::new(), "root".to_string());
        }
        Self {
            root_display,
            root_segments,
            credentials,
            transport,
            token: AsyncMutex::new(None),
            path_cache: RwLock::new(initial_cache),
            dir_lock: AsyncMutex::new(()),
        }
    }

    pub(crate) fn root(&self) -> &str {
        &self.root_display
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

    async fn resolve_existing_root(&self) -> Result<Option<String>, RemoteError> {
        if let Some(id) = self.path_cache.read().get("").cloned() {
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
        self.path_cache
            .write()
            .insert(String::new(), cur_id.clone());
        Ok(Some(cur_id))
    }

    async fn ensure_root_locked(&self) -> Result<String, RemoteError> {
        if let Some(id) = self.path_cache.read().get("").cloned() {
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
        self.path_cache
            .write()
            .insert(String::new(), cur_id.clone());
        Ok(cur_id)
    }

    async fn resolve_existing_folder(&self, rel_dir: &str) -> Result<Option<String>, RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        if let Some(id) = self.path_cache.read().get(&rel).cloned() {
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
            if let Some(cached) = self.path_cache.read().get(&prefix).cloned() {
                cur_id = cached;
                continue;
            }
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            let Some(item) = found.into_iter().next() else {
                return Ok(None);
            };
            cur_id = item.id;
            self.path_cache
                .write()
                .insert(prefix.clone(), cur_id.clone());
        }
        Ok(Some(cur_id))
    }

    async fn ensure_folder(&self, rel_dir: &str) -> Result<String, RemoteError> {
        let rel = normalize_rel_path(rel_dir);
        if let Some(id) = self.path_cache.read().get(&rel).cloned() {
            return Ok(id);
        }
        let _guard = self.dir_lock.lock().await;
        if let Some(id) = self.path_cache.read().get(&rel).cloned() {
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
            if let Some(cached) = self.path_cache.read().get(&prefix).cloned() {
                cur_id = cached;
                continue;
            }
            let found = self.find_child_in_parent(&cur_id, seg, Some(true)).await?;
            cur_id = if let Some(item) = found.into_iter().next() {
                item.id
            } else {
                self.create_folder_in_parent(&cur_id, seg).await?
            };
            self.path_cache
                .write()
                .insert(prefix.clone(), cur_id.clone());
        }
        Ok(cur_id)
    }

    async fn resolve_file_id(
        &self,
        rel_path: &str,
        bypass_cache: bool,
    ) -> Result<Option<String>, RemoteError> {
        if !bypass_cache && let Some(id) = self.path_cache.read().get(rel_path).cloned() {
            return Ok(Some(id));
        }
        let (parent, name) = split_parent_name(rel_path);
        if name.is_empty() {
            return Ok(None);
        }
        let Some(parent_id) = self.resolve_existing_folder(parent).await? else {
            return Ok(None);
        };
        let found = self
            .find_child_in_parent(&parent_id, name, Some(false))
            .await?;
        let Some(item) = found.into_iter().next() else {
            return Ok(None);
        };
        self.path_cache
            .write()
            .insert(rel_path.to_string(), item.id.clone());
        Ok(Some(item.id))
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
        let total_len = data.len();
        let init_uri = format!(
            "{DRIVE_UPLOAD_API}/{existing_id}?uploadType=resumable&fields=id&supportsAllDrives=true"
        );
        let (init_status, init_headers, init_bytes) = self
            .send_authed(
                Method::PATCH,
                &init_uri,
                &[
                    (
                        "x-upload-content-type",
                        "application/octet-stream".to_string(),
                    ),
                    ("x-upload-content-length", total_len.to_string()),
                ],
                Buffer::new(),
            )
            .await?;
        if init_status == StatusCode::NOT_FOUND {
            return Ok(Some(StatusCode::NOT_FOUND));
        }
        if !init_status.is_success() {
            return Err(Self::map_http_error(
                init_status,
                &init_headers,
                &init_bytes,
                "drive resumable PATCH initiate",
            ));
        }
        let location = init_headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                RemoteError::Backend(
                    "drive resumable PATCH initiate missing Location header".into(),
                )
            })?
            .to_string();
        let put_req = Request::builder()
            .method(Method::PUT)
            .uri(&location)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, total_len.to_string())
            .body(Buffer::from(data))
            .map_err(|e| RemoteError::Backend(format!("build resumable PATCH PUT failed: {e}")))?;
        let resp = self
            .transport
            .send(put_req)
            .await
            .map_err(RemoteError::from)?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let resp_bytes = resp.into_body().to_bytes();
        if status.is_success() {
            return Ok(None);
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(Some(StatusCode::NOT_FOUND));
        }
        Err(Self::map_http_error(
            status,
            &resp_headers,
            &resp_bytes,
            "drive resumable PATCH PUT",
        ))
    }

    pub(crate) async fn put_bytes(&self, path: &str, data: Bytes) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, async {
            let rel = normalize_rel_path(path);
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
            self.path_cache.write().insert(rel, file_id);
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

    async fn upload_resumable_single_put(
        &self,
        parent_id: &str,
        name: &str,
        data: Bytes,
    ) -> Result<String, RemoteError> {
        let total_len = data.len();
        let metadata = json!({
            "name": name,
            "parents": [parent_id],
        })
        .to_string();
        let init_uri =
            format!("{DRIVE_UPLOAD_API}?uploadType=resumable&fields=id&supportsAllDrives=true");
        let (init_status, init_headers, init_bytes) = self
            .send_authed(
                Method::POST,
                &init_uri,
                &[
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
            .await?;
        if !init_status.is_success() {
            return Err(Self::map_http_error(
                init_status,
                &init_headers,
                &init_bytes,
                "drive resumable initiate",
            ));
        }

        let location = init_headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                RemoteError::Backend("drive resumable initiate missing Location header".into())
            })?
            .to_string();

        // Send the full Pack payload in ONE single PUT without 4 MiB chunk-ACK stops.
        let put_req = Request::builder()
            .method(Method::PUT)
            .uri(&location)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, total_len.to_string())
            .body(Buffer::from(data))
            .map_err(|e| RemoteError::Backend(format!("build resumable PUT failed: {e}")))?;

        let resp = self
            .transport
            .send(put_req)
            .await
            .map_err(RemoteError::from)?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let resp_bytes = resp.into_body().to_bytes();
        if !status.is_success() {
            return Err(Self::map_http_error(
                status,
                &resp_headers,
                &resp_bytes,
                "drive resumable PUT",
            ));
        }
        let parsed: DriveIdOnly = serde_json::from_slice(&resp_bytes).map_err(|e| {
            RemoteError::Backend(format!("parse drive resumable PUT response failed: {e}"))
        })?;
        Ok(parsed.id)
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
        let mut bypass_cache = false;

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
            let cached_id = self.path_cache.read().get(&rel).cloned();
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
        with_default_remote_lane(RemoteLane::Foreground, async {
            let rel_dir = normalize_rel_path(prefix);
            let mut attempt = 0usize;

            loop {
                let Some(folder_id) = self.resolve_existing_folder(&rel_dir).await? else {
                    return Ok(Vec::new());
                };

                let q = format!(
                    "'{}' in parents and trashed = false",
                    escape_drive_query(&folder_id)
                );
                let mut out = Vec::new();
                let mut seen = HashSet::new();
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
                    {
                        let mut cache = self.path_cache.write();
                        for item in parsed.files {
                            let child_rel = if rel_dir.is_empty() {
                                item.name
                            } else {
                                format!("{rel_dir}/{}", item.name)
                            };
                            cache.insert(child_rel.clone(), item.id);
                            if item.mime_type != FOLDER_MIME_TYPE && seen.insert(child_rel.clone())
                            {
                                out.push(child_rel);
                            }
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
                return Ok(out);
            }
        })
        .await
    }

    pub(crate) async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        with_default_remote_lane(RemoteLane::Background, async {
            let rel = normalize_rel_path(path);
            self.path_cache.write().remove(&rel);
            let (parent, name) = split_parent_name(&rel);
            if name.is_empty() {
                return Ok(());
            }
            let Some(parent_id) = self.resolve_existing_folder(parent).await? else {
                return Ok(());
            };
            let matches = self
                .find_child_in_parent(&parent_id, name, Some(false))
                .await?;
            for item in matches {
                let uri = format!("{DRIVE_FILES_API}/{}?supportsAllDrives=true", item.id);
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
            }
            Ok(())
        })
        .await
    }
}

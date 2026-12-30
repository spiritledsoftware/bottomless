//! Google Drive OAuth2 PKCE (`S256`) login flow and `KeyStore`-backed credential storage.
//!
//! All OAuth secrets (`client_id`, `client_secret`, `refresh_token`) are persisted exclusively
//! through [`KeyStore`] and are never written to `config.toml`.

use std::fmt;
use std::io::BufRead;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderValue, Method, Request};
use opendal::{Buffer, HttpTransporter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{decrypt_aead, encrypt_aead, fill_os_random};
use crate::keystore::{KeyStore, KeyStoreError};
use crate::tls::{TlsPolicy, build_http_transporter};

/// Least-privilege Google Drive OAuth2 scope used by Bottomless.
pub const GDRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

/// Google OAuth2 authorization endpoint.
pub const GDRIVE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// Google OAuth2 token endpoint.
pub const GDRIVE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";

/// Build-time environment variable injecting Bottomless's official Desktop OAuth2 client ID.
pub const DEFAULT_GDRIVE_CLIENT_ID_ENV: &str = "BOTTOMLESS_DEFAULT_GDRIVE_CLIENT_ID";

/// Build-time environment variable injecting Bottomless's official Desktop OAuth2 client secret.
pub const DEFAULT_GDRIVE_CLIENT_SECRET_ENV: &str = "BOTTOMLESS_DEFAULT_GDRIVE_CLIENT_SECRET";

/// User-facing guidance on `drive.file` `client_id` affinity for future `bottomless restore`
/// when using a bring-your-own (BYO) Google Cloud OAuth2 client.
pub const DRIVE_FILE_AFFINITY_GUIDANCE: &str = "\
Important (drive.file client_id affinity):
  Google Drive's `drive.file` scope only grants access to files created by the
  same OAuth `client_id`. Keep a record of the `client_id` (and `client_secret`)
  used here so a future `bottomless restore` on a new machine can authenticate
  with the same OAuth client and read this Volume's remote objects.";

/// User-facing guidance when authenticating with Bottomless's official embedded OAuth2 client.
pub const DRIVE_FILE_DEFAULT_CLIENT_GUIDANCE: &str = "\
Note (official Bottomless Google Drive OAuth client):
  Authenticated with Bottomless's built-in `drive.file` Desktop OAuth2 client.
  Future `bottomless restore` runs on official Bottomless releases automatically
  reuse this same `client_id`. If you ever switch to a custom `--client-id`,
  Google Drive's `drive.file` scope will not allow the new client to see objects
  created by a different `client_id`.";

/// Warning surfaced for bring-your-own Google Cloud OAuth2 apps regarding 7-day Testing-mode expiry.
pub const BYO_GDRIVE_TESTING_MODE_WARNING: &str = "\
Note (BYO Google Cloud OAuth app):
  If your Google Cloud OAuth consent screen is still in Testing mode, Google
  expires refresh tokens after 7 days (causing `invalid_grant`). Publish your
  app to Production (or use Google Workspace Internal) to avoid 7-day expiry.";

/// Default timeout waiting for the browser OAuth2 loopback callback (`5 minutes`).
pub const DEFAULT_OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

/// Returns Bottomless's compiled-in official Desktop OAuth2 `(client_id, client_secret)` pair
/// when injected at build time (e.g., official release and Homebrew binaries), or `None` in
/// bare source builds.
pub fn default_gdrive_oauth_client() -> Option<(&'static str, &'static str)> {
    let id = option_env!("BOTTOMLESS_DEFAULT_GDRIVE_CLIENT_ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let secret = option_env!("BOTTOMLESS_DEFAULT_GDRIVE_CLIENT_SECRET")
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some((id, secret))
}

/// Resolved Google Drive OAuth2 Desktop client credentials (either BYO or compiled-in default).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ResolvedGdriveOAuthClient {
    pub client_id: String,
    pub client_secret: String,
    pub is_default_client: bool,
}

impl fmt::Debug for ResolvedGdriveOAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedGdriveOAuthClient")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("is_default_client", &self.is_default_client)
            .finish()
    }
}

/// Resolve the effective Google Drive OAuth2 client from optional explicit CLI/env overrides
/// and the build-time compiled default client.
pub fn resolve_gdrive_oauth_client(
    client_id: Option<String>,
    client_secret: Option<String>,
) -> Result<ResolvedGdriveOAuthClient, GdriveAuthError> {
    resolve_gdrive_oauth_client_with_default(
        client_id,
        client_secret,
        default_gdrive_oauth_client(),
    )
}

/// Pure testable helper resolving explicit BYO overrides vs. an injectable compiled default.
pub fn resolve_gdrive_oauth_client_with_default(
    client_id: Option<String>,
    mut client_secret: Option<String>,
    compiled_default: Option<(&str, &str)>,
) -> Result<ResolvedGdriveOAuthClient, GdriveAuthError> {
    let id = client_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let secret = client_secret.take().and_then(|mut s| {
        let trimmed = s.trim().to_owned();
        s.zeroize();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    });

    match (id, secret) {
        (Some(client_id), Some(client_secret)) => Ok(ResolvedGdriveOAuthClient {
            client_id,
            client_secret,
            is_default_client: false,
        }),
        (Some(_), None) | (None, Some(_)) => Err(GdriveAuthError::IncompleteClientCredentials),
        (None, None) => match compiled_default {
            Some((default_id, default_secret))
                if !default_id.trim().is_empty() && !default_secret.trim().is_empty() =>
            {
                Ok(ResolvedGdriveOAuthClient {
                    client_id: default_id.trim().to_owned(),
                    client_secret: default_secret.trim().to_owned(),
                    is_default_client: true,
                })
            }
            _ => Err(GdriveAuthError::MissingClientCredentials),
        },
    }
}

/// Errors returned by Google Drive OAuth2 authentication and credential storage.
#[derive(Debug, Error)]
pub enum GdriveAuthError {
    #[error(
        "Google Drive authorization was revoked or expired (invalid_grant: {0}); run `bottomless auth gdrive` to re-authenticate"
    )]
    InvalidGrant(String),
    #[error("OAuth2 authorization denied or failed ({error}): {description}")]
    OAuthError { error: String, description: String },
    #[error(
        "both --client-id and --client-secret must be provided together when overriding the Google Drive OAuth2 client"
    )]
    IncompleteClientCredentials,
    #[error(
        "this build does not include a built-in Google Drive OAuth2 client; pass --client-id and --client-secret (or set BOTTOMLESS_GDRIVE_CLIENT_ID and BOTTOMLESS_GDRIVE_CLIENT_SECRET), or install an official release binary"
    )]
    MissingClientCredentials,
    #[error("invalid OAuth2 callback input: {0}")]
    InvalidCallbackInput(String),
    #[error("OAuth2 state mismatch (possible CSRF or stale browser tab)")]
    StateMismatch,
    #[error("OAuth2 callback missing authorization code")]
    MissingAuthorizationCode,
    #[error("timed out waiting for OAuth2 loopback callback")]
    CallbackTimeout,
    #[error(
        "token response did not include a refresh_token (ensure prompt=consent & access_type=offline)"
    )]
    MissingRefreshToken,
    #[error("invalid OAuth URL or endpoint: {0}")]
    InvalidUrl(String),
    #[error("HTTP transport error during token exchange: {0}")]
    Http(String),
    #[error("failed to parse OAuth token response: {0}")]
    Json(#[from] serde_json::Error),
    #[error("keystore error: {0}")]
    KeyStore(#[from] KeyStoreError),
    #[error("token cache crypto error: {0}")]
    Crypto(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Minimum remaining lifetime (`120s`) required to reuse a persisted OAuth2 access token
/// across Volume restarts without forcing a refresh.
pub const GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS: u64 = 120;

/// Maximum plausible remaining TTL (`24h`) for a persisted OAuth2 access token so a large
/// backward wall-clock jump forces a fresh token refresh rather than reusing a stale token.
const MAX_CACHED_ACCESS_TOKEN_TTL_SECS: u64 = 24 * 3600;

const GDRIVE_TOKEN_CACHE_KDF_CTX: &str = "bottomless v1 gdrive-access-token-cache";
const GDRIVE_TOKEN_CACHE_AAD_PREFIX: &[u8] = b"bottomless-gdrive-access-token-v1\0";

/// Short-lived Google Drive OAuth2 access token paired with its UNIX expiry timestamp (seconds).
///
/// Zeroized on drop and ALWAYS AEAD-encrypted before persistence (never written in plaintext).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CachedGdriveAccessToken {
    pub access_token: String,
    pub expires_at_unix_secs: u64,
}

impl fmt::Debug for CachedGdriveAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedGdriveAccessToken")
            .field("access_token", &"<redacted>")
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .finish()
    }
}

impl CachedGdriveAccessToken {
    /// Return the usable in-memory TTL remaining after subtracting the mandatory `120s` safety
    /// margin, or `None` if empty, expired, within `< 120s` of expiry, or beyond sanity bounds.
    pub fn remaining_ttl_at(&self, now_unix_secs: u64) -> Option<Duration> {
        if self.access_token.is_empty() {
            return None;
        }
        let remaining = self.expires_at_unix_secs.checked_sub(now_unix_secs)?;
        if !(GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS..=MAX_CACHED_ACCESS_TOKEN_TTL_SECS)
            .contains(&remaining)
        {
            return None;
        }
        Some(Duration::from_secs(
            remaining
                .saturating_sub(GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS)
                .max(1),
        ))
    }
}

fn derive_access_token_cache_key(creds: &GdriveCredentials) -> Zeroizing<[u8; 32]> {
    let cap = creds.client_id.len() + creds.client_secret.len() + creds.refresh_token.len() + 24;
    let mut ikm = Zeroizing::new(Vec::with_capacity(cap));
    for field in [&creds.client_id, &creds.client_secret, &creds.refresh_token] {
        ikm.extend_from_slice(&(field.len() as u64).to_le_bytes());
        ikm.extend_from_slice(field.as_bytes());
    }
    Zeroizing::new(blake3::derive_key(GDRIVE_TOKEN_CACHE_KDF_CTX, &ikm))
}

fn build_access_token_aad(scope: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(GDRIVE_TOKEN_CACHE_AAD_PREFIX.len() + scope.len());
    aad.extend_from_slice(GDRIVE_TOKEN_CACHE_AAD_PREFIX);
    aad.extend_from_slice(scope.as_bytes());
    aad
}

/// Encrypt a short-lived Google Drive OAuth2 access token with XChaCha20-Poly1305 using a key
/// derived from the `KeyStore`-backed [`GdriveCredentials`] and bound to `scope` via AAD.
pub fn encrypt_cached_access_token(
    creds: &GdriveCredentials,
    scope: &str,
    token: &CachedGdriveAccessToken,
) -> Result<Vec<u8>, GdriveAuthError> {
    let key = derive_access_token_cache_key(creds);
    let aad = build_access_token_aad(scope);
    let plaintext = Zeroizing::new(serde_json::to_vec(token)?);
    encrypt_aead(&key, &aad, &plaintext).map_err(|e| GdriveAuthError::Crypto(e.to_string()))
}

/// Decrypt and authenticate a persisted Google Drive OAuth2 access token ciphertext.
///
/// Fails closed on any bit flip, scope mismatch, or credential (`refresh_token`) rotation.
pub fn decrypt_cached_access_token(
    creds: &GdriveCredentials,
    scope: &str,
    ciphertext: &[u8],
) -> Result<CachedGdriveAccessToken, GdriveAuthError> {
    let key = derive_access_token_cache_key(creds);
    let aad = build_access_token_aad(scope);
    let plaintext = Zeroizing::new(
        decrypt_aead(&key, &aad, ciphertext).map_err(|e| GdriveAuthError::Crypto(e.to_string()))?,
    );
    Ok(serde_json::from_slice::<CachedGdriveAccessToken>(
        &plaintext,
    )?)
}

/// Returns `true` if an error message from Google OAuth2 / OpenDAL indicates `invalid_grant`.
pub fn is_invalid_grant_error(message: &str) -> bool {
    message.to_ascii_lowercase().contains("invalid_grant")
}

/// Canonical `KeyStore` secret account key for a Volume or named Google Drive profile.
pub fn gdrive_keystore_account(profile_or_volume: &str) -> String {
    format!("gdrive:{profile_or_volume}")
}

/// OAuth2 credentials persisted in [`KeyStore`] for OpenDAL's `services-gdrive` backend.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GdriveCredentials {
    pub client_id: String,
    pub client_secret: String,
    pub refresh_token: String,
}

impl fmt::Debug for GdriveCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GdriveCredentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

/// Persist Google Drive OAuth credentials in [`KeyStore`].
pub fn store_gdrive_credentials(
    keystore: &dyn KeyStore,
    account: &str,
    creds: &GdriveCredentials,
) -> Result<(), GdriveAuthError> {
    let mut encoded = serde_json::to_string(creds)?;
    let res = keystore.store_secret(account, &encoded);
    encoded.zeroize();
    res?;
    Ok(())
}

/// Load Google Drive OAuth credentials from [`KeyStore`].
pub fn load_gdrive_credentials(
    keystore: &dyn KeyStore,
    account: &str,
) -> Result<GdriveCredentials, GdriveAuthError> {
    let mut raw = keystore.load_secret(account)?;
    let parsed = serde_json::from_str::<GdriveCredentials>(&raw);
    raw.zeroize();
    Ok(parsed?)
}

/// Delete Google Drive OAuth credentials from [`KeyStore`] (idempotent if absent).
pub fn delete_gdrive_credentials(
    keystore: &dyn KeyStore,
    account: &str,
) -> Result<(), GdriveAuthError> {
    keystore.delete_secret(account)?;
    Ok(())
}

/// PKCE `S256` code verifier and derived challenge (RFC 7636).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PkceChallenge {
    verifier: String,
    challenge: String,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("verifier", &"<redacted>")
            .field("challenge", &self.challenge)
            .finish()
    }
}

impl PkceChallenge {
    /// Generate a fresh cryptographically random 32-byte PKCE verifier and its `S256` challenge.
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        fill_os_random(&mut raw);
        let verifier = URL_SAFE_NO_PAD.encode(raw);
        raw.zeroize();
        Self::from_verifier(verifier)
    }

    /// Derive the `S256` challenge for an explicit `verifier` (useful for deterministic tests).
    pub fn from_verifier(verifier: impl Into<String>) -> Self {
        let verifier = verifier.into();
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            verifier,
            challenge,
        }
    }

    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    pub fn method(&self) -> &'static str {
        "S256"
    }
}

/// Generate a random URL-safe OAuth2 CSRF `state` token.
pub fn generate_oauth_state() -> String {
    let mut raw = [0u8; 24];
    fill_os_random(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Build the Google OAuth2 authorization URL with PKCE `S256`, `drive.file` scope,
/// `access_type=offline`, and `prompt=consent`.
pub fn build_authorization_url(
    auth_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    pkce: &PkceChallenge,
    state: &str,
) -> Result<String, GdriveAuthError> {
    let mut url =
        Url::parse(auth_endpoint).map_err(|e| GdriveAuthError::InvalidUrl(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", GDRIVE_SCOPE)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent")
        .append_pair("code_challenge", pkce.challenge())
        .append_pair("code_challenge_method", pkce.method())
        .append_pair("state", state);
    Ok(url.into())
}

/// Local loopback HTTP redirect listener (`http://127.0.0.1:<ephemeral-port>/callback`).
pub struct LoopbackRedirectListener {
    listener: TcpListener,
    redirect_uri: String,
}

impl LoopbackRedirectListener {
    /// Bind an ephemeral loopback port on `127.0.0.1:0`.
    pub async fn bind() -> Result<Self, GdriveAuthError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        Ok(Self {
            listener,
            redirect_uri: format!("http://127.0.0.1:{port}/callback"),
        })
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Wait for the browser OAuth2 redirect using [`DEFAULT_OAUTH_CALLBACK_TIMEOUT`], verify
    /// `expected_state`, and return the authorization `code`.
    pub async fn wait_for_code(self, expected_state: &str) -> Result<String, GdriveAuthError> {
        self.wait_for_code_with_timeout(expected_state, DEFAULT_OAUTH_CALLBACK_TIMEOUT)
            .await
    }

    /// Wait for the browser OAuth2 `/callback` redirect up to `timeout`, ignoring empty
    /// speculative preconnects and replying `404 Not Found` to `/favicon.ico` or other paths.
    pub async fn wait_for_code_with_timeout(
        self,
        expected_state: &str,
        timeout: Duration,
    ) -> Result<String, GdriveAuthError> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(GdriveAuthError::CallbackTimeout);
            }
            let accept_res = tokio::time::timeout(remaining, self.listener.accept())
                .await
                .map_err(|_| GdriveAuthError::CallbackTimeout)?;
            let (mut stream, _) = accept_res?;

            let mut buf = Zeroizing::new(vec![0u8; 8192]);
            let read_remaining = deadline.saturating_duration_since(Instant::now());
            let Ok(read_res) = tokio::time::timeout(read_remaining, stream.read(&mut buf)).await
            else {
                return Err(GdriveAuthError::CallbackTimeout);
            };
            let n = read_res?;
            if n == 0 {
                // Speculative browser preconnect closed without sending a request.
                continue;
            }

            let req_text = String::from_utf8_lossy(&buf[..n]);
            let request_line = req_text.lines().next().unwrap_or("");
            let target = request_line.split_whitespace().nth(1).unwrap_or("/");

            let full_url = format!("http://127.0.0.1{target}");
            let parsed =
                Url::parse(&full_url).map_err(|e| GdriveAuthError::InvalidUrl(e.to_string()))?;

            if parsed.path() != "/callback" {
                let body = "Not Found";
                let response = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
                continue;
            }

            let result =
                evaluate_callback_query(&parsed, expected_state).map(|code| (*code).clone());

            let (status, body) = match &result {
                Ok(_) => (
                    "200 OK",
                    "<html><body><h2>Bottomless Google Drive authorization complete.</h2><p>You may close this tab and return to your terminal.</p></body></html>",
                ),
                Err(_) => (
                    "400 Bad Request",
                    "<html><body><h2>Bottomless Google Drive authorization failed.</h2><p>Check your terminal for details.</p></body></html>",
                ),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;

            return result;
        }
    }
}

fn evaluate_callback_query(
    parsed: &Url,
    expected_state: &str,
) -> Result<Zeroizing<String>, GdriveAuthError> {
    let mut code: Option<Zeroizing<String>> = None;
    let mut state: Option<String> = None;
    let mut oauth_error: Option<String> = None;
    let mut oauth_error_desc: Option<String> = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(Zeroizing::new(v.into_owned())),
            "state" => state = Some(v.into_owned()),
            "error" => oauth_error = Some(v.into_owned()),
            "error_description" => oauth_error_desc = Some(v.into_owned()),
            _ => {}
        }
    }

    if let Some(err) = oauth_error {
        let desc = oauth_error_desc.unwrap_or_default();
        if err.eq_ignore_ascii_case("invalid_grant") {
            return Err(GdriveAuthError::InvalidGrant(desc));
        }
        return Err(GdriveAuthError::OAuthError {
            error: err,
            description: desc,
        });
    }
    if state.as_deref() != Some(expected_state) {
        return Err(GdriveAuthError::StateMismatch);
    }
    match code {
        Some(c) if !c.is_empty() => Ok(c),
        _ => Err(GdriveAuthError::MissingAuthorizationCode),
    }
}

/// Parse a pasted OAuth2 redirect callback into its verified authorization `code`.
///
/// Accepts:
/// - Full redirect URL (`http://127.0.0.1:<port>/callback?code=...&state=...`)
/// - Path + query (`/callback?code=...&state=...`)
/// - Bare query string (`?code=...&state=...` or `code=...&state=...`)
///
/// Enforces `state == expected_state`, maps `invalid_grant` / `OAuthError`, and wraps the
/// returned authorization code in [`Zeroizing`].
pub fn parse_oauth_callback_input(
    raw_input: &str,
    expected_state: &str,
) -> Result<Zeroizing<String>, GdriveAuthError> {
    let mut trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(GdriveAuthError::InvalidCallbackInput(
            "empty input".to_string(),
        ));
    }

    // Strip optional matching quotes or angle brackets copied from terminals/browsers.
    for (open, close) in [('"', '"'), ('\'', '\''), ('<', '>')] {
        if let Some(inner) = trimmed
            .strip_prefix(open)
            .and_then(|s| s.strip_suffix(close))
        {
            trimmed = inner.trim();
            break;
        }
    }
    if trimmed.is_empty() {
        return Err(GdriveAuthError::InvalidCallbackInput(
            "empty input".to_string(),
        ));
    }

    let parsed = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let url = Url::parse(trimmed)
            .map_err(|e| GdriveAuthError::InvalidCallbackInput(format!("malformed URL: {e}")))?;
        if url.path() != "/callback" && url.path() != "/callback/" {
            return Err(GdriveAuthError::InvalidCallbackInput(format!(
                "expected redirected `/callback` URL, got path '{}'",
                url.path()
            )));
        }
        url
    } else if trimmed.starts_with('/') {
        let candidate = Zeroizing::new(format!("http://127.0.0.1{trimmed}"));
        let url = Url::parse(&candidate)
            .map_err(|e| GdriveAuthError::InvalidCallbackInput(format!("malformed path: {e}")))?;
        if url.path() != "/callback" && url.path() != "/callback/" {
            return Err(GdriveAuthError::InvalidCallbackInput(format!(
                "expected `/callback?...`, got path '{}'",
                url.path()
            )));
        }
        url
    } else if trimmed.starts_with("callback?") || trimmed.starts_with("callback/?") {
        let candidate = Zeroizing::new(format!("http://127.0.0.1/{trimmed}"));
        Url::parse(&candidate).map_err(|e| {
            GdriveAuthError::InvalidCallbackInput(format!("malformed callback: {e}"))
        })?
    } else if trimmed.contains('=') {
        let query = trimmed.trim_start_matches('?');
        let candidate = Zeroizing::new(format!("http://127.0.0.1/callback?{query}"));
        Url::parse(&candidate)
            .map_err(|e| GdriveAuthError::InvalidCallbackInput(format!("malformed query: {e}")))?
    } else {
        return Err(GdriveAuthError::InvalidCallbackInput(
            "expected a redirected callback URL, `/callback?...`, or query string (`code=...&state=...`)"
                .to_string(),
        ));
    };

    let has_oauth_param = parsed
        .query_pairs()
        .any(|(k, _)| matches!(k.as_ref(), "code" | "state" | "error"));
    if !has_oauth_param {
        return Err(GdriveAuthError::InvalidCallbackInput(
            "input does not contain `code`, `state`, or `error` query parameters".to_string(),
        ));
    }

    evaluate_callback_query(&parsed, expected_state)
}

/// Race a local [`LoopbackRedirectListener`] against pasted callback URLs read from a detached
/// OS thread reading `stdin`.
///
/// On Unix, the OS thread polls `STDIN_FILENO` with a 50ms timeout and checks a cancellation flag
/// before reading so that once the loopback callback wins (or times out), the thread exits cleanly
/// without leaking or stealing subsequent prompts (e.g., in `bottomless setup`) and without ever
/// hanging Tokio runtime shutdown. Immediate stdin EOF stays pending so automated loopback flows
/// continue uninterrupted; malformed paste lines invoke `on_invalid_input` and re-prompt without
/// aborting the listener.
pub async fn wait_for_oauth_code_loopback_or_stdin<F>(
    listener: LoopbackRedirectListener,
    expected_state: &str,
    timeout: Duration,
    on_invalid_input: F,
) -> Result<Zeroizing<String>, GdriveAuthError>
where
    F: Fn(&str) + Send + 'static,
{
    #[cfg(unix)]
    {
        wait_for_oauth_code_loopback_or_unix_stdin(
            listener,
            expected_state,
            timeout,
            on_invalid_input,
        )
        .await
    }
    #[cfg(not(unix))]
    {
        let reader = std::io::BufReader::new(std::io::stdin());
        wait_for_oauth_code_loopback_or_reader(
            listener,
            expected_state,
            timeout,
            reader,
            on_invalid_input,
        )
        .await
    }
}

#[cfg(unix)]
async fn wait_for_oauth_code_loopback_or_unix_stdin<F>(
    listener: LoopbackRedirectListener,
    expected_state: &str,
    timeout: Duration,
    on_invalid_input: F,
) -> Result<Zeroizing<String>, GdriveAuthError>
where
    F: Fn(&str) + Send + 'static,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Zeroizing<String>, GdriveAuthError>>(1);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = Arc::clone(&stop);
    let expected_for_thread = expected_state.to_owned();

    let handle = std::thread::Builder::new()
        .name("bottomless-oauth-stdin".to_string())
        .spawn(move || {
            let mut pending = Zeroizing::new(Vec::<u8>::new());
            let mut chunk = Zeroizing::new([0u8; 512]);
            while !stop_for_thread.load(Ordering::Acquire) && !tx.is_closed() {
                let mut pfd = libc::pollfd {
                    fd: libc::STDIN_FILENO,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` points to a single valid `pollfd` struct.
                let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    continue;
                }
                if stop_for_thread.load(Ordering::Acquire) || tx.is_closed() {
                    break;
                }
                if pfd.revents & libc::POLLNVAL != 0 {
                    break;
                }
                if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
                    continue;
                }
                // SAFETY: Reading up to `chunk.len()` bytes from `STDIN_FILENO` into `chunk`.
                let n = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        chunk.as_mut_ptr().cast::<libc::c_void>(),
                        chunk.len(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    if !pending.is_empty() && !stop_for_thread.load(Ordering::Acquire) {
                        let mut line = String::from_utf8_lossy(&pending).into_owned();
                        pending.zeroize();
                        pending.clear();
                        if !line.trim().is_empty() {
                            let parsed = parse_oauth_callback_input(&line, &expected_for_thread);
                            line.zeroize();
                            match parsed {
                                Ok(code) => {
                                    let _ = tx.blocking_send(Ok(code));
                                }
                                Err(GdriveAuthError::InvalidCallbackInput(msg)) => {
                                    if !stop_for_thread.load(Ordering::Acquire) && !tx.is_closed() {
                                        on_invalid_input(&msg);
                                    }
                                }
                                Err(err) => {
                                    let _ = tx.blocking_send(Err(err));
                                }
                            }
                        } else {
                            line.zeroize();
                        }
                    }
                    break;
                }

                pending.extend_from_slice(&chunk[..n as usize]);
                chunk.zeroize();

                while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
                    let mut raw_line: Vec<u8> = pending.drain(..=nl_pos).collect();
                    let mut line = String::from_utf8_lossy(&raw_line).into_owned();
                    raw_line.zeroize();
                    if stop_for_thread.load(Ordering::Acquire) || tx.is_closed() {
                        line.zeroize();
                        return;
                    }
                    if line.trim().is_empty() {
                        line.zeroize();
                        continue;
                    }
                    let parsed = parse_oauth_callback_input(&line, &expected_for_thread);
                    line.zeroize();
                    match parsed {
                        Ok(code) => {
                            let _ = tx.blocking_send(Ok(code));
                            return;
                        }
                        Err(GdriveAuthError::InvalidCallbackInput(msg)) => {
                            if !stop_for_thread.load(Ordering::Acquire) && !tx.is_closed() {
                                on_invalid_input(&msg);
                            }
                        }
                        Err(err) => {
                            let _ = tx.blocking_send(Err(err));
                            return;
                        }
                    }
                }
            }
            pending.zeroize();
        })
        .ok();

    let loopback_fut = listener.wait_for_code_with_timeout(expected_state, timeout);
    tokio::pin!(loopback_fut);
    let mut stdin_closed = false;

    let result = loop {
        tokio::select! {
            res = &mut loopback_fut => break res.map(Zeroizing::new),
            maybe_stdin = rx.recv(), if !stdin_closed => {
                match maybe_stdin {
                    Some(res) => break res,
                    None => stdin_closed = true,
                }
            }
        }
    };

    stop.store(true, Ordering::Release);
    drop(rx);
    if let Some(h) = handle {
        // The OS thread wakes from `poll(..., 50ms)` promptly so joining guarantees it has
        // stopped touching `STDIN_FILENO` before subsequent interactive prompts (e.g. `setup`).
        let _ = tokio::task::spawn_blocking(move || {
            let _ = h.join();
        })
        .await;
    }
    result
}

/// Testable implementation of [`wait_for_oauth_code_loopback_or_stdin`] accepting any `BufRead`.
pub async fn wait_for_oauth_code_loopback_or_reader<R, F>(
    listener: LoopbackRedirectListener,
    expected_state: &str,
    timeout: Duration,
    mut reader: R,
    on_invalid_input: F,
) -> Result<Zeroizing<String>, GdriveAuthError>
where
    R: BufRead + Send + 'static,
    F: Fn(&str) + Send + 'static,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Zeroizing<String>, GdriveAuthError>>(1);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = Arc::clone(&stop);
    let expected_for_thread = expected_state.to_owned();

    let _ = std::thread::Builder::new()
        .name("bottomless-oauth-stdin".to_string())
        .spawn(move || {
            let mut line = String::new();
            while !stop_for_thread.load(Ordering::Acquire) && !tx.is_closed() {
                line.zeroize();
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        line.zeroize();
                        break;
                    }
                    Ok(_) => {
                        if stop_for_thread.load(Ordering::Acquire) || tx.is_closed() {
                            line.zeroize();
                            break;
                        }
                        if line.trim().is_empty() {
                            line.zeroize();
                            continue;
                        }
                        let parsed = parse_oauth_callback_input(&line, &expected_for_thread);
                        line.zeroize();
                        match parsed {
                            Ok(code) => {
                                let _ = tx.blocking_send(Ok(code));
                                break;
                            }
                            Err(GdriveAuthError::InvalidCallbackInput(msg)) => {
                                if !stop_for_thread.load(Ordering::Acquire) && !tx.is_closed() {
                                    on_invalid_input(&msg);
                                }
                            }
                            Err(err) => {
                                let _ = tx.blocking_send(Err(err));
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        line.zeroize();
                        break;
                    }
                }
            }
        });

    let loopback_fut = listener.wait_for_code_with_timeout(expected_state, timeout);
    tokio::pin!(loopback_fut);
    let mut stdin_closed = false;

    let result = loop {
        tokio::select! {
            res = &mut loopback_fut => break res.map(Zeroizing::new),
            maybe_stdin = rx.recv(), if !stdin_closed => {
                match maybe_stdin {
                    Some(res) => break res,
                    None => stdin_closed = true,
                }
            }
        }
    };

    stop.store(true, Ordering::Release);
    result
}

/// Token response returned by [`exchange_authorization_code`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TokenExchangeResult {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_secs: u64,
}

impl fmt::Debug for TokenExchangeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeResult")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct OAuthTokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
}

impl fmt::Debug for OAuthTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenResponse")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_in", &self.expires_in)
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

/// Exchange an OAuth2 authorization `code` and PKCE `verifier` for a `refresh_token`.
///
/// Accepts an injectable `token_endpoint` and [`HttpTransporter`] for deterministic tests.
pub async fn exchange_authorization_code(
    transport: &HttpTransporter,
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<TokenExchangeResult, GdriveAuthError> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .append_pair("code", code)
        .append_pair("code_verifier", code_verifier)
        .append_pair("grant_type", "authorization_code")
        .append_pair("redirect_uri", redirect_uri);
    let body_str = form.finish();

    let req = Request::builder()
        .method(Method::POST)
        .uri(token_endpoint)
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .body(Buffer::from(body_str.into_bytes()))
        .map_err(|e| GdriveAuthError::InvalidUrl(e.to_string()))?;

    let resp = transport
        .send(req)
        .await
        .map_err(|e| GdriveAuthError::Http(e.to_string()))?;
    let status = resp.status();
    let bytes = resp.into_body().to_bytes();
    let mut parsed: OAuthTokenResponse = serde_json::from_slice(&bytes)?;

    if let Some(err) = parsed.error.take() {
        let desc = parsed
            .error_description
            .take()
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        if err.eq_ignore_ascii_case("invalid_grant") {
            return Err(GdriveAuthError::InvalidGrant(desc));
        }
        return Err(GdriveAuthError::OAuthError {
            error: err,
            description: desc,
        });
    }

    if !status.is_success() {
        return Err(GdriveAuthError::Http(format!(
            "token endpoint returned HTTP {}",
            status.as_u16()
        )));
    }

    let refresh_token = parsed
        .refresh_token
        .take()
        .filter(|t| !t.is_empty())
        .ok_or(GdriveAuthError::MissingRefreshToken)?;
    let access_token = parsed.access_token.take().unwrap_or_default();
    let expires_in_secs = parsed.expires_in.unwrap_or(3600);

    Ok(TokenExchangeResult {
        access_token,
        refresh_token,
        expires_in_secs,
    })
}

/// Exchange an OAuth2 authorization code using Bottomless's hardened TLS 1.3 (`aws-lc-rs`) HTTP
/// transport with an explicit [`TlsPolicy`].
pub async fn exchange_authorization_code_with_tls_policy(
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    tls_policy: TlsPolicy,
) -> Result<TokenExchangeResult, GdriveAuthError> {
    crate::remote::ensure_opendal_defaults();
    let transport =
        build_http_transporter(tls_policy).map_err(|e| GdriveAuthError::Http(e.to_string()))?;
    exchange_authorization_code(
        &transport,
        token_endpoint,
        client_id,
        client_secret,
        code,
        redirect_uri,
        code_verifier,
    )
    .await
}

/// Exchange an OAuth2 authorization code using Bottomless's hardened TLS 1.3 (`aws-lc-rs`) HTTP
/// transport (honoring `BOTTOMLESS_TLS_POLICY`, defaulting to [`TlsPolicy::PreferPq`]).
pub async fn exchange_authorization_code_default(
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<TokenExchangeResult, GdriveAuthError> {
    let tls_policy =
        TlsPolicy::resolve(None, None, None).map_err(|e| GdriveAuthError::Http(e.to_string()))?;
    exchange_authorization_code_with_tls_policy(
        token_endpoint,
        client_id,
        client_secret,
        code,
        redirect_uri,
        code_verifier,
        tls_policy,
    )
    .await
}

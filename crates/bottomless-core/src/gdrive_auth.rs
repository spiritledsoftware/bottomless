//! Google Drive OAuth2 PKCE (`S256`) login flow and `KeyStore`-backed credential storage.
//!
//! All OAuth secrets (`client_id`, `client_secret`, `refresh_token`) are persisted exclusively
//! through [`KeyStore`] and are never written to `config.toml`.

use std::fmt;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderValue, Method, Request};
use opendal::{Buffer, HttpTransporter};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keystore::{KeyStore, KeyStoreError};

/// Least-privilege Google Drive OAuth2 scope used by Bottomless.
pub const GDRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

/// Google OAuth2 authorization endpoint.
pub const GDRIVE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// Google OAuth2 token endpoint.
pub const GDRIVE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";

/// User-facing guidance on `drive.file` `client_id` affinity for future `bottomless restore`.
pub const DRIVE_FILE_AFFINITY_GUIDANCE: &str = "\
Important (drive.file client_id affinity):
  Google Drive's `drive.file` scope only grants access to files created by the
  same OAuth `client_id`. Keep a record of the `client_id` (and `client_secret`)
  used here so a future `bottomless restore` on a new machine can authenticate
  with the same OAuth client and read this Volume's remote objects.";

/// Default timeout waiting for the browser OAuth2 loopback callback (`5 minutes`).
pub const DEFAULT_OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

/// Errors returned by Google Drive OAuth2 authentication and credential storage.
#[derive(Debug, Error)]
pub enum GdriveAuthError {
    #[error(
        "Google Drive authorization was revoked or expired (invalid_grant: {0}); run `bottomless auth gdrive` to re-authenticate"
    )]
    InvalidGrant(String),
    #[error("OAuth2 authorization denied or failed ({error}): {description}")]
    OAuthError { error: String, description: String },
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
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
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
        OsRng.fill_bytes(&mut raw);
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
    OsRng.fill_bytes(&mut raw);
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

            let mut code = None;
            let mut state = None;
            let mut oauth_error = None;
            let mut oauth_error_desc = None;

            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "code" => code = Some(v.into_owned()),
                    "state" => state = Some(v.into_owned()),
                    "error" => oauth_error = Some(v.into_owned()),
                    "error_description" => oauth_error_desc = Some(v.into_owned()),
                    _ => {}
                }
            }

            let result = if let Some(err) = oauth_error {
                let desc = oauth_error_desc.unwrap_or_default();
                if err.eq_ignore_ascii_case("invalid_grant") {
                    Err(GdriveAuthError::InvalidGrant(desc))
                } else {
                    Err(GdriveAuthError::OAuthError {
                        error: err,
                        description: desc,
                    })
                }
            } else if state.as_deref() != Some(expected_state) {
                Err(GdriveAuthError::StateMismatch)
            } else if let Some(c) = code.filter(|c| !c.is_empty()) {
                Ok(c)
            } else {
                Err(GdriveAuthError::MissingAuthorizationCode)
            };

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

/// Exchange an OAuth2 authorization code using OpenDAL's default `reqwest` (`rustls`) HTTP transport.
pub async fn exchange_authorization_code_default(
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<TokenExchangeResult, GdriveAuthError> {
    crate::remote::ensure_opendal_defaults();
    let transport = HttpTransporter::default();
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

use std::io::{self, BufRead, Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bottomless_core::gdrive_auth::{
    CachedGdriveAccessToken, GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS, GdriveAuthError,
    GdriveCredentials, LoopbackRedirectListener, decrypt_cached_access_token,
    encrypt_cached_access_token, parse_oauth_callback_input,
    resolve_gdrive_oauth_client_with_default, wait_for_oauth_code_loopback_or_reader,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn resolve_oauth_client_byo_vs_default_and_partial_rejection() {
    let compiled = Some(("official-id.apps.googleusercontent.com", "official-secret"));

    // Neither flag -> built-in default
    let def = resolve_gdrive_oauth_client_with_default(None, None, compiled).unwrap();
    assert!(def.is_default_client);
    assert_eq!(def.client_id, "official-id.apps.googleusercontent.com");
    assert_eq!(def.client_secret, "official-secret");

    // Both BYO flags -> explicit override
    let byo = resolve_gdrive_oauth_client_with_default(
        Some("byo-id".into()),
        Some("byo-secret".into()),
        compiled,
    )
    .unwrap();
    assert!(!byo.is_default_client);
    assert_eq!(byo.client_id, "byo-id");
    assert_eq!(byo.client_secret, "byo-secret");

    // Half-BYO must fail rather than mixing BYO ID with built-in secret
    assert!(matches!(
        resolve_gdrive_oauth_client_with_default(Some("byo-id".into()), None, compiled),
        Err(GdriveAuthError::IncompleteClientCredentials)
    ));
    assert!(matches!(
        resolve_gdrive_oauth_client_with_default(None, Some("byo-secret".into()), compiled),
        Err(GdriveAuthError::IncompleteClientCredentials)
    ));

    // Bare source build (no compiled default) without BYO flags -> MissingClientCredentials
    assert!(matches!(
        resolve_gdrive_oauth_client_with_default(None, None, None),
        Err(GdriveAuthError::MissingClientCredentials)
    ));
}

#[test]
fn parse_oauth_callback_input_handles_all_forms_and_security_checks() {
    let state = "csrf-state-xyz";

    let full = parse_oauth_callback_input(
        "http://127.0.0.1:51234/callback?state=csrf-state-xyz&code=4/abc%2F123&scope=drive.file",
        state,
    )
    .unwrap();
    assert_eq!(full.as_str(), "4/abc/123");

    let path_only =
        parse_oauth_callback_input("/callback?code=code-path&state=csrf-state-xyz", state).unwrap();
    assert_eq!(path_only.as_str(), "code-path");

    let bare_query =
        parse_oauth_callback_input("?state=csrf-state-xyz&code=code-query", state).unwrap();
    assert_eq!(bare_query.as_str(), "code-query");

    let quoted = parse_oauth_callback_input(
        "\"http://127.0.0.1:9999/callback?code=code-q&state=csrf-state-xyz\"",
        state,
    )
    .unwrap();
    assert_eq!(quoted.as_str(), "code-q");

    // Pasting the authorization URL back instead of the redirected callback must be rejected as invalid input.
    assert!(matches!(
        parse_oauth_callback_input(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=x&state=csrf-state-xyz",
            state
        ),
        Err(GdriveAuthError::InvalidCallbackInput(_))
    ));

    // Strict CSRF state verification.
    assert!(matches!(
        parse_oauth_callback_input(
            "http://127.0.0.1:51234/callback?state=wrong-state&code=4/abc",
            state
        ),
        Err(GdriveAuthError::StateMismatch)
    ));

    // OAuth error mappings.
    assert!(matches!(
        parse_oauth_callback_input(
            "http://127.0.0.1:51234/callback?error=invalid_grant&error_description=expired",
            state
        ),
        Err(GdriveAuthError::InvalidGrant(_))
    ));
    assert!(matches!(
        parse_oauth_callback_input(
            "http://127.0.0.1:51234/callback?error=access_denied&error_description=user_cancelled",
            state
        ),
        Err(GdriveAuthError::OAuthError { ref error, .. }) if error == "access_denied"
    ));
}

struct BlockingReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl BlockingReader {
    fn channel() -> (std::sync::mpsc::Sender<Vec<u8>>, Self) {
        let (tx, rx) = std::sync::mpsc::channel();
        (
            tx,
            Self {
                rx,
                buf: Vec::new(),
                pos: 0,
            },
        )
    }
}

impl Read for BlockingReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let slice = self.fill_buf()?;
        let n = slice.len().min(out.len());
        out[..n].copy_from_slice(&slice[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for BlockingReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.buf.len() {
            match self.rx.recv() {
                Ok(chunk) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(_) => {
                    self.buf.clear();
                    self.pos = 0;
                }
            }
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.buf.len());
    }
}

async fn send_loopback_callback(redirect_uri: &str, query: &str) {
    let url = url::Url::parse(redirect_uri).unwrap();
    let addr = format!(
        "{}:{}",
        url.host_str().unwrap(),
        url.port_or_known_default().unwrap()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req =
        format!("GET /callback?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp).await;
}

#[tokio::test]
async fn loopback_or_stdin_race_invariants() {
    // 1. Loopback wins while stdin stays open and blocked.
    {
        let listener = LoopbackRedirectListener::bind().await.unwrap();
        let redirect_uri = listener.redirect_uri().to_string();
        let (_tx_keep_open, reader) = BlockingReader::channel();

        let client_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            send_loopback_callback(&redirect_uri, "state=st-open&code=code-loopback").await;
        });

        let code = wait_for_oauth_code_loopback_or_reader(
            listener,
            "st-open",
            Duration::from_secs(5),
            reader,
            |_| {},
        )
        .await
        .unwrap();
        client_task.await.unwrap();
        assert_eq!(code.as_str(), "code-loopback");
    }

    // 2. Loopback wins after immediate stdin EOF (EOF must stay pending, not abort loopback).
    {
        let listener = LoopbackRedirectListener::bind().await.unwrap();
        let redirect_uri = listener.redirect_uri().to_string();
        let eof_reader = Cursor::new(Vec::<u8>::new());

        let client_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            send_loopback_callback(&redirect_uri, "state=st-eof&code=code-after-eof").await;
        });

        let code = wait_for_oauth_code_loopback_or_reader(
            listener,
            "st-eof",
            Duration::from_secs(5),
            eof_reader,
            |_| {},
        )
        .await
        .unwrap();
        client_task.await.unwrap();
        assert_eq!(code.as_str(), "code-after-eof");
    }

    // 3. Stdin paste wins; malformed line re-prompts without aborting, then valid paste succeeds.
    {
        let listener = LoopbackRedirectListener::bind().await.unwrap();
        let (tx, reader) = BlockingReader::channel();
        let invalid_count = Arc::new(AtomicUsize::new(0));
        let invalid_clone = Arc::clone(&invalid_count);

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            tx.send(b"not a valid callback url\n".to_vec()).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            tx.send(b"http://127.0.0.1:1234/callback?state=st-paste&code=code-pasted\n".to_vec())
                .unwrap();
        });

        let code = wait_for_oauth_code_loopback_or_reader(
            listener,
            "st-paste",
            Duration::from_secs(5),
            reader,
            move |_| {
                invalid_clone.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .unwrap();
        assert_eq!(code.as_str(), "code-pasted");
        assert_eq!(invalid_count.load(Ordering::SeqCst), 1);
    }

    // 4. State mismatch on stdin paste fails immediately with StateMismatch.
    {
        let listener = LoopbackRedirectListener::bind().await.unwrap();
        let reader =
            Cursor::new(b"http://127.0.0.1:1234/callback?state=bad-state&code=code-x\n".to_vec());
        let err = wait_for_oauth_code_loopback_or_reader(
            listener,
            "expected-state",
            Duration::from_secs(5),
            reader,
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GdriveAuthError::StateMismatch));
    }

    // 5. Shared timeout fires when neither loopback nor stdin produces a code.
    {
        let listener = LoopbackRedirectListener::bind().await.unwrap();
        let (_tx_keep_open, reader) = BlockingReader::channel();
        let err = wait_for_oauth_code_loopback_or_reader(
            listener,
            "st-timeout",
            Duration::from_millis(80),
            reader,
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GdriveAuthError::CallbackTimeout));
    }
}

#[test]
fn cached_access_token_aead_and_safety_margin_invariants() {
    let creds = GdriveCredentials {
        client_id: "cid-1".into(),
        client_secret: "csec-1".into(),
        refresh_token: "rtok-1".into(),
    };
    let now = 1_800_000_000u64;
    let tok = CachedGdriveAccessToken {
        access_token: "ya29.super-secret-token".into(),
        expires_at_unix_secs: now + 3600,
    };

    let ct = encrypt_cached_access_token(&creds, "/vol-a/", &tok).unwrap();
    assert!(
        !ct.windows(tok.access_token.len())
            .any(|w| w == tok.access_token.as_bytes()),
        "ciphertext must not contain plaintext access token"
    );

    let dec = decrypt_cached_access_token(&creds, "/vol-a/", &ct).unwrap();
    assert_eq!(dec, tok);
    assert_eq!(
        dec.remaining_ttl_at(now),
        Some(Duration::from_secs(
            3600 - GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS
        ))
    );

    // Tampered ciphertext, wrong scope AAD, and rotated refresh_token must all fail closed.
    let mut tampered = ct.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(decrypt_cached_access_token(&creds, "/vol-a/", &tampered).is_err());
    assert!(decrypt_cached_access_token(&creds, "/vol-b/", &ct).is_err());

    let rotated = GdriveCredentials {
        client_id: creds.client_id.clone(),
        client_secret: creds.client_secret.clone(),
        refresh_token: "rtok-2".into(),
    };
    assert!(decrypt_cached_access_token(&rotated, "/vol-a/", &ct).is_err());

    // Exact 120s safety margin boundary and backward-clock-skew sanity bound.
    let below_margin = CachedGdriveAccessToken {
        access_token: "ya29.short".into(),
        expires_at_unix_secs: now + GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS - 1,
    };
    assert_eq!(below_margin.remaining_ttl_at(now), None);

    let at_margin = CachedGdriveAccessToken {
        access_token: "ya29.exact".into(),
        expires_at_unix_secs: now + GDRIVE_ACCESS_TOKEN_SAFETY_MARGIN_SECS,
    };
    assert!(at_margin.remaining_ttl_at(now).is_some());

    let clock_skewed = CachedGdriveAccessToken {
        access_token: "ya29.skew".into(),
        expires_at_unix_secs: now + 48 * 3600,
    };
    assert_eq!(clock_skewed.remaining_ttl_at(now), None);
}

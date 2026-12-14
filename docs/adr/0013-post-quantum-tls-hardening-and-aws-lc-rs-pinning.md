# Post-quantum TLS 1.3 hardening, opt-in strict PQ mode, and `aws-lc-rs` pinning

All outbound HTTPS clients in Bottomless (`RemoteStore` S3/B2/Google Drive transfers, Google Drive OAuth2 token exchange, and `bottomless upgrade`) share a single hardened TLS configuration helper (`crates/bottomless-core/src/tls.rs`) that enforces **TLS 1.3 minimum** (disallowing TLS 1.2 downgrade), explicitly pins `rustls`'s **`aws-lc-rs`** `CryptoProvider`, and offers hybrid post-quantum key exchange (`X25519MLKEM768` first, then `SECP256R1MLKEM768`). By default (`prefer-pq`), clients permit classical TLS 1.3 fallback (`SECP384R1`, `X25519`, `SECP256R1`) so self-hosted S3/MinIO endpoints without ML-KEM continue working out of the box. Users targeting PQ-capable endpoints (AWS S3, Cloudflare R2, Google APIs, GitHub) can opt into `strict-pq` via `--tls-policy strict-pq`, `BOTTOMLESS_TLS_POLICY=strict-pq`, or `tls_policy = "strict-pq"` in `config.toml` (globally or per-Volume) to forbid classical-only TLS 1.3 fallback entirely.

Bottomless's on-disk and remote object format is already post-quantum resistant because it uses 100% 256-bit symmetric cryptography (`XChaCha20-Poly1305`, 256-bit keyed `BLAKE3`, and `Argon2id` keyfiles) with zero asymmetric primitives. Hardening the transport layer closes the "harvest now, decrypt later" gap for OAuth2 tokens, S3 request metadata, and release downloads, while compile-time pinning `aws-lc-rs` ensures a future dependency or feature change cannot silently swap in `ring` and drop ML-KEM.

## Considered Options

- **Default to `strict-pq` unconditionally (forbid classical TLS 1.3 fallback everywhere):** Stronger out of the box against downgrade on TLS 1.3, but breaks self-hosted S3-compatible stores (MinIO, Ceph RGW, older reverse proxies) that have not yet enabled ML-KEM.
- **Keep `reqwest`'s default TLS config (TLS 1.2 allowed, implicit provider):** Relies on transitive `reqwest` defaults that allow TLS 1.2 downgrade, omit `SECP256R1MLKEM768`, and could silently lose PQ key exchange if a crate or feature switch selects `ring`.
- **Replace `aws-lc-rs` with `ring` to reduce C build dependencies:** Eliminates `aws-lc-sys`, but `ring` does not implement ML-KEM (`X25519MLKEM768` / `SECP256R1MLKEM768`) and would regress transport security to classical ECDHE only.

## Consequences

- **`aws-lc-rs` is a hard requirement and must not be replaced by `ring`:** `crates/bottomless-core/src/tls.rs` explicitly constructs `rustls::crypto::aws_lc_rs::default_provider()` and references `kx_group::X25519MLKEM768` and `kx_group::SECP256R1MLKEM768`, turning any accidental switch to `ring` into a compile-time error, reinforced by real local `rustls` handshake regression tests (`crates/bottomless-core/tests/tls_tests.rs`).
- **No TLS 1.2 compatibility:** Outbound HTTPS endpoints must support TLS 1.3 (RFC 8446, universally deployed across AWS S3, Cloudflare R2, Backblaze B2, Google APIs, GitHub, and modern self-hosted S3 gateways).
- **Fail-loud policy parsing:** Unrecognized values for `BOTTOMLESS_TLS_POLICY` return an explicit error rather than silently falling back to `prefer-pq`.
- **Documented external boundaries outside Bottomless's symmetric/PQ-KEM envelope:**
  - *Public WebPKI server authentication:* TLS server certificates rely on RSA/ECDSA until public CAs issue ML-DSA chains (`rustls` + `aws-lc-rs` already includes ML-DSA verification once CAs adopt it; authentication requires an active real-time quantum attacker rather than passive harvest-now-decrypt-later).
  - *`bottomless upgrade` checksum verification:* GitHub Release artifacts are verified with SHA-256 over PQ TLS 1.3 (`X25519MLKEM768`); SHA-256 retains ~128-bit post-quantum preimage resistance under Grover's algorithm.
  - *Local Linux `secret-service` D-Bus transport:* `keyring`'s `crypto-rust` backend negotiates DH-1024 / AES-128-CBC over the local user session D-Bus socket. This is strictly a same-host IPC boundary (never network-exposed); headless or strict-PQ Linux deployments can use `--key-store keyfile` (`Argon2id` + `XChaCha20-Poly1305`) or `--key-store env`.

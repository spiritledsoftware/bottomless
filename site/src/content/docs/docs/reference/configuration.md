---
title: Configuration Reference
description: config.toml schema, default platform paths on macOS and Linux, and environment variables.
---

`config.toml` stores non-secret **Volume** metadata and backend preferences. Keys, passphrases, AWS credentials, and Google Drive OAuth tokens are never stored in `config.toml`.

## Default paths

| Purpose | macOS | Linux |
| --- | --- | --- |
| Configuration | `~/Library/Application Support/bottomless/config.toml` (honors `$XDG_CONFIG_HOME` if set) | `${XDG_CONFIG_HOME:-~/.config}/bottomless/config.toml` |
| Volume state & **Local Cache** | `~/Library/Application Support/bottomless/volumes/<name>/` *(never `~/Library/Caches`)* | `${XDG_DATA_HOME:-~/.local/share}/bottomless/volumes/<name>/` |
| IPC Unix socket | `${TMPDIR}/bottomless/<vol_short>.sock` (fallback `/tmp/bottomless-<uid>/...`) | `${XDG_RUNTIME_DIR}/bottomless/<vol_short>.sock` (fallback `/tmp/bottomless-<uid>/...`) |

## `config.toml` schema

```toml
# Optional global default mount backend: "auto", "fskit", or "fuse"
default_backend = "auto"

# Optional global default outbound TLS policy: "prefer-pq" (default) or "strict-pq"
# tls_policy = "prefer-pq"

# Optional global hydration tuning defaults:
# [hydration]
# adaptive_read_around = true
# sibling_prefetch = true
# read_around_max_span_bytes = 25165824

[volumes.work]
volume_id = "0195c1e4-..."
remote_uri = "s3://my-r2-storage/work"
data_dir = "/Users/you/Library/Application Support/bottomless/volumes/work"
case_policy = "sensitive" # or "insensitive"
s3_endpoint = "https://<account-id>.r2.cloudflarestorage.com"
s3_region = "auto"
# Optional for Google Drive Volumes (KeyStore account lookup key only):
# gdrive_account = "personal"
# Optional per-Volume backend override:
# default_backend = "fuse"
# Optional per-Volume outbound TLS policy override:
# tls_policy = "strict-pq"
# Optional per-Volume hydration tuning overrides:
# [volumes.work.hydration]
# adaptive_read_around = true
# sibling_prefetch = true
# read_around_max_span_bytes = 25165824
# Host-local build directory redirections (wired with `bottomless redirect add`):
# [[volumes.work.redirects]]
# subdir = "target"
# target = "/Users/you/Library/Caches/bottomless/redirects/<volume_id>/<hash12>/target"

[volumes.work.key_store]
kind = "keychain" # "keychain", "env", or "keyfile" (with `path = "..."`)
```

### `key_store` variants

- `kind = "keychain"`: OS Keychain (macOS Keychain or Linux Secret Service).
- `kind = "keyfile"` + `path = "/path/to/keyfile.json"`: Argon2id + `XChaCha20-Poly1305` encrypted `0600` JSON keyfile.
- `kind = "env"`: reads the `bkey1...` recovery key from `BOTTOMLESS_RECOVERY_KEY`.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `BOTTOMLESS_CONFIG_DIR` | Override the directory containing `config.toml`. |
| `BOTTOMLESS_TLS_POLICY` | Outbound HTTPS TLS policy (`prefer-pq` default or `strict-pq`); overrides config `tls_policy`, overridden by `--tls-policy`. |
| `BOTTOMLESS_REDIRECT_CACHE_DIR` | Override host-local redirect cache root for `bottomless redirect add` (default platform cache dir). |
| `BOTTOMLESS_RECOVERY_KEY` | Supply the `bkey1...` recovery key for `--key-store env` or `bottomless restore`. |
| `BOTTOMLESS_KEYFILE_PASSPHRASE` | Default passphrase env var for `--key-store keyfile` (overridable via `--passphrase-env`). |
| `BOTTOMLESS_GDRIVE_CLIENT_ID` | Optional BYO OAuth2 client ID override for `bottomless auth gdrive` / `init` / `setup` (defaults to the built-in official client in release binaries). |
| `BOTTOMLESS_GDRIVE_CLIENT_SECRET` | Optional BYO OAuth2 client secret override for `bottomless auth gdrive` / `init` / `setup`. |
| `BOTTOMLESS_APP_GROUP_ID` | Override the macOS App Group ID (`<TeamID>.bottomless`) for signed FSKit `.appex` builds. |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` | S3 / R2 / B2 credentials (also read from `~/.aws/credentials` via `AWS_PROFILE` / `AWS_SHARED_CREDENTIALS_FILE`). |
| `AWS_ENDPOINT_URL` / `AWS_REGION` / `AWS_DEFAULT_REGION` | Fallback S3 endpoint and region when not set in `config.toml` or URI query params. |

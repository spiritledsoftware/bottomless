---
title: CLI Reference
description: Complete command and flag reference for the bottomless CLI.
---

Global options:

- `bottomless --version`: print CLI version.
- `bottomless --help` / `bottomless <command> --help`: print usage help.

Most commands accept `--config-dir <PATH>` (or `BOTTOMLESS_CONFIG_DIR`) to override the default `config.toml` directory, and `--passphrase-env <VAR>` (default `BOTTOMLESS_KEYFILE_PASSPHRASE`) when using `--key-store keyfile`.

---

## `bottomless init`

Initialize a new encrypted **Volume** and register it in `config.toml`.

```sh
bottomless init --remote <URI> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--name <NAME>` | `default` | Local **Volume** name in `config.toml`. |
| `--remote <URI>` | *(required)* | Remote storage URI (`s3://...`, `b2://...`, `gdrive://...`, `file:///...`, `memory://`). |
| `--s3-endpoint <URL>` | none | Non-secret S3-compatible endpoint override (e.g. Cloudflare R2 or MinIO URL). |
| `--s3-region <REGION>` | none | Non-secret S3-compatible region override (e.g. `auto` for R2). |
| `--gdrive-account <NAME>` | none | Non-secret `KeyStore` account name for Google Drive OAuth credentials. |
| `--no-browser` | `false` | Do not launch a browser if inline Google Drive OAuth runs (BYO client overrides read from `BOTTOMLESS_GDRIVE_CLIENT_ID` / `BOTTOMLESS_GDRIVE_CLIENT_SECRET`). |
| `--data-dir <PATH>` | platform default | Override per-Volume local state and **Local Cache** directory. |
| `--case-policy <sensitive\|insensitive>` | `sensitive` | Filename case sensitivity policy for the **Volume**. |
| `--allow-spotlight` | `false` | Opt out of seeding `.metadata_never_index` at the Volume root. |
| `--key-store <keychain\|keyfile\|env>` | `keychain` | `KeyStore` backend for the master key. |
| `--keyfile <PATH>` | `<config-dir>/<name>.key.json` | Path to Argon2id-encrypted keyfile (auto-derived when `--key-store keyfile`). |
| `--passphrase-env <VAR>` | `BOTTOMLESS_KEYFILE_PASSPHRASE` | Env var holding the keyfile passphrase. |
| `--tls-policy <prefer-pq\|strict-pq>` | `prefer-pq` | Outbound HTTPS TLS policy (persisted per **Volume** in `config.toml`; honors `BOTTOMLESS_TLS_POLICY`). |
| `--config-dir <PATH>` | platform default | Override configuration directory (`BOTTOMLESS_CONFIG_DIR`). |

---

## `bottomless setup`

Interactive guided onboarding wizard: runs `bottomless doctor` preflight, configures your Volume and remote storage, runs inline Google Drive OAuth when needed, initializes the Volume with Recovery Key confirmation, safely prepares the mountpoint, and either installs a login service or mounts as `--daemon`.

```sh
bottomless setup [--no-browser] [--tls-policy <prefer-pq|strict-pq>] [--config-dir <PATH>]
```

`--tls-policy <prefer-pq|strict-pq>` sets the outbound HTTPS TLS policy used by the wizard (default `prefer-pq`; honors `BOTTOMLESS_TLS_POLICY`).

---

## `bottomless auth gdrive`

Authenticate Google Drive via OAuth2 PKCE (`drive.file` scope) and store credentials in `KeyStore`. Official release and Homebrew binaries embed Bottomless's default Desktop OAuth2 client; pass `--client-id` and `--client-secret` together to override with a BYO Google Cloud client. Both browser loopback redirects and pasted callback URLs on stdin are supported.

```sh
bottomless auth gdrive [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--client-id <ID>` | built-in / `BOTTOMLESS_GDRIVE_CLIENT_ID` | Optional BYO OAuth2 Desktop client ID (keep for future `restore`). |
| `--client-secret <SECRET>` | built-in / `BOTTOMLESS_GDRIVE_CLIENT_SECRET` | Optional BYO OAuth2 Desktop client secret. |
| `--volume <NAME>` | `default` | Volume or profile name under which credentials are saved in `KeyStore`. |
| `--key-store <keychain\|keyfile\|env>` | `keychain` | `KeyStore` backend for persisting OAuth credentials (`--key-store env` is read-only and rejected). |
| `--keyfile <PATH>` | `<config-dir>/<volume>.key.json` | Keyfile path (auto-derived when `--key-store keyfile`). |
| `--passphrase-env <VAR>` | `BOTTOMLESS_KEYFILE_PASSPHRASE` | Env var holding keyfile passphrase. |
| `--no-browser` | `false` | Print the authorization URL instead of launching the browser (accepts pasted callback URL on stdin). |
| `--tls-policy <prefer-pq\|strict-pq>` | `prefer-pq` | Outbound HTTPS TLS policy for OAuth2 endpoints (honors `BOTTOMLESS_TLS_POLICY`). |
| `--config-dir <PATH>` | platform default | Override configuration directory. |

---

## `bottomless mount`

Mount a configured **Volume** in the foreground or as a detached background daemon.

```sh
bottomless mount <VOLUME> <MOUNTPOINT> [OPTIONS]
bottomless mount <VOLUME> --mountpoint <PATH> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--mountpoint <PATH>` | positional | Alternative flag form for the mountpoint directory. |
| `--readonly` | `false` | Mount the **Volume** read-only. |
| `--backend <auto\|fskit\|fuse>` | config / `auto` | Choose mount adapter (`auto` prefers native macOS 27 FSKit when signed/enabled, otherwise FUSE). |
| `--tls-policy <prefer-pq\|strict-pq>` | config / `prefer-pq` | Outbound HTTPS TLS policy override (honors `BOTTOMLESS_TLS_POLICY`). |
| `--daemon` | `false` | Detach via `setsid`, log to `--log-file`, and wait until the IPC socket responds. |
| `--log-file <PATH>` | `<volume_data_dir>/daemon.log` | Log file path for `--daemon` stdout/stderr. |
| `--passphrase-env <VAR>` | `BOTTOMLESS_KEYFILE_PASSPHRASE` | Env var holding keyfile passphrase. |
| `--config-dir <PATH>` | platform default | Override configuration directory. |

---

## `bottomless unmount`

Unmount a mounted **Volume** by mountpoint path or Volume name.

```sh
bottomless unmount <TARGET> [--config-dir <PATH>]
```

---

## `bottomless status`

Query live cache usage, dirty bytes, circuit breaker, **Lease** state, Pins, hydration settings, and redirects from a mounted **Volume**.

```sh
bottomless status <VOLUME> [--json] [--config-dir <PATH>]
```

---

## `bottomless flush`

Seal staged writes and upload all **Dirty Chunks** and metadata `.bwal`/`.bsnap` updates to remote storage. Works against both a live mounted **Volume** (over IPC) and an unmounted local **Volume**.

```sh
bottomless flush <VOLUME> [--tls-policy <prefer-pq|strict-pq>] [--json] [--passphrase-env <VAR>] [--config-dir <PATH>]
```

`--tls-policy` overrides the outbound HTTPS TLS policy (default `prefer-pq`; honors `BOTTOMLESS_TLS_POLICY`).

---

## `bottomless pin` / `bottomless unpin`

Add or remove an inode-anchored **Pin** on a file or directory subtree inside a mounted **Volume**. Accepts either `<VOLUME> <PATH>` (Volume-relative or mounted host path) or a single `<HOST_PATH>` inside a mounted Volume (inferring `<VOLUME>` automatically).

```sh
bottomless pin <VOLUME> <PATH> [--json] [--config-dir <PATH>]
bottomless pin <HOST_PATH> [--json] [--config-dir <PATH>]
bottomless unpin <VOLUME> <PATH> [--json] [--config-dir <PATH>]
bottomless unpin <HOST_PATH> [--json] [--config-dir <PATH>]
```

---

## `bottomless hydrate`

Pre-materialize remote **Chunks** for a file or directory subtree into the **Local Cache**. Accepts `<VOLUME> <PATH>` or a single `<HOST_PATH>` inside a mounted Volume.

```sh
bottomless hydrate <VOLUME> <PATH> [--json] [--config-dir <PATH>]
bottomless hydrate <HOST_PATH> [--json] [--config-dir <PATH>]
```

---

## `bottomless evict`

**Evict** clean, unpinned **Chunks** from the **Local Cache**, either for a specific path (`<VOLUME> <PATH>` or `<HOST_PATH>`) or down to a target cache byte budget (`<VOLUME> --target-bytes <BYTES>`).

```sh
bottomless evict <VOLUME> <PATH> [--json] [--config-dir <PATH>]
bottomless evict <HOST_PATH> [--json] [--config-dir <PATH>]
bottomless evict <VOLUME> --target-bytes <BYTES> [--json] [--config-dir <PATH>]
```

---

## `bottomless restore`

Restore a **Volume** from remote object storage onto this host, acquiring the next monotonic **Lease** epoch. Provide your `bkey1...` recovery key via `BOTTOMLESS_RECOVERY_KEY` (or a configured `--key-store keyfile` / OS KeyStore that already holds the master key).

```sh
bottomless restore --remote <URI> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--name <NAME>` | `default` | Local **Volume** name to register in `config.toml`. |
| `--remote <URI>` | *(required)* | Remote storage URI. |
| `--s3-endpoint <URL>` | none | Non-secret S3-compatible endpoint override. |
| `--s3-region <REGION>` | none | Non-secret S3-compatible region override. |
| `--gdrive-account <NAME>` | none | Non-secret Google Drive `KeyStore` account name. |
| `--data-dir <PATH>` | platform default | Override local Volume data directory. |
| `--key-store <keychain\|keyfile\|env>` | `keychain` | `KeyStore` backend for storing/loading the master key. |
| `--keyfile <PATH>` | `<config-dir>/<name>.key.json` | Keyfile path (auto-derived when `--key-store keyfile`). |
| `--passphrase-env <VAR>` | `BOTTOMLESS_KEYFILE_PASSPHRASE` | Env var holding keyfile passphrase. |
| `--allow-partial-wal` | `false` | Stop WAL replay at a `.bwal` sequence gap instead of failing. |
| `--tls-policy <prefer-pq\|strict-pq>` | `prefer-pq` | Outbound HTTPS TLS policy (persisted per **Volume** in `config.toml`; honors `BOTTOMLESS_TLS_POLICY`). |
| `--config-dir <PATH>` | platform default | Override configuration directory. |

---

## `bottomless gc`

Run 6-step epoch-safe **Pack** compaction and optionally sweep unreferenced orphan `.bpack` objects.

```sh
bottomless gc <VOLUME> [--sweep-orphans] [--tls-policy <prefer-pq|strict-pq>] [--json] [--passphrase-env <VAR>] [--config-dir <PATH>]
```

`--tls-policy` overrides the outbound HTTPS TLS policy (default `prefer-pq`; honors `BOTTOMLESS_TLS_POLICY`).

---

## `bottomless verify`

Audit `meta/volume.json` MAC, remote **Lease** status, and remote **Pack** existence (`list("packs/")`, falling back to `HEAD`/`exists()` for `<= 2` Packs or unsupported backends), or verify every live **Chunk**'s AEAD tag and BLAKE3 digest with `--full`.

```sh
bottomless verify <VOLUME> [--full] [--tls-policy <prefer-pq|strict-pq>] [--json] [--passphrase-env <VAR>] [--config-dir <PATH>]
```

`--tls-policy` overrides the outbound HTTPS TLS policy (default `prefer-pq`; honors `BOTTOMLESS_TLS_POLICY`).

---

## `bottomless service`

Manage `launchd` (macOS) and `systemd --user` (Linux) auto-mount services:

```sh
bottomless service install <VOLUME> [MOUNTPOINT|--mountpoint <PATH>] [--binary <PATH>] [--log-file <PATH>] [--config-dir <PATH>] [--readonly] [--backend <auto|fskit|fuse>]
bottomless service uninstall <VOLUME> [--config-dir <PATH>]
bottomless service status [VOLUME] [--config-dir <PATH>] [--json]
bottomless service template --platform <macos|linux> --volume <VOLUME> [OPTIONS]
```

| Flag (`template` / `install`) | Default | Description |
| --- | --- | --- |
| `--platform <macos\|linux>` | *(required for `template`)* | Target platform (`macos` for `launchd` plist, `linux` for `systemd --user` unit). `install`/`uninstall`/`status` auto-detect the host platform. |
| `--volume <NAME>` | positional (`install`) / required (`template`) | Configured **Volume** name. |
| `--mountpoint <PATH>` | `~/bottomless/<volume>` | Mountpoint directory (safely prepared leaf-only on `install`). |
| `--binary <PATH>` | current executable (prefers signed `/Applications/Bottomless.app/Contents/MacOS/bottomless` on macOS when present) | Path to `bottomless` binary. |
| `--log-file <PATH>` | macOS: `<volume_data_dir>/daemon.log`; Linux: unset (journald) | Daemon log file path (macOS `launchd` `StandardOutPath`/`StandardErrorPath`; Linux systemd `StandardOutput=append:`/`StandardError=append:`). |
| `--config-dir <PATH>` | resolved config dir (env: `BOTTOMLESS_CONFIG_DIR`) | Embed `--config-dir` (absolutized) in service arguments. Automatically emitted when `BOTTOMLESS_CONFIG_DIR`, `XDG_CONFIG_HOME`, or a non-default config directory is active. |
| `--readonly` | `false` | Mount read-only. |
| `--backend <auto\|fskit\|fuse>` | none | Embed `--backend` override. |
| `--output <PATH>` | stdout (`template` only) | Write rendered template to file instead of stdout. |

---

## `bottomless doctor`

Diagnose OS support, macOS signing entitlements, FSKit / macFUSE extension registration, macFUSE version (`noappledouble` `>= 5.6.0` readiness) & uninstalled Homebrew Caskroom `.pkg` detection, Linux `/dev/fuse` R/W + `fusermount3`, and strictly non-interactive `KeyStore` health.

```sh
bottomless doctor [--open-settings] [--config-dir <PATH>] [--json]
```

Pass `--open-settings` on macOS to open **System Settings → File System Extensions** (`x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.fskit.fsmodule`) directly. Pass `--json` for machine-readable diagnostics.

---

## `bottomless upgrade`

Upgrade a standalone `install.sh`, Homebrew, or Cargo install to the latest GitHub Release (or a specific release tag). Standalone binaries download and SHA-256-verify the release tarball, smoke-test the staged binary, and replace the executable atomically; Homebrew delegates to `brew upgrade`/`brew reinstall`; Cargo delegates to `cargo install` unless `--from-release` is passed; macOS `.app` bundles permit `--check` only. Also prints restart hints for mounted **Volumes** still running the previous binary.

```sh
bottomless upgrade [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--check` | `false` | Check whether a newer release is available without modifying anything. |
| `--version <TAG>` | `latest` | Install a specific release version or tag (e.g. `v0.5.0` or `0.5.0`). Homebrew installs cannot pin versions. |
| `--force` | `false` | Reinstall even if already on the target version. |
| `--from-release` | `false` | Download the prebuilt GitHub Release binary even for Cargo installs. |
| `--config-dir <PATH>` | platform default | Override configuration directory when checking for live mounted **Volumes** (`BOTTOMLESS_CONFIG_DIR`). |
| `--tls-policy <prefer-pq\|strict-pq>` | `prefer-pq` | Outbound HTTPS TLS policy (honors `BOTTOMLESS_TLS_POLICY`). |
| `--json` | `false` | Emit machine-readable JSON output. |

---

## `bottomless redirect add|remove|list`

Wire host-local symlink redirections for build directories inside a mounted **Volume** (for example keeping `target/` or `node_modules/` on local disk instead of in the **Local Cache**). Redirections are persisted per **Volume** as `[[volumes.<name>.redirects]]` entries in `config.toml`.

```sh
bottomless redirect add <SUBDIR> [--volume <NAME>] [--config-dir <PATH>] [--mountpoint <PATH>] [--cache-dir <PATH>]
bottomless redirect remove <SUBDIR> [--volume <NAME>] [--config-dir <PATH>] [--mountpoint <PATH>]
bottomless redirect list [--volume <NAME>] [--config-dir <PATH>] [--mountpoint <PATH>] [--json]
```

| Flag / argument | Default | Description |
| --- | --- | --- |
| `<SUBDIR>` | *(required)* | **Volume**-relative directory to redirect (e.g. `target` or `node_modules`). |
| `--volume <NAME>` | only configured **Volume** (`add`/`remove`); all configured **Volumes** (`list`) | **Volume** name from `config.toml`. |
| `--config-dir <PATH>` | platform default | Override configuration directory (`BOTTOMLESS_CONFIG_DIR`). |
| `--mountpoint <PATH>` | live daemon report | Override the mounted **Volume** mountpoint path. |
| `--cache-dir <PATH>` | platform cache dir (`BOTTOMLESS_REDIRECT_CACHE_DIR`) | Override host-local redirect cache root (`add` only). |
| `--json` | `false` | Emit machine-readable JSON output (`list` only). |

`redirect add` creates the host-local target directory, wires `<mountpoint>/<subdir>` as a symlink, and saves the entry. `redirect remove` removes the configured symlink and config entry while leaving host-local redirected data intact.

---

## `bottomless fsmonitor`

Git `core.fsmonitor` Hook v2 backend querying the mounted daemon's in-memory metadata mutation ring over Unix IPC.

```sh
bottomless fsmonitor <VOLUME> <VERSION> [TOKEN] [--prefix <PREFIX>] [--config-dir <PATH>]
```

| Flag / argument | Default | Description |
| --- | --- | --- |
| `<VOLUME>` | *(required)* | **Volume** name in `config.toml`. |
| `<VERSION>` | *(required)* | Git `core.fsmonitor` hook protocol version (must be `2`). |
| `[TOKEN]` | none | Opaque token supplied by Git from the previous fsmonitor query. |
| `--prefix <PREFIX>` | auto-detected from cwd | Optional **Volume**-relative repository subdirectory prefix. |
| `--config-dir <PATH>` | platform default | Override configuration directory (`BOTTOMLESS_CONFIG_DIR`). |

Outputs `<new_token>\0<path1>\0<path2>\0...` on stdout, or `<new_token>\0/\0` on ring overflow, daemon restart, or IPC error so `git status` always falls back cleanly to a full scan.

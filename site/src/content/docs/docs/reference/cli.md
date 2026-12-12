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
| `--data-dir <PATH>` | platform default | Override per-Volume local state and **Local Cache** directory. |
| `--case-policy <sensitive\|insensitive>` | `sensitive` | Filename case sensitivity policy for the **Volume**. |
| `--allow-spotlight` | `false` | Opt out of seeding `.metadata_never_index` at the Volume root. |
| `--key-store <keychain\|keyfile\|env>` | `keychain` | `KeyStore` backend for the master key. |
| `--keyfile <PATH>` | none | Path to Argon2id-encrypted keyfile (when `--key-store keyfile`). |
| `--passphrase-env <VAR>` | `BOTTOMLESS_KEYFILE_PASSPHRASE` | Env var holding the keyfile passphrase. |
| `--config-dir <PATH>` | platform default | Override configuration directory (`BOTTOMLESS_CONFIG_DIR`). |

---

## `bottomless auth gdrive`

Authenticate Google Drive via OAuth2 PKCE (`drive.file` scope) and store credentials in `KeyStore`.

```sh
bottomless auth gdrive --client-id <ID> --client-secret <SECRET> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--client-id <ID>` | `BOTTOMLESS_GDRIVE_CLIENT_ID` | OAuth2 Desktop client ID (keep for future `restore`). |
| `--client-secret <SECRET>` | `BOTTOMLESS_GDRIVE_CLIENT_SECRET` | OAuth2 Desktop client secret. |
| `--volume <NAME>` | `default` | Volume or profile name under which credentials are saved in `KeyStore`. |
| `--key-store <keychain\|keyfile\|env>` | `keychain` | `KeyStore` backend for persisting OAuth credentials. |
| `--keyfile <PATH>` | none | Keyfile path when using `--key-store keyfile`. |
| `--passphrase-env <VAR>` | `BOTTOMLESS_KEYFILE_PASSPHRASE` | Env var holding keyfile passphrase. |
| `--no-browser` | `false` | Print the authorization URL instead of launching the browser. |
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

Query live cache usage, dirty bytes, replication lag, and **Lease** state from a mounted **Volume**.

```sh
bottomless status <VOLUME> [--json] [--config-dir <PATH>]
```

---

## `bottomless flush`

Seal staged writes and upload all **Dirty Chunks** and metadata `.bwal`/`.bsnap` updates to remote storage. Works against both a live mounted **Volume** (over IPC) and an unmounted local **Volume**.

```sh
bottomless flush <VOLUME> [--json] [--passphrase-env <VAR>] [--config-dir <PATH>]
```

---

## `bottomless pin` / `bottomless unpin`

Add or remove an inode-anchored **Pin** on a file or directory subtree inside a mounted **Volume**.

```sh
bottomless pin <VOLUME> <PATH> [--json] [--config-dir <PATH>]
bottomless unpin <VOLUME> <PATH> [--json] [--config-dir <PATH>]
```

---

## `bottomless hydrate`

Pre-materialize remote **Chunks** for a file or directory subtree into the **Local Cache**.

```sh
bottomless hydrate <VOLUME> <PATH> [--json] [--config-dir <PATH>]
```

---

## `bottomless evict`

**Evict** clean, unpinned **Chunks** from the **Local Cache**, either for a specific Volume-relative path or down to a target cache byte budget.

```sh
bottomless evict <VOLUME> <PATH> [--json] [--config-dir <PATH>]
bottomless evict <VOLUME> --target-bytes <BYTES> [--json] [--config-dir <PATH>]
```

---

## `bottomless restore`

Restore a **Volume** from remote object storage onto this host, acquiring the next monotonic **Lease** epoch. Provide your `bkey1...` recovery key via `BOTTOMLESS_RECOVERY_KEY` (or interactive prompt / keyfile).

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
| `--keyfile <PATH>` | none | Keyfile path when using `--key-store keyfile`. |
| `--passphrase-env <VAR>` | `BOTTOMLESS_KEYFILE_PASSPHRASE` | Env var holding keyfile passphrase. |
| `--allow-partial-wal` | `false` | Stop WAL replay at a `.bwal` sequence gap instead of failing. |
| `--config-dir <PATH>` | platform default | Override configuration directory. |

---

## `bottomless gc`

Run 6-step epoch-safe **Pack** compaction and optionally sweep unreferenced orphan `.bpack` objects.

```sh
bottomless gc <VOLUME> [--sweep-orphans] [--json] [--passphrase-env <VAR>] [--config-dir <PATH>]
```

---

## `bottomless verify`

Audit `meta/volume.json` MAC, remote **Lease** status, and **Pack** existence (`HEAD`), or verify every live **Chunk**'s AEAD tag and BLAKE3 digest with `--full`.

```sh
bottomless verify <VOLUME> [--full] [--json] [--passphrase-env <VAR>] [--config-dir <PATH>]
```

---

## `bottomless service template`

Render a ready-to-install `launchd` (macOS) or `systemd --user` (Linux) service definition.

```sh
bottomless service template --platform <macos|linux> --volume <VOLUME> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--platform <macos\|linux>` | *(required)* | Target platform (`macos` for `launchd` plist, `linux` for `systemd --user` unit). |
| `--volume <NAME>` | *(required)* | Configured **Volume** name. |
| `--mountpoint <PATH>` | `~/bottomless/<volume>` | Mountpoint directory. |
| `--binary <PATH>` | current executable | Path to `bottomless` binary. |
| `--log-file <PATH>` | `<volume_data_dir>/daemon.log` | Daemon log file path (macOS `launchd`). |
| `--config-dir <PATH>` | resolved config dir (env: `BOTTOMLESS_CONFIG_DIR`) | Embed `--config-dir` (absolutized) in service arguments. Automatically emitted when `BOTTOMLESS_CONFIG_DIR`, `XDG_CONFIG_HOME`, or a non-default config directory is active. |
| `--readonly` | `false` | Mount read-only. |
| `--backend <auto\|fskit\|fuse>` | none | Embed `--backend` override. |
| `--output <PATH>` | stdout | Write rendered template to file instead of stdout. |

---

## `bottomless doctor`

Diagnose OS support, macOS signing entitlements, FSKit extension registration, and FUSE fallback behavior.

```sh
bottomless doctor [--open-settings]
```

Pass `--open-settings` on macOS to open **System Settings → File System Extensions** directly.

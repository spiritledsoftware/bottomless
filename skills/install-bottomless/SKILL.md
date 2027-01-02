---
name: install-bottomless
description: Install bottomless, verify macFUSE 5.5+ or FUSE3 prerequisites with bottomless doctor, authenticate and initialize an encrypted Volume on the user's chosen storage provider (S3, R2, B2, Google Drive, or local file://), verify mount/status/flush/verify end-to-end, and optionally configure a launchd or systemd --user login service. Use when the user asks to install or set up bottomless.
license: MIT OR Apache-2.0
---

# Install and Set Up `bottomless`

Follow these steps in order to install `bottomless` on the user's workstation, initialize an encrypted **Volume**, and verify an end-to-end mount. For full documentation on any provider, flag, or recovery procedure, consult `https://bottomless.spiritledsoftware.com/llms.txt` (or `https://bottomless.spiritledsoftware.com/llms-full.txt`).

## 1. Check existing installation and OS

Check OS/architecture (`uname -s`, `uname -m`) and whether `bottomless` is already on `PATH` (`command -v bottomless && bottomless --version`):

- Supported platforms: macOS (`arm64`, `x86_64`) and Linux (`aarch64`, `x86_64`).
- If `bottomless` is already installed, run `bottomless doctor` and skip to Step 3 unless the user wants to upgrade.

## 2. Install `bottomless`

Pick the install method the user prefers (both verify SHA-256 checksums):

- **Shell installer (default, macOS and Linux):**
  ```sh
  curl -fsSL https://bottomless.spiritledsoftware.com/install.sh | bash
  ```
  Installs into `~/.local/bin/bottomless` by default (override prefix with `BOTTOMLESS_PREFIX`). If `~/.local/bin` is not on `PATH`, add it to the user's shell rc file or note how to add it.
- **Homebrew (macOS and Linux, when `brew` is preferred):**
  ```sh
  brew install spiritledsoftware/tap/bottomless
  ```
- **From source (Rust 2024 toolchain):**
  ```sh
  cargo install --git https://github.com/spiritledsoftware/bottomless bottomless-cli
  ```

**Done when:** `bottomless --version` succeeds on `PATH`.

## 3. Verify FUSE prerequisites

Run:

```sh
bottomless doctor
```

- **macOS (`26.4+` / `27+`):** Prebuilt releases mount through `macFUSE 5.5+` (FSKit backend). If macFUSE is not installed or its extension is disabled:
  1. Install it (`brew install --cask macfuse`) with the user's approval (if `doctor` reports an uninstalled Homebrew Caskroom `.pkg`, run the exact `sudo installer -pkg ... -target /` command it prints).
  2. Have the user enable the macFUSE File System Extension via `bottomless doctor --open-settings` (opens **System Settings → File System Extensions** directly).
  3. Re-run `bottomless doctor` until `Auto Backend: fuse` (or `fskit` when running the signed `/Applications/Bottomless.app/Contents/MacOS/bottomless` binary on macOS 27+ with `BottomlessFS.appex` enabled) is ready.
- **Linux:** Ensure `fuse3` (`fusermount3`) is installed and `/dev/fuse` is accessible (`sudo apt-get install -y fuse3`, `sudo dnf install -y fuse3`, or `sudo pacman -S fuse3`).

**Done when:** `bottomless doctor` confirms a working mount backend on this host.

## 4. Choose storage provider and credentials

Ask the user:
1. Whether they are creating a **new Volume** (`init`) or attaching an **existing Volume** (`restore`).
2. Which storage provider they want before touching cloud resources or credentials:

| Provider | URI scheme | Setup guide |
| --- | --- | --- |
| **Cloudflare R2** (zero egress) | `s3://<storage>/<prefix>` with `--s3-endpoint` and `--s3-region auto` | `https://bottomless.spiritledsoftware.com/docs/storage/s3-compatible/` |
| **AWS S3 / MinIO** | `s3://<storage>/<prefix>` with `--s3-region` (and `--s3-endpoint` for MinIO) | `https://bottomless.spiritledsoftware.com/docs/storage/s3-compatible/` |
| **Backblaze B2** | `b2://<storage>/<prefix>` with `--s3-region` | `https://bottomless.spiritledsoftware.com/docs/storage/s3-compatible/` |
| **Google Drive** | `gdrive://<folder-name>` via OAuth2 PKCE (`bottomless auth gdrive`) | `https://bottomless.spiritledsoftware.com/docs/storage/google-drive/` |
| **Local disk / NAS / testing** | `file:///absolute/path` | `https://bottomless.spiritledsoftware.com/docs/storage/` |

Fetch the chosen provider's guide before configuring it.

**Secret handling rules (mandatory):**
- Never print, log, or paste AWS keys, Google OAuth client secrets, keyfile passphrases, or `bkey1...` recovery keys into chat, shell history, `config.toml`, or checked-in files.
- For S3/R2/B2, have the user export `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (or configure `~/.aws/credentials`) in their own secret manager or environment.
- For Google Drive, run `bottomless auth gdrive --volume <name>` (official release/Homebrew binaries use the built-in verified `drive.file` Desktop OAuth2 client; pass `--client-id`/`--client-secret` only if the user prefers a BYO Google Cloud app, and remind BYO users to retain their client credentials for `restore` and publish out of Testing mode to avoid 7-day refresh-token expiry). For headless/SSH sessions, `--no-browser` accepts pasting the redirected callback URL on stdin.
- On headless Linux without a Secret Service daemon, pass `--key-store keyfile --keyfile <path>` (encrypted with Argon2id via `BOTTOMLESS_KEYFILE_PASSPHRASE`). For Volume master-key commands (`init`/`mount`/`restore`), `--key-store env` with `BOTTOMLESS_RECOVERY_KEY` is also supported, but `--key-store env` is read-only and rejected by `auth gdrive`.

## 5. Initialize (or restore) the Volume

For a new **Volume**:

```sh
bottomless init \
  --name <name> \
  --remote <uri> \
  [--s3-endpoint <url>] \
  [--s3-region <region>] \
  [--gdrive-account <account>]
```

Immediately ensure the user saves the printed `bkey1...` recovery key in their password manager (such as 1Password) and clear or avoid saving it in plain text. Without `bkey1...`, the **Volume** cannot be restored on a new machine.

For an existing **Volume**, run `bottomless restore` with `BOTTOMLESS_RECOVERY_KEY` supplied securely from the user's secret manager (see `https://bottomless.spiritledsoftware.com/docs/quickstart/`).

**Done when:** `bottomless init` (or `restore`) succeeds and the recovery key is safely stored.

## 6. Mount and verify end-to-end

Mount the **Volume** as a background daemon (Bottomless automatically creates the leaf mountpoint directory if its parent exists):

```sh
bottomless mount <name> <mountpoint> --daemon
bottomless status <name>
```

Verify a quick write/read/flush/verify round-trip (removing the temporary test file afterward):

```sh
printf 'bottomless smoke test\n' > "<mountpoint>/.bottomless-setup-test"
cat "<mountpoint>/.bottomless-setup-test"
rm "<mountpoint>/.bottomless-setup-test"
bottomless flush <name>
bottomless verify <name>
```

**Done when:** `bottomless status <name>`, `bottomless flush <name>`, and `bottomless verify <name>` all exit `0`.

## 7. Offer optional auto-mount at login

Ask the user if they want the **Volume** to mount automatically at login via `launchd` (macOS) or `systemd --user` (Linux). If yes, unmount the manual daemon first (never run both simultaneously), then install the login service:

```sh
bottomless unmount <name>
bottomless service install <name> "<mountpoint>"
bottomless service status <name>
```

Use `bottomless service uninstall <name>` to remove the login service later (leaving `config.toml` and **Local Cache** intact).

Report the installed `bottomless` version, configured **Volume** name, mountpoint, provider, verification result, and whether a login service was installed.

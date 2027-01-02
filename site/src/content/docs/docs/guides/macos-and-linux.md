---
title: macOS & Linux Setup
description: Platform-specific behavior for macOS macFUSE 5.5+, native macOS 27 FSKit .appex, Spotlight/Time Machine hygiene, and Linux FUSE3.
---

## macOS (`26.4+` / `27+`)

### macFUSE `5.5+` FSKit backend

Prebuilt macOS releases mount via `macFUSE 5.5+` (`MFMount.framework`, `backend=fskit`).

- Install via `brew install --cask macfuse` and enable the extension under **System Settings → General → Login Items & Extensions → File System Extensions**.
- Bottomless passes `backend=fskit`, `local`, `daemon_timeout=60`, and `noappledouble` (gated on macFUSE `>= 5.6.0`). Native SQLite xattrs minimize `._*` AppleDouble files.
- macOS default paths:
  - Config: `~/Library/Application Support/bottomless/config.toml` (or `$XDG_CONFIG_HOME/bottomless/config.toml` if set)
  - Volume state & **Local Cache**: `~/Library/Application Support/bottomless/volumes/<name>/` (never purgeable `~/Library/Caches`)
  - IPC socket: `${TMPDIR}/bottomless/<vol_short>.sock` (falling back to `/tmp/bottomless-<uid>/...` to stay under macOS's `104 B` `sun_path` ceiling)

### Spotlight & Time Machine hygiene

Indexing a terabyte-scale remote **Volume** with Spotlight can trigger unwanted **Hydration** storms:

- `bottomless init` seeds an empty, normal `.metadata_never_index` file at the Volume root by default (opt out with `--allow-spotlight`).
- On mount, Bottomless applies a Time Machine exclusion (`com.apple.metadata:com_apple_backup_excludeItem`) to both `<volume_data_dir>` and the mountpoint so Time Machine does not duplicate remote object storage.

### Native macOS 27.0+ FSKit V3 `.appex` (from source)

The repository includes a native macOS 27.0+ FSKit V3 extension (`BottomlessFS.appex`) with `FSVolumeDataCacheHandler` `WriteBack` page caching under `macos/` and `scripts/build-macos-app.sh`:

- Building and running it on a SIP-enabled Mac requires an Apple Developer Program signing identity and provisioning profiles for `Bottomless.app` and `BottomlessFS.appex` (`com.apple.developer.fskit.fsmodule`, App Group, and Keychain Access Group).
- Once installed in `/Applications/Bottomless.app` and enabled in System Settings, running the signed, entitled `/Applications/Bottomless.app/Contents/MacOS/bottomless` CLI with `bottomless mount --backend auto` selects native FSKit automatically (or force it with `--backend fskit`). Use `--backend fuse` to force macFUSE explicitly.
- Run `bottomless doctor` at any time to inspect OS version, signing entitlements, extension status, and which backend `--backend auto` will choose.

---

## Linux (`x86_64` & `aarch64`)

Prebuilt Linux releases are statically linked musl binaries requiring only `fuse3` (`fusermount3`) at runtime:

- Enables `FUSE_WRITEBACK_CACHE`, `FUSE_HANDLE_KILLPRIV_V2`, `FOPEN_KEEP_CACHE` (keyed on `write_generation`), `FOPEN_CACHE_DIR`, `FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO`, `FUSE_ASYNC_READ`, `FUSE_CACHE_SYMLINKS`, `clone_fd = true`, and `max_readahead = max_write = 1 MiB`.
- Uses pure-Rust `zbus-secret-service-keyring-store` (Secret Service over `zbus`/`secret-service`) for desktop keyrings (no `libdbus-1-dev` dependency). On headless servers without a Secret Service daemon, use `--key-store keyfile` (Argon2id-encrypted `0600` file) or `--key-store env`.
- Linux default paths:
  - Config: `${XDG_CONFIG_HOME:-~/.config}/bottomless/config.toml`
  - Volume state & **Local Cache**: `${XDG_DATA_HOME:-~/.local/share}/bottomless/volumes/<name>/`
  - IPC socket: `${XDG_RUNTIME_DIR}/bottomless/<vol_short>.sock` (falling back to `/tmp/bottomless-<uid>/...`)

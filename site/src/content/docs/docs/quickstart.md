---
title: Quickstart
description: Initialize an encrypted Volume, mount it as a daemon, manage Pins and Local Cache, and restore onto a second machine.
---

This guide initializes an encrypted **Volume**, mounts it as a background daemon, and exercises the core lifecycle commands. For a guided interactive flow that handles preflight, OAuth, initialization, and auto-mount in one step, run `bottomless setup`.

## 1. Export remote credentials

Bottomless never writes credentials into `config.toml`. For S3-compatible providers (AWS S3, Cloudflare R2, Backblaze B2, MinIO), provide standard AWS credentials via environment variables or `~/.aws/credentials`:

```sh
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
```

For Google Drive, run `bottomless auth gdrive` first — see the [Google Drive guide](/docs/storage/google-drive/). To test completely locally with no cloud account, you can use `--remote file:///tmp/bottomless-remote`.

## 2. Initialize a Volume

```sh
bottomless init \
  --name work \
  --remote s3://my-bottomless-storage/work \
  --s3-endpoint https://<account-id>.r2.cloudflarestorage.com \
  --s3-region auto
```

`bottomless init` generates a random 256-bit master key, stores it in your OS keychain (or an Argon2id-encrypted keyfile if `--key-store keyfile` is set), writes the MAC-authenticated `meta/volume.json` manifest remotely, and prints your `bkey1...` recovery key.

:::caution[Save your recovery key]
Store the printed `bkey1...` recovery key in a password manager immediately. Bottomless encrypts all data and metadata client-side; if your workstation is lost, `bkey1...` is required to run `bottomless restore`.
:::

## 3. Mount the Volume

Mount as a background daemon (Bottomless automatically creates the leaf mountpoint directory if its parent exists):

```sh
bottomless mount work ~/work --daemon
```

`--daemon` detaches the process, writes logs to `<volume_data_dir>/daemon.log`, and waits until the Volume's Unix IPC socket responds to `status`. Omit `--daemon` to run in the foreground.

Check live status:

```sh
bottomless status work
```

## 4. Work normally, then manage Local Cache

Use `~/work` like any local directory (`git`, `cargo`, editors, scripts). Small files (`<= 4 KiB`) store inline inside `meta.db`; larger writes stage locally, seal after a short debounce, and pack asynchronously into encrypted `.bpack` **Packs**.

Control what stays on local NVMe without remounting (pass either `<volume> <path>` or a direct host path inside the mounted Volume):

```sh
# Keep an active project subtree permanently in Local Cache
bottomless pin ~/work/projects/api

# Evict clean, unpinned Chunks for a cold dataset (metadata stays intact)
bottomless evict ~/work/datasets/archive-2024

# Pre-materialize remote Chunks back into Local Cache
bottomless hydrate ~/work/datasets/archive-2024/sample.parquet

# Remove a Pin so the subtree becomes LRU-evictable again
bottomless unpin ~/work/projects/api
```

## 5. Flush and unmount cleanly

Force all staged writes, **Dirty Chunks**, and metadata `.bwal` batches to remote storage, then unmount:

```sh
bottomless flush work
bottomless unmount work
```

## 6. Restore onto another machine

On a second workstation, supply your recovery key via `BOTTOMLESS_RECOVERY_KEY` and run `bottomless restore`:

```sh
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
export BOTTOMLESS_RECOVERY_KEY="bkey1..."

bottomless restore \
  --name work \
  --remote s3://my-bottomless-storage/work \
  --s3-endpoint https://<account-id>.r2.cloudflarestorage.com \
  --s3-region auto

mkdir -p ~/work
bottomless mount work ~/work --daemon
```

`restore` verifies the manifest MAC, acquires the next monotonic **Lease** epoch (fencing the old machine into local read-only mode), replays the latest encrypted snapshot and contiguous `.bwal` logs, runs `PRAGMA quick_check`, and the subsequent `bottomless mount` starts immediately without downloading cold file **Chunks** until you read or **Hydrate** them.

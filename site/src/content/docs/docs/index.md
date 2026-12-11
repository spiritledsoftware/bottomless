---
title: Overview
description: Local-first, object-storage-backed virtual filesystem in Rust for developer workstations on macOS and Linux.
---

**Bottomless** mounts an encrypted, POSIX-compliant **Volume** backed by remote object storage (S3, Cloudflare R2, Backblaze B2, MinIO, Google Drive, or a local `file://` prefix) while keeping metadata and warm working sets on local NVMe storage.

## Why Bottomless

Developer trees (`git`, `cargo`, `npm`, language servers, IDE indexers) issue tens of thousands of `stat`, `readdir`, `open`, and small-file reads per second. Traditional cloud mounts forward metadata operations across the network or rely on fragile directory sync daemons.

Bottomless separates metadata speed from storage capacity:

- **Local SQLite metadata (`meta.db` + `local.db`)**: Directory entries, attributes, symlinks, xattrs, and **Inline Payloads** (`<= 4 KiB`) live locally on NVMe behind a 64-shard hot cache and group-commit writer.
- **Content-addressed `.bpack` Packs**: Files larger than `4 KiB` are split with FastCDC (`128 KiB`–`2 MiB`), compressed with Zstd, encrypted client-side with `XChaCha20-Poly1305`, and coalesced into immutable remote **Packs** (`16 MiB` on S3/R2/B2, `24 MiB` on Google Drive).
- **Bounded Local Cache**: A dual-guard budget enforces both a cache ceiling and a host free-space floor. Cold **Chunks** are automatically **Evicted** by LRU, while inode-anchored **Pins** guarantee active trees stay local.
- **Offline-first & single-writer Lease**: Local reads, writes, and `fsync` stay fast while offline. A monotonic **Lease** epoch prevents split-brain writes and protects every remote delete during **Pack** compaction.

## Platform support

| Platform | Filesystem Adapter | Status |
| --- | --- | --- |
| **macOS 26.4+ / 27+** | `macFUSE 5.5+` (FSKit backend) | Supported in prebuilt releases |
| **macOS 27.0+** | Native `BottomlessFS.appex` (FSKit V3 + kernel `WriteBack`) | In-tree (`macos/` + `scripts/build-macos-app.sh`) for signed Apple Developer builds |
| **Linux (`x86_64` & `aarch64`)** | Unprivileged FUSE3 (`FUSE_WRITEBACK_CACHE`, `clone_fd`, `READDIRPLUS`) | Supported in prebuilt static musl releases |

## Next steps

- [Install Bottomless](/docs/installation/) and configure macFUSE or FUSE3.
- Follow the [Quickstart](/docs/quickstart/) to initialize and mount your first **Volume**.
- Browse the [CLI Reference](/docs/reference/cli/) or [Architecture](/docs/concepts/architecture/).

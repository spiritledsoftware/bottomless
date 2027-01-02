# bottomless

Local-first, encrypted, object-storage-backed virtual filesystem for macOS and Linux developer workstations.

Mount a POSIX **Volume** backed by S3, Cloudflare R2, Backblaze B2, MinIO, Google Drive, or a local NAS without giving up local NVMe metadata speed or filling your laptop SSD. `meta.db` (SQLite WAL) and `<= 4 KiB` **Inline Payloads** stay local behind a 64-shard hot cache, while larger files split with FastCDC, compress with Zstd, encrypt client-side with XChaCha20-Poly1305, and coalesce into immutable `.bpack` **Packs** under a bounded **Local Cache**.

- **NVMe metadata speed:** `stat`, `readdir`, symlinks, xattrs, and `<= 4 KiB` **Inline Payloads** never cross the network.
- **Zero remote churn on temp builds:** Open writes stage locally behind a 2-5s debounce and 10s Packer quiet window, so an ephemeral `cargo build && rm -rf target` issues 0 remote **Pack** PUTs.
- **Bounded, deduplicated Local Cache:** Dual-guard LRU **Evict** enforces both a cache cap and a host free-space floor, inode-anchored **Pins** keep active repos local across renames, and content-addressed **Chunks** deduplicate across repos on both SSD and remote storage.
- **Zero-knowledge & offline-first:** Remote storage never sees plaintext bytes, filenames, directory trees, or plain content hashes. Local `fsync` works offline, cold **Hydrate** misses fail in `< 1 ms` with `EIO`, and a monotonic **Lease** fences stale hosts into local read-only (`EROFS`).
- **Post-quantum ready at rest and in transit:** Everything stored on disk or remotely uses 256-bit symmetric crypto (`XChaCha20-Poly1305`, keyed `BLAKE3`, `Argon2id`) with zero asymmetric primitives. Outbound HTTPS enforces TLS 1.3 minimum over `aws-lc-rs` and prefers hybrid `X25519MLKEM768` key exchange, with opt-in `--tls-policy strict-pq` (or `BOTTOMLESS_TLS_POLICY=strict-pq`) to forbid classical fallback.

**Current status (`v0.5.0`):** Single-writer per **Volume** by design (see [ADR-0001](docs/adr/0001-single-host-local-first-fencing-lease.md)). Supports macOS `26.4+`/`27+` (`macFUSE 5.5+` FSKit, plus an in-tree native macOS 27 FSKit V3 `.appex`) and unprivileged Linux FUSE3. Windows seams (`Vfs`, `KeyStore`, `RemoteStore`) are in-tree and tracked for a future release.

Documentation: **[bottomless.spiritledsoftware.com](https://bottomless.spiritledsoftware.com)**

---

## Install

### With your coding agent

Paste this prompt into Claude Code, Codex, or any coding agent:

```text
Follow the instructions at https://bottomless.spiritledsoftware.com/install-bottomless/SKILL.md to install and set up bottomless.
```

Your agent installs `bottomless`, runs `bottomless doctor` to verify macFUSE or FUSE3, guides you through configuring your storage provider and saving your `bkey1...` recovery key, verifies an end-to-end mount, and optionally sets up `launchd` or `systemd --user`.

### Shell installer (macOS & Linux)

```sh
curl -fsSL https://bottomless.spiritledsoftware.com/install.sh | bash
```

### Homebrew (macOS & Linux)

```sh
brew install spiritledsoftware/tap/bottomless
```

### From source (Rust 2024)

```sh
cargo install --git https://github.com/spiritledsoftware/bottomless bottomless-cli
```

### Upgrading

```sh
bottomless upgrade          # upgrade to the latest release (delegates to brew / cargo where applicable)
bottomless upgrade --check  # check if a newer release is available without modifying anything
```

Pass `--version vX.Y.Z` to install a specific release tag (standalone or Cargo installs; Homebrew tracks the latest tap formula), `--from-release` to replace a Cargo-installed binary directly from a verified GitHub Release tarball, or `--json` for machine-readable output.

### Platform prerequisites

- **macOS (`26.4+` / `27+`):** Install [macFUSE](https://macfuse.github.io/) `5.5+` (`brew install --cask macfuse`) and enable its File System Extension in **System Settings → General → Login Items & Extensions → File System Extensions**. *(A native macOS 27.0+ FSKit V3 `.appex` host app is also in-tree under `macos/` and `scripts/build-macos-app.sh` for signed Apple Developer builds.)*
- **Linux:** Install FUSE3 (`sudo apt-get install fuse3` on Debian/Ubuntu, `fuse3` on Fedora/Arch) for unprivileged mounts via `fusermount3`.

Verify your host setup:

```sh
bottomless doctor
```

---

## Quickstart

Or run the guided interactive wizard (`bottomless setup`) to verify prerequisites, authenticate, initialize, and mount in one flow.

Initialize a **Volume** backed by any S3-compatible prefix (or `b2://`, `gdrive://`, `file://`):

```sh
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."

bottomless init \
  --name work \
  --remote s3://my-bottomless-storage/work \
  --s3-endpoint https://<account-id>.r2.cloudflarestorage.com \
  --s3-region auto
```

Save the printed `bkey1...` recovery key in your password manager. It is the only way to recover the **Volume** on a new machine.

Mount it as a background daemon (creates the leaf mountpoint automatically when its parent exists):

```sh
bottomless mount work ~/work --daemon
```

Check live cache and replication state, **Pin** active trees, **Evict** cold data (accepts `<volume> <path>` or a mounted host path directly), or force a durable flush:

```sh
bottomless status work
bottomless pin ~/work/projects/active
bottomless evict ~/work/datasets/cold
bottomless hydrate ~/work/datasets/cold/sample.parquet
bottomless flush work
bottomless unmount work
```

Install auto-mount at login (`launchd` on macOS or `systemd --user` on Linux):

```sh
bottomless service install work ~/work
bottomless service status work
```

Restore the same **Volume** onto another workstation (acquiring the next monotonic **Lease** epoch):

```sh
BOTTOMLESS_RECOVERY_KEY="bkey1..." bottomless restore \
  --name work \
  --remote s3://my-bottomless-storage/work \
  --s3-endpoint https://<account-id>.r2.cloudflarestorage.com \
  --s3-region auto
```

---

## How it works

| Layer | Design |
| --- | --- |
| **Local metadata** | Split SQLite WAL databases (`meta.db` replicated, `local.db` host-local) fronted by a 64-shard in-memory hot cache and group-commit writer. |
| **Hybrid storage** | Files `<= 4 KiB` live as **Inline Payloads** in `meta.db`; larger files are content-addressed with FastCDC (`128 KiB` to `2 MiB`), compressed with Zstd, and coalesced into `.bpack` **Packs**. |
| **Client-side encryption & PQ TLS** | Day-one 256-bit symmetric `XChaCha20-Poly1305` with contextual AAD and keyed `BLAKE3` `ChunkId` derivation (zero asymmetric crypto at rest). Outbound HTTPS enforces TLS 1.3 with hybrid `X25519MLKEM768` preferred and opt-in `strict-pq` mode. |
| **Bounded Local Cache** | Dual-guard budget (cache cap + host free-space floor) with 8-shard `128 MiB` RAM `Chunk` cache, content-addressed cross-repo SSD deduplication, FD cache, LRU **Evict**, and inode-anchored **Pin** refcounting. |
| **Single-writer Lease** | Monotonic fencing epochs (`meta/leases/`) prevent split-brain writes and guard every remote `DELETE` during 6-step **Pack** compaction and orphan sweeps. |
| **Offline-first** | Local reads/writes and `fsync` stay fast while offline; a transport-only circuit breaker fails uncached remote **Hydrate** misses immediately and resumes `.bwal`/`.bsnap` replication on reconnect. |
| **Daemon & services** | `bottomless mount --daemon`, guided `bottomless setup`, and `bottomless service install/uninstall/status/template` for `launchd` (macOS) and `systemd --user` (Linux). |

---

## Storage providers

- **S3-compatible (`s3://`):** AWS S3, Cloudflare R2, MinIO, Tigris, Wasabi (`--s3-endpoint`, `--s3-region`)
- **Backblaze B2 (`b2://`):** S3-compatible endpoint auto-synthesis with `if_not_exists` disabled
- **Google Drive (`gdrive://`):** Direct Drive v3 client with OAuth2 PKCE (`bottomless auth gdrive` using the official built-in Desktop client in release binaries or BYO `--client-id`/`--client-secret`), persistent ID caching, and two-lane AIMD rate limiting
- **Local filesystem (`file://`):** Direct POSIX `pread` + Pack FD caching for local testing, NAS targets, or CI

---

## Documentation & architecture

- **User docs:** [bottomless.spiritledsoftware.com/docs/](https://bottomless.spiritledsoftware.com/docs/)
- **System design:** [docs/DESIGN.md](docs/DESIGN.md)
- **Canonical glossary:** [GLOSSARY.md](GLOSSARY.md)
- **Architecture Decision Records:** [docs/adr/](docs/adr/) (`0001`–`0002`, `0004`–`0013`; 12 ADRs)
- **Primary-source OS/API research:** [docs/research/](docs/research/)

---

## Security & license

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

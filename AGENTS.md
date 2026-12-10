# Bottomless

Local-first, object-storage-backed virtual filesystem in Rust for macOS and Linux (designed with Windows seams from day one).

## Architecture & Navigation

- **System design:** `docs/DESIGN.md`
- **Canonical vocabulary (mandatory; avoid listed `_Avoid_` terms):** `GLOSSARY.md`
- **Architecture decisions:** `docs/adr/0001`–`0009`
- **Primary-source API/OS research:** `docs/research/`
- **Workspace crates:**
  - `crates/bottomless-core` — crypto/KDF, SQLite (`meta.db` + `local.db`), hot cache, `LocalVfs`, chunking/cache/packing/replication, and the 4 explicit seams (`Vfs`, `RemoteStore`, `KeyStore`, `Clock`).
  - `crates/bottomless-fuse` — `fuser` mount adapter (Linux FUSE3 + macOS macFUSE `5.5+` FSKit via `MFMount.framework`).
  - `crates/bottomless-cli` — `bottomless` CLI binary and local IPC client.

## Verified Platform & Dependency Gotchas

- **SQLite (`meta.db`):** Bundled `rusqlite` with `journal_mode = WAL`, `wal_autocheckpoint = 0`, `SQLITE_FCNTL_PERSIST_WAL = 1`, `foreign_keys = OFF`, `cache_size = -65536` (writer) / `-4096` (read-only pool), `mmap_size = 268435456`. Default Volume data dir is `<data_root>/volumes/<name>/` (never `~/Library/Caches` on macOS).
- **Linux `keyring`:** Use pure-Rust `async-secret-service` + `async-io` + `crypto-rust` (not `sync-secret-service`, which fails Ubuntu CI without `libdbus-1-dev`, and not `tokio`, which deadlocks main-thread calls).
- **Pinned `fuser`:** `cberner/fuser` rev `5654258d7f9ce3883ad2cb30063de732384252b3` (`default = []`, zero `libfuse` C library dep). On macOS, `MFMount.framework` is loaded from `/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount`; macOS `< 27` requires `SessionACL::All`.
- **Linux `FUSE_WRITEBACK_CACHE`:** Strip `OpenFlags::APPEND` on `open`/`create` (kernel flushes dirty pages from offset 0), preserve kernel-driven `mtime` on `FUSE_WRITE_CACHE` flushes serialized against `setattr`, and remap seeded `(0, 0)` owner to mounting `(euid, egid)` under `DefaultPermissions`.
- **`.bpack` codec & coalescing Packer:** `crates/bottomless-core/src/bpack.rs` (`zstd` 0.13 + `uuid` v7, 71 B Chunk AAD, 42 B Footer AAD, bounded `<= 2 MiB` decompression) and `crates/bottomless-core/src/packer.rs` (immutable retry buffers, `10s`/`60s`/`pack_target`/`50%` backpressure policy, per-`pending_generation` promotion, mount-time `local_chunks` reconciliation). Reusable `FaultInjectingRemoteStore` lives in `crates/bottomless-core/src/remote.rs`.

## Agent skills

### Issue tracker

GitHub Issues in `spiritledsoftware/bottomless` (via `gh`). See `docs/agents/issue-tracker.md`.

### Code host

GitHub, via `origin`. See `docs/agents/code-host.md`.

### Triage labels

Canonical triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context (`GLOSSARY.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.

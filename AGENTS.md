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
- **OpenDAL `0.60.0` cloud backends & two-lane HTTP limiter:** `opendal` uses `default-features = false` with `services-s3`, `services-gdrive`, `http-transport-reqwest` (`rustls`), `executors-tokio`, and `reqsign-rustcrypto` (pure-Rust, zero OpenSSL C dep; upgraded from `0.59.5` because `reqsign-core 3.3.1` was yanked). Call `ensure_opendal_defaults()` (`opendal::install_default()`) once, attach custom transports via `Operator::with_context(OperationContext::new().with_http_transport(HttpTransporter::new(...)))`, and note `Capability::write_with_if_not_exists()` is a method. `PriorityHttpTransport` enforces foreground-over-background preemption (`8 req/s` for Drive) and `OpenDalRemoteStore` auto-latches `if_not_exists` off on HTTP `501`.
- **Universal immutable-epoch `Lease` & Google Drive OAuth2:** `crates/bottomless-core/src/lease.rs` (`acquire_next_epoch`, `verify_lease_uncached`, `verify_lease_for_upload`, `LeaseManager::fenced_flag()`, durable `local.db` `lease_fenced = 1`) and `crates/bottomless-core/src/gdrive_auth.rs` (PKCE `S256`, loopback redirect, `KeyStore`-only credentials, `invalid_grant` surfacing).
- **Hydration, dual-guard LRU eviction & offline circuit breaker:** `crates/bottomless-core/src/{space_manager.rs,evictor.rs,hydrate.rs,circuit_breaker.rs}` (lock-free byte counters + amortized `statvfs`, `fd_cache.evict` before `unlink` + `open_chunk_refs`, detached `singleflight` Range-GET + same-`Pack` coalesced prefetch, transport-only `Closed`/`Open`/`HalfOpen` breaker).
- **Inode-anchored `Pin` refcounting & Unix stream socket IPC:** `crates/bottomless-core/src/{pin.rs,ipc.rs}` (`inodes.pin_count` + `0 <-> >0` `chunks.pinned_refcount`, `1,024`-edge inline / `2,000`-inode `PinPropagator` with `Evictor` pause, dual-guard `Pin` budget admission, `< 104 B` `0700`/`0600` NDJSON IPC with `getpeereid`/`SO_PEERCRED` peer UID check and disconnect cancellation).
- **6-step `Pack` GC, epoch-safe orphan sweep & integrity audit:** `crates/bottomless-core/src/{gc.rs,verify.rs}` (`PackGc` in-memory repack with zero `Local Cache` LRU pollution, Step 3->4->5->6 crash recovery, retained-snapshot barrier, uncached `verify_lease()` before every `DELETE`, and `verify_volume` MAC/Lease/`HEAD`/`--full` AEAD+BLAKE3 scan).
- **Encrypted SQLite WAL/snapshot replication & crash-safe `restore`:** `crates/bottomless-core/src/replicator.rs` (`fdatasync(meta.db-wal)` before reading, LE/BE SQLite WAL parser ignoring uncommitted trailing frames, page-deduplicated `.bwal` + 1 MiB AEAD-framed `.bsnap` with 66 B contextual AAD, `32 MiB`/`6h` online & `64 MiB` offline crash-safe checkpoints retaining 2 complete generations via `delete_batch_checked`) and `crates/bottomless-core/src/restore.rs` (`restore_volume`, `PRAGMA quick_check`, single-transaction `restore_reconcile`).
- **SQLite `checkpoint_guard` barrier:** `MetaStore::checkpoint_truncate_quiesced()` acquires an exclusive `RwLock` across `ReadPool` on the dedicated writer thread before `PRAGMA wal_checkpoint(TRUNCATE)` and strictly asserts `busy == 0 && log == checkpointed`; `needs_full_snapshot = 1` is always persisted to `local.db` (`synchronous = FULL`) before touching `meta.db-wal` and cleared only after `.manifest.json.enc` lands remotely.
- **Daemon mode, service templates, E2E & benchmarks:** `bottomless mount --daemon` (detached `setsid` re-exec via `--daemon-child` with `0700`/`0600` log and IPC readiness polling), `bottomless service template` + `contrib/{launchd,systemd}/`, `crates/bottomless-cli/tests/developer_e2e.rs`, `crates/bottomless-core/benches/core_benchmarks.rs`, and `scripts/bench_fuse.sh`.

## Agent skills

### Issue tracker

GitHub Issues in `spiritledsoftware/bottomless` (via `gh`). See `docs/agents/issue-tracker.md`.

### Code host

GitHub, via `origin`. See `docs/agents/code-host.md`.

### Triage labels

Canonical triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context (`GLOSSARY.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.

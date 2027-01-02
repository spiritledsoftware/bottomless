# Bottomless

Local-first, object-storage-backed virtual filesystem in Rust for macOS and Linux (designed with Windows seams from day one).

## Architecture & Navigation

- **System design:** `docs/DESIGN.md`
- **Canonical vocabulary (mandatory; avoid listed `_Avoid_` terms):** `GLOSSARY.md`
- **Architecture decisions:** `docs/adr/0001`–`0002`, `0004`–`0013`
- **Primary-source API/OS research:** `docs/research/`
- **Workspace crates:**
  - `crates/bottomless-core` — crypto/KDF, SQLite (`meta.db` + `local.db`), hot cache, `LocalVfs`, chunking/cache/packing/replication, and the 4 explicit seams (`Vfs`, `RemoteStore`, `KeyStore`, `Clock`).
  - `crates/bottomless-fuse` — in-house zero-external-FUSE-dep mount adapter (Linux FUSE3 `/dev/fuse` + macOS macFUSE `5.5+` FSKit via `MFMount.framework`, `docs/adr/0012-in-house-fuse3-and-mfmount-adapter.md`).
  - `crates/bottomless-fskit-ffi` & `macos/` — native macOS 27.0+ FSKit V3 `.appex` (`BottomlessFS.appex`) with `FSVolumeDataCacheHandler` `WriteBack` caching (`docs/adr/0010`–`0011`, `docs/research/0003-macos-fskit-and-fileprovider-appex.md`, assembled via `scripts/build-macos-app.sh`).
  - `crates/bottomless-cli` — `bottomless` CLI binary and local IPC client.

## Verified Platform & Dependency Gotchas

- **SQLite (`meta.db`):** Bundled `rusqlite` with `journal_mode = WAL`, `wal_autocheckpoint = 0`, `SQLITE_FCNTL_PERSIST_WAL = 1`, `foreign_keys = OFF`, `cache_size = -65536` (writer) / `-4096` (read-only pool), `mmap_size = 268435456`. Default Volume data dir is `<data_root>/volumes/<name>/` (never `~/Library/Caches` on macOS).
- **Linux `keyring`:** Use `keyring` v4 `v1` feature (`zbus-secret-service-keyring-store` with pure-Rust `crypto-rust` + `zbus` `async-io`, not `dbus-secret-service-keyring-store` / `libdbus-1-dev` and not `tokio`, which deadlocks main-thread calls).
- **In-house FUSE3 + `MFMount.framework` (`crates/bottomless-fuse`, ADR-0012):** Always-compiled dual `Linux`/`Darwin` wire codecs (`src/wire.rs`) with zero external FUSE or `libfuse` C library deps. On macOS, `MFMount.framework` is loaded via `dlopen(..., RTLD_NOW)` from `/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount` with zero-copy `FUSE_DARWIN_REPLY_BUF` (`fuse_reply_buf_out`); macOS `< 27` requires `SessionAcl::All` (`allow_other`). On Linux, supports direct `mount(2)` (root) + `fusermount3`/`fusermount` `SCM_RIGHTS`, per-worker `FUSE_DEV_IOC_CLONE` with per-queue `Arc<OwnedFd>` reply affinity, and `FUSE_WRITEBACK_CACHE`.
- **Linux `FUSE_WRITEBACK_CACHE`:** Strip `OpenFlags::APPEND` on `open`/`create` (kernel flushes dirty pages from offset 0), preserve kernel-driven `mtime` on `FUSE_WRITE_CACHE` flushes serialized against `setattr`, and remap seeded `(0, 0)` owner to mounting `(euid, egid)` under `DefaultPermissions`.
- **`.bpack` codec & coalescing Packer:** `crates/bottomless-core/src/bpack.rs` (`zstd` 0.14 + `uuid` v7, 71 B Chunk AAD, 42 B Footer AAD, bounded `<= 2 MiB` decompression) and `crates/bottomless-core/src/packer.rs` (immutable retry buffers, `10s`/`60s`/`pack_target`/`50%` backpressure policy, per-`pending_generation` promotion, mount-time `local_chunks` reconciliation). Reusable `FaultInjectingRemoteStore` lives in `crates/bottomless-core/src/remote.rs`.
- **Cloud backends, direct Google Drive v3 & two-lane AIMD HTTP limiter:** `opendal` (`0.60.0`, `default-features = false` with `services-s3`, `http-transport-reqwest` `rustls`, `executors-tokio`, `reqsign-rustcrypto`) backs S3/B2/memory with a tuned HTTP/2 `reqwest` client (`4 MiB` stream / `32 MiB` conn window, `tcp_nodelay`), `crates/bottomless-core/src/gdrive_direct.rs` implements a persistent-ID-cached direct Google Drive v3 client (1-RTT multipart `<= 5 MiB`, 2-RTT single-PUT resumable `> 5 MiB`), and `file://` uses direct POSIX `pread` + Pack FD caching. `PriorityHttpTransport` enforces foreground-over-background preemption with a quota-weighted adaptive AIMD limiter (`4,800` Drive quota-units/s sustained ceiling, `3,200`-unit burst, `+4%/s` recovery, halving on `429`/`403` rate-limit or `backendError`), and `OpenDalRemoteStore` auto-latches `if_not_exists` off on HTTP `501`.
- **Post-quantum TLS 1.3 hardening (`crates/bottomless-core/src/tls.rs`, ADR-0013):** All outbound HTTPS clients (`remote.rs`, `gdrive_auth.rs`, `bottomless-cli/src/upgrade.rs`) share `tls.rs`, enforcing TLS 1.3 minimum (no TLS 1.2 downgrade) with an explicitly pinned `rustls` `aws-lc-rs` `CryptoProvider` (**never replace `aws-lc-rs` with `ring`**, which lacks ML-KEM). Default `TlsPolicy::PreferPq` offers `X25519MLKEM768` first (then `SECP256R1MLKEM768`) with classical TLS 1.3 fallback; opt-in `TlsPolicy::StrictPq` (`--tls-policy strict-pq`, `BOTTOMLESS_TLS_POLICY=strict-pq`, or `tls_policy = "strict-pq"` in `config.toml`) forbids classical fallback.
- **High-throughput local & FUSE fast paths:** `HotCache` uses zero-alloc dentry lookups, read-lock fast paths, and 64-shard extent/inline/symlink/dir caches; `LocalCache` layers an 8-shard `128 MiB` RAM `ChunkDataCache` (evicted strictly before `unlink`), 256-bucket bitmap, and `synchronous = NORMAL` for rebuildable `local_chunks`/`active_write_files` (with `FULL` bracketed around `local_state` mutations); `bpack.rs` parallelizes Zstd+AEAD across cores with thread-local Zstd contexts; `Packer` pipelines concurrent multi-Pack uploads with zero-copy `Bytes`; `Hydrator` batches IPC `hydrate` missing-Chunk requests up to `16 MiB` (128 chunks) and coalesces same-`Pack` Range-GETs/read-around up to `min(backend pack_target + 64 KiB framing headroom, read_around_max_span_bytes)` (default `read_around_max_span_bytes = 24 MiB`; `8 MiB` local, `16 MiB` S3/B2, `24 MiB` Drive).
- **Universal immutable-epoch `Lease` & Google Drive OAuth2:** `crates/bottomless-core/src/lease.rs` (`acquire_next_epoch`, `verify_lease_uncached`, `verify_lease_for_upload`, `LeaseManager::fenced_flag()`, durable `local.db` `lease_fenced = 1`) and `crates/bottomless-core/src/gdrive_auth.rs` (PKCE `S256`, loopback redirect, `KeyStore`-only credentials, `invalid_grant` surfacing).
- **Hydration, dual-guard LRU eviction & offline circuit breaker:** `crates/bottomless-core/src/{space_manager.rs,evictor.rs,hydrate.rs,circuit_breaker.rs}` (lock-free byte counters + amortized `statvfs`, `fd_cache.evict` before `unlink` + `open_chunk_refs`, detached `singleflight` Range-GET + same-`Pack` coalesced prefetch, transport-only `Closed`/`Open`/`HalfOpen` breaker).
- **Inode-anchored `Pin` refcounting & Unix stream socket IPC:** `crates/bottomless-core/src/{pin.rs,ipc.rs}` (`inodes.pin_count` + `0 <-> >0` `chunks.pinned_refcount`, `1,024`-edge inline / `2,000`-inode `PinPropagator` with `Evictor` pause, dual-guard `Pin` budget admission, `< 104 B` `0700`/`0600` NDJSON IPC with `getpeereid`/`SO_PEERCRED` peer UID check and disconnect cancellation).
- **6-step `Pack` GC, epoch-safe orphan sweep & integrity audit:** `crates/bottomless-core/src/{gc.rs,verify.rs}` (`PackGc` in-memory repack with zero `Local Cache` LRU pollution, Step 3->4->5->6 crash recovery, retained-snapshot barrier, uncached `verify_lease()` before every 64-path `DELETE` stride (`delete_batch_checked`), and `verify_volume` MAC/Lease/remote `Pack` existence (single `list("packs/")` for `> 2` Packs, per-`Pack` `exists()`/`HEAD` fallback)/`--full` AEAD+BLAKE3 scan).
- **Encrypted SQLite WAL/snapshot replication & crash-safe `restore`:** `crates/bottomless-core/src/replicator.rs` (`fdatasync(meta.db-wal)` before reading, LE/BE SQLite WAL parser ignoring uncommitted trailing frames, page-deduplicated `.bwal` + 1 MiB AEAD-framed `.bsnap` with 66 B contextual AAD, `32 MiB` online WAL, `6h` active-Volume online & `64 MiB` offline crash-safe checkpoints retaining 2 complete generations via `delete_batch_checked`) and `crates/bottomless-core/src/restore.rs` (`restore_volume`, `PRAGMA quick_check`, single-transaction `restore_reconcile`).
- **SQLite `checkpoint_guard` barrier:** `MetaStore::checkpoint_truncate_quiesced()` acquires an exclusive `RwLock` across `ReadPool` on the dedicated writer thread before `PRAGMA wal_checkpoint(TRUNCATE)` and strictly asserts `busy == 0 && log == checkpointed`; `needs_full_snapshot = 1` is always persisted to `local.db` (`synchronous = FULL`) before touching `meta.db-wal` and cleared only after `.manifest.json.enc` lands remotely.
- **Daemon mode, service templates, E2E & benchmarks:** `bottomless mount --daemon` (detached `setsid` re-exec via `--daemon-child` with `0700`/`0600` log and IPC readiness polling), `bottomless service template` + `contrib/{launchd,systemd}/`, `crates/bottomless-cli/tests/developer_e2e.rs`, `crates/bottomless-core/benches/core_benchmarks.rs`, and `scripts/bench_fuse.sh`.

## Testing

Every test must earn its keep — **when in doubt, throw it out.**

- **Write tests only for high-risk invariants:** security/crypto/AEAD/checksum boundaries, silent data loss or corruption, crash recovery, Lease fencing, concurrency races, unsafe/FFI/binary-wire ABI layouts, and real end-to-end flows.
- **Test through real seams:** exercise real SQLite/VFS/wire/OS boundaries rather than hand-rolled mock HTTP servers, stub transports, or white-box assertions on internal helpers and data structures.
- **Skip low-value coverage:** leave out tests for constants, getters, defaults, error-mapping match tables, flag/option/CLI/template string formatting, third-party crate guarantees, tunable heuristics, and narrow cases already subsumed by an integration or E2E test.
- **Fast local test runs:** crypto, hashing, compression, and CDC dependencies are compiled at `opt-level = 3` in `[profile.dev.package.*]`. Prefer `cargo nextest run -p <crate> --test <target>` (configured in `.config/nextest.toml` with parallel execution and hang timeouts) when running targeted test suites locally.

## Agent skills

### Issue tracker

GitHub Issues in `spiritledsoftware/bottomless` (via `gh`). See `docs/agents/issue-tracker.md`.

### Code host

GitHub, via `origin`. See `docs/agents/code-host.md`.

### Triage labels

Canonical triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context (`GLOSSARY.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.

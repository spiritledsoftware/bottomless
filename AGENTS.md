# Bottomless

Local-first, object-storage-backed virtual filesystem in Rust for macOS and Linux (designed with Windows seams from day one). System design: `docs/DESIGN.md`; canonical vocabulary: `GLOSSARY.md` (avoid its `_Avoid_` terms); decisions: `docs/adr/` (`0001`–`0002`, `0004`–`0013`); research: `docs/research/`. Crate map and subsystem internals: `docs/agents/internals.md` (read when modifying crates, `.bpack`/Packer/AIMD/Drive, Hydrator/Evictor/Pin/IPC, Pack GC/verify, WAL replication/restore, FSKit, or daemon/service/benchmarks).

## Verified platform & dependency gotchas

- **SQLite (`meta.db`):** bundled `rusqlite`, `journal_mode = WAL`, `wal_autocheckpoint = 0`, `SQLITE_FCNTL_PERSIST_WAL = 1`, `foreign_keys = OFF`, `cache_size = -65536` (writer) / `-4096` (read-only pool), `mmap_size = 268435456`; default Volume data dir is `<data_root>/volumes/<name>/` (never `~/Library/Caches` on macOS). `MetaStore::checkpoint_truncate_quiesced()` takes an exclusive `ReadPool` barrier on the writer thread before `wal_checkpoint(TRUNCATE)`, asserting `busy == 0 && log == checkpointed`; `needs_full_snapshot = 1` is persisted to `local.db` (`synchronous = FULL`) before touching `meta.db-wal` and cleared only after `.manifest.json.enc` lands.
- **Linux `keyring`:** `keyring` v4 `v1` feature (`zbus-secret-service-keyring-store`, pure-Rust `crypto-rust` + `zbus` `async-io`) — not `dbus-secret-service-keyring-store`/`libdbus-1-dev` and not `tokio`, which deadlocks main-thread calls.
- **TLS (ADR-0013):** all outbound HTTPS shares `crates/bottomless-core/src/tls.rs`, TLS 1.3 minimum, pinned `rustls` `aws-lc-rs` provider (**never replace `aws-lc-rs` with `ring`**, which lacks ML-KEM); `TlsPolicy::PreferPq` default, opt-in `StrictPq` (`--tls-policy strict-pq`, `BOTTOMLESS_TLS_POLICY=strict-pq`, `tls_policy = "strict-pq"` in `config.toml`).
- **In-house FUSE3 + `MFMount.framework` (ADR-0012):** zero external FUSE/`libfuse` deps; macOS `dlopen(..., RTLD_NOW)` of `MFMount.framework`, zero-copy `FUSE_DARWIN_REPLY_BUF`, `SessionAcl::All` (`allow_other`) on `< 27`; Linux direct `mount(2)` + `fusermount3`, per-queue `FUSE_DEV_IOC_CLONE` reply affinity, `FUSE_WRITEBACK_CACHE`: strip `OpenFlags::APPEND` on `open`/`create`, preserve kernel `mtime` on `FUSE_WRITE_CACHE` serialized against `setattr`, remap seeded `(0, 0)` owner under `DefaultPermissions`.
- **Evict / GC / replication invariants:** never pollute `Local Cache` LRU outside `Evictor` (`ChunkDataCache`/`fd_cache` evicted strictly before `unlink`; `PackGc` repacks avoid `Local Cache` LRU); call uncached `verify_lease()` before every 64-path `delete_batch_checked` stride; keep `local_chunks`/`active_write_files` on `synchronous = NORMAL`, `FULL` bracketed around `local_state` mutations. Details: `docs/agents/internals.md`.

## Testing

Every test must earn its keep — **when in doubt, throw it out.**

- Tests only for high-risk invariants: security/crypto/AEAD/checksum boundaries, silent data loss/corruption, crash recovery, Lease fencing, concurrency races, unsafe/FFI/binary-wire ABI layouts, real end-to-end flows.
- Test through real SQLite/VFS/wire/OS seams, not hand-rolled mock HTTP servers, stubs, or white-box assertions; skip constants, getters, defaults, error-mapping tables, flag/CLI/template formatting, third-party crate guarantees, tunable heuristics, and narrow cases already covered by integration/E2E.
- Fast local runs: crypto/hashing/compression/CDC deps build at `opt-level = 3` in `[profile.dev.package.*]`; prefer `cargo nextest run -p <crate> --test <target>` (`.config/nextest.toml`, parallel + hang timeouts).

## Agent skills

### Issue tracker

GitHub Issues in `spiritledsoftware/bottomless` (via `gh`). See `docs/agents/issue-tracker.md`.

### Code host

GitHub, via `origin`. See `docs/agents/code-host.md`.

### Triage labels

Canonical triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context (`GLOSSARY.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.

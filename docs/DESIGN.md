# Bottomless — v1 System Design

> Canonical terminology lives in [GLOSSARY.md](../GLOSSARY.md). Architectural rationales live in [docs/adr/](./adr/). Primary-source API/OS verifications live in [docs/research/](./research/).

## 1. Goals, Target Platforms & Scope

- **Goal:** A local-first, object-storage-backed virtual filesystem in Rust giving developer workstations near-local NVMe metadata and warm I/O speed with effectively unlimited remote capacity and bounded local disk usage.
- **v1 Target Platforms:** **macOS (`26.4+`/`27+`: in-tree native FSKit V3 `.appex` on `27.0+` plus macFUSE `5.5+` FSKit backend via `bottomless-fuse`)** and **Linux (unprivileged FUSE3)**, with platform-neutral seams designed with **Windows** in mind from day one.
- **v1 Workloads:** Active developer trees (`git`, `cargo`, `node_modules`, IDE indexing/builds) plus cold repos, datasets, and archives.
- **Deferred (tracked as GitHub Issues in `spiritledsoftware/bottomless`):**
  1. Windows mount adapter (`WinFsp` / `CfApi` — not `ProjFS`, which cannot dehydrate modified files — plus named-pipe IPC and Credential Manager)
  2. Opt-in privileged / read-only Linux `FUSE_PASSTHROUGH`
  3. Live random-write disk image support (Docker/VM `.img`/`.qcow2`, fixed-block extent mode)
  4. Multi-host sequential `Lease` handoff (with advisory heartbeats) & read-only secondary mounts
  5. Additional OpenDAL `RemoteStore` backends (SFTP, OneDrive, WebDAV, Dropbox)
  6. Point-in-time `Volume` snapshots & soft-delete trash retention
  7. Zero-copy in-Volume `copy_file_range` (`O(1)` extent cloning)

---

## 2. Workspace Structure & Module Seams

Four workspace crates with explicit seams only where real adapters vary:

- **`bottomless-core`**: Volume lifecycle, SQLite metadata + hot cache, crypto & `.bpack` codec, FastCDC + coalescing Packer, `Local Cache` + dual-guard eviction + `singleflight` `Hydrate`, metadata WAL/snapshot replicator + `restore`, `Pack` GC/compaction, local advisory lock table (`flock` + POSIX byte-range locks), and platform-neutral `Vfs` operations.
  - **Explicit seams:**
    - `Vfs` — platform-neutral inode/dentry/file/lock operations (OS-agnostic identity types, platform-neutral `inodes.flags` bitmask, Volume-level `case_policy`, strict UTF-8 filename validation returning `EILSEQ`/`EINVAL` on non-UTF-8 or `\0`/`/`).
    - `RemoteStore` — backed by Apache OpenDAL (`opendal`) for S3-compatible (R2, B2, AWS S3, MinIO) and In-Memory, plus a direct POSIX `pread` backend for Local FS (`file://`) and a direct Google Drive API v3 client (`gdrive_direct.rs`) using OpenDAL's HTTP transport layer and `PriorityHttpTransport`.
    - `KeyStore` — OS keychain (`keyring`: macOS Keychain / Linux Secret Service / Windows Credential Manager), headless Argon2id-encrypted keyfile or `BOTTOMLESS_RECOVERY_KEY` env var, and In-Memory for tests.
- **`bottomless-fuse`**: In-house zero-external-FUSE-dependency mount adapter for Linux FUSE3 (`/dev/fuse` + `fusermount3`/direct `mount(2)`) and macOS macFUSE `5.5+` FSKit (`MFMount.framework` via `dlopen`; ADR-0012), mapping onto `bottomless-core`'s `Vfs` interface.
- **`bottomless-cli`**: `bottomless` binary (`init`, `setup`, `auth gdrive`, `mount`, `unmount`, `status`, `pin`/`unpin`, `hydrate`/`evict`, `flush`, `gc`, `verify`, `restore`, `service`, `doctor`, `upgrade`, `redirect`, `fsmonitor`), foreground/daemon runner (`launchd` / `systemd --user` templates), and local IPC control plane.
- **`bottomless-fskit-ffi`**: C-ABI staticlib bridging `bottomless-core` to the native macOS FSKit V3 `.appex` (ADR-0010/0011).

---

## 3. Metadata Architecture (`meta.db` + `local.db` + Hot Cache)

SQLite (`rusqlite`, bundled) is split into two WAL-mode databases so host-local cache churn never pollutes remote WAL replication and `bottomless restore` never inherits stale local state.

### 3.1 `meta.db` (replicated `Volume` metadata)

- `volume_meta (id=1, volume_id, format_version, case_policy IN ('sensitive','insensitive'), next_inode, next_dentry_cookie, created_at_ns)`
- `inodes (inode PK, kind, mode, uid, gid, nlink, size, committed_size, committed_mtime_ns, committed_storage_kind, ever_committed, has_pending, pending_size, pending_mtime_ns, pending_generation, write_generation, atime_ns, mtime_ns, ctime_ns, crtime_ns, flags, pin_count, generation)`
  - Inode `1` is `/`. `flags` is a platform-neutral bitmask (`READONLY`, `HIDDEN`, `SYSTEM`, `ARCHIVE`, `IMMUTABLE`).
  - Open-unlinked inodes keep `nlink = 0` until the last open handle closes (swept on mount crash recovery and `restore_reconcile`); they are **never** sealed or uploaded to remote `Packs`.
- `dentries (cookie INTEGER PRIMARY KEY, parent_inode, name, name_folded, child_inode, child_kind)`
  - `cookie` is allocated from a strictly monotonic counter (`next_dentry_cookie`) so `readdir(offset)` (`cookie > offset`) is immune to `VACUUM` renumbering and delete-last-entry reuse.
  - `UNIQUE (parent_inode, name_folded)`: `name_folded` applies **NFC normalization** (plus Unicode simple case-folding when `case_policy = 'insensitive'`), preventing macOS NFD vs. Linux NFC duplicates while preserving original `name`. Indexed on `(parent_inode, cookie)` and `(child_inode)`.
- `inline_payloads (inode PK, data BLOB)` (`<= 4096 B`; separate table so `stat`/`readdir` scans avoid paging payloads).
- `symlinks (inode PK, target BLOB)`
- `xattrs (inode, name, value, PK(inode, name)) WITHOUT ROWID`
- `file_extents (inode, logical_offset, length, chunk_id NULL, chunk_offset, PK(inode, logical_offset)) WITHOUT ROWID` — `chunk_id IS NULL` represents a sparse zero hole; **invariant:** every non-null `chunk_id` has `chunks.pack_id IS NOT NULL` (remotely durable).
- `pending_file_extents (inode, pending_generation, logical_offset, length, chunk_id NULL, chunk_offset, PK(inode, pending_generation, logical_offset)) WITHOUT ROWID` (indexed on `chunk_id`) — locally sealed `> 4 KiB` extents for inodes with `has_pending = 1`, tagged by `pending_generation` so packed prefix/earlier generations promote cleanly even under continuous appends.
- `chunks (chunk_id PK, raw_len, refcount, pinned_refcount, pack_id, pack_offset, pack_enc_len, compression) WITHOUT ROWID` — partial indexes on `pack_id IS NULL` (dirty) and `pack_id IS NOT NULL` (packed).
- `packs (pack_id PK, created_epoch, total_bytes, payload_raw_bytes, live_raw_bytes, live_chunks, state, created_at_ns, cutover_commit_ns, grace_until_ns) WITHOUT ROWID` (`0=Active, 1=Compacting, 2=DrainingGrace`), indexed on `(state, grace_until_ns)`.
- `pins (inode PK, created_at_ns, original_path)` and `pending_pin_propagations (id PK, root_inode, delta, last_cookie, max_cookie)` — **inode-anchored** `Pins` defined rigorously as `inodes.pin_count = is_directly_pinned(inode) + SUM_{dentry -> inode} parent.pin_count` (handling hardlinks `nlink > 1` cleanly). `chunks.pinned_refcount` updates strictly on `inodes.pin_count` transitions `0 <-> >0` across both `file_extents` and `pending_file_extents`. Subtree mutations exceeding `1,024` children enqueue a `pending_pin_propagations` row so `rename()`/`pin`/`unpin` commits in `O(1)` and drains in `2,000`-inode background batches (pausing eviction while `delta > 0` batches drain, enqueueing background `Hydrate` on `0 -> >0`).

### 3.2 `local.db` (host-local only, never replicated)

Deterministically self-heals/reconciles `is_pinned` and local cache files from `meta.db` + `Local Cache` on mount (no cross-DB 2PC needed):
- `local_state (id=1, lease_epoch, lease_holder_id, lease_verified_at_ns, lease_fenced, needs_full_snapshot, active_snap_gen, last_shipped_bwal_seq, last_shipped_frame, last_shipped_wal_salt1, last_shipped_wal_salt2, pin_sync_gen, last_checkpoint_ts_ns)` (`PRAGMA synchronous = FULL` for lease/replication flags).
- `local_chunks (chunk_id PK, disk_bytes, state, is_pinned, last_access_ns, dirty_since_ns, hint_parent_inode, hint_inode, hint_logical_offset) WITHOUT ROWID` (`0=Clean, 1=Dirty`), partial index `(last_access_ns) WHERE state = 0 AND is_pinned = 0`.
- `active_write_files (inode PK, rel_path, dirty_since_ns, stage_meta)`.
- Auxiliary local tables: `retained_snapshot_packs`, `gdrive_path_cache`, `gdrive_change_state`, and `gdrive_token_cache`.

### 3.3 Hot In-Memory Cache & SQLite Concurrency

- 64-way sharded `parking_lot::RwLock<LruCache>`:
  - `inode_cache` (256K entries, with inline `SmallVec<[Extent; 2]>` so 1–2 `Chunk` reads skip SQLite).
  - `dentry_cache` (512K entries, caching negative `ENOENT` hits).
- **Bounded ancillary sharded caches:** `extent_cache` (`128`/shard, `8,192` files), `inline_payload_cache` (`256`/shard, `16,384` small files bounded `<= 64 MiB`), `symlink_cache` (`128`/shard), `readdir_cache` (`64`/shard), plus per-kind seqlock epochs (`inode`, `dentry`, `dir`).
- **64-way per-kind `AtomicU64` seqlock epochs** (`inode_epochs`, `dentry_epochs`, `dir_epochs`): write commits bump only the touched shard epoch(s), preventing write bursts in one directory from aborting concurrent read cache fills in unrelated directories.
- `meta.db`: 1 dedicated writer thread (group-committing up to 64 queued non-fsync writes into one `BEGIN IMMEDIATE ... COMMIT` transaction) + `clamp(1, 16)` `SQLITE_OPEN_READ_ONLY` connections (one per CPU, capped at 16).
- `meta.db` pragmas & flags: `journal_mode = WAL`, `wal_autocheckpoint = 0`, **`SQLITE_FCNTL_PERSIST_WAL = 1`** (prevents `sqlite3PagerClose()` from silently checkpointing and unlinking `meta.db-wal` on offline `unmount`!), `synchronous = NORMAL` (+ explicit `fdatasync(meta.db-wal)` on FUSE `fsync()`/`fsyncdir()` AND before every `.bwal` upload), `page_size = 4096`, `cache_size = -65536` (writer) / `-4096` (per reader, relying on `mmap_size`), `mmap_size = 268435456`, `temp_store = MEMORY`, `busy_timeout = 5000`, `foreign_keys = OFF`.
- `local.db`: 1 hot connection (`local_db`, `PRAGMA synchronous = NORMAL`) for rebuildable tables + 1 dedicated connection (`local_state_db`, `PRAGMA synchronous = FULL`) for crash-durable `local_state`; read-path `last_access_ns` coalesced in a 64-shard in-memory `Mutex<HashMap<ChunkId, i64>>` flushed every 5s or 4,096 touches.

---

## 4. Cryptography & `.bpack` Binary Format

- **Cipher:** `XChaCha20-Poly1305` (`cipher_suite = 1`) with fresh 192-bit CSPRNG nonces per `Chunk` record, `Pack` footer, `.bwal` batch, and `.bsnap` frame. Upload retries of an immutable `.bpack`/`.bwal` reuse the **exact encrypted buffer** (same nonce/ciphertext) so retries never diverge.
- **Key hierarchy (BLAKE3 KDF):**
  - `master_key` (32 random bytes at `init`, stored in `KeyStore`).
  - `volume_root_key = blake3::keyed_hash(derive_key("bottomless v1 volume-root", master_key), volume_id)`
  - Derived subkeys: `chunk_id_key` (`ChunkId = keyed_hash(chunk_id_key, plaintext)`), `pack_enc_key`, `meta_enc_key`, `manifest_mac_key`.
  - `key_check_tag` in `meta/volume.json` is computed as a **keyed BLAKE3 MAC (`manifest_mac_key`) over `b"bottomless-manifest-v1\0" || volume_id[16] || format_version:u32 (LE) || cipher_suite:u32 (LE) || case_policy`**, binding plaintext manifest fields against tampering.
  - **Recovery key:** Bech32m `[0x01 || master_key[32]]` with HRP `bkey` (`bkey1...`); headless Linux supports Argon2id (`m=64 MiB, t=3, p=4`) + `XChaCha20-Poly1305` JSON keyfile (`0600`) or `BOTTOMLESS_RECOVERY_KEY`.
- **`.bpack` layout (little-endian):**
  1. **Header (32 B):** `magic = "BPACK\x00\x01\x00"`, `pack_id[16]` (UUIDv7), `cipher_suite = 1`, `flags = 0`, `reserved[6]`.
  2. **`N` per-`Chunk` records** at `[pack_offset .. pack_offset + pack_enc_len]`: `nonce[24] | raw_len:u32 | compression:u8 (0=None,1=Zstd) | reserved[3] | ciphertext || tag[16]`.
     - **AAD (71 B):** `b"BPACK-CHK\x01" || pack_id || chunk_id || pack_offset || raw_len || compression`.
     - Single Range-GET hydrates, verifies AAD + Poly1305 tag, enforces `raw_len <= 2 MiB`, decompresses, and verifies `keyed_blake3 == chunk_id`.
  3. **Encrypted Footer / Index:** `chunk_count:u32` + 52 B entries `(chunk_id, pack_offset, pack_enc_len, raw_len, compression, reserved[3])`, encrypted with a 42-byte AAD: `b"BPACK-FTR\x01" || pack_id || footer_offset || footer_enc_len || chunk_count`.
  4. **Fixed Trailer (32 B):** `footer_offset:u64 | footer_enc_len:u32 | chunk_count:u32 | pack_total_len:u64 | "BPACKEND"`.
- **`.bwal` & `.bsnap` AEAD framing:** Every `.bwal` and 1 MiB `.bsnap` AEAD frame binds `(magic, volume_id, epoch, holder_id, snap_gen, bwal_seq_or_0, frame_idx, is_eof)` in AAD; `restore` verifies `is_eof == 1` and the manifest digest before opening SQLite.
- **Compression:** Zstd level 3; for `Chunks >= 32 KiB`, probe-compress an 8 KiB sample (first 4 KiB + middle 4 KiB) at level 1 and skip if `>= 95%`; discard compressed output if `>= 95%` of `raw_len`.
- **Post-quantum security posture (ADR-0013):**
  - **Storage at rest (already PQ-resistant):** 100% 256-bit symmetric cryptography (`XChaCha20-Poly1305`, 256-bit keyed `BLAKE3` for KDF/`ChunkId`/manifest MAC, and `Argon2id` + `XChaCha20-Poly1305` keyfiles) with zero asymmetric primitives in any on-disk or remote object format (~128-bit post-quantum security margin under Grover's algorithm).
  - **Transport (TLS 1.3 + hybrid ML-KEM, pinned `aws-lc-rs`):** All outbound HTTPS clients (`RemoteStore` S3/B2/Google Drive, Google Drive OAuth2 token exchange, and `bottomless upgrade`) share `crates/bottomless-core/src/tls.rs`, which explicitly pins `rustls`'s `aws-lc-rs` `CryptoProvider` (**do not replace `aws-lc-rs` with `ring`**, which lacks ML-KEM), enforces **TLS 1.3 minimum** (rejecting TLS 1.2 downgrade), and defaults to `prefer-pq` (`X25519MLKEM768` first, then `SECP256R1MLKEM768`, with classical TLS 1.3 fallback for self-hosted S3/MinIO compatibility). Opt-in `strict-pq` (`--tls-policy strict-pq`, `BOTTOMLESS_TLS_POLICY=strict-pq`, or `tls_policy = "strict-pq"` in `config.toml` globally or per-Volume) restricts `kx_groups` exclusively to `X25519MLKEM768` and `SECP256R1MLKEM768` and forbids classical-only TLS 1.3 fallback.
  - **Known external boundaries:** (1) Public WebPKI server/CA certificates still use RSA/ECDSA signatures until public CAs adopt ML-DSA (`rustls` + `aws-lc-rs` already includes ML-DSA verification); (2) `bottomless upgrade` verifies release tarballs with SHA-256 downloaded over PQ TLS 1.3; (3) Linux `keyring` (`zbus-secret-service-keyring-store` / `secret-service 5.2.0` with pure-Rust AES-128-CBC) uses DH-1024/AES-128 over local user session D-Bus IPC (local-host boundary only; `--key-store keyfile` or `env` avoids D-Bus completely).

---

## 5. Write Path, FastCDC & Coalescing Packer

- **Per-inode locking & mutable open-file staging:**
  - Every inode with an active `work/<inode>.dat` is serialized by a per-inode state lock across `(read, write, setattr, fsync, seal)`.
  - `work/<inode>.dat` is created lazily on first mutating write or `setattr(size)` (including `O_TRUNC` — **`setattr(size = 0)` stages in `work/<inode>.dat` without dropping committed `file_extents` until seal confirms final size `<= 4 KiB`**).
  - Dirty byte ranges / affected extents are tracked so pure appends only materialize the tail `Chunk`, and random mid-file/header patches (e.g., linkers seeking to offset 0) only re-run FastCDC from the first modified extent until a cut-point resynchronizes with an existing boundary in `file_extents` (typically 1–2 `Chunks`), splicing unchanged prefix/suffix extents in `O(log N)`.
  - Sparse holes (`SEEK_DATA`/`SEEK_HOLE` on seal, or `ftruncate` extensions) emit `chunk_id = NULL` hole extents without reading or hashing zero pages.
  - `fsync()` syncs `work/<inode>.dat`, updates `inodes` (`size`, `mtime_ns`, `ctime_ns` — never mutating `committed_*`) + `active_write_files`, and calls `fdatasync(meta.db-wal)` in `O(1)`.
- **Debounced sealing (preventing `F_FULLFSYNC` build storms):**
  - On `release()` (last writer closes), schedule sealing after a **`2–5s` debounce** (bypassed immediately on `bottomless flush`, `unmount`, or cache backpressure) so short-lived `cargo`/`npm` temp files unlinked within seconds never pay FastCDC hashing or SQLite extent churn.
  - On Linux under `FUSE_WRITEBACK_CACHE`, suppress idle sealing while an `fh` is open for write; seal on debounced `release()` / `flush()` / `fsync()`.
  - **Never seal or pack `nlink == 0` open-unlinked inodes**; keep them in `work/<inode>.dat` (counted in `dirty_bytes`) until final `release()` unlinks them.
  - Only unlink `work/<inode>.dat` **after** the sealing commit lands in `meta.db-wal` (and `fdatasync(meta.db-wal)` if the handle previously called `fsync()`).
- **FastCDC:** `fastcdc = "5.0"` (`v2020::StreamCDC::with_level_and_seed`, `min=128 KiB`, `avg=512 KiB`, `max=2 MiB`, `Normalization::Level2`, seed `0`) with golden boundary determinism tests. `INLINE_MAX_BYTES = 4096`.
- **Coalescing Packer:** `10s` quiet window; flushes when quiet `Dirty Chunks` reach `pack_target` (`16 MiB` S3/R2, `24 MiB` Google Drive), oldest `Dirty Chunk` hits `60s`, backpressure (total dirty bytes `>= 50%` of cap or host free space `< floor + clamp(host / 50, 5 GiB, 20 GiB)`), or `flush`/`unmount`.
  - Promotes any sealed `pending_generation` whose `Chunks` have all landed in remote `Packs` (even if a newer `work/<inode>.dat` or `G+1` is already active, eliminating continuous-append livelock).
  - Dropping a `Dirty Chunk`'s `refcount` to `0` deletes its row and unlinks its cache file immediately; open-fd semantics let any in-flight `Pack` read finish and reconcile dead bytes atomically at post-upload commit.

---

## 6. `Local Cache`, Dual-Guard Eviction & Hydration

- **Layout (single FS under `<volume_data_dir>`):** `meta.db*`, `local.db*`, `chunks/<ab>/<chunk_id_hex>` (256-bucket lazy hex sharding), `tmp/` (swept on mount), `work/`, `wal_stage/`.
- **Atomic writes & batched syncs:** `0400` via `tmp/` → `rename()`; during background sealing, write a batch of new `Dirty Chunk` files then issue batched syncs (`F_BARRIERFSYNC` on macOS for background non-`fsync` seals; full `fsync` on explicit `flush`/snapshot/checkpoint). Clean `Hydrated` `Chunks` need no `fsync`.
- **Dual-guard budget:** Defaults `cache_max_bytes = min(50 GiB, 25% host fs)`, `host_free_floor_bytes = max(5 GiB, 5% host fs)`. Lock-free byte counters (`clean_unpinned_bytes`, `clean_pinned_bytes`, `dirty_bytes`) + amortized `statvfs` (`1s`/`32 MiB`, tightening to `100 ms`/`4 MiB` near floor). At exhaustion with only `Dirty`/`Pinned` remaining, writes fail cleanly with `ENOSPC`.
- **64-shard read-only `Chunk` FD cache & eviction safety:** Raise `RLIMIT_NOFILE` on startup; cap FD cache at `clamp(64, 4096)` of 25% `RLIMIT_NOFILE`. `open_chunk_refs` guards span active `pread`/pack read calls plus cached base `Chunk`s of active `StagedFile` entries until sealed, truncated past them, or unlinked (never whole open FUSE `fh`s). **Always evict/close a `ChunkId` from the FD cache *before* `unlink()`ing its file** so APFS/ext4 frees disk blocks immediately and future Windows `FILE_SHARE_DELETE` semantics stay clean.
- **LRU eviction:** Async wake at `90%` (or `floor + 512 MiB`) down to `80%` (`floor + 1 GiB`); sync reclaim at `98%`/floor; skips `ChunkIds` in `open_chunk_refs`.
- **Hydration & offline fail-fast:** Detached Tokio `watch`-channel `singleflight` per `ChunkId`; per-inode sequential prefetch (`active_prefetch` cursor counting `in_flight` `Chunks` inside the window) and `Pack`-locality read-around using adaptive byte-span escalation (`256 KiB → 1 MiB → 4 MiB → remaining live Pack span` up to `pack_target`, e.g. `16 MiB` S3 / `24 MiB` Drive, suppressed on sparse random seeks), same-`Pack` Range-GET coalescing (`<= 256 KiB` S3 / `<= 512 KiB` Drive gap), and pipelined fetch `N+1` over bounded `2–4 MiB` streaming `codec_pool` decode batches on `RemoteLane::Background`; circuit breaker trips `Open` after 3 consecutive **transport/availability errors only** (DNS, timeout, TLS reset, HTTP `5xx`/`429` — **never** `404`, `403`, or AEAD/BLAKE3 integrity failures) to fail offline `Hydrate` in `< 1 ms` with `EIO` (background `Lease` probe on `5s..30s` backoff).

---

## 7. `RemoteStore` (`opendal`), Universal `Lease` & Profiles

- **Remote prefix layout (flat `packs/` — zero 256-folder Drive cliff or duplicate-folder races):**
  - Pre-created once at `bottomless init`: `meta/`, `meta/leases/`, `meta/epochs/`, `packs/`.
  - `meta/volume.json` (immutable manifest authenticated by `key_check_tag` MAC; no user paths/secrets)
  - `meta/leases/<epoch:06>_<holder_id>.json.enc` (immutable AEAD `Lease` records, AAD = object path)
  - `meta/leases/<epoch:06>.claim` (optional atomic fast-fail gate written with `if_not_exists(true)` only when supported)
  - `meta/epochs/<epoch:06>_<holder_id>/snapshots/<gen:012>.{db.zst.enc,manifest.json.enc}`
  - `meta/epochs/<epoch:06>_<holder_id>/wal/<gen:012>/<seq:010>.bwal`
  - `packs/<epoch:06>_<pack_id_hex>.bpack` (epoch-prefixed flat namespace prevents a fenced host's orphan sweep from ever touching a newer epoch's `Packs`, and keeps Google Drive recursive listing to `ceil(N_packs / 1000)` calls).
  - *(Advisory `meta/heartbeats/` omitted from v1 to avoid 24/7 idle S3 PUTs and Drive revision spam; tracked inside the multi-host handoff issue.)*
- **Backend profiles:**
  - `s3` (R2/AWS S3/MinIO): `pack_target = 16 MiB`, `max_hydrates = 32`, `max_uploads = 12`, `if_not_exists = true` (auto-latches `false` on `501`, disabled in `b2` profile).
  - `gdrive`: `pack_target = 24 MiB`, `max_hydrates = 16`, `max_uploads = 6`, **two-lane priority adaptive quota-weighted limiter** (`GDRIVE_DEFAULT`: `4,800` quota units/s, `3,200`-unit burst, `+4%/s` recovery, AIMD halving on `429`/`403` rate-limit reasons or `backendError`, `Retry-After` backoff; foreground `Hydrate` + `verify_lease()` preempt background Pack/`.bwal` uploads), `if_not_exists = false`; uses the direct Google Drive API v3 client (`crates/bottomless-core/src/gdrive_direct.rs`) with its own persistent `local.db` path-ID/token caches and `120s` pre-expiry OAuth2 refresh. `bottomless auth gdrive` documents `drive.file` `client_id` affinity for `restore`.
  - `fs`/`memory`: `pack_target = 8 MiB`, `max_hydrates = 64`, `max_uploads = 16`.
- **Universal `Lease` fencing:**
  - Deterministic winner across `meta/leases/`: highest `epoch`, breaking rare same-epoch ties by lexicographically smallest `holder_id` (128-bit random UUIDv4).
  - On `restore`: `new_epoch = max_seen_epoch + 1`; uses `.claim` `if_not_exists` fast-fail where supported, or writes `<new_epoch>_<holder_id>.json.enc` + `2s` settle window + re-list on B2/Drive (aborting with `LeaseContention` if lost).
  - `verify_lease()` runs uncached on reconnect/startup before first upload, before `flush`/snapshot, **immediately before every remote `DELETE` stride (up to 64 paths per uncached check; GC, orphan sweep, snapshot prune)**, and at most every `30s` during normal upload bursts; if fenced, sets `lease_fenced = 1`, halts uploads, and transitions mount to local read-only (`EROFS`) so local edits remain readable.

---

## 8. Metadata Replication, `restore` & `Pack` GC

- **Incremental `.bwal` shipping:** Every profile-specific interval (`5s` local/S3, `10s` B2, `20s` Google Drive), `2 MiB` WAL growth, trailing-debounced `Pack` commit, `flush`, or `unmount`:
  1. Call **`fdatasync(meta.db-wal)` first** (eliminates power-loss WAL divergence against `local.db`).
  2. Validate WAL header magic (`0x377f0682` LE / `0x377f0683` BE), salts, and cumulative SQLite frame checksums up to the last complete commit frame; deduplicate pages per batch, zstd-3 compress, AEAD-encrypt with full AAD, upload, and advance `local.db`.
  3. Any unexpected `(wal_salt1, wal_salt2)` mismatch or `mxFrame < last_shipped_frame` on startup forces `needs_full_snapshot = 1`.
- **Periodic & offline checkpoints / snapshots:**
  - Triggered at `32 MiB` WAL, every `6h` online when the Volume has WAL/commit activity or a `DrainingGrace` Pack needing rotation (truly idle Volumes skip the `6h` snapshot), and locally at `64 MiB` WAL while offline.
  - **Strict crash-safe sequence (both online & offline):** persist `needs_full_snapshot = 1` in `local.db` (`synchronous = FULL`) **before** touching `meta.db-wal` → acquire `checkpoint_guard` across readers and run `PRAGMA wal_checkpoint(TRUNCATE)`, asserting `busy == 0 && log == checkpointed` → release writer (`wal_autocheckpoint = 0` keeps `meta.db` frozen while new writes go into fresh `meta.db-wal`). Online: stream compressed/framed-AEAD `meta.db` + `.manifest.json.enc`, clearing `needs_full_snapshot = 0` only after `.manifest` is durable (retaining the 2 latest complete generations). Offline: leave `needs_full_snapshot = 1` so reconnect verifies `Lease` and ships a fresh full snapshot before resuming `.bwal` shipping.
- **Crash-safe `restore` & `restore_reconcile(meta.db)`:**
  - Verify `meta/volume.json` (`key_check_tag` MAC) → acquire `new_epoch` `Lease` → hydrate highest complete snapshot + contiguous `.bwal`s (verifying AAD, `is_eof == 1`, and manifest digest) → run `PRAGMA quick_check` → execute transactional **`restore_reconcile(meta.db)`**:
    - Roll back all `has_pending = 1` and unsealed `size != committed_size` inodes to `committed_*` (`inline_payloads` and `file_extents` remain intact until `Pack` commit).
    - Decrement `chunks.refcount` / `pinned_refcount` / `packs.live_*` for dropped `pending_file_extents`, delete `chunks WHERE pack_id IS NULL`.
    - Unlink and report all brand-new never-committed live files (`ever_committed = 0 AND nlink > 0`, inline or chunked), then sweep `nlink = 0` open-unlinked inodes.
    - Upload baseline `<new_epoch>` snapshot and initialize `local.db`.
- **6-step `Pack` GC (every `6h` idle or `bottomless gc`):**
  - Compacts `live_chunks == 0`, `< 50%` live (`>= 24h`), HAR fragmentation score `>= 0.50` (`>= 24h`), or `>= 4` small Packs (`< 25%` target, `>= 24h`).
  - Uncached `verify_lease()` → repack live `Chunks` into `P_new` → atomic SQLite cutover → force remote WAL replication → stamp `grace_until_ns = remote_wal_ack_time + 24h` → once `now >= grace_until_ns` AND **all retained snapshots** post-date the cutover commit, run an **uncached `verify_lease()` immediately before deleting `P_old`** (`delete_batch_checked`, re-verifying every 64-path stride).
  - **Epoch-safe orphan sweep:** `bottomless gc --sweep-orphans` (and weekly background check) runs an uncached `verify_lease()` and ONLY deletes unreferenced remote `.bpack` objects with `created_epoch <= local.lease_epoch` and age `> 24h` that are absent from all retained snapshots of epochs `<= local.lease_epoch`.

---

## 9. `bottomless-fuse` & Platform Hygiene

- **Threading (`bottomless-fuse` in-house transport, ADR-0012):**
  - `SessionConfig::n_threads = clamp(4, 16)` on both Linux and macOS; `SessionConfig::clone_fd = true` on Linux.
  - Hot local ops & cached `Local Cache` `pread`s (64-shard Chunk FD cache) execute **inline** on FUSE worker threads.
  - Cold `Hydrate` misses move `Send + 'static` replies onto the Tokio runtime (CLI passes its ambient multi-thread runtime; fallback `remote_rt` is clamped to `2..=8`, default `4..=8` threads) without blocking FUSE workers.
- **Advisory locking:** Local `flock()` and POSIX byte-range `fcntl` (`getlk`/`setlk`) lock tables implemented in `bottomless-core`'s `Vfs` (required for `cargo`, `git`, and local tools).
- **Linux caching (`FUSE_WRITEBACK_CACHE` contract):**
  - `FUSE_WRITEBACK_CACHE`, `FUSE_HANDLE_KILLPRIV_V2`, `FOPEN_KEEP_CACHE` (conditional on `write_generation` match), `FOPEN_CACHE_DIR`, `FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO`, `FUSE_ASYNC_READ`, `FUSE_ASYNC_DIO`, `FUSE_CACHE_SYMLINKS`, `max_readahead = max_write = 1 MiB`, `max_background = 128`, `congestion_threshold = 96`, `60s` entry/attr TTLs.
  - Always allow `FUSE_READ` on any valid open regular-file `fh` regardless of `O_WRONLY` (kernel RMW page fills); let kernel `FUSE_SETATTR` drive `mtime` under writeback cache; reserve `1 GiB` dirty-page headroom before hard `ENOSPC` in `statfs`.
- **macOS macFUSE `5.5+` FSKit:**
  - Preflight checks `/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework` (falling back to `/Library/Frameworks/MFMount.framework`) and version `>= 5.5.0`.
  - Mount options: `backend=fskit`, `fsname`, `volname`, `local`, `daemon_timeout=60`, `noappledouble` gated on `>= 5.6.0` (never `owners`, `sync_read`, or `FUSE_WRITEBACK_CACHE`). Native SQLite xattrs minimize `._*` fallback; `FOPEN_KEEP_CACHE` is Linux-only (macOS relies on 60s-capped TTLs and FSKit `WriteBack`).
  - Spotlight/Time Machine hygiene: create a normal, deletable empty `.metadata_never_index` file at `bottomless init` (opt-out via `--allow-spotlight`), run `mdutil -s` check + `mdutil -i off` guidance on `mount`, and apply Time Machine exclusion on `<volume_data_dir>` and mountpoint.
  - `statfs`: reports virtual capacity (`1 PiB` default), dropping `f_bavail` to `0` at the `ENOSPC` floor (with `1 GiB` writeback reserve on Linux).

---

## 10. `bottomless-cli`, IPC & Testing

- **Paths (configurable per-Volume `data_dir` in `config.toml` for future macOS App Group migration):**
  - macOS: config `~/Library/Application Support/bottomless/config.toml` (honors `$XDG_CONFIG_HOME` if set), state/cache `~/Library/Application Support/bottomless/volumes/<name>/` (never purgeable `~/Library/Caches`), IPC socket `${TMPDIR}/bottomless/<vol_short>.sock` (fallback `/tmp/bottomless-<uid>/...` to stay `< 104 B` `sun_path`).
  - Linux: XDG config/data/runtime dirs.
  - Windows (reserved): `%APPDATA%`, `%LOCALAPPDATA%`, `\\.\pipe\bottomless-<vol_short>`.
- **IPC:** Unix stream socket (`0700` dir, `0600` socket, peer UID verified via `SO_PEERCRED`/`getpeereid`), NDJSON requests + streaming progress + terminal `ok`/`err` (socket close cancels interruptible commands). Zero secrets in `config.toml`.
- **Verification CLI:** `bottomless verify` checks manifest MAC, remote `Lease`, `Pack` existence (single `remote.list("packs/")` for `> 2` Packs, per-`Pack` `exists()`/`HEAD` otherwise), and optional full `Chunk` AEAD/BLAKE3 integrity scan.
- **Testing & Benchmarks:**
  - Deterministic `FaultInjectingRemoteStore` + `ManualClock` matrix in `bottomless-core` (offline WAL `64 MiB` checkpoint + power loss, `O_TRUNC` + write crash, continuous-append promotion, lease fencing + epoch-safe orphan sweep, mid-GC crash across 2 retained snapshots, hardlink `Pin` propagation, `ENOSPC`, crypto/AAD tamper, Drive quirks).
  - Mounted POSIX/xattr/`flock`/`git` E2E on `memory://` in `bottomless-fuse`; full-lifecycle `file://` `git`/`cargo`/evict/hydrate/restore E2E in `bottomless-cli` (`developer_e2e.rs`); mock-S3 Lease E2E in `bottomless-core` (`lease_cloud_tests.rs`).
  - Criterion microbenchmarks + repeatable macOS/Linux FUSE macrobenchmark script (50K-file `git status`, transient `cargo build` + `rm -rf target` asserting 0 remote Pack PUTs, warm reads, cold 1 GiB prefetch).

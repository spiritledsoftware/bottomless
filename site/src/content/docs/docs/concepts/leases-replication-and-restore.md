---
title: Leases, Replication & Restore
description: Single-writer monotonic Lease fencing, encrypted SQLite WAL and snapshot replication, and crash-safe restore.
---

Bottomless delivers local NVMe metadata performance without distributed consensus overhead by enforcing a strict single-writer **Lease** model per **Volume**.

## Universal monotonic Lease fencing

Every active writer holds an immutable, AEAD-encrypted **Lease** object under `meta/leases/<epoch:06>_<holder_id>.json.enc`:

- **Deterministic winner**: the highest `epoch` wins; rare same-epoch ties break deterministically by lexicographically smallest `holder_id` (128-bit UUIDv4).
- **Fast-fail acquisition**: on S3-compatible providers supporting conditional creates, `meta/leases/<epoch:06>.claim` uses `if_not_exists(true)` to fail races immediately. On providers without conditional PUT (Backblaze B2, Google Drive), Bottomless writes its record, waits a `2s` settle window, and re-lists to confirm ownership.
- **Uncached verification before mutation**: `verify_lease()` runs uncached on startup/reconnect, before `flush` or snapshot publication, and **immediately before every remote `DELETE` stride** (uncached verification at least every `64` paths, with `is_fenced` checked before each concurrent delete; during **Pack** GC, orphan sweep, and snapshot pruning).
- **Safe fencing**: if a host discovers a newer epoch remotely, it durably persists `lease_fenced = 1` in `local.db`, halts all remote uploads and deletes, and transitions the mounted **Volume** to local read-only (`EROFS`) so you can still inspect or copy local files safely.

## Encrypted SQLite replication (`.bwal` and `.bsnap`)

Metadata changes in `meta.db` replicate continuously under `meta/epochs/<epoch:06>_<holder_id>/`:

1. **Incremental `.bwal` shipping** (every `5s` local/S3, `10s` Backblaze B2, `20s` Google Drive; `2 MiB` WAL growth, **Pack** commit, `flush`, or `unmount`):
   - Calls `fdatasync(meta.db-wal)` before reading frames so power loss can never diverge local WAL state from shipped sequence numbers.
   - Parses committed SQLite WAL frames (little-endian or big-endian), deduplicates modified pages, compresses with Zstd, encrypts with `XChaCha20-Poly1305` (66 B contextual AAD), and uploads sequentially.
2. **Crash-safe checkpoints & `.bsnap` snapshots**:
   - Triggered unconditionally at `32 MiB` WAL, at `6h` online when the Volume has WAL/commit activity or a `DrainingGrace` Pack needing rotation (truly idle Volumes skip the 6h snapshot), and locally at `64 MiB` WAL while offline.
   - Persists `needs_full_snapshot = 1` to `local.db` (`synchronous = FULL`) **before** touching `meta.db-wal`, acquires an exclusive `checkpoint_guard` across all readers, runs `PRAGMA wal_checkpoint(TRUNCATE)`, and streams a 1 MiB AEAD-framed `.bsnap` + `.manifest.json.enc`.
   - Retains the 2 latest complete snapshot generations before pruning older ones.

## Crash-safe `bottomless restore`

Running `bottomless restore` on a new workstation:

1. Verifies `meta/volume.json`'s `key_check_tag` MAC using your `bkey1...` recovery key.
2. Acquires `new_epoch = max_seen_epoch + 1` via the **Lease** protocol.
3. Downloads the latest complete `.bsnap` snapshot and replays all contiguous `.bwal` batches (verifying AAD, `is_eof == 1`, and manifest digest).
4. Runs `PRAGMA quick_check` on the reconstructed `meta.db`.
5. Executes `restore_reconcile` in a single SQLite transaction: rolls back any in-flight uncommitted writes (`has_pending = 1`) to their last committed extents, unlinks and reports all brand-new never-committed live files (`ever_committed = 0 AND nlink > 0`, inline or chunked), and sweeps `nlink == 0` open-unlinked inodes.
6. Uploads a fresh baseline snapshot under `new_epoch` and initializes a clean `local.db`.

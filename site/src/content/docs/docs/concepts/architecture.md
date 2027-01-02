---
title: Architecture & Storage Tiers
description: How Bottomless combines split SQLite WAL databases, a 64-shard hot cache, Inline Payloads, and FastCDC .bpack Packs.
---

Bottomless keeps metadata operations local on NVMe while streaming immutable, content-addressed, encrypted **Packs** to object storage in the background.

## Split SQLite metadata (`meta.db` and `local.db`)

SQLite (`rusqlite`, bundled) is intentionally split into two WAL-mode databases so host-local cache churn never bloats remote WAL replication and `bottomless restore` never inherits stale local state:

1. **`meta.db` (replicated Volume metadata)**
   - Stores `inodes`, `dentries` (with monotonic `cookie` and NFC-normalized `name_folded`), `inline_payloads`, `symlinks`, `xattrs`, committed `file_extents`, sealed `pending_file_extents`, `chunks`, `packs`, and `pins`.
   - Configured with `journal_mode = WAL`, `wal_autocheckpoint = 0`, `SQLITE_FCNTL_PERSIST_WAL = 1`, `mmap_size = 256 MiB`, one dedicated group-commit writer thread (batching up to 64 queued non-fsync writes per transaction), and a read-only connection pool (`clamp(1, 16)` — one read-only connection per CPU, capped at 16).
2. **`local.db` (host-local state, never replicated)**
   - Tracks `local_state` (current **Lease** epoch, `lease_fenced`, WAL replication cursors, `needs_full_snapshot`), `local_chunks` (clean vs. dirty state, LRU access timestamps, pin mirror), and `active_write_files`.
   - Reconciles deterministically against `meta.db` and the local `chunks/` directory on mount.

## 64-shard hot cache

Reads on hot paths (`lookup`, `getattr`, `readdir`, small-file reads) bypass SQLite through a 64-shard in-memory `HotCache`:

- Per-shard `AtomicU64` seqlock epochs ensure a write burst in one directory never invalidates concurrent cache fills in unrelated directories.
- Negative `ENOENT` dentry lookups are cached so repeated `PATH` or header probes stay in memory.
- An 8-shard `128 MiB` RAM `ChunkDataCache` serves repeated **Chunk** reads without re-issuing disk `pread` calls.

## Hybrid storage: Inline Payloads vs. FastCDC Packs

| File Size | Storage Mechanism | Behavior |
| --- | --- | --- |
| `<= 4 KiB` | **Inline Payload** in `meta.db` | Stored directly in `inline_payloads` and replicated via `.bwal`/`.bsnap` with zero extra Pack round-trips. |
| `> 4 KiB` | **FastCDC Chunks** in `.bpack` **Packs** | Staged locally in `work/<inode>.dat`, sealed after a short debounce (`2–5s`), split with FastCDC (`min 128 KiB`, `avg 512 KiB`, `max 2 MiB`), compressed with Zstd, encrypted with `XChaCha20-Poly1305`, and coalesced into `.bpack` objects. |

### Why debounced sealing matters for developers

Builds (`cargo`, `npm`, compilers, test runners) create and unlink thousands of short-lived temporary files. By staging open writes in `work/<inode>.dat` and waiting a short debounce after the last writer closes, files unlinked within seconds never pay FastCDC hashing, SQLite extent churn, or remote `PUT` requests. Open-unlinked inodes (`nlink == 0`) are never sealed or packed.

## Remote prefix layout

All remote storage backends share a flat, epoch-scoped prefix layout:

```text
<prefix>/
  meta/
    volume.json
    leases/<epoch:06>_<holder_id>.json.enc
    leases/<epoch:06>.claim
    epochs/<epoch:06>_<holder_id>/
      snapshots/<gen:012>.db.zst.enc
      snapshots/<gen:012>.manifest.json.enc
      wal/<gen:012>/<seq:010>.bwal
  packs/
    <epoch:06>_<pack_id_uuidv7>.bpack
```

Keeping `packs/` flat with an epoch prefix avoids 256-folder tree cliffs on Google Drive and guarantees a fenced host's orphan sweep can never touch a newer epoch's **Packs**.

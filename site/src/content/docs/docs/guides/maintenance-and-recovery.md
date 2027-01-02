---
title: GC, Verification & Recovery
description: Compact fragmented Packs, sweep orphaned remote objects, verify Volume integrity, and recover from fenced Leases.
---

## Compacting Packs (`bottomless gc`)

Over time, overwriting or deleting files leaves dead **Chunks** inside immutable remote `.bpack` **Packs**. Bottomless runs 6-step **Pack** compaction automatically when idle (every 6 hours), and you can run it on demand:

```sh
bottomless gc work
```

Compaction targets Packs that have `live_chunks == 0`, `< 50%` live bytes (`>= 24h` old), or a History-Aware Rewriting fragmentation score `>= 0.50` (`>= 24h` old, even when live bytes are `>= 50%`), or `>= 4` small Packs (`< 25%` of `pack_target`, `>= 24h` old):

1. Runs an uncached `verify_lease()`.
2. Repacks live **Chunks** in memory into a new `P_new` (without polluting your **Local Cache** LRU).
3. Atomically switches `meta.db` pointers to `P_new`.
4. Forces remote `.bwal` replication.
5. Stamps a `24h` grace window (`grace_until_ns`).
6. Only once `now >= grace_until_ns` **and** all retained remote snapshots post-date the cutover commit does Bottomless run another uncached `verify_lease()` and delete `P_old`.

### Sweeping unreferenced orphan Packs

If an earlier crash interrupted an upload before metadata committed, reclaim orphaned remote `.bpack` files safely:

```sh
bottomless gc work --sweep-orphans
```

The orphan sweep only deletes unreferenced remote `.bpack` objects whose `created_epoch <= local.lease_epoch`, whose age exceeds `24h`, and that are absent from all retained snapshots — never touching a newer epoch's **Packs**.

---

## Auditing Volume integrity (`bottomless verify`)

Run a quick structural audit (manifest MAC, **Lease** ownership, and remote existence of every live **Pack** via one `list("packs/")` scan, falling back to per-Pack `exists()` for `<= 2` Packs or backends without listing):

```sh
bottomless verify work
```

Run a complete end-to-end cryptographic verification downloading every live **Chunk** and validating its `XChaCha20-Poly1305` AEAD tag, bounded decompression, and keyed BLAKE3 digest:

```sh
bottomless verify work --full
```

Add `--json` for machine-readable output suitable for cron jobs or monitoring. `bottomless verify` exits non-zero if the Volume's **Lease** is fenced or any check fails.

---

## Handling a fenced Lease

If you restored the **Volume** onto Machine B while Machine A was offline, Machine A will detect the higher remote epoch when it reconnects:

- Machine A durably sets `lease_fenced = 1` in `local.db`, stops all remote uploads/deletes, and transitions its mount to local read-only (`EROFS`).
- Any uncommitted local edits on Machine A remain readable at its mountpoint so you can copy them off manually if needed.
- Once you no longer need the old local state on Machine A, unmount it, remove its stale `<volume_data_dir>`, and run `bottomless restore` if you want to take ownership back on Machine A.

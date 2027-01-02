---
title: Local Cache, Pin & Eviction
description: How Bottomless bounds local NVMe usage with dual-guard LRU eviction, inode-anchored Pins, and coalesced Range-GET Hydration.
---

A **Volume** can represent terabytes of remote object storage while consuming only a bounded slice of local NVMe disk.

## Dual-guard Local Cache budget

Bottomless enforces two independent limits simultaneously:

1. **Cache cap (`cache_max_bytes`)**: defaults to `min(50 GiB, 25% of host filesystem)`.
2. **Host free-space floor (`host_free_floor_bytes`)**: defaults to `max(5 GiB, 5% of host filesystem)`.

Lock-free atomic byte counters track `clean_unpinned_bytes`, `clean_pinned_bytes`, and `dirty_bytes`, paired with amortized `statvfs` checks (`1s` / `32 MiB`, tightening to `100 ms` / `4 MiB` near the free-space floor).

- **Async LRU Evict**: wakes at `90%` of the cache cap (or `floor + 512 MiB`) and reclaims clean, unpinned **Chunks** down to `80%` (or `floor + 1 GiB`).
- **Sync reclaim**: triggers at `98%` or at the floor.
- **Exhaustion safety**: if only **Dirty Chunks** or **Pinned** **Chunks** remain and space cannot be reclaimed, writes fail cleanly with `ENOSPC` rather than filling your root disk.

Before any cached **Chunk** file is unlinked during **Evict**, Bottomless evicts its handle from both the 8-shard `128 MiB` RAM `ChunkDataCache` and the 64-shard read-only Chunk FD cache (skipping any `ChunkId` currently held in `open_chunk_refs`) so APFS and ext4 reclaim blocks immediately.

## Inode-anchored Pins

A **Pin** tells Bottomless to keep a file or directory subtree in the **Local Cache** and exempt its **Chunks** from automatic LRU **Evict**:

```sh
bottomless pin work /projects/active
bottomless unpin work /projects/active
```

Pins are anchored to inodes rather than path strings:

- `inodes.pin_count = is_directly_pinned(inode) + SUM(parent.pin_count)` across all directory entries pointing to the inode, so renames and hardlinks (`nlink > 1`) stay accurate.
- Subtrees up to `1,024` edges update inline; larger subtrees enqueue `pending_pin_propagations` and drain in `2,000`-inode background batches while pausing automatic eviction on positive pin growth.
- Pinning checks the dual-guard budget before admitting new pinned bytes and triggers background **Hydration** for any uncached **Chunks** in the subtree.

## Coalesced Hydration & offline circuit breaker

When an application reads an uncached **Chunk**:

1. **Singleflight deduplication**: concurrent reads of the same `ChunkId` share a single remote Range-GET via a detached Tokio `watch` channel.
2. **Pack-locality coalescing**: sequential reads and `bottomless hydrate` coalesce nearby **Chunks** inside the same `.bpack` (up to the backend `pack_target_bytes` — `8 MiB` local, `16 MiB` S3/B2, `24 MiB` Google Drive — plus `64 KiB` record-framing headroom) to cut HTTP round-trips dramatically.
3. **Offline fail-fast**: a transport-only circuit breaker (`Closed` → `Open` → `HalfOpen`) trips after 3 consecutive network/availability errors (DNS, timeout, TLS reset, HTTP `5xx`/`429`) — never on `404`, `403`, or AEAD/BLAKE3 verification failures — so offline reads of uncached files fail in `< 1 ms` with `EIO` instead of hanging your editor.

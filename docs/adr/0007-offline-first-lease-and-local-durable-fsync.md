# Local-durable fsync, coalesced write-back, and offline-capable Lease fencing

`fsync()` guarantees durability on the local host disk (SQLite WAL + Dirty Chunk file synced) and returns immediately without waiting on remote storage; a background packer waits a short coalescing window before building and uploading Packs. Once a host holds a Volume's Lease locally, it can unmount, reboot, remount, read, and write completely offline, verifying its Lease generation against remote storage on reconnect before uploading any new Packs or metadata WALs (halting uploads safely if another host forcibly took over via `restore`). Reads of Evicted remote-only Chunks while offline fail fast with `EIO` rather than hanging.

## Considered Options

- **Write-through to remote storage on `fsync()`/`close()`:** Zero remote RPO, but breaks offline workflows and makes `cargo`/`npm` build intermediates catastrophically slow and expensive.
- **Require online Lease check at mount time:** Slightly simpler fencing, but prevents remounting a Volume on a plane or offline laptop after reboot.

## Consequences

- Ephemeral build scratch files deleted within the coalescing window never touch remote storage.
- Users wanting immediate remote durability before shutting down or switching hosts run `bottomless flush`.
- Offline durability is bounded by the dual-guard Local Cache budget; hitting the host free-space safety floor with only Dirty/Pinned Chunks fails new writes with `ENOSPC`.

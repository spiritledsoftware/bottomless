# Bottomless

A local-first, object-storage-backed virtual filesystem for developer workstations.

## Language

**Volume**:
A single virtual filesystem backed by one remote storage prefix and one local metadata store.
_Avoid_: Mount, drive, bucket, repo

**Chunk**:
An immutable, content-addressed slice of file bytes identified by its keyed digest.
_Avoid_: Block, blob, segment

**Pack**:
An immutable remote object bundling one or more compressed, encrypted **Chunks**.
_Avoid_: Packfile, bundle, archive

**Inline Payload**:
Small file bytes stored directly inside metadata rather than as a **Chunk**.
_Avoid_: Tiny file, embedded blob

**Local Cache**:
The bounded local disk store on the host holding hydrated **Chunks** and uncommitted dirty writes for a **Volume**.
_Avoid_: Disk cache, buffer

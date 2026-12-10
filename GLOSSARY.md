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
The bounded local disk store on the host holding hydrated **Chunks** and uncommitted **Dirty Chunks** for a **Volume**.
_Avoid_: Disk cache, buffer

**Dirty Chunk**:
A locally written **Chunk** not yet durably committed to a remote **Pack**.
_Avoid_: Staging file, pending block

**Pin**:
A user-declared rule anchored to an inode (a file or directory subtree) requiring its **Chunks** to remain in the **Local Cache** and exempting them from automatic eviction.
_Avoid_: Lock, keep-local, star

**Hydrate**:
Materializing a remote **Chunk** into the **Local Cache**.
_Avoid_: Fetch, pull, warm

**Evict**:
Removing a clean, remotely backed **Chunk** from the **Local Cache** while preserving its metadata in the **Volume**.
_Avoid_: Purge, drop, gc

**Lease**:
A monotonic fencing generation asserting that one host is the sole active writer for a **Volume**.
_Avoid_: Lock, ownership token

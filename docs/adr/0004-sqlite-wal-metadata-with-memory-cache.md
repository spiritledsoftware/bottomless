# SQLite in WAL mode with an in-memory hot cache for local metadata

We store Volume metadata in bundled SQLite (`rusqlite`) running in WAL mode, fronted by an in-memory hot cache for inode and directory lookups. Although this adds a bundled C dependency to a Rust project, SQLite provides relational queries for Chunk refcounting, LRU eviction, Pin tracking, and Pack GC, straightforward Litestream-style WAL/snapshot replication to object storage, and direct inspection with standard `sqlite3` tooling during debugging and recovery.

## Considered Options

- **`redb` (pure Rust embedded B-tree):** Eliminates the C dependency, but requires custom snapshot/incremental replication to S3 and hand-maintained secondary indexes for eviction, pinning, and Pack GC.

## Consequences

- Metadata replication builds on SQLite's WAL/checkpoint lifecycle.
- Hot `stat`/`readdir` paths are served from the in-memory cache rather than hitting SQLite on every FUSE lookup.

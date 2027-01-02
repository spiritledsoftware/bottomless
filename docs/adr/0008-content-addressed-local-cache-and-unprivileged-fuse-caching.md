# Content-addressed Local Cache with unprivileged FUSE kernel caching

Local Cache stores hydrated data as content-addressed Chunk files on the host disk rather than per-inode whole-file copies, while relying on unprivileged kernel caching (`FUSE_WRITEBACK_CACHE`, `FOPEN_KEEP_CACHE`, `FOPEN_CACHE_DIR`, `readdirplus`, and `clone_fd` on Linux; `FOPEN_KEEP_CACHE` + long kernel TTLs on macOS) backed by an inline `pread()` path with a bounded read-only Chunk FD LRU cache.

> **Addendum:** `FOPEN_KEEP_CACHE` is Linux-only in `bottomless-fuse` (Darwin open never sets it); Darwin entry/attr TTLs are capped at `60s`, and macOS caching relies on those TTLs plus native FSKit `WriteBack` (ADR-0010).

## Considered Options

- **Single-Chunk Linux `FUSE_PASSTHROUGH` in v1:** Originally considered for zero-copy kernel reads of single-Chunk hydrated files, but primary-source Linux kernel verification (`docs/research/0002-fuse-passthrough-and-macfuse5.md`) confirmed `FUSE_PASSTHROUGH` still requires `capable(CAP_SYS_ADMIN)` in the initial user namespace (unusable by unprivileged desktop users), is mutually exclusive with `FUSE_WRITEBACK_CACHE` at `FUSE_INIT`, and rejects concurrent non-passthrough `O_RDWR` opens with `-EIO` while an `O_RDONLY` passthrough fd is open. Opt-in privileged/read-only passthrough is deferred to a tracked issue.
- **Per-inode whole-file hydrated cache:** Sacrifices local NVMe deduplication across identical files in different repos and forces full-file hydration before reads.

## Consequences

- Identical `node_modules` and Cargo Chunks across repositories are stored once on the local SSD as well as once in remote Packs.
- Linux mounts work completely unprivileged with concurrent `O_RDONLY` and `O_RDWR` handles while keeping warm repeated reads and bursty build writes in the Linux kernel page cache.
- Partial-file hydration and per-Chunk LRU eviction work uniformly across macOS, Linux, and future Windows.

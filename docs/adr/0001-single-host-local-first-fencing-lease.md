# Single-host local-first writer with a remote fencing lease

Each Volume is owned by a single active host writer at a time, guarded by a remote fencing lease, with disaster recovery via fresh-host restore from object storage. Unlike JuiceFS—which relies on a shared remote metadata engine for concurrent multi-host access—keeping metadata strictly local gives microsecond offline-capable POSIX operations and allows aggressive kernel caching without distributed cache invalidation.

## Considered Options

- **Shared remote metadata (Redis/Postgres/TiKV):** Enables concurrent multi-host mounts, but breaks offline operation and adds network latency to `stat`/`readdir` storms.
- **Sequential multi-host handoff in v1:** Useful later, so deferred to a tracked issue; the fencing lease design preserves a clean path to explicit handoff.

## Consequences

- Multi-host concurrent writes are out of scope for v1.
- Because no other host mutates the Volume concurrently, the mount layer can safely use long kernel attribute/entry cache TTLs.

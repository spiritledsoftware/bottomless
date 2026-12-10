# Use fuser on Linux and macOS behind a platform-neutral Vfs seam in v1

For v1, we mount Volumes through `fuser` on both Linux (FUSE3 with `FUSE_WRITEBACK_CACHE`, `FOPEN_KEEP_CACHE`, `readdirplus`, and `clone_fd`) and macOS (macFUSE 5.5+ FSKit backend via `MFMount.framework`), isolated behind a platform-neutral `Vfs` interface in `bottomless-core`. Because released `fuser 0.19.0` lacks `MFMount.framework` support, v1 pins a verified `cberner/fuser` `master` git revision (which also enables `Config::n_threads` on macOS) until `fuser 0.20` ships. Single-host ownership (ADR-0001) lets us use aggressive kernel entry, attribute, and page caching so warm workloads avoid userspace round-trips on both platforms.

## Considered Options

- **Native Swift FSKit `.appex` on macOS in v1:** Eliminates macFUSE's extra IPC/translation hop on cold metadata misses, but requires full Xcode, Apple FSKit entitlements/signing, and Swift↔Rust FFI before the storage engine is validated. Deferred to a tracked issue behind the `Vfs` seam.
- **Released crates.io `fuser 0.19.0`:** Links `libfuse2` (`fuse_mount_compat25`), which fails on macOS macFUSE 5.x FSKit mounts (see `docs/research/0002-fuse-passthrough-and-macfuse5.md`).
- **Pure-Rust NFSv3 loopback (`nfsserve`):** Zero third-party install, but introduces macOS NFSv3 cache staleness, AppleDouble `._*` xattr clutter, and locking/watcher issues for active developer trees.
- **Linux `rfuse3`/`fuse3` async crate:** Strong Linux async support, but Linux-centric; `fuser` provides one mature adapter across both v1 platforms with `Send + 'static` reply handles for non-blocking remote hydration.

## Consequences

- macOS v1 requires macFUSE `5.5+` on FSKit-capable macOS (`26.4+`/`27+`); no kext or Reduced Security boot changes are needed.
- Publishing `bottomless-fuse` to crates.io is blocked until `fuser 0.20` releases (tracked as a GitHub issue, alongside `FUSE_DARWIN_REPLY_BUF` zero-copy support).
- Future native macOS FSKit `.appex` and Windows (WinFsp/CfApi) adapters slot cleanly into the `Vfs` seam without rewriting storage or metadata logic.

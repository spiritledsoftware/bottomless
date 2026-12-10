# FUSE Passthrough, `fuser`, and macFUSE 5.x (`backend=fskit`)

## 1. Rust `fuser` Crate (`v0.19.0`)

- **Latest release:** `0.19.0` (published 2026-11-20 on [crates.io](https://crates.io/crates/fuser) / [GitHub](https://github.com/cberner/fuser/releases/tag/v0.19.0)).
  - Note: `mount2()` and `spawn_mount2()` were renamed to `mount()` and `spawn_mount()` in `0.18.0` ([`CHANGELOG.md`](https://github.com/cberner/fuser/blob/v0.19.0/CHANGELOG.md)).

### Multithreaded Request Handling

- [`Config`](https://github.com/cberner/fuser/blob/v0.19.0/src/mnt/mount_options.rs) exposes `n_threads: Option<usize>` (defaults to `1`) and `clone_fd: bool` (`FUSE_DEV_IOC_CLONE`).
- [`Session::run(self)`](https://github.com/cberner/fuser/blob/v0.19.0/src/session.rs) spawns `n_threads` OS threads (`fuser-0` .. `fuser-{i}`), each running `SessionEventLoop::event_loop()`.
  - In `0.19.0`, both `n_threads != 1` and `clone_fd: true` are **Linux-only** (`if !cfg!(target_os = "linux") && n_threads != 1` returns `Err(io::Error::other("n_threads != 1 is only supported on Linux"))`). (Unreleased `master` post-`0.19.0` adds `Config::n_threads` support on macOS.)
- Within each `SessionEventLoop::event_loop()`, the read-dispatch loop is **synchronous/non-concurrent** (reusing a single `FuseReadBuf` per thread) and calls `req.dispatch(self)` into `&self` `Filesystem` methods (`Filesystem` requires `Send + Sync + 'static` when mounted).
- `spawn_mount()` / `Session::spawn()` spawns a coordinator thread that calls `self.run()` and returns `BackgroundSession` (which unmounts and waits for the session to end on `Drop`).

### Reply Types: Signatures and `Send + 'static` Bounds

All five reply types in [`src/reply.rs`](https://github.com/cberner/fuser/blob/v0.19.0/src/reply.rs) are non-generic structs with no lifetime parameters, and all implement `pub(crate) trait Reply: Send + 'static`:

| Type | Key Methods | Inner State | `Send + 'static` |
|---|---|---|---|
| `ReplyData` | `data(self, data: &[u8])`, `error(self, err: Errno)` | `ReplyRaw` | Yes |
| `ReplyOpen` | `opened(self, fh: FileHandle, flags: FopenFlags)`, `open_backing(&self, fd: impl AsFd) -> io::Result<BackingId>`, `opened_passthrough(self, fh: FileHandle, flags: FopenFlags, backing_id: &BackingId)`, `error(self, err: Errno)` | `ReplyRaw` | Yes |
| `ReplyEntry` | `entry(self, ttl: &Duration, attr: &FileAttr, generation: Generation)`, `entry_with_ttls(...)`, `error(self, err: Errno)` | `ReplyRaw` | Yes |
| `ReplyAttr` | `attr(self, ttl: &Duration, attr: &FileAttr)`, `error(self, err: Errno)` | `ReplyRaw` | Yes |
| `ReplyDirectoryPlus` | `remaining_capacity(&self) -> usize`, `add<T: AsRef<OsStr>>(...) -> bool`, `ok(self)`, `error(self, err: Errno)` | `ReplyRaw` + `DirEntPlusList` (`Vec<u8>`) | Yes |

`ReplyRaw` holds `unique: ll::RequestId` (`u64` wrapper) and `sender: Option<ReplySender>`, where `ReplySender::Channel(ChannelSender(Arc<DevFuse>))` wraps `DevFuse(std::fs::File)`. Because `File` is `Send + Sync + 'static`, all five reply structs can be moved into `tokio::spawn(...)` or another thread to reply asynchronously.

---

## 2. Linux 6.9+ `FUSE_PASSTHROUGH` & `fuser` Support

### `fuser` Passthrough API (`v0.19.0`)

- **Feature flags:** None required; [`src/passthrough.rs`](https://github.com/cberner/fuser/blob/v0.19.0/src/passthrough.rs) is compiled unconditionally. At runtime, `BackingId::create_raw` returns `Err` on non-Linux targets (`!cfg!(target_os = "linux")`).
- **Capability negotiation:** Enable `InitFlags::FUSE_PASSTHROUGH` (`1 << 37`, [`init_flags.rs`](https://github.com/cberner/fuser/blob/v0.19.0/src/ll/flags/init_flags.rs)) and set `max_stack_depth >= 1` via `KernelConfig` during `Filesystem::init()`.
- **Open flow:**
  1. Call `reply.open_backing(&fd)` on `ReplyOpen` (or `ReplyCreate`) to issue `FUSE_DEV_IOC_BACKING_OPEN` and obtain a [`BackingId`](https://github.com/cberner/fuser/blob/v0.19.0/src/passthrough.rs) (also `BackingId::create_raw`, `BackingId::into_raw`, and `ReplyOpen::wrap_backing` for raw ID management).
  2. Call `reply.opened_passthrough(fh, flags, &backing_id)` (or `ReplyCreate::created_passthrough`), which sets `FopenFlags::FOPEN_PASSTHROUGH` and passes `backing_id.backing_id`.
  3. Keep `BackingId` alive (e.g., until `Filesystem::release()`); `Drop` issues `FUSE_DEV_IOC_BACKING_CLOSE`.

### `CAP_SYS_ADMIN` Requirement

- **Still required in the initial user namespace** across Linux 6.9 through current upstream Linux `master`:
  - In [`fs/fuse/backing.c`](https://github.com/torvalds/linux/blob/master/fs/fuse/backing.c), both `fuse_backing_open_file()` (for `S_IFREG`) and `fuse_backing_close()` check `capable(CAP_SYS_ADMIN)` (not `ns_capable()`), returning `-EPERM` otherwise, with the comment `/* TODO: relax CAP_SYS_ADMIN once backing files are visible to lsof */`.
  - Unprivileged desktop users without `CAP_SYS_ADMIN` in the initial user namespace cannot register regular-file backing fds for `FUSE_PASSTHROUGH`.

### `FUSE_I_CACHE_IO_MODE`, `O_RDONLY` Passthrough, and `O_RDWR` under `FUSE_WRITEBACK_CACHE`

1. **Connection-level mutual exclusion with `FUSE_WRITEBACK_CACHE`:**
   - In [`fs/fuse/inode.c`](https://github.com/torvalds/linux/blob/master/fs/fuse/inode.c) (`fuse_process_init_reply`), the kernel only sets `fc->passthrough = 1` when `!(flags & FUSE_WRITEBACK_CACHE)` (comment: *"Also don't allow the combination of FUSE_PASSTHROUGH and FUSE_WRITEBACK_CACHE, current design doesn't handle them together"*). A single mount cannot enable both `FUSE_PASSTHROUGH` and `FUSE_WRITEBACK_CACHE`.
2. **Per-inode mutual exclusion with `FUSE_I_CACHE_IO_MODE` (`IOM_CACHED`):**
   - Even without `FUSE_WRITEBACK_CACHE`, [`fs/fuse/iomode.c`](https://github.com/torvalds/linux/blob/master/fs/fuse/iomode.c) enforces strict per-inode mutual exclusion between passthrough (`IOM_UNCACHED`, `fuse_inode_backing(fi) != NULL`, `fi->iocachectr < 0`) and cached page-cache mode (`IOM_CACHED` / `FUSE_I_CACHE_IO_MODE`, `fi->iocachectr > 0`).
   - While an inode has an active passthrough open (e.g., `O_RDONLY`), any subsequent `open()` (e.g., `O_RDWR`) whose `OPEN` reply **omits** `FOPEN_PASSTHROUGH` is immediately rejected by `fuse_file_io_open()` with **`-EIO`** (`"FOPEN_PASSTHROUGH expected"`), and `fuse_file_cached_io_open()` also rejects it with **`-EIO`** (`"conflicting passthrough open"`).
   - If the `O_RDWR` `OPEN` reply **includes** `FOPEN_PASSTHROUGH` with a different `BackingId`, `fuse_inode_uncached_io_start()` returns `-EBUSY` -> **`-EIO`** (`"mismatched backing"`). If it reuses the same `BackingId`, [`fuse_passthrough_open()`](https://github.com/torvalds/linux/blob/master/fs/fuse/passthrough.c) calls `backing_file_open(file, file->f_flags, &fb->path, fb->cred)` using the backing path and the server's captured credentials (`fb->cred`).

---

## 3. macFUSE 5.x (`5.3`–`5.5`) `backend=fskit` on macOS

### Mount Options on `backend=fskit`

Per the [macFUSE FUSE Backends wiki](https://github.com/macfuse/macfuse/wiki/FUSE-Backends), [macFUSE 5.1–5.5 release notes](https://github.com/macfuse/macfuse/releases), and `macfuse/macfuse` issue tracker:

- **Supported (added in 5.1–5.5):**
  - `volname=NAME` (added 5.1.0; [5.1.0 release notes](https://github.com/macfuse/macfuse/releases/tag/macfuse-5.1.0))
  - `local` (added 5.1.0 as experimental; Disk Arbitration / Finder integration fixed in [5.5.0](https://github.com/macfuse/macfuse/releases/tag/macfuse-5.5.0))
  - `ro` / read-only mounts (added [5.5.0](https://github.com/macfuse/macfuse/releases/tag/macfuse-5.5.0) for macOS 26.4+)
  - `daemon_timeout` (added [5.5.0](https://github.com/macfuse/macfuse/releases/tag/macfuse-5.5.0))
- **Unsupported / ignored / refused in 5.3–5.5:**
  - `noappledouble`: **Not implemented** in 5.3–5.5 ([`macfuse/macfuse#1162`](https://github.com/macfuse/macfuse/issues/1162); maintainer `bfleischer` stated on 2026-10-26 that support is scheduled for macFUSE 5.6.0).
  - `owners`: **Refused** (`fuse: unknown option(s): -o owners`); FSKit mounts are always `noowners` ([`macfuse/macfuse#1245`](https://github.com/macfuse/macfuse/issues/1245)).
  - `sync_read`: **Ignored / no effect** ([`macfuse/macfuse#1215`](https://github.com/macfuse/macfuse/issues/1215)).
  - `entry_timeout=0` / `attr_timeout=0`: **Not honored** ([`macfuse/macfuse#1207`](https://github.com/macfuse/macfuse/issues/1207)).
  - `default_permissions`: Accepted by `libfuse`'s [`mount_darwin.c`](https://github.com/macfuse/library/blob/support/libfuse-3.18/lib/mount_darwin.c) (`KEY_KERN`), but the [FUSE Backends wiki](https://github.com/macfuse/macfuse/wiki/FUSE-Backends) notes *"Most mount options previously handled by the kernel are not implemented, yet"*. Additionally, FSKit did not forward caller `uid`/`gid` until macFUSE [5.4.0](https://github.com/macfuse/macfuse/releases/tag/macfuse-5.4.0) on macOS 27.
  - `FUSE_WRITEBACK_CACHE`: **Not supported** on macOS/macFUSE (`fuser` gates `InitFlags::FUSE_WRITEBACK_CACHE` behind `#[cfg(not(target_os = "macos"))]` in [`init_flags.rs`](https://github.com/cberner/fuser/blob/master/src/ll/flags/init_flags.rs)).

### Spotlight and `.metadata_never_index`

- Neither macFUSE's documentation/release notes nor Apple's FSKit documentation specify `.metadata_never_index` handling in FSKit. `.metadata_never_index` is a Spotlight (`mds`/`mds_stores`) root-level marker convention rather than a macFUSE/FSKit mount option; on FSKit mounts, indexing behavior is governed by macOS Spotlight (`mds` / Spotlight Privacy exclusions) rather than macFUSE's `FSModule`.

### `fuser` Support for `MFMount.framework` and `FUSE_DARWIN_REPLY_BUF`

- **Released `fuser` `v0.19.0`:** Does **not** support `MFMount.framework`, `backend=fskit`, or `FUSE_DARWIN_REPLY_BUF`. [`build.rs`](https://github.com/cberner/fuser/blob/v0.19.0/build.rs) probes `libfuse2` (`fuse >= 2.6.0`) via `pkg-config`, and [`src/mnt/fuse2.rs`](https://github.com/cberner/fuser/blob/v0.19.0/src/mnt/fuse2.rs) calls `fuse_mount_compat25()`, which returns `-1` on macOS in macFUSE's `libfuse-2.9` ([`helper.c`](https://github.com/macfuse/library/blob/support/libfuse-2.9/lib/helper.c)).
- **Unreleased `fuser` `master` (post-`0.19.0`):** [PR #788](https://github.com/cberner/fuser/pull/788) and [PR #804](https://github.com/cberner/fuser/pull/804) drop `libfuse` on macOS and dynamically load `MFMount.framework` (`MFChannelCreate`, `MFMount`, `MFChannelCopyNextMessage`, `MFChannelSendMessage`) in [`src/mnt/mfmount.rs`](https://github.com/cberner/fuser/blob/master/src/mnt/mfmount.rs) for `backend=fskit` on macOS 27+. However, even on `master`, `mfmount.rs` copies borrowed buffers via `MFMessageGetBodyBuffers` into `FuseReadBuf` and does **not** negotiate or use `FUSE_DARWIN_REPLY_BUF` / `FUSE_DARWIN_PAYLOAD_BUF` zero-copy buffers.

# In-House FUSE3 (Linux) & `MFMount.framework` (macOS) Transport and Kernel ABI

**Primary sources verified:**
- Local `MFMount.h`: [`/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/Headers/MFMount.h`](file:///Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/Headers/MFMount.h)
- Local macFUSE 5.5 `libfuse3` headers: `/usr/local/include/fuse3/{fuse_lowlevel.h,fuse_common.h}`
- `macfuse/library` (`support/libfuse-3.18` @ [`85f89460`](https://github.com/macfuse/library/tree/85f89460c4962ae94a84e25037326b22efb7f0e0)): `include/fuse_kernel.h`, `lib/fuse_lowlevel.c`, `lib/mount_darwin.c`, `lib/fuse_i.h`
- `torvalds/linux` (`master` @ [`09a36f38`](https://github.com/torvalds/linux/tree/09a36f3815fa2b8b490d085bd52abe1817fe9b25)): `include/uapi/linux/fuse.h`, `fs/fuse/dev.c`, `fs/fuse/inode.c`
- `libfuse/libfuse` (`master` @ [`90ba855d`](https://github.com/libfuse/libfuse/tree/90ba855d673ea8da82ff218e1666367d38599c55)): `lib/mount.c`, `util/fusermount.c`, `lib/fuse_opt.c`
- `cberner/fuser` (`master` @ [`a241bced`](https://github.com/cberner/fuser/tree/a241bced8d86def4b8310afe0150454f25b3c87a)): `src/mnt/mfmount.rs` (cross-check for `MFMount` runtime quirks)

---

## 1. macFUSE 5.5 `FUSE_DARWIN_REPLY_BUF` & `FUSE_DARWIN_PAYLOAD_BUF` Wire Protocol

### 1.1 `FUSE_INIT` Flags & Bit Collisions with Linux ABI >= 7.20

In [`macfuse/library` `include/fuse_kernel.h:534-550`](https://github.com/macfuse/library/blob/85f89460c4962ae94a84e25037326b22efb7f0e0/include/fuse_kernel.h#L534-L550), macFUSE defines Darwin-specific `fuse_init_in.flags` / `fuse_init_out.flags` bits that **reuse bit positions 21–30** because macFUSE's kernel/FSKit protocol stops at ABI **7.19** (`TODO(bf)` comment at lines 536–540):

| Bit | Value | Darwin (`fuse_kernel.h:542-549`) | Linux (`uapi/linux/fuse.h`) |
|---|---|---|---|
| `1 << 21` | `0x0020_0000` | `FUSE_DARWIN_REPLY_BUF` | `FUSE_ABORT_ERROR` |
| `1 << 22` | `0x0040_0000` | `FUSE_DARWIN_PAYLOAD_BUF` | `FUSE_MAX_PAGES` |
| `1 << 23` | `0x0080_0000` | `FUSE_DARWIN_ACCESS_EXT` | `FUSE_CACHE_SYMLINKS` |
| `1 << 24` | `0x0100_0000` | `FUSE_DARWIN_THREAD_SAFE` | `FUSE_NO_OPENDIR_SUPPORT` |
| `(1 << 25) \| (1 << 26)` | `0x0600_0000` | `FUSE_DARWIN_RENAME_EXT` | `FUSE_EXPLICIT_INVAL_DATA \| FUSE_MAP_ALIGNMENT` |
| `1 << 27` | `0x0800_0000` | `FUSE_DARWIN_FALLOCATE` | `FUSE_SUBMOUNTS` |
| `1 << 29` | `0x2000_0000` | `FUSE_DARWIN_CASE_INSENSITIVE` | `FUSE_SETXATTR_EXT` |
| `1 << 30` | `0x4000_0000` | `FUSE_DARWIN_SETVOLNAME` | `FUSE_INIT_EXT` |

> [!WARNING]
> **Critical Init Flag Rules:**
> 1. Never interpret bits 21–30 using Linux meanings on macOS (`minor <= 19`). `FUSE_INIT_EXT` (`1 << 30`) is **not** `FUSE_INIT_EXT` on Darwin — `1 << 30` is `FUSE_DARWIN_SETVOLNAME`, and `flags2` is unused on Darwin.
> 2. `FUSE_FILE_OPS` is `(1 << 2)` (`fuse_kernel.h:489`, same bit on both platforms; marked "not yet supported").
> 3. Flags `FUSE_NODE_RWLOCK`, `FUSE_CASE_INSENSITIVE`, `FUSE_XTIMES`, and `FUSE_VOL_RENAME` from older macFUSE 2.x/3.x are **not** in `libfuse-3.18` `fuse_kernel.h` — they were replaced by `FUSE_DARWIN_THREAD_SAFE`, `FUSE_DARWIN_CASE_INSENSITIVE`, `FUSE_DARWIN_SETVOLNAME`, and `FUSE_GETXTIMES` (opcode 62).

In `lib/fuse_lowlevel.c:3365-3381` and `3438-3443`, `libfuse` enables `FUSE_DARWIN_REPLY_BUF`, `FUSE_DARWIN_PAYLOAD_BUF`, `FUSE_DARWIN_THREAD_SAFE`, and `FUSE_DARWIN_RENAME_EXT` by default whenever the kernel/FSKit advertises them in `fuse_init_in.flags`.

### 1.2 `FUSE_DARWIN_REPLY_BUF` Exact Send Protocol

`MFMount.h:204-241` defines:
```c
ssize_t MFMessageGetReplyBuffer(MFMessageRef _Nonnull message, void * _Nullable * _Nonnull buffer);
```
- Returns `> 0` (the byte capacity of the transport-provided reply buffer) and stores a non-NULL borrowed pointer in `buffer` if a reply buffer is attached.
- Returns `0` and stores `NULL` in `buffer` if the message has no reply buffer.
- Returns `-1` (`errno = EINVAL`) on invalid arguments.

**How replies are sent when `MFMessageGetReplyBuffer` returns `res > 0` (`lib/fuse_lowlevel.c:1306-1365`, `fuse_reply_data_mfch`):**
1. **Capacity check:** If `payload_len > (size_t)res`, abort and reply with `EIO` (`fuse_reply_err(req, EIO)`).
2. **Copy into borrowed buffer:** Copy the `N` reply payload bytes (`0 <= N <= res`) directly into `reply_buf`.
3. **Wire `iovec` passed to `MFChannelSendMessage`:**
   - **Do NOT** pass `reply_buf` in `iov`!
   - Pass **2 iovecs**:
     - `iov[0]`: `struct fuse_out_header` with `unique = req->unique`, `error = 0`, and `len = sizeof(struct fuse_out_header) + sizeof(struct fuse_reply_buf_out)` = `16 + 8 = 24` bytes (`lib/fuse_lowlevel.c:361, 413-417, 1356-1362`).
     - `iov[1]`: `struct fuse_reply_buf_out` ([`fuse_kernel.h:1418-1421`](https://github.com/macfuse/library/blob/85f89460c4962ae94a84e25037326b22efb7f0e0/include/fuse_kernel.h#L1418-L1421)):
       ```c
       struct fuse_reply_buf_out {
           uint32_t size;    // N (actual bytes written into reply_buf)
           uint32_t padding; // 0
       };
       ```
4. **When `N == 0`:** `0 <= reply_buf_size`, `fuse_reply_buf_out { size: 0, padding: 0 }`, `out.len = 24`.
5. **When replying with an error (`-errno`):** `fuse_reply_err(req, err)` (`lib/fuse_lowlevel.c:560-563`) sends **only 1 iovec** (`iov[0] = fuse_out_header { len: 16, error: -err, unique }`), with **no** `fuse_reply_buf_out`.
6. **When `MFMessageGetReplyBuffer` returns `0` (`NULL` reply buffer):** Fall back to standard inline reply: `[fuse_out_header { len: 16 + N, error: 0, unique }, iovec(data, N)]` (`lib/fuse_lowlevel.c:1323-1325`).
7. **Which opcodes get a reply buffer?** In `macfuse/library`, `fuse_reply_data` (used by `FUSE_READ` in `lib/fuse.c:4235`) routes through `fuse_reply_data_mfch`, while `fuse_reply_buf` (used by `READDIR`, `READDIRPLUS`, `GETXATTR`, `LISTXATTR`, `READLINK`) sends inline `iov` without calling `MFMessageGetReplyBuffer`. However, `fuse_darwin_req_get_reply_buf()` (`lib/fuse_lowlevel.c:4087-4104`) works on *any* `MFMessageRef` where the transport attached a reply buffer. Checking `MFMessageGetReplyBuffer(msg, &buf)` at reply time handles both cases uniformly without hardcoding opcodes.

### 1.3 `MFMessageRef` Lifetime & Thread Safety

- **Lifetime (`MFMount.h:221-223`, `lib/fuse_lowlevel.c:250, 4446, 4528`):**
  - `MFChannelCopyNextMessage` returns a retained `MFMessageRef` (+1 refcount).
  - `reply_buf` (from `MFMessageGetReplyBuffer`) and `body_bufs` (from `MFMessageGetBodyBuffers`) are **borrowed** from `MFMessageRef` and remain valid **only until `MFRelease(mfmsg)`**.
  - Therefore, `MFMessageRef` **must remain retained until AFTER `MFChannelSendMessage` returns** when using `reply_buf` (or `body_bufs[1]` zero-copy payload).
  - In `lib/fuse_lowlevel.c:4446` + `250`, `req` retains `req->mfmsg = MFRetain(mfmsg)` on allocation and calls `MFRelease(req->mfmsg)` in `destroy_req` *after* `send_reply_iov` -> `MFChannelSendMessage` has completed.
- **Cross-thread safety:** `MFMount.h` defines `MFRetain` / `MFRelease` as CoreFoundation-compatible opaque reference counting (`MFTypeRef`), and `MFChannelRef` / `MFMessageRef` are safe to retain, pass across threads (e.g., to Tokio `remote_rt` workers), reply via `MFChannelSendMessage`, and release with `MFRelease`. Note `MFMount.h:93, 111`: passing `NULL` to `MFRetain` or `MFRelease` crashes the process.

### 1.4 `FUSE_DARWIN_PAYLOAD_BUF` & `MFMessageGetBodyBuffers`

- **Init flag:** `FUSE_DARWIN_PAYLOAD_BUF` (`1 << 22`, `fuse_kernel.h:543`) is an explicit `FUSE_INIT` capability flag negotiated in `fuse_init_in.flags` / `fuse_init_out.flags` (`lib/fuse_lowlevel.c:3367-3368, 3439, 3576-3577`).
- **How `MFMessageGetBodyBuffers` splits buffers (`MFMount.h:169-186`, `lib/fuse_lowlevel.c:4384-4396, 4998-5011`):**
  - Returns `body_count` (`1` or `2`):
    - `body_bufs[0]`: Structured message data (`fuse_in_header` + fixed-size op struct / names).
    - `body_bufs[1]` (optional, when `body_count == 2`): Raw variable-length operation payload (e.g., `FUSE_WRITE` data bytes, `FUSE_NOTIFY_REPLY`).
  - Look at `lib/fuse_lowlevel.c:4500-4512`: `libfuse` handles `body_count == 2` (`pbuf.size > 0`) specifically for `FUSE_WRITE` and `FUSE_NOTIFY_REPLY` (returning `EIO` for other opcodes if `pbuf.size > 0`).
  - Note: `MFMessageGetBodySize(msg)` returns the sum of all body buffer lengths (`body_bufs[0].iov_len + body_bufs[1].iov_len`), excluding any reply buffer (`MFMount.h:143, 225-227`).

---

## 2. Darwin vs. Linux FUSE ABI Struct Layouts & Differences

All structs are little-endian and 64-bit aligned (`FUSE_REC_ALIGN(x) = ((x) + 7) & ~7`, `fuse_kernel.h:1167-1168`).

### 2.1 Structs That Differ Between Linux (`uapi/linux/fuse.h`) and Darwin (`macfuse/fuse_kernel.h`)

| Struct | Linux Size | Darwin Size | Exact Darwin Differences (`#ifdef __APPLE__`) |
|---|---|---|---|
| `fuse_attr` | 88 B | **104 B** | Inserts `btime: u64` after `ctime` (`fuse_kernel.h:293`), `btimensec: u32` after `ctimensec` (`:299`), `flags_darwin: u32` after `rdev` (`:314`). `libfuse` copies `flags` into `flags_darwin` (`lib/fuse_lowlevel.c:820`). |
| `fuse_entry_out` | 128 B | **144 B** | Embeds `fuse_attr` (+16 B). `FUSE_COMPAT_ENTRY_OUT_SIZE` is `120` on Linux, **`136`** on Darwin (`:750`). |
| `fuse_attr_out` | 104 B | **120 B** | Embeds `fuse_attr` (+16 B). `FUSE_COMPAT_ATTR_OUT_SIZE` is `96` on Linux, **`112`** on Darwin (`:787`). |
| `fuse_direntplus` | 152 B + name | **168 B + name** | Embeds `fuse_entry_out` (+16 B) + `fuse_dirent` (24 B). |
| `fuse_setattr_in` | 88 B | **128 B** | Appends `bkuptime: u64`, `ctime_darwin: u64`, `btime: u64`, `bkuptimensec: u32`, `ctimensec_darwin: u32`, `btimensec: u32`, `flags: u32` (`:869-885`). |
| `fuse_setxattr_in` | 16 B (`8` compat) | **16 B** | Linux: `{ size, flags, setxattr_flags, padding }` (`FUSE_COMPAT_SETXATTR_IN_SIZE = 8` unless `FUSE_SETXATTR_EXT`). Darwin: `{ size, flags, position, setxattr_flags }` (`FUSE_COMPAT_SETXATTR_IN_SIZE = 16`, `:959-975`). |
| `fuse_getxattr_in` | 8 B | **16 B** | Darwin appends `position: u32, padding2: u32` (`:980-983`). |
| `fuse_rename_in` / `fuse_rename2_in` | 8 B / 16 B | **16 B on `FUSE_RENAME`!** | When `FUSE_DARWIN_RENAME_EXT` is negotiated (ABI 7.19), macFUSE sends opcode **`FUSE_RENAME` (12)** with **`struct fuse_rename2_in` (16 B)** (`lib/fuse_lowlevel.c:2020-2027`). |

### 2.2 Structs Identical on Both Platforms

- `fuse_in_header` (40 B: `len: u32, opcode: u32, unique: u64, nodeid: u64, uid: u32, gid: u32, pid: u32, total_extlen: u16, padding: u16`)
- `fuse_out_header` (16 B: `len: u32, error: i32, unique: u64`)
- `fuse_kstatfs` (80 B) / `fuse_statfs_out` (80 B)
- `fuse_init_in` (64 B: `major, minor, max_readahead, flags, flags2, unused[11]: u32`) / `fuse_init_out` (**64 B**: `major, minor, max_readahead, flags, max_background: u16, congestion_threshold: u16, max_write, time_gran, max_pages: u16, map_alignment: u16, flags2, max_stack_depth, request_timeout: u16, unused[11]: u16`; `FUSE_COMPAT_INIT_OUT_SIZE = 8`, `FUSE_COMPAT_22_INIT_OUT_SIZE = 24`)
- `fuse_getattr_in` (16 B: `getattr_flags: u32, dummy: u32, fh: u64`)
- `fuse_open_in` (8 B: `flags: u32, open_flags: u32`), `fuse_create_in` (16 B: `flags: u32, mode: u32, umask: u32, open_flags: u32`), `fuse_open_out` (16 B wire encoding: `fh: u64, open_flags: u32, backing_id: i32`; Linux 6.19+ extends this to 24 B with `backing_id_64`, but `OPEN`/`CREATE` replies are variable-length so encoding 16 B remains valid on all kernels)
- `fuse_read_in` (40 B), `fuse_write_in` (40 B; `FUSE_COMPAT_WRITE_IN_SIZE = 24`), `fuse_write_out` (8 B)
- `fuse_getxattr_out` (8 B), `fuse_lk_in` (48 B), `fuse_lk_out` (24 B), `fuse_file_lock` (24 B)
- `fuse_flush_in` (24 B), `fuse_fsync_in` (16 B), `fuse_release_in` (24 B), `fuse_access_in` (8 B)
- `fuse_mkdir_in` (8 B), `fuse_link_in` (8 B), `fuse_forget_in` (8 B), `fuse_batch_forget_in` (8 B), `fuse_forget_one` (16 B), `fuse_interrupt_in` (8 B)
- `fuse_dirent` (24 B + `name[]`, padded to 8-byte boundary via `FUSE_DIRENT_ALIGN`)

### 2.3 Key Flag & Opcode Differences

- **`FATTR_*` (`fuse_kernel.h:387-404`):** Bits `0..11` (`FATTR_MODE` .. `FATTR_KILL_SUIDGID`) are identical. Darwin adds `FATTR_BTIME = 1 << 28`, `FATTR_DARWIN_CTIME = 1 << 29`, `FATTR_BKUPTIME = 1 << 30`, `FATTR_FLAGS = 1 << 31`.
- **`FOPEN_*` (`fuse_kernel.h:418-429`):** Bits `0..7` (`FOPEN_DIRECT_IO` .. `FOPEN_PASSTHROUGH`) are identical. Darwin adds `FOPEN_PURGE_ATTR = 1 << 30`, `FOPEN_PURGE_UBC = 1 << 31`.
- **Open, Create & Getattr flags (`uapi/linux/fuse.h:555, 630`, `fuse_kernel.h:568, 642`):** `FUSE_GETATTR_FH = 1 << 0` (in `fuse_getattr_in.getattr_flags`), `FUSE_OPEN_KILL_SUIDGID = 1 << 0` (in `fuse_open_in.open_flags` and `fuse_create_in.open_flags`).
- **Write & Lock flags (`fuse_kernel.h:573-587`):** `FUSE_LK_FLOCK = 1 << 0`, `FUSE_WRITE_CACHE = 1 << 0`, `FUSE_WRITE_LOCKOWNER = 1 << 1`, `FUSE_WRITE_KILL_SUIDGID = 1 << 2` (alias `FUSE_WRITE_KILL_PRIV`).
- **`RENAME` flags:** On Linux (`<linux/fs.h>`), `RENAME_NOREPLACE = 1`, `RENAME_EXCHANGE = 2`, `RENAME_WHITEOUT = 4`. On macOS (`<sys/stdio.h:36-37>`, `fuse_common.h:50-58`), `RENAME_EXCHANGE` (`RENAME_SWAP`) = `2`, `RENAME_NOREPLACE` (`RENAME_EXCL`) = **`4`**.
- **Darwin-only `fuse_opcode` values (`fuse_kernel.h:719-724`):**
  - `FUSE_MONITOR = 60`
  - `FUSE_SETVOLNAME = 61`
  - `FUSE_GETXTIMES = 62`
  - `FUSE_EXCHANGE = 63`
  - Return `-ENOSYS` for unsupported Darwin opcodes.

---

## 3. macOS `MFMount.framework` Lifecycle & Quirks

- **Library path & symbols:** `dlopen("/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount", RTLD_NOW)` (confirmed via `nm -gU`):
  - `MFRetain`, `MFRelease`
  - `MFMessageGetBodySize`, `MFMessageGetBodyBuffers`, `MFMessageGetReplyBuffer`
  - `MFChannelCreate`, `MFChannelCreateWithDeviceFileDescriptor` (weak/deprecated), `MFChannelGetFileDescriptor`, `MFChannelGetFlags`, `MFChannelSetFlags`, `MFChannelInterrupt`, `MFChannelWaitForNextMessage`, `MFChannelCopyNextMessage`, `MFChannelSendMessage`, `MFChannelClose`
  - `MFMount`
  - `MFMountVersionNumber` (`f64`, `>= 6.0` for macFUSE 5.5.0; `fuser/src/mnt/mfmount.rs:42-46, 94`)
- **Mount threading model:**
  - `MFMount(channel, mountPoint, options, quiet)` **blocks** until the volume has answered its initial requests (`FUSE_INIT`, root `FUSE_GETATTR`, `FUSE_STATFS`, etc.).
  - Both `macfuse/library` (`lib/mount_darwin.c:543-585`) and `fuser` (`src/mnt/mfmount.rs:201-284`) create the `MFChannelRef` first, spawn a dedicated background thread to call `MFMount(...)`, and concurrently run/start the `MFChannelCopyNextMessage` worker loop.
  - Note: `mountPoint` must be canonicalized (macFUSE passes it to a helper service that rejects relative paths, `fuser/src/mnt/mfmount.rs:526`). `options` must include `backend=fskit`.
- **Multi-thread safety:** `MFChannelCopyNextMessage` and `MFChannelSendMessage` are thread-safe across multiple worker threads sharing one `MFChannelRef` (`MFMount.h:482`, `fuser/src/mnt/mfmount.rs:157`).
- **Shutdown sequence:**
  1. Unmount via `unmount(mountpoint, 0)` (or `MNT_FORCE` if hung).
  2. Call `MFChannelInterrupt(ch)` to wake blocked `MFChannelCopyNextMessage` / `MFChannelWaitForNextMessage` calls (`EINTR`).
  3. Call `MFChannelClose(ch)` **at most once** (guarded by an `AtomicBool`; calling `MFChannelClose` on an already-closed channel is UB per `MFMount.h:592-593`, and `lib/fuse_lowlevel.c:4634-4641` guards it with `mfch_closed`).
  4. Release the channel with `MFRelease(ch)` only after `MFMount()` thread and all worker threads have exited (`MFMount.h:689-690`).
- **Caller UID/GID filtering (`SessionACL`) on macOS `< 27` vs `>= 27`:**
  - On macOS `< 27`, macFUSE's FSKit backend does not forward caller UID/GID — every request arrives with `uid = 0` (`fuser/src/mnt/mfmount.rs:601-633`). Only `SessionACL::All` works on macOS `< 27`.
  - On macOS `27+` (with macFUSE 5.4.0+), caller UID/GID are forwarded, but macFUSE itself still issues internal `STATFS`/probe requests as `uid = 0`, so `SessionACL::Owner` must be treated as `RootAndOwner` (`fuser/src/mnt/mfmount.rs:594-599`).

---

## 4. Linux `/dev/fuse` & `fusermount3` Mount / Clone / I/O Protocol

### 4.1 `fusermount3` Invocation & `SCM_RIGHTS`

From `libfuse/libfuse` [`lib/mount.c:604-680`](https://github.com/libfuse/libfuse/blob/90ba855d673ea8da82ff218e1666367d38599c55/lib/mount.c#L604-L680) and [`lib/mount.c:437-478`](https://github.com/libfuse/libfuse/blob/90ba855d673ea8da82ff218e1666367d38599c55/lib/mount.c#L437-L478):
1. Create a Unix socketpair: `socketpair(AF_UNIX, SOCK_STREAM, 0, fds)`.
2. Set `_FUSE_COMMFD` in child env to `fds[0]` (`lib/mount.c:625`, `util/fusermount.c:55, 1964`). Close `fds[1]` in child, `fds[0]` in parent.
3. Exec `fusermount3 -o <opts> -- <mountpoint>` (fall back to `fusermount` if `fusermount3` is absent).
4. **Option escaping (`lib/fuse_opt.c` `add_opt_common`):** Commas `,` and backslashes `\` inside option values (such as `fsname=...` or `subtype=...`) **must** be escaped with a leading `\` (`\,` and `\\`).
5. Receive the `/dev/fuse` fd from `fds[1]` via `recvmsg()` with `CMSG_FIRSTHDR` / `SCM_RIGHTS` (`lib/mount.c:437-478`), set `FD_CLOEXEC`, and (unless `auto_unmount`) close `fds[1]` and `waitpid(pid, ...)`.

### 4.2 Direct `mount(2)` Fallback (Root / `CAP_SYS_ADMIN`)

From `libfuse/libfuse` `lib/mount.c:808-959` and `torvalds/linux` `fs/fuse/inode.c:854-972, 1962`:
1. `open("/dev/fuse", O_RDWR | O_CLOEXEC)` and `stat(mountpoint)`.
2. Call `mount(source, mountpoint, "fuse" /* or "fuse.<subtype>" */, MS_NOSUID | MS_NODEV | flags, data)` where `data` includes:
   `fd=<fd>,rootmode=<st_mode & S_IFMT in octal, e.g. 040000>,user_id=<uid>,group_id=<gid>` plus any kernel mount options (`allow_other`, `default_permissions`, etc.).
3. If `mount(2)` fails with `EPERM`, fall back to `fusermount3`.

### 4.3 `FUSE_DEV_IOC_CLONE` Multi-Queue Cloning

From `torvalds/linux` [`include/uapi/linux/fuse.h:1187-1188`](https://github.com/torvalds/linux/blob/09a36f3815fa2b8b490d085bd52abe1817fe9b25/include/uapi/linux/fuse.h#L1187-L1188) and [`fs/fuse/dev.c:2165-2197`](https://github.com/torvalds/linux/blob/09a36f3815fa2b8b490d085bd52abe1817fe9b25/fs/fuse/dev.c#L2165-L2197):
- `FUSE_DEV_IOC_CLONE` = `_IOR(229, 0, uint32_t)` (`0x8004e500` on x86_64, arm64, riscv64).
- Per worker thread: `open("/dev/fuse", O_RDWR | O_CLOEXEC)` -> `ioctl(cloned_fd, FUSE_DEV_IOC_CLONE as libc::Ioctl, &master_fd_u32)`. Each cloned fd gets its own `fuse_pqueue` (`fuse_dev_install_with_pq`), avoiding lock contention on `fpq->lock` across threads. **Per-queue reply affinity:** replies **must** be written back to the exact `cloned_fd` that `read()` the request (writing to `master_fd` fails with `-ENOENT` because `req->in.h.unique` lives in `fud_i->pq.processing`, not `master_fd`'s queue).

### 4.4 Read Buffer Sizing & `/dev/fuse` Error Semantics

- **Read buffer size (`fs/fuse/dev.c:1449-1453`, `lib/fuse_i.h:570`):**
  The kernel enforces:
  `nbytes >= max(FUSE_MIN_READ_BUFFER (8192), sizeof(fuse_in_header) (40) + sizeof(fuse_write_in) (40) + max_write)`
  Otherwise `read()` fails with `-EINVAL`. `libfuse` allocates `max_write + FUSE_BUFFER_HEADER_SIZE (4096)` (clamped to `>= 8192`).
- **`read()` errors (`fs/fuse/dev.c:1453-1525`):**
  - `EINTR`: Signal interrupted wait; retry loop.
  - `ENOENT`: Caller received a fatal signal (`SIGKILL` / Ctrl-C) mid-dequeue in `fuse_dev_do_read`; **retry loop** (do not kill the worker thread).
  - `EAGAIN`: `O_NONBLOCK` and no pending request; retry loop.
  - `ENODEV`: Filesystem unmounted or connection closed cleanly; exit worker loop.
  - `ECONNABORTED`: Connection aborted via `/sys/fs/fuse/connections/<id>/abort` (when `FUSE_ABORT_ERROR` is negotiated); exit worker loop.
  - `EINVAL`: Read buffer smaller than kernel minimum.
- **`writev()` errors (`fs/fuse/dev.c:1778-1866`):**
  - `EINTR`: Signal interrupted write; retry `writev`.
  - `ENOENT`: Request was interrupted/aborted or connection closed before reply arrived — **benign**, ignore and continue.
  - `EINVAL`: Malformed reply (`nbytes < 16`, `oh.len != nbytes`, `oh.error <= -512 || oh.error > 0`, or payload size mismatch).
  - `ENODEV`: Device closed.

### 4.5 Future `#4` (`FUSE_PASSTHROUGH`) Ioctls

From `torvalds/linux` [`include/uapi/linux/fuse.h:1173-1190`](https://github.com/torvalds/linux/blob/09a36f3815fa2b8b490d085bd52abe1817fe9b25/include/uapi/linux/fuse.h#L1173-L1190):
- `struct fuse_backing_map { int32_t fd; uint32_t flags; uint64_t padding; }`
- `FUSE_DEV_IOC_BACKING_OPEN = _IOW(229, 1, struct fuse_backing_map)` (returns `backing_id > 0` as `ioctl` return value)
- `FUSE_DEV_IOC_BACKING_CLOSE = _IOW(229, 2, uint32_t)` (takes `&backing_id`)
- Note: Linux 6.19+ (`7.47`) also added `FUSE_DEV_IOC_BACKING_CREATE` (`_IOW(229, 4, struct fuse_backing_create_in)`) for 64-bit `backing_id_64`.

---

## 5. `FUSE_INIT` Sizing, Minor Version Echoing & `FUSE_INTERRUPT` Semantics

### 5.1 `fuse_init_out` Reply Length & `do_init()` Rules

From `macfuse/library` (`lib/fuse_lowlevel.c:3240, 3265-3279, 3631-3634, 3662`) and `torvalds/linux` (`fs/fuse/inode.c:1333-1557, 1624-1657`):

1. **Kernel `in.major > 7` (major version downgrade):**
   - `do_init()` sets `outarg.major = FUSE_KERNEL_VERSION` (`7`), `outarg.minor = FUSE_KERNEL_MINOR_VERSION`, sends the full `sizeof(outarg)` (**64 B**), and waits for a second `FUSE_INIT` request with `major == 7`. (`in.major < 7` replies `-EPROTO`.)
2. **Reply length by `in.minor` (`lib/fuse_lowlevel.c:3631-3634`):**
   - `in.minor < 5` -> **`FUSE_COMPAT_INIT_OUT_SIZE` (8 B)** (`major`, `minor`).
   - `5 <= in.minor < 23` -> **`FUSE_COMPAT_22_INIT_OUT_SIZE` (24 B)** (`major` .. `max_write`).
     - **Darwin ABI `7.19` (`in.minor == 19 < 23`) sends 24 B.** Fields past offset 24 (`time_gran`, `max_pages`, `flags2`, etc.) are omitted on the wire; macFUSE's kext/FSKit handles `max_write` up to 32 MiB directly without `max_pages` (`lib/fuse_lowlevel.c:3282-3294`).
   - `in.minor >= 23` -> **`sizeof(struct fuse_init_out)` (64 B)**.
   - On Linux, `fuse_new_init()` (`fs/fuse/inode.c:1628-1630`) sets `ia->args.out_argvar = true` and `out_args[0].size = sizeof(ia->out)` (64 B, zero-initialized), and `fuse_send_init()` (`:1645-1647`) ignores short reply lengths.
3. **Echoing `outarg.minor` on Linux (`7.33` / `7.36`):**
   - `process_init_reply()` (`fs/fuse/inode.c:1386-1541`) rejects `outarg.major != 7` (`-ENOTCONN`), stores `fc->minor = outarg.minor`, and uses `outarg.minor` for legacy version gates (`< 5` forces `max_write = 4096`, `< 6` skips flags/limits, `< 9` skips `FUSE_EXPORT_SUPPORT`, `< 13` skips `max_background`/`congestion_threshold`, `< 17` falls back to `FUSE_POSIX_LOCKS` for flock).
   - Modern capabilities such as `FUSE_HANDLE_KILLPRIV_V2` (`1 << 28`, introduced in `7.33`) and `FUSE_INIT_EXT` (`1 << 30`, introduced in `7.36`, gating 64-bit `flags2`) are controlled by capability bits in `outarg.flags` / `outarg.flags2` (`fs/fuse/inode.c:1397-1398, 1470-1473`).
   - `libfuse` sets `outarg.minor = FUSE_KERNEL_MINOR_VERSION` (`lib/fuse_lowlevel.c:3266`); an in-house implementation should echo `outarg.minor = min(in.minor, SUPPORTED_MINOR)` (e.g., `36` when supporting up to `7.36`, or `in.minor` if `>= 36`) so `fc->minor >= 17` and `outarg.minor <= in.minor`.

### 5.2 `FUSE_INTERRUPT` Wire Semantics

From `torvalds/linux` (`fs/fuse/dev.c:1284-1307, 1823-1839`) and `macfuse/library` (`lib/fuse_lowlevel.c:2754-2846, 4461-4474`):

- **Request format (`fs/fuse/dev.c:1284-1295`):** `fuse_in_header { opcode: FUSE_INTERRUPT, unique: target_unique | FUSE_INT_REQ_BIT, len: 48 }` followed by `fuse_interrupt_in { unique: target_unique }` (8 B).
- **Normal handling — NO reply:** The kernel does **not** wait on `FUSE_INTERRUPT`; it only waits on the original `target_unique` request. Userspace may cancel the in-flight `target_unique` operation (replying `-EINTR` to `target_unique`, or completing it normally) and sends **no reply** for `FUSE_INTERRUPT` itself.
- **If userspace writes a reply with `oh.unique & FUSE_INT_REQ_BIT` (`fs/fuse/dev.c:1823-1839`):**
  - `nbytes != 16` (`sizeof(fuse_out_header)`) -> `write()` returns `-EINVAL`.
  - `oh.error == -ENOSYS` -> sets `fch->no_interrupt = 1`, permanently disabling `FUSE_INTERRUPT` on the connection (used by `libfuse` when `no_interrupt` is configured).
  - `oh.error == -EAGAIN` -> calls `queue_interrupt(req)` to re-queue `FUSE_INTERRUPT` if the target request is still `FR_SENT` and not `FR_FINISHED`.
  - Any other `oh.error` (including `0`) -> no-op (`err = 0`).
- **Race handling in `libfuse` (`lib/fuse_lowlevel.c:2795-2846, 4466-4474`):**
  - **Target in flight (`se->list`):** Marks `curr->interrupted = 1`, runs any interrupt callback, and destroys the `FUSE_INTERRUPT` request without replying.
  - **Target not yet seen (or already finished):** Queues `FUSE_INTERRUPT` on `se->interrupts`. On the next non-`FUSE_INTERRUPT` request, `check_interrupt()` checks `se->interrupts`: if the arriving request matches `u.i.unique`, it marks `req->interrupted = 1` and drops the interrupt without replying; otherwise it pops the oldest unmatched entry from `se->interrupts` and replies **`-EAGAIN`** so the kernel either drops it (if the target already finished) or re-sends it (if the target is still in flight on another worker).

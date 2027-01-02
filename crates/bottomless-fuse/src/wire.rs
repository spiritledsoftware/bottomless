//! Always-compiled dual-dialect (`Linux` / `Darwin`) FUSE wire protocol codec.
//!
//! All encoding and decoding uses checked slice cursors and `from_ne_bytes` / `to_ne_bytes`
//! (zero `unsafe`, zero unaligned pointer casts, zero padding UB). Both dialects compile
//! unconditionally on every target OS so Linux CI verifies Darwin ABI codecs and macOS dev
//! verifies Linux ABI codecs.

use std::time::Duration;

use bottomless_core::vfs::{
    ByteRangeLockKind, FlockKind, OpenFlags as VfsOpenFlags, StatFs, XattrFlags,
};

use crate::types::{
    AccessFlags, BsdFileFlags, FopenFlags, FuseErrno, FuseFileAttr, FuseFileType, RenameFlags,
    TimeOrNow, WriteFlags,
};

/// Wire dialect selecting struct layouts, capability bit meanings, and errno/flag constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dialect {
    Linux,
    Darwin,
}

impl Dialect {
    /// Wire dialect of the current compilation target.
    pub const fn host() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Darwin
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Linux
        }
    }

    /// Maximum FUSE kernel ABI minor version advertised by this dialect.
    pub const fn max_minor(self) -> u32 {
        match self {
            Self::Darwin => 19,
            Self::Linux => 36,
        }
    }
}

/// FUSE kernel protocol major version.
pub const FUSE_KERNEL_VERSION: u32 = 7;

/// Minimum supported FUSE kernel protocol minor version (macFUSE 5.5 FSKit = 7.19).
pub const FUSE_MIN_KERNEL_MINOR_VERSION: u32 = 19;

/// Wire size of `struct fuse_in_header`.
pub const FUSE_IN_HEADER_SIZE: usize = 40;

/// Wire size of `struct fuse_out_header`.
pub const FUSE_OUT_HEADER_SIZE: usize = 16;

/// Wire size of `struct fuse_reply_buf_out` (macOS `FUSE_DARWIN_REPLY_BUF`).
pub const FUSE_REPLY_BUF_OUT_SIZE: usize = 8;

/// Wire size of `FUSE_COMPAT_22_INIT_OUT_SIZE` (used for `5 <= in.minor < 23`, incl. Darwin 7.19).
pub const FUSE_COMPAT_22_INIT_OUT_SIZE: usize = 24;

/// Wire size of full `struct fuse_init_out` (`in.minor >= 23` and `in.major > 7` downgrade).
pub const FUSE_INIT_OUT_SIZE: usize = 64;

/// Minimum wire size of `struct fuse_init_in` (Darwin 7.19 and Linux < 7.36 send 16 B).
pub const FUSE_MIN_INIT_IN_SIZE: usize = 16;

/// macOS HFS+ 1904 zero-epoch sentinel (`-2_082_844_800` seconds before Unix epoch)
/// that macOS sometimes passes in `FUSE_SETATTR` `btime` (macFUSE #1042).
pub const DARWIN_BTIME_1904_SENTINEL_SECS: i64 = -2_082_844_800;

/// Common FUSE `INIT` capability flags (`bits 0..=20` are shared between Linux and Darwin).
#[allow(dead_code)]
pub mod init_flags {
    use super::Dialect;

    pub const FUSE_ASYNC_READ: u32 = 1 << 0;
    pub const FUSE_POSIX_LOCKS: u32 = 1 << 1;
    pub const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
    pub const FUSE_BIG_WRITES: u32 = 1 << 5;
    pub const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
    pub const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
    pub const FUSE_ASYNC_DIO: u32 = 1 << 15;
    pub const FUSE_WRITEBACK_CACHE: u32 = 1 << 16;
    pub const FUSE_NO_OPEN_SUPPORT: u32 = 1 << 17;
    pub const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;
    pub const FUSE_FLOCK_LOCKS: u32 = 1 << 10;

    // Linux-only bits >= 21 (NEVER use on Darwin — bits 21..=30 collide with macFUSE!)
    pub const LINUX_FUSE_ABORT_ERROR: u32 = 1 << 21;
    pub const LINUX_FUSE_MAX_PAGES: u32 = 1 << 22;
    pub const LINUX_FUSE_CACHE_SYMLINKS: u32 = 1 << 23;
    pub const LINUX_FUSE_NO_OPENDIR_SUPPORT: u32 = 1 << 24;
    pub const LINUX_FUSE_HANDLE_KILLPRIV_V2: u32 = 1 << 28;
    pub const LINUX_FUSE_SETXATTR_EXT: u32 = 1 << 29;
    pub const LINUX_FUSE_INIT_EXT: u32 = 1 << 30;

    // Darwin-only bits 21..=30 (macfuse/library include/fuse_kernel.h:542-549)
    pub const DARWIN_FUSE_REPLY_BUF: u32 = 1 << 21;
    pub const DARWIN_FUSE_PAYLOAD_BUF: u32 = 1 << 22;
    pub const DARWIN_FUSE_ACCESS_EXT: u32 = 1 << 23;
    pub const DARWIN_FUSE_THREAD_SAFE: u32 = 1 << 24;
    pub const DARWIN_FUSE_RENAME_EXT: u32 = (1 << 25) | (1 << 26);
    pub const DARWIN_FUSE_FALLOCATE: u32 = 1 << 27;
    pub const DARWIN_FUSE_CASE_INSENSITIVE: u32 = 1 << 29;
    pub const DARWIN_FUSE_SETVOLNAME: u32 = 1 << 30;

    /// Desired capability mask for Linux FUSE3.
    ///
    /// Explicitly omits `LINUX_FUSE_SETXATTR_EXT` (keeps `fuse_setxattr_in` fixed 8 B) and
    /// `LINUX_FUSE_INIT_EXT` (deferred until `#4` `FUSE_PASSTHROUGH` needs `flags2`).
    pub const LINUX_DESIRED: u32 = FUSE_WRITEBACK_CACHE
        | LINUX_FUSE_HANDLE_KILLPRIV_V2
        | FUSE_DO_READDIRPLUS
        | FUSE_READDIRPLUS_AUTO
        | FUSE_ASYNC_READ
        | FUSE_ASYNC_DIO
        | FUSE_BIG_WRITES
        | LINUX_FUSE_MAX_PAGES
        | LINUX_FUSE_CACHE_SYMLINKS
        | LINUX_FUSE_NO_OPENDIR_SUPPORT
        | FUSE_FLOCK_LOCKS
        | FUSE_POSIX_LOCKS
        | FUSE_ATOMIC_O_TRUNC
        | FUSE_PARALLEL_DIROPS
        | LINUX_FUSE_ABORT_ERROR;

    /// Desired capability mask for macOS macFUSE 5.5+ FSKit (`ABI 7.19`).
    ///
    /// Omits `FUSE_WRITEBACK_CACHE`, omits `FUSE_POSIX_LOCKS | FUSE_FLOCK_LOCKS` (keeping
    /// advisory locking in XNU VFS so `flock(2)` never returns `ENOTSUP`), and requires both
    /// bits of `DARWIN_FUSE_RENAME_EXT` to be offered before negotiating it.
    pub const DARWIN_DESIRED: u32 = FUSE_ASYNC_READ
        | FUSE_BIG_WRITES
        | FUSE_ATOMIC_O_TRUNC
        | DARWIN_FUSE_REPLY_BUF
        | DARWIN_FUSE_PAYLOAD_BUF
        | DARWIN_FUSE_THREAD_SAFE
        | DARWIN_FUSE_RENAME_EXT;

    /// Intersect kernel-offered `offered` flags with the dialect's desired mask (read-write).
    ///
    /// Enforces all-bits-present semantics for multi-bit `DARWIN_FUSE_RENAME_EXT`.
    pub const fn negotiate(dialect: Dialect, offered: u32) -> u32 {
        negotiate_for_mount(dialect, offered, false)
    }

    /// Intersect kernel-offered `offered` flags with the dialect's desired mask for a mount.
    ///
    /// `FUSE_NO_OPEN_SUPPORT` is enabled ONLY on Linux read-only mounts (never read-write,
    /// never Darwin). When negotiated on Linux RO, `FUSE_FLOCK_LOCKS` is cleared so the kernel
    /// VFS handles `flock` locally instead of sending `fh = 0` locks without `FUSE_RELEASE`.
    /// Enforces all-bits-present semantics for multi-bit `DARWIN_FUSE_RENAME_EXT`.
    pub const fn negotiate_for_mount(dialect: Dialect, offered: u32, read_only: bool) -> u32 {
        match dialect {
            Dialect::Linux => {
                let mut desired = LINUX_DESIRED;
                if read_only && (offered & FUSE_NO_OPEN_SUPPORT) != 0 {
                    desired = (desired | FUSE_NO_OPEN_SUPPORT) & !FUSE_FLOCK_LOCKS;
                }
                offered & desired
            }
            Dialect::Darwin => {
                let mut negotiated = offered & (DARWIN_DESIRED & !DARWIN_FUSE_RENAME_EXT);
                if (offered & DARWIN_FUSE_RENAME_EXT) == DARWIN_FUSE_RENAME_EXT {
                    negotiated |= DARWIN_FUSE_RENAME_EXT;
                }
                negotiated
            }
        }
    }
}

/// `FUSE_SETATTR` `valid` bitmask (`FATTR_*`).
#[allow(dead_code)]
pub mod fattr {
    pub const MODE: u32 = 1 << 0;
    pub const UID: u32 = 1 << 1;
    pub const GID: u32 = 1 << 2;
    pub const SIZE: u32 = 1 << 3;
    pub const ATIME: u32 = 1 << 4;
    pub const MTIME: u32 = 1 << 5;
    pub const FH: u32 = 1 << 6;
    pub const ATIME_NOW: u32 = 1 << 7;
    pub const MTIME_NOW: u32 = 1 << 8;
    pub const LOCKOWNER: u32 = 1 << 9;
    pub const CTIME: u32 = 1 << 10;
    pub const KILL_SUIDGID: u32 = 1 << 11;

    // Darwin extensions (macfuse/library include/fuse_kernel.h:399-403)
    pub const DARWIN_BTIME: u32 = 1 << 28;
    pub const DARWIN_CTIME: u32 = 1 << 29;
    pub const DARWIN_BKUPTIME: u32 = 1 << 30;
    pub const DARWIN_FLAGS: u32 = 1 << 31;
}

pub const FUSE_GETATTR_FH: u32 = 1 << 0;
pub const FUSE_OPEN_KILL_SUIDGID: u32 = 1 << 0;
pub const FUSE_FSYNC_FDATASYNC: u32 = 1 << 0;
pub const FUSE_RELEASE_FLUSH: u32 = 1 << 0;
pub const FUSE_LK_FLOCK: u32 = 1 << 0;

/// Supported FUSE wire opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Opcode {
    Lookup = 1,
    Forget = 2,
    Getattr = 3,
    Setattr = 4,
    Readlink = 5,
    Symlink = 6,
    Mkdir = 9,
    Unlink = 10,
    Rmdir = 11,
    Rename = 12,
    Link = 13,
    Open = 14,
    Read = 15,
    Write = 16,
    Statfs = 17,
    Release = 18,
    Fsync = 20,
    Setxattr = 21,
    Getxattr = 22,
    Listxattr = 23,
    Removexattr = 24,
    Flush = 25,
    Init = 26,
    Opendir = 27,
    Readdir = 28,
    Releasedir = 29,
    Fsyncdir = 30,
    Getlk = 31,
    Setlk = 32,
    Setlkw = 33,
    Access = 34,
    Create = 35,
    Interrupt = 36,
    Destroy = 38,
    BatchForget = 42,
    Readdirplus = 44,
    Rename2 = 45,
}

impl Opcode {
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Lookup),
            2 => Some(Self::Forget),
            3 => Some(Self::Getattr),
            4 => Some(Self::Setattr),
            5 => Some(Self::Readlink),
            6 => Some(Self::Symlink),
            9 => Some(Self::Mkdir),
            10 => Some(Self::Unlink),
            11 => Some(Self::Rmdir),
            12 => Some(Self::Rename),
            13 => Some(Self::Link),
            14 => Some(Self::Open),
            15 => Some(Self::Read),
            16 => Some(Self::Write),
            17 => Some(Self::Statfs),
            18 => Some(Self::Release),
            20 => Some(Self::Fsync),
            21 => Some(Self::Setxattr),
            22 => Some(Self::Getxattr),
            23 => Some(Self::Listxattr),
            24 => Some(Self::Removexattr),
            25 => Some(Self::Flush),
            26 => Some(Self::Init),
            27 => Some(Self::Opendir),
            28 => Some(Self::Readdir),
            29 => Some(Self::Releasedir),
            30 => Some(Self::Fsyncdir),
            31 => Some(Self::Getlk),
            32 => Some(Self::Setlk),
            33 => Some(Self::Setlkw),
            34 => Some(Self::Access),
            35 => Some(Self::Create),
            36 => Some(Self::Interrupt),
            38 => Some(Self::Destroy),
            42 => Some(Self::BatchForget),
            44 => Some(Self::Readdirplus),
            45 => Some(Self::Rename2),
            _ => None,
        }
    }

    /// Returns `true` for opcodes that MUST NEVER receive a wire reply.
    pub const fn is_no_reply_raw(raw: u32) -> bool {
        // FORGET (2), INTERRUPT (36), NOTIFY_REPLY (41), BATCH_FORGET (42)
        matches!(raw, 2 | 36 | 41 | 42)
    }

    /// Returns `true` for opcodes exempt from `SessionAcl::Owner` UID filtering.
    ///
    /// Matches `libfuse` and `fuser` (`request.rs:116-136`): kernel writeback `kworker`
    /// threads flush `WRITE`/`FSYNC`/`RELEASE` as `uid = 0`, and inherited fds may invoke
    /// `READ`/`FLUSH`/`RELEASE`/`READDIR*` under another UID.
    pub const fn is_acl_exempt_raw(raw: u32) -> bool {
        matches!(
            raw,
            2  // FORGET
            | 15 // READ
            | 16 // WRITE
            | 18 // RELEASE
            | 20 // FSYNC
            | 25 // FLUSH
            | 26 // INIT
            | 28 // READDIR
            | 29 // RELEASEDIR
            | 30 // FSYNCDIR
            | 36 // INTERRUPT
            | 38 // DESTROY
            | 41 // NOTIFY_REPLY
            | 42 // BATCH_FORGET
            | 44 // READDIRPLUS
        )
    }
}

/// Decoded 40-byte `struct fuse_in_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
    pub padding: u16,
}

/// Decoded `FUSE_INIT` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitIn {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub flags2: u32,
}

/// Decoded `FUSE_SETATTR` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetattrIn {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<TimeOrNow>,
    pub mtime: Option<TimeOrNow>,
    pub ctime_ns: Option<i64>,
    pub fh: Option<u64>,
    pub crtime_ns: Option<i64>,
    pub flags: Option<BsdFileFlags>,
    pub kill_suid_gid: bool,
}

/// Decoded `FUSE_READ` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub read_flags: u32,
    pub lock_owner: u64,
    pub flags: i32,
}

/// Decoded `FUSE_WRITE` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteIn<'a> {
    pub fh: u64,
    pub offset: u64,
    pub write_flags: WriteFlags,
    pub lock_owner: u64,
    pub flags: i32,
    pub data: &'a [u8],
}

/// Decoded `FUSE_GETLK` / `FUSE_SETLK` / `FUSE_SETLKW` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockIn {
    pub fh: u64,
    pub owner: u64,
    pub start: u64,
    pub end: u64,
    pub typ: u32,
    pub pid: u32,
    pub is_flock: bool,
}

/// One `(nodeid, nlookup)` entry in `FUSE_BATCH_FORGET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgetOne {
    pub nodeid: u64,
    pub nlookup: u64,
}

/// Decoded FUSE operation payload borrowing directly from the transport buffers.
#[derive(Debug, PartialEq, Eq)]
pub enum DecodedOp<'a> {
    Init(InitIn),
    Destroy,
    Lookup {
        name: &'a [u8],
    },
    Forget {
        nlookup: u64,
    },
    BatchForget {
        entries: Vec<ForgetOne>,
    },
    Getattr {
        fh: Option<u64>,
    },
    Setattr(SetattrIn),
    Readlink,
    Symlink {
        link_name: &'a [u8],
        target: &'a [u8],
    },
    Mkdir {
        name: &'a [u8],
        mode: u32,
        umask: u32,
    },
    Unlink {
        name: &'a [u8],
    },
    Rmdir {
        name: &'a [u8],
    },
    Rename {
        new_parent: u64,
        name: &'a [u8],
        new_name: &'a [u8],
        flags: RenameFlags,
    },
    Link {
        old_ino: u64,
        new_name: &'a [u8],
    },
    Open {
        raw_flags: i32,
        kill_suid_gid: bool,
    },
    Read(ReadIn),
    Write(WriteIn<'a>),
    Statfs,
    Release {
        fh: u64,
        raw_flags: i32,
        flush: bool,
        lock_owner: u64,
    },
    Fsync {
        fh: u64,
        datasync: bool,
    },
    Setxattr {
        name: &'a [u8],
        value: &'a [u8],
        raw_flags: i32,
        position: u32,
    },
    Getxattr {
        name: &'a [u8],
        size: u32,
        position: u32,
    },
    Listxattr {
        size: u32,
        position: u32,
    },
    Removexattr {
        name: &'a [u8],
    },
    Flush {
        fh: u64,
        lock_owner: u64,
    },
    Opendir {
        raw_flags: i32,
    },
    Readdir {
        fh: u64,
        offset: u64,
        size: u32,
    },
    Readdirplus {
        fh: u64,
        offset: u64,
        size: u32,
    },
    Releasedir {
        fh: u64,
        raw_flags: i32,
    },
    Fsyncdir {
        fh: u64,
        datasync: bool,
    },
    Getlk(LockIn),
    Setlk {
        lock: LockIn,
        sleep: bool,
    },
    Access {
        mask: AccessFlags,
    },
    Create {
        name: &'a [u8],
        mode: u32,
        umask: u32,
        raw_flags: i32,
        kill_suid_gid: bool,
    },
    Interrupt {
        target_unique: u64,
    },
    Unsupported(u32),
}

// ---------------------------------------------------------------------------
// Safe checked byte cursor
// ---------------------------------------------------------------------------

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    const fn remaining(&self) -> usize {
        self.buf.len()
    }

    const fn rest(self) -> &'a [u8] {
        self.buf
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], FuseErrno> {
        if self.buf.len() < n {
            return Err(FuseErrno::EINVAL);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn read_u16(&mut self) -> Result<u16, FuseErrno> {
        let bytes: [u8; 2] = self.take(2)?.try_into().map_err(|_| FuseErrno::EINVAL)?;
        Ok(u16::from_ne_bytes(bytes))
    }

    fn read_u32(&mut self) -> Result<u32, FuseErrno> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| FuseErrno::EINVAL)?;
        Ok(u32::from_ne_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64, FuseErrno> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| FuseErrno::EINVAL)?;
        Ok(u64::from_ne_bytes(bytes))
    }

    fn read_i64(&mut self) -> Result<i64, FuseErrno> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| FuseErrno::EINVAL)?;
        Ok(i64::from_ne_bytes(bytes))
    }

    fn read_cstr(&mut self) -> Result<&'a [u8], FuseErrno> {
        let pos = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .ok_or(FuseErrno::EINVAL)?;
        let s = &self.buf[..pos];
        self.buf = &self.buf[pos + 1..];
        Ok(s)
    }
}

/// Peek `fuse_in_header.opcode` (bytes `4..8`) without decoding the full header.
#[cfg(target_os = "macos")]
#[inline]
pub fn peek_opcode(buf0: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = buf0.get(4..8)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

/// Decode the 40-byte `fuse_in_header` from the front of `buf0`.
pub fn decode_in_header(buf0: &[u8]) -> Result<(InHeader, &[u8]), FuseErrno> {
    let mut cur = Cursor::new(buf0);
    let hdr = InHeader {
        len: cur.read_u32()?,
        opcode: cur.read_u32()?,
        unique: cur.read_u64()?,
        nodeid: cur.read_u64()?,
        uid: cur.read_u32()?,
        gid: cur.read_u32()?,
        pid: cur.read_u32()?,
        total_extlen: cur.read_u16()?,
        padding: cur.read_u16()?,
    };
    Ok((hdr, cur.rest()))
}

/// Decode a FUSE operation from `(dialect, negotiated_flags, hdr, body0, body1)`.
///
/// `body0` is the slice of the first body buffer immediately after the 40-byte `fuse_in_header`.
/// `body1` is the optional second `iovec` from macOS `MFMessageGetBodyBuffers` (`FUSE_DARWIN_PAYLOAD_BUF`).
///
/// Validates `hdr.len >= 40` and `hdr.len <= 40 + body0.len() + body1.len()`, and bounds
/// single-buffer payloads strictly by `hdr.len - 40`.
pub fn decode_op<'a>(
    dialect: Dialect,
    negotiated_flags: u32,
    hdr: &InHeader,
    body0: &'a [u8],
    body1: Option<&'a [u8]>,
) -> Result<DecodedOp<'a>, FuseErrno> {
    let total_len = hdr.len as usize;
    if total_len < FUSE_IN_HEADER_SIZE {
        return Err(FuseErrno::EINVAL);
    }
    let body_total_len = total_len - FUSE_IN_HEADER_SIZE;
    let body1_len = body1.map_or(0, <[u8]>::len);
    if body_total_len > body0.len().saturating_add(body1_len) {
        return Err(FuseErrno::EIO);
    }

    // Bound both body0 and optional body1 strictly to `hdr.len - 40`.
    let bounded_body0 = &body0[..body0.len().min(body_total_len)];
    let bounded_body1 = body1.map(|b1| {
        let avail = body_total_len.saturating_sub(bounded_body0.len());
        &b1[..b1.len().min(avail)]
    });

    let Some(op) = Opcode::from_raw(hdr.opcode) else {
        return Ok(DecodedOp::Unsupported(hdr.opcode));
    };

    // Only FUSE_WRITE expects a separate payload buffer (body1) per macfuse/library.
    if bounded_body1.is_some_and(|b| !b.is_empty()) && op != Opcode::Write {
        return Err(FuseErrno::EIO);
    }

    let mut cur = Cursor::new(bounded_body0);
    match op {
        Opcode::Init => {
            if cur.remaining() < FUSE_MIN_INIT_IN_SIZE {
                return Err(FuseErrno::EINVAL);
            }
            let major = cur.read_u32()?;
            let minor = cur.read_u32()?;
            let max_readahead = cur.read_u32()?;
            let flags = cur.read_u32()?;
            let flags2 = if dialect == Dialect::Linux
                && (flags & init_flags::LINUX_FUSE_INIT_EXT) != 0
                && cur.remaining() >= 4
            {
                cur.read_u32()?
            } else {
                0
            };
            Ok(DecodedOp::Init(InitIn {
                major,
                minor,
                max_readahead,
                flags,
                flags2,
            }))
        }
        Opcode::Destroy => Ok(DecodedOp::Destroy),
        Opcode::Lookup => Ok(DecodedOp::Lookup {
            name: cur.read_cstr()?,
        }),
        Opcode::Forget => Ok(DecodedOp::Forget {
            nlookup: cur.read_u64()?,
        }),
        Opcode::BatchForget => {
            let count = cur.read_u32()? as usize;
            let _dummy = cur.read_u32()?;
            let needed = count.checked_mul(16).ok_or(FuseErrno::EINVAL)?;
            if cur.remaining() < needed {
                return Err(FuseErrno::EINVAL);
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let nodeid = cur.read_u64()?;
                let nlookup = cur.read_u64()?;
                entries.push(ForgetOne { nodeid, nlookup });
            }
            Ok(DecodedOp::BatchForget { entries })
        }
        Opcode::Getattr => {
            let getattr_flags = cur.read_u32()?;
            let _dummy = cur.read_u32()?;
            let fh = cur.read_u64()?;
            Ok(DecodedOp::Getattr {
                fh: ((getattr_flags & FUSE_GETATTR_FH) != 0).then_some(fh),
            })
        }
        Opcode::Setattr => Ok(DecodedOp::Setattr(decode_setattr_in(dialect, &mut cur)?)),
        Opcode::Readlink => Ok(DecodedOp::Readlink),
        Opcode::Symlink => {
            // FUSE_SYMLINK payload order: link_name\0 followed by target\0.
            let link_name = cur.read_cstr()?;
            let target = cur.read_cstr()?;
            Ok(DecodedOp::Symlink { link_name, target })
        }
        Opcode::Mkdir => {
            let mode = cur.read_u32()?;
            let umask = cur.read_u32()?;
            let name = cur.read_cstr()?;
            Ok(DecodedOp::Mkdir { name, mode, umask })
        }
        Opcode::Unlink => Ok(DecodedOp::Unlink {
            name: cur.read_cstr()?,
        }),
        Opcode::Rmdir => Ok(DecodedOp::Rmdir {
            name: cur.read_cstr()?,
        }),
        Opcode::Rename => {
            let new_parent = cur.read_u64()?;
            let flags = if dialect == Dialect::Darwin
                && (negotiated_flags & init_flags::DARWIN_FUSE_RENAME_EXT)
                    == init_flags::DARWIN_FUSE_RENAME_EXT
            {
                let f = cur.read_u32()?;
                let _padding = cur.read_u32()?;
                RenameFlags::from_bits_retain(f)
            } else {
                RenameFlags::empty()
            };
            let name = cur.read_cstr()?;
            let new_name = cur.read_cstr()?;
            Ok(DecodedOp::Rename {
                new_parent,
                name,
                new_name,
                flags,
            })
        }
        Opcode::Rename2 => {
            let new_parent = cur.read_u64()?;
            let f = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            let name = cur.read_cstr()?;
            let new_name = cur.read_cstr()?;
            Ok(DecodedOp::Rename {
                new_parent,
                name,
                new_name,
                flags: RenameFlags::from_bits_retain(f),
            })
        }
        Opcode::Link => {
            let old_ino = cur.read_u64()?;
            let new_name = cur.read_cstr()?;
            Ok(DecodedOp::Link { old_ino, new_name })
        }
        Opcode::Open => {
            let raw_flags = cur.read_u32()? as i32;
            let open_flags = cur.read_u32()?;
            Ok(DecodedOp::Open {
                raw_flags,
                kill_suid_gid: (open_flags & FUSE_OPEN_KILL_SUIDGID) != 0,
            })
        }
        Opcode::Read => {
            let fh = cur.read_u64()?;
            let offset = cur.read_u64()?;
            let size = cur.read_u32()?;
            let read_flags = cur.read_u32()?;
            let lock_owner = cur.read_u64()?;
            let flags = cur.read_u32()? as i32;
            let _padding = cur.read_u32()?;
            Ok(DecodedOp::Read(ReadIn {
                fh,
                offset,
                size,
                read_flags,
                lock_owner,
                flags,
            }))
        }
        Opcode::Write => {
            let fh = cur.read_u64()?;
            let offset = cur.read_u64()?;
            let size = cur.read_u32()? as usize;
            let write_flags = WriteFlags::from_bits_retain(cur.read_u32()?);
            let lock_owner = cur.read_u64()?;
            let flags = cur.read_u32()? as i32;
            let _padding = cur.read_u32()?;
            let raw_payload = match bounded_body1 {
                Some(p) if !p.is_empty() => p,
                _ => cur.rest(),
            };
            if raw_payload.len() < size {
                return Err(FuseErrno::EINVAL);
            }
            Ok(DecodedOp::Write(WriteIn {
                fh,
                offset,
                write_flags,
                lock_owner,
                flags,
                data: &raw_payload[..size],
            }))
        }
        Opcode::Statfs => Ok(DecodedOp::Statfs),
        Opcode::Release => {
            let fh = cur.read_u64()?;
            let raw_flags = cur.read_u32()? as i32;
            let release_flags = cur.read_u32()?;
            let lock_owner = cur.read_u64()?;
            Ok(DecodedOp::Release {
                fh,
                raw_flags,
                flush: (release_flags & FUSE_RELEASE_FLUSH) != 0,
                lock_owner,
            })
        }
        Opcode::Fsync => {
            let fh = cur.read_u64()?;
            let fsync_flags = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            Ok(DecodedOp::Fsync {
                fh,
                datasync: (fsync_flags & FUSE_FSYNC_FDATASYNC) != 0,
            })
        }
        Opcode::Setxattr => {
            let size = cur.read_u32()? as usize;
            let raw_flags = cur.read_u32()? as i32;
            let position = match dialect {
                Dialect::Linux => 0, // FUSE_SETXATTR_EXT not negotiated -> 8 B header
                Dialect::Darwin => {
                    let pos = cur.read_u32()?;
                    let _setxattr_flags = cur.read_u32()?;
                    pos
                }
            };
            let name = cur.read_cstr()?;
            let value = cur.take(size)?;
            Ok(DecodedOp::Setxattr {
                name,
                value,
                raw_flags,
                position,
            })
        }
        Opcode::Getxattr => {
            let size = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            let position = match dialect {
                Dialect::Linux => 0,
                Dialect::Darwin => {
                    let pos = cur.read_u32()?;
                    let _padding2 = cur.read_u32()?;
                    pos
                }
            };
            let name = cur.read_cstr()?;
            Ok(DecodedOp::Getxattr {
                name,
                size,
                position,
            })
        }
        Opcode::Listxattr => {
            let size = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            let position = match dialect {
                Dialect::Linux => 0,
                Dialect::Darwin => {
                    let pos = cur.read_u32()?;
                    let _padding2 = cur.read_u32()?;
                    pos
                }
            };
            Ok(DecodedOp::Listxattr { size, position })
        }
        Opcode::Removexattr => Ok(DecodedOp::Removexattr {
            name: cur.read_cstr()?,
        }),
        Opcode::Flush => {
            let fh = cur.read_u64()?;
            let _unused = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            let lock_owner = cur.read_u64()?;
            Ok(DecodedOp::Flush { fh, lock_owner })
        }
        Opcode::Opendir => {
            let raw_flags = cur.read_u32()? as i32;
            let _open_flags = cur.read_u32()?;
            Ok(DecodedOp::Opendir { raw_flags })
        }
        Opcode::Readdir => {
            let fh = cur.read_u64()?;
            let offset = cur.read_u64()?;
            let size = cur.read_u32()?;
            let _read_flags = cur.read_u32()?;
            let _lock_owner = cur.read_u64()?;
            let _flags = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            Ok(DecodedOp::Readdir { fh, offset, size })
        }
        Opcode::Readdirplus => {
            let fh = cur.read_u64()?;
            let offset = cur.read_u64()?;
            let size = cur.read_u32()?;
            let _read_flags = cur.read_u32()?;
            let _lock_owner = cur.read_u64()?;
            let _flags = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            Ok(DecodedOp::Readdirplus { fh, offset, size })
        }
        Opcode::Releasedir => {
            let fh = cur.read_u64()?;
            let raw_flags = cur.read_u32()? as i32;
            let _release_flags = cur.read_u32()?;
            let _lock_owner = cur.read_u64()?;
            Ok(DecodedOp::Releasedir { fh, raw_flags })
        }
        Opcode::Fsyncdir => {
            let fh = cur.read_u64()?;
            let fsync_flags = cur.read_u32()?;
            let _padding = cur.read_u32()?;
            Ok(DecodedOp::Fsyncdir {
                fh,
                datasync: (fsync_flags & FUSE_FSYNC_FDATASYNC) != 0,
            })
        }
        Opcode::Getlk => Ok(DecodedOp::Getlk(decode_lock_in(&mut cur)?)),
        Opcode::Setlk => Ok(DecodedOp::Setlk {
            lock: decode_lock_in(&mut cur)?,
            sleep: false,
        }),
        Opcode::Setlkw => Ok(DecodedOp::Setlk {
            lock: decode_lock_in(&mut cur)?,
            sleep: true,
        }),
        Opcode::Access => {
            let mask = AccessFlags::from_bits_retain(cur.read_u32()?);
            let _padding = cur.read_u32()?;
            Ok(DecodedOp::Access { mask })
        }
        Opcode::Create => {
            let raw_flags = cur.read_u32()? as i32;
            let mode = cur.read_u32()?;
            let umask = cur.read_u32()?;
            let open_flags = cur.read_u32()?;
            let name = cur.read_cstr()?;
            Ok(DecodedOp::Create {
                name,
                mode,
                umask,
                raw_flags,
                kill_suid_gid: (open_flags & FUSE_OPEN_KILL_SUIDGID) != 0,
            })
        }
        Opcode::Interrupt => {
            let target_unique = cur.read_u64()?;
            Ok(DecodedOp::Interrupt { target_unique })
        }
    }
}

fn decode_lock_in(cur: &mut Cursor<'_>) -> Result<LockIn, FuseErrno> {
    let fh = cur.read_u64()?;
    let owner = cur.read_u64()?;
    let start = cur.read_u64()?;
    let end = cur.read_u64()?;
    let typ = cur.read_u32()?;
    let pid = cur.read_u32()?;
    let lk_flags = cur.read_u32()?;
    let _padding = cur.read_u32()?;
    Ok(LockIn {
        fh,
        owner,
        start,
        end,
        typ,
        pid,
        is_flock: (lk_flags & FUSE_LK_FLOCK) != 0,
    })
}

fn decode_setattr_in(dialect: Dialect, cur: &mut Cursor<'_>) -> Result<SetattrIn, FuseErrno> {
    let valid = cur.read_u32()?;
    let _padding = cur.read_u32()?;
    let fh = cur.read_u64()?;
    let size = cur.read_u64()?;
    let _lock_owner = cur.read_u64()?;
    let atime_sec = cur.read_i64()?;
    let mtime_sec = cur.read_i64()?;
    let ctime_sec = cur.read_i64()?;
    let atime_nsec = cur.read_u32()?;
    let mtime_nsec = cur.read_u32()?;
    let ctime_nsec = cur.read_u32()?;
    let mode = cur.read_u32()?;
    let _unused4 = cur.read_u32()?;
    let uid = cur.read_u32()?;
    let gid = cur.read_u32()?;
    let _unused5 = cur.read_u32()?;

    let (crtime_ns, darwin_ctime_ns, flags) = match dialect {
        Dialect::Linux => (None, None, None),
        Dialect::Darwin => {
            let _bkuptime = cur.read_i64()?;
            let ctime_darwin = cur.read_i64()?;
            let btime = cur.read_i64()?;
            let _bkuptimensec = cur.read_u32()?;
            let ctimensec_darwin = cur.read_u32()?;
            let btimensec = cur.read_u32()?;
            let raw_flags = cur.read_u32()?;

            let cr =
                if (valid & fattr::DARWIN_BTIME) != 0 && btime != DARWIN_BTIME_1904_SENTINEL_SECS {
                    Some(sec_nsec_to_ns(btime, btimensec))
                } else {
                    None
                };
            let d_ctime = if (valid & fattr::DARWIN_CTIME) != 0 {
                Some(sec_nsec_to_ns(ctime_darwin, ctimensec_darwin))
            } else {
                None
            };
            let f = if (valid & fattr::DARWIN_FLAGS) != 0 {
                Some(BsdFileFlags::from_bits_retain(raw_flags))
            } else {
                None
            };
            (cr, d_ctime, f)
        }
    };

    let atime = if (valid & fattr::ATIME_NOW) != 0 {
        Some(TimeOrNow::Now)
    } else if (valid & fattr::ATIME) != 0 {
        Some(TimeOrNow::SpecificTimeNs(sec_nsec_to_ns(
            atime_sec, atime_nsec,
        )))
    } else {
        None
    };

    let mtime = if (valid & fattr::MTIME_NOW) != 0 {
        Some(TimeOrNow::Now)
    } else if (valid & fattr::MTIME) != 0 {
        Some(TimeOrNow::SpecificTimeNs(sec_nsec_to_ns(
            mtime_sec, mtime_nsec,
        )))
    } else {
        None
    };

    let ctime_ns = darwin_ctime_ns.or_else(|| {
        if (valid & fattr::CTIME) != 0 {
            Some(sec_nsec_to_ns(ctime_sec, ctime_nsec))
        } else {
            None
        }
    });

    Ok(SetattrIn {
        mode: ((valid & fattr::MODE) != 0).then_some(mode),
        uid: ((valid & fattr::UID) != 0).then_some(uid),
        gid: ((valid & fattr::GID) != 0).then_some(gid),
        size: ((valid & fattr::SIZE) != 0).then_some(size),
        atime,
        mtime,
        ctime_ns,
        fh: ((valid & fattr::FH) != 0).then_some(fh),
        crtime_ns,
        flags,
        kill_suid_gid: (valid & fattr::KILL_SUIDGID) != 0,
    })
}

// ---------------------------------------------------------------------------
// Dialect-specific flag & constant translations (never host `libc::*`)
// ---------------------------------------------------------------------------

/// Translate wire `O_*` open flags for `dialect` into platform-neutral [`VfsOpenFlags`].
pub const fn translate_open_flags_for_dialect(
    dialect: Dialect,
    raw: i32,
    strip_append: bool,
) -> VfsOpenFlags {
    // O_ACCMODE == 3, O_RDONLY == 0, O_WRONLY == 1, O_RDWR == 2 on both Linux and Darwin.
    let mut out = match raw & 0x3 {
        0 => VfsOpenFlags::READ,
        1 => VfsOpenFlags::WRITE,
        2 => VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
        _ => VfsOpenFlags::READ,
    };

    let (o_creat, o_excl, o_trunc, o_append) = match dialect {
        // Linux generic (x86_64/arm64/riscv64 asm-generic/fcntl.h)
        Dialect::Linux => (0o000_0100, 0o000_0200, 0o000_1000, 0o000_2000),
        // Darwin (sys/fcntl.h)
        Dialect::Darwin => (0x0000_0200, 0x0000_0800, 0x0000_0400, 0x0000_0008),
    };

    if !strip_append && (raw & o_append) != 0 {
        out = out.union(VfsOpenFlags::APPEND);
    }
    if (raw & o_creat) != 0 {
        out = out.union(VfsOpenFlags::CREATE);
    }
    if (raw & o_trunc) != 0 {
        out = out.union(VfsOpenFlags::TRUNCATE);
    }
    if (raw & o_excl) != 0 {
        out = out.union(VfsOpenFlags::EXCLUSIVE);
    }
    out
}

/// Validate FUSE rename flags for `dialect` and return whether no-replace semantics were requested.
pub const fn parse_rename_flags_for_dialect(
    dialect: Dialect,
    flags: RenameFlags,
) -> Result<bool, FuseErrno> {
    let allowed_noreplace = match dialect {
        Dialect::Darwin => RenameFlags::RENAME_EXCL,
        Dialect::Linux => RenameFlags::RENAME_NOREPLACE,
    };
    let unsupported = flags.difference(allowed_noreplace);
    if !unsupported.is_empty() {
        return Err(FuseErrno::EINVAL);
    }
    Ok(flags.contains(allowed_noreplace))
}

/// Decode wire `XATTR_CREATE` / `XATTR_REPLACE` flags for `dialect`.
pub const fn parse_xattr_flags_for_dialect(
    dialect: Dialect,
    raw_flags: i32,
) -> Result<XattrFlags, FuseErrno> {
    let (xattr_create, xattr_replace) = match dialect {
        Dialect::Linux => (0x1, 0x2),
        Dialect::Darwin => (0x2, 0x4),
    };
    let create = (raw_flags & xattr_create) != 0;
    let replace = (raw_flags & xattr_replace) != 0;
    match (create, replace) {
        (true, true) => Err(FuseErrno::EINVAL),
        (true, false) => Ok(XattrFlags::Create),
        (false, true) => Ok(XattrFlags::Replace),
        (false, false) => Ok(XattrFlags::CreateOrReplace),
    }
}

enum WireLockKind {
    Shared,
    Exclusive,
    Unlock,
}

const fn decode_wire_lock_kind(dialect: Dialect, typ: u32) -> Result<WireLockKind, FuseErrno> {
    let (rd, wr, un) = match dialect {
        Dialect::Linux => (0u32, 1u32, 2u32),
        Dialect::Darwin => (1u32, 3u32, 2u32),
    };
    if typ == rd {
        Ok(WireLockKind::Shared)
    } else if typ == wr {
        Ok(WireLockKind::Exclusive)
    } else if typ == un {
        Ok(WireLockKind::Unlock)
    } else {
        Err(FuseErrno::EINVAL)
    }
}

/// Decode wire `F_RDLCK` / `F_WRLCK` / `F_UNLCK` for `dialect` into [`FlockKind`].
pub const fn decode_flock_kind(dialect: Dialect, typ: u32) -> Result<FlockKind, FuseErrno> {
    match decode_wire_lock_kind(dialect, typ) {
        Ok(WireLockKind::Shared) => Ok(FlockKind::Shared),
        Ok(WireLockKind::Exclusive) => Ok(FlockKind::Exclusive),
        Ok(WireLockKind::Unlock) => Ok(FlockKind::Unlock),
        Err(err) => Err(err),
    }
}

/// Decode wire `F_RDLCK` / `F_WRLCK` / `F_UNLCK` for `dialect` into [`ByteRangeLockKind`].
pub const fn decode_byte_range_kind(
    dialect: Dialect,
    typ: u32,
) -> Result<ByteRangeLockKind, FuseErrno> {
    match decode_wire_lock_kind(dialect, typ) {
        Ok(WireLockKind::Shared) => Ok(ByteRangeLockKind::Shared),
        Ok(WireLockKind::Exclusive) => Ok(ByteRangeLockKind::Exclusive),
        Ok(WireLockKind::Unlock) => Ok(ByteRangeLockKind::Unlock),
        Err(err) => Err(err),
    }
}

/// Encode [`ByteRangeLockKind`] into wire `F_RDLCK` / `F_WRLCK` / `F_UNLCK` for `dialect`.
pub const fn encode_byte_range_kind(dialect: Dialect, kind: ByteRangeLockKind) -> u32 {
    match (dialect, kind) {
        (Dialect::Linux, ByteRangeLockKind::Shared) => 0,
        (Dialect::Linux, ByteRangeLockKind::Exclusive) => 1,
        (Dialect::Linux, ByteRangeLockKind::Unlock) => 2,
        (Dialect::Darwin, ByteRangeLockKind::Shared) => 1,
        (Dialect::Darwin, ByteRangeLockKind::Exclusive) => 3,
        (Dialect::Darwin, ByteRangeLockKind::Unlock) => 2,
    }
}

// ---------------------------------------------------------------------------
// Timestamp helpers (Euclidean division for signed pre-1970 timestamps)
// ---------------------------------------------------------------------------

#[inline]
pub const fn ns_to_sec_nsec(ns: i64) -> (i64, u32) {
    let sec = ns.div_euclid(1_000_000_000);
    let nsec = ns.rem_euclid(1_000_000_000) as u32;
    (sec, nsec)
}

#[inline]
pub const fn sec_nsec_to_ns(sec: i64, nsec: u32) -> i64 {
    sec.saturating_mul(1_000_000_000)
        .saturating_add(nsec as i64)
}

// ---------------------------------------------------------------------------
// Wire encoders (100% safe, exact native-endian layouts)
// ---------------------------------------------------------------------------

/// Encode 16-byte `struct fuse_out_header`.
#[inline]
pub fn encode_out_header(len: u32, error: i32, unique: u64) -> [u8; FUSE_OUT_HEADER_SIZE] {
    let mut out = [0u8; FUSE_OUT_HEADER_SIZE];
    out[0..4].copy_from_slice(&len.to_ne_bytes());
    out[4..8].copy_from_slice(&error.to_ne_bytes());
    out[8..16].copy_from_slice(&unique.to_ne_bytes());
    out
}

/// Encode a single native-endian `u32` padded with 4 zero bytes.
#[inline]
fn encode_u32_padded(value: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&value.to_ne_bytes());
    out
}

/// Encode 8-byte `struct fuse_reply_buf_out` (`{ size, padding: 0 }`).
#[inline]
pub fn encode_reply_buf_out(size: u32) -> [u8; FUSE_REPLY_BUF_OUT_SIZE] {
    encode_u32_padded(size)
}

/// Parameters for encoding `struct fuse_init_out`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitOut {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_write: u32,
    pub time_gran: u32,
    pub max_pages: u16,
    pub map_alignment: u16,
    pub flags2: u32,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
}

/// Encode `struct fuse_init_out` to the exact wire size expected by `in_major`/`in_minor`:
/// - `in_major > 7`: 64 B downgrade response (`major = 7, minor = dialect.max_minor()`)
/// - `in_minor < 23` (including Darwin `7.19`): 24 B (`FUSE_COMPAT_22_INIT_OUT_SIZE`)
/// - `in_minor >= 23` (Linux FUSE3): 64 B (`FUSE_INIT_OUT_SIZE`)
pub fn encode_init_out(out: &InitOut, in_major: u32, in_minor: u32) -> Vec<u8> {
    let full = in_major > FUSE_KERNEL_VERSION || in_minor >= 23;
    let mut buf = Vec::with_capacity(if full {
        FUSE_INIT_OUT_SIZE
    } else {
        FUSE_COMPAT_22_INIT_OUT_SIZE
    });
    buf.extend_from_slice(&out.major.to_ne_bytes());
    buf.extend_from_slice(&out.minor.to_ne_bytes());
    buf.extend_from_slice(&out.max_readahead.to_ne_bytes());
    buf.extend_from_slice(&out.flags.to_ne_bytes());
    buf.extend_from_slice(&out.max_background.to_ne_bytes());
    buf.extend_from_slice(&out.congestion_threshold.to_ne_bytes());
    buf.extend_from_slice(&out.max_write.to_ne_bytes());
    if full {
        buf.extend_from_slice(&out.time_gran.to_ne_bytes());
        buf.extend_from_slice(&out.max_pages.to_ne_bytes());
        buf.extend_from_slice(&out.map_alignment.to_ne_bytes());
        buf.extend_from_slice(&out.flags2.to_ne_bytes());
        buf.extend_from_slice(&out.max_stack_depth.to_ne_bytes());
        buf.extend_from_slice(&out.request_timeout.to_ne_bytes());
        buf.resize(FUSE_INIT_OUT_SIZE, 0);
    }
    buf
}

/// Wire byte size of `struct fuse_attr` for `dialect` (88 B Linux / 104 B Darwin).
pub const fn attr_wire_size(dialect: Dialect) -> usize {
    match dialect {
        Dialect::Linux => 88,
        Dialect::Darwin => 104,
    }
}

/// Wire byte size of `struct fuse_entry_out` for `dialect` (128 B Linux / 144 B Darwin).
pub const fn entry_out_wire_size(dialect: Dialect) -> usize {
    40 + attr_wire_size(dialect)
}

/// Wire byte size of `struct fuse_attr_out` for `dialect` (104 B Linux / 120 B Darwin).
pub const fn attr_out_wire_size(dialect: Dialect) -> usize {
    16 + attr_wire_size(dialect)
}

/// Maximum stack buffer size for a FUSE metadata reply (Darwin `fuse_create_out` = 160 B).
pub const FUSE_METADATA_REPLY_MAX_SIZE: usize = 160;

trait WireSink {
    fn push_bytes(&mut self, bytes: &[u8]);
}

impl WireSink for Vec<u8> {
    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

struct StackSink<'a> {
    buf: &'a mut [u8; FUSE_METADATA_REPLY_MAX_SIZE],
    len: usize,
}

impl<'a> StackSink<'a> {
    #[inline]
    fn new(buf: &'a mut [u8; FUSE_METADATA_REPLY_MAX_SIZE]) -> Self {
        Self { buf, len: 0 }
    }
}

impl WireSink for StackSink<'_> {
    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        debug_assert!(end <= FUSE_METADATA_REPLY_MAX_SIZE);
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }
}

fn push_attr<S: WireSink>(buf: &mut S, dialect: Dialect, attr: &FuseFileAttr) {
    let (asec, ansec) = ns_to_sec_nsec(attr.atime_ns);
    let (msec, mnsec) = ns_to_sec_nsec(attr.mtime_ns);
    let (csec, cnsec) = ns_to_sec_nsec(attr.ctime_ns);
    let (bsec, bnsec) = ns_to_sec_nsec(attr.crtime_ns);
    let mode = attr.kind.mode_bits() | u32::from(attr.perm & 0o7777);

    buf.push_bytes(&attr.ino.to_ne_bytes());
    buf.push_bytes(&attr.size.to_ne_bytes());
    buf.push_bytes(&attr.blocks.to_ne_bytes());
    buf.push_bytes(&asec.to_ne_bytes());
    buf.push_bytes(&msec.to_ne_bytes());
    buf.push_bytes(&csec.to_ne_bytes());
    if dialect == Dialect::Darwin {
        buf.push_bytes(&bsec.to_ne_bytes());
    }
    buf.push_bytes(&ansec.to_ne_bytes());
    buf.push_bytes(&mnsec.to_ne_bytes());
    buf.push_bytes(&cnsec.to_ne_bytes());
    if dialect == Dialect::Darwin {
        buf.push_bytes(&bnsec.to_ne_bytes());
    }
    buf.push_bytes(&mode.to_ne_bytes());
    buf.push_bytes(&attr.nlink.to_ne_bytes());
    buf.push_bytes(&attr.uid.to_ne_bytes());
    buf.push_bytes(&attr.gid.to_ne_bytes());
    buf.push_bytes(&attr.rdev.to_ne_bytes());
    if dialect == Dialect::Darwin {
        // Darwin `flags_darwin` sits at offset 92..96 (before `blksize`), with trailing `flags = 0`.
        buf.push_bytes(&attr.flags.to_ne_bytes());
    }
    buf.push_bytes(&attr.blksize.to_ne_bytes());
    buf.push_bytes(&0u32.to_ne_bytes());
}

fn push_entry_out<S: WireSink>(
    buf: &mut S,
    dialect: Dialect,
    attr_ttl: Duration,
    entry_ttl: Duration,
    attr: &FuseFileAttr,
    generation: u64,
) {
    buf.push_bytes(&attr.ino.to_ne_bytes());
    buf.push_bytes(&generation.to_ne_bytes());
    buf.push_bytes(&entry_ttl.as_secs().to_ne_bytes());
    buf.push_bytes(&attr_ttl.as_secs().to_ne_bytes());
    buf.push_bytes(&entry_ttl.subsec_nanos().to_ne_bytes());
    buf.push_bytes(&attr_ttl.subsec_nanos().to_ne_bytes());
    push_attr(buf, dialect, attr);
}

pub fn encode_entry_out<'a>(
    out: &'a mut [u8; FUSE_METADATA_REPLY_MAX_SIZE],
    dialect: Dialect,
    attr_ttl: Duration,
    entry_ttl: Duration,
    attr: &FuseFileAttr,
    generation: u64,
) -> &'a [u8] {
    let len = {
        let mut sink = StackSink::new(out);
        push_entry_out(&mut sink, dialect, attr_ttl, entry_ttl, attr, generation);
        sink.len
    };
    &out[..len]
}

/// Encode a negative `struct fuse_entry_out` (`nodeid = 0`, `generation = 0`, `attr_valid = 0`,
/// zeroed `fuse_attr`) with a bounded `entry_ttl` for Linux kernel negative dentry caching.
pub fn encode_negative_entry_out(
    out: &mut [u8; FUSE_METADATA_REPLY_MAX_SIZE],
    dialect: Dialect,
    entry_ttl: Duration,
) -> &[u8] {
    let len = entry_out_wire_size(dialect);
    out[..len].fill(0);
    out[16..24].copy_from_slice(&entry_ttl.as_secs().to_ne_bytes());
    out[32..36].copy_from_slice(&entry_ttl.subsec_nanos().to_ne_bytes());
    &out[..len]
}

pub fn encode_attr_out<'a>(
    out: &'a mut [u8; FUSE_METADATA_REPLY_MAX_SIZE],
    dialect: Dialect,
    attr_ttl: Duration,
    attr: &FuseFileAttr,
) -> &'a [u8] {
    let len = {
        let mut sink = StackSink::new(out);
        sink.push_bytes(&attr_ttl.as_secs().to_ne_bytes());
        sink.push_bytes(&attr_ttl.subsec_nanos().to_ne_bytes());
        sink.push_bytes(&0u32.to_ne_bytes());
        push_attr(&mut sink, dialect, attr);
        sink.len
    };
    debug_assert_eq!(len, attr_out_wire_size(dialect));
    &out[..len]
}

pub fn encode_open_out(fh: u64, open_flags: FopenFlags, backing_id: i32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&fh.to_ne_bytes());
    out[8..12].copy_from_slice(&open_flags.bits().to_ne_bytes());
    out[12..16].copy_from_slice(&backing_id.to_ne_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
pub fn encode_create_out<'a>(
    out: &'a mut [u8; FUSE_METADATA_REPLY_MAX_SIZE],
    dialect: Dialect,
    attr_ttl: Duration,
    entry_ttl: Duration,
    attr: &FuseFileAttr,
    generation: u64,
    fh: u64,
    open_flags: FopenFlags,
) -> &'a [u8] {
    let len = {
        let mut sink = StackSink::new(out);
        push_entry_out(&mut sink, dialect, attr_ttl, entry_ttl, attr, generation);
        sink.push_bytes(&encode_open_out(fh, open_flags, 0));
        sink.len
    };
    &out[..len]
}

pub fn encode_write_out(size: u32) -> [u8; 8] {
    encode_u32_padded(size)
}

pub fn encode_getxattr_out(size: u32) -> [u8; 8] {
    encode_u32_padded(size)
}

pub fn encode_statfs_out(stat: &StatFs) -> [u8; 80] {
    let mut out = [0u8; 80];
    out[0..8].copy_from_slice(&stat.blocks.to_ne_bytes());
    out[8..16].copy_from_slice(&stat.bfree.to_ne_bytes());
    out[16..24].copy_from_slice(&stat.bavail.to_ne_bytes());
    out[24..32].copy_from_slice(&stat.files.to_ne_bytes());
    out[32..40].copy_from_slice(&stat.ffree.to_ne_bytes());
    out[40..44].copy_from_slice(&stat.bsize.to_ne_bytes());
    out[44..48].copy_from_slice(&stat.namelen.to_ne_bytes());
    out[48..52].copy_from_slice(&stat.frsize.to_ne_bytes());
    // 52..80: padding + spare[6] remain 0
    out
}

pub fn encode_lk_out(
    dialect: Dialect,
    start: u64,
    end: u64,
    kind: ByteRangeLockKind,
    pid: u32,
) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&start.to_ne_bytes());
    out[8..16].copy_from_slice(&end.to_ne_bytes());
    out[16..20].copy_from_slice(&encode_byte_range_kind(dialect, kind).to_ne_bytes());
    out[20..24].copy_from_slice(&pid.to_ne_bytes());
    out
}

/// 8-byte alignment helper (`FUSE_REC_ALIGN` / `FUSE_DIRENT_ALIGN`).
#[inline]
pub const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[allow(clippy::too_many_arguments)]
fn push_dirent_tail(
    buf: &mut Vec<u8>,
    ino: u64,
    offset: u64,
    namelen: u32,
    kind: FuseFileType,
    name: &[u8],
    fixed: usize,
    entry_size: usize,
) {
    buf.extend_from_slice(&ino.to_ne_bytes());
    buf.extend_from_slice(&offset.to_ne_bytes());
    buf.extend_from_slice(&namelen.to_ne_bytes());
    buf.extend_from_slice(&kind.dirent_type().to_ne_bytes());
    buf.extend_from_slice(name);
    let pad = entry_size - (fixed + name.len());
    buf.resize(buf.len() + pad, 0);
}

/// Incremental `FUSE_READDIR` buffer writer respecting `max_size`.
pub struct DirEntryList {
    buf: Vec<u8>,
    max_size: usize,
}

impl DirEntryList {
    pub fn new(max_size: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_size.min(64 * 1024)),
            max_size,
        }
    }

    /// Append one `fuse_dirent`. Returns `true` if the buffer is full (entry not added).
    pub fn add(&mut self, ino: u64, offset: u64, kind: FuseFileType, name: &[u8]) -> bool {
        let entry_size = align8(24 + name.len());
        if self.buf.len().saturating_add(entry_size) > self.max_size {
            return true;
        }
        let Ok(namelen) = u32::try_from(name.len()) else {
            return true;
        };
        push_dirent_tail(
            &mut self.buf,
            ino,
            offset,
            namelen,
            kind,
            name,
            24,
            entry_size,
        );
        false
    }

    /// Remaining wire buffer capacity in bytes.
    pub fn remaining_bytes(&self) -> usize {
        self.max_size.saturating_sub(self.buf.len())
    }

    /// Lower bound on the wire size of a single `fuse_dirent` entry (24-byte header).
    pub fn min_entry_bytes(&self) -> usize {
        24
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Incremental `FUSE_READDIRPLUS` buffer writer respecting `max_size` and `Dialect`.
pub struct DirEntryPlusList {
    dialect: Dialect,
    inner: DirEntryList,
}

impl DirEntryPlusList {
    pub fn new(dialect: Dialect, max_size: usize) -> Self {
        Self {
            dialect,
            inner: DirEntryList::new(max_size),
        }
    }

    /// Append one `fuse_direntplus`. Returns `true` if the buffer is full (entry not added).
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        ino: u64,
        offset: u64,
        name: &[u8],
        attr_ttl: Duration,
        entry_ttl: Duration,
        attr: &FuseFileAttr,
        generation: u64,
    ) -> bool {
        let fixed = entry_out_wire_size(self.dialect) + 24;
        let entry_size = align8(fixed + name.len());
        if self.inner.buf.len().saturating_add(entry_size) > self.inner.max_size {
            return true;
        }
        let Ok(namelen) = u32::try_from(name.len()) else {
            return true;
        };
        push_entry_out(
            &mut self.inner.buf,
            self.dialect,
            attr_ttl,
            entry_ttl,
            attr,
            generation,
        );
        push_dirent_tail(
            &mut self.inner.buf,
            ino,
            offset,
            namelen,
            attr.kind,
            name,
            fixed,
            entry_size,
        );
        false
    }

    /// Remaining wire buffer capacity in bytes.
    pub fn remaining_bytes(&self) -> usize {
        self.inner.remaining_bytes()
    }

    /// Lower bound on the wire size of a single `fuse_direntplus` entry (8-byte aligned).
    pub fn min_entry_bytes(&self) -> usize {
        entry_out_wire_size(self.dialect) + 24
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.inner.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_header(opcode: u32, body_len: usize) -> Vec<u8> {
        let mut h = Vec::with_capacity(FUSE_IN_HEADER_SIZE + body_len);
        h.extend_from_slice(&((FUSE_IN_HEADER_SIZE + body_len) as u32).to_ne_bytes());
        h.extend_from_slice(&opcode.to_ne_bytes());
        h.extend_from_slice(&99u64.to_ne_bytes()); // unique
        h.extend_from_slice(&7u64.to_ne_bytes()); // nodeid
        h.extend_from_slice(&501u32.to_ne_bytes()); // uid
        h.extend_from_slice(&20u32.to_ne_bytes()); // gid
        h.extend_from_slice(&1234u32.to_ne_bytes()); // pid
        h.extend_from_slice(&0u16.to_ne_bytes()); // total_extlen
        h.extend_from_slice(&0u16.to_ne_bytes()); // padding
        h
    }

    #[test]
    fn wire_struct_sizes_match_linux_and_darwin_headers() {
        assert_eq!(attr_wire_size(Dialect::Linux), 88);
        assert_eq!(attr_wire_size(Dialect::Darwin), 104);
        assert_eq!(entry_out_wire_size(Dialect::Linux), 128);
        assert_eq!(entry_out_wire_size(Dialect::Darwin), 144);
        assert_eq!(attr_out_wire_size(Dialect::Linux), 104);
        assert_eq!(attr_out_wire_size(Dialect::Darwin), 120);

        let sample_attr = FuseFileAttr {
            ino: 42,
            size: 123,
            blocks: 1,
            atime_ns: 1_000_000_005,
            mtime_ns: -500_000_000, // -1s + 500_000_000ns
            ctime_ns: 2_000_000_000,
            crtime_ns: 3_000_000_009,
            kind: FuseFileType::RegularFile,
            perm: 0o644,
            nlink: 1,
            uid: 501,
            gid: 20,
            rdev: 0,
            blksize: 4096,
            flags: BsdFileFlags::UF_HIDDEN.bits(),
        };

        let mut linux_attr = Vec::new();
        push_attr(&mut linux_attr, Dialect::Linux, &sample_attr);
        assert_eq!(linux_attr.len(), 88);
        // Verify pre-1970 mtime uses Euclidean division: sec = -1, nsec = 500_000_000
        assert_eq!(
            i64::from_ne_bytes(linux_attr[32..40].try_into().unwrap()),
            -1
        );
        assert_eq!(
            u32::from_ne_bytes(linux_attr[52..56].try_into().unwrap()),
            500_000_000
        );

        let mut darwin_attr = Vec::new();
        push_attr(&mut darwin_attr, Dialect::Darwin, &sample_attr);
        assert_eq!(darwin_attr.len(), 104);
        // Verify btime at 48..56, btimensec at 68..72, flags_darwin at 92..96, blksize at 96..100, flags=0 at 100..104
        assert_eq!(
            i64::from_ne_bytes(darwin_attr[48..56].try_into().unwrap()),
            3
        );
        assert_eq!(
            u32::from_ne_bytes(darwin_attr[68..72].try_into().unwrap()),
            9
        );
        assert_eq!(
            u32::from_ne_bytes(darwin_attr[92..96].try_into().unwrap()),
            BsdFileFlags::UF_HIDDEN.bits()
        );
        assert_eq!(
            u32::from_ne_bytes(darwin_attr[96..100].try_into().unwrap()),
            4096
        );
        assert_eq!(
            u32::from_ne_bytes(darwin_attr[100..104].try_into().unwrap()),
            0
        );

        let mut stack = [0u8; FUSE_METADATA_REPLY_MAX_SIZE];
        assert_eq!(
            encode_create_out(
                &mut stack,
                Dialect::Linux,
                Duration::from_secs(60),
                Duration::from_secs(60),
                &sample_attr,
                1,
                7,
                FopenFlags::FOPEN_KEEP_CACHE,
            )
            .len(),
            144
        );
        assert_eq!(
            encode_create_out(
                &mut stack,
                Dialect::Darwin,
                Duration::from_secs(60),
                Duration::from_secs(60),
                &sample_attr,
                1,
                7,
                FopenFlags::FOPEN_KEEP_CACHE,
            )
            .len(),
            160
        );
    }

    #[test]
    fn stack_encoded_metadata_replies_are_byte_exact_for_both_dialects() {
        let sample_attr = FuseFileAttr {
            ino: 42,
            size: 123,
            blocks: 1,
            atime_ns: 1_000_000_005,
            mtime_ns: -500_000_000,
            ctime_ns: 2_000_000_000,
            crtime_ns: 3_000_000_009,
            kind: FuseFileType::Directory,
            perm: 0o755,
            nlink: 2,
            uid: 501,
            gid: 20,
            rdev: 0,
            blksize: 4096,
            flags: BsdFileFlags::UF_HIDDEN.bits(),
        };
        let attr_ttl = Duration::new(60, 123);
        let entry_ttl = Duration::new(45, 456);
        let generation = 77u64;
        let fh = 9u64;
        let open_flags = FopenFlags::FOPEN_KEEP_CACHE;

        for dialect in [Dialect::Linux, Dialect::Darwin] {
            let mut stack = [0xAAu8; FUSE_METADATA_REPLY_MAX_SIZE];

            let entry = encode_entry_out(
                &mut stack,
                dialect,
                attr_ttl,
                entry_ttl,
                &sample_attr,
                generation,
            );
            let mut entry_ref = Vec::new();
            push_entry_out(
                &mut entry_ref,
                dialect,
                attr_ttl,
                entry_ttl,
                &sample_attr,
                generation,
            );
            assert_eq!(entry, entry_ref.as_slice());
            assert_eq!(entry.len(), entry_out_wire_size(dialect));

            let negative = encode_negative_entry_out(&mut stack, dialect, entry_ttl);
            let mut negative_ref = vec![0u8; entry_out_wire_size(dialect)];
            negative_ref[16..24].copy_from_slice(&entry_ttl.as_secs().to_ne_bytes());
            negative_ref[32..36].copy_from_slice(&entry_ttl.subsec_nanos().to_ne_bytes());
            assert_eq!(negative, negative_ref.as_slice());

            let attr_out = encode_attr_out(&mut stack, dialect, attr_ttl, &sample_attr);
            let mut attr_ref = Vec::new();
            attr_ref.extend_from_slice(&attr_ttl.as_secs().to_ne_bytes());
            attr_ref.extend_from_slice(&attr_ttl.subsec_nanos().to_ne_bytes());
            attr_ref.extend_from_slice(&0u32.to_ne_bytes());
            push_attr(&mut attr_ref, dialect, &sample_attr);
            assert_eq!(attr_out, attr_ref.as_slice());
            assert_eq!(attr_out.len(), attr_out_wire_size(dialect));

            let create = encode_create_out(
                &mut stack,
                dialect,
                attr_ttl,
                entry_ttl,
                &sample_attr,
                generation,
                fh,
                open_flags,
            );
            let mut create_ref = Vec::new();
            push_entry_out(
                &mut create_ref,
                dialect,
                attr_ttl,
                entry_ttl,
                &sample_attr,
                generation,
            );
            create_ref.extend_from_slice(&encode_open_out(fh, open_flags, 0));
            assert_eq!(create, create_ref.as_slice());
            assert_eq!(create.len(), entry_out_wire_size(dialect) + 16);
            assert_eq!(
                create.len(),
                if dialect == Dialect::Darwin { 160 } else { 144 }
            );
        }
    }

    #[test]
    fn init_flag_collisions_and_sizing_are_strictly_isolated() {
        // Offering all 32 bits must never leak Linux flags onto Darwin or Darwin flags onto Linux.
        let linux = init_flags::negotiate(Dialect::Linux, u32::MAX);
        assert_ne!(linux & init_flags::FUSE_WRITEBACK_CACHE, 0);
        assert_eq!(linux & init_flags::FUSE_NO_OPEN_SUPPORT, 0);
        assert_ne!(linux & init_flags::LINUX_FUSE_NO_OPENDIR_SUPPORT, 0);
        assert_eq!(linux & init_flags::LINUX_FUSE_SETXATTR_EXT, 0);
        assert_eq!(linux & init_flags::LINUX_FUSE_INIT_EXT, 0);

        let linux_ro = init_flags::negotiate_for_mount(Dialect::Linux, u32::MAX, true);
        assert_ne!(linux_ro & init_flags::FUSE_NO_OPEN_SUPPORT, 0);
        assert_eq!(linux_ro & init_flags::FUSE_FLOCK_LOCKS, 0);

        let linux_ro_with_open = init_flags::negotiate_for_mount(
            Dialect::Linux,
            !init_flags::FUSE_NO_OPEN_SUPPORT,
            true,
        );
        assert_eq!(linux_ro_with_open & init_flags::FUSE_NO_OPEN_SUPPORT, 0);
        assert_ne!(linux_ro_with_open & init_flags::FUSE_FLOCK_LOCKS, 0);

        let darwin = init_flags::negotiate(Dialect::Darwin, u32::MAX);
        let darwin_ro = init_flags::negotiate_for_mount(Dialect::Darwin, u32::MAX, true);
        assert_eq!(darwin_ro, darwin);
        assert_eq!(darwin & init_flags::FUSE_NO_OPEN_SUPPORT, 0);
        assert_eq!(darwin & init_flags::FUSE_WRITEBACK_CACHE, 0);
        assert_eq!(darwin & init_flags::FUSE_POSIX_LOCKS, 0);
        assert_eq!(darwin & init_flags::FUSE_FLOCK_LOCKS, 0);
        assert_ne!(darwin & init_flags::DARWIN_FUSE_REPLY_BUF, 0);
        assert_ne!(darwin & init_flags::DARWIN_FUSE_PAYLOAD_BUF, 0);
        assert_ne!(darwin & init_flags::DARWIN_FUSE_THREAD_SAFE, 0);
        assert_eq!(
            darwin & init_flags::DARWIN_FUSE_RENAME_EXT,
            init_flags::DARWIN_FUSE_RENAME_EXT
        );

        // Partial RENAME_EXT (only 1 of 2 bits) must NOT be negotiated.
        let partial = init_flags::negotiate(Dialect::Darwin, 1 << 25);
        assert_eq!(partial & init_flags::DARWIN_FUSE_RENAME_EXT, 0);

        // fuse_init_out sizing: 24 B for Darwin 7.19, 64 B for Linux 7.36 and major > 7 downgrade.
        let out = InitOut {
            major: 7,
            minor: 19,
            max_readahead: 4 * 1024 * 1024,
            flags: darwin,
            max_background: 128,
            congestion_threshold: 96,
            max_write: 4 * 1024 * 1024,
            time_gran: 1,
            max_pages: 256,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
        };
        assert_eq!(encode_init_out(&out, 7, 19).len(), 24);
        assert_eq!(encode_init_out(&out, 7, 36).len(), 64);
        assert_eq!(encode_init_out(&out, 8, 0).len(), 64);

        // 16-byte fuse_init_in (Darwin 7.19) must decode cleanly.
        let mut msg = make_header(Opcode::Init as u32, 16);
        msg.extend_from_slice(&7u32.to_ne_bytes());
        msg.extend_from_slice(&19u32.to_ne_bytes());
        msg.extend_from_slice(&131072u32.to_ne_bytes());
        msg.extend_from_slice(&darwin.to_ne_bytes());
        let (hdr, body) = decode_in_header(&msg).unwrap();
        let decoded = decode_op(Dialect::Darwin, 0, &hdr, body, None).unwrap();
        assert_eq!(
            decoded,
            DecodedOp::Init(InitIn {
                major: 7,
                minor: 19,
                max_readahead: 131072,
                flags: darwin,
                flags2: 0,
            })
        );
    }

    #[test]
    fn darwin_rename_ext_and_two_iovec_write_decode_correctly() {
        // Darwin FUSE_RENAME (opcode 12) with DARWIN_FUSE_RENAME_EXT carries 16 B fuse_rename2_in.
        let mut body = Vec::new();
        body.extend_from_slice(&55u64.to_ne_bytes()); // newdir
        body.extend_from_slice(&4u32.to_ne_bytes()); // RENAME_EXCL
        body.extend_from_slice(&0u32.to_ne_bytes()); // padding
        body.extend_from_slice(b"old\0new\0");
        let mut msg = make_header(Opcode::Rename as u32, body.len());
        msg.extend_from_slice(&body);
        let (hdr, rest) = decode_in_header(&msg).unwrap();
        let op = decode_op(
            Dialect::Darwin,
            init_flags::DARWIN_FUSE_RENAME_EXT,
            &hdr,
            rest,
            None,
        )
        .unwrap();
        assert_eq!(
            op,
            DecodedOp::Rename {
                new_parent: 55,
                name: b"old",
                new_name: b"new",
                flags: RenameFlags::RENAME_EXCL,
            }
        );

        // 2-iovec FUSE_WRITE (FUSE_DARWIN_PAYLOAD_BUF): header.len spans buf0 + buf1!
        let payload = b"hello-zero-copy";
        let mut w_body0 = Vec::new();
        w_body0.extend_from_slice(&11u64.to_ne_bytes()); // fh
        w_body0.extend_from_slice(&4096u64.to_ne_bytes()); // offset
        w_body0.extend_from_slice(&(payload.len() as u32).to_ne_bytes()); // size
        w_body0.extend_from_slice(&0u32.to_ne_bytes()); // write_flags
        w_body0.extend_from_slice(&0u64.to_ne_bytes()); // lock_owner
        w_body0.extend_from_slice(&0u32.to_ne_bytes()); // flags
        w_body0.extend_from_slice(&0u32.to_ne_bytes()); // padding
        let mut w_msg0 = make_header(Opcode::Write as u32, w_body0.len() + payload.len());
        w_msg0.extend_from_slice(&w_body0);
        let (whdr, wrest) = decode_in_header(&w_msg0).unwrap();
        let wop = decode_op(
            Dialect::Darwin,
            init_flags::DARWIN_FUSE_PAYLOAD_BUF,
            &whdr,
            wrest,
            Some(payload),
        )
        .unwrap();
        match wop {
            DecodedOp::Write(w) => {
                assert_eq!(w.fh, 11);
                assert_eq!(w.offset, 4096);
                assert_eq!(w.data, payload);
            }
            other => panic!("expected Write, got {other:?}"),
        }

        // 2-iovec FUSE_WRITE whose `hdr.len` is smaller than `40 + 40 + write_in.size` must fail.
        let mut short_w_msg0 = make_header(Opcode::Write as u32, w_body0.len() + 4);
        short_w_msg0.extend_from_slice(&w_body0);
        let (shdr, srest) = decode_in_header(&short_w_msg0).unwrap();
        assert_eq!(
            decode_op(
                Dialect::Darwin,
                init_flags::DARWIN_FUSE_PAYLOAD_BUF,
                &shdr,
                srest,
                Some(payload),
            ),
            Err(FuseErrno::EINVAL)
        );
    }

    #[test]
    fn darwin_16_byte_setxattr_and_getxattr_decode_position() {
        // Darwin SETXATTR (16 B header) with non-zero position
        let mut dx = Vec::new();
        dx.extend_from_slice(&3u32.to_ne_bytes()); // size
        dx.extend_from_slice(&2u32.to_ne_bytes()); // Darwin XATTR_CREATE = 2
        dx.extend_from_slice(&12u32.to_ne_bytes()); // position = 12
        dx.extend_from_slice(&0u32.to_ne_bytes()); // setxattr_flags
        dx.extend_from_slice(b"com.a\0val");
        let mut dmsg = make_header(Opcode::Setxattr as u32, dx.len());
        dmsg.extend_from_slice(&dx);
        let (dhdr, drest) = decode_in_header(&dmsg).unwrap();
        assert_eq!(
            decode_op(Dialect::Darwin, 0, &dhdr, drest, None).unwrap(),
            DecodedOp::Setxattr {
                name: b"com.a",
                value: b"val",
                raw_flags: 2,
                position: 12,
            }
        );

        // Darwin GETXATTR (16 B header) with non-zero position
        let mut gx = Vec::new();
        gx.extend_from_slice(&64u32.to_ne_bytes()); // size
        gx.extend_from_slice(&0u32.to_ne_bytes()); // padding
        gx.extend_from_slice(&8u32.to_ne_bytes()); // position = 8
        gx.extend_from_slice(&0u32.to_ne_bytes()); // padding2
        gx.extend_from_slice(b"com.a\0");
        let mut gmsg = make_header(Opcode::Getxattr as u32, gx.len());
        gmsg.extend_from_slice(&gx);
        let (ghdr, grest) = decode_in_header(&gmsg).unwrap();
        assert_eq!(
            decode_op(Dialect::Darwin, 0, &ghdr, grest, None).unwrap(),
            DecodedOp::Getxattr {
                name: b"com.a",
                size: 64,
                position: 8,
            }
        );
    }

    #[test]
    fn darwin_and_linux_setxattr_getxattr_setattr_and_dialect_constants() {
        // Linux SETXATTR is 8 B header; Darwin SETXATTR is 16 B header with position.
        let mut lx = Vec::new();
        lx.extend_from_slice(&3u32.to_ne_bytes()); // size
        lx.extend_from_slice(&1u32.to_ne_bytes()); // Linux XATTR_CREATE = 1
        lx.extend_from_slice(b"user.a\0val");
        let mut lmsg = make_header(Opcode::Setxattr as u32, lx.len());
        lmsg.extend_from_slice(&lx);
        let (lhdr, lrest) = decode_in_header(&lmsg).unwrap();
        assert_eq!(
            decode_op(Dialect::Linux, 0, &lhdr, lrest, None).unwrap(),
            DecodedOp::Setxattr {
                name: b"user.a",
                value: b"val",
                raw_flags: 1,
                position: 0,
            }
        );
        assert_eq!(
            parse_xattr_flags_for_dialect(Dialect::Linux, 1),
            Ok(XattrFlags::Create)
        );
        assert_eq!(
            parse_xattr_flags_for_dialect(Dialect::Linux, 2),
            Ok(XattrFlags::Replace)
        );
        assert_eq!(
            parse_xattr_flags_for_dialect(Dialect::Darwin, 2),
            Ok(XattrFlags::Create)
        );
        assert_eq!(
            parse_xattr_flags_for_dialect(Dialect::Darwin, 4),
            Ok(XattrFlags::Replace)
        );

        // Lock type constants collide across OSes (1 is F_WRLCK on Linux, F_RDLCK on Darwin).
        assert_eq!(
            decode_byte_range_kind(Dialect::Linux, 1),
            Ok(ByteRangeLockKind::Exclusive)
        );
        assert_eq!(
            decode_byte_range_kind(Dialect::Darwin, 1),
            Ok(ByteRangeLockKind::Shared)
        );
        assert_eq!(
            encode_byte_range_kind(Dialect::Darwin, ByteRangeLockKind::Exclusive),
            3
        );

        // Open flags collide across OSes (0x200 is O_TRUNC on Linux, O_CREAT on Darwin).
        assert!(
            translate_open_flags_for_dialect(Dialect::Linux, 0x200, false)
                .contains(VfsOpenFlags::TRUNCATE)
        );
        assert!(
            translate_open_flags_for_dialect(Dialect::Darwin, 0x200, false)
                .contains(VfsOpenFlags::CREATE)
        );

        // Darwin SETATTR 128 B ignores 1904 HFS+ btime sentinel and parses flags + mode + uid + gid.
        let mut sa = vec![0u8; 128];
        let valid =
            fattr::MODE | fattr::UID | fattr::GID | fattr::DARWIN_BTIME | fattr::DARWIN_FLAGS;
        sa[0..4].copy_from_slice(&valid.to_ne_bytes());
        sa[68..72].copy_from_slice(&0o755u32.to_ne_bytes()); // mode
        sa[76..80].copy_from_slice(&501u32.to_ne_bytes()); // uid
        sa[80..84].copy_from_slice(&20u32.to_ne_bytes()); // gid
        sa[104..112].copy_from_slice(&DARWIN_BTIME_1904_SENTINEL_SECS.to_ne_bytes()); // btime sentinel
        sa[124..128].copy_from_slice(&BsdFileFlags::UF_HIDDEN.bits().to_ne_bytes());
        let mut smsg = make_header(Opcode::Setattr as u32, sa.len());
        smsg.extend_from_slice(&sa);
        let (shdr, srest) = decode_in_header(&smsg).unwrap();
        let DecodedOp::Setattr(parsed) = decode_op(Dialect::Darwin, 0, &shdr, srest, None).unwrap()
        else {
            panic!("expected Setattr");
        };
        assert_eq!(parsed.mode, Some(0o755));
        assert_eq!(parsed.uid, Some(501));
        assert_eq!(parsed.gid, Some(20));
        assert_eq!(parsed.crtime_ns, None); // 1904 sentinel ignored!
        assert_eq!(parsed.flags, Some(BsdFileFlags::UF_HIDDEN));
    }

    #[test]
    fn symlink_order_link_oldnodeid_and_dirent_alignment_and_types() {
        // FUSE_SYMLINK: link_name\0target\0
        let mut smsg = make_header(Opcode::Symlink as u32, b"link\0/target/path\0".len());
        smsg.extend_from_slice(b"link\0/target/path\0");
        let (hdr, rest) = decode_in_header(&smsg).unwrap();
        assert_eq!(
            decode_op(Dialect::Linux, 0, &hdr, rest, None).unwrap(),
            DecodedOp::Symlink {
                link_name: b"link",
                target: b"/target/path",
            }
        );

        // FUSE_LINK: oldnodeid in body, newparent in header.nodeid
        let mut lbody = Vec::new();
        lbody.extend_from_slice(&777u64.to_ne_bytes());
        lbody.extend_from_slice(b"hard\0");
        let mut lmsg = make_header(Opcode::Link as u32, lbody.len());
        lmsg.extend_from_slice(&lbody);
        let (lhdr, lrest) = decode_in_header(&lmsg).unwrap();
        assert_eq!(lhdr.nodeid, 7);
        assert_eq!(
            decode_op(Dialect::Linux, 0, &lhdr, lrest, None).unwrap(),
            DecodedOp::Link {
                old_ino: 777,
                new_name: b"hard",
            }
        );

        // fuse_dirent alignment & DT_* values (DT_DIR=4, DT_REG=8, DT_LNK=10)
        assert_eq!(FuseFileType::Directory.dirent_type(), 4);
        assert_eq!(FuseFileType::RegularFile.dirent_type(), 8);
        assert_eq!(FuseFileType::Symlink.dirent_type(), 10);

        let mut list = DirEntryList::new(64);
        assert!(!list.add(1, 1, FuseFileType::Directory, b".")); // align8(25) = 32
        assert!(!list.add(2, 2, FuseFileType::RegularFile, b"abc")); // align8(27) = 32
        assert!(list.add(3, 3, FuseFileType::Symlink, b"z")); // would exceed 64 -> full!
        let bytes = list.into_bytes();
        assert_eq!(bytes.len(), 64);
        assert_eq!(u32::from_ne_bytes(bytes[20..24].try_into().unwrap()), 4); // DT_DIR
        assert_eq!(u32::from_ne_bytes(bytes[52..56].try_into().unwrap()), 8); // DT_REG
    }

    #[test]
    fn statfs_wire_preserves_frsize_unit_and_preferred_io_size() {
        let cap: u64 = 1024 * 1024 * 1024 * 1024 * 1024;
        let frsize: u32 = 4096;
        let bsize: u32 = 1_048_576;
        let blocks = cap / u64::from(frsize);
        let stat = StatFs {
            blocks,
            bfree: blocks,
            bavail: blocks,
            files: 1000,
            ffree: 999,
            bsize,
            namelen: 255,
            frsize,
        };
        let out = encode_statfs_out(&stat);
        let out_blocks = u64::from_ne_bytes(out[0..8].try_into().unwrap());
        let out_bfree = u64::from_ne_bytes(out[8..16].try_into().unwrap());
        let out_bavail = u64::from_ne_bytes(out[16..24].try_into().unwrap());
        let out_bsize = u32::from_ne_bytes(out[40..44].try_into().unwrap());
        let out_frsize = u32::from_ne_bytes(out[48..52].try_into().unwrap());
        assert_eq!(out_bsize, 1_048_576);
        assert_eq!(out_frsize, 4096);
        assert_eq!(out_blocks * u64::from(out_frsize), cap);
        assert_eq!(out_bfree * u64::from(out_frsize), cap);
        assert_eq!(out_bavail * u64::from(out_frsize), cap);
    }
}

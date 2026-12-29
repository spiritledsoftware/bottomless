//! Crate-owned FUSE configuration, errno, flag, and attribute types.
//!
//! Replaces all previously leaked `fuser::*` public types so `bottomless-fuse` has zero
//! external FUSE crate dependencies.

use std::ops::{BitOr, BitOrAssign};

use crate::wire::Dialect;

/// Semantic FUSE errno values mapped to dialect-specific wire numbers by [`FuseErrno::to_wire`].
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FuseErrno {
    ENOENT,
    EINTR,
    EIO,
    EBADF,
    EAGAIN,
    EACCES,
    EEXIST,
    ENOTDIR,
    EISDIR,
    EINVAL,
    EFBIG,
    ENOSPC,
    EROFS,
    ERANGE,
    EDEADLK,
    ENAMETOOLONG,
    ENOSYS,
    ENOTEMPTY,
    EPROTO,
    EOVERFLOW,
    EILSEQ,
    ENOTSUP,
    /// Extended attribute absent (`ENODATA = 61` on Linux, `ENOATTR = 93` on Darwin).
    NO_XATTR,
}

impl FuseErrno {
    /// Convert to the positive wire errno integer for `dialect`.
    ///
    /// Wire `fuse_out_header.error` carries the negated value (`-errno`).
    pub const fn to_wire(self, dialect: Dialect) -> i32 {
        match (self, dialect) {
            // Identical on Linux and Darwin
            (Self::ENOENT, _) => 2,
            (Self::EINTR, _) => 4,
            (Self::EIO, _) => 5,
            (Self::EBADF, _) => 9,
            (Self::EACCES, _) => 13,
            (Self::EEXIST, _) => 17,
            (Self::ENOTDIR, _) => 20,
            (Self::EISDIR, _) => 21,
            (Self::EINVAL, _) => 22,
            (Self::EFBIG, _) => 27,
            (Self::ENOSPC, _) => 28,
            (Self::EROFS, _) => 30,
            (Self::ERANGE, _) => 34,

            // Divergent between Linux (x86_64/arm64) and Darwin
            (Self::EAGAIN, Dialect::Linux) => 11,
            (Self::EAGAIN, Dialect::Darwin) => 35,
            (Self::EDEADLK, Dialect::Linux) => 35,
            (Self::EDEADLK, Dialect::Darwin) => 11,
            (Self::ENAMETOOLONG, Dialect::Linux) => 36,
            (Self::ENAMETOOLONG, Dialect::Darwin) => 63,
            (Self::ENOSYS, Dialect::Linux) => 38,
            (Self::ENOSYS, Dialect::Darwin) => 78,
            (Self::ENOTEMPTY, Dialect::Linux) => 39,
            (Self::ENOTEMPTY, Dialect::Darwin) => 66,
            (Self::NO_XATTR, Dialect::Linux) => 61, // ENODATA
            (Self::NO_XATTR, Dialect::Darwin) => 93, // ENOATTR
            (Self::EPROTO, Dialect::Linux) => 71,
            (Self::EPROTO, Dialect::Darwin) => 100,
            (Self::EOVERFLOW, Dialect::Linux) => 75,
            (Self::EOVERFLOW, Dialect::Darwin) => 84,
            (Self::EILSEQ, Dialect::Linux) => 84,
            (Self::EILSEQ, Dialect::Darwin) => 92,
            (Self::ENOTSUP, Dialect::Linux) => 95,
            (Self::ENOTSUP, Dialect::Darwin) => 45,
        }
    }
}

/// Mount options passed to `fusermount3` / `mount(2)` (Linux) or `MFMount` (macOS).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MountOption {
    FSName(String),
    Subtype(String),
    CUSTOM(String),
    AutoUnmount,
    DefaultPermissions,
    Dev,
    NoDev,
    Suid,
    NoSuid,
    RO,
    RW,
    Exec,
    NoExec,
    Atime,
    NoAtime,
    DirSync,
    Sync,
    Async,
}

/// Caller UID access control policy for a FUSE session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SessionAcl {
    /// Only the mounting user (plus internal root probes / kernel-context ops).
    #[default]
    Owner,
    /// Mounting user and root (`allow_other`).
    RootAndOwner,
    /// All users (`allow_other`; required on macOS `< 27` where FSKit sends `uid = 0`).
    All,
}

/// Low-level FUSE session configuration built from [`crate::MountConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionConfig {
    pub n_threads: Option<usize>,
    pub clone_fd: bool,
    pub acl: SessionAcl,
    pub mount_options: Vec<MountOption>,
}

/// File node type in [`FuseFileAttr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FuseFileType {
    RegularFile,
    Directory,
    Symlink,
}

impl FuseFileType {
    /// POSIX `S_IFMT` bits for `fuse_attr.mode`.
    pub const fn mode_bits(self) -> u32 {
        match self {
            Self::RegularFile => 0o100_000,
            Self::Directory => 0o040_000,
            Self::Symlink => 0o120_000,
        }
    }

    /// `DT_*` directory entry type (`S_IFMT >> 12`) for `fuse_dirent.typ`.
    pub const fn dirent_type(self) -> u32 {
        self.mode_bits() >> 12
    }
}

/// Wire-ready file attributes mapped from [`bottomless_core::vfs::FileAttr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseFileAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub crtime_ns: i64,
    pub kind: FuseFileType,
    pub perm: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}

/// Timestamp update carried by `FUSE_SETATTR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeOrNow {
    SpecificTimeNs(i64),
    Now,
}

/// Raw `FUSE_RENAME2` / Darwin `FUSE_RENAME` flags bitmask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RenameFlags(u32);

impl RenameFlags {
    pub const RENAME_NOREPLACE: Self = Self(1 << 0); // Linux
    pub const RENAME_EXCHANGE: Self = Self(1 << 1); // Linux
    pub const RENAME_WHITEOUT: Self = Self(1 << 2); // Linux
    pub const RENAME_SWAP: Self = Self(1 << 1); // macOS
    pub const RENAME_EXCL: Self = Self(1 << 2); // macOS

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for RenameFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for RenameFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// `fuse_open_out.open_flags` (`FOPEN_*`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FopenFlags(u32);

impl FopenFlags {
    pub const FOPEN_DIRECT_IO: Self = Self(1 << 0);
    pub const FOPEN_KEEP_CACHE: Self = Self(1 << 1);
    pub const FOPEN_NONSEEKABLE: Self = Self(1 << 2);
    pub const FOPEN_CACHE_DIR: Self = Self(1 << 3);
    pub const FOPEN_STREAM: Self = Self(1 << 4);
    pub const FOPEN_NOFLUSH: Self = Self(1 << 5);
    pub const FOPEN_PARALLEL_DIRECT_WRITES: Self = Self(1 << 6);
    pub const FOPEN_PASSTHROUGH: Self = Self(1 << 7);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for FopenFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for FopenFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// `fuse_write_in.write_flags` (`FUSE_WRITE_*`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct WriteFlags(u32);

impl WriteFlags {
    pub const FUSE_WRITE_CACHE: Self = Self(1 << 0);
    pub const FUSE_WRITE_LOCKOWNER: Self = Self(1 << 1);
    pub const FUSE_WRITE_KILL_SUIDGID: Self = Self(1 << 2);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// `fuse_access_in.mask` (`*_OK`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AccessFlags(u32);

impl AccessFlags {
    pub const F_OK: Self = Self(0);
    pub const X_OK: Self = Self(1);
    pub const W_OK: Self = Self(2);
    pub const R_OK: Self = Self(4);

    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Darwin BSD file flags (`UF_*` / `SF_*`) carried in `fuse_attr.flags_darwin` and
/// `fuse_setattr_in.flags`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct BsdFileFlags(u32);

impl BsdFileFlags {
    pub const UF_IMMUTABLE: Self = Self(0x0000_0002);
    pub const UF_HIDDEN: Self = Self(0x0000_8000);
    pub const SF_ARCHIVED: Self = Self(0x0001_0000);
    pub const SF_IMMUTABLE: Self = Self(0x0002_0000);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for BsdFileFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for BsdFileFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

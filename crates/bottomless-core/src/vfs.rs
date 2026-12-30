//! Platform-neutral VFS seam, identity types, and filename normalization.

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use icu_casemap::{CaseMapper, CaseMapperBorrowed};
use serde::{Deserialize, Serialize};
use thiserror::Error;
pub use tokio::io::ReadBuf;
use unicode_normalization::UnicodeNormalization;

use crate::crypto::ChunkId;

/// A logical byte range of a regular file backed either by an immutable [`ChunkId`]
/// or a sparse zero hole (`chunk_id == None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileExtent {
    pub logical_offset: u64,
    pub length: u64,
    pub chunk_id: Option<ChunkId>,
    pub chunk_offset: u32,
}

impl FileExtent {
    #[inline]
    pub const fn end(&self) -> u64 {
        self.logical_offset.saturating_add(self.length)
    }
}

/// Root directory inode number (`/`).
pub const ROOT_INODE: InodeId = InodeId(1);

/// Maximum size in bytes of an `Inline Payload` stored directly in `meta.db`.
pub const INLINE_MAX_BYTES: usize = 4096;

/// Default virtual capacity reported by `statfs` (`1 PiB`).
pub const DEFAULT_VIRTUAL_CAPACITY_BYTES: u64 = 1024 * 1024 * 1024 * 1024 * 1024;

/// Default allocation block/fragment size reported by `statfs` (`4 KiB`).
pub const VFS_BLOCK_SIZE: u32 = 4096;

/// Preferred file-attribute I/O block size reported in `st_blksize` (`256 KiB`).
pub const VFS_IO_BLOCK_SIZE: u32 = 256 * 1024;

/// Preferred filesystem transfer size reported in `statfs` / FSKit `ioSize` (`1 MiB`).
pub const VFS_PREFERRED_IO_SIZE: u32 = 1024 * 1024;

/// Maximum filename length in bytes reported by `statfs` and enforced on entries.
pub const VFS_MAX_NAME_LEN: u32 = 255;

/// Opaque inode identifier within a Volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InodeId(pub u64);

/// Opaque open-file handle identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileHandle(pub u64);

/// Opaque POSIX byte-range lock owner identifier (e.g., FUSE `lock_owner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LockOwner(pub u64);

/// Filesystem node kind stored in `inodes.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum NodeKind {
    RegularFile = 1,
    Directory = 2,
    Symlink = 3,
}

impl NodeKind {
    pub const fn as_db_i64(self) -> i64 {
        self as i64
    }

    pub fn try_from_db_i64(value: i64) -> Result<Self, VfsError> {
        match value {
            1 => Ok(Self::RegularFile),
            2 => Ok(Self::Directory),
            3 => Ok(Self::Symlink),
            other => Err(VfsError::Io(format!(
                "unknown inode kind in meta.db: {other}"
            ))),
        }
    }
}

/// Platform-neutral inode flags bitmask stored in `inodes.flags`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InodeFlags(pub u32);

impl InodeFlags {
    pub const NONE: Self = Self(0);
    pub const READONLY: Self = Self(1 << 0);
    pub const HIDDEN: Self = Self(1 << 1);
    pub const SYSTEM: Self = Self(1 << 2);
    pub const ARCHIVE: Self = Self(1 << 3);
    pub const IMMUTABLE: Self = Self(1 << 4);

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Platform-neutral file open flags decoupled from OS `O_*` constants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OpenFlags(pub u32);

impl OpenFlags {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const APPEND: Self = Self(1 << 2);
    pub const CREATE: Self = Self(1 << 3);
    pub const TRUNCATE: Self = Self(1 << 4);
    pub const EXCLUSIVE: Self = Self(1 << 5);

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Result of opening or creating a file handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenResult {
    pub fh: FileHandle,
    /// Current `inodes.write_generation` at open time so FUSE adapters can gate `FOPEN_KEEP_CACHE`.
    pub write_generation: u64,
}

/// OS-agnostic owner identity decoupled from platform-specific `uid_t`/`gid_t` structs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PrincipalId {
    pub uid: u32,
    pub gid: u32,
}

/// Volume-level filename case sensitivity policy (ADR-0006).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CasePolicy {
    #[default]
    Sensitive,
    Insensitive,
}

impl CasePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sensitive => "sensitive",
            Self::Insensitive => "insensitive",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, VfsError> {
        match value {
            "sensitive" => Ok(Self::Sensitive),
            "insensitive" => Ok(Self::Insensitive),
            other => Err(VfsError::Io(format!(
                "unknown case_policy in meta.db: {other}"
            ))),
        }
    }
}

impl std::fmt::Display for CasePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Platform-neutral file attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttr {
    pub inode: InodeId,
    pub kind: NodeKind,
    pub size: u64,
    pub mode: u32,
    pub nlink: u32,
    pub owner: PrincipalId,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub crtime_ns: i64,
    pub flags: InodeFlags,
    pub generation: u64,
}

/// Platform-neutral owner update passed inside [`SetAttr`], decoupled from raw OS fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OwnerUpdate {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl OwnerUpdate {
    pub const fn from_principal(principal: PrincipalId) -> Self {
        Self {
            uid: Some(principal.uid),
            gid: Some(principal.gid),
        }
    }

    pub const fn uid(uid: u32) -> Self {
        Self {
            uid: Some(uid),
            gid: None,
        }
    }

    pub const fn gid(gid: u32) -> Self {
        Self {
            uid: None,
            gid: Some(gid),
        }
    }
}

/// Partial attribute update passed to [`Vfs::setattr`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAttr {
    pub mode: Option<u32>,
    pub owner: Option<OwnerUpdate>,
    pub size: Option<u64>,
    pub atime_ns: Option<i64>,
    pub mtime_ns: Option<i64>,
    pub ctime_ns: Option<i64>,
    pub crtime_ns: Option<i64>,
    pub flags: Option<InodeFlags>,
}

/// Platform-neutral directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub cookie: u64,
    pub inode: InodeId,
    pub kind: NodeKind,
    pub name: String,
}

/// Directory entry bundled with its [`FileAttr`] for `readdirplus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntryPlus {
    pub entry: DirEntry,
    pub attr: FileAttr,
}

/// Extended attribute creation/replacement mode for [`Vfs::setxattr`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum XattrFlags {
    #[default]
    CreateOrReplace,
    Create,
    Replace,
}

/// BSD `flock` lock kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FlockKind {
    Shared,
    Exclusive,
    Unlock,
}

/// BSD `flock` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlockOp {
    pub kind: FlockKind,
    pub non_blocking: bool,
}

impl FlockOp {
    pub const fn shared(non_blocking: bool) -> Self {
        Self {
            kind: FlockKind::Shared,
            non_blocking,
        }
    }

    pub const fn exclusive(non_blocking: bool) -> Self {
        Self {
            kind: FlockKind::Exclusive,
            non_blocking,
        }
    }

    pub const fn unlock() -> Self {
        Self {
            kind: FlockKind::Unlock,
            non_blocking: true,
        }
    }
}

/// POSIX `fcntl` byte-range lock kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ByteRangeLockKind {
    Shared,
    Exclusive,
    Unlock,
}

/// POSIX `fcntl` byte-range lock descriptor using inclusive `[start, end]` bounds.
///
/// An `end` of `u64::MAX` represents "through EOF" (matching POSIX `l_len == 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ByteRangeLock {
    pub start: u64,
    pub end: u64,
    pub kind: ByteRangeLockKind,
    pub pid: u32,
}

impl ByteRangeLock {
    /// Construct a lock from POSIX `(start, len)` where `len == 0` means to EOF (`u64::MAX`).
    pub const fn from_offset_len(start: u64, len: u64, kind: ByteRangeLockKind, pid: u32) -> Self {
        let end = if len == 0 {
            u64::MAX
        } else {
            start.saturating_add(len - 1)
        };
        Self {
            start,
            end,
            kind,
            pid,
        }
    }
}

/// Platform-neutral filesystem capacity statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
}

/// Platform-neutral VFS errors.
#[derive(Debug, Clone, Error)]
pub enum VfsError {
    #[error("entry not found")]
    NotFound,
    #[error("entry already exists")]
    AlreadyExists,
    #[error("directory is not empty")]
    NotEmpty,
    #[error("not a directory")]
    NotDirectory,
    #[error("is a directory")]
    IsDirectory,
    /// Invalid UTF-8 byte sequence in a filename (maps to `EILSEQ`).
    #[error("filename is not valid UTF-8")]
    InvalidUtf8,
    /// Structurally invalid filename component (maps to `EINVAL`).
    #[error("invalid filename: {0}")]
    InvalidName(String),
    /// Filename exceeds `VFS_MAX_NAME_LEN` bytes (maps to `ENAMETOOLONG`).
    #[error("filename exceeds maximum length")]
    NameTooLong,
    /// Invalid argument or operation precondition (maps to `EINVAL`).
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// Invalid or closed file handle (maps to `EBADF`).
    #[error("bad file handle")]
    BadFileHandle,
    /// Non-blocking operation would block (maps to `EAGAIN`/`EWOULDBLOCK`).
    #[error("operation would block")]
    WouldBlock,
    /// Blocking lock acquisition would cause a deadlock (maps to `EDEADLK`).
    #[error("resource deadlock avoided")]
    Deadlock,
    /// Requested extended attribute does not exist (maps to `ENODATA`/`ENOATTR`).
    #[error("no data available")]
    NoData,
    /// Write or truncate exceeds supported file size (maps to `EFBIG`).
    #[error("file too large")]
    FileTooLarge,
    #[error("permission denied")]
    PermissionDenied,
    #[error("no space left on device")]
    NoSpace,
    #[error("read-only filesystem")]
    ReadOnly,
    #[error("i/o error: {0}")]
    Io(String),
}

/// Validate raw filename bytes per ADR-0006: rejects non-UTF-8 with
/// [`VfsError::InvalidUtf8`] (`EILSEQ`), then delegates to [`validate_filename`] (`EINVAL`).
pub fn validate_filename_bytes(raw: &[u8]) -> Result<&str, VfsError> {
    let name = std::str::from_utf8(raw).map_err(|_| VfsError::InvalidUtf8)?;
    validate_filename(name)?;
    if name.len() > VFS_MAX_NAME_LEN as usize {
        return Err(VfsError::NameTooLong);
    }
    Ok(name)
}

/// Validate a single UTF-8 filename component per ADR-0006.
///
/// Rejects empty strings, `.`, `..`, NUL bytes, and `/`.
pub fn validate_filename(name: &str) -> Result<(), VfsError> {
    if name.is_empty() {
        return Err(VfsError::InvalidName("empty filename".into()));
    }
    if name == "." || name == ".." {
        return Err(VfsError::InvalidName(format!(
            "reserved directory name: {name}"
        )));
    }
    if name.contains('\0') {
        return Err(VfsError::InvalidName("filename contains NUL byte".into()));
    }
    if name.contains('/') {
        return Err(VfsError::InvalidName(
            "filename contains path separator '/'".into(),
        ));
    }
    Ok(())
}

/// Validate raw xattr name bytes: valid UTF-8, non-empty, no NUL bytes.
pub fn validate_xattr_name(raw: &[u8]) -> Result<&str, VfsError> {
    let name = std::str::from_utf8(raw).map_err(|_| VfsError::InvalidUtf8)?;
    if name.is_empty() {
        return Err(VfsError::InvalidName("empty xattr name".into()));
    }
    if name.contains('\0') {
        return Err(VfsError::InvalidName("xattr name contains NUL byte".into()));
    }
    Ok(name)
}

static CASE_MAPPER: OnceLock<CaseMapperBorrowed<'static>> = OnceLock::new();

/// Compute `dentries.name_folded` as a [`Cow`]: NFC normalization, plus Unicode simple
/// case-folding (`CaseFolding.txt` status `C` + `S`) when
/// `case_policy == CasePolicy::Insensitive`, followed by NFC normalization.
///
/// Returns [`Cow::Borrowed`] with zero heap allocations for ASCII names on
/// [`CasePolicy::Sensitive`] Volumes and already-lowercase ASCII names on
/// [`CasePolicy::Insensitive`] Volumes.
pub fn fold_filename_cow(name: &str, policy: CasePolicy) -> Cow<'_, str> {
    match policy {
        CasePolicy::Sensitive => {
            if name.is_ascii() {
                Cow::Borrowed(name)
            } else {
                Cow::Owned(name.nfc().collect())
            }
        }
        CasePolicy::Insensitive => {
            if name.is_ascii() {
                if name.bytes().any(|b| b.is_ascii_uppercase()) {
                    Cow::Owned(name.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(name)
                }
            } else {
                let mapper = CASE_MAPPER.get_or_init(CaseMapper::new);
                Cow::Owned(name.nfc().map(|c| mapper.simple_fold(c)).nfc().collect())
            }
        }
    }
}

/// Compute `dentries.name_folded`: NFC normalization, plus Unicode simple
/// case-folding (`CaseFolding.txt` status `C` + `S`) when
/// `case_policy == CasePolicy::Insensitive`, followed by NFC normalization.
pub fn fold_filename(name: &str, policy: CasePolicy) -> String {
    fold_filename_cow(name, policy).into_owned()
}

/// Outcome of an inline `Local Cache` read attempt on [`Vfs::try_read_inline`].
#[derive(Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    /// All requested bytes were served inline from `Local Cache` / `Inline Payload` / staging.
    Ready(Vec<u8>),
    /// One or more `Chunks` are evicted from `Local Cache` and must be hydrated asynchronously.
    NeedsHydrate(Vec<ChunkId>),
}

/// Outcome of an inline zero-copy `Local Cache` read attempt on [`Vfs::try_read_inline_into`].
#[derive(Debug, PartialEq, Eq)]
pub enum ReadIntoOutcome {
    /// All requested bytes (`n`) were appended directly into the caller `ReadBuf`.
    Ready(usize),
    /// One or more `Chunks` are evicted from `Local Cache` and must be hydrated asynchronously.
    NeedsHydrate(Vec<ChunkId>),
}

/// Explicit platform-neutral VFS seam implemented by `bottomless-core` and
/// consumed by mount adapters (`bottomless-fuse`, future FSKit / WinFsp).
pub trait Vfs: Send + Sync {
    /// Volume filename case-sensitivity policy (defaults to [`CasePolicy::Sensitive`]).
    fn case_policy(&self) -> CasePolicy {
        CasePolicy::Sensitive
    }
    fn statfs(&self) -> Result<StatFs, VfsError>;
    fn lookup(&self, parent: InodeId, name: &[u8]) -> Result<FileAttr, VfsError>;
    /// Look up `(parent, name)` and return both its [`FileAttr`] and canonical stored UTF-8 name.
    fn lookup_with_name(
        &self,
        parent: InodeId,
        name: &[u8],
    ) -> Result<(FileAttr, String), VfsError> {
        let attr = self.lookup(parent, name)?;
        let canonical = std::str::from_utf8(name)
            .map_err(|_| VfsError::InvalidUtf8)?
            .to_owned();
        Ok((attr, canonical))
    }
    fn getattr(&self, inode: InodeId) -> Result<FileAttr, VfsError>;
    fn setattr(&self, inode: InodeId, attr: SetAttr) -> Result<FileAttr, VfsError>;
    fn readdir(&self, inode: InodeId, offset: u64) -> Result<Vec<DirEntry>, VfsError>;
    /// Read up to `limit` directory entries after `offset` (`None` = unbounded).
    fn readdir_limited(
        &self,
        inode: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<Vec<DirEntry>, VfsError> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        let mut entries = self.readdir(inode, offset)?;
        if let Some(max) = limit {
            entries.truncate(max);
        }
        Ok(entries)
    }
    fn readdirplus(&self, inode: InodeId, offset: u64) -> Result<Vec<DirEntryPlus>, VfsError>;
    /// Read up to `limit` directory entries with attributes after `offset` (`None` = unbounded).
    fn readdirplus_limited(
        &self,
        inode: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<Vec<DirEntryPlus>, VfsError> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        let mut entries = self.readdirplus(inode, offset)?;
        if let Some(max) = limit {
            entries.truncate(max);
        }
        Ok(entries)
    }
    fn open(&self, inode: InodeId, flags: OpenFlags) -> Result<OpenResult, VfsError>;
    fn read(&self, fh: FileHandle, offset: u64, size: u32) -> Result<Vec<u8>, VfsError>;

    /// Attempt an inline read from `Local Cache` without blocking on remote `Hydrate`.
    ///
    /// Mount adapters call this directly on FUSE worker threads and only dispatch
    /// [`Vfs::read_cold_async`] onto `remote_rt` when [`ReadOutcome::NeedsHydrate`] is returned.
    fn try_read_inline(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
    ) -> Result<ReadOutcome, VfsError> {
        self.read(fh, offset, size).map(ReadOutcome::Ready)
    }

    /// Attempt an inline `Local Cache` read directly into `buf` without allocating an intermediate
    /// `Vec<u8>` or requiring the caller to pre-zero uninitialized memory on warm cache hits.
    ///
    /// On [`ReadIntoOutcome::Ready`]`(n)`, exactly `n` bytes (`n <= old_remaining`) have been
    /// appended to `buf` and initialized in `buf.filled()`.
    /// On [`ReadIntoOutcome::NeedsHydrate`], `buf` contents are unspecified and must be ignored.
    fn try_read_inline_into(
        &self,
        fh: FileHandle,
        offset: u64,
        buf: &mut ReadBuf<'_>,
    ) -> Result<ReadIntoOutcome, VfsError> {
        let size = u32::try_from(buf.remaining()).unwrap_or(u32::MAX);
        match self.try_read_inline(fh, offset, size)? {
            ReadOutcome::Ready(data) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                Ok(ReadIntoOutcome::Ready(n))
            }
            ReadOutcome::NeedsHydrate(missing) => Ok(ReadIntoOutcome::NeedsHydrate(missing)),
        }
    }

    /// Attempt a handle-less inline `Local Cache` read for `inode` directly into `buf`,
    /// returning both the [`ReadIntoOutcome`] and the inode's current [`FileAttr`] on hits.
    fn try_read_inode_into(
        &self,
        inode: InodeId,
        offset: u64,
        buf: &mut ReadBuf<'_>,
    ) -> Result<(ReadIntoOutcome, Option<FileAttr>), VfsError> {
        let opened = self.open(inode, OpenFlags::READ)?;
        let res = self.try_read_inline_into(opened.fh, offset, buf);
        let attr = match &res {
            Ok(ReadIntoOutcome::Ready(_)) => self.getattr(inode).map(Some),
            _ => Ok(None),
        };
        let _ = self.release(opened.fh);
        Ok((res?, attr?))
    }

    /// Asynchronously `Hydrate` any missing `Chunks` for `(fh, offset, size)` and read the bytes.
    fn read_cold_async(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
        missing_chunks: Vec<ChunkId>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, VfsError>> + Send + '_>> {
        let _ = missing_chunks;
        let res = self.read(fh, offset, size);
        Box::pin(async move { res })
    }

    /// Asynchronously `Hydrate` any missing `Chunks` for `(inode, offset, size)` without a file
    /// handle (used by handle-less Linux read-only `FUSE_NO_OPEN_SUPPORT` mounts).
    fn read_cold_inode_async(
        &self,
        inode: InodeId,
        offset: u64,
        size: u32,
        missing_chunks: Vec<ChunkId>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, VfsError>> + Send + '_>> {
        let _ = missing_chunks;
        let res = self.open(inode, OpenFlags::READ).and_then(|opened| {
            let out = self.read(opened.fh, offset, size);
            let _ = self.release(opened.fh);
            out
        });
        Box::pin(async move { res })
    }

    /// Attach the mount adapter's persistent `remote_rt` Tokio handle so inline reads on OS
    /// worker threads can dispatch background sequential prefetch onto `remote_rt`.
    fn attach_remote_runtime(&self, _handle: tokio::runtime::Handle) {}
    fn write(&self, fh: FileHandle, offset: u64, data: &[u8]) -> Result<u32, VfsError>;
    /// Write `data` at `offset` on `fh`, optionally preserving `mtime_ns` (for deferred kernel
    /// writeback page flushes such as Linux `FUSE_WRITEBACK_CACHE`).
    fn write_with_options(
        &self,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        preserve_mtime: bool,
    ) -> Result<u32, VfsError> {
        let _ = preserve_mtime;
        self.write(fh, offset, data)
    }
    fn create(
        &self,
        parent: InodeId,
        name: &[u8],
        mode: u32,
        flags: OpenFlags,
        owner: PrincipalId,
    ) -> Result<(FileAttr, OpenResult), VfsError>;
    fn mkdir(
        &self,
        parent: InodeId,
        name: &[u8],
        mode: u32,
        owner: PrincipalId,
    ) -> Result<FileAttr, VfsError>;
    fn unlink(&self, parent: InodeId, name: &[u8]) -> Result<(), VfsError>;
    fn rmdir(&self, parent: InodeId, name: &[u8]) -> Result<(), VfsError>;
    fn rename(
        &self,
        parent: InodeId,
        name: &[u8],
        new_parent: InodeId,
        new_name: &[u8],
    ) -> Result<(), VfsError>;
    /// Atomically rename without replacing an existing destination entry (`RENAME_EXCL` on macOS,
    /// `RENAME_NOREPLACE` on Linux), returning [`VfsError::AlreadyExists`] if the target exists.
    fn rename_noreplace(
        &self,
        _parent: InodeId,
        _name: &[u8],
        _new_parent: InodeId,
        _new_name: &[u8],
    ) -> Result<(), VfsError> {
        Err(VfsError::InvalidArgument(
            "rename_noreplace is not supported".into(),
        ))
    }
    fn link(
        &self,
        inode: InodeId,
        new_parent: InodeId,
        new_name: &[u8],
    ) -> Result<FileAttr, VfsError>;
    fn symlink(
        &self,
        parent: InodeId,
        name: &[u8],
        target: &[u8],
        owner: PrincipalId,
    ) -> Result<FileAttr, VfsError>;
    fn readlink(&self, inode: InodeId) -> Result<Vec<u8>, VfsError>;
    fn setxattr(
        &self,
        inode: InodeId,
        name: &[u8],
        value: &[u8],
        flags: XattrFlags,
    ) -> Result<(), VfsError>;
    fn getxattr(&self, inode: InodeId, name: &[u8]) -> Result<Vec<u8>, VfsError>;
    fn listxattr(&self, inode: InodeId) -> Result<Vec<String>, VfsError>;
    fn removexattr(&self, inode: InodeId, name: &[u8]) -> Result<(), VfsError>;
    fn flock(&self, fh: FileHandle, op: FlockOp) -> Result<(), VfsError>;
    fn getlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
    ) -> Result<Option<ByteRangeLock>, VfsError>;
    fn setlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
        blocking: bool,
    ) -> Result<(), VfsError>;
    fn release_posix_locks(&self, inode: InodeId, owner: LockOwner) -> Result<(), VfsError>;
    fn fsync(&self, fh: FileHandle, datasync: bool) -> Result<(), VfsError>;
    fn fsyncdir(&self, inode: InodeId, datasync: bool) -> Result<(), VfsError>;
    fn release(&self, fh: FileHandle) -> Result<(), VfsError>;
}

//! Platform-neutral VFS seam, identity types, and filename normalization.

use icu_casemap::CaseMapper;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Root directory inode number (`/`).
pub const ROOT_INODE: InodeId = InodeId(1);

/// Opaque inode identifier within a Volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InodeId(pub u64);

/// Opaque open-file handle identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileHandle(pub u64);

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

/// Platform-neutral directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub cookie: u64,
    pub inode: InodeId,
    pub kind: NodeKind,
    pub name: String,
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
#[derive(Debug, Error)]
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

/// Compute `dentries.name_folded`: NFC normalization, plus Unicode simple
/// case-folding (`CaseFolding.txt` status `C` + `S`) when
/// `case_policy == CasePolicy::Insensitive`, followed by NFC normalization.
pub fn fold_filename(name: &str, policy: CasePolicy) -> String {
    match policy {
        CasePolicy::Sensitive => name.nfc().collect(),
        CasePolicy::Insensitive => {
            let mapper = CaseMapper::new();
            name.nfc().map(|c| mapper.simple_fold(c)).nfc().collect()
        }
    }
}

/// Explicit platform-neutral VFS seam implemented by `bottomless-core` and
/// consumed by mount adapters (`bottomless-fuse`, future FSKit / WinFsp).
pub trait Vfs: Send + Sync {
    fn statfs(&self) -> Result<StatFs, VfsError>;
    fn lookup(&self, parent: InodeId, name: &str) -> Result<FileAttr, VfsError>;
    fn getattr(&self, inode: InodeId) -> Result<FileAttr, VfsError>;
    fn readdir(&self, inode: InodeId, offset: u64) -> Result<Vec<DirEntry>, VfsError>;
    fn open(&self, inode: InodeId, flags: OpenFlags) -> Result<FileHandle, VfsError>;
    fn read(&self, fh: FileHandle, offset: u64, size: u32) -> Result<Vec<u8>, VfsError>;
    fn write(&self, fh: FileHandle, offset: u64, data: &[u8]) -> Result<u32, VfsError>;
    fn create(
        &self,
        parent: InodeId,
        name: &str,
        mode: u32,
        owner: PrincipalId,
    ) -> Result<(FileAttr, FileHandle), VfsError>;
    fn mkdir(
        &self,
        parent: InodeId,
        name: &str,
        mode: u32,
        owner: PrincipalId,
    ) -> Result<FileAttr, VfsError>;
    fn unlink(&self, parent: InodeId, name: &str) -> Result<(), VfsError>;
    fn rmdir(&self, parent: InodeId, name: &str) -> Result<(), VfsError>;
    fn rename(
        &self,
        parent: InodeId,
        name: &str,
        new_parent: InodeId,
        new_name: &str,
    ) -> Result<(), VfsError>;
    fn fsync(&self, fh: FileHandle, datasync: bool) -> Result<(), VfsError>;
    fn release(&self, fh: FileHandle) -> Result<(), VfsError>;
}

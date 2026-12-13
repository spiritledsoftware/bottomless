//! Error types and [`VfsError`] -> [`FuseErrno`] mapping.

use bottomless_core::vfs::VfsError;
use thiserror::Error;

use crate::types::FuseErrno;

/// Errors returned while preflighting, mounting, or unmounting a Bottomless Volume.
#[derive(Debug, Error)]
pub enum MountError {
    #[error("platform prerequisite not satisfied: {0}")]
    Preflight(String),
    #[error("failed to initialize remote async runtime: {0}")]
    Runtime(#[source] std::io::Error),
    #[error("failed to mount FUSE volume at {mountpoint}: {source}")]
    Mount {
        mountpoint: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to unmount {mountpoint}: {message}")]
    Unmount { mountpoint: String, message: String },
}

/// Map a platform-neutral [`VfsError`] to the corresponding [`FuseErrno`].
///
/// Notable platform details:
/// - [`VfsError::InvalidUtf8`] -> `EILSEQ` (ADR-0006)
/// - [`VfsError::NoData`] -> `FuseErrno::NO_XATTR` (`ENODATA` on Linux, `ENOATTR` on macOS)
/// - [`VfsError::WouldBlock`] -> `EAGAIN`
/// - [`VfsError::Deadlock`] -> `EDEADLK`
pub fn vfs_error_to_errno(err: &VfsError) -> FuseErrno {
    match err {
        VfsError::NotFound => FuseErrno::ENOENT,
        VfsError::AlreadyExists => FuseErrno::EEXIST,
        VfsError::NotEmpty => FuseErrno::ENOTEMPTY,
        VfsError::NotDirectory => FuseErrno::ENOTDIR,
        VfsError::IsDirectory => FuseErrno::EISDIR,
        VfsError::InvalidUtf8 => FuseErrno::EILSEQ,
        VfsError::InvalidName(_) | VfsError::InvalidArgument(_) => FuseErrno::EINVAL,
        VfsError::NameTooLong => FuseErrno::ENAMETOOLONG,
        VfsError::BadFileHandle => FuseErrno::EBADF,
        VfsError::WouldBlock => FuseErrno::EAGAIN,
        VfsError::Deadlock => FuseErrno::EDEADLK,
        VfsError::NoData => FuseErrno::NO_XATTR,
        VfsError::FileTooLarge => FuseErrno::EFBIG,
        VfsError::PermissionDenied => FuseErrno::EACCES,
        VfsError::NoSpace => FuseErrno::ENOSPC,
        VfsError::ReadOnly => FuseErrno::EROFS,
        VfsError::Io(_) => FuseErrno::EIO,
    }
}

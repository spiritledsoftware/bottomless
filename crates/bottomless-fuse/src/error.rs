//! Error types and [`VfsError`] -> [`fuser::Errno`] mapping.

use bottomless_core::vfs::VfsError;
use fuser::Errno;
use thiserror::Error;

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

/// Map a platform-neutral [`VfsError`] to the corresponding FUSE [`Errno`].
///
/// Notable platform details:
/// - [`VfsError::InvalidUtf8`] -> `EILSEQ` (ADR-0006)
/// - [`VfsError::NoData`] -> `Errno::NO_XATTR` (`ENODATA` on Linux, `ENOATTR` on macOS)
/// - [`VfsError::WouldBlock`] -> `EAGAIN`
/// - [`VfsError::Deadlock`] -> `EDEADLK`
pub fn vfs_error_to_errno(err: &VfsError) -> Errno {
    match err {
        VfsError::NotFound => Errno::ENOENT,
        VfsError::AlreadyExists => Errno::EEXIST,
        VfsError::NotEmpty => Errno::ENOTEMPTY,
        VfsError::NotDirectory => Errno::ENOTDIR,
        VfsError::IsDirectory => Errno::EISDIR,
        VfsError::InvalidUtf8 => Errno::EILSEQ,
        VfsError::InvalidName(_) | VfsError::InvalidArgument(_) => Errno::EINVAL,
        VfsError::NameTooLong => Errno::ENAMETOOLONG,
        VfsError::BadFileHandle => Errno::EBADF,
        VfsError::WouldBlock => Errno::EAGAIN,
        VfsError::Deadlock => Errno::EDEADLK,
        VfsError::NoData => Errno::NO_XATTR,
        VfsError::FileTooLarge => Errno::EFBIG,
        VfsError::PermissionDenied => Errno::EACCES,
        VfsError::NoSpace => Errno::ENOSPC,
        VfsError::ReadOnly => Errno::EROFS,
        VfsError::Io(_) => Errno::EIO,
    }
}

//! `RemoteStore` seam backed by Apache OpenDAL (`fs` and `memory` in this slice).

use std::ops::Range;
use std::path::Path;

use async_trait::async_trait;
use opendal::{ErrorKind, Operator, services};
use thiserror::Error;

/// Per-backend tuning profile per DESIGN.md §7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendProfile {
    pub pack_target_bytes: u64,
    pub max_hydrates: usize,
    pub max_uploads: usize,
    pub if_not_exists: bool,
}

impl BackendProfile {
    /// Profile for `file://` and `memory://` remotes (`pack_target = 8 MiB`).
    pub const LOCAL_OR_MEMORY: Self = Self {
        pack_target_bytes: 8 * 1024 * 1024,
        max_hydrates: 32,
        max_uploads: 8,
        if_not_exists: true,
    };
}

/// Errors returned by [`RemoteStore`] operations.
#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("remote object not found: {0}")]
    NotFound(String),
    #[error("remote object already exists: {0}")]
    AlreadyExists(String),
    #[error("unsupported remote URI or operation: {0}")]
    Unsupported(String),
    #[error("remote backend error: {0}")]
    Backend(String),
}

impl From<opendal::Error> for RemoteError {
    fn from(err: opendal::Error) -> Self {
        match err.kind() {
            ErrorKind::NotFound => Self::NotFound(err.to_string()),
            ErrorKind::AlreadyExists | ErrorKind::ConditionNotMatch => {
                Self::AlreadyExists(err.to_string())
            }
            ErrorKind::Unsupported => Self::Unsupported(err.to_string()),
            _ => Self::Backend(err.to_string()),
        }
    }
}

/// Explicit object-storage seam implemented via Apache OpenDAL.
#[async_trait]
pub trait RemoteStore: Send + Sync {
    fn profile(&self) -> BackendProfile;
    async fn create_dir(&self, path: &str) -> Result<(), RemoteError>;
    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError>;
    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError>;
    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError>;
    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError>;
    async fn exists(&self, path: &str) -> Result<bool, RemoteError>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError>;
    async fn delete(&self, path: &str) -> Result<(), RemoteError>;
}

/// [`RemoteStore`] implementation backed by an Apache OpenDAL [`Operator`].
#[derive(Clone)]
pub struct OpenDalRemoteStore {
    op: Operator,
    profile: BackendProfile,
}

impl std::fmt::Debug for OpenDalRemoteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenDalRemoteStore")
            .field("scheme", &self.op.info().scheme())
            .field("profile", &self.profile)
            .finish()
    }
}

impl OpenDalRemoteStore {
    /// Construct a `file://` remote rooted at `root` (creating `root` if missing).
    pub fn from_fs(root: &Path) -> Result<Self, RemoteError> {
        std::fs::create_dir_all(root)
            .map_err(|e| RemoteError::Backend(format!("failed to create remote root: {e}")))?;
        let root_str = root
            .to_str()
            .ok_or_else(|| RemoteError::Unsupported("non-UTF-8 local remote path".into()))?;
        let builder = services::Fs::default().root(root_str);
        let op = Operator::new(builder)?;
        let supports_if_not_exists = op.info().capability().write_with_if_not_exists;
        Ok(Self {
            op,
            profile: BackendProfile {
                if_not_exists: supports_if_not_exists,
                ..BackendProfile::LOCAL_OR_MEMORY
            },
        })
    }

    /// Construct an in-memory remote store (useful for fast deterministic tests).
    pub fn in_memory() -> Result<Self, RemoteError> {
        let builder = services::Memory::default();
        let op = Operator::new(builder)?;
        let supports_if_not_exists = op.info().capability().write_with_if_not_exists;
        Ok(Self {
            op,
            profile: BackendProfile {
                if_not_exists: supports_if_not_exists,
                ..BackendProfile::LOCAL_OR_MEMORY
            },
        })
    }

    /// Construct an [`OpenDalRemoteStore`] from a remote URI (`file://...` or `memory://`).
    pub fn from_uri(uri: &str) -> Result<Self, RemoteError> {
        if uri == "memory://" || uri.starts_with("memory://") {
            return Self::in_memory();
        }
        if let Some(path_str) = uri.strip_prefix("file://") {
            if path_str.is_empty() {
                return Err(RemoteError::Unsupported(
                    "file:// URI must specify a directory path".into(),
                ));
            }
            return Self::from_fs(Path::new(path_str));
        }
        Err(RemoteError::Unsupported(format!(
            "unsupported remote URI '{uri}' (expected file:// or memory://)"
        )))
    }
}

#[async_trait]
impl RemoteStore for OpenDalRemoteStore {
    fn profile(&self) -> BackendProfile {
        self.profile
    }

    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        let normalized = if path.ends_with('/') {
            path.to_string()
        } else {
            format!("{path}/")
        };
        self.op.create_dir(&normalized).await?;
        Ok(())
    }

    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
        self.op.write(path, data).await?;
        Ok(())
    }

    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
        if !self.profile.if_not_exists {
            return Err(RemoteError::Unsupported(
                "backend does not support conditional if_not_exists writes".into(),
            ));
        }
        match self.op.write_with(path, data).if_not_exists(true).await {
            Ok(_) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        let buf = self.op.read(path).await?;
        Ok(buf.to_vec())
    }

    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
        let buf = self.op.read_with(path).range(range).await?;
        Ok(buf.to_vec())
    }

    async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
        Ok(self.op.exists(path).await?)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        let entries = self.op.list(prefix).await?;
        Ok(entries
            .into_iter()
            .filter(|e| e.metadata().is_file())
            .map(|e| e.path().to_string())
            .collect())
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.op.delete(path).await?;
        Ok(())
    }
}

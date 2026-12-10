//! `RemoteStore` seam backed by Apache OpenDAL (`fs` and `memory` in this slice).

use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use async_trait::async_trait;
use opendal::{ErrorKind, Operator, services};
use parking_lot::Mutex;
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

    /// Profile for S3-compatible remotes (`pack_target = 16 MiB`).
    pub const S3: Self = Self {
        pack_target_bytes: 16 * 1024 * 1024,
        max_hydrates: 16,
        max_uploads: 4,
        if_not_exists: true,
    };

    /// Profile for Google Drive remotes (`pack_target = 24 MiB`).
    pub const GDRIVE: Self = Self {
        pack_target_bytes: 24 * 1024 * 1024,
        max_hydrates: 4,
        max_uploads: 2,
        if_not_exists: false,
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

/// Optional tamper callback invoked on `get_range` responses in [`FaultInjectingRemoteStore`].
pub type RangeTamperHook = Arc<dyn Fn(&str, Range<u64>, &mut Vec<u8>) + Send + Sync>;

/// Snapshot of operation counts recorded by [`FaultInjectingRemoteStore`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RemoteCallCounts {
    pub create_dir: u64,
    pub put: u64,
    pub put_if_not_exists: u64,
    pub get: u64,
    pub get_range: u64,
    pub exists: u64,
    pub list: u64,
    pub delete: u64,
}

/// Reusable [`RemoteStore`] wrapper that records call counts and PUT payloads and supports
/// programmable fault injection and Range-GET tampering for deterministic tests.
pub struct FaultInjectingRemoteStore {
    inner: Arc<dyn RemoteStore>,
    profile_override: Mutex<Option<BackendProfile>>,
    create_dir_calls: AtomicU64,
    put_calls: AtomicU64,
    put_if_not_exists_calls: AtomicU64,
    get_calls: AtomicU64,
    get_range_calls: AtomicU64,
    exists_calls: AtomicU64,
    list_calls: AtomicU64,
    delete_calls: AtomicU64,
    recorded_puts: Mutex<Vec<(String, Vec<u8>)>>,
    fail_puts_remaining: AtomicUsize,
    fail_after_puts_remaining: AtomicUsize,
    range_tamper: Mutex<Option<RangeTamperHook>>,
}

impl std::fmt::Debug for FaultInjectingRemoteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaultInjectingRemoteStore")
            .field("counts", &self.counts())
            .finish_non_exhaustive()
    }
}

impl FaultInjectingRemoteStore {
    pub fn new(inner: Arc<dyn RemoteStore>) -> Self {
        Self {
            inner,
            profile_override: Mutex::new(None),
            create_dir_calls: AtomicU64::new(0),
            put_calls: AtomicU64::new(0),
            put_if_not_exists_calls: AtomicU64::new(0),
            get_calls: AtomicU64::new(0),
            get_range_calls: AtomicU64::new(0),
            exists_calls: AtomicU64::new(0),
            list_calls: AtomicU64::new(0),
            delete_calls: AtomicU64::new(0),
            recorded_puts: Mutex::new(Vec::new()),
            fail_puts_remaining: AtomicUsize::new(0),
            fail_after_puts_remaining: AtomicUsize::new(0),
            range_tamper: Mutex::new(None),
        }
    }

    pub fn with_profile(self, profile: BackendProfile) -> Self {
        *self.profile_override.lock() = Some(profile);
        self
    }

    pub fn set_profile(&self, profile: Option<BackendProfile>) {
        *self.profile_override.lock() = profile;
    }

    pub fn inner(&self) -> &Arc<dyn RemoteStore> {
        &self.inner
    }

    pub fn counts(&self) -> RemoteCallCounts {
        RemoteCallCounts {
            create_dir: self.create_dir_calls.load(Ordering::SeqCst),
            put: self.put_calls.load(Ordering::SeqCst),
            put_if_not_exists: self.put_if_not_exists_calls.load(Ordering::SeqCst),
            get: self.get_calls.load(Ordering::SeqCst),
            get_range: self.get_range_calls.load(Ordering::SeqCst),
            exists: self.exists_calls.load(Ordering::SeqCst),
            list: self.list_calls.load(Ordering::SeqCst),
            delete: self.delete_calls.load(Ordering::SeqCst),
        }
    }

    /// Return exact `(path, bytes)` payloads of every `put` attempt (including failed attempts).
    pub fn recorded_puts(&self) -> Vec<(String, Vec<u8>)> {
        self.recorded_puts.lock().clone()
    }

    pub fn clear_recorded_puts(&self) {
        self.recorded_puts.lock().clear();
    }

    /// Fail the next `n` `put` calls *before* writing to the inner store.
    pub fn fail_next_puts(&self, n: usize) {
        self.fail_puts_remaining.store(n, Ordering::SeqCst);
    }

    /// Forward the next `n` `put` calls to the inner store (bytes land remotely) and then
    /// return an error to simulate a crash/disconnect after upload before local SQLite commit.
    pub fn fail_after_next_puts(&self, n: usize) {
        self.fail_after_puts_remaining.store(n, Ordering::SeqCst);
    }

    /// Install or clear a tamper hook invoked on every `get_range` response.
    pub fn set_range_get_tamper(&self, hook: Option<RangeTamperHook>) {
        *self.range_tamper.lock() = hook;
    }

    fn take_fault(counter: &AtomicUsize) -> bool {
        let mut current = counter.load(Ordering::SeqCst);
        while current > 0 {
            match counter.compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(next) => current = next,
            }
        }
        false
    }
}

#[async_trait]
impl RemoteStore for FaultInjectingRemoteStore {
    fn profile(&self) -> BackendProfile {
        self.profile_override
            .lock()
            .unwrap_or_else(|| self.inner.profile())
    }

    async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
        self.create_dir_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.create_dir(path).await
    }

    async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.recorded_puts
            .lock()
            .push((path.to_string(), data.clone()));

        if Self::take_fault(&self.fail_puts_remaining) {
            return Err(RemoteError::Backend(format!(
                "injected pre-put failure for {path}"
            )));
        }

        self.inner.put(path, data).await?;

        if Self::take_fault(&self.fail_after_puts_remaining) {
            return Err(RemoteError::Backend(format!(
                "injected post-put crash failure for {path}"
            )));
        }
        Ok(())
    }

    async fn put_if_not_exists(&self, path: &str, data: Vec<u8>) -> Result<bool, RemoteError> {
        self.put_if_not_exists_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_if_not_exists(path, data).await
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get(path).await
    }

    async fn get_range(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>, RemoteError> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        let mut bytes = self.inner.get_range(path, range.clone()).await?;
        let hook = self.range_tamper.lock().clone();
        if let Some(tamper) = hook {
            tamper(path, range, &mut bytes);
        }
        Ok(bytes)
    }

    async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
        self.exists_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.exists(path).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list(prefix).await
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(path).await
    }
}

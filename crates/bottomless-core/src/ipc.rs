//! Short Unix stream socket NDJSON IPC control plane (DESIGN.md §10).
//!
//! Security & hygiene:
//! - Parent directory validated (real directory, non-symlink, owned by effective UID) and set to
//!   mode `0700`.
//! - Socket created via `AF_UNIX`/`SOCK_STREAM`, `bind()`, `chmod 0600` strictly BEFORE `listen()`,
//!   rejecting symlinks/non-sockets at `socket_path` and cleaning up stale `ECONNREFUSED` sockets.
//! - Every accepted connection (and every client connection) verifies peer UID == effective UID
//!   via `UnixStream::peer_cred()` (`getpeereid` on macOS, `SO_PEERCRED` on Linux).
//! - NDJSON protocol: client sends 1 JSON [`IpcRequest`] line; server streams 0+
//!   [`IpcMessage::Progress`] lines followed by terminal [`IpcMessage::Ok`] or [`IpcMessage::Err`].
//! - Client full-close/disconnect mid-operation immediately triggers [`CancellationToken`], while
//!   client half-close (`SHUT_WR`, e.g. `echo '...' | nc -U ...`) completes normally.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::circuit_breaker::BreakerState;
use crate::config::{RedirectConfig, is_redirect_active, join_volume_subdir};
use crate::gc::{GcError, PackGc};
use crate::lease::{LeaseError, LeaseManager};
use crate::local_vfs::LocalVfs;
use crate::metrics::VolumeMetricsSnapshot;
use crate::packer::{Packer, PackerError};
use crate::pin::PinPropagator;
use crate::remote::RemoteError;
use crate::replicator::{Replicator, ReplicatorError};
use crate::vfs::{InodeId, VfsError};

/// Maximum `sun_path` length accepted by [`IpcServer::bind`] (`< 104 B` macOS limit).
const MAX_UNIX_SUN_PATH_BYTES: usize = 103;

/// Maximum size of a single incoming NDJSON request line (`64 KiB`).
const MAX_REQUEST_LINE_BYTES: usize = 64 * 1024;

/// Maximum size of a single incoming NDJSON response line (`1 MiB`).
const MAX_RESPONSE_LINE_BYTES: usize = 1024 * 1024;

/// Number of chunks evicted per `spawn_blocking` batch during path-scoped `Evict`.
const EVICT_PATH_BLOCKING_BATCH: usize = 32;

/// Unmount request channel carrying a completion `oneshot` so `bottomless unmount <vol>` waits
/// for unmount + flush and surfaces `EBUSY` errors cleanly.
pub type UnmountRequestSender = mpsc::UnboundedSender<oneshot::Sender<Result<(), String>>>;
pub type UnmountRequestReceiver = mpsc::UnboundedReceiver<oneshot::Sender<Result<(), String>>>;

/// Errors returned by [`IpcServer`] and [`IpcClient`].
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC socket path exceeds Unix sun_path limit ({0} bytes >= 104)")]
    PathTooLong(usize),
    #[error("another Bottomless daemon is already listening on {}", .0.display())]
    AlreadyListening(PathBuf),
    #[error("unsafe IPC path {}: {reason}", path.display())]
    UnsafePath { path: PathBuf, reason: String },
    #[error("IPC peer UID mismatch (expected {expected}, got {actual})")]
    PeerUidMismatch { expected: u32, actual: u32 },
    #[error("IPC i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("daemon returned error [{code}]: {message}")]
    Remote { code: String, message: String },
    #[error("IPC response line exceeds 1 MiB limit")]
    ResponseTooLarge,
    #[error("IPC connection closed before terminal response")]
    ConnectionClosed,
    #[error("operation cancelled by client disconnect")]
    Cancelled,
}

/// NDJSON request sent by a CLI/management client over the Volume's Unix stream socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Pin {
        path: String,
    },
    Unpin {
        path: String,
    },
    Hydrate {
        path: String,
    },
    Evict {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_bytes: Option<u64>,
    },
    Flush,
    Gc {
        #[serde(default)]
        sweep_orphans: bool,
    },
    FsMonitor {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    Unmount,
}

/// Progress update payload streamed in [`IpcMessage::Progress`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressInfo {
    pub stage: String,
    pub done: u64,
    pub total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// NDJSON response frame streamed by [`IpcServer`] to [`IpcClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    Progress {
        stage: String,
        done: u64,
        total: u64,
        bytes_done: u64,
        bytes_total: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Ok {
        data: serde_json::Value,
    },
    Err {
        code: String,
        message: String,
    },
}

/// Structured cache metrics reported by `bottomless status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStatus {
    pub clean_unpinned_bytes: u64,
    pub clean_pinned_bytes: u64,
    pub dirty_bytes: u64,
    pub total_cache_bytes: u64,
    pub cache_max_bytes: u64,
    pub host_free_bytes: u64,
    pub host_free_floor_bytes: u64,
}

/// Structured circuit breaker state reported by `bottomless status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerStatus {
    pub state: String,
    pub consecutive_transport_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_probe_at_ns: Option<i64>,
}

/// Structured `Lease` state reported by `bottomless status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseStatus {
    pub epoch: u64,
    pub holder_id: String,
    pub verified_at_ns: i64,
    pub fenced: bool,
}

/// Structured `Pin` subsystem state reported by `bottomless status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinStatus {
    pub direct_pins: u64,
    pub pending_propagations: u64,
    pub pin_sync_gen: u64,
}

/// Active hydration tuning settings reported by `bottomless status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationStatus {
    pub adaptive_read_around: bool,
    pub sibling_prefetch: bool,
    pub read_around_max_span_bytes: u64,
}

impl Default for HydrationStatus {
    fn default() -> Self {
        let s = crate::hydrate::HydrateSettings::default();
        Self {
            adaptive_read_around: s.adaptive_read_around,
            sibling_prefetch: s.sibling_prefetch,
            read_around_max_span_bytes: s.read_around_max_span_bytes,
        }
    }
}

/// Configured host-local build redirection reported by `bottomless status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectStatus {
    pub subdir: String,
    pub source: String,
    pub target: PathBuf,
    pub active: bool,
}

/// Full structured report returned by `IpcRequest::Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub volume_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<String>,
    pub read_only: bool,
    pub cache: CacheStatus,
    pub circuit_breaker: BreakerStatus,
    pub lease: LeaseStatus,
    pub pins: PinStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<VolumeMetricsSnapshot>,
    #[serde(default)]
    pub hydration: HydrationStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<RedirectStatus>,
}

/// Structured report returned by `IpcRequest::Pin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinReport {
    pub path: String,
    pub inode: u64,
    pub already_pinned: bool,
    pub propagated_inline: bool,
    pub pending_propagation: bool,
    pub chunks_newly_pinned: usize,
    pub chunks_queued_hydrate: usize,
}

/// Structured report returned by `IpcRequest::Unpin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpinReport {
    pub path: String,
    pub inode: u64,
    pub was_pinned: bool,
    pub propagated_inline: bool,
    pub pending_propagation: bool,
    pub chunks_unpinned: usize,
}

/// Structured report returned by `IpcRequest::Hydrate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrateReport {
    pub path: String,
    pub inode: u64,
    pub files_scanned: usize,
    pub chunks_hydrated: usize,
    pub chunks_already_cached: usize,
    pub bytes_hydrated: u64,
}

/// Structured report returned by `IpcRequest::Evict`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_bytes: Option<u64>,
    pub chunks_evicted: usize,
    pub bytes_freed: u64,
    pub chunks_skipped: usize,
}

/// Structured report returned by `IpcRequest::Flush`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushReport {
    pub sealed_inodes: usize,
    pub packs_uploaded: usize,
    pub chunks_packed: usize,
    pub bytes_uploaded: u64,
    pub promoted_inodes: usize,
}

/// Structured report returned by `IpcRequest::FsMonitor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsMonitorReport {
    pub token: String,
    pub trivial_rescan: bool,
    pub paths: Vec<String>,
}

/// Structured report returned by `IpcRequest::Unmount`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmountReport {
    pub initiated: bool,
}

/// Error returned by an [`IpcHandler`] and serialized into [`IpcMessage::Err`].
#[derive(Debug, Clone)]
pub struct IpcHandlerError {
    pub code: String,
    pub message: String,
}

impl IpcHandlerError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn from_vfs(err: VfsError) -> Self {
        let code = match &err {
            VfsError::NotFound => "ENOENT",
            VfsError::AlreadyExists => "EEXIST",
            VfsError::NotDirectory => "ENOTDIR",
            VfsError::IsDirectory => "EISDIR",
            VfsError::NotEmpty => "ENOTEMPTY",
            VfsError::InvalidUtf8 => "EILSEQ",
            VfsError::InvalidName(_) | VfsError::InvalidArgument(_) => "EINVAL",
            VfsError::PermissionDenied => "EACCES",
            VfsError::ReadOnly => "EROFS",
            VfsError::NoSpace => "ENOSPC",
            VfsError::FileTooLarge => "EFBIG",
            VfsError::NoData => "ENODATA",
            VfsError::WouldBlock => "EAGAIN",
            VfsError::Deadlock => "EDEADLK",
            VfsError::BadFileHandle => "EBADF",
            VfsError::NameTooLong => "ENAMETOOLONG",
            VfsError::Io(_) => "EIO",
        };
        Self::new(code, err.to_string())
    }
}

/// Cooperative cancellation signal tripped immediately when an IPC client disconnects.
#[derive(Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl std::fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn flag(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

/// Sender for streaming [`IpcMessage::Progress`] frames to the connected IPC client.
#[derive(Clone)]
pub struct ProgressSender {
    tx: mpsc::UnboundedSender<IpcMessage>,
}

impl ProgressSender {
    pub fn new(tx: mpsc::UnboundedSender<IpcMessage>) -> Self {
        Self { tx }
    }

    pub fn send(
        &self,
        stage: impl Into<String>,
        done: u64,
        total: u64,
        bytes_done: u64,
        bytes_total: u64,
        message: Option<String>,
    ) {
        let _ = self.tx.send(IpcMessage::Progress {
            stage: stage.into(),
            done,
            total,
            bytes_done,
            bytes_total,
            message,
        });
    }
}

/// Trait implemented by live daemon handlers serving [`IpcRequest`]s.
#[async_trait]
pub trait IpcHandler: Send + Sync + 'static {
    async fn handle(
        &self,
        req: IpcRequest,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError>;
}

/// Platform-neutral kernel page-cache coherency callbacks used by mount adapters with
/// kernel writeback caching (e.g., native macOS FSKit `FSVolumeDataCacheHandler`).
#[async_trait]
pub trait KernelCacheCallbacks: Send + Sync + 'static {
    /// Push dirty kernel writeback pages into `LocalVfs` before sealing/flushing.
    async fn push_all_dirty(&self, cancel: CancellationToken) -> Result<(), String>;
    /// Push and invalidate kernel page caches for explicitly evicted inodes.
    async fn invalidate_inodes(&self, inodes: Vec<InodeId>) -> Result<(), String>;
}

/// Live Volume IPC handler wired to [`LocalVfs`], [`PinPropagator`], [`Packer`], [`Replicator`],
/// and [`LeaseManager`].
pub struct VolumeIpcHandler {
    volume_name: String,
    mountpoint: Option<PathBuf>,
    read_only: bool,
    vfs: Arc<LocalVfs>,
    pin_propagator: Arc<PinPropagator>,
    packer: Option<Arc<Packer>>,
    replicator: Option<Arc<Replicator>>,
    pack_gc: Option<Arc<PackGc>>,
    lease_manager: Option<Arc<LeaseManager>>,
    unmount_tx: Option<UnmountRequestSender>,
    kernel_cache: Option<Arc<dyn KernelCacheCallbacks>>,
    auth_error: Arc<RwLock<Option<String>>>,
    redirects: Vec<RedirectConfig>,
}

impl VolumeIpcHandler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        volume_name: impl Into<String>,
        mountpoint: Option<PathBuf>,
        read_only: bool,
        vfs: Arc<LocalVfs>,
        pin_propagator: Arc<PinPropagator>,
        packer: Option<Arc<Packer>>,
        lease_manager: Option<Arc<LeaseManager>>,
        unmount_tx: Option<UnmountRequestSender>,
    ) -> Self {
        let auth_error = vfs
            .hydrator()
            .map(|h| h.auth_error_slot())
            .unwrap_or_else(|| Arc::new(RwLock::new(None)));
        Self {
            volume_name: volume_name.into(),
            mountpoint,
            read_only,
            vfs,
            pin_propagator,
            packer,
            replicator: None,
            pack_gc: None,
            lease_manager,
            unmount_tx,
            kernel_cache: None,
            auth_error,
            redirects: Vec::new(),
        }
    }

    /// Attach configured host-local build redirections so `status` reports them.
    pub fn with_redirects(mut self, redirects: Vec<RedirectConfig>) -> Self {
        self.redirects = redirects;
        self
    }

    /// Attach kernel page-cache coherency callbacks so `flush` pushes dirty writeback pages
    /// before packing and path-scoped `evict` invalidates kernel page caches for evicted inodes.
    pub fn with_kernel_cache(mut self, cb: Arc<dyn KernelCacheCallbacks>) -> Self {
        self.kernel_cache = Some(cb);
        self
    }

    /// Attach a [`Replicator`] so live IPC `flush` also ships metadata `.bwal`/snapshots after
    /// `Packer::flush_cancellable_with_lease_token` completes.
    pub fn with_replicator(mut self, replicator: Arc<Replicator>) -> Self {
        self.replicator = Some(replicator);
        self
    }

    /// Attach a [`PackGc`] coordinator so live IPC `gc` runs 6-step `Pack` GC and optional
    /// epoch-safe orphan sweep directly against the mounted daemon.
    pub fn with_pack_gc(mut self, pack_gc: Arc<PackGc>) -> Self {
        self.pack_gc = Some(pack_gc);
        self
    }

    fn is_read_only(&self) -> bool {
        self.read_only || self.lease_manager.as_ref().is_some_and(|lm| lm.is_fenced())
    }

    /// Share the surfaced auth-error slot across `Hydrator`, `Packer`, and `VolumeIpcHandler`.
    pub fn auth_error_slot(&self) -> Arc<RwLock<Option<String>>> {
        self.auth_error.clone()
    }

    /// Record or clear a surfaced authentication error (such as Google Drive `invalid_grant`).
    pub fn set_auth_error(&self, err: Option<String>) {
        *self.auth_error.write() = err;
    }

    pub fn auth_error(&self) -> Option<String> {
        self.auth_error.read().clone()
    }
}

#[async_trait]
impl IpcHandler for VolumeIpcHandler {
    async fn handle(
        &self,
        req: IpcRequest,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        match req {
            IpcRequest::Status => self.handle_status().await,
            IpcRequest::Pin { path } => self.handle_pin(path, progress, cancel).await,
            IpcRequest::Unpin { path } => self.handle_unpin(path, progress, cancel).await,
            IpcRequest::Hydrate { path } => self.handle_hydrate(path, progress, cancel).await,
            IpcRequest::Evict { path, target_bytes } => {
                self.handle_evict(path, target_bytes, progress, cancel)
                    .await
            }
            IpcRequest::Flush => self.handle_flush(progress, cancel).await,
            IpcRequest::Gc { sweep_orphans } => {
                self.handle_gc(sweep_orphans, progress, cancel).await
            }
            IpcRequest::FsMonitor {
                since_token,
                prefix,
            } => self.handle_fsmonitor(since_token, prefix).await,
            IpcRequest::Unmount => self.handle_unmount(progress).await,
        }
    }
}

impl VolumeIpcHandler {
    async fn handle_status(&self) -> Result<serde_json::Value, IpcHandlerError> {
        let span = tracing::debug_span!("ipc.status", volume = %self.volume_name);
        let vfs = self.vfs.clone();
        let lease_manager = self.lease_manager.clone();
        let volume_name = self.volume_name.clone();
        let mountpoint = self.mountpoint.as_ref().map(|p| p.display().to_string());
        let mountpoint_for_redirects = self.mountpoint.clone();
        let redirects_cfg = self.redirects.clone();
        let read_only = self.is_read_only();
        let auth_error = self.auth_error();
        let hydration_settings = vfs.hydrator().map(|h| h.settings()).unwrap_or_default();

        let report =
            tokio::task::spawn_blocking(move || -> Result<StatusReport, IpcHandlerError> {
                span.in_scope(|| -> Result<StatusReport, IpcHandlerError> {
                    let cache = if let Some(sm) = vfs.space_manager() {
                        sm.refresh_host_free_if_due(0);
                        let snap = sm.snapshot();
                        let cfg = sm.config();
                        CacheStatus {
                            clean_unpinned_bytes: snap.clean_unpinned_bytes,
                            clean_pinned_bytes: snap.clean_pinned_bytes,
                            dirty_bytes: snap.dirty_bytes,
                            total_cache_bytes: snap.total_cache_bytes,
                            cache_max_bytes: cfg.cache_max_bytes,
                            host_free_bytes: snap.host_free_bytes,
                            host_free_floor_bytes: cfg.host_free_floor_bytes,
                        }
                    } else {
                        let (cu, cp, d) = vfs
                            .local_cache()
                            .local_chunk_byte_totals()
                            .map_err(IpcHandlerError::from_vfs)?;
                        CacheStatus {
                            clean_unpinned_bytes: cu,
                            clean_pinned_bytes: cp,
                            dirty_bytes: d,
                            total_cache_bytes: cu.saturating_add(cp).saturating_add(d),
                            cache_max_bytes: 0,
                            host_free_bytes: 0,
                            host_free_floor_bytes: 0,
                        }
                    };

                    let circuit_breaker = if let Some(hyd) = vfs.hydrator() {
                        let cb = hyd.circuit_breaker();
                        let (state_str, next_probe_at_ns) = match cb.state() {
                            BreakerState::Closed => ("closed".to_owned(), None),
                            BreakerState::Open {
                                next_probe_at_ns, ..
                            } => ("open".to_owned(), Some(next_probe_at_ns)),
                            BreakerState::HalfOpen => ("half_open".to_owned(), None),
                        };
                        BreakerStatus {
                            state: state_str,
                            consecutive_transport_failures: cb.consecutive_transport_failures(),
                            next_probe_at_ns,
                        }
                    } else {
                        BreakerStatus {
                            state: "closed".to_owned(),
                            consecutive_transport_failures: 0,
                            next_probe_at_ns: None,
                        }
                    };

                    let lease = match vfs.local_cache().read_local_lease_state() {
                        Ok(st) => LeaseStatus {
                            epoch: lease_manager
                                .as_ref()
                                .map_or(st.lease_epoch, |lm| lm.local_epoch()),
                            holder_id: lease_manager
                                .as_ref()
                                .map_or(st.lease_holder_id, |lm| lm.local_holder_id())
                                .to_string(),
                            verified_at_ns: st.lease_verified_at_ns,
                            fenced: lease_manager
                                .as_ref()
                                .map_or(st.lease_fenced, |lm| lm.is_fenced() || st.lease_fenced),
                        },
                        Err(_) => LeaseStatus {
                            epoch: lease_manager.as_ref().map_or(1, |lm| lm.local_epoch()),
                            holder_id: lease_manager.as_ref().map_or_else(
                                || "unknown".to_owned(),
                                |lm| lm.local_holder_id().to_string(),
                            ),
                            verified_at_ns: 0,
                            fenced: lease_manager.as_ref().is_some_and(|lm| lm.is_fenced()),
                        },
                    };

                    let direct_pins = vfs
                        .meta_store()
                        .count_direct_pins()
                        .map_err(IpcHandlerError::from_vfs)?;
                    let pending_propagations = vfs
                        .meta_store()
                        .count_pending_pin_propagations()
                        .map_err(IpcHandlerError::from_vfs)?;
                    let pin_sync_gen = vfs
                        .local_cache()
                        .pin_sync_gen()
                        .map_err(IpcHandlerError::from_vfs)?;

                    let metrics = Some(vfs.metrics().snapshot());

                    let hydration = HydrationStatus {
                        adaptive_read_around: hydration_settings.adaptive_read_around,
                        sibling_prefetch: hydration_settings.sibling_prefetch,
                        read_around_max_span_bytes: hydration_settings.read_around_max_span_bytes,
                    };
                    let redirects = redirects_cfg
                        .into_iter()
                        .map(|r| {
                            let (source, active) = match &mountpoint_for_redirects {
                                Some(mp) => (
                                    join_volume_subdir(mp, &r.subdir).display().to_string(),
                                    is_redirect_active(mp, &r.subdir, &r.target),
                                ),
                                None => (r.subdir.clone(), false),
                            };
                            RedirectStatus {
                                subdir: r.subdir,
                                source,
                                target: r.target,
                                active,
                            }
                        })
                        .collect();

                    Ok(StatusReport {
                        volume_name,
                        mountpoint,
                        read_only,
                        cache,
                        circuit_breaker,
                        lease,
                        pins: PinStatus {
                            direct_pins,
                            pending_propagations,
                            pin_sync_gen,
                        },
                        auth_error,
                        metrics,
                        hydration,
                        redirects,
                    })
                })
            })
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("status task failed: {e}")))??;

        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize status failed: {e}")))
    }

    async fn handle_fsmonitor(
        &self,
        since_token: Option<String>,
        prefix: Option<String>,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        let snap = self
            .vfs
            .meta_store()
            .fsmonitor_since(since_token.as_deref(), prefix.as_deref());
        let report = FsMonitorReport {
            token: snap.token,
            trivial_rescan: snap.trivial_rescan,
            paths: snap.paths,
        };
        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize fsmonitor failed: {e}")))
    }

    async fn handle_pin(
        &self,
        path: String,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        if self.is_read_only() {
            return Err(IpcHandlerError::new(
                "EROFS",
                "Volume is read-only or Lease-fenced; pin unavailable",
            ));
        }
        if cancel.is_cancelled() {
            return Err(IpcHandlerError::new("ECANCELED", "pin cancelled"));
        }
        progress.send(
            "pin",
            0,
            1,
            0,
            0,
            Some(format!("evaluating pin budget for {path}")),
        );
        let propagator = self.pin_propagator.clone();
        let path_clone = path.clone();
        let res = tokio::task::spawn_blocking(move || propagator.pin_path(&path_clone))
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("pin task failed: {e}")))?
            .map_err(IpcHandlerError::from_vfs)?;

        progress.send(
            "pin",
            1,
            1,
            0,
            0,
            Some(if res.pending_propagation {
                format!("pinned {path} (background subtree propagation queued)")
            } else {
                format!("pinned {path}")
            }),
        );

        let report = PinReport {
            path,
            inode: res.inode.0,
            already_pinned: res.already_pinned,
            propagated_inline: res.propagated_inline,
            pending_propagation: res.pending_propagation,
            chunks_newly_pinned: res.chunks_newly_pinned,
            chunks_queued_hydrate: res.chunks_queued_hydrate,
        };
        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize pin failed: {e}")))
    }

    async fn handle_unpin(
        &self,
        path: String,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        if self.is_read_only() {
            return Err(IpcHandlerError::new(
                "EROFS",
                "Volume is read-only or Lease-fenced; unpin unavailable",
            ));
        }
        if cancel.is_cancelled() {
            return Err(IpcHandlerError::new("ECANCELED", "unpin cancelled"));
        }
        progress.send("unpin", 0, 1, 0, 0, Some(format!("unpinning {path}")));
        let propagator = self.pin_propagator.clone();
        let path_clone = path.clone();
        let res = tokio::task::spawn_blocking(move || propagator.unpin_path(&path_clone))
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("unpin task failed: {e}")))?
            .map_err(IpcHandlerError::from_vfs)?;

        progress.send("unpin", 1, 1, 0, 0, Some(format!("unpinned {path}")));
        let report = UnpinReport {
            path,
            inode: res.inode.0,
            was_pinned: res.was_pinned,
            propagated_inline: res.propagated_inline,
            pending_propagation: res.pending_propagation,
            chunks_unpinned: res.chunks_unpinned,
        };
        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize unpin failed: {e}")))
    }

    async fn handle_hydrate(
        &self,
        path: String,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        let hydrator = self.vfs.hydrator().ok_or_else(|| {
            IpcHandlerError::new("ENOSYS", "no remote Hydrator attached to this Volume")
        })?;

        let meta = self.vfs.meta_store().clone();
        let local_cache = self.vfs.local_cache().clone();
        let path_for_scan = path.clone();
        let cancel_flag = cancel.flag();
        let (target_inode, files_scanned, to_hydrate, chunks_already_cached, bytes_total) =
            tokio::task::spawn_blocking(move || {
                let (inode, _) = meta.resolve_path(&path_for_scan)?;
                let (files, chunks) =
                    meta.list_subtree_inodes_and_chunks_cancellable(inode, &cancel_flag)?;
                let mut missing = Vec::new();
                let mut cached = 0usize;
                let mut bytes_total = 0u64;
                for c in chunks {
                    if !c.is_packed {
                        continue;
                    }
                    if local_cache.is_chunk_cached(&c.chunk_id) {
                        cached += 1;
                    } else {
                        bytes_total = bytes_total.saturating_add(c.raw_len);
                        missing.push((c.chunk_id, c.raw_len));
                    }
                }
                Ok::<_, VfsError>((inode, files.len(), missing, cached, bytes_total))
            })
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("hydrate scan failed: {e}")))?
            .map_err(|err| {
                if cancel.is_cancelled() && matches!(err, VfsError::WouldBlock) {
                    IpcHandlerError::new("ECANCELED", "hydrate cancelled")
                } else {
                    IpcHandlerError::from_vfs(err)
                }
            })?;

        let total_chunks = to_hydrate.len() as u64;
        let mut chunks_hydrated = 0usize;
        let mut bytes_hydrated = 0u64;

        progress.send(
            "hydrate",
            0,
            total_chunks,
            0,
            bytes_total,
            Some(format!("hydrating {total_chunks} chunks for {path}")),
        );

        // Process missing Chunks in coalesced batches (~16 MiB or 128 chunks per batch) so
        // `Hydrator::hydrate_chunks` collapses same-Pack Chunks into minimal Range-GETs while
        // still streaming progress and honoring cancellation promptly.
        const HYDRATE_IPC_BATCH_MAX_CHUNKS: usize = 128;
        const HYDRATE_IPC_BATCH_MAX_BYTES: u64 = 16 * 1024 * 1024;
        let mut cursor = 0usize;
        while cursor < to_hydrate.len() {
            if cancel.is_cancelled() {
                return Err(IpcHandlerError::new("ECANCELED", "hydrate cancelled"));
            }
            let mut batch_cids = Vec::with_capacity(HYDRATE_IPC_BATCH_MAX_CHUNKS);
            let mut batch_bytes = 0u64;
            while cursor < to_hydrate.len() && batch_cids.len() < HYDRATE_IPC_BATCH_MAX_CHUNKS {
                let (cid, raw_len) = to_hydrate[cursor];
                if !batch_cids.is_empty()
                    && batch_bytes.saturating_add(raw_len) > HYDRATE_IPC_BATCH_MAX_BYTES
                {
                    break;
                }
                batch_cids.push(cid);
                batch_bytes = batch_bytes.saturating_add(raw_len);
                cursor += 1;
            }
            let res = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(IpcHandlerError::new("ECANCELED", "hydrate cancelled"));
                }
                r = hydrator.hydrate_chunks(&batch_cids) => r,
            };
            if let Err(err) = res {
                return Err(IpcHandlerError::from_vfs(err.into_vfs_error()));
            }
            chunks_hydrated += batch_cids.len();
            bytes_hydrated = bytes_hydrated.saturating_add(batch_bytes);
            progress.send(
                "hydrate",
                chunks_hydrated as u64,
                total_chunks,
                bytes_hydrated,
                bytes_total,
                None,
            );
        }

        let report = HydrateReport {
            path,
            inode: target_inode.0,
            files_scanned,
            chunks_hydrated,
            chunks_already_cached,
            bytes_hydrated,
        };
        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize hydrate failed: {e}")))
    }

    async fn handle_evict(
        &self,
        path: Option<String>,
        target_bytes: Option<u64>,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        match (&path, target_bytes) {
            (Some(_), Some(_)) => {
                return Err(IpcHandlerError::new(
                    "EINVAL",
                    "specify either path or target_bytes, not both",
                ));
            }
            (None, None) => {
                return Err(IpcHandlerError::new(
                    "EINVAL",
                    "specify either a path or --target-bytes",
                ));
            }
            _ => {}
        }

        let evictor = self
            .vfs
            .evictor()
            .ok_or_else(|| IpcHandlerError::new("ENOSYS", "no Evictor attached to this Volume"))?;

        if evictor.is_paused_for_pin_propagation() {
            return Err(IpcHandlerError::new(
                "EBUSY",
                "eviction is paused while positive pin propagation drains",
            ));
        }

        if let Some(ref p) = path {
            let meta = self.vfs.meta_store().clone();
            let p_clone = p.clone();
            let cancel_flag = cancel.flag();
            let (evicted_inodes, chunks) = tokio::task::spawn_blocking(move || {
                let (inode, _) = meta.resolve_path(&p_clone)?;
                meta.list_subtree_inodes_and_chunks_cancellable(inode, &cancel_flag)
            })
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("evict scan failed: {e}")))?
            .map_err(|err| {
                if cancel.is_cancelled() && matches!(err, VfsError::WouldBlock) {
                    IpcHandlerError::new("ECANCELED", "evict cancelled")
                } else {
                    IpcHandlerError::from_vfs(err)
                }
            })?;

            let total = chunks.len() as u64;
            let mut chunks_evicted = 0usize;
            let mut bytes_freed = 0u64;
            let mut chunks_skipped = 0usize;
            let mut processed = 0usize;

            progress.send(
                "evict",
                0,
                total,
                0,
                0,
                Some(format!("evicting clean unpinned chunks under {p}")),
            );

            for batch in chunks.chunks(EVICT_PATH_BLOCKING_BATCH) {
                if cancel.is_cancelled() {
                    return Err(IpcHandlerError::new("ECANCELED", "evict cancelled"));
                }
                if evictor.is_paused_for_pin_propagation() {
                    return Err(IpcHandlerError::new(
                        "EBUSY",
                        "eviction paused for positive pin propagation",
                    ));
                }
                let ev = evictor.clone();
                let batch_ids: Vec<_> = batch.iter().map(|c| c.chunk_id).collect();
                let batch_cancel = cancel.flag();
                let (b_evicted, b_freed, b_skipped) = tokio::task::spawn_blocking(
                    move || -> Result<(usize, u64, usize), VfsError> {
                        let mut ev_cnt = 0usize;
                        let mut freed = 0u64;
                        let mut skipped = 0usize;
                        for cid in batch_ids {
                            if batch_cancel.load(Ordering::Acquire) {
                                return Err(VfsError::WouldBlock);
                            }
                            match ev.evict_chunk(cid)? {
                                Some(b) => {
                                    ev_cnt += 1;
                                    freed = freed.saturating_add(b);
                                }
                                None => {
                                    skipped += 1;
                                }
                            }
                        }
                        Ok((ev_cnt, freed, skipped))
                    },
                )
                .await
                .map_err(|e| IpcHandlerError::new("EIO", format!("evict task failed: {e}")))?
                .map_err(|err| {
                    if cancel.is_cancelled() && matches!(err, VfsError::WouldBlock) {
                        IpcHandlerError::new("ECANCELED", "evict cancelled")
                    } else {
                        IpcHandlerError::from_vfs(err)
                    }
                })?;

                chunks_evicted += b_evicted;
                bytes_freed = bytes_freed.saturating_add(b_freed);
                chunks_skipped += b_skipped;
                processed += batch.len();
                progress.send("evict", processed as u64, total, bytes_freed, 0, None);
            }

            if chunks_evicted > 0
                && !evicted_inodes.is_empty()
                && let Some(ref cb) = self.kernel_cache
            {
                // Best-effort kernel page-cache invalidation; ignore benign stale-inode misses
                // after the Local Cache eviction has already completed.
                let _ = cb.invalidate_inodes(evicted_inodes).await;
            }

            let report = EvictReport {
                path,
                target_bytes: None,
                chunks_evicted,
                bytes_freed,
                chunks_skipped,
            };
            return serde_json::to_value(report)
                .map_err(|e| IpcHandlerError::new("EIO", format!("serialize evict failed: {e}")));
        }

        let target = target_bytes.expect("validated above");
        if cancel.is_cancelled() {
            return Err(IpcHandlerError::new("ECANCELED", "evict cancelled"));
        }
        progress.send(
            "evict",
            0,
            1,
            0,
            target,
            Some(format!("evicting cache down to {target} bytes")),
        );
        let cancel_flag = cancel.flag();
        let prog_clone = progress.clone();
        let summary = tokio::task::spawn_blocking(move || {
            evictor.evict_to_target_cancellable(target, &cancel_flag, |chunks, bytes| {
                prog_clone.send("evict", chunks, chunks, bytes, target, None);
            })
        })
        .await
        .map_err(|e| IpcHandlerError::new("EIO", format!("evict task failed: {e}")))?
        .map_err(|err| {
            if cancel.is_cancelled() && matches!(err, VfsError::WouldBlock) {
                IpcHandlerError::new("ECANCELED", "evict cancelled")
            } else {
                IpcHandlerError::from_vfs(err)
            }
        })?;
        progress.send(
            "evict",
            1,
            1,
            summary.bytes_freed,
            target,
            Some(format!("freed {} bytes", summary.bytes_freed)),
        );

        let report = EvictReport {
            path: None,
            target_bytes: Some(target),
            chunks_evicted: summary.chunks_evicted,
            bytes_freed: summary.bytes_freed,
            chunks_skipped: summary.chunks_skipped,
        };
        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize evict failed: {e}")))
    }

    async fn handle_flush(
        &self,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        if self.is_read_only() {
            return Err(IpcHandlerError::new(
                "EROFS",
                "Volume is read-only or Lease-fenced; flush unavailable",
            ));
        }
        let Some(ref packer) = self.packer else {
            return Err(IpcHandlerError::new(
                "EROFS",
                "Volume is mounted read-only; flush unavailable",
            ));
        };
        if cancel.is_cancelled() {
            return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
        }
        if let Some(ref cb) = self.kernel_cache {
            progress.send(
                "flush",
                0,
                1,
                0,
                0,
                Some("pushing dirty kernel writeback pages".into()),
            );
            let push_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
                }
                r = cb.push_all_dirty(cancel.clone()) => r,
            };
            if let Err(err) = push_res {
                if cancel.is_cancelled() {
                    return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
                }
                return Err(IpcHandlerError::new("EIO", err));
            }
        }
        progress.send(
            "flush",
            0,
            1,
            0,
            0,
            Some("sealing staged writes and uploading Dirty Chunks".into()),
        );
        let cancel_flag = cancel.flag();
        let prog_clone = progress.clone();
        let res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
            }
            r = packer.flush_cancellable_with_lease_token(&cancel_flag, move |packs, bytes| {
                prog_clone.send("flush", packs, packs, bytes, bytes, None);
            }) => r,
        };
        let (summary, lease_token) = match res {
            Ok(pair) => pair,
            Err(PackerError::Cancelled) => {
                return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
            }
            Err(PackerError::LeaseFenced) => {
                return Err(IpcHandlerError::new(
                    "EROFS",
                    "volume lease is fenced; remote uploads are halted",
                ));
            }
            Err(err) => {
                return Err(IpcHandlerError::new("EIO", err.to_string()));
            }
        };
        if let Some(ref replicator) = self.replicator {
            if cancel.is_cancelled() {
                return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
            }
            progress.send(
                "flush",
                1,
                2,
                summary.bytes_uploaded,
                summary.bytes_uploaded,
                Some("flushing metadata WAL/snapshot to remote storage".into()),
            );
            let rep_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
                }
                r = replicator.flush_with_lease_token(lease_token) => r,
            };
            match rep_res {
                Ok(_) => {
                    self.set_auth_error(None);
                }
                Err(ReplicatorError::LeaseFenced)
                | Err(ReplicatorError::Lease(LeaseError::Fenced { .. })) => {
                    return Err(IpcHandlerError::new(
                        "EROFS",
                        "volume lease is fenced; metadata replication halted",
                    ));
                }
                Err(ReplicatorError::Remote(RemoteError::InvalidGrant(msg)))
                | Err(ReplicatorError::Lease(LeaseError::Remote(RemoteError::InvalidGrant(msg)))) =>
                {
                    self.set_auth_error(Some(msg.clone()));
                    return Err(IpcHandlerError::new(
                        "EIO",
                        format!("remote authentication failed: {msg}"),
                    ));
                }
                Err(err) => {
                    return Err(IpcHandlerError::new("EIO", err.to_string()));
                }
            }
        }
        progress.send(
            "flush",
            1,
            1,
            summary.bytes_uploaded,
            summary.bytes_uploaded,
            Some(format!(
                "uploaded {} pack(s), {} chunk(s)",
                summary.packs_uploaded, summary.chunks_packed
            )),
        );
        let report = FlushReport {
            sealed_inodes: summary.sealed_inodes,
            packs_uploaded: summary.packs_uploaded,
            chunks_packed: summary.chunks_packed,
            bytes_uploaded: summary.bytes_uploaded,
            promoted_inodes: summary.promoted_inodes,
        };
        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize flush failed: {e}")))
    }

    async fn handle_gc(
        &self,
        sweep_orphans: bool,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        if self.is_read_only() {
            return Err(IpcHandlerError::new(
                "EROFS",
                "Volume is read-only or Lease-fenced; Pack GC unavailable",
            ));
        }
        let Some(ref pack_gc) = self.pack_gc else {
            return Err(IpcHandlerError::new(
                "EROFS",
                "Volume is mounted read-only; Pack GC unavailable",
            ));
        };
        if cancel.is_cancelled() {
            return Err(IpcHandlerError::new("ECANCELED", "gc cancelled"));
        }
        progress.send("gc", 0, 6, 0, 0, Some("starting 6-step Pack GC".into()));
        let cancel_flag = cancel.flag();
        let prog_clone = progress.clone();
        // Drive cancellation through `cancel_flag` inside `run_cancellable` rather than aborting
        // the future via `tokio::select!`, so in-flight `Compacting` Packs roll back cleanly.
        let res = pack_gc
            .run_cancellable(
                sweep_orphans,
                &cancel_flag,
                move |stage, done, total, msg| {
                    prog_clone.send(stage, done, total, 0, 0, Some(msg.to_string()));
                },
            )
            .await;
        let report = match res {
            Ok(r) => {
                self.set_auth_error(None);
                r
            }
            Err(GcError::Cancelled) => {
                return Err(IpcHandlerError::new("ECANCELED", "gc cancelled"));
            }
            Err(GcError::LeaseFenced) | Err(GcError::Lease(LeaseError::Fenced { .. })) => {
                return Err(IpcHandlerError::new(
                    "EROFS",
                    "volume lease is fenced; Pack GC and remote deletes are halted",
                ));
            }
            Err(GcError::Remote(RemoteError::InvalidGrant(msg)))
            | Err(GcError::Lease(LeaseError::Remote(RemoteError::InvalidGrant(msg)))) => {
                self.set_auth_error(Some(msg.clone()));
                return Err(IpcHandlerError::new(
                    "EIO",
                    format!("remote authentication failed: {msg}"),
                ));
            }
            Err(err) => {
                return Err(IpcHandlerError::new("EIO", err.to_string()));
            }
        };
        progress.send(
            "gc",
            6,
            6,
            report.bytes_migrated,
            report.bytes_migrated,
            Some(format!(
                "compacted {} pack(s), deleted {} pack(s), swept {} orphan(s)",
                report.packs_compacted, report.packs_deleted, report.orphans_swept
            )),
        );
        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize gc report failed: {e}")))
    }

    async fn handle_unmount(
        &self,
        progress: ProgressSender,
    ) -> Result<serde_json::Value, IpcHandlerError> {
        let Some(ref tx) = self.unmount_tx else {
            return Err(IpcHandlerError::new(
                "ENOSYS",
                "unmount trigger is not wired on this IPC server",
            ));
        };
        progress.send(
            "unmount",
            0,
            1,
            0,
            0,
            Some(format!("unmounting Volume '{}'", self.volume_name)),
        );
        let (done_tx, done_rx) = oneshot::channel();
        tx.send(done_tx)
            .map_err(|_| IpcHandlerError::new("EIO", "daemon unmount loop is no longer running"))?;
        match done_rx.await {
            Ok(Ok(())) => {
                progress.send(
                    "unmount",
                    1,
                    1,
                    0,
                    0,
                    Some(format!("unmounted Volume '{}'", self.volume_name)),
                );
                let report = UnmountReport { initiated: true };
                serde_json::to_value(report).map_err(|e| {
                    IpcHandlerError::new("EIO", format!("serialize unmount failed: {e}"))
                })
            }
            Ok(Err(msg)) => {
                let code = if msg.to_ascii_lowercase().contains("busy") {
                    "EBUSY"
                } else {
                    "EIO"
                };
                Err(IpcHandlerError::new(code, msg))
            }
            Err(_) => {
                // Daemon exited cleanly after unmounting before replying.
                let report = UnmountReport { initiated: true };
                serde_json::to_value(report).map_err(|e| {
                    IpcHandlerError::new("EIO", format!("serialize unmount failed: {e}"))
                })
            }
        }
    }
}

/// Grace period [`IpcServerHandle::shutdown`] waits for active connection tasks (e.g. an
/// in-flight `Unmount` request flushing its terminal response frame) to finish.
const IPC_SHUTDOWN_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

struct ActiveConnGuard {
    active_conns: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.active_conns.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle_notify.notify_waiters();
        }
    }
}

/// Handle to a running Unix stream socket [`IpcServer`].
///
/// Calling [`IpcServerHandle::shutdown`] stops accepting connections, waits up to
/// [`IPC_SHUTDOWN_DRAIN_TIMEOUT`] for active connection tasks to flush their responses, and
/// removes the socket file from disk (guarded by an [`AtomicBool`] so double-unlink cannot race).
pub struct IpcServerHandle {
    socket_path: PathBuf,
    cleaned_up: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
    join_handle: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for IpcServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcServerHandle")
            .field("socket_path", &self.socket_path)
            .finish_non_exhaustive()
    }
}

impl IpcServerHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Gracefully stop the IPC server, drain active connection tasks up to
    /// [`IPC_SHUTDOWN_DRAIN_TIMEOUT`], and remove the socket file.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        let active = self.active_conns.clone();
        let notify = self.idle_notify.clone();
        let _ = tokio::time::timeout(IPC_SHUTDOWN_DRAIN_TIMEOUT, async move {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                // Register interest BEFORE re-checking the counter so a decrement between the
                // load and the await cannot miss the `notify_waiters()` wakeup.
                notified.as_mut().enable();
                if active.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await;
        if !self.cleaned_up.swap(true, Ordering::AcqRel) {
            let path = self.socket_path.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(&path);
            })
            .await;
        }
    }
}

impl Drop for IpcServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if !self.cleaned_up.swap(true, Ordering::AcqRel) {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

/// Bind an `AF_UNIX`/`SOCK_STREAM` socket with `FD_CLOEXEC`, set mode `0o600` BEFORE `listen()`,
/// and wrap it in a non-blocking [`tokio::net::UnixListener`] (eliminating any `bind()` -> `chmod`
/// listen window).
fn bind_unix_listener_0600(socket_path: &Path) -> io::Result<UnixListener> {
    let path_bytes = socket_path.as_os_str().as_bytes();
    if path_bytes.len() > MAX_UNIX_SUN_PATH_BYTES || path_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path",
        ));
    }

    // SAFETY: standard POSIX `socket(AF_UNIX, SOCK_STREAM, 0)`.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `fd` is a valid newly opened socket descriptor; prevent fd inheritance on exec.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }

    // SAFETY: zero-initialized `sockaddr_un` with `sun_path` bounds checked above.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        std::ptr::copy_nonoverlapping(
            path_bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            path_bytes.len(),
        );
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        addr.sun_len = addr_len as u8;
    }

    // SAFETY: `fd` is an open Unix socket fd and `addr`/`addr_len` are valid.
    let bind_rc = unsafe { libc::bind(fd, (&raw const addr).cast::<libc::sockaddr>(), addr_len) };
    if bind_rc != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }

    // Enforce 0600 strictly BEFORE calling `listen()` so no peer can connect before permissions tighten.
    if let Err(err) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        unsafe {
            libc::close(fd);
        }
        let _ = fs::remove_file(socket_path);
        return Err(err);
    }

    // SAFETY: `fd` is bound and ready to listen.
    let listen_rc = unsafe { libc::listen(fd, 128) };
    if listen_rc != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        let _ = fs::remove_file(socket_path);
        return Err(err);
    }

    // SAFETY: `fd` is a valid listening Unix socket whose ownership transfers to `std_listener`.
    let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(fd) };
    if let Err(err) = std_listener.set_nonblocking(true) {
        let _ = fs::remove_file(socket_path);
        return Err(err);
    }
    UnixListener::from_std(std_listener).inspect_err(|_| {
        let _ = fs::remove_file(socket_path);
    })
}

fn validate_ipc_parent_dir(parent: &Path, current_euid: u32) -> Result<(), IpcError> {
    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(IpcError::UnsafePath {
            path: parent.to_path_buf(),
            reason: "IPC socket parent must be a real directory (not a symlink)".into(),
        });
    }
    if meta.uid() != current_euid {
        return Err(IpcError::UnsafePath {
            path: parent.to_path_buf(),
            reason: format!(
                "IPC socket parent owned by uid {} (expected {})",
                meta.uid(),
                current_euid
            ),
        });
    }
    Ok(())
}

/// Unix stream socket NDJSON IPC server with validated `0700` dir, pre-listen `0600` socket,
/// stale-socket cleanup, peer UID verification (`peer_cred`), and client-disconnect cancellation.
pub struct IpcServer;

impl IpcServer {
    /// Bind an IPC server at `socket_path`, verifying peer UID == current `geteuid()`.
    pub fn bind<H: IpcHandler>(
        socket_path: impl AsRef<Path>,
        handler: Arc<H>,
    ) -> Result<IpcServerHandle, IpcError> {
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let expected_uid = unsafe { libc::geteuid() };
        Self::bind_with_expected_uid(socket_path, handler, expected_uid)
    }

    /// Bind an IPC server with an explicit expected peer UID (used in tests to verify peer UID
    /// rejection deterministically without requiring root/second user).
    pub fn bind_with_expected_uid<H: IpcHandler>(
        socket_path: impl AsRef<Path>,
        handler: Arc<H>,
        expected_uid: u32,
    ) -> Result<IpcServerHandle, IpcError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        let path_len = socket_path.as_os_str().as_encoded_bytes().len();
        if path_len > MAX_UNIX_SUN_PATH_BYTES {
            return Err(IpcError::PathTooLong(path_len));
        }

        // SAFETY: `geteuid()` is always safe to call on Unix.
        let current_euid = unsafe { libc::geteuid() };

        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            match fs::symlink_metadata(parent) {
                Ok(_) => validate_ipc_parent_dir(parent, current_euid)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                    validate_ipc_parent_dir(parent, current_euid)?;
                }
                Err(e) => return Err(IpcError::Io(e)),
            }
            // Explicitly enforce 0700 regardless of process umask.
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        // Validate existing path at `socket_path`: reject symlinks/non-sockets, remove only stale
        // Unix domain sockets returning `ECONNREFUSED`.
        match fs::symlink_metadata(&socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(IpcError::UnsafePath {
                        path: socket_path,
                        reason: "existing path is not a Unix domain socket".into(),
                    });
                }
                match std::os::unix::net::UnixStream::connect(&socket_path) {
                    Ok(_) => return Err(IpcError::AlreadyListening(socket_path)),
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                        ) =>
                    {
                        fs::remove_file(&socket_path)?;
                    }
                    Err(err) => return Err(IpcError::Io(err)),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(IpcError::Io(e)),
        }

        let listener = bind_unix_listener_0600(&socket_path)?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let cleaned_up = Arc::new(AtomicBool::new(false));
        let cleaned_for_task = cleaned_up.clone();
        let sock_for_cleanup = socket_path.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));
        let idle_notify = Arc::new(Notify::new());
        let active_for_loop = active_conns.clone();
        let notify_for_loop = idle_notify.clone();

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let h = handler.clone();
                                active_for_loop.fetch_add(1, Ordering::AcqRel);
                                let guard = ActiveConnGuard {
                                    active_conns: active_for_loop.clone(),
                                    idle_notify: notify_for_loop.clone(),
                                };
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    handle_connection(stream, expected_uid, h).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
            if !cleaned_for_task.swap(true, Ordering::AcqRel) {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = fs::remove_file(&sock_for_cleanup);
                })
                .await;
            }
        });

        Ok(IpcServerHandle {
            socket_path,
            cleaned_up,
            shutdown_tx,
            active_conns,
            idle_notify,
            join_handle: Some(join_handle),
        })
    }
}

/// Read the connected Unix stream peer's effective UID via Tokio's cross-platform `peer_cred()`
/// (`getpeereid` on macOS, `SO_PEERCRED` on Linux — zero `unsafe`).
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(stream.peer_cred()?.uid())
}

async fn handle_connection<H: IpcHandler>(stream: UnixStream, expected_uid: u32, handler: Arc<H>) {
    // Peer UID authentication on EVERY accepted connection.
    match peer_uid(&stream) {
        Ok(uid) if uid == expected_uid => {}
        _ => return,
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut line = String::new();
    let mut limited = (&mut reader).take((MAX_REQUEST_LINE_BYTES + 1) as u64);
    let read_res = limited.read_line(&mut line).await;
    drop(limited);

    let req: IpcRequest = match read_res {
        Ok(0) => return,
        Ok(n) if n > MAX_REQUEST_LINE_BYTES => {
            let _ = write_ndjson_line(
                &mut write_half,
                &IpcMessage::Err {
                    code: "EINVAL".into(),
                    message: "IPC request exceeds 64 KiB limit".into(),
                },
            )
            .await;
            return;
        }
        Ok(_) => match serde_json::from_str(line.trim()) {
            Ok(req) => req,
            Err(err) => {
                let _ = write_ndjson_line(
                    &mut write_half,
                    &IpcMessage::Err {
                        code: "EINVAL".into(),
                        message: format!("invalid JSON request: {err}"),
                    },
                )
                .await;
                return;
            }
        },
        Err(_) => return,
    };

    let cancel = CancellationToken::new();
    let (prog_tx, mut prog_rx) = mpsc::unbounded_channel::<IpcMessage>();
    let progress = ProgressSender { tx: prog_tx };

    // Run handler concurrently while forwarding Progress frames and watching for client full-close
    // (write `BrokenPipe` or `POLLHUP`/`POLLERR` on the write side) WITHOUT cancelling on benign
    // `SHUT_WR` half-close (e.g. `echo '...' | nc -U ...`).
    let cancel_for_handler = cancel.clone();
    let handler_fut = handler.handle(req, progress, cancel_for_handler);
    tokio::pin!(handler_fut);

    let mut prog_open = true;
    let mut disconnect_poll = tokio::time::interval(std::time::Duration::from_millis(25));
    disconnect_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    disconnect_poll.tick().await;

    let outcome = loop {
        tokio::select! {
            res = &mut handler_fut => {
                break res;
            }
            maybe_msg = prog_rx.recv(), if prog_open => {
                match maybe_msg {
                    Some(msg) => {
                        if write_ndjson_line(&mut write_half, &msg).await.is_err() {
                            cancel.cancel();
                        }
                    }
                    None => {
                        prog_open = false;
                    }
                }
            }
            _ = disconnect_poll.tick(), if !cancel.is_cancelled() => {
                if is_peer_write_closed(write_half.as_ref()) {
                    cancel.cancel();
                }
            }
        }
    };

    // Drain any final queued progress frames before emitting the terminal frame.
    while let Ok(msg) = prog_rx.try_recv() {
        if write_ndjson_line(&mut write_half, &msg).await.is_err() {
            break;
        }
    }

    let terminal = match outcome {
        Ok(data) => IpcMessage::Ok { data },
        Err(err) => IpcMessage::Err {
            code: err.code,
            message: err.message,
        },
    };
    let _ = write_ndjson_line(&mut write_half, &terminal).await;
    let _ = write_half.shutdown().await;
    drop(reader);
}

/// Non-blocking check whether the peer has closed its read end (`POLLHUP`/`POLLERR` on
/// `POLLOUT`), distinguishing full client disconnect from benign `SHUT_WR` half-close.
fn is_peer_write_closed(stream: &UnixStream) -> bool {
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid single-element `pollfd` for an open Unix socket descriptor.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    if rc < 0 {
        return io::Error::last_os_error().kind() != io::ErrorKind::Interrupted;
    }
    (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
}

async fn write_ndjson_line<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &IpcMessage,
) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await
}

/// NDJSON Unix stream socket IPC client.
pub struct IpcClient {
    socket_path: PathBuf,
}

impl IpcClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Returns `true` if a live daemon owned by the current effective UID is currently accepting
    /// connections at `socket_path`.
    pub async fn is_daemon_running(socket_path: &Path) -> bool {
        let Ok(stream) = UnixStream::connect(socket_path).await else {
            return false;
        };
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let expected_uid = unsafe { libc::geteuid() };
        peer_uid(&stream).is_ok_and(|uid| uid == expected_uid)
    }

    async fn connect_verified(&self) -> Result<UnixStream, IpcError> {
        let stream = UnixStream::connect(&self.socket_path).await?;
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let expected_uid = unsafe { libc::geteuid() };
        let actual_uid = peer_uid(&stream)?;
        if actual_uid != expected_uid {
            return Err(IpcError::PeerUidMismatch {
                expected: expected_uid,
                actual: actual_uid,
            });
        }
        Ok(stream)
    }

    /// Query `IpcRequest::Status` over a single connection and deserialize the typed
    /// [`StatusReport`].
    pub async fn status(&self) -> Result<StatusReport, IpcError> {
        let data = self.request(&IpcRequest::Status, |_| {}).await?;
        Ok(serde_json::from_value(data)?)
    }

    /// Query `IpcRequest::FsMonitor` over a single connection and deserialize the typed
    /// [`FsMonitorReport`].
    pub async fn fsmonitor(
        &self,
        since_token: Option<String>,
        prefix: Option<String>,
    ) -> Result<FsMonitorReport, IpcError> {
        let data = self
            .request(
                &IpcRequest::FsMonitor {
                    since_token,
                    prefix,
                },
                |_| {},
            )
            .await?;
        Ok(serde_json::from_value(data)?)
    }

    /// Send an [`IpcRequest`], invoking `on_progress` for each streamed [`ProgressInfo`] frame,
    /// and return the terminal [`IpcMessage::Ok`] payload.
    ///
    /// Verifies the server's peer UID == current `geteuid()` and caps response lines at `1 MiB`.
    pub async fn request<F>(
        &self,
        req: &IpcRequest,
        mut on_progress: F,
    ) -> Result<serde_json::Value, IpcError>
    where
        F: FnMut(ProgressInfo),
    {
        let stream = self.connect_verified().await?;

        let (read_half, mut write_half) = stream.into_split();

        let mut encoded = serde_json::to_vec(req)?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        loop {
            line.clear();
            let mut limited = (&mut reader).take((MAX_RESPONSE_LINE_BYTES + 1) as u64);
            let n = limited.read_line(&mut line).await?;
            drop(limited);
            if n == 0 {
                return Err(IpcError::ConnectionClosed);
            }
            if n > MAX_RESPONSE_LINE_BYTES {
                return Err(IpcError::ResponseTooLarge);
            }
            let msg: IpcMessage = serde_json::from_str(line.trim())?;
            match msg {
                IpcMessage::Progress {
                    stage,
                    done,
                    total,
                    bytes_done,
                    bytes_total,
                    message,
                } => {
                    on_progress(ProgressInfo {
                        stage,
                        done,
                        total,
                        bytes_done,
                        bytes_total,
                        message,
                    });
                }
                IpcMessage::Ok { data } => return Ok(data),
                IpcMessage::Err { code, message } => {
                    return Err(IpcError::Remote { code, message });
                }
            }
        }
    }
}

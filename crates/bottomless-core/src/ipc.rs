//! Short Unix stream socket NDJSON IPC control plane (DESIGN.md §10).
//!
//! Security & hygiene:
//! - Parent directory created with mode `0700`; socket bound and immediately `chmod 0600`.
//! - Stale socket files receiving `ECONNREFUSED` are removed before bind.
//! - Every accepted connection verifies peer UID == effective UID via `getpeereid` (macOS) or
//!   `SO_PEERCRED` (Linux), rejecting and closing mismatched peers immediately.
//! - NDJSON protocol: client sends 1 JSON [`IpcRequest`] line; server streams 0+
//!   [`IpcMessage::Progress`] lines followed by terminal [`IpcMessage::Ok`] or [`IpcMessage::Err`].
//! - Client disconnect mid-operation immediately triggers [`CancellationToken`].

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::circuit_breaker::BreakerState;
use crate::lease::{LeaseManager, read_local_lease_state};
use crate::local_vfs::LocalVfs;
use crate::packer::Packer;
use crate::pin::PinPropagator;
use crate::vfs::VfsError;

/// Maximum `sun_path` length accepted by [`IpcServer::bind`] (`< 104 B` macOS limit).
const MAX_UNIX_SUN_PATH_BYTES: usize = 103;

/// Maximum size of a single incoming NDJSON request line (`64 KiB`).
const MAX_REQUEST_LINE_BYTES: usize = 64 * 1024;

/// Errors returned by [`IpcServer`] and [`IpcClient`].
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC socket path exceeds Unix sun_path limit ({0} bytes >= 104)")]
    PathTooLong(usize),
    #[error("another Bottomless daemon is already listening on {}", .0.display())]
    AlreadyListening(PathBuf),
    #[error("IPC i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("daemon returned error [{code}]: {message}")]
    Remote { code: String, message: String },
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

/// Live Volume IPC handler wired to [`LocalVfs`], [`PinPropagator`], [`Packer`], and [`LeaseManager`].
pub struct VolumeIpcHandler {
    volume_name: String,
    mountpoint: Option<PathBuf>,
    read_only: bool,
    vfs: Arc<LocalVfs>,
    pin_propagator: Arc<PinPropagator>,
    packer: Option<Arc<Packer>>,
    lease_manager: Option<Arc<LeaseManager>>,
    unmount_tx: Option<watch::Sender<bool>>,
    auth_error: Arc<RwLock<Option<String>>>,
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
        unmount_tx: Option<watch::Sender<bool>>,
    ) -> Self {
        Self {
            volume_name: volume_name.into(),
            mountpoint,
            read_only,
            vfs,
            pin_propagator,
            packer,
            lease_manager,
            unmount_tx,
            auth_error: Arc::new(RwLock::new(None)),
        }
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
            IpcRequest::Unmount => self.handle_unmount().await,
        }
    }
}

impl VolumeIpcHandler {
    async fn handle_status(&self) -> Result<serde_json::Value, IpcHandlerError> {
        let vfs = self.vfs.clone();
        let lease_manager = self.lease_manager.clone();
        let volume_name = self.volume_name.clone();
        let mountpoint = self.mountpoint.as_ref().map(|p| p.display().to_string());
        let read_only = self.read_only || lease_manager.as_ref().is_some_and(|lm| lm.is_fenced());
        let auth_error = self.auth_error();

        let report =
            tokio::task::spawn_blocking(move || -> Result<StatusReport, IpcHandlerError> {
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

                let local_db_path = vfs.local_cache().data_dir().join("local.db");
                let lease = match read_local_lease_state(&local_db_path) {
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
                })
            })
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("status task failed: {e}")))??;

        serde_json::to_value(report)
            .map_err(|e| IpcHandlerError::new("EIO", format!("serialize status failed: {e}")))
    }

    async fn handle_pin(
        &self,
        path: String,
        progress: ProgressSender,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, IpcHandlerError> {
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
        let (target_inode, files_scanned, to_hydrate, chunks_already_cached, bytes_total) =
            tokio::task::spawn_blocking(move || {
                let (inode, _) = meta.resolve_path(&path_for_scan)?;
                let (files, chunks) = meta.list_subtree_inodes_and_chunks(inode)?;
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
            .map_err(IpcHandlerError::from_vfs)?;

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

        for (cid, raw_len) in to_hydrate {
            if cancel.is_cancelled() {
                return Err(IpcHandlerError::new("ECANCELED", "hydrate cancelled"));
            }
            let res = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(IpcHandlerError::new("ECANCELED", "hydrate cancelled"));
                }
                r = hydrator.hydrate_chunk(cid) => r,
            };
            if let Err(err) = res {
                if matches!(
                    err,
                    crate::hydrate::HydrateError::Remote(crate::remote::RemoteError::InvalidGrant(
                        _
                    ))
                ) {
                    self.set_auth_error(Some(err.to_string()));
                }
                return Err(IpcHandlerError::from_vfs(err.into_vfs_error()));
            }
            chunks_hydrated += 1;
            bytes_hydrated = bytes_hydrated.saturating_add(raw_len);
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
        let evictor = self
            .vfs
            .evictor()
            .ok_or_else(|| IpcHandlerError::new("ENOSYS", "no Evictor attached to this Volume"))?;

        if let Some(ref p) = path {
            let meta = self.vfs.meta_store().clone();
            let p_clone = p.clone();
            let chunks = tokio::task::spawn_blocking(move || {
                let (inode, _) = meta.resolve_path(&p_clone)?;
                let (_, chunks) = meta.list_subtree_inodes_and_chunks(inode)?;
                Ok::<_, VfsError>(chunks)
            })
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("evict scan failed: {e}")))?
            .map_err(IpcHandlerError::from_vfs)?;

            let total = chunks.len() as u64;
            let mut chunks_evicted = 0usize;
            let mut bytes_freed = 0u64;
            let mut chunks_skipped = 0usize;

            progress.send(
                "evict",
                0,
                total,
                0,
                0,
                Some(format!("evicting clean unpinned chunks under {p}")),
            );

            for (idx, chunk) in chunks.into_iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(IpcHandlerError::new("ECANCELED", "evict cancelled"));
                }
                let ev = evictor.clone();
                let cid = chunk.chunk_id;
                let res = tokio::task::spawn_blocking(move || ev.evict_chunk(cid))
                    .await
                    .map_err(|e| IpcHandlerError::new("EIO", format!("evict task failed: {e}")))?
                    .map_err(IpcHandlerError::from_vfs)?;
                match res {
                    Some(freed) => {
                        chunks_evicted += 1;
                        bytes_freed = bytes_freed.saturating_add(freed);
                    }
                    None => {
                        chunks_skipped += 1;
                    }
                }
                if (idx + 1) % 32 == 0 || idx + 1 == total as usize {
                    progress.send("evict", (idx + 1) as u64, total, bytes_freed, 0, None);
                }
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

        if cancel.is_cancelled() {
            return Err(IpcHandlerError::new("ECANCELED", "evict cancelled"));
        }
        let target = target_bytes.unwrap_or(0);
        progress.send(
            "evict",
            0,
            1,
            0,
            target,
            Some(format!("evicting cache down to {target} bytes")),
        );
        let summary = tokio::task::spawn_blocking(move || evictor.evict_to_target(target))
            .await
            .map_err(|e| IpcHandlerError::new("EIO", format!("evict task failed: {e}")))?
            .map_err(IpcHandlerError::from_vfs)?;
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
        let Some(ref packer) = self.packer else {
            return Err(IpcHandlerError::new(
                "EROFS",
                "Volume is mounted read-only; flush unavailable",
            ));
        };
        if cancel.is_cancelled() {
            return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
        }
        progress.send(
            "flush",
            0,
            1,
            0,
            0,
            Some("sealing staged writes and uploading Dirty Chunks".into()),
        );
        let res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(IpcHandlerError::new("ECANCELED", "flush cancelled"));
            }
            r = packer.flush() => r,
        };
        let summary = match res {
            Ok(s) => s,
            Err(err) => {
                if matches!(
                    err,
                    crate::packer::PackerError::Remote(crate::remote::RemoteError::InvalidGrant(_))
                ) {
                    self.set_auth_error(Some(err.to_string()));
                }
                let code = match err {
                    crate::packer::PackerError::LeaseFenced => "EROFS",
                    _ => "EIO",
                };
                return Err(IpcHandlerError::new(code, err.to_string()));
            }
        };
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

    async fn handle_unmount(&self) -> Result<serde_json::Value, IpcHandlerError> {
        if let Some(ref tx) = self.unmount_tx {
            let _ = tx.send(true);
            let report = UnmountReport { initiated: true };
            serde_json::to_value(report)
                .map_err(|e| IpcHandlerError::new("EIO", format!("serialize unmount failed: {e}")))
        } else {
            Err(IpcHandlerError::new(
                "ENOSYS",
                "unmount trigger is not wired on this IPC server",
            ))
        }
    }
}

/// Handle to a running Unix stream socket [`IpcServer`].
///
/// Calling [`IpcServerHandle::shutdown`] or dropping cleanly stops accepting connections and
/// removes the socket file from disk.
pub struct IpcServerHandle {
    socket_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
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

    /// Gracefully stop the IPC server and remove the socket file.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for IpcServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        let _ = fs::remove_file(&self.socket_path);
    }
}

/// Unix stream socket NDJSON IPC server with `0700` dir, `0600` socket, stale-socket cleanup,
/// peer UID verification (`getpeereid` / `SO_PEERCRED`), and client-disconnect cancellation.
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

        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            // Explicitly enforce 0700 regardless of process umask.
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        // Remove stale socket file if connect returns ECONNREFUSED; fail if already live.
        if fs::symlink_metadata(&socket_path).is_ok() {
            match std::os::unix::net::UnixStream::connect(&socket_path) {
                Ok(_) => return Err(IpcError::AlreadyListening(socket_path)),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    let _ = fs::remove_file(&socket_path);
                }
                Err(err) => {
                    // Non-socket leftover or unreachable stale file: try removing it.
                    if fs::remove_file(&socket_path).is_err() {
                        return Err(IpcError::Io(err));
                    }
                }
            }
        }

        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let sock_for_cleanup = socket_path.clone();

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let h = handler.clone();
                                tokio::spawn(async move {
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
            let _ = fs::remove_file(&sock_for_cleanup);
        });

        Ok(IpcServerHandle {
            socket_path,
            shutdown_tx,
            join_handle: Some(join_handle),
        })
    }
}

/// Read the connected Unix stream peer's effective UID.
#[cfg(target_os = "macos")]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `stream.as_raw_fd()` is a valid open Unix socket descriptor and `euid`/`egid`
    // are valid writable pointers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut euid, &raw mut egid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(euid)
}

/// Read the connected Unix stream peer's effective UID via `SO_PEERCRED`.
#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream.as_raw_fd()` is a valid open Unix socket descriptor and `cred`/`len`
    // match `SOL_SOCKET` / `SO_PEERCRED`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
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

    // Spawn a disconnect watcher on the socket's read half so client close immediately cancels.
    let cancel_for_read = cancel.clone();
    let disconnect_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    cancel_for_read.cancel();
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    // Run handler concurrently while forwarding Progress frames to the client.
    let cancel_for_handler = cancel.clone();
    let handler_fut = handler.handle(req, progress, cancel_for_handler);
    tokio::pin!(handler_fut);

    let outcome = loop {
        tokio::select! {
            res = &mut handler_fut => {
                break res;
            }
            maybe_msg = prog_rx.recv() => {
                if let Some(msg) = maybe_msg
                    && write_ndjson_line(&mut write_half, &msg).await.is_err()
                {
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
    disconnect_task.abort();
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

    /// Returns `true` if a live daemon is currently accepting connections at `socket_path`.
    pub fn is_daemon_running(socket_path: &Path) -> bool {
        std::os::unix::net::UnixStream::connect(socket_path).is_ok()
    }

    /// Send an [`IpcRequest`], invoking `on_progress` for each streamed [`ProgressInfo`] frame,
    /// and return the terminal [`IpcMessage::Ok`] payload.
    pub async fn request<F>(
        &self,
        req: &IpcRequest,
        mut on_progress: F,
    ) -> Result<serde_json::Value, IpcError>
    where
        F: FnMut(ProgressInfo),
    {
        let stream = UnixStream::connect(&self.socket_path).await?;
        let (read_half, mut write_half) = stream.into_split();

        let mut encoded = serde_json::to_vec(req)?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(IpcError::ConnectionClosed);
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

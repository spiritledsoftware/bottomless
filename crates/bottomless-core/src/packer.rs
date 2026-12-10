//! Coalescing background Packer and encrypted `.bpack` uploader (DESIGN.md §5).

use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;

use crate::bpack::{BpackError, PackId, encode_pack, pack_remote_path};
use crate::crypto::ChunkId;
use crate::local_vfs::LocalVfs;
use crate::meta_store::CommitPackRequest;
use crate::remote::{RemoteError, RemoteStore};
use crate::vfs::VfsError;

/// Default quiet window before a `Dirty Chunk` is eligible for normal coalesced packing (`10s`).
pub const DEFAULT_QUIET_WINDOW_NS: i64 = 10_000_000_000;

/// Default maximum age of the oldest `Dirty Chunk` before forcing a Pack upload (`60s`).
pub const DEFAULT_MAX_DIRTY_AGE_NS: i64 = 60_000_000_000;

/// Default Local Cache byte budget (`50 GiB`, DESIGN.md §6).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 50 * 1024 * 1024 * 1024;

/// Default host free-space floor (`5 GiB`, DESIGN.md §6).
pub const DEFAULT_HOST_FREE_FLOOR_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Default maximum retry attempts after an initial upload failure.
pub const DEFAULT_MAX_UPLOAD_RETRIES: usize = 3;

/// Default base backoff between upload retry attempts.
pub const DEFAULT_RETRY_BASE_BACKOFF: Duration = Duration::from_millis(100);

/// Default poll interval for the background packer task.
pub const DEFAULT_PACKER_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Callback overriding host free-space detection for deterministic tests.
pub type HostFreeSpaceFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Errors returned by [`Packer`] operations.
#[derive(Debug, Error)]
pub enum PackerError {
    #[error("vfs/metadata error: {0}")]
    Vfs(#[from] VfsError),
    #[error("bpack codec error: {0}")]
    Bpack(#[from] BpackError),
    #[error("remote store error: {0}")]
    Remote(#[from] RemoteError),
}

/// Configuration for [`Packer`] coalescing thresholds, backpressure guards, and retry behavior.
#[derive(Clone)]
pub struct PackerConfig {
    pub quiet_window_ns: i64,
    pub max_dirty_age_ns: i64,
    pub cache_max_bytes: u64,
    pub host_free_floor_bytes: u64,
    pub max_upload_retries: usize,
    pub retry_base_backoff: Duration,
    pub poll_interval: Duration,
    pub host_free_bytes_override: Option<HostFreeSpaceFn>,
}

impl std::fmt::Debug for PackerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackerConfig")
            .field("quiet_window_ns", &self.quiet_window_ns)
            .field("max_dirty_age_ns", &self.max_dirty_age_ns)
            .field("cache_max_bytes", &self.cache_max_bytes)
            .field("host_free_floor_bytes", &self.host_free_floor_bytes)
            .field("max_upload_retries", &self.max_upload_retries)
            .field("retry_base_backoff", &self.retry_base_backoff)
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

impl Default for PackerConfig {
    fn default() -> Self {
        Self {
            quiet_window_ns: DEFAULT_QUIET_WINDOW_NS,
            max_dirty_age_ns: DEFAULT_MAX_DIRTY_AGE_NS,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            host_free_floor_bytes: DEFAULT_HOST_FREE_FLOOR_BYTES,
            max_upload_retries: DEFAULT_MAX_UPLOAD_RETRIES,
            retry_base_backoff: DEFAULT_RETRY_BASE_BACKOFF,
            poll_interval: DEFAULT_PACKER_POLL_INTERVAL,
            host_free_bytes_override: None,
        }
    }
}

/// Summary returned by [`Packer::tick`] and [`Packer::flush`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackerRunSummary {
    pub sealed_inodes: usize,
    pub packs_uploaded: usize,
    pub chunks_packed: usize,
    pub bytes_uploaded: u64,
    pub promoted_inodes: usize,
    pub pack_ids: Vec<PackId>,
}

/// Handle to a running background [`Packer`] Tokio task.
pub struct PackerHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl PackerHandle {
    /// Signal the background packer task to stop and await its clean exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

#[derive(Debug, Clone, Copy)]
struct DirtyCandidate {
    chunk_id: ChunkId,
    raw_len: u64,
    dirty_since_ns: i64,
}

/// Coalescing background Packer and `.bpack` uploader.
pub struct Packer {
    vfs: Arc<LocalVfs>,
    remote: Arc<dyn RemoteStore>,
    config: PackerConfig,
    /// Serializes `tick()` / `flush()` passes so concurrent callers do not duplicate-pack
    /// the same Dirty Chunks. Never blocks `LocalVfs` reads, writes, or unlinks.
    run_lock: AsyncMutex<()>,
}

impl std::fmt::Debug for Packer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Packer {
    pub fn new(vfs: Arc<LocalVfs>, remote: Arc<dyn RemoteStore>, config: PackerConfig) -> Self {
        Self {
            vfs,
            remote,
            config,
            run_lock: AsyncMutex::new(()),
        }
    }

    pub fn config(&self) -> &PackerConfig {
        &self.config
    }

    /// Execute one deterministic coalescing evaluation and upload pass using the Volume's `Clock`.
    ///
    /// Triggers Pack build & upload when:
    /// 1. Quiet `Dirty Chunks` (`dirty_since_ns + quiet_window_ns <= now_ns`) reach
    ///    `remote.profile().pack_target_bytes`, OR
    /// 2. Oldest `Dirty Chunk` reaches `max_dirty_age_ns` (`60s`), OR
    /// 3. Backpressure bypass (`dirty_bytes >= 50%` of `cache_max_bytes` OR host free space
    ///    `< 2 * host_free_floor_bytes`).
    pub async fn tick(&self) -> Result<PackerRunSummary, PackerError> {
        let _guard = self.run_lock.lock().await;
        let now_ns = self.vfs.clock().now_ns();
        let candidates = self.collect_dirty_candidates(now_ns)?;
        if candidates.is_empty() {
            return Ok(PackerRunSummary::default());
        }

        let total_dirty_bytes: u64 = candidates.iter().map(|c| c.raw_len).sum();
        let pack_target = self.remote.profile().pack_target_bytes.max(1);
        let host_free = self.host_free_bytes();

        let backpressure_cache = self.config.cache_max_bytes > 0
            && total_dirty_bytes.saturating_mul(2) >= self.config.cache_max_bytes;
        let backpressure_host = host_free < self.config.host_free_floor_bytes.saturating_mul(2);
        let backpressure = backpressure_cache || backpressure_host;

        let oldest_dirty_ns = candidates
            .iter()
            .map(|c| c.dirty_since_ns)
            .min()
            .unwrap_or(now_ns);
        let max_age_hit = now_ns.saturating_sub(oldest_dirty_ns) >= self.config.max_dirty_age_ns;

        let quiet_candidates: Vec<DirtyCandidate> = candidates
            .iter()
            .copied()
            .filter(|c| c.dirty_since_ns.saturating_add(self.config.quiet_window_ns) <= now_ns)
            .collect();
        let quiet_bytes: u64 = quiet_candidates.iter().map(|c| c.raw_len).sum();
        let quiet_target_hit = quiet_bytes >= pack_target;

        if !backpressure && !max_age_hit && !quiet_target_hit {
            return Ok(PackerRunSummary::default());
        }

        let selected: Vec<DirtyCandidate> = if backpressure {
            candidates
        } else if !quiet_candidates.is_empty() {
            quiet_candidates
        } else {
            // Defensive fallback when `quiet_window_ns > max_dirty_age_ns`: pack aged chunks.
            candidates
                .into_iter()
                .filter(|c| now_ns.saturating_sub(c.dirty_since_ns) >= self.config.max_dirty_age_ns)
                .collect()
        };

        let mut summary = PackerRunSummary::default();
        self.pack_and_upload_batches(&selected, pack_target, &mut summary)
            .await?;
        Ok(summary)
    }

    /// Explicitly seal all active working files, bypass the quiet window, and pack/upload all
    /// `Dirty Chunks` until none remain and all promotable `pending_file_extents` are promoted.
    pub async fn flush(&self) -> Result<PackerRunSummary, PackerError> {
        let _guard = self.run_lock.lock().await;
        let mut summary = PackerRunSummary {
            sealed_inodes: self.vfs.flush_all_staged()?,
            ..PackerRunSummary::default()
        };

        let pack_target = self.remote.profile().pack_target_bytes.max(1);

        loop {
            let now_ns = self.vfs.clock().now_ns();
            let candidates = self.collect_dirty_candidates(now_ns)?;
            if candidates.is_empty() {
                break;
            }
            let packs_before = summary.packs_uploaded;
            self.pack_and_upload_batches(&candidates, pack_target, &mut summary)
                .await?;
            if summary.packs_uploaded == packs_before {
                // Every candidate was concurrently unlinked before encoding; re-check once.
                let remaining = self.vfs.meta_store().list_dirty_chunks()?;
                if remaining.is_empty() {
                    break;
                }
                break;
            }
        }

        // Promote any remaining `has_pending = 1` inodes whose chunks are all already packed
        // (e.g., pure-sparse-hole files or deduplicated chunks packed earlier).
        let extra_promoted = self.vfs.meta_store().promote_ready_pending()?;
        summary.promoted_inodes += extra_promoted.len();

        Ok(summary)
    }

    /// Spawn a background Tokio task that periodically runs [`Packer::tick`] until shutdown.
    pub fn spawn_background(self: Arc<Self>) -> PackerHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let poll_interval = self.config.poll_interval;
        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(poll_interval) => {
                        let _ = self.tick().await;
                    }
                }
            }
        });
        PackerHandle {
            shutdown_tx,
            join_handle,
        }
    }

    fn host_free_bytes(&self) -> u64 {
        if let Some(ref override_fn) = self.config.host_free_bytes_override {
            return override_fn();
        }
        query_fs_available_bytes(self.vfs.local_cache().data_dir()).unwrap_or(u64::MAX)
    }

    fn collect_dirty_candidates(&self, now_ns: i64) -> Result<Vec<DirtyCandidate>, PackerError> {
        let meta_dirty = self.vfs.meta_store().list_dirty_chunks()?;
        if meta_dirty.is_empty() {
            return Ok(Vec::new());
        }
        let local_dirty = self.vfs.local_cache().list_dirty_chunks()?;
        let dirty_since_map: HashMap<ChunkId, i64> = local_dirty
            .into_iter()
            .map(|row| (row.chunk_id, row.dirty_since_ns))
            .collect();

        let mut candidates: Vec<DirtyCandidate> = meta_dirty
            .into_iter()
            .map(|(chunk_id, raw_len)| DirtyCandidate {
                chunk_id,
                raw_len,
                dirty_since_ns: dirty_since_map.get(&chunk_id).copied().unwrap_or(now_ns),
            })
            .collect();
        candidates.sort_by_key(|c| c.dirty_since_ns);
        Ok(candidates)
    }

    async fn pack_and_upload_batches(
        &self,
        candidates: &[DirtyCandidate],
        pack_target: u64,
        summary: &mut PackerRunSummary,
    ) -> Result<(), PackerError> {
        let mut idx = 0usize;
        while idx < candidates.len() {
            let mut batch: Vec<DirtyCandidate> = Vec::new();
            let mut batch_raw_bytes: u64 = 0;

            while idx < candidates.len() {
                let c = candidates[idx];
                if !batch.is_empty() && batch_raw_bytes.saturating_add(c.raw_len) > pack_target {
                    break;
                }
                batch.push(c);
                batch_raw_bytes = batch_raw_bytes.saturating_add(c.raw_len);
                idx += 1;
            }

            // Read chunk bytes via open read-only FDs (no lock held across remote PUTs).
            // Any chunk concurrently unlinked before read returns `Ok(None)` and is skipped.
            let mut loaded: Vec<(ChunkId, Vec<u8>)> = Vec::with_capacity(batch.len());
            for c in &batch {
                if let Some(bytes) = self.vfs.local_cache().read_chunk_all(&c.chunk_id)? {
                    loaded.push((c.chunk_id, bytes));
                }
            }
            if loaded.is_empty() {
                continue;
            }

            let pack_id = PackId::new_v7();
            let slices: Vec<(ChunkId, &[u8])> = loaded
                .iter()
                .map(|(cid, bytes)| (*cid, bytes.as_slice()))
                .collect();

            // Build `.bpack` buffer ONCE (single set of nonces); retries reuse exact bytes.
            let encoded = encode_pack(self.vfs.keys(), pack_id, &slices)?;
            let epoch = self.vfs.local_cache().lease_epoch()?;
            let remote_path = pack_remote_path(epoch, pack_id);

            self.upload_with_retries(&remote_path, &encoded.bytes)
                .await?;

            let now_ns = self.vfs.clock().now_ns();
            let commit_outcome = self.vfs.meta_store().commit_pack(CommitPackRequest {
                pack_id,
                created_epoch: epoch,
                total_bytes: encoded.bytes.len() as u64,
                payload_raw_bytes: encoded.payload_raw_bytes,
                created_at_ns: now_ns,
                entries: encoded.entries,
            })?;

            // After `meta.db` commit succeeds, mark packed chunks Clean in `local.db`.
            self.vfs
                .local_cache()
                .mark_chunks_clean(&commit_outcome.packed_chunk_ids)?;

            summary.packs_uploaded += 1;
            summary.chunks_packed += commit_outcome.packed_chunk_ids.len();
            summary.bytes_uploaded = summary
                .bytes_uploaded
                .saturating_add(encoded.bytes.len() as u64);
            summary.promoted_inodes += commit_outcome.promoted_inodes.len();
            summary.pack_ids.push(pack_id);
        }

        Ok(())
    }

    async fn upload_with_retries(
        &self,
        remote_path: &str,
        immutable_pack_bytes: &[u8],
    ) -> Result<(), PackerError> {
        let mut attempt = 0usize;
        loop {
            match self
                .remote
                .put(remote_path, immutable_pack_bytes.to_vec())
                .await
            {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if attempt >= self.config.max_upload_retries {
                        return Err(PackerError::Remote(err));
                    }
                    let shift = attempt.min(10) as u32;
                    let delay = self.config.retry_base_backoff.saturating_mul(1u32 << shift);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    attempt += 1;
                }
            }
        }
    }
}

fn query_fs_available_bytes(path: &Path) -> Option<u64> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is a valid writable `statvfs`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &raw mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let avail = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    Some(avail)
}

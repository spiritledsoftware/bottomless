//! Dual-guard `Local Cache` space manager with lock-free byte counters and amortized `statvfs`
//! (DESIGN.md §6).

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::clock::Clock;
use crate::local_cache::LocalCache;
use crate::packer::{DEFAULT_CACHE_MAX_BYTES, DEFAULT_HOST_FREE_FLOOR_BYTES, HostFreeSpaceFn};
use crate::staging::StageMeta;
use crate::vfs::VfsError;

/// Async eviction trigger watermark: `90%` of `cache_max_bytes`.
pub const ASYNC_EVICT_TRIGGER_PCT: u64 = 90;

/// Async eviction target watermark: `80%` of `cache_max_bytes`.
pub const ASYNC_EVICT_TARGET_PCT: u64 = 80;

/// Sync reclaim trigger watermark: `98%` of `cache_max_bytes`.
pub const SYNC_RECLAIM_TRIGGER_PCT: u64 = 98;

/// Host free-space margin above `host_free_floor_bytes` that triggers async eviction (`512 MiB`).
pub const ASYNC_HOST_FLOOR_MARGIN_BYTES: u64 = 512 * 1024 * 1024;

/// Host free-space margin above `host_free_floor_bytes` targeted by async eviction (`1 GiB`).
pub const ASYNC_HOST_TARGET_MARGIN_BYTES: u64 = 1024 * 1024 * 1024;

/// Margin above `host_free_floor_bytes` within which `statvfs` polling tightens (`2 GiB`).
pub const NEAR_FLOOR_MARGIN_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Normal amortized `statvfs` time interval (`1s`).
pub const STATVFS_NORMAL_INTERVAL_NS: i64 = 1_000_000_000;

/// Normal amortized `statvfs` written-byte threshold (`32 MiB`).
pub const STATVFS_NORMAL_BYTES: u64 = 32 * 1024 * 1024;

/// Tightened amortized `statvfs` time interval when within `2 GiB` of floor (`100 ms`).
pub const STATVFS_TIGHT_INTERVAL_NS: i64 = 100_000_000;

/// Tightened amortized `statvfs` written-byte threshold when within `2 GiB` of floor (`4 MiB`).
pub const STATVFS_TIGHT_BYTES: u64 = 4 * 1024 * 1024;

/// Configuration for [`SpaceManager`].
#[derive(Clone)]
pub struct SpaceManagerConfig {
    pub cache_max_bytes: u64,
    pub host_free_floor_bytes: u64,
    pub host_free_bytes_override: Option<HostFreeSpaceFn>,
}

impl std::fmt::Debug for SpaceManagerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceManagerConfig")
            .field("cache_max_bytes", &self.cache_max_bytes)
            .field("host_free_floor_bytes", &self.host_free_floor_bytes)
            .field(
                "has_host_free_override",
                &self.host_free_bytes_override.is_some(),
            )
            .finish()
    }
}

impl Default for SpaceManagerConfig {
    fn default() -> Self {
        Self {
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            host_free_floor_bytes: DEFAULT_HOST_FREE_FLOOR_BYTES,
            host_free_bytes_override: None,
        }
    }
}

impl SpaceManagerConfig {
    /// Compute the DESIGN.md §6 dual-guard defaults for the host filesystem containing `data_dir`:
    /// - `cache_max_bytes = min(50 GiB, 25% host fs)`
    /// - `host_free_floor_bytes = max(5 GiB, 5% host fs)`
    pub fn for_data_dir(data_dir: &Path) -> Self {
        let mut cfg = Self::default();
        if let Some((total_bytes, _avail)) = query_host_fs_space(data_dir)
            && total_bytes > 0
        {
            cfg.cache_max_bytes = DEFAULT_CACHE_MAX_BYTES.min(total_bytes / 4).max(1);
            cfg.host_free_floor_bytes = DEFAULT_HOST_FREE_FLOOR_BYTES.max(total_bytes / 20);
        }
        cfg
    }
}

/// Snapshot of lock-free [`SpaceManager`] byte counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceSnapshot {
    pub clean_unpinned_bytes: u64,
    pub clean_pinned_bytes: u64,
    pub dirty_bytes: u64,
    pub total_cache_bytes: u64,
    pub host_free_bytes: u64,
}

/// Dual-guard `Local Cache` budget tracker and eviction wake-up coordinator.
pub struct SpaceManager {
    data_dir: PathBuf,
    clock: Arc<dyn Clock>,
    config: SpaceManagerConfig,
    clean_unpinned_bytes: AtomicU64,
    clean_pinned_bytes: AtomicU64,
    dirty_bytes: AtomicU64,
    /// Subset of `dirty_bytes` currently reserved by in-flight writes that have not yet landed on
    /// disk (and are therefore not yet reflected in `statvfs` / `cached_host_free_bytes`).
    reserved_dirty_bytes: AtomicU64,
    cached_host_free_bytes: AtomicU64,
    last_statvfs_ns: AtomicI64,
    bytes_written_since_statvfs: AtomicU64,
    statvfs_polls: AtomicU64,
    evict_notify: Arc<Notify>,
    /// Coalescing flag deduplicating bursty `Evictor` wakeups while a wakeup is already pending.
    evictor_wakeup_pending: AtomicBool,
    write_admit_lock: Mutex<()>,
}

/// RAII reservation of `dirty_bytes` in [`SpaceManager`], acquired atomically during write
/// admission so concurrent writers cannot race past `cache_max_bytes` or `host_free_floor_bytes`.
///
/// Call [`DirtyReservation::commit`] with the exact net dirty-byte delta after the write succeeds;
/// dropping an uncommitted reservation releases all reserved bytes automatically.
#[must_use]
pub struct DirtyReservation {
    space_manager: Arc<SpaceManager>,
    reserved: u64,
}

impl std::fmt::Debug for DirtyReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirtyReservation")
            .field("reserved", &self.reserved)
            .finish()
    }
}

impl DirtyReservation {
    /// Finalize this reservation with `actual_dirty` bytes written, reconciling any difference
    /// against the reserved amount and updating amortized `statvfs` / async eviction wake-ups.
    pub fn commit(mut self, actual_dirty: u64) {
        let reserved = self.reserved;
        self.reserved = 0;
        if reserved > 0 {
            saturating_sub_atomic(&self.space_manager.reserved_dirty_bytes, reserved);
        }
        if actual_dirty < reserved {
            self.space_manager.sub_dirty(reserved - actual_dirty);
        } else if actual_dirty > reserved {
            self.space_manager
                .dirty_bytes
                .fetch_add(actual_dirty - reserved, Ordering::Relaxed);
        }
        if actual_dirty > 0 {
            self.space_manager.refresh_host_free_if_due(actual_dirty);
            self.space_manager.maybe_notify_evictor();
        }
    }
}

impl Drop for DirtyReservation {
    fn drop(&mut self) {
        if self.reserved > 0 {
            saturating_sub_atomic(&self.space_manager.reserved_dirty_bytes, self.reserved);
            self.space_manager.sub_dirty(self.reserved);
            self.reserved = 0;
        }
    }
}

impl std::fmt::Debug for SpaceManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceManager")
            .field("config", &self.config)
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl SpaceManager {
    /// Construct a [`SpaceManager`] initialized accurately from `local.db` + `work/` on mount.
    pub fn from_local_cache(
        local_cache: &LocalCache,
        clock: Arc<dyn Clock>,
        config: SpaceManagerConfig,
    ) -> Result<Self, VfsError> {
        let (clean_unpinned, clean_pinned, dirty_chunks) = local_cache.local_chunk_byte_totals()?;
        let work_bytes = compute_work_dir_bytes(local_cache)?;
        let now_ns = clock.now_ns();
        let initial_host_free = probe_host_free(&config, local_cache.data_dir());

        Ok(Self {
            data_dir: local_cache.data_dir().to_path_buf(),
            clock,
            config,
            clean_unpinned_bytes: AtomicU64::new(clean_unpinned),
            clean_pinned_bytes: AtomicU64::new(clean_pinned),
            dirty_bytes: AtomicU64::new(dirty_chunks.saturating_add(work_bytes)),
            reserved_dirty_bytes: AtomicU64::new(0),
            cached_host_free_bytes: AtomicU64::new(initial_host_free),
            last_statvfs_ns: AtomicI64::new(now_ns),
            bytes_written_since_statvfs: AtomicU64::new(0),
            statvfs_polls: AtomicU64::new(1),
            evict_notify: Arc::new(Notify::new()),
            evictor_wakeup_pending: AtomicBool::new(false),
            write_admit_lock: Mutex::new(()),
        })
    }

    /// Re-synchronize byte counters (`clean_unpinned_bytes`, `clean_pinned_bytes`, `dirty_bytes`)
    /// from `local.db` + `work/` after deferred startup crash recovery completes.
    pub fn refresh_from_local_cache(&self, local_cache: &LocalCache) -> Result<(), VfsError> {
        let (clean_unpinned, clean_pinned, dirty_chunks) = local_cache.local_chunk_byte_totals()?;
        let work_bytes = compute_work_dir_bytes(local_cache)?;
        self.clean_unpinned_bytes
            .store(clean_unpinned, Ordering::Relaxed);
        self.clean_pinned_bytes
            .store(clean_pinned, Ordering::Relaxed);
        self.dirty_bytes
            .store(dirty_chunks.saturating_add(work_bytes), Ordering::Relaxed);
        Ok(())
    }

    pub fn config(&self) -> &SpaceManagerConfig {
        &self.config
    }

    pub fn evict_notify(&self) -> &Arc<Notify> {
        &self.evict_notify
    }

    /// Wake the background `Evictor`, coalescing duplicate wakeups while one is already pending.
    pub fn notify_evictor(&self) {
        if !self.evictor_wakeup_pending.swap(true, Ordering::SeqCst) {
            self.evict_notify.notify_one();
        }
    }

    /// Clear the wakeup coalescing flag BEFORE starting an eviction/access-flush pass so any
    /// write arriving while `Evictor` is executing re-arms `evict_notify` without losing a wakeup.
    pub(crate) fn clear_evictor_wakeup_pending(&self) {
        self.evictor_wakeup_pending.swap(false, Ordering::SeqCst);
    }

    pub fn clean_unpinned_bytes(&self) -> u64 {
        self.clean_unpinned_bytes.load(Ordering::Relaxed)
    }

    pub fn clean_pinned_bytes(&self) -> u64 {
        self.clean_pinned_bytes.load(Ordering::Relaxed)
    }

    pub fn dirty_bytes(&self) -> u64 {
        self.dirty_bytes.load(Ordering::Relaxed)
    }

    pub fn reserved_dirty_bytes(&self) -> u64 {
        self.reserved_dirty_bytes.load(Ordering::Relaxed)
    }

    /// Host free bytes discounted by in-flight `reserved_dirty_bytes` not yet visible to `statvfs`.
    fn effective_host_free_bytes(&self) -> u64 {
        self.cached_host_free_bytes()
            .saturating_sub(self.reserved_dirty_bytes())
    }

    pub fn total_cache_bytes(&self) -> u64 {
        self.clean_unpinned_bytes()
            .saturating_add(self.clean_pinned_bytes())
            .saturating_add(self.dirty_bytes())
    }

    pub fn cached_host_free_bytes(&self) -> u64 {
        self.cached_host_free_bytes.load(Ordering::Relaxed)
    }

    pub fn statvfs_polls(&self) -> u64 {
        self.statvfs_polls.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> SpaceSnapshot {
        let clean_unpinned = self.clean_unpinned_bytes();
        let clean_pinned = self.clean_pinned_bytes();
        let dirty = self.dirty_bytes();
        SpaceSnapshot {
            clean_unpinned_bytes: clean_unpinned,
            clean_pinned_bytes: clean_pinned,
            dirty_bytes: dirty,
            total_cache_bytes: clean_unpinned
                .saturating_add(clean_pinned)
                .saturating_add(dirty),
            host_free_bytes: self.cached_host_free_bytes(),
        }
    }

    /// `90%` of `cache_max_bytes` (using `u128` to avoid overflow near `u64::MAX`).
    pub const fn async_trigger_bytes(&self) -> u64 {
        ((self.config.cache_max_bytes as u128 * ASYNC_EVICT_TRIGGER_PCT as u128) / 100) as u64
    }

    /// `80%` of `cache_max_bytes` (using `u128` to avoid overflow near `u64::MAX`).
    pub const fn async_target_bytes(&self) -> u64 {
        ((self.config.cache_max_bytes as u128 * ASYNC_EVICT_TARGET_PCT as u128) / 100) as u64
    }

    /// `98%` of `cache_max_bytes` (using `u128` to avoid overflow near `u64::MAX`).
    pub const fn sync_trigger_bytes(&self) -> u64 {
        ((self.config.cache_max_bytes as u128 * SYNC_RECLAIM_TRIGGER_PCT as u128) / 100) as u64
    }

    /// Refresh `cached_host_free_bytes` if the amortized time or byte-written threshold has elapsed.
    ///
    /// Normal cadence: `1s` or `32 MiB` written.
    /// Tightened cadence (within `2 GiB` of `host_free_floor_bytes`): `100 ms` or `4 MiB` written.
    pub fn refresh_host_free_if_due(&self, newly_written_bytes: u64) -> u64 {
        let prev_written = self
            .bytes_written_since_statvfs
            .fetch_add(newly_written_bytes, Ordering::Relaxed);
        let acc_written = prev_written.saturating_add(newly_written_bytes);

        let current_free = self.cached_host_free_bytes.load(Ordering::Relaxed);
        let near_floor = current_free
            <= self
                .config
                .host_free_floor_bytes
                .saturating_add(NEAR_FLOOR_MARGIN_BYTES);

        let (interval_ns, byte_threshold) = if near_floor {
            (STATVFS_TIGHT_INTERVAL_NS, STATVFS_TIGHT_BYTES)
        } else {
            (STATVFS_NORMAL_INTERVAL_NS, STATVFS_NORMAL_BYTES)
        };

        let now_ns = self.clock.now_ns();
        let last_ns = self.last_statvfs_ns.load(Ordering::Relaxed);
        let time_due = now_ns.saturating_sub(last_ns) >= interval_ns;
        let bytes_due = acc_written >= byte_threshold;

        if time_due || bytes_due {
            self.force_refresh_host_free()
        } else {
            current_free
        }
    }

    /// Immediately probe host free space via `statvfs` (or test override) and update the cache.
    pub fn force_refresh_host_free(&self) -> u64 {
        let now_ns = self.clock.now_ns();
        let free = probe_host_free(&self.config, &self.data_dir);
        self.cached_host_free_bytes.store(free, Ordering::Relaxed);
        self.last_statvfs_ns.store(now_ns, Ordering::Relaxed);
        self.bytes_written_since_statvfs.store(0, Ordering::Relaxed);
        self.statvfs_polls.fetch_add(1, Ordering::Relaxed);
        free
    }

    /// Returns `true` if async eviction should run (`total_cache >= 90%` OR
    /// `host_free <= host_free_floor_bytes + 512 MiB`).
    pub fn needs_async_eviction(&self) -> bool {
        self.needs_async_eviction_with(0)
    }

    /// Returns `true` if admitting `additional_bytes` crosses the async eviction watermark.
    pub fn needs_async_eviction_with(&self, additional_bytes: u64) -> bool {
        self.needs_async_eviction_with_free(additional_bytes, self.cached_host_free_bytes())
    }

    fn needs_async_eviction_with_free(&self, additional_bytes: u64, cached_host_free: u64) -> bool {
        let projected_total = self.total_cache_bytes().saturating_add(additional_bytes);
        let host_free = cached_host_free.saturating_sub(additional_bytes);
        let host_trigger = self
            .config
            .host_free_floor_bytes
            .saturating_add(ASYNC_HOST_FLOOR_MARGIN_BYTES);
        projected_total >= self.async_trigger_bytes() || host_free <= host_trigger
    }

    /// Bytes to evict during an async pass to return to `80%` of `cache_max_bytes` AND
    /// `host_free >= host_free_floor_bytes + 1 GiB`.
    pub fn async_evict_bytes_needed(&self) -> u64 {
        let total = self.total_cache_bytes();
        let host_free = self.force_refresh_host_free();
        let cache_excess = total.saturating_sub(self.async_target_bytes());
        let host_target = self
            .config
            .host_free_floor_bytes
            .saturating_add(ASYNC_HOST_TARGET_MARGIN_BYTES);
        let host_excess = host_target.saturating_sub(host_free);
        cache_excess.max(host_excess)
    }

    /// Returns `true` if admitting `additional_bytes` hits the sync reclaim watermark
    /// (`total_cache >= 98%` OR `host_free <= host_free_floor_bytes`).
    pub fn needs_sync_reclaim(&self, additional_bytes: u64) -> bool {
        self.needs_sync_reclaim_with_free(additional_bytes, self.effective_host_free_bytes())
    }

    fn needs_sync_reclaim_with_free(
        &self,
        additional_bytes: u64,
        effective_host_free: u64,
    ) -> bool {
        let projected_total = self.total_cache_bytes().saturating_add(additional_bytes);
        let host_free = effective_host_free.saturating_sub(additional_bytes);
        projected_total >= self.sync_trigger_bytes()
            || host_free <= self.config.host_free_floor_bytes
    }

    /// Bytes that synchronous LRU eviction should attempt to reclaim to make headroom for
    /// `additional_bytes` (aiming down to `80%` / `floor + 1 GiB`, or at minimum fitting
    /// `additional_bytes` below `cache_max_bytes` and above `host_free_floor_bytes`).
    ///
    /// Reuses the current `cached_host_free_bytes` reading (callers refresh once beforehand via
    /// [`Self::refresh_host_free_if_due`] or [`Self::force_refresh_host_free`]).
    pub fn sync_reclaim_bytes_needed(&self, additional_bytes: u64) -> u64 {
        self.sync_reclaim_bytes_needed_with_free(additional_bytes, self.effective_host_free_bytes())
    }

    fn sync_reclaim_bytes_needed_with_free(
        &self,
        additional_bytes: u64,
        effective_host_free: u64,
    ) -> u64 {
        let projected_total = self.total_cache_bytes().saturating_add(additional_bytes);

        let cache_need = projected_total.saturating_sub(self.async_target_bytes());
        let host_target = self
            .config
            .host_free_floor_bytes
            .saturating_add(ASYNC_HOST_TARGET_MARGIN_BYTES);
        // Use u128 so `additional_bytes > effective_host_free` never saturates away the deficit.
        let required_floor =
            u128::from(self.config.host_free_floor_bytes) + u128::from(additional_bytes);
        let host_need = if u128::from(effective_host_free) <= required_floor {
            let desired_free = u128::from(host_target) + u128::from(additional_bytes);
            desired_free
                .saturating_sub(u128::from(effective_host_free))
                .min(u128::from(u64::MAX)) as u64
        } else {
            0
        };
        cache_need.max(host_need)
    }

    /// Returns `true` if host free space is currently at or below `host_free_floor_bytes + 512 MiB`.
    pub fn is_under_host_floor_pressure(&self) -> bool {
        let host_free = self.cached_host_free_bytes();
        let host_trigger = self
            .config
            .host_free_floor_bytes
            .saturating_add(ASYNC_HOST_FLOOR_MARGIN_BYTES);
        host_free <= host_trigger
    }

    /// Record bytes written to inline payloads so amortized `statvfs` advances on inline writes too.
    pub fn record_inline_write_bytes(&self, bytes: u64) {
        if bytes > 0 {
            self.refresh_host_free_if_due(bytes);
        }
    }

    /// Returns `true` if `additional_bytes` can be admitted without violating `cache_max_bytes`
    /// or `host_free_floor_bytes`.
    pub fn can_admit(&self, additional_bytes: u64) -> bool {
        self.can_admit_with_free(additional_bytes, self.effective_host_free_bytes())
    }

    fn can_admit_with_free(&self, additional_bytes: u64, effective_host_free: u64) -> bool {
        if additional_bytes == 0 {
            return true;
        }
        let projected_total = self.total_cache_bytes().saturating_add(additional_bytes);
        if projected_total > self.config.cache_max_bytes {
            return false;
        }
        self.can_admit_host_floor_with_free(additional_bytes, effective_host_free)
    }

    /// Returns `true` if `additional_bytes` can be admitted without violating the host
    /// filesystem free-space safety floor (`host_free_floor_bytes`, ADR-0007), ignoring
    /// `cache_max_bytes`. Used by seal-time base-`Chunk` hydration so dirty staged files can
    /// seal and pack instead of livelocking on `VfsError::NoSpace`.
    pub fn can_admit_host_floor(&self, additional_bytes: u64) -> bool {
        self.can_admit_host_floor_with_free(additional_bytes, self.effective_host_free_bytes())
    }

    fn can_admit_host_floor_with_free(
        &self,
        additional_bytes: u64,
        effective_host_free: u64,
    ) -> bool {
        if additional_bytes == 0 {
            return true;
        }
        if effective_host_free <= self.config.host_free_floor_bytes {
            return false;
        }
        u128::from(effective_host_free)
            >= u128::from(self.config.host_free_floor_bytes) + u128::from(additional_bytes)
    }

    /// Atomically enforce dual-guard write admission and reserve `additional_bytes` in
    /// `dirty_bytes` under `write_admit_lock` so concurrent writers cannot race past
    /// `cache_max_bytes` or `host_free_floor_bytes`.
    ///
    /// Probes host free space at most once on admission (reusing the cached/refreshed reading
    /// across `needs_sync_reclaim`, `sync_reclaim_bytes_needed`, `can_admit`, and async watermark
    /// checks) and avoids duplicate post-reclaim `statvfs` probes when `reclaim_fn` already
    /// refreshed or host free space is not constraining.
    pub fn admit_and_reserve_dirty<F>(
        self: &Arc<Self>,
        additional_bytes: u64,
        reclaim_fn: F,
    ) -> Result<DirtyReservation, VfsError>
    where
        F: FnOnce(u64) -> Result<(), VfsError>,
    {
        if additional_bytes == 0 {
            return Ok(DirtyReservation {
                space_manager: Arc::clone(self),
                reserved: 0,
            });
        }

        let _admit_guard = self.write_admit_lock.lock();
        let polls_at_entry = self.statvfs_polls();
        let mut host_free = self.refresh_host_free_if_due(0);
        let effective_free = host_free.saturating_sub(self.reserved_dirty_bytes());

        if self.needs_sync_reclaim_with_free(additional_bytes, effective_free) {
            let needed = self.sync_reclaim_bytes_needed_with_free(additional_bytes, effective_free);
            let polls_before_reclaim = self.statvfs_polls();
            let total_before_reclaim = self.total_cache_bytes();
            if needed > 0 {
                reclaim_fn(needed)?;
            }
            if self.statvfs_polls() != polls_before_reclaim {
                // `reclaim_fn` (e.g. `Evictor`) already refreshed host free space after freeing.
                host_free = self.cached_host_free_bytes();
            } else {
                let post_effective = host_free.saturating_sub(self.reserved_dirty_bytes());
                let host_still_short =
                    !self.can_admit_host_floor_with_free(additional_bytes, post_effective);
                if host_still_short
                    && (self.statvfs_polls() == polls_at_entry
                        || self.total_cache_bytes() < total_before_reclaim)
                {
                    host_free = self.force_refresh_host_free();
                }
            }
            let final_effective = host_free.saturating_sub(self.reserved_dirty_bytes());
            if !self.can_admit_with_free(additional_bytes, final_effective) {
                return Err(VfsError::NoSpace);
            }
        } else {
            if !self.can_admit_with_free(additional_bytes, effective_free) {
                if !self.can_admit_host_floor_with_free(additional_bytes, effective_free)
                    && self.statvfs_polls() == polls_at_entry
                {
                    host_free = self.force_refresh_host_free();
                    let refreshed_effective = host_free.saturating_sub(self.reserved_dirty_bytes());
                    if !self.can_admit_with_free(additional_bytes, refreshed_effective) {
                        return Err(VfsError::NoSpace);
                    }
                } else {
                    return Err(VfsError::NoSpace);
                }
            }
            if self.needs_async_eviction_with_free(additional_bytes, host_free) {
                self.notify_evictor();
            }
        }

        self.dirty_bytes
            .fetch_add(additional_bytes, Ordering::Relaxed);
        self.reserved_dirty_bytes
            .fetch_add(additional_bytes, Ordering::Relaxed);
        Ok(DirtyReservation {
            space_manager: Arc::clone(self),
            reserved: additional_bytes,
        })
    }

    /// Returns `true` if background sequential prefetch is allowed (cache `< 80%` and
    /// host free space safely above `host_free_floor_bytes + 512 MiB`).
    pub fn should_allow_prefetch(&self) -> bool {
        let total = self.total_cache_bytes();
        let host_free = self.cached_host_free_bytes();
        let host_trigger = self
            .config
            .host_free_floor_bytes
            .saturating_add(ASYNC_HOST_FLOOR_MARGIN_BYTES);
        total < self.async_target_bytes() && host_free > host_trigger
    }

    /// Wake the async evictor if the `90%` / `floor + 512 MiB` watermark is crossed.
    pub fn maybe_notify_evictor(&self) {
        if self.needs_async_eviction() {
            self.notify_evictor();
        }
    }

    pub fn add_dirty(&self, bytes: u64) {
        if bytes > 0 {
            self.dirty_bytes.fetch_add(bytes, Ordering::Relaxed);
            self.refresh_host_free_if_due(bytes);
            self.maybe_notify_evictor();
        }
    }

    pub fn sub_dirty(&self, bytes: u64) {
        if bytes > 0 {
            saturating_sub_atomic(&self.dirty_bytes, bytes);
        }
    }

    pub fn add_clean(&self, bytes: u64, is_pinned: bool) {
        if bytes > 0 {
            if is_pinned {
                self.clean_pinned_bytes.fetch_add(bytes, Ordering::Relaxed);
            } else {
                self.clean_unpinned_bytes
                    .fetch_add(bytes, Ordering::Relaxed);
            }
            self.refresh_host_free_if_due(bytes);
            self.maybe_notify_evictor();
        }
    }

    pub fn sub_clean(&self, bytes: u64, is_pinned: bool) {
        if bytes > 0 {
            if is_pinned {
                saturating_sub_atomic(&self.clean_pinned_bytes, bytes);
            } else {
                saturating_sub_atomic(&self.clean_unpinned_bytes, bytes);
            }
        }
    }

    /// Move `bytes` from `dirty_bytes` to clean (`clean_pinned_bytes` or `clean_unpinned_bytes`).
    pub fn transition_dirty_to_clean(&self, bytes: u64, is_pinned: bool) {
        if bytes == 0 {
            return;
        }
        saturating_sub_atomic(&self.dirty_bytes, bytes);
        if is_pinned {
            self.clean_pinned_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.clean_unpinned_bytes
                .fetch_add(bytes, Ordering::Relaxed);
            // Newly clean unpinned bytes may now be evictable if cache is above watermark.
            self.maybe_notify_evictor();
        }
    }

    /// Move `bytes` from clean (`clean_pinned_bytes` or `clean_unpinned_bytes`) to `dirty_bytes`.
    pub fn transition_clean_to_dirty(&self, bytes: u64, is_pinned: bool) {
        if bytes == 0 {
            return;
        }
        if is_pinned {
            saturating_sub_atomic(&self.clean_pinned_bytes, bytes);
        } else {
            saturating_sub_atomic(&self.clean_unpinned_bytes, bytes);
        }
        self.dirty_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Move `bytes` between `clean_unpinned_bytes` and `clean_pinned_bytes`.
    pub fn transition_clean_pin(&self, bytes: u64, now_pinned: bool) {
        if bytes == 0 {
            return;
        }
        if now_pinned {
            saturating_sub_atomic(&self.clean_unpinned_bytes, bytes);
            self.clean_pinned_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            saturating_sub_atomic(&self.clean_pinned_bytes, bytes);
            self.clean_unpinned_bytes
                .fetch_add(bytes, Ordering::Relaxed);
            // Newly unpinned bytes may now be evictable if cache is above watermark.
            self.maybe_notify_evictor();
        }
    }
}

fn saturating_sub_atomic(counter: &AtomicU64, delta: u64) {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(delta);
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

fn probe_host_free(config: &SpaceManagerConfig, data_dir: &Path) -> u64 {
    if let Some(ref override_fn) = config.host_free_bytes_override {
        return override_fn();
    }
    query_host_fs_space(data_dir)
        .map(|(_, avail)| avail)
        .unwrap_or(u64::MAX)
}

fn compute_work_dir_bytes(local_cache: &LocalCache) -> Result<u64, VfsError> {
    let mut accounted_files = std::collections::HashSet::new();
    let mut total = 0u64;

    // Prefer persisted `stage_meta` dirty ranges so sparse working files do not over-count
    // unallocated holes as dirty disk usage.
    for row in local_cache.list_active_write_files()? {
        let path = local_cache.work_file_path(row.inode);
        if !path.exists() {
            continue;
        }
        accounted_files.insert(path.clone());
        if let Some(ref json) = row.stage_meta
            && let Ok(meta) = serde_json::from_str::<StageMeta>(json)
        {
            let dirty: u64 = meta
                .dirty_ranges
                .iter()
                .map(|(s, e)| e.saturating_sub(*s))
                .sum();
            total = total.saturating_add(dirty);
            continue;
        }
        if let Ok(md) = fs::metadata(&path) {
            total = total.saturating_add(md.blocks().saturating_mul(512));
        }
    }

    if let Ok(entries) = fs::read_dir(local_cache.work_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if accounted_files.contains(&path) {
                continue;
            }
            if let Ok(md) = entry.metadata()
                && md.is_file()
            {
                // Use allocated 512-byte disk blocks rather than logical sparse `md.len()`.
                total = total.saturating_add(md.blocks().saturating_mul(512));
            }
        }
    }
    Ok(total)
}

/// Query `(total_bytes, available_bytes)` for the host filesystem containing `path`.
pub fn query_host_fs_space(path: &Path) -> Option<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is a valid writable `statvfs`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &raw mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let total = (stat.f_blocks as u64).saturating_mul(block_size);
    #[allow(clippy::unnecessary_cast)]
    let avail = (stat.f_bavail as u64).saturating_mul(block_size);
    Some((total, avail))
}

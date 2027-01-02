//! Concrete local POSIX `Vfs` engine backed by `meta.db`, 64-shard [`HotCache`],
//! content-addressed [`LocalCache`], per-inode [`StagingTable`], and local advisory [`LockManager`].

use std::collections::{HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use parking_lot::{Condvar, Mutex, RwLock};
use smallvec::SmallVec;
use tokio::sync::Notify;

use crate::circuit_breaker::CircuitBreaker;
use crate::clock::Clock;
use crate::crypto::{ChunkId, MasterKey, VolumeKeys};
use crate::evictor::Evictor;
use crate::hot_cache::HotCache;
use crate::hydrate::{HydrateBudgetMode, HydrateError, HydrateSettings, Hydrator};
use crate::local_cache::{
    ChunkLocalityHint, ChunkSyncMode, InFlightChunkGuard, LocalCache, pread_exact_into_read_buf,
};
use crate::locks::LockManager;
use crate::meta_store::{HandleHooks, MetaStore, WriteOp, WriteOutcome};
use crate::metrics::VolumeMetrics;
use crate::pin::{PinPropagator, spawn_background_pin_hydrate_uncached};
use crate::remote::RemoteStore;
use crate::space_manager::{DirtyReservation, SpaceManager, SpaceManagerConfig};
use crate::staging::{
    InodeStageGuard, InodeStageSlot, PendingInline, SealPlan, SealSnapshot, StagedFile,
    StagingTable, compute_sealed_extents_from_snapshot, compute_sealed_extents_with_hydrate,
    snapshot_needs_hydration,
};
use crate::vfs::{
    ByteRangeLock, CasePolicy, DEFAULT_VIRTUAL_CAPACITY_BYTES, DirEntry, DirEntryPlus, FileAttr,
    FileExtent, FileHandle, FlockKind, FlockOp, INLINE_MAX_BYTES, InodeId, LockOwner, NodeKind,
    OpenFlags, OpenResult, PrincipalId, ReadBuf, ReadIntoOutcome, ReadOutcome, SetAttr, StatFs,
    VFS_BLOCK_SIZE, VFS_MAX_NAME_LEN, VFS_PREFERRED_IO_SIZE, Vfs, VfsError, XattrFlags,
    fold_filename_cow, validate_filename_bytes, validate_xattr_name,
};

/// Single bounded `readdir` page returned by [`LocalVfs::readdir_page`] carrying the directory's
/// non-zero enumeration verifier and exact EOF state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaddirPage {
    pub entries: Vec<DirEntry>,
    pub verifier: u64,
    pub eof: bool,
}

/// Single entry in [`ReaddirPlusPage`] bundled with its `has_xattrs` flag for FSKit ABI
/// short-circuiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaddirPlusItem {
    pub entry: DirEntry,
    pub attr: FileAttr,
    pub has_xattrs: bool,
}

/// Single bounded `readdirplus` page returned by [`LocalVfs::readdirplus_page`] carrying the
/// directory's non-zero enumeration verifier and exact EOF state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaddirPlusPage {
    pub entries: Vec<ReaddirPlusItem>,
    pub verifier: u64,
    pub eof: bool,
}

#[inline]
fn dir_verifier(attr: &FileAttr) -> u64 {
    let raw = (attr.mtime_ns as u64) ^ attr.generation;
    if raw == 0 { 1 } else { raw }
}

/// Minimum interval (`1s`) between `last_activity_ns` atomic stores so high-frequency reads/writes
/// do not bounce the `AtomicI64` cache line across FUSE worker threads.
const ACTIVITY_UPDATE_THROTTLE_NS: i64 = 1_000_000_000;

/// Default sealing debounce after the last writable handle closes (`3s`, within DESIGN.md §5 `2–5s`).
pub const DEFAULT_SEAL_DEBOUNCE_NS: i64 = 3_000_000_000;

/// Poll interval for the background debounced sealer thread.
const SEALER_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Minimum retry backoff (`5s`) applied to `stage.seal_after_ns` after a sealing failure (for
/// example, while offline with an evicted base `Chunk`) so the background sealer does not
/// repeatedly hold `InodeStageSlot` locks every 250ms.
const SEAL_RETRY_MIN_BACKOFF_NS: i64 = 5_000_000_000;

#[derive(Debug, Clone, Copy)]
struct OpenHandleState {
    inode: InodeId,
    flags: OpenFlags,
    /// Set to `true` lazily on the handle's first non-unlock `flock` call so `release()` can
    /// bypass `LockManager` completely when the handle never acquired locks (`CS-06`).
    has_locks: bool,
}

#[derive(Debug, Clone, Copy)]
struct ReleasedHandle {
    inode: InodeId,
    should_sweep: bool,
    last_writer_closed: bool,
    no_open_handles: bool,
    has_locks: bool,
}

impl OpenHandleState {
    const fn is_writable(self) -> bool {
        self.flags.contains(OpenFlags::WRITE) || self.flags.contains(OpenFlags::APPEND)
    }
}

#[derive(Default)]
struct HandleTable {
    next_fh: u64,
    handles: HashMap<FileHandle, OpenHandleState>,
    inode_counts: HashMap<InodeId, usize>,
    /// Number of currently open writable handles per inode (suppresses sealing while `> 0`).
    write_counts: HashMap<InodeId, usize>,
    /// Inodes that reached `nlink == 0` while still open; swept when the final handle closes.
    pending_unlinks: HashSet<InodeId>,
    /// Inodes currently undergoing hard deletion inside the writer batch until after
    /// `COMMIT` + `HotCache` invalidation (or `ROLLBACK`).
    deleting_inodes: HashMap<InodeId, usize>,
    /// Brand-new regular-file inodes created by `op_create` that have not yet committed an
    /// inline payload or closed cleanly at 0 bytes; if staged `> 4 KiB`, `ever_committed` is
    /// set to `0` so crash recovery unlinks them rather than leaving a 0-byte shell.
    freshly_created: HashSet<InodeId>,
}

impl HandleTable {
    /// Reserve an open reference on `inode` for `open()`, rejecting inodes that already
    /// have an in-flight hard deletion in the SQLite writer batch.
    fn reserve_for_open(&mut self, inode: InodeId) -> Result<(), VfsError> {
        if self.deleting_inodes.contains_key(&inode) {
            return Err(VfsError::NotFound);
        }
        *self.inode_counts.entry(inode).or_insert(0) += 1;
        Ok(())
    }

    /// Reserve an open reference on `inode` from the writer thread during `create`.
    fn reserve_on_create(&mut self, inode: InodeId) {
        *self.inode_counts.entry(inode).or_insert(0) += 1;
    }

    /// Promote an existing reservation on `inode` into a concrete [`FileHandle`].
    fn promote_reservation(&mut self, inode: InodeId, flags: OpenFlags) -> FileHandle {
        self.next_fh = self.next_fh.wrapping_add(1).max(1);
        let fh = FileHandle(self.next_fh);
        let state = OpenHandleState {
            inode,
            flags,
            has_locks: false,
        };
        if state.is_writable() {
            *self.write_counts.entry(inode).or_insert(0) += 1;
        }
        self.handles.insert(fh, state);
        fh
    }

    /// Release an unpromoted reservation; returns `true` if the inode must now be swept.
    fn release_reservation(&mut self, inode: InodeId) -> bool {
        if let Some(count) = self.inode_counts.get_mut(&inode) {
            *count -= 1;
            if *count == 0 {
                self.inode_counts.remove(&inode);
                return self.pending_unlinks.remove(&inode);
            }
            false
        } else {
            self.pending_unlinks.remove(&inode)
        }
    }

    fn get(&self, fh: FileHandle) -> Option<OpenHandleState> {
        self.handles.get(&fh).copied()
    }

    fn get_mut(&mut self, fh: FileHandle) -> Option<&mut OpenHandleState> {
        self.handles.get_mut(&fh)
    }

    fn has_writable_handles(&self, inode: InodeId) -> bool {
        self.write_counts.get(&inode).copied().unwrap_or(0) > 0
    }

    fn is_pending_unlink(&self, inode: InodeId) -> bool {
        self.pending_unlinks.contains(&inode)
    }

    /// Downgrade an open handle to read-only by stripping `WRITE | APPEND` and decrementing
    /// `write_counts[inode]` without decrementing `inode_counts[inode]` (preserving readability
    /// for open-unlinked `nlink == 0` files). Returns `(inode, last_writer_closed)`.
    fn downgrade_readonly(&mut self, fh: FileHandle) -> Result<(InodeId, bool), VfsError> {
        let state = self.handles.get_mut(&fh).ok_or(VfsError::BadFileHandle)?;
        let inode = state.inode;
        let was_writable = state.is_writable();
        let stripped = state.flags.bits() & !(OpenFlags::WRITE.bits() | OpenFlags::APPEND.bits());
        state.flags = OpenFlags(stripped | OpenFlags::READ.bits());

        let mut last_writer_closed = false;
        if was_writable && let Some(wc) = self.write_counts.get_mut(&inode) {
            *wc -= 1;
            if *wc == 0 {
                self.write_counts.remove(&inode);
                last_writer_closed = true;
            }
        }
        Ok((inode, last_writer_closed))
    }

    /// Release `fh`; returns metadata needed for sweep, sealing, and lock teardown.
    fn release(&mut self, fh: FileHandle) -> Option<ReleasedHandle> {
        let state = self.handles.remove(&fh)?;
        let mut last_writer_closed = false;
        if state.is_writable()
            && let Some(wc) = self.write_counts.get_mut(&state.inode)
        {
            *wc -= 1;
            if *wc == 0 {
                self.write_counts.remove(&state.inode);
                last_writer_closed = true;
            }
        }
        let should_sweep = self.release_reservation(state.inode);
        let no_open_handles = !self.inode_counts.contains_key(&state.inode);
        Some(ReleasedHandle {
            inode: state.inode,
            should_sweep,
            last_writer_closed,
            no_open_handles,
            has_locks: state.has_locks,
        })
    }

    /// Atomically checks whether `inode` has open handles/reservations; if so, marks it for
    /// sweep on final close. Otherwise marks it as in-flight deleting until the writer batch
    /// finishes `COMMIT` + `HotCache` invalidation (or `ROLLBACK`).
    fn retain_if_open(&mut self, inode: InodeId) -> bool {
        if self.inode_counts.get(&inode).copied().unwrap_or(0) > 0 {
            self.pending_unlinks.insert(inode);
            true
        } else {
            *self.deleting_inodes.entry(inode).or_insert(0) += 1;
            false
        }
    }

    /// Clear one in-flight hard-deletion guard after `COMMIT` + cache invalidation (or rollback).
    fn finish_delete(&mut self, inode: InodeId) {
        if let Some(count) = self.deleting_inodes.get_mut(&inode) {
            *count -= 1;
            if *count == 0 {
                self.deleting_inodes.remove(&inode);
            }
        }
    }

    fn mark_freshly_created(&mut self, inode: InodeId) {
        self.freshly_created.insert(inode);
    }

    fn is_freshly_created(&self, inode: InodeId) -> bool {
        self.freshly_created.contains(&inode)
    }

    fn clear_freshly_created(&mut self, inode: InodeId) {
        self.freshly_created.remove(&inode);
    }
}

struct SealerShared {
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    staging: Arc<StagingTable>,
    handles: Arc<RwLock<HandleTable>>,
    hydrator: Arc<RwLock<Option<Arc<Hydrator>>>>,
    keys: Arc<VolumeKeys>,
    clock: Arc<dyn Clock>,
    seal_debounce_ns: i64,
    shutdown: Mutex<bool>,
    cvar: Condvar,
}

/// Local POSIX VFS implementation for `bottomless-core`.
pub struct LocalVfs {
    meta: Arc<MetaStore>,
    local_cache: Arc<LocalCache>,
    staging: Arc<StagingTable>,
    locks: LockManager,
    clock: Arc<dyn Clock>,
    handles: Arc<RwLock<HandleTable>>,
    space_manager: RwLock<Option<Arc<SpaceManager>>>,
    evictor: Arc<RwLock<Option<Arc<Evictor>>>>,
    hydrator: Arc<RwLock<Option<Arc<Hydrator>>>>,
    pin_wake_notify: Arc<Notify>,
    deferred_pin_hydrates: Arc<Mutex<Vec<ChunkId>>>,
    pin_propagator: RwLock<Option<Arc<PinPropagator>>>,
    remote_runtime_handle: Mutex<Option<tokio::runtime::Handle>>,
    seal_debounce_ns: i64,
    virtual_capacity_bytes: u64,
    sealer_shared: Arc<SealerShared>,
    sealer_thread: Option<JoinHandle<()>>,
    last_activity_ns: AtomicI64,
    local_cache_hook_errors: Arc<AtomicU64>,
    metrics: Arc<VolumeMetrics>,
}

impl std::fmt::Debug for LocalVfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVfs")
            .field("case_policy", &self.meta.case_policy())
            .field("seal_debounce_ns", &self.seal_debounce_ns)
            .finish_non_exhaustive()
    }
}

impl Drop for LocalVfs {
    fn drop(&mut self) {
        *self.sealer_shared.shutdown.lock() = true;
        self.sealer_shared.cvar.notify_all();
        if let Some(handle) = self.sealer_thread.take() {
            let _ = handle.join();
        }
    }
}

impl LocalVfs {
    /// Convenience/test constructor opening a Volume's `meta.db` in `data_dir` with a
    /// deterministic all-zero [`MasterKey`] derived against `volume_meta.volume_id`.
    ///
    /// **Production encrypted mounts MUST use [`LocalVfs::open_with_keys`] (or
    /// [`LocalVfs::open_with_config`]) with keys loaded from [`crate::keystore::KeyStore`].**
    pub fn open(data_dir: &Path, clock: Arc<dyn Clock>) -> Result<Self, VfsError> {
        let meta_conn = crate::db::open_meta_db(&data_dir.join("meta.db"))
            .map_err(|e| VfsError::Io(e.to_string()))?;
        let volume_id_str: String = meta_conn
            .query_row("SELECT volume_id FROM volume_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(|e| VfsError::Io(format!("sqlite error: {e}")))?;
        drop(meta_conn);
        let volume_id = volume_id_str
            .parse::<crate::crypto::VolumeId>()
            .map_err(|e| VfsError::Io(format!("invalid volume_id: {e}")))?;
        let default_key = MasterKey::from_bytes([0u8; 32]);
        let keys = VolumeKeys::derive(&default_key, &volume_id);
        Self::open_with_keys(data_dir, keys, clock)
    }

    /// Open a Volume with explicit [`VolumeKeys`] and the default `3s` sealing debounce.
    pub fn open_with_keys(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, VfsError> {
        Self::open_with_config(data_dir, keys, clock, DEFAULT_SEAL_DEBOUNCE_NS)
    }

    /// Open a Volume with explicit [`VolumeKeys`] and configurable sealing debounce (`ns`).
    ///
    /// Performs mount-time crash recovery: sweeps `tmp/`, sweeps orphaned `nlink == 0` inodes,
    /// and seals any surviving live `work/<inode>.dat` working files.
    pub fn open_with_config(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
    ) -> Result<Self, VfsError> {
        Self::open_with_config_and_metrics(
            data_dir,
            keys,
            clock,
            seal_debounce_ns,
            Arc::new(VolumeMetrics::new()),
        )
    }

    /// Open a Volume with explicit [`VolumeKeys`], configurable sealing debounce (`ns`), and a
    /// shared [`VolumeMetrics`] handle.
    pub fn open_with_config_and_metrics(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
        metrics: Arc<VolumeMetrics>,
    ) -> Result<Self, VfsError> {
        Self::open_with_config_and_metrics_inner(
            data_dir,
            keys,
            clock,
            seal_debounce_ns,
            metrics,
            true,
        )
    }

    fn open_with_config_and_metrics_inner(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
        metrics: Arc<VolumeMetrics>,
        run_recovery: bool,
    ) -> Result<Self, VfsError> {
        let now_ns = clock.now_ns();
        let local_cache = Arc::new(LocalCache::open_with_metrics(
            data_dir,
            now_ns,
            metrics.clone(),
        )?);
        // DESIGN.md §8: detect unexpected WAL salt/frame regression BEFORE `MetaStore::open`
        // or mount-time crash recovery writes anything to `meta.db-wal`.
        crate::replicator::check_startup_wal_divergence(data_dir, &local_cache)?;
        let cache = Arc::new(HotCache::with_metrics(metrics.clone()));
        let handles = Arc::new(RwLock::new(HandleTable::default()));
        let staging = Arc::new(StagingTable::new());
        let evictor: Arc<RwLock<Option<Arc<Evictor>>>> = Arc::new(RwLock::new(None));
        let hydrator: Arc<RwLock<Option<Arc<Hydrator>>>> = Arc::new(RwLock::new(None));
        let pin_wake_notify = Arc::new(Notify::new());
        let deferred_pin_hydrates: Arc<Mutex<Vec<ChunkId>>> = Arc::new(Mutex::new(Vec::new()));
        let local_cache_hook_errors = Arc::new(AtomicU64::new(0));

        let h_retain = handles.clone();
        let h_finish_del = handles.clone();
        let h_reserve = handles.clone();
        let h_cancel = handles.clone();
        let lc_dead = local_cache.clone();
        let lc_sync = local_cache.clone();
        let lc_pins = local_cache.clone();
        let hook_err_dead = local_cache_hook_errors.clone();
        let hook_err_sync = local_cache_hook_errors.clone();
        let hook_err_pins = local_cache_hook_errors.clone();
        let ev_for_pins = evictor.clone();
        let hyd_for_pins = hydrator.clone();
        let deferred_for_pins = deferred_pin_hydrates.clone();
        let notify_for_pins = pin_wake_notify.clone();
        let ev_for_state = evictor.clone();
        let hyd_for_state = hydrator.clone();
        let deferred_for_state = deferred_pin_hydrates.clone();
        let notify_for_state = pin_wake_notify.clone();
        let handle_hooks = HandleHooks {
            retain_if_open: Arc::new(move |inode| h_retain.write().retain_if_open(inode)),
            finish_delete: Arc::new(move |inode| h_finish_del.write().finish_delete(inode)),
            reserve_on_create: Arc::new(move |inode| h_reserve.write().reserve_on_create(inode)),
            cancel_reservation: Arc::new(move |inode| {
                let _ = h_cancel.write().release_reservation(inode);
            }),
            on_dead_dirty_chunks: Arc::new(move |dead| {
                run_local_cache_hook("on_dead_dirty_chunks", &lc_dead, &hook_err_dead, || {
                    lc_dead.delete_chunks(&dead)
                });
            }),
            on_chunk_states_changed: Arc::new(move |dirty, clean, sync_now_ns| {
                run_local_cache_hook("on_chunk_states_changed", &lc_sync, &hook_err_sync, || {
                    lc_sync.sync_chunk_states(&dirty, &clean, sync_now_ns)
                });
            }),
            on_chunk_pins_changed: Arc::new(move |newly_pinned, newly_unpinned| {
                let evicted =
                    run_local_cache_hook("on_chunk_pins_changed", &lc_pins, &hook_err_pins, || {
                        lc_pins.sync_chunk_pin_states(&newly_pinned, &newly_unpinned)
                    })
                    .map(|outcome| outcome.newly_pinned_uncached)
                    .unwrap_or(newly_pinned);
                if !evicted.is_empty() {
                    let is_paused = ev_for_pins
                        .read()
                        .as_ref()
                        .is_some_and(|ev| ev.is_paused_for_pin_propagation());
                    if !is_paused
                        && let Some(ref hyd) = *hyd_for_pins.read()
                        && spawn_background_pin_hydrate_uncached(hyd, evicted.clone()) > 0
                    {
                        return;
                    }
                    deferred_for_pins.lock().extend(evicted);
                    notify_for_pins.notify_one();
                }
            }),
            on_pending_pin_state_changed: Arc::new(move |has_any, has_positive| {
                if let Some(ref ev) = *ev_for_state.read() {
                    ev.set_paused_for_pin_propagation(has_positive);
                }
                if !has_positive {
                    let hyd_opt = hyd_for_state.read().clone();
                    let can_spawn = hyd_opt.as_ref().is_some_and(|h| {
                        h.runtime_handle().is_some()
                            || tokio::runtime::Handle::try_current().is_ok()
                    });
                    if can_spawn {
                        let queued = {
                            let mut q = deferred_for_state.lock();
                            if q.is_empty() {
                                Vec::new()
                            } else {
                                std::mem::take(&mut *q)
                            }
                        };
                        if !queued.is_empty()
                            && let Some(ref hyd) = hyd_opt
                        {
                            let _ = spawn_background_pin_hydrate_uncached(hyd, queued);
                        }
                    } else if !deferred_for_state.lock().is_empty() {
                        notify_for_state.notify_one();
                    }
                }
                if has_any {
                    notify_for_state.notify_one();
                }
            }),
        };

        let min_commit_ts_ns = local_cache.last_checkpoint_ts_ns()?;
        let meta = Arc::new(MetaStore::open_with_min_commit_ts(
            data_dir,
            cache,
            handle_hooks,
            clock.clone(),
            min_commit_ts_ns,
        )?);
        let keys = Arc::new(keys);

        if run_recovery {
            // Mount-time crash recovery: seal any surviving live working files in `work/` whose
            // required base Chunks are locally cached, and restore any that reference Evicted base
            // Chunks into `StagingTable` so mount stays offline-capable (ADR-0007). Then reconcile
            // `local.db` + on-disk `chunks/` against `meta.db` so mid-upload/post-commit crashes
            // self-heal cleanly.
            let now_ns = clock.now_ns();
            recover_surviving_work_files(
                &meta,
                &local_cache,
                &keys,
                &staging,
                now_ns,
                seal_debounce_ns,
            )?;
            let _ = local_cache
                .reconcile_with_meta_streaming(now_ns, |sink| meta.visit_chunk_pack_states(sink))?;
        }

        let sealer_shared = Arc::new(SealerShared {
            meta: meta.clone(),
            local_cache: local_cache.clone(),
            staging: staging.clone(),
            handles: handles.clone(),
            hydrator: hydrator.clone(),
            keys: keys.clone(),
            clock: clock.clone(),
            seal_debounce_ns,
            shutdown: Mutex::new(false),
            cvar: Condvar::new(),
        });

        let bg = sealer_shared.clone();
        let sealer_thread = thread::Builder::new()
            .name("bottomless-sealer".into())
            .spawn(move || sealer_loop(bg))
            .map_err(|e| VfsError::Io(format!("failed to spawn sealer thread: {e}")))?;

        Ok(Self {
            meta,
            local_cache,
            staging,
            locks: LockManager::new(),
            clock,
            handles,
            space_manager: RwLock::new(None),
            evictor,
            hydrator,
            pin_wake_notify,
            deferred_pin_hydrates,
            pin_propagator: RwLock::new(None),
            remote_runtime_handle: Mutex::new(None),
            seal_debounce_ns,
            virtual_capacity_bytes: DEFAULT_VIRTUAL_CAPACITY_BYTES,
            sealer_shared,
            sealer_thread: Some(sealer_thread),
            last_activity_ns: AtomicI64::new(0),
            local_cache_hook_errors,
            metrics,
        })
    }

    /// Shared lock-free [`VolumeMetrics`] registry for this mounted `Volume`.
    pub fn metrics(&self) -> Arc<VolumeMetrics> {
        self.metrics.clone()
    }

    /// Number of non-transient `local.db` post-commit hook synchronization errors observed
    /// since mount. Healthy runs always report `0`.
    pub fn local_cache_hook_errors(&self) -> u64 {
        self.local_cache_hook_errors.load(Ordering::Relaxed)
    }

    /// Open a Volume and wire a complete [`SpaceManager`], [`Evictor`], [`CircuitBreaker`],
    /// and [`Hydrator`] backed by `remote`.
    pub fn open_with_runtime(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
        remote: Arc<dyn RemoteStore>,
        space_config: SpaceManagerConfig,
    ) -> Result<Self, VfsError> {
        Self::open_with_runtime_inner(
            data_dir,
            keys,
            clock,
            seal_debounce_ns,
            remote,
            space_config,
            true,
            HydrateSettings::default(),
        )
    }

    /// Like [`LocalVfs::open_with_runtime`] with explicit hydration tuning settings.
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_runtime_with_hydration(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
        remote: Arc<dyn RemoteStore>,
        space_config: SpaceManagerConfig,
        hydration: HydrateSettings,
    ) -> Result<Self, VfsError> {
        Self::open_with_runtime_inner(
            data_dir,
            keys,
            clock,
            seal_debounce_ns,
            remote,
            space_config,
            true,
            hydration,
        )
    }

    /// Open a Volume and wire its runtime components WITHOUT running key-dependent crash recovery
    /// (`recover_surviving_work_files` + `reconcile_with_meta`).
    ///
    /// Used by parallel cold-start paths so opening `local.db`, `meta.db`, `HotCache`, and
    /// runtime handles can overlap with remote manifest MAC verification without sealing or
    /// unlinking surviving `work/<inode>.dat` files under unverified [`VolumeKeys`]. Callers MUST
    /// invoke [`Self::run_startup_recovery`] once manifest verification (or offline fallback)
    /// succeeds before serving VFS traffic or running `Packer::flush`.
    pub fn open_with_runtime_deferred_recovery(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
        remote: Arc<dyn RemoteStore>,
        space_config: SpaceManagerConfig,
    ) -> Result<Self, VfsError> {
        Self::open_with_runtime_inner(
            data_dir,
            keys,
            clock,
            seal_debounce_ns,
            remote,
            space_config,
            false,
            HydrateSettings::default(),
        )
    }

    /// Like [`LocalVfs::open_with_runtime_deferred_recovery`] with explicit hydration settings.
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_runtime_deferred_recovery_with_hydration(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
        remote: Arc<dyn RemoteStore>,
        space_config: SpaceManagerConfig,
        hydration: HydrateSettings,
    ) -> Result<Self, VfsError> {
        Self::open_with_runtime_inner(
            data_dir,
            keys,
            clock,
            seal_debounce_ns,
            remote,
            space_config,
            false,
            hydration,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_with_runtime_inner(
        data_dir: &Path,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        seal_debounce_ns: i64,
        remote: Arc<dyn RemoteStore>,
        space_config: SpaceManagerConfig,
        run_recovery: bool,
        hydration: HydrateSettings,
    ) -> Result<Self, VfsError> {
        let metrics = remote
            .metrics()
            .unwrap_or_else(|| Arc::new(VolumeMetrics::new()));
        let vfs = Self::open_with_config_and_metrics_inner(
            data_dir,
            keys,
            clock.clone(),
            seal_debounce_ns,
            metrics,
            run_recovery,
        )?;
        let space_manager = Arc::new(SpaceManager::from_local_cache(
            &vfs.local_cache,
            clock.clone(),
            space_config,
        )?);
        let evictor = Arc::new(Evictor::new(
            vfs.local_cache.clone(),
            vfs.meta.clone(),
            space_manager.clone(),
            clock.clone(),
        ));
        let circuit_breaker = Arc::new(CircuitBreaker::new(clock.clone()));
        let hydrator = Arc::new(Hydrator::new_with_settings(
            vfs.meta.clone(),
            vfs.local_cache.clone(),
            remote,
            vfs.keys().clone(),
            clock,
            space_manager.clone(),
            evictor.clone(),
            circuit_breaker,
            hydration,
        ));
        vfs.attach_runtime(space_manager, evictor, hydrator);
        Ok(vfs)
    }

    /// Execute deferred mount-time crash recovery (`recover_surviving_work_files` +
    /// `LocalCache::reconcile_with_meta`) and re-sync [`SpaceManager`] byte counters.
    ///
    /// Must be called after [`Self::open_with_runtime_deferred_recovery`] once `VolumeKeys`
    /// have been verified against the remote manifest (or offline fallback is confirmed).
    pub fn run_startup_recovery(&self) -> Result<(), VfsError> {
        let now_ns = self.clock.now_ns();
        recover_surviving_work_files(
            &self.meta,
            &self.local_cache,
            &self.sealer_shared.keys,
            &self.staging,
            now_ns,
            self.seal_debounce_ns,
        )?;
        let _ = self
            .local_cache
            .reconcile_with_meta_streaming(now_ns, |sink| {
                self.meta.visit_chunk_pack_states(sink)
            })?;
        if let Some(sm) = self.space_manager() {
            sm.refresh_from_local_cache(&self.local_cache)?;
        }
        Ok(())
    }

    /// Attach [`SpaceManager`], [`Evictor`], and [`Hydrator`] to an already-opened [`LocalVfs`].
    pub fn attach_runtime(
        &self,
        space_manager: Arc<SpaceManager>,
        evictor: Arc<Evictor>,
        hydrator: Arc<Hydrator>,
    ) {
        self.attach_space_manager(space_manager);
        self.attach_evictor(evictor);
        self.attach_hydrator(hydrator);
    }

    pub fn attach_space_manager(&self, space_manager: Arc<SpaceManager>) {
        self.local_cache.attach_space_manager(space_manager.clone());
        *self.space_manager.write() = Some(space_manager);
        *self.pin_propagator.write() = None;
    }

    pub fn attach_evictor(&self, evictor: Arc<Evictor>) {
        if self
            .meta
            .has_positive_pending_pin_propagations()
            .unwrap_or(false)
        {
            evictor.set_paused_for_pin_propagation(true);
        }
        *self.evictor.write() = Some(evictor);
    }

    /// Return the single shared [`PinPropagator`] wired to this Volume's `MetaStore`,
    /// `LocalCache`, `SpaceManager`, `Hydrator`, and pending-propagation wake notifier.
    pub fn pin_propagator(&self) -> Arc<PinPropagator> {
        if let Some(existing) = self.pin_propagator.read().clone() {
            return existing;
        }
        let mut slot = self.pin_propagator.write();
        if let Some(existing) = slot.clone() {
            return existing;
        }
        let created = Arc::new(PinPropagator::new(
            self.meta.clone(),
            self.local_cache.clone(),
            self.space_manager(),
            self.hydrator(),
            self.clock.clone(),
            self.pin_wake_notify.clone(),
            self.deferred_pin_hydrates.clone(),
        ));
        *slot = Some(created.clone());
        created
    }

    pub fn attach_hydrator(&self, hydrator: Arc<Hydrator>) {
        if let Some(handle) = self.remote_runtime_handle.lock().clone() {
            hydrator.set_runtime_handle(handle);
        }
        *self.hydrator.write() = Some(hydrator);
        *self.pin_propagator.write() = None;
        if !self.deferred_pin_hydrates.lock().is_empty() {
            self.pin_wake_notify.notify_one();
        }
    }

    pub fn space_manager(&self) -> Option<Arc<SpaceManager>> {
        self.space_manager.read().clone()
    }

    pub fn evictor(&self) -> Option<Arc<Evictor>> {
        self.evictor.read().clone()
    }

    pub fn hydrator(&self) -> Option<Arc<Hydrator>> {
        self.hydrator.read().clone()
    }

    /// Atomically enforce dual-guard write admission against [`SpaceManager`] + synchronous
    /// [`Evictor`] and reserve `additional_bytes` in `dirty_bytes`, failing cleanly with
    /// [`VfsError::NoSpace`] (`ENOSPC`) when only `Dirty Chunks` or `Pinned` data remain.
    fn admit_write_bytes(
        &self,
        additional_bytes: u64,
    ) -> Result<Option<DirtyReservation>, VfsError> {
        if additional_bytes == 0 {
            return Ok(None);
        }
        let Some(sm) = self.space_manager() else {
            return Ok(None);
        };
        let evictor = self.evictor();
        let reservation = sm.admit_and_reserve_dirty(additional_bytes, |needed| {
            if let Some(ev) = evictor {
                let _ = ev.reclaim_to_budget(needed)?;
            }
            Ok(())
        })?;
        Ok(Some(reservation))
    }

    pub fn case_policy(&self) -> CasePolicy {
        self.meta.case_policy()
    }

    pub fn hot_cache(&self) -> &Arc<HotCache> {
        self.meta.cache()
    }

    pub fn local_cache(&self) -> &Arc<LocalCache> {
        &self.local_cache
    }

    pub fn meta_store(&self) -> &Arc<MetaStore> {
        &self.meta
    }

    pub fn keys(&self) -> &Arc<VolumeKeys> {
        &self.sealer_shared.keys
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Record recent foreground write/hydrate activity timestamp from the Volume's `Clock`,
    /// throttled to at most once per [`ACTIVITY_UPDATE_THROTTLE_NS`] (`1s`) to avoid cache-line
    /// bouncing across FUSE worker threads.
    pub fn note_activity(&self) {
        self.note_activity_at(self.clock.now_ns());
    }

    #[inline]
    fn note_activity_at(&self, now_ns: i64) {
        let prev = self.last_activity_ns.load(Ordering::Relaxed);
        if prev == 0 || now_ns.saturating_sub(prev) >= ACTIVITY_UPDATE_THROTTLE_NS {
            self.last_activity_ns.store(now_ns, Ordering::Relaxed);
        }
    }

    /// Timestamp (`Clock::now_ns`) of the last recorded foreground write/hydrate activity (`0` if none).
    pub fn last_activity_ns(&self) -> i64 {
        self.last_activity_ns.load(Ordering::Relaxed)
    }

    pub fn commit_batches(&self) -> u64 {
        self.meta.commit_batches()
    }

    /// Total dirty bytes currently staged in active `work/<inode>.dat` working files.
    pub fn total_staged_bytes(&self) -> u64 {
        self.staging.total_staged_bytes()
    }

    /// Seal all staged inodes whose debounce deadline has elapsed (and have no open writable
    /// handles). Returns the number of inodes sealed.
    pub fn seal_due_inodes(&self) -> Result<usize, VfsError> {
        seal_due_inodes_impl(&self.sealer_shared)
    }

    /// Bypass the `2–5s` seal debounce timer and seal all live (`nlink > 0`) closed staged
    /// inodes (no open writable handles) immediately. Used under cache/host-disk backpressure
    /// per DESIGN.md §5.
    pub fn seal_closed_staged_now(&self) -> Result<usize, VfsError> {
        let mut due_inline = Vec::new();
        for inode in self.staging.active_inodes() {
            if !self.handles.read().has_writable_handles(inode) {
                due_inline.push(inode);
            }
        }
        for inode in &due_inline {
            self.flush_pending_inline_if_any(*inode, false)?;
        }
        let inodes = self.staging.active_inodes();
        seal_inodes_batched(
            &self.sealer_shared,
            inodes,
            true,
            true,
            ChunkSyncMode::Barrier,
        )
    }

    /// Bypass the debounce timer and seal all live (`nlink > 0`) staged inodes immediately
    /// (used by `bottomless flush`, clean `unmount`, backpressure, and tests).
    ///
    /// Explicitly skips open-unlinked (`nlink == 0`) staged files per DESIGN.md §5.
    pub fn seal_all_now(&self) -> Result<usize, VfsError> {
        let mut live_inodes = Vec::new();
        for inode in self.staging.active_inodes() {
            if self.handles.read().is_pending_unlink(inode) {
                continue;
            }
            match self.meta.get_inode(inode) {
                Ok(entry) if entry.attr.nlink == 0 => continue,
                Ok(_) => {
                    self.flush_pending_inline_if_any(inode, false)?;
                    live_inodes.push(inode);
                }
                Err(VfsError::NotFound) => {
                    self.discard_pending_inline(inode);
                    live_inodes.push(inode);
                }
                Err(e) => return Err(e),
            }
        }
        seal_inodes_batched(
            &self.sealer_shared,
            live_inodes,
            true,
            false,
            ChunkSyncMode::Full,
        )
    }

    /// Alias for [`LocalVfs::seal_all_now`] used by the coalescing Packer on explicit `flush()`.
    pub fn flush_all_staged(&self) -> Result<usize, VfsError> {
        self.seal_all_now()
    }

    /// Seal any staged live (`nlink > 0`) inodes whose `last_write_ns` is at least `min_idle_ns`
    /// old, even while a deferred writable kernel handle remains open.
    pub fn seal_idle_staged(&self, min_idle_ns: i64) -> Result<usize, VfsError> {
        let now_ns = self.clock.now_ns();
        let active = self.staging.active_inodes();
        if active.is_empty() {
            return Ok(0);
        }
        let mut idle_inodes = Vec::new();
        for inode in active {
            if let Some(slot) = self.staging.get_existing_slot(inode) {
                let guard = slot.lock();
                if let Some(stage) = guard.stage()
                    && now_ns.saturating_sub(stage.last_write_ns) >= min_idle_ns
                {
                    idle_inodes.push(inode);
                }
            }
        }
        if idle_inodes.is_empty() {
            return Ok(0);
        }
        seal_inodes_batched(
            &self.sealer_shared,
            idle_inodes,
            true,
            false,
            ChunkSyncMode::Barrier,
        )
    }

    /// Return the [`InodeId`] associated with an open [`FileHandle`], if valid.
    #[inline]
    pub fn handle_inode(&self, fh: FileHandle) -> Option<InodeId> {
        self.handles.read().get(fh).map(|s| s.inode)
    }

    /// Whether any inode currently has an open writable handle (`WRITE` or `APPEND`).
    #[inline]
    pub fn has_open_writable_handles(&self) -> bool {
        !self.handles.read().write_counts.is_empty()
    }

    /// Downgrade an open file handle to read-only (used on `Lease` fencing so open files,
    /// including open-unlinked `nlink == 0` files, remain readable while further writes fail).
    pub fn downgrade_handle_readonly(&self, fh: FileHandle) -> Result<(), VfsError> {
        let (inode, last_writer_closed) = self.handles.write().downgrade_readonly(fh)?;
        if last_writer_closed && let Some(slot) = self.staging.get_existing_slot(inode) {
            let mut guard = slot.lock();
            if guard.has_inline_pending() {
                self.flush_inline_pending(&mut guard, inode, false)?;
            } else if guard.set_seal_after_ns(Some(
                self.clock.now_ns().saturating_add(self.seal_debounce_ns),
            )) {
                guard.persist_stage_meta_if_dirty(&self.local_cache)?;
            }
        }
        Ok(())
    }

    /// Trim rebuildable RAM caches (`LocalCache` data/FD caches + `MetaStore` SQLite page cache
    /// and `HotCache`) in response to host memory pressure.
    pub fn trim_memory(&self, aggressive: bool) {
        self.local_cache.trim_memory(aggressive);
        self.meta.shrink_memory(aggressive);
    }

    /// Flush all active staged working files to disk and `fdatasync(meta.db-wal)` (for volume-wide
    /// `synchronizeWithFlags:`).
    pub fn fdatasync_all(&self) -> Result<(), VfsError> {
        let mut active = self.staging.active_inodes();
        active.sort_unstable();
        active.dedup();
        for inode in active {
            if let Some(slot) = self.staging.get_existing_slot(inode) {
                let mut guard = slot.lock();
                if guard.has_inline_pending() {
                    self.flush_inline_pending(&mut guard, inode, false)?;
                }
                if let Some(stage) = guard.stage_mut() {
                    self.sync_stage_work_file_and_attr(inode, stage, false)?;
                }
            }
        }
        let _ = self.meta.fsync_wal()?;
        Ok(())
    }

    /// Sync a staged working file to disk, persist dirty `stage_meta`, and submit
    /// `SyncStagedAttr` (DESIGN.md §5 / ADR-0007: updates `size`/`mtime_ns`/`ctime_ns` without
    /// mutating `committed_*`).
    fn sync_stage_work_file_and_attr(
        &self,
        inode: InodeId,
        stage: &mut StagedFile,
        fdatasync_wal: bool,
    ) -> Result<(), VfsError> {
        stage.sync_work_file()?;
        stage.persist_stage_meta_if_dirty(&self.local_cache)?;
        let size = stage.staged_size;
        let mtime_ns = stage.mtime_ns;
        let ctime_ns = stage.ctime_ns;
        let mark_uncommitted =
            size > INLINE_MAX_BYTES as u64 && self.handles.read().is_freshly_created(inode);
        self.meta.submit(WriteOp::SyncStagedAttr {
            inode,
            size,
            mtime_ns,
            ctime_ns,
            mark_uncommitted,
            fdatasync_wal,
        })?;
        Ok(())
    }

    /// Write `data` at `offset` on `fh`, optionally preserving `mtime_ns` (for deferred kernel
    /// writeback page flushes) and returning `(bytes_written, updated_attr)` atomically under the
    /// per-inode staging lock.
    pub fn write_with_options(
        &self,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        preserve_mtime: bool,
    ) -> Result<(u32, FileAttr), VfsError> {
        let (written, attr) = self.write_inner(fh, offset, data, preserve_mtime, true)?;
        Ok((written, attr.expect("want_attr=true returns FileAttr")))
    }

    fn write_inner(
        &self,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        preserve_mtime: bool,
        want_attr: bool,
    ) -> Result<(u32, Option<FileAttr>), VfsError> {
        let now_ns = self.clock.now_ns();
        self.note_activity_at(now_ns);
        let state = self.handles.read().get(fh).ok_or(VfsError::BadFileHandle)?;
        if !state.is_writable() {
            return Err(VfsError::BadFileHandle);
        }

        let inode = state.inode;
        if data.is_empty() {
            let attr = self.getattr(inode)?;
            return match attr.kind {
                NodeKind::RegularFile => Ok((0, want_attr.then_some(attr))),
                NodeKind::Directory => Err(VfsError::IsDirectory),
                NodeKind::Symlink => Err(VfsError::InvalidArgument(
                    "cannot write to a symlink".into(),
                )),
            };
        }

        let append = state.flags.contains(OpenFlags::APPEND);
        if let Some(h) = self.hydrator() {
            h.read_ahead().reset(inode);
        }

        // Serialize per-inode write against read, setattr, fsync, and sealing.
        let slot = self.staging.slot(inode);
        let mut guard = slot.lock();

        if let Some(stage) = guard.stage_mut() {
            let effective_offset = if append { stage.staged_size } else { offset };
            let end = effective_offset
                .checked_add(data.len() as u64)
                .ok_or(VfsError::FileTooLarge)?;
            // Compute exact uncovered dirty bytes BEFORE acquiring `SpaceManager::write_admit_lock`:
            // pure overwrites of already-dirty ranges (`uncovered == 0`) bypass admission/reservation
            // completely and succeed even when the cache is at its dirty budget limit.
            let uncovered = stage.uncovered_bytes(effective_offset, end);
            let before_dirty = stage.dirty_bytes_total();
            let reservation = if uncovered > 0 {
                self.admit_write_bytes(uncovered)?
            } else {
                None
            };
            stage.write_at_with_options(effective_offset, data, now_ns, preserve_mtime)?;
            let after_dirty = stage.dirty_bytes_total();
            let (staged_size, mtime_ns, ctime_ns) =
                (stage.staged_size, stage.mtime_ns, stage.ctime_ns);
            guard.sync_overlay();
            if let Some(res) = reservation {
                res.commit(after_dirty.saturating_sub(before_dirty));
            }
            let attr = if want_attr {
                let mut attr = self.meta.get_inode(inode)?.attr.clone();
                attr.size = staged_size;
                attr.mtime_ns = mtime_ns;
                attr.ctime_ns = ctime_ns;
                Some(attr)
            } else {
                None
            };
            return Ok((data.len() as u32, attr));
        }

        let mut entry = self.meta.get_inode(inode)?;
        match entry.attr.kind {
            NodeKind::RegularFile => {}
            NodeKind::Directory => {
                drop(guard);
                self.staging.prune_if_idle(inode);
                return Err(VfsError::IsDirectory);
            }
            NodeKind::Symlink => {
                drop(guard);
                self.staging.prune_if_idle(inode);
                return Err(VfsError::InvalidArgument(
                    "cannot write to a symlink".into(),
                ));
            }
        }

        let base_size = guard
            .inline_pending()
            .map_or(entry.attr.size, PendingInline::len);
        let effective_offset = if append { base_size } else { offset };
        let end = effective_offset
            .checked_add(data.len() as u64)
            .ok_or(VfsError::FileTooLarge)?;

        if !entry.is_chunked() && end <= INLINE_MAX_BYTES as u64 {
            let reservation = self.admit_write_bytes(data.len() as u64)?;
            let start = effective_offset as usize;
            let end_usize = end as usize;
            let (size, mtime_ns) = if guard.has_inline_pending() {
                // Mutate the pending buffer in place and publish the updated seqlock snapshot only
                // after it is consistent, never transiently clearing the overlay to `None`.
                let (size, mtime_ns) = {
                    let pending = guard.inline_pending_mut().expect("pending inline present");
                    if pending.data.len() < end_usize {
                        pending.data.resize(end_usize, 0);
                    }
                    pending.data[start..end_usize].copy_from_slice(data);
                    let mtime_ns = if preserve_mtime {
                        pending.mtime_ns
                    } else {
                        now_ns
                    };
                    pending.mtime_ns = mtime_ns;
                    pending.ctime_ns = now_ns;
                    (pending.len(), mtime_ns)
                };
                guard.sync_overlay();
                (size, mtime_ns)
            } else {
                let mut payload = self.meta.read_inline_payload(inode)?;
                if payload.len() < end_usize {
                    payload.resize(end_usize, 0);
                }
                payload[start..end_usize].copy_from_slice(data);
                let mtime_ns = if preserve_mtime {
                    entry.attr.mtime_ns
                } else {
                    now_ns
                };
                let size = payload.len() as u64;
                guard.set_inline_pending(PendingInline {
                    data: payload,
                    mtime_ns,
                    ctime_ns: now_ns,
                });
                (size, mtime_ns)
            };
            self.handles.write().clear_freshly_created(inode);
            if let Some(sm) = self.space_manager() {
                sm.record_inline_write_bytes(data.len() as u64);
            }
            drop(reservation);
            let attr = want_attr.then(|| {
                let mut attr = entry.attr.clone();
                attr.size = size;
                attr.mtime_ns = mtime_ns;
                attr.ctime_ns = now_ns;
                attr
            });
            drop(guard);
            self.staging.prune_if_idle(inode);
            self.meta.record_fs_mutation_inode(inode);
            return Ok((data.len() as u32, attr));
        }

        // Transitioning past `INLINE_MAX_BYTES`: flush any coalesced inline payload to `meta.db`
        // before seeding `work/<inode>.dat` from `inline_payloads`.
        if guard.has_inline_pending() {
            self.flush_inline_pending(&mut guard, inode, false)?;
            entry = self.meta.get_inode(inode)?;
        }

        // Transition to staged working file (`work/<inode>.dat`).
        // Do NOT call `persist_stage_meta` per buffered `write()` (avoids per-write SQLite
        // write amplification on `local.db`; `fsync()`, `O_TRUNC`, `setattr(size)`, final writer
        // `release()`, and `downgrade_handle_readonly()` persist it).
        let seed_bytes = if !entry.is_chunked() {
            entry.attr.size
        } else {
            0
        };
        let preserved_mtime_ns = entry.attr.mtime_ns;
        let reservation = self.admit_write_bytes(seed_bytes.saturating_add(data.len() as u64))?;
        let stage = self.ensure_stage_with_mtime(
            &mut guard,
            inode,
            now_ns,
            preserve_mtime.then_some(preserved_mtime_ns),
        )?;
        let staged_off = if append { stage.staged_size } else { offset };
        if let Err(err) = stage.write_at_with_options(staged_off, data, now_ns, preserve_mtime) {
            if let Some(res) = reservation {
                res.commit(stage.dirty_bytes_total());
            }
            return Err(err);
        }
        let after_dirty = stage.dirty_bytes_total();
        let (staged_size, mtime_ns, ctime_ns) = (stage.staged_size, stage.mtime_ns, stage.ctime_ns);
        guard.sync_overlay();
        if let Some(res) = reservation {
            res.commit(after_dirty);
        }
        let attr = want_attr.then(|| {
            let mut attr = entry.attr.clone();
            attr.size = staged_size;
            attr.mtime_ns = mtime_ns;
            attr.ctime_ns = ctime_ns;
            attr
        });
        drop(guard);
        self.meta.record_fs_mutation_inode(inode);
        Ok((data.len() as u32, attr))
    }

    /// Flush any coalesced inline write buffer under an already-held per-inode stage guard as one
    /// `FlushInline` writer commit (optionally with `fdatasync(meta.db-wal)` for ADR-0007 `fsync`).
    fn flush_inline_pending(
        &self,
        guard: &mut InodeStageGuard<'_>,
        inode: InodeId,
        fdatasync_wal: bool,
    ) -> Result<Option<FileAttr>, VfsError> {
        let Some((data, mtime_ns, ctime_ns)) = guard
            .inline_pending()
            .map(|pending| (pending.data.clone(), pending.mtime_ns, pending.ctime_ns))
        else {
            return Ok(None);
        };
        match self.meta.submit(WriteOp::FlushInline {
            inode,
            data,
            mtime_ns,
            ctime_ns,
            fdatasync_wal,
        })? {
            WriteOutcome::WrittenWithAttr { attr, .. } => {
                guard.take_inline_pending();
                guard.sync_overlay();
                Ok(Some(attr))
            }
            _ => Err(VfsError::Io(
                "unexpected writer outcome for inline flush".into(),
            )),
        }
    }

    /// Flush a pending coalesced inline buffer for `inode` if its slot exists (no-op otherwise).
    fn flush_pending_inline_if_any(
        &self,
        inode: InodeId,
        fdatasync_wal: bool,
    ) -> Result<Option<FileAttr>, VfsError> {
        if let Some(slot) = self.staging.get_existing_slot(inode) {
            let mut guard = slot.lock();
            if guard.has_inline_pending() {
                return self.flush_inline_pending(&mut guard, inode, fdatasync_wal);
            }
        }
        Ok(None)
    }

    /// Drop any coalesced inline buffer for an open-unlinked (`nlink == 0`) inode without
    /// committing it to `meta.db` (DESIGN.md §5).
    fn discard_pending_inline(&self, inode: InodeId) {
        if let Some(slot) = self.staging.get_existing_slot(inode) {
            let mut guard = slot.lock();
            if guard.take_inline_pending().is_some() {
                drop(guard);
                self.staging.prune_if_idle(inode);
            }
        }
    }

    fn release_open_reservation(&self, inode: InodeId) {
        let should_sweep = self.handles.write().release_reservation(inode);
        if should_sweep {
            self.discard_stage_for_unlinked(inode);
            let _ = self.meta.submit(WriteOp::SweepIfUnlinked { inode });
        }
    }

    fn discard_stage_for_unlinked(&self, inode: InodeId) {
        if let Some(slot) = self.staging.get_existing_slot(inode) {
            let mut guard = slot.lock();
            let _ = guard.take_inline_pending();
            if let Some(stage) = guard.take_stage() {
                let freed = stage.dirty_bytes_total();
                stage.remove_work_file();
                let _ = self.local_cache.remove_active_write_file(inode);
                if freed > 0
                    && let Some(sm) = self.space_manager()
                {
                    sm.sub_dirty(freed);
                }
            }
            drop(guard);
            self.staging.prune_if_idle(inode);
        }
    }

    /// Ensure `guard.stage()` is initialized for `inode`, seeding from either existing
    /// `base_extents` (if chunked) or `inline_payloads` (if inline).
    fn ensure_stage<'a>(
        &self,
        guard: &'a mut InodeStageGuard<'_>,
        inode: InodeId,
        now_ns: i64,
    ) -> Result<&'a mut StagedFile, VfsError> {
        self.ensure_stage_with_mtime(guard, inode, now_ns, None)
    }

    fn ensure_stage_with_mtime<'a>(
        &self,
        guard: &'a mut InodeStageGuard<'_>,
        inode: InodeId,
        now_ns: i64,
        initial_mtime_ns: Option<i64>,
    ) -> Result<&'a mut StagedFile, VfsError> {
        if guard.stage().is_none() {
            let entry = self.meta.get_inode(inode)?;
            // Seed with the committed pre-mutation `(mtime_ns, ctime_ns)` so `guard.set_stage`
            // never publishes a transient `(old_size, now_ns, now_ns)` tuple before the caller's
            // mutation completes and `guard.sync_overlay()` publishes the post-mutation tuple.
            let mtime_ns = initial_mtime_ns.unwrap_or(entry.attr.mtime_ns);
            let ctime_ns = entry.attr.ctime_ns;
            if entry.is_chunked() {
                let base_extents = self.meta.read_extents(inode)?;
                let mut stage = StagedFile::create_with_times(
                    &self.local_cache,
                    inode,
                    entry.attr.size,
                    base_extents,
                    None,
                    now_ns,
                    mtime_ns,
                    ctime_ns,
                )?;
                stage.guard_base_chunks(&self.local_cache);
                guard.set_stage(stage);
            } else {
                let inline = self.meta.read_inline_payload(inode)?;
                let stage = StagedFile::create_with_times(
                    &self.local_cache,
                    inode,
                    inline.len() as u64,
                    Vec::new(),
                    Some(&inline),
                    now_ns,
                    mtime_ns,
                    ctime_ns,
                )?;
                guard.set_stage(stage);
            }
        }
        Ok(guard.stage_mut().expect("stage initialized"))
    }
}

fn sealer_loop(shared: Arc<SealerShared>) {
    let mut shutdown = shared.shutdown.lock();
    while !*shutdown {
        let wait = match shared.staging.next_seal_deadline_ns() {
            Some(deadline_ns) => {
                let remaining_ns = deadline_ns.saturating_sub(shared.clock.now_ns());
                if remaining_ns <= 0 {
                    Duration::ZERO
                } else {
                    SEALER_POLL_INTERVAL.min(Duration::from_nanos(remaining_ns as u64))
                }
            }
            None => SEALER_POLL_INTERVAL,
        };
        if !wait.is_zero() {
            let _ = shared.cvar.wait_for(&mut shutdown, wait);
        }
        if *shutdown {
            break;
        }
        drop(shutdown);
        let _ = seal_due_inodes_impl(&shared);
        shutdown = shared.shutdown.lock();
    }
}

fn seal_due_inodes_impl(shared: &SealerShared) -> Result<usize, VfsError> {
    let now_ns = shared.clock.now_ns();
    let inodes = shared.staging.pop_due_seal_inodes(now_ns);
    if inodes.is_empty() {
        return Ok(0);
    }
    seal_inodes_batched(shared, inodes, false, true, ChunkSyncMode::Barrier)
}

struct SealCandidate {
    inode: InodeId,
    slot: Arc<InodeStageSlot>,
    seal_gen: u64,
    snapshot: SealSnapshot,
}

/// Maximum bounded retries for `force && !skip_writable` seals (`seal_all_now` / `flush_all_staged`)
/// when a live staged inode's `seal_gen` advances during unlocked Phase 2.
const FORCE_SEAL_MAX_RETRIES: usize = 3;

/// Reconcile surviving referenced `cleanup_cids` ON the [`MetaStore`] writer thread while
/// `guard` is still held (so pack/pin state updates serialize strictly with `CommitPack`,
/// `SealChunks`, `Unlink`, and `Pin` commits), then release `guard` and delete any unreferenced
/// `cleanup_cids` not in-flight for another seal. Caller must hold no `InodeStageSlot` or
/// `local_db` locks. Marks `local_cache` desynced on any cleanup error.
fn cleanup_aborted_seal_chunks(
    meta: &MetaStore,
    local_cache: &LocalCache,
    guard: InFlightChunkGuard,
    cleanup_cids: &[ChunkId],
    now_ns: i64,
) {
    if cleanup_cids.is_empty() {
        drop(guard);
        return;
    }

    let mut unique: Vec<ChunkId> = Vec::with_capacity(cleanup_cids.len());
    let mut seen: HashSet<ChunkId> = HashSet::with_capacity(cleanup_cids.len());
    for &cid in cleanup_cids {
        if seen.insert(cid) {
            unique.push(cid);
        }
    }

    if let Err(err) = meta.submit(WriteOp::ReconcileLocalChunks {
        chunk_ids: unique.clone(),
        now_ns,
    }) {
        local_cache.mark_desynced();
        eprintln!("bottomless: aborted-seal writer reconciliation failed: {err}");
    }

    if let Err(err) = local_cache.release_guard_and_delete_unreferenced(guard, &unique, |cands| {
        meta.filter_unreferenced_chunks(cands)
    }) {
        local_cache.mark_desynced();
        eprintln!("bottomless: aborted-seal chunk cleanup failed: {err}");
    }
}

/// Seal a set of candidate staged inodes using a 3-phase protocol so remote base-`Chunk`
/// `Hydrate`, FastCDC `StreamCDC`, and `Dirty Chunk` writes never hold any per-inode stage lock:
///
/// - **Phase 1 (brief per-slot lock):** Snapshot each eligible inode's stage metadata, working
///   file `Arc<File>`, and monotonic `seal_gen`, then immediately release the slot lock.
/// - **Phase 2 (completely unlocked):** Run coalesced base-`Chunk` `Hydrate` + `StreamCDC`
///   (parallelized across CPU cores for batches of `>= 4`) and `write_dirty_chunks_batch` under
///   an [`InFlightChunkGuard`].
/// - **Phase 3 (ascending `InodeId` re-lock & atomic commit):** Re-lock candidate slots in
///   strictly ascending `InodeId` order, verify `seal_gen` is unchanged (and `!has_writable_handles`
///   when `skip_writable`), commit surviving inodes atomically via `meta.submit_batch`, clear
///   staged state + seqlock overlays, remove `active_write_files` rows, release slot locks, and
///   clean up / reconcile any aborted chunk writes.
///
/// When `force && !skip_writable` (`seal_all_now` / `flush_all_staged`), live (`nlink > 0`)
/// staged inodes aborted by a concurrent `seal_gen` bump are retried up to
/// [`FORCE_SEAL_MAX_RETRIES`] times.
fn seal_inodes_batched(
    shared: &SealerShared,
    inodes: Vec<InodeId>,
    force: bool,
    skip_writable: bool,
    sync_mode: ChunkSyncMode,
) -> Result<usize, VfsError> {
    if inodes.is_empty() {
        return Ok(0);
    }

    const SEAL_BATCH_MAX_INODES: usize = 64;
    let retry_raced = force && !skip_writable;
    let mut pending_inodes = inodes;
    let mut total_sealed = 0usize;
    let mut first_err: Option<VfsError> = None;

    for attempt in 0..=FORCE_SEAL_MAX_RETRIES {
        // Always process in strictly ascending `InodeId` order for deadlock-free Phase-3 re-locking.
        pending_inodes.sort_unstable();
        pending_inodes.dedup();
        let mut raced_retry_inodes: Vec<InodeId> = Vec::new();

        for batch_inodes in pending_inodes.chunks(SEAL_BATCH_MAX_INODES) {
            let phase1_now_ns = shared.clock.now_ns();
            let mut candidates: Vec<SealCandidate> = Vec::with_capacity(batch_inodes.len());
            let mut prune_later: Vec<InodeId> = Vec::new();
            let mut freed_dirty_bytes: u64 = 0;
            let mut batch_sealed: usize = 0;
            let mut batch_err: Option<VfsError> = None;

            // ── Phase 1: Brief per-slot lock to snapshot stage state + `seal_gen`, then unlock ──
            for &inode in batch_inodes {
                let Some(slot) = shared.staging.get_existing_slot(inode) else {
                    continue;
                };
                let mut guard = slot.lock();
                let Some(stage) = guard.stage() else {
                    drop(guard);
                    drop(slot);
                    prune_later.push(inode);
                    continue;
                };
                if skip_writable && shared.handles.read().has_writable_handles(inode) {
                    continue;
                }
                if !force {
                    let Some(deadline_ns) = stage.seal_after_ns else {
                        continue;
                    };
                    if phase1_now_ns < deadline_ns {
                        continue;
                    }
                }
                // DESIGN.md §5: NEVER seal nlink == 0 open-unlinked inodes!
                if shared.handles.read().is_pending_unlink(inode) {
                    continue;
                }
                let entry = match shared.meta.get_inode(inode) {
                    Ok(e) => e,
                    Err(VfsError::NotFound) => {
                        if let Some(s) = guard.take_stage() {
                            freed_dirty_bytes =
                                freed_dirty_bytes.saturating_add(s.dirty_bytes_total());
                            s.remove_work_file();
                            let _ = shared.local_cache.remove_active_write_file(inode);
                        }
                        drop(guard);
                        drop(slot);
                        prune_later.push(inode);
                        continue;
                    }
                    Err(e) => {
                        batch_err = Some(e);
                        break;
                    }
                };
                if entry.attr.nlink == 0 {
                    continue;
                }

                let seal_gen = guard.seal_gen();
                let snapshot = stage.snapshot_for_seal();
                drop(guard);
                candidates.push(SealCandidate {
                    inode,
                    slot,
                    seal_gen,
                    snapshot,
                });
            }

            // Flush any Phase-1 `NotFound` dirty-byte accounting immediately so SpaceManager stays
            // accurate while Phase 2 runs unlocked.
            if freed_dirty_bytes > 0
                && let Some(sm) = shared.local_cache.space_manager()
            {
                sm.sub_dirty(freed_dirty_bytes);
                freed_dirty_bytes = 0;
            }

            if batch_err.is_none() && !candidates.is_empty() {
                // ── Phase 2: Completely unlocked base-Chunk Hydrate + StreamCDC + Dirty Chunk write ──
                // Reuse the shared persistent codec pool for leaf candidates whose base Chunks are
                // already cached. Candidates that would need blocking Hydrator calls stay on the
                // sealer thread (codec_pool tasks must remain leaf operations per its invariant).
                let pool = crate::codec_pool::codec_pool();
                let mut inline_indices = Vec::new();
                let mut parallel_indices = Vec::new();
                for (idx, cand) in candidates.iter().enumerate() {
                    if snapshot_needs_hydration(&cand.snapshot, &shared.local_cache) {
                        inline_indices.push(idx);
                    } else {
                        parallel_indices.push(idx);
                    }
                }
                let mut plan_slots: Vec<Option<Result<SealPlan, VfsError>>> =
                    (0..candidates.len()).map(|_| None).collect();
                if parallel_indices.len() >= 2 && pool.worker_count() >= 2 {
                    let par_results: Vec<Result<SealPlan, VfsError>> = pool
                        .par_try_map(&parallel_indices, |&idx| {
                            let cand = &candidates[idx];
                            Ok::<_, std::convert::Infallible>(compute_seal_plan_without_hydration(
                                shared,
                                &cand.snapshot,
                            ))
                        })
                        .expect("infallible codec-pool map");
                    for (idx, res) in parallel_indices.into_iter().zip(par_results) {
                        let res = match res {
                            Ok(plan) => Ok(plan),
                            Err(_) => {
                                compute_seal_plan_for_snapshot(shared, &candidates[idx].snapshot)
                            }
                        };
                        plan_slots[idx] = Some(res);
                    }
                } else {
                    for idx in parallel_indices {
                        let cand = &candidates[idx];
                        let res = match compute_seal_plan_without_hydration(shared, &cand.snapshot)
                        {
                            Ok(plan) => Ok(plan),
                            Err(_) => compute_seal_plan_for_snapshot(shared, &cand.snapshot),
                        };
                        plan_slots[idx] = Some(res);
                    }
                }
                for idx in inline_indices {
                    let cand = &candidates[idx];
                    plan_slots[idx] = Some(compute_seal_plan_for_snapshot(shared, &cand.snapshot));
                }
                let plan_results: Vec<Result<SealPlan, VfsError>> = plan_slots
                    .into_iter()
                    .map(|slot| slot.expect("every seal candidate planned"))
                    .collect();

                // Re-sample clock AFTER Phase-2 remote Hydrate + FastCDC so chunk timestamps,
                // Packer quiet windows, and error retry backoff are never skewed by slow Hydrates.
                let post_phase2_now_ns = shared.clock.now_ns();
                let retry_deadline = seal_failure_retry_deadline(shared, post_phase2_now_ns);

                let mut plan_ok: Vec<(usize, SealPlan)> = Vec::with_capacity(plan_results.len());
                let mut plan_err: Vec<(usize, VfsError)> = Vec::new();
                for (idx, res) in plan_results.into_iter().enumerate() {
                    match res {
                        Ok(plan) => plan_ok.push((idx, plan)),
                        Err(err) => plan_err.push((idx, err)),
                    }
                }

                let mut in_flight_guard = None;
                if !plan_ok.is_empty() {
                    let chunked_inodes: Vec<InodeId> = plan_ok
                        .iter()
                        .filter_map(|(idx, plan)| match plan {
                            SealPlan::Chunks { new_chunks, .. } if !new_chunks.is_empty() => {
                                Some(candidates[*idx].inode)
                            }
                            _ => None,
                        })
                        .collect();
                    let parent_by_inode = if chunked_inodes.is_empty() {
                        HashMap::new()
                    } else {
                        shared
                            .meta
                            .get_parent_inodes_batch(&chunked_inodes)
                            .unwrap_or_default()
                    };

                    let mut all_chunk_ids: Vec<ChunkId> = Vec::new();
                    let mut all_slices: Vec<(ChunkId, &[u8], ChunkSyncMode, ChunkLocalityHint)> =
                        Vec::new();
                    for (idx, plan) in &plan_ok {
                        let inode_sync = if candidates[*idx].snapshot.was_fsynced {
                            ChunkSyncMode::Full
                        } else {
                            sync_mode
                        };
                        if let SealPlan::Chunks {
                            extents,
                            new_chunks,
                        } = plan
                        {
                            let inode = candidates[*idx].inode;
                            let parent_inode =
                                parent_by_inode.get(&inode).map(|p| p.0).unwrap_or(0);
                            let first_offset_by_cid = first_chunk_offsets(extents);
                            for (cid, bytes) in new_chunks {
                                all_chunk_ids.push(*cid);
                                all_slices.push((
                                    *cid,
                                    bytes.as_slice(),
                                    inode_sync,
                                    chunk_locality_hint(
                                        parent_inode,
                                        inode,
                                        &first_offset_by_cid,
                                        cid,
                                    ),
                                ));
                            }
                        }
                    }

                    let guard_opt = if all_chunk_ids.is_empty() {
                        None
                    } else {
                        Some(shared.local_cache.acquire_in_flight_chunks(&all_chunk_ids))
                    };

                    if !all_slices.is_empty()
                        && let Err(write_err) = shared
                            .local_cache
                            .write_dirty_chunks_batch_with_modes_and_hints(
                                &all_slices,
                                post_phase2_now_ns,
                            )
                    {
                        if let Some(guard) = guard_opt {
                            cleanup_aborted_seal_chunks(
                                &shared.meta,
                                &shared.local_cache,
                                guard,
                                &all_chunk_ids,
                                post_phase2_now_ns,
                            );
                        }
                        let failed_indices: Vec<usize> =
                            plan_ok.drain(..).map(|(idx, _)| idx).collect();
                        for idx in failed_indices {
                            plan_err.push((idx, write_err.clone()));
                        }
                    } else {
                        in_flight_guard = guard_opt;
                    }
                }

                // ── Phase 3a: Apply retry backoff for genuine (non-raced) Phase-2 errors ──
                for (idx, err) in plan_err {
                    let cand = &candidates[idx];
                    let mut guard = cand.slot.lock();
                    if guard.stage().is_none() {
                        prune_later.push(cand.inode);
                        continue;
                    }
                    // If `seal_gen` changed during Phase 2, the error came from a stale snapshot
                    // (e.g. concurrent truncate causing `UnexpectedEof`): skip cleanly without
                    // penalizing `seal_after_ns` or failing the batch.
                    if guard.seal_gen() == cand.seal_gen {
                        if guard
                            .stage()
                            .is_some_and(|stage| stage.seal_after_ns.is_some())
                        {
                            guard.set_seal_after_ns(Some(retry_deadline));
                        }
                        if batch_err.is_none() {
                            batch_err = Some(err);
                        }
                    } else if retry_raced {
                        raced_retry_inodes.push(cand.inode);
                    }
                }

                // ── Phase 3b: Ordered re-lock (ascending `InodeId`), verify `seal_gen`, atomic commit ──
                let mut remove_active_rows: Vec<InodeId> = Vec::new();
                let mut cleanup_cids: Vec<ChunkId> = Vec::new();

                if !plan_ok.is_empty() {
                    let mut surviving: Vec<(InodeId, InodeStageGuard<'_>, Vec<ChunkId>)> =
                        Vec::with_capacity(plan_ok.len());
                    let mut ops: Vec<WriteOp> = Vec::with_capacity(plan_ok.len());

                    for (idx, plan) in plan_ok {
                        let cand = &candidates[idx];
                        let cids: Vec<ChunkId> = match &plan {
                            SealPlan::Inline(_) => Vec::new(),
                            SealPlan::Chunks { new_chunks, .. } => {
                                new_chunks.iter().map(|(cid, _)| *cid).collect()
                            }
                        };

                        let mut guard = cand.slot.lock();
                        let still_same_gen =
                            guard.seal_gen() == cand.seal_gen && guard.stage().is_some();
                        if !still_same_gen {
                            cleanup_cids.extend(cids);
                            if guard.stage().is_none() {
                                prune_later.push(cand.inode);
                            } else if retry_raced {
                                raced_retry_inodes.push(cand.inode);
                            }
                            continue;
                        }
                        if skip_writable && shared.handles.read().has_writable_handles(cand.inode) {
                            cleanup_cids.extend(cids);
                            continue;
                        }
                        if !force
                            && !guard
                                .stage()
                                .and_then(|s| s.seal_after_ns)
                                .is_some_and(|deadline| post_phase2_now_ns >= deadline)
                        {
                            cleanup_cids.extend(cids);
                            continue;
                        }

                        if shared.handles.read().is_pending_unlink(cand.inode) {
                            // Open-unlinked (`nlink == 0`): preserve working file until final release.
                            cleanup_cids.extend(cids);
                            continue;
                        }
                        match shared.meta.get_inode(cand.inode) {
                            Ok(e) if e.attr.nlink > 0 => {}
                            Ok(_) => {
                                // Open-unlinked (`nlink == 0`): preserve working file until final release.
                                cleanup_cids.extend(cids);
                                continue;
                            }
                            Err(VfsError::NotFound) => {
                                if let Some(s) = guard.take_stage() {
                                    freed_dirty_bytes =
                                        freed_dirty_bytes.saturating_add(s.dirty_bytes_total());
                                    s.remove_work_file();
                                    let _ = shared.local_cache.remove_active_write_file(cand.inode);
                                }
                                cleanup_cids.extend(cids);
                                prune_later.push(cand.inode);
                                continue;
                            }
                            Err(err) => {
                                if batch_err.is_none() {
                                    batch_err = Some(err);
                                }
                                cleanup_cids.extend(cids);
                                continue;
                            }
                        }

                        let mark_uncommitted = shared.handles.read().is_freshly_created(cand.inode);
                        let snap = &cand.snapshot;
                        let op = match plan {
                            SealPlan::Inline(data) => WriteOp::SealInline {
                                inode: cand.inode,
                                data,
                                mtime_ns: snap.mtime_ns,
                                ctime_ns: snap.ctime_ns,
                                fdatasync_wal: snap.was_fsynced,
                            },
                            SealPlan::Chunks {
                                extents,
                                new_chunks,
                            } => {
                                let chunk_raw_lens = chunk_raw_lens(&new_chunks);
                                WriteOp::SealChunks {
                                    inode: cand.inode,
                                    size: snap.staged_size,
                                    mtime_ns: snap.mtime_ns,
                                    ctime_ns: snap.ctime_ns,
                                    now_ns: post_phase2_now_ns,
                                    extents,
                                    chunk_raw_lens,
                                    fdatasync_wal: snap.was_fsynced,
                                    mark_uncommitted,
                                }
                            }
                        };
                        surviving.push((cand.inode, guard, cids));
                        ops.push(op);
                    }

                    let mut committed_inodes: Vec<InodeId> = Vec::new();
                    if !ops.is_empty() {
                        let results = shared.meta.submit_batch(ops);
                        for ((inode, guard, cids), res) in surviving.iter_mut().zip(results) {
                            match res {
                                Ok(WriteOutcome::SkippedUnlinked) => {
                                    cleanup_cids.extend(cids.iter().copied());
                                }
                                Ok(_) => {
                                    committed_inodes.push(*inode);
                                    // DESIGN.md §5: clear staged state + seqlock overlay and unlink
                                    // `work/<inode>.dat` ONLY AFTER `meta.db-wal` commit succeeds.
                                    if let Some(done_stage) = guard.take_stage() {
                                        freed_dirty_bytes = freed_dirty_bytes
                                            .saturating_add(done_stage.dirty_bytes_total());
                                        done_stage.remove_work_file();
                                        remove_active_rows.push(*inode);
                                        prune_later.push(*inode);
                                    }
                                    batch_sealed += 1;
                                    total_sealed += 1;
                                }
                                Err(err) => {
                                    cleanup_cids.extend(cids.iter().copied());
                                    if guard
                                        .stage()
                                        .is_some_and(|stage| stage.seal_after_ns.is_some())
                                    {
                                        guard.set_seal_after_ns(Some(retry_deadline));
                                    }
                                    if batch_err.is_none() {
                                        batch_err = Some(err);
                                    }
                                }
                            }
                        }
                    }

                    // Drop `in_flight_guard` immediately on the happy path when no aborted chunks
                    // need cleanup; otherwise defer cleanup until after releasing `surviving` locks.
                    if cleanup_cids.is_empty()
                        && let Some(guard) = in_flight_guard.take()
                    {
                        drop(guard);
                    }

                    if !committed_inodes.is_empty() {
                        let mut handles_w = shared.handles.write();
                        for inode in &committed_inodes {
                            handles_w.clear_freshly_created(*inode);
                        }
                    }

                    // Remove `active_write_files` rows BEFORE releasing `surviving` guards
                    // (preserving `InodeStageSlot -> local_db` lock order) so a concurrent writer
                    // cannot upsert a fresh working-file row and have it deleted post-unlock.
                    let remove_res = if !remove_active_rows.is_empty() {
                        shared
                            .local_cache
                            .remove_active_write_files_batch(&remove_active_rows)
                    } else {
                        Ok(())
                    };
                    if let Err(err) = remove_res
                        && batch_err.is_none()
                    {
                        batch_err = Some(err);
                    }

                    // Release all per-inode stage locks BEFORE running orphan chunk deletion and
                    // pack/pin state reconciliation for aborted candidates.
                    drop(surviving);

                    if let Some(guard) = in_flight_guard.take() {
                        cleanup_aborted_seal_chunks(
                            &shared.meta,
                            &shared.local_cache,
                            guard,
                            &cleanup_cids,
                            post_phase2_now_ns,
                        );
                    }
                } else if let Some(guard) = in_flight_guard.take() {
                    drop(guard);
                }
            }

            // Drop `candidates` BEFORE `prune_if_idle` so `Arc::strong_count(slot)` returns to 1
            // for idle slots.
            drop(candidates);

            if let Some(sm) = shared.local_cache.space_manager() {
                if freed_dirty_bytes > 0 {
                    sm.sub_dirty(freed_dirty_bytes);
                }
                if batch_sealed > 0 {
                    sm.maybe_notify_evictor();
                }
            }
            for inode in prune_later {
                shared.staging.prune_if_idle(inode);
            }

            if let Some(err) = batch_err
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }

        if !retry_raced || raced_retry_inodes.is_empty() || attempt == FORCE_SEAL_MAX_RETRIES {
            break;
        }
        pending_inodes = raced_retry_inodes;
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(total_sealed)
}

fn seal_failure_retry_deadline(shared: &SealerShared, now_ns: i64) -> i64 {
    now_ns.saturating_add(shared.seal_debounce_ns.max(SEAL_RETRY_MIN_BACKOFF_NS))
}

fn first_chunk_offsets(extents: &[FileExtent]) -> HashMap<ChunkId, u64> {
    let mut first_offset_by_cid: HashMap<ChunkId, u64> = HashMap::with_capacity(extents.len());
    for ext in extents {
        if let Some(cid) = ext.chunk_id {
            first_offset_by_cid
                .entry(cid)
                .and_modify(|off| *off = (*off).min(ext.logical_offset))
                .or_insert(ext.logical_offset);
        }
    }
    first_offset_by_cid
}

fn chunk_locality_hint(
    parent_inode: u64,
    inode: InodeId,
    first_offset_by_cid: &HashMap<ChunkId, u64>,
    chunk_id: &ChunkId,
) -> ChunkLocalityHint {
    ChunkLocalityHint {
        parent_inode,
        inode: inode.0,
        logical_offset: first_offset_by_cid.get(chunk_id).copied().unwrap_or(0),
    }
}

fn chunk_raw_lens(new_chunks: &[(ChunkId, Vec<u8>)]) -> Vec<(ChunkId, u64)> {
    new_chunks
        .iter()
        .map(|(cid, bytes)| (*cid, bytes.len() as u64))
        .collect()
}

fn inode_parent_id(meta: &MetaStore, inode: InodeId) -> u64 {
    meta.get_parent_inodes_batch(&[inode])
        .ok()
        .and_then(|m| m.get(&inode).copied())
        .map(|p| p.0)
        .unwrap_or(0)
}

fn compute_seal_plan_for_snapshot(
    shared: &SealerShared,
    snapshot: &SealSnapshot,
) -> Result<SealPlan, VfsError> {
    compute_sealed_extents_from_snapshot(snapshot, &shared.local_cache, &shared.keys, &|cids| {
        if cids.is_empty() {
            return Ok(());
        }
        let hydrator = shared.hydrator.read().clone().ok_or_else(|| {
            VfsError::Io("base chunk evicted before seal and no Hydrator attached".into())
        })?;
        hydrate_chunks_for_seal_blocking(&hydrator, cids)
    })
}

/// Leaf codec-pool variant of [`compute_seal_plan_for_snapshot`]: if a base `Chunk` disappears
/// between [`snapshot_needs_hydration`] and execution, return an error without blocking on
/// `Hydrator` so the caller can safely retry inline with hydration.
fn compute_seal_plan_without_hydration(
    shared: &SealerShared,
    snapshot: &SealSnapshot,
) -> Result<SealPlan, VfsError> {
    compute_sealed_extents_from_snapshot(snapshot, &shared.local_cache, &shared.keys, &|cids| {
        Err(VfsError::Io(format!(
            "{} base Chunk(s) evicted before parallel seal",
            cids.len()
        )))
    })
}

/// Commit a computed [`SealPlan`] into `LocalCache` + `meta.db` while holding an
/// [`InFlightChunkGuard`] across chunk write and refcount commit.
///
/// Returns `Ok(true)` if the seal committed, or `Ok(false)` if `meta.db` skipped sealing because
/// the inode was unlinked (`nlink == 0`) or deleted concurrently.
#[allow(clippy::too_many_arguments)]
fn commit_seal_plan(
    meta: &MetaStore,
    local_cache: &LocalCache,
    inode: InodeId,
    stage: &StagedFile,
    plan: SealPlan,
    sync_mode: ChunkSyncMode,
    now_ns: i64,
    mark_uncommitted: bool,
) -> Result<bool, VfsError> {
    let fdatasync_wal = stage.was_fsynced;
    let mtime_ns = stage.mtime_ns;
    let ctime_ns = stage.ctime_ns;

    match plan {
        SealPlan::Inline(data) => {
            let outcome = meta.submit(WriteOp::SealInline {
                inode,
                data,
                mtime_ns,
                ctime_ns,
                fdatasync_wal,
            })?;
            Ok(!matches!(outcome, WriteOutcome::SkippedUnlinked))
        }
        SealPlan::Chunks {
            extents,
            new_chunks,
        } => {
            let chunk_ids: Vec<_> = new_chunks.iter().map(|(cid, _)| *cid).collect();
            let in_flight_guard = local_cache.acquire_in_flight_chunks(&chunk_ids);

            let parent_inode = if new_chunks.is_empty() {
                0
            } else {
                inode_parent_id(meta, inode)
            };
            let first_offset_by_cid = first_chunk_offsets(&extents);

            let batch_slices: Vec<_> = new_chunks
                .iter()
                .map(|(cid, bytes)| {
                    (
                        *cid,
                        bytes.as_slice(),
                        chunk_locality_hint(parent_inode, inode, &first_offset_by_cid, cid),
                    )
                })
                .collect();
            if let Err(err) =
                local_cache.write_dirty_chunks_batch_with_hints(&batch_slices, sync_mode, now_ns)
            {
                cleanup_aborted_seal_chunks(meta, local_cache, in_flight_guard, &chunk_ids, now_ns);
                return Err(err);
            }

            let chunk_raw_lens = chunk_raw_lens(&new_chunks);
            let submit_res = meta.submit(WriteOp::SealChunks {
                inode,
                size: stage.staged_size,
                mtime_ns,
                ctime_ns,
                now_ns,
                extents,
                chunk_raw_lens,
                fdatasync_wal,
                mark_uncommitted,
            });

            match submit_res {
                Ok(WriteOutcome::SkippedUnlinked) => {
                    // Clean up any newly written dirty chunks not referenced by live inodes and
                    // reconcile any referenced packed/pinned chunks while releasing
                    // `in_flight_guard`; caller must NOT unlink `work/<inode>.dat` while
                    // open-unlinked handles remain.
                    cleanup_aborted_seal_chunks(
                        meta,
                        local_cache,
                        in_flight_guard,
                        &chunk_ids,
                        now_ns,
                    );
                    Ok(false)
                }
                Ok(_) => {
                    drop(in_flight_guard);
                    Ok(true)
                }
                Err(err) => {
                    cleanup_aborted_seal_chunks(
                        meta,
                        local_cache,
                        in_flight_guard,
                        &chunk_ids,
                        now_ns,
                    );
                    Err(err)
                }
            }
        }
    }
}

fn recover_surviving_work_files(
    meta: &MetaStore,
    local_cache: &Arc<LocalCache>,
    keys: &VolumeKeys,
    staging: &StagingTable,
    now_ns: i64,
    seal_debounce_ns: i64,
) -> Result<(), VfsError> {
    // `(dirty_since_ns, stage_meta, has_active_row)`
    let mut candidates: HashMap<InodeId, (i64, Option<String>, bool)> = HashMap::new();
    for row in local_cache.list_active_write_files()? {
        candidates.insert(row.inode, (row.dirty_since_ns, row.stage_meta, true));
    }

    if let Ok(entries) = fs::read_dir(local_cache.work_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(stem) = name_str.strip_suffix(".dat")
                && let Ok(raw_id) = stem.parse::<u64>()
            {
                candidates
                    .entry(InodeId(raw_id))
                    .or_insert((0, None, false));
            }
        }
    }

    for (inode, (dirty_since_ns, stage_meta, has_active_row)) in candidates {
        let work_path = local_cache.work_file_path(inode);
        let entry = match meta.get_inode(inode) {
            Ok(e) if e.attr.nlink > 0 && e.attr.kind == NodeKind::RegularFile => e,
            _ => {
                let _ = fs::remove_file(&work_path);
                let _ = local_cache.remove_active_write_file(inode);
                continue;
            }
        };

        if !work_path.exists() {
            let _ = local_cache.remove_active_write_file(inode);
            continue;
        }

        // Crash safety: if an orphan 0-byte `work/<inode>.dat` exists with NO `active_write_files`
        // row (crash right after creating the file before registering stage_meta), unlink the
        // empty orphan without wiping the committed inode!
        if !has_active_row {
            let file_len = fs::metadata(&work_path).map(|m| m.len()).unwrap_or(0);
            if file_len == 0 {
                let _ = fs::remove_file(&work_path);
                continue;
            }
        }

        let base_extents = if entry.is_chunked() {
            meta.read_extents(inode)?
        } else {
            Vec::new()
        };

        let mut stage = StagedFile::open_for_recovery(
            local_cache,
            inode,
            base_extents,
            dirty_since_ns,
            entry.attr.mtime_ns,
            entry.attr.ctime_ns,
            stage_meta.as_deref(),
        )?;

        let missing_base_chunk = std::cell::Cell::new(false);
        let plan = match compute_sealed_extents_with_hydrate(&stage, local_cache, keys, &|cids| {
            missing_base_chunk.set(true);
            let first = cids
                .first()
                .map_or_else(|| "none".to_string(), ToString::to_string);
            Err(VfsError::Io(format!(
                "{} base Chunk(s) (first {first}) evicted from Local Cache during recovery",
                cids.len()
            )))
        }) {
            Ok(plan) => plan,
            Err(_) if missing_base_chunk.get() => {
                // At least one required untouched base Chunk is Evicted from Local Cache.
                // Keep mount offline-capable (ADR-0007): arm `seal_after_ns` with the
                // Volume's configured debounce, persist reconciled `StageMeta` so
                // `SpaceManager` accounting and subsequent restarts match `stage`, then
                // restore `stage` into `StagingTable` so dirty-range reads work offline and
                // sealing commits once `Hydrator` is attached and online.
                stage.seal_after_ns = Some(now_ns.saturating_add(seal_debounce_ns));
                stage.persist_stage_meta(local_cache)?;
                stage.guard_base_chunks(local_cache);
                let slot = staging.slot(inode);
                slot.lock().set_stage(stage);
                continue;
            }
            Err(err) => return Err(err),
        };
        let committed = commit_seal_plan(
            meta,
            local_cache,
            inode,
            &stage,
            plan,
            ChunkSyncMode::Full,
            now_ns,
            false,
        )?;
        if committed {
            stage.remove_work_file();
            local_cache.remove_active_write_file(inode)?;
        }
    }

    Ok(())
}

impl LocalVfs {
    fn rename_inner(
        &self,
        parent: InodeId,
        name: &[u8],
        new_parent: InodeId,
        new_name: &[u8],
        no_replace: bool,
    ) -> Result<(), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let new_name_str = validate_filename_bytes(new_name)?;
        let now_ns = self.clock.now_ns();
        let outcome = self.meta.submit(WriteOp::Rename {
            parent,
            name: name_str.to_owned(),
            new_parent,
            new_name: new_name_str.to_owned(),
            no_replace,
            now_ns,
        })?;
        if let WriteOutcome::DeletedInode(Some(deleted)) = outcome {
            self.handles.write().clear_freshly_created(deleted);
            self.discard_stage_for_unlinked(deleted);
            if let Some(h) = self.hydrator() {
                h.read_ahead().reset(deleted);
            }
        }
        Ok(())
    }
    /// Read symlink target bytes and the symlink's [`FileAttr`] from a single `HotCache`/metadata
    /// lookup (avoids a follow-up `getattr` FFI crossing in FSKit).
    pub fn readlink_with_attr(&self, inode: InodeId) -> Result<(Vec<u8>, FileAttr), VfsError> {
        let entry = self.meta.get_inode(inode)?;
        if entry.attr.kind != NodeKind::Symlink {
            return Err(VfsError::InvalidArgument("inode is not a symlink".into()));
        }
        let target = self.meta.read_symlink(inode)?;
        Ok((target, entry.attr.clone()))
    }

    /// Bounded `readdir` returning entries alongside the directory's non-zero verifier and exact
    /// EOF flag so FSKit avoids both a separate `getattr` and an extra 128-multiple EOF call.
    pub fn readdir_page(
        &self,
        inode: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<ReaddirPage, VfsError> {
        let dir = self.meta.get_inode(inode)?;
        if dir.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        let verifier = dir_verifier(&dir.attr);
        let (entries, eof) = self.meta.readdir_page(inode, offset, limit)?;
        Ok(ReaddirPage {
            entries,
            verifier,
            eof,
        })
    }

    /// Bounded `readdirplus` returning entries (with `has_xattrs` and staging overlays applied)
    /// alongside the directory's non-zero verifier and exact EOF flag.
    pub fn readdirplus_page(
        &self,
        inode: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<ReaddirPlusPage, VfsError> {
        let dir = self.meta.get_inode(inode)?;
        if dir.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        let verifier = dir_verifier(&dir.attr);
        // Sample `stage_clear_epoch` BEFORE reading metadata so if any staged inode seals and
        // clears its overlay mid-scan, we refresh entries without overlays via `meta.get_inode`
        // rather than returning stale pre-seal sizes.
        let epoch_before = self.staging.stage_clear_epoch();
        let (raw_entries, eof) = self.meta.readdirplus_page(inode, offset, limit)?;
        let mut entries = Vec::with_capacity(raw_entries.len());
        for (entry, cached) in raw_entries {
            let mut attr = cached.attr.clone();
            if let Some((staged_size, mtime_ns, ctime_ns)) =
                self.staging.staged_attr_overlay(entry.inode)
            {
                attr.size = staged_size;
                attr.mtime_ns = mtime_ns;
                attr.ctime_ns = ctime_ns;
            }
            entries.push(ReaddirPlusItem {
                entry,
                attr,
                has_xattrs: cached.has_xattrs,
            });
        }
        if self.staging.stage_clear_epoch() != epoch_before {
            for item in &mut entries {
                let overlay = self.staging.staged_attr_overlay(item.entry.inode);
                if let Some((staged_size, mtime_ns, ctime_ns)) = overlay {
                    item.attr.size = staged_size;
                    item.attr.mtime_ns = mtime_ns;
                    item.attr.ctime_ns = ctime_ns;
                } else {
                    match self.meta.get_inode(item.entry.inode) {
                        Ok(fresh) => {
                            item.attr = fresh.attr.clone();
                            item.has_xattrs = fresh.has_xattrs;
                        }
                        Err(VfsError::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        Ok(ReaddirPlusPage {
            entries,
            verifier,
            eof,
        })
    }
}

impl LocalVfs {
    /// Resolve `(parent, name)` through the dentry cache fast path or SQLite miss path,
    /// returning only the child inode when `want_canonical_name` is false (preserving the
    /// zero-allocation `get_dentry_id` lookup for `lookup`).
    fn resolve_dentry(
        &self,
        parent: InodeId,
        name: &[u8],
        want_canonical_name: bool,
    ) -> Result<(InodeId, Option<String>), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let folded = fold_filename_cow(name_str, self.meta.case_policy());
        // CS-05: Dentry cache entries are only populated under verified Directory parents (inodes
        // are never reused and kind is immutable), so warm positive/negative hits can skip the
        // redundant `get_inode(parent)` fetch while misses still enforce `ENOTDIR`/`ENOENT`.
        if want_canonical_name {
            if let Some(hit) = self.meta.cache().get_dentry(parent, &folded) {
                let entry = hit.ok_or(VfsError::NotFound)?;
                return Ok((
                    entry.inode,
                    Some(entry.canonical_name_or(&folded).to_owned()),
                ));
            }
        } else if let Some(hit) = self.meta.cache().get_dentry_id(parent, &folded) {
            let (child_inode, _) = hit.ok_or(VfsError::NotFound)?;
            return Ok((child_inode, None));
        }

        let parent_entry = self.meta.get_inode(parent)?;
        if parent_entry.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }

        let (child_inode, _, canonical_name) = self
            .meta
            .lookup_dentry_miss(parent, &folded)?
            .ok_or(VfsError::NotFound)?;
        Ok((child_inode, want_canonical_name.then_some(canonical_name)))
    }
}

impl Vfs for LocalVfs {
    fn case_policy(&self) -> CasePolicy {
        self.meta.case_policy()
    }

    fn statfs(&self) -> Result<StatFs, VfsError> {
        let frsize = u64::from(VFS_BLOCK_SIZE);
        let blocks = self.virtual_capacity_bytes / frsize;
        let used_files = self.meta.count_inodes()?;
        let max_files = u64::MAX / 2;
        Ok(StatFs {
            blocks,
            bfree: blocks,
            bavail: blocks,
            files: max_files,
            ffree: max_files.saturating_sub(used_files),
            bsize: VFS_PREFERRED_IO_SIZE,
            namelen: VFS_MAX_NAME_LEN,
            frsize: VFS_BLOCK_SIZE,
        })
    }

    fn lookup(&self, parent: InodeId, name: &[u8]) -> Result<FileAttr, VfsError> {
        let (child_inode, _) = self.resolve_dentry(parent, name, false)?;
        self.getattr(child_inode)
    }

    fn lookup_with_name(
        &self,
        parent: InodeId,
        name: &[u8],
    ) -> Result<(FileAttr, String), VfsError> {
        let (child_inode, canonical_name) = self.resolve_dentry(parent, name, true)?;
        let attr = self.getattr(child_inode)?;
        Ok((
            attr,
            canonical_name.expect("want_canonical_name=true returns the canonical name"),
        ))
    }

    fn getattr(&self, inode: InodeId) -> Result<FileAttr, VfsError> {
        // Read the wait-free seqlock overlay BEFORE `meta.get_inode` so a concurrent Phase-3
        // seal transition (which commits `meta.db` + `HotCache` before clearing the overlay with
        // Release ordering) can never observe a stale pre-seal size paired with a `None` overlay.
        let overlay = self.staging.staged_attr_overlay(inode);
        let mut attr = self.meta.get_inode(inode)?.attr.clone();
        if let Some((staged_size, mtime_ns, ctime_ns)) = overlay {
            attr.size = staged_size;
            attr.mtime_ns = mtime_ns;
            attr.ctime_ns = ctime_ns;
        }
        Ok(attr)
    }

    fn setattr(&self, inode: InodeId, attr: SetAttr) -> Result<FileAttr, VfsError> {
        let now_ns = self.clock.now_ns();
        let slot = self.staging.slot(inode);
        let mut guard = slot.lock();

        if guard.has_inline_pending() {
            self.flush_inline_pending(&mut guard, inode, false)?;
        }

        if let Some(new_size) = attr.size {
            if let Some(h) = self.hydrator() {
                h.read_ahead().reset(inode);
            }
            let entry = self.meta.get_inode(inode)?;
            match entry.attr.kind {
                NodeKind::RegularFile => {}
                NodeKind::Directory => {
                    drop(guard);
                    self.staging.prune_if_idle(inode);
                    return Err(VfsError::IsDirectory);
                }
                NodeKind::Symlink => {
                    drop(guard);
                    self.staging.prune_if_idle(inode);
                    return Err(VfsError::InvalidArgument(
                        "cannot truncate a symlink".into(),
                    ));
                }
            }

            let needs_staging =
                guard.stage().is_some() || entry.is_chunked() || new_size > INLINE_MAX_BYTES as u64;

            if needs_staging {
                let before_dirty = guard.stage().map_or(0, StagedFile::dirty_bytes_total);
                let reservation = if new_size > entry.attr.size {
                    let seed_bytes = if guard.stage().is_none() && !entry.is_chunked() {
                        entry.attr.size
                    } else {
                        0
                    };
                    self.admit_write_bytes(seed_bytes)?
                } else {
                    None
                };
                let stage = self.ensure_stage(&mut guard, inode, now_ns)?;
                let mtime_ns = attr.mtime_ns.unwrap_or(now_ns);
                let ctime_ns = attr.ctime_ns.unwrap_or(now_ns);
                if let Err(err) = stage.truncate(new_size, mtime_ns, ctime_ns) {
                    let cur_dirty = stage.dirty_bytes_total();
                    if let Some(res) = reservation {
                        res.commit(cur_dirty.saturating_sub(before_dirty));
                    } else if cur_dirty > before_dirty
                        && let Some(sm) = self.space_manager()
                    {
                        sm.add_dirty(cur_dirty - before_dirty);
                    }
                    return Err(err);
                }
                let after_dirty = stage.dirty_bytes_total();
                if let Some(res) = reservation {
                    res.commit(after_dirty.saturating_sub(before_dirty));
                    if before_dirty > after_dirty
                        && let Some(sm) = self.space_manager()
                    {
                        sm.sub_dirty(before_dirty - after_dirty);
                    }
                } else if let Some(sm) = self.space_manager() {
                    if after_dirty > before_dirty {
                        sm.add_dirty(after_dirty - before_dirty);
                    } else if before_dirty > after_dirty {
                        sm.sub_dirty(before_dirty - after_dirty);
                    }
                }
                stage.persist_stage_meta_if_dirty(&self.local_cache)?;
                let seal_deadline = (!self.handles.read().has_writable_handles(inode))
                    .then(|| now_ns.saturating_add(self.seal_debounce_ns));
                let staged_size = stage.staged_size;
                let staged_mtime = stage.mtime_ns;
                let staged_ctime = stage.ctime_ns;
                if let Some(deadline) = seal_deadline {
                    guard.set_seal_after_ns(Some(deadline));
                }
                guard.sync_overlay();

                // Apply any non-size attribute changes (mode/owner/flags/atime/crtime) in meta.db
                // without touching committed_size or file_extents.
                let non_size = SetAttr { size: None, ..attr };
                let has_non_size = non_size.mode.is_some()
                    || non_size.owner.is_some()
                    || non_size.atime_ns.is_some()
                    || non_size.crtime_ns.is_some()
                    || non_size.flags.is_some();

                let mut updated_attr = if has_non_size {
                    match self.meta.submit(WriteOp::SetAttr {
                        inode,
                        attr: non_size,
                        now_ns,
                    })? {
                        WriteOutcome::Attr(updated) => updated.attr,
                        _ => {
                            return Err(VfsError::Io(
                                "unexpected writer outcome for setattr".into(),
                            ));
                        }
                    }
                } else {
                    drop(guard);
                    self.meta.record_fs_mutation_inode(inode);
                    let mut attr = entry.attr.clone();
                    attr.size = staged_size;
                    attr.mtime_ns = staged_mtime;
                    attr.ctime_ns = staged_ctime;
                    return Ok(attr);
                };

                updated_attr.size = staged_size;
                updated_attr.mtime_ns = staged_mtime;
                updated_attr.ctime_ns = staged_ctime;
                return Ok(updated_attr);
            }
        }

        let explicit_mtime = attr.mtime_ns;
        let inline_size_gt_zero = attr.size.is_some_and(|s| s > 0);
        let mut updated = match self.meta.submit(WriteOp::SetAttr {
            inode,
            attr,
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => entry.attr,
            _ => return Err(VfsError::Io("unexpected writer outcome for setattr".into())),
        };
        if let Some(stage) = guard.stage_mut() {
            if let Some(mtime) = explicit_mtime {
                stage.mtime_ns = mtime;
            }
            stage.ctime_ns = updated.ctime_ns;
            stage.mark_stage_meta_dirty();
            stage.persist_stage_meta_if_dirty(&self.local_cache)?;
            updated.size = stage.staged_size;
            updated.mtime_ns = stage.mtime_ns;
            updated.ctime_ns = stage.ctime_ns;
            guard.sync_overlay();
        } else {
            if inline_size_gt_zero {
                self.handles.write().clear_freshly_created(inode);
            }
            drop(guard);
            self.staging.prune_if_idle(inode);
        }
        Ok(updated)
    }

    fn readdir(&self, inode: InodeId, offset: u64) -> Result<Vec<DirEntry>, VfsError> {
        self.readdir_limited(inode, offset, None)
    }

    fn readdir_limited(
        &self,
        inode: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<Vec<DirEntry>, VfsError> {
        self.readdir_page(inode, offset, limit).map(|p| p.entries)
    }

    fn readdirplus(&self, inode: InodeId, offset: u64) -> Result<Vec<DirEntryPlus>, VfsError> {
        self.readdirplus_limited(inode, offset, None)
    }

    fn readdirplus_limited(
        &self,
        inode: InodeId,
        offset: u64,
        limit: Option<usize>,
    ) -> Result<Vec<DirEntryPlus>, VfsError> {
        self.readdirplus_page(inode, offset, limit).map(|page| {
            page.entries
                .into_iter()
                .map(|item| DirEntryPlus {
                    entry: item.entry,
                    attr: item.attr,
                })
                .collect()
        })
    }

    fn open(&self, inode: InodeId, flags: OpenFlags) -> Result<OpenResult, VfsError> {
        // Reserve an open-ref BEFORE reading metadata so a concurrent `unlink`/`rename`
        // cannot hard-delete `inode` while `open` is in flight, and fail fast if an
        // uncommitted hard-deletion has already claimed `inode`.
        self.handles.write().reserve_for_open(inode)?;

        let result = (|| {
            self.flush_pending_inline_if_any(inode, false)?;
            let entry = self.meta.get_inode(inode)?;
            if entry.attr.nlink == 0 {
                return Err(VfsError::NotFound);
            }
            match entry.attr.kind {
                NodeKind::Directory => {
                    if flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::TRUNCATE) {
                        return Err(VfsError::IsDirectory);
                    }
                    Ok(entry.write_generation)
                }
                NodeKind::Symlink => {
                    if flags.contains(OpenFlags::TRUNCATE) {
                        return Err(VfsError::InvalidArgument(
                            "cannot truncate a symlink".into(),
                        ));
                    }
                    Ok(entry.write_generation)
                }
                NodeKind::RegularFile => {
                    let is_writable =
                        flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::APPEND);
                    if flags.contains(OpenFlags::TRUNCATE) {
                        if let Some(h) = self.hydrator() {
                            h.read_ahead().reset(inode);
                        }
                        let now_ns = self.clock.now_ns();
                        let slot = self.staging.slot(inode);
                        let mut guard = slot.lock();
                        if guard.stage().is_some() || entry.is_chunked() {
                            // DESIGN.md §5: O_TRUNC stages inside work/<inode>.dat without
                            // dropping committed file_extents until seal confirms size <= 4 KiB!
                            let before_dirty =
                                guard.stage().map_or(0, StagedFile::dirty_bytes_total);
                            let stage = self.ensure_stage(&mut guard, inode, now_ns)?;
                            stage.truncate(0, now_ns, now_ns)?;
                            if before_dirty > 0
                                && let Some(sm) = self.space_manager()
                            {
                                sm.sub_dirty(before_dirty);
                            }
                            stage.persist_stage_meta_if_dirty(&self.local_cache)?;
                            if is_writable {
                                guard.set_seal_after_ns(None);
                            }
                            guard.sync_overlay();
                            drop(guard);
                            self.meta.record_fs_mutation_inode(inode);
                            Ok(entry.write_generation)
                        } else {
                            let res = match self
                                .meta
                                .submit(WriteOp::TruncateOnOpen { inode, now_ns })?
                            {
                                WriteOutcome::Attr(updated) => Ok(updated.write_generation),
                                _ => Err(VfsError::Io(
                                    "unexpected writer outcome for truncate_on_open".into(),
                                )),
                            };
                            drop(guard);
                            self.staging.prune_if_idle(inode);
                            res
                        }
                    } else {
                        if is_writable && let Some(slot) = self.staging.get_existing_slot(inode) {
                            let mut guard = slot.lock();
                            if guard.set_seal_after_ns(None) {
                                // Suppress debounced sealing and invalidate any in-flight unlocked
                                // Phase-2 seal while a new writable handle is open.
                                guard.bump_seal_gen();
                            }
                        }
                        Ok(entry.write_generation)
                    }
                }
            }
        })();

        match result {
            Ok(write_generation) => {
                let fh = self.handles.write().promote_reservation(inode, flags);
                Ok(OpenResult {
                    fh,
                    write_generation,
                })
            }
            Err(err) => {
                self.release_open_reservation(inode);
                Err(err)
            }
        }
    }

    fn read(&self, fh: FileHandle, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let (outcome, inode, extents, _) =
            self.try_read_inline_detailed(fh, offset, size, false)?;
        match outcome {
            InlineReadResult::Ready(data) => {
                if let Some(exts) = extents
                    && let Some(hydrator) = self.hydrator()
                {
                    let _ = hydrator.maybe_prefetch_after_read(
                        inode,
                        exts.as_slice(),
                        offset,
                        data.len() as u64,
                    );
                }
                Ok(data)
            }
            InlineReadResult::MissingChunks(missing) => {
                self.read_cold_blocking(fh, offset, size, missing)
            }
        }
    }

    fn try_read_inline(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
    ) -> Result<ReadOutcome, VfsError> {
        let (outcome, inode, extents, _) =
            self.try_read_inline_detailed(fh, offset, size, false)?;
        match outcome {
            InlineReadResult::Ready(data) => {
                if let Some(exts) = extents
                    && let Some(hydrator) = self.hydrator()
                {
                    let _ = hydrator.maybe_prefetch_after_read(
                        inode,
                        exts.as_slice(),
                        offset,
                        data.len() as u64,
                    );
                }
                Ok(ReadOutcome::Ready(data))
            }
            InlineReadResult::MissingChunks(missing) => Ok(ReadOutcome::NeedsHydrate(missing)),
        }
    }

    fn try_read_inline_into(
        &self,
        fh: FileHandle,
        offset: u64,
        buf: &mut ReadBuf<'_>,
    ) -> Result<ReadIntoOutcome, VfsError> {
        self.try_read_target_into(ReadTarget::Handle(fh), offset, buf, false)
            .map(|(outcome, _)| outcome)
    }

    fn try_read_inode_into(
        &self,
        inode: InodeId,
        offset: u64,
        buf: &mut ReadBuf<'_>,
    ) -> Result<(ReadIntoOutcome, Option<FileAttr>), VfsError> {
        LocalVfs::try_read_inode_into(self, inode, offset, buf)
    }

    fn read_cold_async(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
        missing_chunks: Vec<ChunkId>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, VfsError>> + Send + '_>> {
        Box::pin(async move {
            self.read_async_with_missing(ReadTarget::Handle(fh), offset, size, missing_chunks, true)
                .await
                .map(|(data, _)| data)
        })
    }

    fn read_cold_inode_async(
        &self,
        inode: InodeId,
        offset: u64,
        size: u32,
        missing_chunks: Vec<ChunkId>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, VfsError>> + Send + '_>> {
        Box::pin(async move {
            self.read_async_with_missing(
                ReadTarget::Inode(inode),
                offset,
                size,
                missing_chunks,
                true,
            )
            .await
            .map(|(data, _)| data)
        })
    }

    fn attach_remote_runtime(&self, handle: tokio::runtime::Handle) {
        *self.remote_runtime_handle.lock() = Some(handle.clone());
        if let Some(h) = self.hydrator() {
            h.set_runtime_handle(handle);
        }
        if !self.deferred_pin_hydrates.lock().is_empty() {
            self.pin_wake_notify.notify_one();
        }
    }

    fn write(&self, fh: FileHandle, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        self.write_inner(fh, offset, data, false, false)
            .map(|(n, _)| n)
    }

    fn write_with_options(
        &self,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        preserve_mtime: bool,
    ) -> Result<u32, VfsError> {
        self.write_inner(fh, offset, data, preserve_mtime, false)
            .map(|(n, _)| n)
    }

    fn create(
        &self,
        parent: InodeId,
        name: &[u8],
        mode: u32,
        flags: OpenFlags,
        owner: PrincipalId,
    ) -> Result<(FileAttr, OpenResult), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        // `op_create` reserves the open-ref on the writer thread before any subsequent
        // `unlink`/`rename` can observe `open_count == 0`.
        let (mut created, is_new) = match self.meta.submit(WriteOp::Create {
            parent,
            name: name_str.to_owned(),
            mode,
            flags,
            owner,
            now_ns,
        })? {
            WriteOutcome::Created { entry, is_new } => (entry, is_new),
            _ => return Err(VfsError::Io("unexpected writer outcome for create".into())),
        };
        if !is_new && flags.contains(OpenFlags::TRUNCATE) {
            if let Some(slot) = self.staging.get_existing_slot(created.attr.inode) {
                let mut guard = slot.lock();
                let _ = guard.take_inline_pending();
            }
        } else if !is_new
            && let Some(refreshed_attr) =
                self.flush_pending_inline_if_any(created.attr.inode, false)?
        {
            if let Ok(fresh) = self.meta.get_inode(created.attr.inode) {
                created = (*fresh).clone();
            } else {
                created.attr = refreshed_attr;
            }
        }
        if is_new && (flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::APPEND)) {
            self.handles
                .write()
                .mark_freshly_created(created.attr.inode);
        }

        let mut attr = created.attr.clone();
        let is_writable = flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::APPEND);
        if !is_new && flags.contains(OpenFlags::TRUNCATE) {
            if let Some(h) = self.hydrator() {
                h.read_ahead().reset(attr.inode);
            }
            let slot = self.staging.slot(attr.inode);
            let mut guard = slot.lock();
            if guard.stage().is_some() || created.is_chunked() {
                let before_dirty = guard.stage().map_or(0, StagedFile::dirty_bytes_total);
                let stage = self.ensure_stage(&mut guard, attr.inode, now_ns)?;
                stage.truncate(0, now_ns, now_ns)?;
                if before_dirty > 0
                    && let Some(sm) = self.space_manager()
                {
                    sm.sub_dirty(before_dirty);
                }
                stage.persist_stage_meta_if_dirty(&self.local_cache)?;
                if is_writable {
                    guard.set_seal_after_ns(None);
                } else if !self.handles.read().has_writable_handles(attr.inode)
                    && guard.stage().and_then(|s| s.seal_after_ns).is_none()
                {
                    guard.set_seal_after_ns(Some(now_ns.saturating_add(self.seal_debounce_ns)));
                }
                guard.sync_overlay();
                drop(guard);
                self.meta.record_fs_mutation_inode(attr.inode);
                attr.size = 0;
                attr.mtime_ns = now_ns;
                attr.ctime_ns = now_ns;
            } else {
                drop(guard);
                self.staging.prune_if_idle(attr.inode);
            }
        } else if !is_new
            && is_writable
            && let Some(slot) = self.staging.get_existing_slot(attr.inode)
        {
            let mut guard = slot.lock();
            if guard.set_seal_after_ns(None) {
                guard.bump_seal_gen();
            }
        }

        let fh = self
            .handles
            .write()
            .promote_reservation(created.attr.inode, flags);
        Ok((
            attr,
            OpenResult {
                fh,
                write_generation: created.write_generation,
            },
        ))
    }

    fn mkdir(
        &self,
        parent: InodeId,
        name: &[u8],
        mode: u32,
        owner: PrincipalId,
    ) -> Result<FileAttr, VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        match self.meta.submit(WriteOp::Mkdir {
            parent,
            name: name_str.to_owned(),
            mode,
            owner,
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => Ok(entry.attr),
            _ => Err(VfsError::Io("unexpected writer outcome for mkdir".into())),
        }
    }

    fn unlink(&self, parent: InodeId, name: &[u8]) -> Result<(), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        let outcome = self.meta.submit(WriteOp::Unlink {
            parent,
            name: name_str.to_owned(),
            now_ns,
        })?;
        if let WriteOutcome::DeletedInode(Some(deleted)) = outcome {
            self.handles.write().clear_freshly_created(deleted);
            self.discard_stage_for_unlinked(deleted);
            if let Some(h) = self.hydrator() {
                h.read_ahead().reset(deleted);
            }
        }
        Ok(())
    }

    fn rmdir(&self, parent: InodeId, name: &[u8]) -> Result<(), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        self.meta.submit(WriteOp::Rmdir {
            parent,
            name: name_str.to_owned(),
            now_ns,
        })?;
        Ok(())
    }

    fn rename(
        &self,
        parent: InodeId,
        name: &[u8],
        new_parent: InodeId,
        new_name: &[u8],
    ) -> Result<(), VfsError> {
        self.rename_inner(parent, name, new_parent, new_name, false)
    }

    fn rename_noreplace(
        &self,
        parent: InodeId,
        name: &[u8],
        new_parent: InodeId,
        new_name: &[u8],
    ) -> Result<(), VfsError> {
        self.rename_inner(parent, name, new_parent, new_name, true)
    }

    fn link(
        &self,
        inode: InodeId,
        new_parent: InodeId,
        new_name: &[u8],
    ) -> Result<FileAttr, VfsError> {
        let new_name_str = validate_filename_bytes(new_name)?;
        let now_ns = self.clock.now_ns();
        let _ = self.flush_pending_inline_if_any(inode, false)?;
        match self.meta.submit(WriteOp::Link {
            inode,
            new_parent,
            new_name: new_name_str.to_owned(),
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => Ok(entry.attr),
            _ => Err(VfsError::Io("unexpected writer outcome for link".into())),
        }
    }

    fn symlink(
        &self,
        parent: InodeId,
        name: &[u8],
        target: &[u8],
        owner: PrincipalId,
    ) -> Result<FileAttr, VfsError> {
        let name_str = validate_filename_bytes(name)?;
        if target.is_empty() || target.contains(&0) {
            return Err(VfsError::InvalidArgument(
                "symlink target must be non-empty and contain no NUL bytes".into(),
            ));
        }
        let now_ns = self.clock.now_ns();
        match self.meta.submit(WriteOp::Symlink {
            parent,
            name: name_str.to_owned(),
            target: target.to_vec(),
            owner,
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => Ok(entry.attr),
            _ => Err(VfsError::Io("unexpected writer outcome for symlink".into())),
        }
    }

    fn readlink(&self, inode: InodeId) -> Result<Vec<u8>, VfsError> {
        let entry = self.meta.get_inode(inode)?;
        if entry.attr.kind != NodeKind::Symlink {
            return Err(VfsError::InvalidArgument("inode is not a symlink".into()));
        }
        self.meta.read_symlink(inode)
    }

    fn setxattr(
        &self,
        inode: InodeId,
        name: &[u8],
        value: &[u8],
        flags: XattrFlags,
    ) -> Result<(), VfsError> {
        let name_str = validate_xattr_name(name)?;
        let now_ns = self.clock.now_ns();
        let _ = self.flush_pending_inline_if_any(inode, false)?;
        self.meta.submit(WriteOp::SetXattr {
            inode,
            name: name_str.to_owned(),
            value: value.to_vec(),
            flags,
            now_ns,
        })?;
        Ok(())
    }

    fn getxattr(&self, inode: InodeId, name: &[u8]) -> Result<Vec<u8>, VfsError> {
        let name_str = validate_xattr_name(name)?;
        let entry = self.meta.get_inode(inode)?;
        if !entry.has_xattrs {
            return Err(VfsError::NoData);
        }
        self.meta.get_xattr(inode, name_str)
    }

    fn listxattr(&self, inode: InodeId) -> Result<Vec<String>, VfsError> {
        let entry = self.meta.get_inode(inode)?;
        if !entry.has_xattrs {
            return Ok(Vec::new());
        }
        self.meta.list_xattrs(inode)
    }

    fn removexattr(&self, inode: InodeId, name: &[u8]) -> Result<(), VfsError> {
        let name_str = validate_xattr_name(name)?;
        let entry = self.meta.get_inode(inode)?;
        if !entry.has_xattrs {
            return Err(VfsError::NoData);
        }
        let now_ns = self.clock.now_ns();
        let _ = self.flush_pending_inline_if_any(inode, false)?;
        self.meta.submit(WriteOp::RemoveXattr {
            inode,
            name: name_str.to_owned(),
            now_ns,
        })?;
        Ok(())
    }

    fn flock(&self, fh: FileHandle, op: FlockOp) -> Result<(), VfsError> {
        let inode = {
            let r = self.handles.read();
            let state = r.get(fh).ok_or(VfsError::BadFileHandle)?;
            if state.has_locks {
                state.inode
            } else if op.kind == FlockKind::Unlock {
                return Ok(());
            } else {
                drop(r);
                let mut w = self.handles.write();
                let state = w.get_mut(fh).ok_or(VfsError::BadFileHandle)?;
                if !state.has_locks {
                    state.has_locks = true;
                    self.locks.register_handle(fh);
                }
                state.inode
            }
        };
        self.locks.flock(inode, fh, op)
    }

    fn getlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
    ) -> Result<Option<ByteRangeLock>, VfsError> {
        let _ = self.meta.get_inode(inode)?;
        self.locks.getlk(inode, owner, lock)
    }

    fn setlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
        blocking: bool,
    ) -> Result<(), VfsError> {
        let _ = self.meta.get_inode(inode)?;
        self.locks.setlk(inode, owner, lock, blocking)
    }

    fn release_posix_locks(&self, inode: InodeId, owner: LockOwner) -> Result<(), VfsError> {
        self.locks.release_posix_locks(inode, owner);
        Ok(())
    }

    fn fsync(&self, fh: FileHandle, _datasync: bool) -> Result<(), VfsError> {
        let state = self.handles.read().get(fh).ok_or(VfsError::BadFileHandle)?;
        let inode = state.inode;

        let mut wal_synced = false;
        if let Some(slot) = self.staging.get_existing_slot(inode) {
            let mut guard = slot.lock();
            if guard.has_inline_pending() {
                // Coalesced Inline Payload writes commit + fdatasync(meta.db-wal) in one
                // writer-thread round-trip, preserving ADR-0007 local durability.
                self.flush_inline_pending(&mut guard, inode, true)?;
                wal_synced = true;
            } else if let Some(stage) = guard.stage_mut() {
                // fsync() syncs work/<inode>.dat, persists stage_meta, updates inode attrs,
                // and calls fdatasync(meta.db-wal) in one writer-thread round-trip.
                self.sync_stage_work_file_and_attr(inode, stage, true)?;
                wal_synced = true;
            }
        }

        if !wal_synced {
            self.meta.submit(WriteOp::FsyncWal)?;
        }
        Ok(())
    }

    fn fsyncdir(&self, inode: InodeId, _datasync: bool) -> Result<(), VfsError> {
        let entry = self.meta.get_inode(inode)?;
        if entry.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        self.meta.submit(WriteOp::FsyncWal)?;
        Ok(())
    }

    fn release(&self, fh: FileHandle) -> Result<(), VfsError> {
        let ReleasedHandle {
            inode,
            should_sweep,
            last_writer_closed,
            no_open_handles,
            has_locks,
        } = self
            .handles
            .write()
            .release(fh)
            .ok_or(VfsError::BadFileHandle)?;
        self.locks.on_release(fh, has_locks);

        if should_sweep {
            self.handles.write().clear_freshly_created(inode);
            self.discard_stage_for_unlinked(inode);
            self.meta.submit(WriteOp::SweepIfUnlinked { inode })?;
            return Ok(());
        }

        if last_writer_closed || no_open_handles {
            if let Some(slot) = self.staging.get_existing_slot(inode) {
                let mut guard = slot.lock();
                if guard.stage().is_some() {
                    if last_writer_closed {
                        guard.set_seal_after_ns(Some(
                            self.clock.now_ns().saturating_add(self.seal_debounce_ns),
                        ));
                        guard.persist_stage_meta_if_dirty(&self.local_cache)?;
                    }
                } else if guard.has_inline_pending() {
                    self.flush_inline_pending(&mut guard, inode, false)?;
                    self.handles.write().clear_freshly_created(inode);
                    drop(guard);
                    self.staging.prune_if_idle(inode);
                } else {
                    self.handles.write().clear_freshly_created(inode);
                }
            } else {
                self.handles.write().clear_freshly_created(inode);
            }
        }

        Ok(())
    }
}

enum InlineReadResult {
    Ready(Vec<u8>),
    MissingChunks(Vec<ChunkId>),
}

#[derive(Clone, Copy)]
enum ReadTarget {
    Handle(FileHandle),
    Inode(InodeId),
}

impl ReadTarget {
    #[inline]
    fn resolve_inode(self, handles: &RwLock<HandleTable>) -> Result<InodeId, VfsError> {
        match self {
            Self::Handle(fh) => handles
                .read()
                .get(fh)
                .map(|s| s.inode)
                .ok_or(VfsError::BadFileHandle),
            Self::Inode(inode) => Ok(inode),
        }
    }
}

impl LocalVfs {
    /// Attempt an inline `Local Cache` read on an open [`FileHandle`] directly into `buf`,
    /// returning the inode's current [`FileAttr`] alongside [`ReadIntoOutcome::Ready`] so
    /// FSKit avoids a follow-up `getattr` FFI crossing.
    pub fn try_read_inline_into_with_attr(
        &self,
        fh: FileHandle,
        offset: u64,
        buf: &mut ReadBuf<'_>,
    ) -> Result<(ReadIntoOutcome, Option<FileAttr>), VfsError> {
        self.try_read_target_into(ReadTarget::Handle(fh), offset, buf, true)
    }

    /// Attempt a handle-less inline `Local Cache` read for `inode` directly into `buf`,
    /// returning the inode's current [`FileAttr`] alongside [`ReadIntoOutcome::Ready`] without
    /// opening/releasing a transient handle or touching `LockManager` (`CS-06`).
    pub fn try_read_inode_into(
        &self,
        inode: InodeId,
        offset: u64,
        buf: &mut ReadBuf<'_>,
    ) -> Result<(ReadIntoOutcome, Option<FileAttr>), VfsError> {
        self.try_read_target_into(ReadTarget::Inode(inode), offset, buf, true)
    }

    fn try_read_target_into(
        &self,
        target: ReadTarget,
        offset: u64,
        buf: &mut ReadBuf<'_>,
        want_attr: bool,
    ) -> Result<(ReadIntoOutcome, Option<FileAttr>), VfsError> {
        let now_ns = self.clock.now_ns();
        self.note_activity_at(now_ns);
        let (outcome, inode, extents, attr) = try_read_inline_into_parts(
            &self.handles,
            &self.staging,
            &self.meta,
            &self.local_cache,
            now_ns,
            self.hydrator.read().is_some(),
            want_attr,
            target,
            offset,
            buf,
        )?;
        match outcome {
            ReadIntoOutcome::Ready(n) => {
                if let Some(exts) = extents
                    && let Some(hydrator) = self.hydrator()
                {
                    let _ = hydrator.maybe_prefetch_after_read(
                        inode,
                        exts.as_slice(),
                        offset,
                        n as u64,
                    );
                }
                Ok((ReadIntoOutcome::Ready(n), attr))
            }
            ReadIntoOutcome::NeedsHydrate(missing) => {
                Ok((ReadIntoOutcome::NeedsHydrate(missing), None))
            }
        }
    }

    /// Asynchronously read `(fh, offset, size)`, hydrating any evicted remote `Chunks` via the
    /// attached [`Hydrator`] (using detached `singleflight`) and triggering sequential prefetch.
    pub async fn read_async(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>, VfsError> {
        self.read_async_with_attr(fh, offset, size)
            .await
            .map(|(data, _)| data)
    }

    /// Asynchronously read `(fh, offset, size)` and return both bytes and inline [`FileAttr`].
    pub async fn read_async_with_attr(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
    ) -> Result<(Vec<u8>, FileAttr), VfsError> {
        self.note_activity();
        self.read_async_with_missing(ReadTarget::Handle(fh), offset, size, Vec::new(), true)
            .await
    }

    /// Handle-less asynchronous cold read by [`InodeId`], returning both bytes and inline
    /// [`FileAttr`] without opening or releasing a transient handle (`CS-06`).
    pub async fn read_inode_async_with_attr(
        &self,
        inode: InodeId,
        offset: u64,
        size: u32,
    ) -> Result<(Vec<u8>, FileAttr), VfsError> {
        self.note_activity();
        self.read_async_with_missing(ReadTarget::Inode(inode), offset, size, Vec::new(), true)
            .await
    }

    async fn read_async_with_missing(
        &self,
        target: ReadTarget,
        offset: u64,
        size: u32,
        mut pending_missing: Vec<ChunkId>,
        allow_prefetch: bool,
    ) -> Result<(Vec<u8>, FileAttr), VfsError> {
        self.note_activity();
        const MAX_HYDRATE_ATTEMPTS: usize = 3;
        let cold_read_inode = if allow_prefetch {
            target.resolve_inode(&self.handles).ok()
        } else {
            None
        };
        for _ in 0..MAX_HYDRATE_ATTEMPTS {
            if !pending_missing.is_empty() {
                let hydrator = self.hydrator().ok_or_else(|| {
                    VfsError::Io("chunk missing from Local Cache and no Hydrator attached".into())
                })?;
                if let Some(inode) = cold_read_inode {
                    hydrator
                        .hydrate_chunks_for_cold_read(inode, &pending_missing)
                        .await
                        .map_err(HydrateError::into_vfs_error)?;
                } else {
                    hydrator
                        .hydrate_chunks(&pending_missing)
                        .await
                        .map_err(HydrateError::into_vfs_error)?;
                }
                pending_missing.clear();
            }

            // Offload SQLite / `pread` local read off Tokio `remote_rt` worker threads.
            let handles = self.handles.clone();
            let staging = self.staging.clone();
            let meta = self.meta.clone();
            let local_cache = self.local_cache.clone();
            let clock = self.clock.clone();
            let has_hydrator = self.hydrator.read().is_some();

            let (outcome, inode, extents, attr) = tokio::task::spawn_blocking(move || {
                let now_ns = clock.now_ns();
                try_read_inline_detailed_parts(
                    &handles,
                    &staging,
                    &meta,
                    &local_cache,
                    now_ns,
                    has_hydrator,
                    true,
                    target,
                    offset,
                    size,
                )
            })
            .await
            .map_err(|e| VfsError::Io(format!("spawn_blocking inline read failed: {e}")))??;

            match outcome {
                InlineReadResult::Ready(data) => {
                    if allow_prefetch
                        && let Some(exts) = extents
                        && let Some(hydrator) = self.hydrator()
                    {
                        let exts_slice = exts.as_slice();
                        let _ = hydrator.maybe_prefetch_after_read(
                            inode,
                            exts_slice,
                            offset,
                            data.len() as u64,
                        );
                    }
                    let file_attr = match attr {
                        Some(a) => a,
                        None => self.getattr(inode)?,
                    };
                    return Ok((data, file_attr));
                }
                InlineReadResult::MissingChunks(missing) => {
                    pending_missing = missing;
                }
            }
        }
        Err(VfsError::Io(
            "chunk repeatedly evicted during read hydration".into(),
        ))
    }

    fn read_cold_blocking(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
        missing_chunks: Vec<ChunkId>,
    ) -> Result<Vec<u8>, VfsError> {
        // 1. Prefer an explicit persistent runtime handle (e.g. `remote_rt`) if configured.
        if let Some(handle) = self.hydrator().and_then(|h| h.runtime_handle()) {
            let fut = async move {
                self.read_async_with_missing(
                    ReadTarget::Handle(fh),
                    offset,
                    size,
                    missing_chunks,
                    true,
                )
                .await
                .map(|(data, _)| data)
            };
            if let Ok(cur) = tokio::runtime::Handle::try_current() {
                if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                    return tokio::task::block_in_place(|| handle.block_on(fut));
                }
                // Current thread is a `current_thread` runtime: run `handle.block_on` on a scoped
                // OS thread so we don't panic calling `block_on` from inside a runtime.
                return thread::scope(|s| {
                    s.spawn(|| handle.block_on(fut))
                        .join()
                        .unwrap_or_else(|_| Err(VfsError::Io("cold-read thread panicked".into())))
                });
            }
            return handle.block_on(fut);
        }

        // 2. If already on a multi-threaded Tokio runtime, use `block_in_place`.
        if let Ok(handle) = tokio::runtime::Handle::try_current()
            && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        {
            return tokio::task::block_in_place(|| {
                handle.block_on(async move {
                    self.read_async_with_missing(
                        ReadTarget::Handle(fh),
                        offset,
                        size,
                        missing_chunks,
                        true,
                    )
                    .await
                    .map(|(data, _)| data)
                })
            });
        }

        // 3. Fallback when invoked from a non-Tokio thread or a `current_thread` Tokio runtime
        //    with no persistent handle: run on a scoped OS thread with a temporary runtime, and
        //    disable background prefetch (`allow_prefetch = false`) so no doomed prefetch task is
        //    spawned onto the throwaway runtime right before it drops.
        thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| VfsError::Io(format!("build cold-read runtime failed: {e}")))?;
                rt.block_on(async move {
                    self.read_async_with_missing(
                        ReadTarget::Handle(fh),
                        offset,
                        size,
                        missing_chunks,
                        false,
                    )
                    .await
                    .map(|(data, _)| data)
                })
            })
            .join()
            .unwrap_or_else(|_| Err(VfsError::Io("cold-read thread panicked".into())))
        })
    }

    fn try_read_inline_detailed(
        &self,
        fh: FileHandle,
        offset: u64,
        size: u32,
        want_attr: bool,
    ) -> Result<InlineReadDetailed, VfsError> {
        let now_ns = self.clock.now_ns();
        self.note_activity_at(now_ns);
        try_read_inline_detailed_parts(
            &self.handles,
            &self.staging,
            &self.meta,
            &self.local_cache,
            now_ns,
            self.hydrator.read().is_some(),
            want_attr,
            ReadTarget::Handle(fh),
            offset,
            size,
        )
    }
}

fn hydrate_chunks_for_seal_blocking(
    hydrator: &Arc<Hydrator>,
    chunk_ids: &[ChunkId],
) -> Result<(), VfsError> {
    if chunk_ids.is_empty() {
        return Ok(());
    }
    let budget_mode = HydrateBudgetMode::BypassCacheMaxHonorHostFloor;
    if let Some(handle) = hydrator.runtime_handle() {
        if let Ok(cur) = tokio::runtime::Handle::try_current() {
            if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return tokio::task::block_in_place(|| {
                    handle.block_on(hydrator.hydrate_chunks_with_budget(chunk_ids, budget_mode))
                })
                .map_err(HydrateError::into_vfs_error);
            }
            return thread::scope(|s| {
                s.spawn(|| {
                    handle
                        .block_on(hydrator.hydrate_chunks_with_budget(chunk_ids, budget_mode))
                        .map_err(HydrateError::into_vfs_error)
                })
                .join()
                .unwrap_or_else(|_| Err(VfsError::Io("seal hydrate thread panicked".into())))
            });
        }
        return handle
            .block_on(hydrator.hydrate_chunks_with_budget(chunk_ids, budget_mode))
            .map_err(HydrateError::into_vfs_error);
    }

    if let Ok(handle) = tokio::runtime::Handle::try_current()
        && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        return tokio::task::block_in_place(|| {
            handle.block_on(hydrator.hydrate_chunks_with_budget(chunk_ids, budget_mode))
        })
        .map_err(HydrateError::into_vfs_error);
    }

    thread::scope(|s| {
        s.spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| VfsError::Io(format!("build seal-hydrate runtime failed: {e}")))?;
            rt.block_on(hydrator.hydrate_chunks_with_budget(chunk_ids, budget_mode))
                .map_err(HydrateError::into_vfs_error)
        })
        .join()
        .unwrap_or_else(|_| Err(VfsError::Io("seal hydrate thread panicked".into())))
    })
}

enum ReadExtents {
    Inline(SmallVec<[FileExtent; 2]>),
    Shared(Arc<[FileExtent]>),
}

impl ReadExtents {
    #[inline]
    fn as_slice(&self) -> &[FileExtent] {
        match self {
            Self::Inline(v) => v.as_slice(),
            Self::Shared(a) => a.as_ref(),
        }
    }
}

type InlineReadDetailed = (
    InlineReadResult,
    InodeId,
    Option<ReadExtents>,
    Option<FileAttr>,
);

type InlineReadIntoDetailed = (
    ReadIntoOutcome,
    InodeId,
    Option<ReadExtents>,
    Option<FileAttr>,
);

#[allow(clippy::too_many_arguments)]
fn try_read_inline_detailed_parts(
    handles: &RwLock<HandleTable>,
    staging: &StagingTable,
    meta: &MetaStore,
    local_cache: &LocalCache,
    now_ns: i64,
    has_hydrator: bool,
    want_attr: bool,
    target: ReadTarget,
    offset: u64,
    size: u32,
) -> Result<InlineReadDetailed, VfsError> {
    let inode = target.resolve_inode(handles)?;

    // Serialize with any active staging/sealing on this inode.
    if let Some(slot) = staging.get_existing_slot(inode) {
        let guard = slot.lock();
        if let Some(stage) = guard.stage() {
            let res = try_read_staged_inline(stage, offset, size as usize, local_cache, now_ns)?;
            let attr = if want_attr && matches!(res, InlineReadResult::Ready(_)) {
                let mut attr = meta.get_inode(inode)?.attr.clone();
                attr.size = stage.staged_size;
                attr.mtime_ns = stage.mtime_ns;
                attr.ctime_ns = stage.ctime_ns;
                Some(attr)
            } else {
                None
            };
            return Ok((res, inode, None, attr));
        }
        if let Some(pending) = guard.inline_pending() {
            let res = if offset >= pending.len() || size == 0 {
                InlineReadResult::Ready(Vec::new())
            } else {
                let start = offset as usize;
                let end = start.saturating_add(size as usize).min(pending.data.len());
                InlineReadResult::Ready(pending.data[start..end].to_vec())
            };
            let attr = if want_attr && matches!(res, InlineReadResult::Ready(_)) {
                let mut attr = meta.get_inode(inode)?.attr.clone();
                attr.size = pending.len();
                attr.mtime_ns = pending.mtime_ns;
                attr.ctime_ns = pending.ctime_ns;
                Some(attr)
            } else {
                None
            };
            return Ok((res, inode, None, attr));
        }
    }

    let entry = meta.get_inode(inode)?;
    match entry.attr.kind {
        NodeKind::RegularFile => {}
        NodeKind::Directory => return Err(VfsError::IsDirectory),
        NodeKind::Symlink => {
            return Err(VfsError::InvalidArgument("cannot read a symlink".into()));
        }
    }

    if entry.is_chunked() {
        // Fast path (DESIGN.md §3.3): serve 1–2 Chunk files directly from HotCache inline_extents
        // without querying SQLite!
        if let Some(inline_extents) = entry.inline_extents.as_ref() {
            let res = try_read_from_extents_inline(
                inline_extents,
                entry.attr.size,
                offset,
                size as usize,
                local_cache,
                now_ns,
            )?;
            let is_ready = matches!(res, InlineReadResult::Ready(_));
            let prefetch_exts = if is_ready && has_hydrator && inline_extents.len() > 1 {
                Some(ReadExtents::Inline(inline_extents.clone()))
            } else {
                None
            };
            let attr = (want_attr && is_ready).then_some(entry.attr.clone());
            return Ok((res, inode, prefetch_exts, attr));
        }
        let extents = meta.read_extents_arc(inode)?;
        let res = try_read_from_extents_inline(
            &extents,
            entry.attr.size,
            offset,
            size as usize,
            local_cache,
            now_ns,
        )?;
        let is_ready = matches!(res, InlineReadResult::Ready(_));
        let prefetch_exts = if is_ready && has_hydrator {
            Some(ReadExtents::Shared(extents))
        } else {
            None
        };
        let attr = (want_attr && is_ready).then_some(entry.attr.clone());
        return Ok((res, inode, prefetch_exts, attr));
    }

    // DESIGN.md §9: allow reads on any valid open regular-file handle (including O_WRONLY)
    // to support Linux FUSE_WRITEBACK_CACHE read-modify-write page fills.
    let payload = meta.read_inline_payload_arc(inode)?;
    let (readable_size, attr) = if payload.len() as u64 != entry.attr.size {
        let refreshed = meta
            .get_inode(inode)
            .map(|e| e.attr.clone())
            .unwrap_or_else(|_| entry.attr.clone());
        (refreshed.size, want_attr.then_some(refreshed))
    } else {
        (entry.attr.size, want_attr.then_some(entry.attr.clone()))
    };
    let readable_len = payload
        .len()
        .min(usize::try_from(readable_size).unwrap_or(usize::MAX));
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if start >= readable_len || size == 0 {
        return Ok((InlineReadResult::Ready(Vec::new()), inode, None, attr));
    }
    let end = start.saturating_add(size as usize).min(readable_len);
    Ok((
        InlineReadResult::Ready(payload[start..end].to_vec()),
        inode,
        None,
        attr,
    ))
}

#[allow(clippy::too_many_arguments)]
fn try_read_inline_into_parts(
    handles: &RwLock<HandleTable>,
    staging: &StagingTable,
    meta: &MetaStore,
    local_cache: &LocalCache,
    now_ns: i64,
    has_hydrator: bool,
    want_attr: bool,
    target: ReadTarget,
    offset: u64,
    buf: &mut ReadBuf<'_>,
) -> Result<InlineReadIntoDetailed, VfsError> {
    let inode = target.resolve_inode(handles)?;

    if let Some(slot) = staging.get_existing_slot(inode) {
        let guard = slot.lock();
        if let Some(stage) = guard.stage() {
            let res = try_read_staged_inline_into(stage, offset, buf, local_cache, now_ns)?;
            let attr = if want_attr && matches!(res, ReadIntoOutcome::Ready(_)) {
                let mut attr = meta.get_inode(inode)?.attr.clone();
                attr.size = stage.staged_size;
                attr.mtime_ns = stage.mtime_ns;
                attr.ctime_ns = stage.ctime_ns;
                Some(attr)
            } else {
                None
            };
            return Ok((res, inode, None, attr));
        }
        if let Some(pending) = guard.inline_pending() {
            let n = if offset >= pending.len() || buf.remaining() == 0 {
                0
            } else {
                let start = offset as usize;
                let end = start
                    .saturating_add(buf.remaining())
                    .min(pending.data.len());
                buf.put_slice(&pending.data[start..end]);
                end - start
            };
            let attr = if want_attr {
                let mut attr = meta.get_inode(inode)?.attr.clone();
                attr.size = pending.len();
                attr.mtime_ns = pending.mtime_ns;
                attr.ctime_ns = pending.ctime_ns;
                Some(attr)
            } else {
                None
            };
            return Ok((ReadIntoOutcome::Ready(n), inode, None, attr));
        }
    }

    let entry = meta.get_inode(inode)?;
    match entry.attr.kind {
        NodeKind::RegularFile => {}
        NodeKind::Directory => return Err(VfsError::IsDirectory),
        NodeKind::Symlink => {
            return Err(VfsError::InvalidArgument("cannot read a symlink".into()));
        }
    }

    if entry.is_chunked() {
        if let Some(inline_extents) = entry.inline_extents.as_ref() {
            let res = try_read_from_extents_inline_into(
                inline_extents,
                entry.attr.size,
                offset,
                buf,
                local_cache,
                now_ns,
            )?;
            let is_ready = matches!(res, ReadIntoOutcome::Ready(_));
            let prefetch_exts = if is_ready && has_hydrator && inline_extents.len() > 1 {
                Some(ReadExtents::Inline(inline_extents.clone()))
            } else {
                None
            };
            let attr = (want_attr && is_ready).then_some(entry.attr.clone());
            return Ok((res, inode, prefetch_exts, attr));
        }
        let extents = meta.read_extents_arc(inode)?;
        let res = try_read_from_extents_inline_into(
            &extents,
            entry.attr.size,
            offset,
            buf,
            local_cache,
            now_ns,
        )?;
        let is_ready = matches!(res, ReadIntoOutcome::Ready(_));
        let prefetch_exts = if is_ready && has_hydrator {
            Some(ReadExtents::Shared(extents))
        } else {
            None
        };
        let attr = (want_attr && is_ready).then_some(entry.attr.clone());
        return Ok((res, inode, prefetch_exts, attr));
    }

    let payload = meta.read_inline_payload_arc(inode)?;
    let (readable_size, attr) = if payload.len() as u64 != entry.attr.size {
        let refreshed = meta
            .get_inode(inode)
            .map(|e| e.attr.clone())
            .unwrap_or_else(|_| entry.attr.clone());
        (refreshed.size, want_attr.then_some(refreshed))
    } else {
        (entry.attr.size, want_attr.then_some(entry.attr.clone()))
    };
    let readable_len = payload
        .len()
        .min(usize::try_from(readable_size).unwrap_or(usize::MAX));
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if start >= readable_len || buf.remaining() == 0 {
        return Ok((ReadIntoOutcome::Ready(0), inode, None, attr));
    }
    let end = start.saturating_add(buf.remaining()).min(readable_len);
    let n = end - start;
    buf.put_slice(&payload[start..end]);
    Ok((ReadIntoOutcome::Ready(n), inode, None, attr))
}

fn put_zeros_read_buf(buf: &mut ReadBuf<'_>, mut n: usize) {
    const ZEROS: [u8; 4096] = [0u8; 4096];
    while n > 0 {
        let take = n.min(ZEROS.len());
        buf.put_slice(&ZEROS[..take]);
        n -= take;
    }
}

enum InlineReadOutcome {
    Vec(InlineReadResult),
    Into(ReadIntoOutcome),
}

fn find_extent_containing(extents: &[FileExtent], pos: u64) -> Option<&FileExtent> {
    let idx = extents.partition_point(|e| e.end() <= pos);
    let ext = extents.get(idx)?;
    if ext.logical_offset <= pos && pos < ext.end() {
        Some(ext)
    } else {
        None
    }
}

fn find_dirty_containing(ranges: &[(u64, u64)], pos: u64) -> Option<(u64, u64)> {
    let idx = ranges.partition_point(|&(_, end)| end <= pos);
    let &(start, end) = ranges.get(idx)?;
    if start <= pos && pos < end {
        Some((start, end))
    } else {
        None
    }
}

fn next_dirty_after(ranges: &[(u64, u64)], pos: u64) -> Option<u64> {
    let idx = ranges.partition_point(|&(start, _)| start <= pos);
    ranges.get(idx).map(|&(start, _)| start)
}

/// Output sink for inline extent/staged reads: either a pre-zeroed `Vec<u8>` (blocking
/// `read`/`try_read_inline`) or the caller's zero-copy [`ReadBuf`] (`try_read_inline_into`).
enum InlineReadSink<'a, 'b> {
    Vec(Vec<u8>),
    Buf(&'a mut ReadBuf<'b>),
}

impl InlineReadSink<'_, '_> {
    fn read_chunk_into(
        &mut self,
        local_cache: &LocalCache,
        chunk_id: &ChunkId,
        chunk_off: u64,
        out_idx: usize,
        len: usize,
        now_ns: i64,
    ) -> Result<bool, VfsError> {
        match self {
            Self::Vec(out) => local_cache.pread_chunk_with_ref_guard(
                chunk_id,
                chunk_off,
                &mut out[out_idx..out_idx + len],
                now_ns,
            ),
            Self::Buf(buf) => {
                local_cache.pread_chunk_with_ref_guard_into(chunk_id, chunk_off, buf, len, now_ns)
            }
        }
    }

    fn read_dirty_into(
        &mut self,
        file: &fs::File,
        file_pos: u64,
        out_idx: usize,
        len: usize,
    ) -> std::io::Result<()> {
        match self {
            Self::Vec(out) => file.read_exact_at(&mut out[out_idx..out_idx + len], file_pos),
            Self::Buf(buf) => pread_exact_into_read_buf(file, file_pos, buf, len),
        }
    }

    /// Write `len` zero bytes at `out_idx` (a no-op for pre-zeroed `Vec` sinks).
    fn write_zeros(&mut self, _out_idx: usize, len: usize) {
        if let Self::Buf(buf) = self {
            put_zeros_read_buf(buf, len);
        }
    }

    /// Whether reads continue past the first missing Chunk (`Vec` collects every missing Chunk;
    /// `ReadBuf` short-circuits and tracks extra uncached candidates instead).
    fn continue_after_missing(&self) -> bool {
        matches!(self, Self::Vec(_))
    }

    fn finish(
        self,
        to_read: usize,
        mut missing: Vec<ChunkId>,
        extra_candidates: Vec<ChunkId>,
        local_cache: &LocalCache,
    ) -> Result<InlineReadOutcome, VfsError> {
        match self {
            Self::Vec(out) => {
                if missing.is_empty() {
                    Ok(InlineReadOutcome::Vec(InlineReadResult::Ready(out)))
                } else {
                    Ok(InlineReadOutcome::Vec(InlineReadResult::MissingChunks(
                        missing,
                    )))
                }
            }
            Self::Buf(_) => {
                if missing.is_empty() {
                    return Ok(InlineReadOutcome::Into(ReadIntoOutcome::Ready(to_read)));
                }
                if !extra_candidates.is_empty() {
                    let uncached_db: HashSet<ChunkId> = local_cache
                        .filter_uncached_chunks_db(&extra_candidates)?
                        .into_iter()
                        .collect();
                    for cid in extra_candidates {
                        if uncached_db.contains(&cid) || !local_cache.is_chunk_cached(&cid) {
                            missing.push(cid);
                        }
                    }
                }
                Ok(InlineReadOutcome::Into(ReadIntoOutcome::NeedsHydrate(
                    missing,
                )))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn read_extent_chunk_into(
    sink: &mut InlineReadSink<'_, '_>,
    ext: &FileExtent,
    pos: u64,
    out_idx: usize,
    take: usize,
    missing: &mut Vec<ChunkId>,
    missing_seen: &mut HashSet<ChunkId>,
    extra_candidates: &mut Vec<ChunkId>,
    local_cache: &LocalCache,
    now_ns: i64,
) -> Result<(), VfsError> {
    let continues = sink.continue_after_missing();
    if let Some(chunk_id) = ext.chunk_id {
        if continues || missing.is_empty() {
            let chunk_off = ext.chunk_offset as u64 + (pos - ext.logical_offset);
            let hit =
                sink.read_chunk_into(local_cache, &chunk_id, chunk_off, out_idx, take, now_ns)?;
            if !hit && missing_seen.insert(chunk_id) {
                missing.push(chunk_id);
            }
        } else if !missing_seen.contains(&chunk_id) && !local_cache.has_chunk_in_ram(&chunk_id) {
            missing_seen.insert(chunk_id);
            extra_candidates.push(chunk_id);
        }
    } else if continues || missing.is_empty() {
        sink.write_zeros(out_idx, take);
    }
    Ok(())
}

fn try_read_extents_common(
    mut sink: InlineReadSink<'_, '_>,
    to_read: usize,
    extents: &[FileExtent],
    offset: u64,
    local_cache: &LocalCache,
    now_ns: i64,
) -> Result<InlineReadOutcome, VfsError> {
    let mut missing: Vec<ChunkId> = Vec::new();
    let mut missing_seen: HashSet<ChunkId> = HashSet::new();
    let mut extra_candidates: Vec<ChunkId> = Vec::new();

    let mut pos = offset;
    let end = offset + to_read as u64;
    while pos < end {
        let out_idx = (pos - offset) as usize;
        let remaining = end - pos;
        if let Some(ext) = find_extent_containing(extents, pos) {
            let take = (ext.end() - pos).min(remaining) as usize;
            read_extent_chunk_into(
                &mut sink,
                ext,
                pos,
                out_idx,
                take,
                &mut missing,
                &mut missing_seen,
                &mut extra_candidates,
                local_cache,
                now_ns,
            )?;
            pos += take as u64;
        } else {
            let next_start = extents
                .iter()
                .find(|e| e.logical_offset > pos)
                .map_or(end, |e| e.logical_offset.min(end));
            let gap = (next_start.max(pos + 1) - pos) as usize;
            let fill_len = gap.min(to_read - out_idx);
            if sink.continue_after_missing() || missing.is_empty() {
                sink.write_zeros(out_idx, fill_len);
            }
            pos += fill_len as u64;
        }
    }

    sink.finish(to_read, missing, extra_candidates, local_cache)
}

fn try_read_staged_common(
    mut sink: InlineReadSink<'_, '_>,
    to_read: usize,
    stage: &StagedFile,
    offset: u64,
    local_cache: &LocalCache,
    now_ns: i64,
) -> Result<InlineReadOutcome, VfsError> {
    let mut missing: Vec<ChunkId> = Vec::new();
    let mut missing_seen: HashSet<ChunkId> = HashSet::new();
    let mut extra_candidates: Vec<ChunkId> = Vec::new();

    let mut pos = offset;
    let end = offset + to_read as u64;
    while pos < end {
        let out_idx = (pos - offset) as usize;
        let remaining = (end - pos) as usize;
        let active = |sink: &InlineReadSink<'_, '_>, missing: &Vec<ChunkId>| {
            sink.continue_after_missing() || missing.is_empty()
        };

        if let Some((_, d_end)) = find_dirty_containing(&stage.dirty_ranges, pos) {
            let take = (d_end - pos).min(remaining as u64) as usize;
            if active(&sink, &missing) {
                sink.read_dirty_into(&stage.file, pos, out_idx, take)
                    .map_err(|e| VfsError::Io(format!("pread work file failed: {e}")))?;
            }
            pos += take as u64;
            continue;
        }

        let next_dirty_start = next_dirty_after(&stage.dirty_ranges, pos).unwrap_or(end);
        let seg_end = end.min(next_dirty_start);

        if pos < stage.valid_base_len {
            let base_limit = seg_end.min(stage.valid_base_len);
            if let Some(ext) = find_extent_containing(&stage.base_extents, pos) {
                let ext_take = (ext.end().min(base_limit) - pos) as usize;
                read_extent_chunk_into(
                    &mut sink,
                    ext,
                    pos,
                    out_idx,
                    ext_take,
                    &mut missing,
                    &mut missing_seen,
                    &mut extra_candidates,
                    local_cache,
                    now_ns,
                )?;
                pos += ext_take as u64;
                continue;
            }
            // Sparse gap before the next base extent: advance only to the next base extent's
            // logical_offset (clamped to `base_limit`), NOT all the way to `seg_end`!
            let next_base = stage
                .base_extents
                .iter()
                .find(|e| e.logical_offset > pos)
                .map_or(base_limit, |e| e.logical_offset.min(base_limit));
            let gap = (next_base.max(pos + 1) - pos) as usize;
            let fill_len = gap.min(to_read - out_idx);
            if active(&sink, &missing) {
                sink.write_zeros(out_idx, fill_len);
            }
            pos += fill_len as u64;
            continue;
        }

        let zero_len = (seg_end - pos) as usize;
        if active(&sink, &missing) {
            sink.write_zeros(out_idx, zero_len);
        }
        pos = seg_end;
    }

    sink.finish(to_read, missing, extra_candidates, local_cache)
}

fn try_read_from_extents_inline(
    extents: &[FileExtent],
    file_size: u64,
    offset: u64,
    size: usize,
    local_cache: &LocalCache,
    now_ns: i64,
) -> Result<InlineReadResult, VfsError> {
    if offset >= file_size || size == 0 {
        return Ok(InlineReadResult::Ready(Vec::new()));
    }
    let to_read = (file_size - offset).min(size as u64) as usize;
    match try_read_extents_common(
        InlineReadSink::Vec(vec![0u8; to_read]),
        to_read,
        extents,
        offset,
        local_cache,
        now_ns,
    )? {
        InlineReadOutcome::Vec(outcome) => Ok(outcome),
        InlineReadOutcome::Into(_) => unreachable!("Vec sink returns Vec outcome"),
    }
}

fn try_read_staged_inline(
    stage: &StagedFile,
    offset: u64,
    size: usize,
    local_cache: &LocalCache,
    now_ns: i64,
) -> Result<InlineReadResult, VfsError> {
    if offset >= stage.staged_size || size == 0 {
        return Ok(InlineReadResult::Ready(Vec::new()));
    }
    let to_read = (stage.staged_size - offset).min(size as u64) as usize;
    match try_read_staged_common(
        InlineReadSink::Vec(vec![0u8; to_read]),
        to_read,
        stage,
        offset,
        local_cache,
        now_ns,
    )? {
        InlineReadOutcome::Vec(outcome) => Ok(outcome),
        InlineReadOutcome::Into(_) => unreachable!("Vec sink returns Vec outcome"),
    }
}

fn try_read_from_extents_inline_into(
    extents: &[FileExtent],
    file_size: u64,
    offset: u64,
    buf: &mut ReadBuf<'_>,
    local_cache: &LocalCache,
    now_ns: i64,
) -> Result<ReadIntoOutcome, VfsError> {
    if offset >= file_size || buf.remaining() == 0 {
        return Ok(ReadIntoOutcome::Ready(0));
    }
    let to_read = (file_size - offset).min(buf.remaining() as u64) as usize;
    match try_read_extents_common(
        InlineReadSink::Buf(buf),
        to_read,
        extents,
        offset,
        local_cache,
        now_ns,
    )? {
        InlineReadOutcome::Into(outcome) => Ok(outcome),
        InlineReadOutcome::Vec(_) => unreachable!("Buf sink returns Into outcome"),
    }
}

fn try_read_staged_inline_into(
    stage: &StagedFile,
    offset: u64,
    buf: &mut ReadBuf<'_>,
    local_cache: &LocalCache,
    now_ns: i64,
) -> Result<ReadIntoOutcome, VfsError> {
    if offset >= stage.staged_size || buf.remaining() == 0 {
        return Ok(ReadIntoOutcome::Ready(0));
    }
    let to_read = (stage.staged_size - offset).min(buf.remaining() as u64) as usize;
    match try_read_staged_common(
        InlineReadSink::Buf(buf),
        to_read,
        stage,
        offset,
        local_cache,
        now_ns,
    )? {
        InlineReadOutcome::Into(outcome) => Ok(outcome),
        InlineReadOutcome::Vec(_) => unreachable!("Buf sink returns Into outcome"),
    }
}

/// Run a `MetaStore` post-commit `local.db` synchronization hook (`LocalCache` already
/// retries transient `SQLITE_BUSY`/`SQLITE_LOCKED` errors internally). Never silently drops
/// failures: increments `error_counter`, logs clearly to stderr, and marks `local_cache`
/// desynced so `Evictor` stays fail-closed until remount runs `reconcile_with_meta`.
fn run_local_cache_hook<T>(
    op_name: &str,
    local_cache: &LocalCache,
    error_counter: &AtomicU64,
    f: impl FnOnce() -> Result<T, VfsError>,
) -> Option<T> {
    match f() {
        Ok(val) => Some(val),
        Err(err) => {
            error_counter.fetch_add(1, Ordering::Relaxed);
            local_cache.mark_desynced();
            eprintln!("bottomless: local.db post-commit hook '{op_name}' failed: {err}");
            None
        }
    }
}

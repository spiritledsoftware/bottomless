//! Per-inode write staging (`work/<inode>.dat`), sparse hole detection, and bounded
//! resynchronizing FastCDC re-chunking (DESIGN.md §5).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering, fence};

use fastcdc::v2020::Error as FastCdcError;
use parking_lot::{Mutex, MutexGuard, RwLock};
use serde::{Deserialize, Serialize};

use crate::chunker::{CHUNK_MAX_BYTES, chunk_stream};
use crate::crypto::{ChunkId, VolumeKeys};
use crate::local_cache::{ChunkReadGuard, LocalCache, OwnedChunkReadGuard};
use crate::vfs::{FileExtent, INLINE_MAX_BYTES, InodeId, VfsError};

/// Durable host-local staging metadata persisted in `local.db`'s `active_write_files.stage_meta`
/// so mount-time crash recovery restores exact `valid_base_len`, `staged_size`, and sub-block
/// `dirty_ranges` without block-aligned `SEEK_DATA` ambiguity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageMeta {
    pub valid_base_len: u64,
    pub staged_size: u64,
    pub dirty_ranges: Vec<(u64, u64)>,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// Mutable open-file staging state held under an inode's per-inode state lock.
#[derive(Debug)]
pub struct StagedFile {
    pub inode: InodeId,
    pub work_path: PathBuf,
    pub work_rel_path: String,
    pub file: Arc<File>,
    /// Current logical file size.
    pub staged_size: u64,
    /// Base extents captured when staging started (untouched bytes `< valid_base_len` read from here).
    pub base_extents: Vec<FileExtent>,
    /// Minimum size the file has been truncated down to since staging began.
    /// Any bytes in `base_extents` at or beyond `valid_base_len` are discarded.
    pub valid_base_len: u64,
    /// Sorted, non-overlapping, coalesced byte intervals `[start, end)` written into `work/<inode>.dat`.
    pub dirty_ranges: Vec<(u64, u64)>,
    /// Exact sum of lengths across `dirty_ranges`, maintained incrementally in O(1).
    dirty_bytes_total: u64,
    /// Whether `fsync()` was called on this staged file (requires `fdatasync(meta.db-wal)` on seal).
    pub was_fsynced: bool,
    pub dirty_since_ns: i64,
    /// Timestamp of the most recent write into this working file (for writeback-idle sealing).
    pub last_write_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    /// Deadline (`now_ns + debounce`) after last writable handle closes; `None` while open for write.
    pub seal_after_ns: Option<i64>,
    /// Whether `StageMeta` (`valid_base_len`, `staged_size`, `dirty_ranges`, `mtime_ns`,
    /// `ctime_ns`) has unpersisted changes relative to `local.db`'s `active_write_files`.
    stage_meta_dirty: bool,
    /// Owned `Chunk` read guards held while this file is actively staged in `StagingTable` so
    /// routine eviction cannot evict its cached base `Chunk`s before sealing.
    base_read_guards: Vec<OwnedChunkReadGuard>,
}

/// Output of preparing a [`StagedFile`] for sealing into `Local Cache` + `meta.db`.
#[derive(Debug)]
pub enum SealPlan {
    /// Final size `<= INLINE_MAX_BYTES`: store directly in `inline_payloads`.
    Inline(Vec<u8>),
    /// Final size `> INLINE_MAX_BYTES`: commit `Dirty Chunks` + `pending_file_extents`.
    Chunks {
        extents: Vec<FileExtent>,
        new_chunks: Vec<(ChunkId, Vec<u8>)>,
    },
}

/// Immutable snapshot of a [`StagedFile`] captured under the per-inode stage lock during
/// Phase 1 of batched sealing so Phase 2 (coalesced base-`Chunk` `Hydrate`, `StreamCDC`, and
/// `Dirty Chunk` writes) executes completely outside per-inode stage locks.
#[derive(Debug)]
pub(crate) struct SealSnapshot {
    pub file: Arc<File>,
    pub staged_size: u64,
    pub base_extents: Vec<FileExtent>,
    pub valid_base_len: u64,
    pub dirty_ranges: Vec<(u64, u64)>,
    pub was_fsynced: bool,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// Optimistic seqlock mirroring `(has_stage, staged_size, mtime_ns, ctime_ns)` for a single
/// [`InodeStageSlot`]: non-blocking with respect to the per-inode stage mutex (retries briefly
/// only while a writer is publishing 4 atomic stores) so `stat`/`getattr`/`readdirplus` never
/// stall behind an in-flight seal or write.
///
/// Writers are strictly serialized by the enclosing slot's `Mutex<InodeStageState>`.
#[derive(Debug, Default)]
struct StageAttrSeqlock {
    /// Even when quiescent; odd while a writer is updating payload fields.
    seq: AtomicU64,
    has_stage: AtomicBool,
    staged_size: AtomicU64,
    mtime_ns: AtomicI64,
    ctime_ns: AtomicI64,
}

impl StageAttrSeqlock {
    /// Publish updated overlay fields. Caller MUST hold the slot's `Mutex`.
    #[inline]
    fn write(&self, overlay: Option<(u64, i64, i64)>) {
        let seq = self.seq.load(Ordering::Relaxed);
        debug_assert_eq!(seq & 1, 0, "seqlock writer re-entered");
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        match overlay {
            Some((size, mtime_ns, ctime_ns)) => {
                self.has_stage.store(true, Ordering::Relaxed);
                self.staged_size.store(size, Ordering::Relaxed);
                self.mtime_ns.store(mtime_ns, Ordering::Relaxed);
                self.ctime_ns.store(ctime_ns, Ordering::Relaxed);
            }
            None => {
                self.has_stage.store(false, Ordering::Relaxed);
            }
        }
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// Optimistic non-blocking snapshot of `(staged_size, mtime_ns, ctime_ns)` if a stage is
    /// active; never acquires the per-inode stage mutex.
    #[inline]
    fn read(&self) -> Option<(u64, i64, i64)> {
        loop {
            let seq1 = self.seq.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let has_stage = self.has_stage.load(Ordering::Relaxed);
            let staged_size = self.staged_size.load(Ordering::Relaxed);
            let mtime_ns = self.mtime_ns.load(Ordering::Relaxed);
            let ctime_ns = self.ctime_ns.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let seq2 = self.seq.load(Ordering::Relaxed);
            if seq1 == seq2 {
                return has_stage.then_some((staged_size, mtime_ns, ctime_ns));
            }
            std::hint::spin_loop();
        }
    }
}

/// Coalesced in-memory inline write buffer (`<= INLINE_MAX_BYTES`) for a single inode.
///
/// Repeated small `Inline Payload` writes accumulate here under the per-inode stage slot lock and
/// flush to `meta.db` as one `FlushInline` commit on `fsync()`, `release()`, `setattr()`, `open()`,
/// or `flush` without weakening `ADR-0007` local fsync durability.
#[derive(Debug)]
pub struct PendingInline {
    pub data: Vec<u8>,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

impl PendingInline {
    #[inline]
    pub fn len(&self) -> u64 {
        self.data.len() as u64
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

#[derive(Debug, Default)]
struct InodeStageState {
    stage: Option<StagedFile>,
    inline_pending: Option<PendingInline>,
    /// Monotonic generation bumped on every staged-state mutation (automatically via
    /// `stage_mut()`, `set_stage()`, `take_stage()`, or `bump_seal_gen()` on writable open) so an
    /// unlocked Phase-2 seal detects concurrent races in Phase 3 and aborts/defers cleanly.
    seal_gen: u64,
}

/// Ordered set of scheduled `seal_after_ns` deadlines (`O(log N)` replace, `O(due)` tick drain)
/// with exactly one active entry per inode, so memory stays `O(active staged inodes)` even under
/// repeated open/write/close or `setattr` deadline churn.
#[derive(Debug, Default)]
struct SealDeadlineHeap {
    state: Mutex<SealDeadlineState>,
}

#[derive(Debug, Default)]
struct SealDeadlineState {
    entries: BTreeSet<(i64, InodeId)>,
    deadlines: HashMap<InodeId, i64>,
}

impl SealDeadlineHeap {
    /// Replace `inode`'s scheduled deadline (or clear it when `None`).
    fn set(&self, inode: InodeId, deadline_ns: Option<i64>) {
        let mut state = self.state.lock();
        if let Some(previous) = state.deadlines.remove(&inode) {
            state.entries.remove(&(previous, inode));
        }
        if let Some(deadline_ns) = deadline_ns {
            state.entries.insert((deadline_ns, inode));
            state.deadlines.insert(inode, deadline_ns);
        }
    }

    fn remove(&self, inode: InodeId) {
        self.set(inode, None);
    }

    fn peek_deadline_ns(&self) -> Option<i64> {
        self.state
            .lock()
            .entries
            .first()
            .map(|&(deadline_ns, _)| deadline_ns)
    }

    fn pop_due(&self, now_ns: i64) -> Vec<(i64, InodeId)> {
        let mut state = self.state.lock();
        let mut due = Vec::new();
        while let Some(&(deadline_ns, inode)) = state.entries.first() {
            if deadline_ns > now_ns {
                break;
            }
            state.entries.remove(&(deadline_ns, inode));
            state.deadlines.remove(&inode);
            due.push((deadline_ns, inode));
        }
        due
    }
}

/// Per-inode staging slot pairing a `Mutex`-protected stage state + monotonic `seal_gen` with an
/// optimistic [`StageAttrSeqlock`] so `(read, write, setattr, fsync, seal)` on the same inode
/// serialize cleanly while `stat`/`getattr`/`readdirplus` never block on the stage mutex.
#[derive(Debug, Default)]
pub struct InodeStageSlot {
    state: Mutex<InodeStageState>,
    overlay: StageAttrSeqlock,
    /// Shared monotonic counter owned by [`StagingTable`] incremented (`Release`) just before
    /// clearing an overlay in `take_stage()` so `readdirplus` can detect mid-scan seal clears.
    stage_clear_epoch: Arc<AtomicU64>,
    deadline_heap: Arc<SealDeadlineHeap>,
}

/// RAII lock guard for [`InodeStageSlot`] that automatically advances `seal_gen` on `stage_mut()`
/// and synchronizes the optimistic seqlock overlay before releasing the underlying mutex.
pub struct InodeStageGuard<'a> {
    slot: &'a InodeStageSlot,
    guard: MutexGuard<'a, InodeStageState>,
    overlay_dirty: bool,
}

impl InodeStageSlot {
    fn new(stage_clear_epoch: Arc<AtomicU64>, deadline_heap: Arc<SealDeadlineHeap>) -> Self {
        Self {
            state: Mutex::new(InodeStageState::default()),
            overlay: StageAttrSeqlock::default(),
            stage_clear_epoch,
            deadline_heap,
        }
    }

    #[inline]
    pub fn lock(&self) -> InodeStageGuard<'_> {
        InodeStageGuard {
            slot: self,
            guard: self.state.lock(),
            overlay_dirty: false,
        }
    }

    #[inline]
    pub fn try_lock(&self) -> Option<InodeStageGuard<'_>> {
        self.state.try_lock().map(|guard| InodeStageGuard {
            slot: self,
            guard,
            overlay_dirty: false,
        })
    }

    /// Optimistic non-blocking read of `(staged_size, mtime_ns, ctime_ns)` without acquiring the
    /// per-inode stage mutex.
    #[inline]
    pub(crate) fn read_attr_overlay(&self) -> Option<(u64, i64, i64)> {
        self.overlay.read()
    }
}

impl InodeStageGuard<'_> {
    #[inline]
    pub fn stage(&self) -> Option<&StagedFile> {
        self.guard.stage.as_ref()
    }

    /// Borrow the active [`StagedFile`] mutably, immediately advancing `seal_gen` and marking the
    /// overlay dirty so even an early `?` error after a partial file/state mutation cannot leave
    /// `seal_gen` unbumped or the seqlock stale.
    #[inline]
    pub fn stage_mut(&mut self) -> Option<&mut StagedFile> {
        if self.guard.stage.is_some() {
            self.guard.seal_gen = self.guard.seal_gen.wrapping_add(1);
            self.overlay_dirty = true;
        }
        self.guard.stage.as_mut()
    }

    /// Update only `seal_after_ns` on the active stage without touching `seal_gen` or the
    /// attribute overlay, replacing/scheduling/clearing this inode's deadline entry.
    #[inline]
    pub fn set_seal_after_ns(&mut self, deadline_ns: Option<i64>) -> bool {
        if let Some(stage) = self.guard.stage.as_mut() {
            stage.seal_after_ns = deadline_ns;
            self.slot.deadline_heap.set(stage.inode, deadline_ns);
            true
        } else {
            false
        }
    }

    /// Borrow the current coalesced inline write buffer, if any.
    #[inline]
    pub fn inline_pending(&self) -> Option<&PendingInline> {
        self.guard.inline_pending.as_ref()
    }

    /// Mutably borrow the coalesced inline write buffer so repeated writes can update it in place
    /// without clearing the attribute seqlock to `None`. Callers MUST call [`Self::sync_overlay`]
    /// after mutating before releasing the slot lock.
    #[inline]
    pub fn inline_pending_mut(&mut self) -> Option<&mut PendingInline> {
        self.guard.inline_pending.as_mut()
    }

    #[inline]
    pub fn has_inline_pending(&self) -> bool {
        self.guard.inline_pending.is_some()
    }

    /// Install/replace the coalesced inline write buffer and publish its attribute overlay.
    pub fn set_inline_pending(&mut self, pending: PendingInline) {
        let overlay = Some((pending.len(), pending.mtime_ns, pending.ctime_ns));
        self.guard.inline_pending = Some(pending);
        self.slot.overlay.write(overlay);
        self.overlay_dirty = false;
    }

    /// Remove and return the coalesced inline write buffer, bumping `stage_clear_epoch` before
    /// clearing its attribute overlay so `readdirplus` refreshes entries that saw pending attrs.
    pub fn take_inline_pending(&mut self) -> Option<PendingInline> {
        let taken = self.guard.inline_pending.take();
        if taken.is_some() {
            self.slot.stage_clear_epoch.fetch_add(1, Ordering::Release);
            self.sync_overlay();
        }
        taken
    }

    /// Persist `StageMeta` to `local.db` if `stage_meta_dirty` is set, without bumping `seal_gen`
    /// or rewriting the seqlock overlay.
    pub fn persist_stage_meta_if_dirty(
        &mut self,
        local_cache: &LocalCache,
    ) -> Result<bool, VfsError> {
        if let Some(stage) = self.guard.stage.as_mut() {
            stage.persist_stage_meta_if_dirty(local_cache)
        } else {
            Ok(false)
        }
    }

    #[inline]
    pub fn seal_gen(&self) -> u64 {
        self.guard.seal_gen
    }

    #[inline]
    pub fn bump_seal_gen(&mut self) {
        self.guard.seal_gen = self.guard.seal_gen.wrapping_add(1);
    }

    /// Install a [`StagedFile`], advance `seal_gen`, and publish its attribute overlay.
    pub fn set_stage(&mut self, stage: StagedFile) {
        let overlay = Some((stage.staged_size, stage.mtime_ns, stage.ctime_ns));
        self.slot
            .deadline_heap
            .set(stage.inode, stage.seal_after_ns);
        self.guard.inline_pending = None;
        self.guard.stage = Some(stage);
        self.guard.seal_gen = self.guard.seal_gen.wrapping_add(1);
        self.slot.overlay.write(overlay);
        self.overlay_dirty = false;
    }

    /// Remove and return the active [`StagedFile`], advance `seal_gen`, increment the table's
    /// `stage_clear_epoch` (`Release`), and clear the attribute overlay.
    pub fn take_stage(&mut self) -> Option<StagedFile> {
        let taken = self.guard.stage.take();
        if let Some(stage) = taken.as_ref() {
            self.slot.deadline_heap.remove(stage.inode);
            self.guard.seal_gen = self.guard.seal_gen.wrapping_add(1);
            // Increment `stage_clear_epoch` BEFORE clearing the overlay so any reader that
            // observes `overlay == None` (Acquire) is guaranteed to see the incremented epoch.
            self.slot.stage_clear_epoch.fetch_add(1, Ordering::Release);
            self.slot.overlay.write(None);
            self.overlay_dirty = false;
        }
        taken
    }

    /// Publish the current staged or pending-inline `(size, mtime_ns, ctime_ns)` to the seqlock
    /// overlay.
    #[inline]
    pub fn sync_overlay(&mut self) {
        let overlay = if let Some(stage) = self.guard.stage.as_ref() {
            Some((stage.staged_size, stage.mtime_ns, stage.ctime_ns))
        } else {
            self.guard
                .inline_pending
                .as_ref()
                .map(|pending| (pending.len(), pending.mtime_ns, pending.ctime_ns))
        };
        self.slot.overlay.write(overlay);
        self.overlay_dirty = false;
    }
}

impl Drop for InodeStageGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.overlay_dirty {
            self.sync_overlay();
        }
    }
}

const STAGING_SHARDS: usize = 64;

type StageShard = RwLock<HashMap<InodeId, Arc<InodeStageSlot>>>;

/// 64-way sharded table of per-inode staging locks with a lock-free `active_count` fast path
/// and per-slot optimistic seqlock attribute overlays so `stat`/`ls`/Finder never block on an
/// in-flight seal.
pub struct StagingTable {
    shards: Box<[StageShard]>,
    active_count: AtomicUsize,
    stage_clear_epoch: Arc<AtomicU64>,
    deadline_heap: Arc<SealDeadlineHeap>,
}

impl std::fmt::Debug for StagingTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagingTable")
            .field("active_count", &self.active_count.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for StagingTable {
    fn default() -> Self {
        Self::new()
    }
}

impl StagingTable {
    pub fn new() -> Self {
        let shards = (0..STAGING_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            active_count: AtomicUsize::new(0),
            stage_clear_epoch: Arc::new(AtomicU64::new(0)),
            deadline_heap: Arc::new(SealDeadlineHeap::default()),
        }
    }

    /// Earliest currently scheduled deadline (may be stale; validated when popped).
    #[inline]
    pub fn next_seal_deadline_ns(&self) -> Option<i64> {
        self.deadline_heap.peek_deadline_ns()
    }

    /// Pop all deadlines `<= now_ns` and retain only entries whose slot still holds an active
    /// stage with the exact same `seal_after_ns` (drops stale/cancelled/superseded heap entries).
    pub fn pop_due_seal_inodes(&self, now_ns: i64) -> Vec<InodeId> {
        let due = self.deadline_heap.pop_due(now_ns);
        let mut out = Vec::new();
        for (deadline_ns, inode) in due {
            let Some(slot) = self.get_existing_slot(inode) else {
                continue;
            };
            let guard = slot.lock();
            if guard
                .stage()
                .is_some_and(|stage| stage.seal_after_ns == Some(deadline_ns))
            {
                out.push(inode);
            }
        }
        out
    }

    #[inline]
    fn shard_index(inode: InodeId) -> usize {
        ((inode.0.wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 58) as usize
    }

    /// Monotonic epoch incremented (`Release`) whenever any staged inode's overlay is cleared by
    /// `take_stage()`, allowing `readdirplus` to detect and refresh entries sealed mid-scan.
    #[inline]
    pub(crate) fn stage_clear_epoch(&self) -> u64 {
        self.stage_clear_epoch.load(Ordering::Acquire)
    }

    /// Return the per-inode lock slot for `inode`, creating one if absent.
    pub fn slot(&self, inode: InodeId) -> Arc<InodeStageSlot> {
        let shard = &self.shards[Self::shard_index(inode)];
        if let Some(existing) = shard.read().get(&inode) {
            return existing.clone();
        }
        let mut map = shard.write();
        if let Some(existing) = map.get(&inode) {
            return existing.clone();
        }
        let created = Arc::new(InodeStageSlot::new(
            Arc::clone(&self.stage_clear_epoch),
            Arc::clone(&self.deadline_heap),
        ));
        map.insert(inode, created.clone());
        self.active_count.fetch_add(1, Ordering::Release);
        created
    }

    /// Return the per-inode slot only if one already exists (lock-free fast path when idle).
    #[inline]
    pub fn get_existing_slot(&self, inode: InodeId) -> Option<Arc<InodeStageSlot>> {
        if self.active_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[Self::shard_index(inode)]
            .read()
            .get(&inode)
            .cloned()
    }

    /// Remove an inode's slot from the table if it has no active `StagedFile` and no other holders.
    pub fn prune_if_idle(&self, inode: InodeId) {
        let mut map = self.shards[Self::shard_index(inode)].write();
        let should_remove = map.get(&inode).is_some_and(|slot| {
            Arc::strong_count(slot) == 1
                && slot
                    .try_lock()
                    .is_some_and(|guard| guard.stage().is_none() && !guard.has_inline_pending())
        });
        if should_remove {
            map.remove(&inode);
            self.active_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Snapshot all inode IDs that currently have an active slot in the table.
    pub fn active_inodes(&self) -> Vec<InodeId> {
        if self.active_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for shard in &self.shards {
            let map = shard.read();
            if !map.is_empty() {
                out.extend(map.keys().copied());
            }
        }
        out
    }

    /// Optimistic non-blocking attribute overlay `(staged_size, mtime_ns, ctime_ns)` if `inode`
    /// is currently staged; never acquires the per-inode stage mutex.
    #[inline]
    pub fn staged_attr_overlay(&self, inode: InodeId) -> Option<(u64, i64, i64)> {
        if self.active_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[Self::shard_index(inode)]
            .read()
            .get(&inode)?
            .read_attr_overlay()
    }

    /// Total dirty bytes currently staged across all active working files (`work/<inode>.dat`).
    pub fn total_staged_bytes(&self) -> u64 {
        if self.active_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut total = 0u64;
        for shard in &self.shards {
            let slots: Vec<Arc<InodeStageSlot>> = shard.read().values().cloned().collect();
            for slot in slots {
                let guard = slot.lock();
                if let Some(stage) = guard.stage() {
                    total = total.saturating_add(stage.dirty_bytes_total());
                }
            }
        }
        total
    }
}

impl StagedFile {
    /// Create a fresh working file `work/<inode>.dat` for `inode`.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        local_cache: &LocalCache,
        inode: InodeId,
        initial_size: u64,
        base_extents: Vec<FileExtent>,
        initial_inline_bytes: Option<&[u8]>,
        now_ns: i64,
    ) -> Result<Self, VfsError> {
        Self::create_with_mtime(
            local_cache,
            inode,
            initial_size,
            base_extents,
            initial_inline_bytes,
            now_ns,
            now_ns,
        )
    }

    pub fn create_with_mtime(
        local_cache: &LocalCache,
        inode: InodeId,
        initial_size: u64,
        base_extents: Vec<FileExtent>,
        initial_inline_bytes: Option<&[u8]>,
        now_ns: i64,
        initial_mtime_ns: i64,
    ) -> Result<Self, VfsError> {
        Self::create_with_times(
            local_cache,
            inode,
            initial_size,
            base_extents,
            initial_inline_bytes,
            now_ns,
            initial_mtime_ns,
            now_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_with_times(
        local_cache: &LocalCache,
        inode: InodeId,
        initial_size: u64,
        base_extents: Vec<FileExtent>,
        initial_inline_bytes: Option<&[u8]>,
        now_ns: i64,
        initial_mtime_ns: i64,
        initial_ctime_ns: i64,
    ) -> Result<Self, VfsError> {
        let work_path = local_cache.work_file_path(inode);
        let work_rel_path = LocalCache::work_rel_path(inode);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&work_path)
            .map_err(|e| {
                VfsError::Io(format!(
                    "failed to open work file {}: {e}",
                    work_path.display()
                ))
            })?;

        let mut dirty_ranges = Vec::new();
        let mut dirty_bytes_total = 0u64;
        let mut valid_base_len = initial_size;

        if let Some(inline) = initial_inline_bytes {
            if !inline.is_empty() {
                file.write_all_at(inline, 0)
                    .map_err(|e| VfsError::Io(format!("seed work file from inline failed: {e}")))?;
                let len = inline.len() as u64;
                dirty_ranges.push((0, len));
                dirty_bytes_total = len;
            }
            valid_base_len = 0;
        }

        if initial_size > 0 {
            file.set_len(initial_size)
                .map_err(|e| VfsError::Io(format!("set_len work file failed: {e}")))?;
        }

        let is_empty_create = initial_size == 0 && dirty_bytes_total == 0;
        let mut stage = Self {
            inode,
            work_path,
            work_rel_path,
            file: Arc::new(file),
            staged_size: initial_size,
            base_extents,
            valid_base_len,
            dirty_ranges,
            dirty_bytes_total,
            was_fsynced: false,
            dirty_since_ns: now_ns,
            last_write_ns: now_ns,
            mtime_ns: initial_mtime_ns,
            ctime_ns: initial_ctime_ns,
            seal_after_ns: None,
            stage_meta_dirty: is_empty_create,
            base_read_guards: Vec::new(),
        };
        if !is_empty_create {
            stage.persist_stage_meta(local_cache)?;
        }
        Ok(stage)
    }

    /// Returns `true` if `StageMeta` has unpersisted mutations relative to `local.db`.
    #[inline]
    pub fn is_stage_meta_dirty(&self) -> bool {
        self.stage_meta_dirty
    }

    /// Mark `StageMeta` as needing persistence to `local.db` (e.g. after updating `mtime_ns` /
    /// `ctime_ns` directly from `setattr`).
    #[inline]
    pub fn mark_stage_meta_dirty(&mut self) {
        self.stage_meta_dirty = true;
    }

    /// Persist exact staging metadata to `local.db`'s `active_write_files.stage_meta`.
    pub fn persist_stage_meta(&mut self, local_cache: &LocalCache) -> Result<(), VfsError> {
        let meta = StageMeta {
            valid_base_len: self.valid_base_len,
            staged_size: self.staged_size,
            dirty_ranges: self.dirty_ranges.clone(),
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
        };
        let json = serde_json::to_string(&meta)
            .map_err(|e| VfsError::Io(format!("serialize stage_meta failed: {e}")))?;
        local_cache.upsert_active_write_file(
            self.inode,
            &self.work_rel_path,
            self.dirty_since_ns,
            Some(&json),
        )?;
        self.stage_meta_dirty = false;
        Ok(())
    }

    /// Persist `StageMeta` to `local.db` only when `stage_meta_dirty` is `true`, skipping
    /// redundant `local.db` upserts on repeated `fsync()` or unchanged `release()`.
    pub fn persist_stage_meta_if_dirty(
        &mut self,
        local_cache: &LocalCache,
    ) -> Result<bool, VfsError> {
        if !self.stage_meta_dirty {
            return Ok(false);
        }
        self.persist_stage_meta(local_cache)?;
        Ok(true)
    }

    /// Open a surviving `work/<inode>.dat` during mount-time crash recovery.
    ///
    /// Reconciles persisted [`StageMeta`] from `local.db` (when present) against the actual
    /// working file length and `SEEK_DATA`/`SEEK_HOLE` ranges so buffered writes made after the
    /// last `persist_stage_meta` are preserved while still honoring `valid_base_len`, explicit
    /// truncations, and recorded zero-byte overwrites. Falls back to `SEEK_DATA`/`SEEK_HOLE`
    /// alone when no `stage_meta` was recorded.
    #[allow(clippy::too_many_arguments)]
    pub fn open_for_recovery(
        local_cache: &LocalCache,
        inode: InodeId,
        base_extents: Vec<FileExtent>,
        dirty_since_ns: i64,
        fallback_mtime_ns: i64,
        fallback_ctime_ns: i64,
        stage_meta_json: Option<&str>,
    ) -> Result<Self, VfsError> {
        let work_path = local_cache.work_file_path(inode);
        let work_rel_path = LocalCache::work_rel_path(inode);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&work_path)
            .map_err(|e| {
                VfsError::Io(format!(
                    "failed to open work file {} for recovery: {e}",
                    work_path.display()
                ))
            })?;

        let file_len = file
            .metadata()
            .map_err(|e| VfsError::Io(format!("stat work file failed: {e}")))?
            .len();
        let detected = detect_data_ranges(&file, file_len)
            .map_err(|e| VfsError::Io(format!("SEEK_DATA recovery failed: {e}")))?;

        let (staged_size, valid_base_len, dirty_ranges, mtime_ns, ctime_ns) = if let Some(json) =
            stage_meta_json
            && let Ok(mut meta) = serde_json::from_str::<StageMeta>(json)
        {
            // Every `StagedFile` mutator (`create`, `write_at`, `truncate`) updates the working
            // file's OS length before persisting `StageMeta`, so `file_len` is authoritative on
            // crash recovery: clamp `dirty_ranges` and `valid_base_len` to `file_len` so a crash
            // between `file.set_len(smaller)` and `persist_stage_meta` never revives truncated
            // tail bytes or hits `UnexpectedEof`, while un-fsynced extensions past `meta.staged_size`
            // are preserved without expanding `valid_base_len`.
            coalesce_dirty_ranges(&mut meta.dirty_ranges);
            clip_dirty_ranges(&mut meta.dirty_ranges, file_len);
            let staged_size = file_len;
            let valid_base_len = meta.valid_base_len.min(file_len);

            // Reconcile against actual `work/<inode>.dat` contents by promoting only uncovered
            // non-zero runs:
            // - Below `valid_base_len`, split on any zero byte (`min_zero_gap = 1`) so untouched
            //   base bytes between separate un-fsynced writes (and block-aligned `SEEK_DATA` zero
            //   padding) are never clobbered, while persisted zero-overwrites in
            //   `meta.dirty_ranges` remain intact.
            // - At or above `valid_base_len`, bytes outside `dirty_ranges` already read as zeros,
            //   so split only on `>= INLINE_MAX_BYTES` (4 KiB) zero runs: this preserves sparse
            //   holes even if `SEEK_DATA` falls back to `(0, file_len)` without fragmenting
            //   binary payloads with isolated zero bytes into micro-chunks during FastCDC.
            let persisted_dirty = meta.dirty_ranges.clone();
            let mut added_any = false;
            for (d_start, d_end) in detected {
                if d_start < valid_base_len {
                    let base_end = d_end.min(valid_base_len);
                    for uncovered in subtract_ranges((d_start, base_end), &persisted_dirty) {
                        let runs =
                            find_nonzero_runs(&file, uncovered.0, uncovered.1, 1).map_err(|e| {
                                VfsError::Io(format!("scan work file for recovery failed: {e}"))
                            })?;
                        if !runs.is_empty() {
                            meta.dirty_ranges.extend(runs);
                            added_any = true;
                        }
                    }
                }
                if d_end > valid_base_len {
                    let tail_start = d_start.max(valid_base_len);
                    for uncovered in subtract_ranges((tail_start, d_end), &persisted_dirty) {
                        let runs = find_nonzero_runs(
                            &file,
                            uncovered.0,
                            uncovered.1,
                            INLINE_MAX_BYTES as u64,
                        )
                        .map_err(|e| {
                            VfsError::Io(format!("scan work file for recovery failed: {e}"))
                        })?;
                        if !runs.is_empty() {
                            meta.dirty_ranges.extend(runs);
                            added_any = true;
                        }
                    }
                }
            }
            if added_any {
                coalesce_dirty_ranges(&mut meta.dirty_ranges);
            }

            (
                staged_size,
                valid_base_len,
                meta.dirty_ranges,
                meta.mtime_ns,
                meta.ctime_ns,
            )
        } else {
            let base_len = base_extents.last().map_or(0, FileExtent::end);
            (
                file_len,
                base_len.min(file_len),
                detected,
                fallback_mtime_ns,
                fallback_ctime_ns,
            )
        };

        let dirty_bytes_total = sum_dirty_ranges(&dirty_ranges);

        Ok(Self {
            inode,
            work_path,
            work_rel_path,
            file: Arc::new(file),
            staged_size,
            base_extents,
            valid_base_len,
            dirty_ranges,
            dirty_bytes_total,
            was_fsynced: true,
            dirty_since_ns,
            last_write_ns: dirty_since_ns,
            mtime_ns,
            ctime_ns,
            seal_after_ns: Some(0),
            stage_meta_dirty: true,
            base_read_guards: Vec::new(),
        })
    }

    /// Write `data` at `offset` into `work/<inode>.dat` and record `[offset, offset + data.len())`
    /// as dirty.
    pub fn write_at(&mut self, offset: u64, data: &[u8], now_ns: i64) -> Result<(), VfsError> {
        self.write_at_with_options(offset, data, now_ns, false)
    }

    /// Write `data` at `offset` into `work/<inode>.dat`, optionally preserving `mtime_ns`
    /// (used for deferred kernel writeback page flushes so `utimensat` timestamps are not clobbered).
    pub fn write_at_with_options(
        &mut self,
        offset: u64,
        data: &[u8],
        now_ns: i64,
        preserve_mtime: bool,
    ) -> Result<(), VfsError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(VfsError::FileTooLarge)?;

        self.file
            .write_all_at(data, offset)
            .map_err(|e| VfsError::Io(format!("pwrite work file failed: {e}")))?;

        let added = insert_dirty_range(&mut self.dirty_ranges, offset, end);
        self.dirty_bytes_total = self.dirty_bytes_total.saturating_add(added);
        if end > self.staged_size {
            self.staged_size = end;
        }
        self.last_write_ns = now_ns;
        if !preserve_mtime {
            self.mtime_ns = now_ns;
        }
        self.ctime_ns = now_ns;
        self.seal_after_ns = None;
        self.stage_meta_dirty = true;
        Ok(())
    }

    /// Truncate or sparsely extend the staged file to `new_size` without writing zero bytes.
    pub fn truncate(
        &mut self,
        new_size: u64,
        mtime_ns: i64,
        ctime_ns: i64,
    ) -> Result<(), VfsError> {
        self.file
            .set_len(new_size)
            .map_err(|e| VfsError::Io(format!("ftruncate work file failed: {e}")))?;

        if new_size < self.staged_size {
            self.valid_base_len = self.valid_base_len.min(new_size);
            let removed = clip_dirty_ranges(&mut self.dirty_ranges, new_size);
            self.dirty_bytes_total = self.dirty_bytes_total.saturating_sub(removed);
            if !self.base_read_guards.is_empty() {
                if self.valid_base_len == 0 {
                    self.base_read_guards.clear();
                } else {
                    let surviving: HashSet<ChunkId> = self
                        .base_extents
                        .iter()
                        .take_while(|ext| ext.logical_offset < self.valid_base_len)
                        .filter_map(|ext| ext.chunk_id)
                        .collect();
                    self.base_read_guards
                        .retain(|g| surviving.contains(&g.chunk_id()));
                }
            }
        }
        self.staged_size = new_size;
        self.mtime_ns = mtime_ns;
        self.ctime_ns = ctime_ns;
        self.stage_meta_dirty = true;
        Ok(())
    }

    /// Read up to `size` bytes starting at `offset`, combining dirty ranges in `work/<inode>.dat`,
    /// untouched base extents in `LocalCache`, and sparse zero holes.
    pub fn read_at(
        &self,
        offset: u64,
        size: usize,
        local_cache: &LocalCache,
    ) -> Result<Vec<u8>, VfsError> {
        read_staged_at(
            &self.file,
            self.staged_size,
            self.valid_base_len,
            &self.base_extents,
            &self.dirty_ranges,
            offset,
            size,
            local_cache,
        )
    }

    /// Capture an immutable [`SealSnapshot`] so Phase 2 of batched sealing can run completely
    /// outside per-inode stage locks while keeping the working file descriptor open via `Arc`.
    pub(crate) fn snapshot_for_seal(&self) -> SealSnapshot {
        SealSnapshot {
            file: Arc::clone(&self.file),
            staged_size: self.staged_size,
            base_extents: self.base_extents.clone(),
            valid_base_len: self.valid_base_len,
            dirty_ranges: self.dirty_ranges.clone(),
            was_fsynced: self.was_fsynced,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
        }
    }

    /// Exact number of dirty bytes currently tracked in `dirty_ranges` (O(1)).
    #[inline]
    pub fn dirty_bytes_total(&self) -> u64 {
        self.dirty_bytes_total
    }

    /// Exact number of bytes in `[offset, end)` not yet covered by `dirty_ranges`.
    #[inline]
    pub(crate) fn uncovered_bytes(&self, offset: u64, end: u64) -> u64 {
        uncovered_dirty_bytes(&self.dirty_ranges, offset, end)
    }

    /// Sync `work/<inode>.dat` to disk and mark `was_fsynced = true`.
    pub fn sync_work_file(&mut self) -> Result<(), VfsError> {
        self.file
            .sync_data()
            .map_err(|e| VfsError::Io(format!("fsync work file failed: {e}")))?;
        self.was_fsynced = true;
        Ok(())
    }

    /// Unlink `work/<inode>.dat` from disk (ignoring `NotFound`).
    pub fn remove_work_file(&self) {
        let _ = fs::remove_file(&self.work_path);
    }

    /// Acquire owned `Chunk` read guards for all deduplicated `base_extents` `ChunkId`s that are
    /// currently cached in `LocalCache` so routine eviction cannot evict them while this file is
    /// actively staged. Already-evicted `Chunk`s are intentionally left unguarded so
    /// `StagedWindowReader`'s rolling per-`Chunk` guard handoff can still reclaim already-consumed
    /// hydrated `Chunk`s under tight host free space. Guards are released automatically when the
    /// `StagedFile` is sealed, truncated past them, or dropped.
    pub fn guard_base_chunks(&mut self, local_cache: &Arc<LocalCache>) {
        if !self.base_read_guards.is_empty() || self.base_extents.is_empty() {
            return;
        }
        let mut seen = HashSet::new();
        for ext in &self.base_extents {
            if ext.logical_offset >= self.valid_base_len {
                break;
            }
            if let Some(cid) = ext.chunk_id
                && seen.insert(cid)
            {
                let guard = local_cache.acquire_owned_chunk_read_guard(cid);
                if local_cache.is_chunk_cached(&cid) {
                    self.base_read_guards.push(guard);
                }
            }
        }
    }
}

/// Read up to `size` bytes from an immutable extent list served via `LocalCache`.
pub fn read_from_extents(
    extents: &[FileExtent],
    file_size: u64,
    offset: u64,
    size: usize,
    local_cache: &LocalCache,
) -> Result<Vec<u8>, VfsError> {
    if offset >= file_size || size == 0 {
        return Ok(Vec::new());
    }
    let to_read = (file_size - offset).min(size as u64) as usize;
    let mut out = vec![0u8; to_read];

    let mut pos = offset;
    let end = offset + to_read as u64;
    while pos < end {
        let out_idx = (pos - offset) as usize;
        let remaining = end - pos;
        if let Some(ext) = find_extent_containing(extents, pos) {
            let take = (ext.end() - pos).min(remaining) as usize;
            if let Some(chunk_id) = ext.chunk_id {
                let chunk_off = ext.chunk_offset as u64 + (pos - ext.logical_offset);
                local_cache.read_chunk_exact(
                    &chunk_id,
                    chunk_off,
                    &mut out[out_idx..out_idx + take],
                )?;
            }
            pos += take as u64;
        } else {
            // Gap between extents or past last extent is a sparse zero hole.
            let next_start = extents
                .iter()
                .find(|e| e.logical_offset > pos)
                .map_or(end, |e| e.logical_offset.min(end));
            pos = next_start.max(pos + 1);
        }
    }

    Ok(out)
}

/// Compute the sealed representation ([`SealPlan::Inline`] or [`SealPlan::Chunks`]) for a
/// [`StagedFile`], using:
/// - Pure-append optimization (materializing only the tail `Chunk`, leaving prefix untouched)
/// - Bounded resynchronizing FastCDC re-chunking on mid-file/header edits
/// - Sparse hole emission (`chunk_id = None`) without reading or hashing zero pages
pub fn compute_sealed_extents(
    stage: &StagedFile,
    local_cache: &LocalCache,
    keys: &VolumeKeys,
) -> Result<SealPlan, VfsError> {
    compute_sealed_extents_with_hydrate(stage, local_cache, keys, &|_| Ok(()))
}

#[allow(clippy::too_many_arguments)]
fn read_staged_at(
    file: &File,
    staged_size: u64,
    valid_base_len: u64,
    base_extents: &[FileExtent],
    dirty_ranges: &[(u64, u64)],
    offset: u64,
    size: usize,
    local_cache: &LocalCache,
) -> Result<Vec<u8>, VfsError> {
    if offset >= staged_size || size == 0 {
        return Ok(Vec::new());
    }
    let to_read = (staged_size - offset).min(size as u64) as usize;
    let mut out = vec![0u8; to_read];

    let mut pos = offset;
    let end = offset + to_read as u64;
    while pos < end {
        let out_idx = (pos - offset) as usize;
        let remaining = (end - pos) as usize;

        if let Some((_, d_end)) = find_dirty_containing(dirty_ranges, pos) {
            let take = (d_end - pos).min(remaining as u64) as usize;
            file.read_exact_at(&mut out[out_idx..out_idx + take], pos)
                .map_err(|e| VfsError::Io(format!("pread work file failed: {e}")))?;
            pos += take as u64;
            continue;
        }

        // Compute upper bound before next dirty range or end of read.
        let next_dirty_start = next_dirty_after(dirty_ranges, pos).unwrap_or(end);
        let seg_end = end.min(next_dirty_start);

        if pos < valid_base_len {
            let base_limit = seg_end.min(valid_base_len);
            if let Some(ext) = find_extent_containing(base_extents, pos) {
                let ext_take = (ext.end().min(base_limit) - pos) as usize;
                if let Some(chunk_id) = ext.chunk_id {
                    let chunk_off = ext.chunk_offset as u64 + (pos - ext.logical_offset);
                    local_cache.read_chunk_exact(
                        &chunk_id,
                        chunk_off,
                        &mut out[out_idx..out_idx + ext_take],
                    )?;
                }
                // Sparse hole in base_extents: `out` is already zero-initialized.
                pos += ext_take as u64;
                continue;
            }
        }

        // Unmaterialized sparse hole: `out` is already zero-initialized.
        pos = seg_end;
    }

    Ok(out)
}

struct SealInput<'a> {
    file: &'a File,
    staged_size: u64,
    base_extents: &'a [FileExtent],
    valid_base_len: u64,
    dirty_ranges: &'a [(u64, u64)],
}

/// Like [`compute_sealed_extents`], but invokes `ensure_chunks(&chunk_ids)` to hydrate missing
/// base `Chunk`s. Pre-collects all evicted base `Chunk`s overlapping `rechunk_ranges` (plus
/// FastCDC's contiguous non-hole `CHUNK_MAX_BYTES` lookahead window) into a single batched call
/// before `StreamCDC` runs, while retaining a single-`Chunk` fallback inside `StreamCDC` for rare
/// FastCDC non-resync overshoot past the pre-collected window. Untouched spliced prefix extents and
/// suffix extents beyond FastCDC's lookahead window are never hydrated.
pub fn compute_sealed_extents_with_hydrate<F>(
    stage: &StagedFile,
    local_cache: &LocalCache,
    keys: &VolumeKeys,
    ensure_chunks: &F,
) -> Result<SealPlan, VfsError>
where
    F: Fn(&[ChunkId]) -> Result<(), VfsError>,
{
    let input = SealInput {
        file: &stage.file,
        staged_size: stage.staged_size,
        base_extents: &stage.base_extents,
        valid_base_len: stage.valid_base_len,
        dirty_ranges: &stage.dirty_ranges,
    };
    compute_sealed_extents_from_input(input, local_cache, keys, ensure_chunks)
}

/// Like [`compute_sealed_extents_with_hydrate`], operating on an unlocked [`SealSnapshot`]
/// captured in Phase 1 of batched sealing.
pub(crate) fn compute_sealed_extents_from_snapshot<F>(
    snapshot: &SealSnapshot,
    local_cache: &LocalCache,
    keys: &VolumeKeys,
    ensure_chunks: &F,
) -> Result<SealPlan, VfsError>
where
    F: Fn(&[ChunkId]) -> Result<(), VfsError>,
{
    let input = SealInput {
        file: &snapshot.file,
        staged_size: snapshot.staged_size,
        base_extents: &snapshot.base_extents,
        valid_base_len: snapshot.valid_base_len,
        dirty_ranges: &snapshot.dirty_ranges,
    };
    compute_sealed_extents_from_input(input, local_cache, keys, ensure_chunks)
}

/// Cheap pre-check used before dispatching Phase-2 seal planning onto the shared persistent
/// [`crate::codec_pool::CodecPool`]: returns `true` if any base `Chunk` that `StreamCDC` would
/// read is currently absent from the Local Cache and therefore requires `Hydrator` (blocking
/// async) hydration rather than a leaf codec-pool task.
pub(crate) fn snapshot_needs_hydration(snapshot: &SealSnapshot, local_cache: &LocalCache) -> bool {
    let stage = SealInput {
        file: &snapshot.file,
        staged_size: snapshot.staged_size,
        base_extents: &snapshot.base_extents,
        valid_base_len: snapshot.valid_base_len,
        dirty_ranges: &snapshot.dirty_ranges,
    };
    seal_input_needs_hydration(stage, local_cache)
}

fn seal_input_needs_hydration(stage: SealInput<'_>, local_cache: &LocalCache) -> bool {
    if stage.staged_size <= INLINE_MAX_BYTES as u64 {
        let clip_len = stage.valid_base_len.min(stage.staged_size);
        for ext in stage.base_extents {
            if ext.logical_offset >= clip_len {
                break;
            }
            let overlap_end = ext.end().min(clip_len);
            if uncovered_dirty_bytes(stage.dirty_ranges, ext.logical_offset, overlap_end) == 0 {
                continue;
            }
            if let Some(cid) = ext.chunk_id
                && !local_cache.is_chunk_cached(&cid)
            {
                return true;
            }
        }
        return false;
    }

    let staged_size = stage.staged_size;
    let clip_len = stage.valid_base_len.min(staged_size);
    let mut clipped_base: Vec<FileExtent> = Vec::new();
    let mut truncated_tail_start: Option<u64> = None;
    for ext in stage.base_extents {
        if ext.logical_offset >= clip_len {
            break;
        }
        if ext.end() <= clip_len {
            clipped_base.push(*ext);
        } else {
            let new_len = clip_len - ext.logical_offset;
            if ext.chunk_id.is_some() {
                truncated_tail_start = Some(ext.logical_offset);
            }
            clipped_base.push(FileExtent {
                logical_offset: ext.logical_offset,
                length: new_len,
                chunk_id: ext.chunk_id,
                chunk_offset: ext.chunk_offset,
            });
            break;
        }
    }
    let mut dirty_ranges = stage.dirty_ranges.to_vec();
    clip_dirty_ranges(&mut dirty_ranges, staged_size);
    let mut rechunk_ranges = dirty_ranges.clone();
    if let Some(tail_start) = truncated_tail_start {
        insert_dirty_range(&mut rechunk_ranges, tail_start, clip_len);
    }
    let mut pre_guards: Vec<ChunkReadGuard<'_>> = Vec::new();
    let mut missing_base: Vec<ChunkId> = Vec::new();
    collect_rechunk_base_chunks(
        &clipped_base,
        &dirty_ranges,
        &rechunk_ranges,
        local_cache,
        &mut pre_guards,
        &mut missing_base,
    );
    !missing_base.is_empty()
}

fn compute_sealed_extents_from_input<F>(
    stage: SealInput<'_>,
    local_cache: &LocalCache,
    keys: &VolumeKeys,
    ensure_chunks: &F,
) -> Result<SealPlan, VfsError>
where
    F: Fn(&[ChunkId]) -> Result<(), VfsError>,
{
    if stage.staged_size <= INLINE_MAX_BYTES as u64 {
        let clip_len = stage.valid_base_len.min(stage.staged_size);
        let mut guarded = HashSet::new();
        let mut read_guards: Vec<ChunkReadGuard<'_>> = Vec::new();
        let mut missing: Vec<ChunkId> = Vec::new();
        for ext in stage.base_extents {
            if ext.logical_offset >= clip_len {
                break;
            }
            let overlap_end = ext.end().min(clip_len);
            // Skip if this base extent slice is completely overwritten by `dirty_ranges`.
            if uncovered_dirty_bytes(stage.dirty_ranges, ext.logical_offset, overlap_end) == 0 {
                continue;
            }
            if let Some(cid) = ext.chunk_id
                && guarded.insert(cid)
            {
                let guard = local_cache.acquire_chunk_read_guard(cid);
                if !local_cache.is_chunk_cached(&cid) {
                    missing.push(cid);
                }
                read_guards.push(guard);
            }
        }
        if !missing.is_empty() {
            ensure_chunks(&missing)?;
            for cid in missing {
                if !local_cache.is_chunk_cached(&cid) {
                    ensure_chunks(&[cid])?;
                }
            }
        }
        let data = read_staged_at(
            stage.file,
            stage.staged_size,
            stage.valid_base_len,
            stage.base_extents,
            stage.dirty_ranges,
            0,
            stage.staged_size as usize,
            local_cache,
        )?;
        drop(read_guards);
        return Ok(SealPlan::Inline(data));
    }

    let staged_size = stage.staged_size;
    let clip_len = stage.valid_base_len.min(staged_size);

    // Clip base_extents to `clip_len`. Track if the final data chunk was truncated mid-chunk
    // (in which case it must be re-hashed as a smaller tail chunk).
    let mut clipped_base: Vec<FileExtent> = Vec::new();
    let mut truncated_tail_start: Option<u64> = None;
    for ext in stage.base_extents {
        if ext.logical_offset >= clip_len {
            break;
        }
        if ext.end() <= clip_len {
            clipped_base.push(*ext);
        } else {
            let new_len = clip_len - ext.logical_offset;
            if ext.chunk_id.is_some() {
                truncated_tail_start = Some(ext.logical_offset);
            }
            clipped_base.push(FileExtent {
                logical_offset: ext.logical_offset,
                length: new_len,
                chunk_id: ext.chunk_id,
                chunk_offset: ext.chunk_offset,
            });
            break;
        }
    }

    // Separate `dirty_ranges` (ONLY bytes actually written into `work/<inode>.dat`) from
    // `rechunk_ranges` (ranges that must be re-chunked on seal, including any mid-chunk
    // truncated tail whose unwritten bytes MUST still be read from `base_extents`).
    let mut dirty_ranges = stage.dirty_ranges.to_vec();
    clip_dirty_ranges(&mut dirty_ranges, staged_size);

    let mut rechunk_ranges = dirty_ranges.clone();
    if let Some(tail_start) = truncated_tail_start {
        insert_dirty_range(&mut rechunk_ranges, tail_start, clip_len);
    }

    // Pre-collect all evicted base `Chunk`s overlapping `rechunk_ranges` (plus any pure-append
    // tail `Chunk`) that have at least one uncovered byte, and hydrate them in ONE batched/coalesced
    // call before running `StreamCDC`. Guards prevent concurrent eviction between batch hydration
    // and `StreamCDC`; if tight host free space returns `NoSpace` while multiple `Chunk`s are
    // guarded, release the upfront guards so `Evictor` can reclaim Clean `Chunk`s as
    // `StagedWindowReader` streams one `Chunk` at a time.
    let mut pre_guards: Vec<ChunkReadGuard<'_>> = Vec::new();
    let mut missing_base: Vec<ChunkId> = Vec::new();
    collect_rechunk_base_chunks(
        &clipped_base,
        &dirty_ranges,
        &rechunk_ranges,
        local_cache,
        &mut pre_guards,
        &mut missing_base,
    );
    if !missing_base.is_empty()
        && let Err(err) = ensure_chunks(&missing_base)
    {
        if matches!(err, VfsError::NoSpace) && pre_guards.len() > 1 {
            pre_guards.clear();
        } else {
            return Err(err);
        }
    }

    // Precompute valid FastCDC resynchronization boundaries: the start offset of every
    // base extent (after index 0). If StreamCDC emits a cut landing on `ext.logical_offset`
    // past the active rechunk range, FastCDC's rolling state resets to the exact state of the
    // untouched suffix!
    let resync_boundaries: HashSet<u64> = clipped_base
        .iter()
        .skip(1)
        .map(|e| e.logical_offset)
        .collect();

    let last_base_idx = clipped_base.len().checked_sub(1);

    let mut out_extents: Vec<FileExtent> = Vec::new();
    let mut new_chunks: Vec<(ChunkId, Vec<u8>)> = Vec::new();
    let mut cursor: u64 = 0;
    let mut base_idx: usize = 0;
    let mut rechunk_idx: usize = 0;

    while cursor < staged_size {
        while rechunk_idx < rechunk_ranges.len() && rechunk_ranges[rechunk_idx].1 <= cursor {
            rechunk_idx += 1;
        }
        let next_rechunk = rechunk_ranges.get(rechunk_idx).copied();

        match next_rechunk {
            None => {
                // No more rechunk ranges: splice all remaining base extents >= cursor in O(N),
                // then emit trailing sparse hole if `cursor < staged_size`.
                if base_idx < clipped_base.len() && clipped_base[base_idx].end() <= cursor {
                    base_idx += clipped_base[base_idx..].partition_point(|e| e.end() <= cursor);
                }
                while base_idx < clipped_base.len() {
                    let ext = clipped_base[base_idx];
                    base_idx += 1;
                    if ext.logical_offset > cursor {
                        push_extent(
                            &mut out_extents,
                            FileExtent {
                                logical_offset: cursor,
                                length: ext.logical_offset - cursor,
                                chunk_id: None,
                                chunk_offset: 0,
                            },
                        );
                        cursor = ext.logical_offset;
                    }
                    let start_in_ext = cursor - ext.logical_offset;
                    let len = ext.length - start_in_ext;
                    let chunk_offset = if ext.chunk_id.is_some() {
                        ext.chunk_offset + start_in_ext as u32
                    } else {
                        0
                    };
                    push_extent(
                        &mut out_extents,
                        FileExtent {
                            logical_offset: cursor,
                            length: len,
                            chunk_id: ext.chunk_id,
                            chunk_offset,
                        },
                    );
                    cursor += len;
                }
                if cursor < staged_size {
                    push_extent(
                        &mut out_extents,
                        FileExtent {
                            logical_offset: cursor,
                            length: staged_size - cursor,
                            chunk_id: None,
                            chunk_offset: 0,
                        },
                    );
                    cursor = staged_size;
                }
            }
            Some((d_start, d_end)) => {
                // Splice any completely untouched base extents strictly before `d_start` using
                // monotonic `base_idx` (`O(log N)` skip + `O(1)` amortized advance).
                if d_start > cursor {
                    if base_idx < clipped_base.len() && clipped_base[base_idx].end() <= cursor {
                        base_idx += clipped_base[base_idx..].partition_point(|e| e.end() <= cursor);
                    }
                    let mut spliced_any = false;
                    while base_idx < clipped_base.len() {
                        let ext = clipped_base[base_idx];
                        if ext.logical_offset >= d_start {
                            break;
                        }
                        if ext.logical_offset > cursor {
                            push_extent(
                                &mut out_extents,
                                FileExtent {
                                    logical_offset: cursor,
                                    length: ext.logical_offset - cursor,
                                    chunk_id: None,
                                    chunk_offset: 0,
                                },
                            );
                            cursor = ext.logical_offset;
                            spliced_any = true;
                        }
                        if ext.end() < d_start {
                            // Completely before the rechunk range: splice untouched!
                            let start_in_ext = cursor - ext.logical_offset;
                            let len = ext.length - start_in_ext;
                            let chunk_offset = if ext.chunk_id.is_some() {
                                ext.chunk_offset + start_in_ext as u32
                            } else {
                                0
                            };
                            push_extent(
                                &mut out_extents,
                                FileExtent {
                                    logical_offset: cursor,
                                    length: len,
                                    chunk_id: ext.chunk_id,
                                    chunk_offset,
                                },
                            );
                            cursor += len;
                            base_idx += 1;
                            spliced_any = true;
                        } else if ext.end() == d_start {
                            // Touches `d_start` exactly.
                            // For pure append right after the final non-hole base chunk (< max size),
                            // include that tail chunk in the re-chunking window so it merges cleanly
                            // with the appended bytes without touching earlier prefix chunks!
                            let is_append_tail = Some(base_idx) == last_base_idx
                                && ext.chunk_id.is_some()
                                && ext.length < u64::from(CHUNK_MAX_BYTES);
                            if is_append_tail {
                                break;
                            }
                            let start_in_ext = cursor - ext.logical_offset;
                            let len = ext.length - start_in_ext;
                            let chunk_offset = if ext.chunk_id.is_some() {
                                ext.chunk_offset + start_in_ext as u32
                            } else {
                                0
                            };
                            push_extent(
                                &mut out_extents,
                                FileExtent {
                                    logical_offset: cursor,
                                    length: len,
                                    chunk_id: ext.chunk_id,
                                    chunk_offset,
                                },
                            );
                            cursor += len;
                            base_idx += 1;
                            spliced_any = true;
                        } else {
                            // `ext.logical_offset < d_start < ext.end()`: rechunk starts mid-extent.
                            if ext.chunk_id.is_none() {
                                // Prefix of a sparse hole can be spliced directly.
                                push_extent(
                                    &mut out_extents,
                                    FileExtent {
                                        logical_offset: cursor,
                                        length: d_start - cursor,
                                        chunk_id: None,
                                        chunk_offset: 0,
                                    },
                                );
                                cursor = d_start;
                                spliced_any = true;
                            }
                            // If `ext` is a data chunk, stop splicing here so FastCDC re-chunks
                            // from `ext.logical_offset` (which equals `cursor`).
                            break;
                        }
                    }

                    // If there is still a sparse gap between `cursor` and `d_start` with no base extent
                    // covering `cursor`, emit a sparse hole extent in O(1)!
                    if cursor < d_start && !has_non_hole_base_at(&clipped_base, cursor) {
                        let next_base_start = clipped_base[base_idx..]
                            .iter()
                            .find(|e| e.logical_offset > cursor && e.chunk_id.is_some())
                            .map_or(d_start, |e| e.logical_offset.min(d_start));
                        if next_base_start > cursor {
                            push_extent(
                                &mut out_extents,
                                FileExtent {
                                    logical_offset: cursor,
                                    length: next_base_start - cursor,
                                    chunk_id: None,
                                    chunk_offset: 0,
                                },
                            );
                            cursor = next_base_start;
                            spliced_any = true;
                        }
                    }

                    if spliced_any
                        && cursor < d_start
                        && !has_non_hole_base_at(&clipped_base, cursor)
                    {
                        continue;
                    }
                }

                // Now run FastCDC starting at `window_start = cursor` until either:
                // 1. We hit a sparse hole or EOF (`WindowReader` returns 0), OR
                // 2. A cut boundary `abs_end >= d_end` lands on an existing base extent boundary
                //    (resynchronization!) and is not inside another rechunk range.
                let window_start = cursor;
                let reader = StagedWindowReader {
                    file: stage.file,
                    local_cache,
                    base_extents: &clipped_base,
                    dirty_ranges: &dirty_ranges,
                    staged_size,
                    pos: window_start,
                    ensure_chunks,
                    active_guard: None,
                };

                let mut cdc = chunk_stream(reader);
                let mut produced_any = false;
                for item in &mut cdc {
                    let chunk = item.map_err(fastcdc_error_to_vfs)?;
                    let abs_start = window_start + chunk.offset;
                    let abs_end = abs_start + chunk.length as u64;
                    let chunk_id = keys.chunk_id(&chunk.data);

                    push_extent(
                        &mut out_extents,
                        FileExtent {
                            logical_offset: abs_start,
                            length: chunk.length as u64,
                            chunk_id: Some(chunk_id),
                            chunk_offset: 0,
                        },
                    );
                    new_chunks.push((chunk_id, chunk.data));
                    cursor = abs_end;
                    produced_any = true;

                    // Resynchronization check: once past `d_end`, if `cursor` matches a base
                    // extent boundary and is not inside a rechunk range, stop FastCDC immediately!
                    if cursor >= d_end
                        && resync_boundaries.contains(&cursor)
                        && find_dirty_containing(&rechunk_ranges, cursor).is_none()
                    {
                        break;
                    }
                }

                if !produced_any {
                    // Defensive progress guard: `cursor` was at a hole boundary.
                    let next_pos = d_start.max(cursor + 1).min(staged_size);
                    push_extent(
                        &mut out_extents,
                        FileExtent {
                            logical_offset: cursor,
                            length: next_pos - cursor,
                            chunk_id: None,
                            chunk_offset: 0,
                        },
                    );
                    cursor = next_pos;
                }
            }
        }
    }

    drop(pre_guards);
    Ok(SealPlan::Chunks {
        extents: out_extents,
        new_chunks,
    })
}

/// Pre-collect all base `ChunkId`s overlapping `rechunk_ranges` (plus any pure-append tail `Chunk`
/// and the contiguous non-hole `CHUNK_MAX_BYTES` FastCDC lookahead window past each rechunk range)
/// that have at least one byte not covered by `dirty_ranges`, acquiring `ChunkReadGuard`s before
/// checking cache presence so concurrent eviction cannot race with batch hydration.
fn collect_rechunk_base_chunks<'a>(
    clipped_base: &[FileExtent],
    dirty_ranges: &[(u64, u64)],
    rechunk_ranges: &[(u64, u64)],
    local_cache: &'a LocalCache,
    pre_guards: &mut Vec<ChunkReadGuard<'a>>,
    missing_out: &mut Vec<ChunkId>,
) {
    if clipped_base.is_empty() || rechunk_ranges.is_empty() {
        return;
    }
    let last_base_idx = clipped_base.len() - 1;
    let mut seen: HashSet<ChunkId> = HashSet::new();
    let mut base_idx = 0usize;

    for &(d_start, d_end) in rechunk_ranges {
        if base_idx < clipped_base.len() && clipped_base[base_idx].end() < d_start {
            base_idx += clipped_base[base_idx..].partition_point(|e| e.end() < d_start);
        }
        // `StreamCDC` fills an internal lookahead buffer of `CHUNK_MAX_BYTES` before emitting
        // each cut, so contiguous non-hole base extents up to `d_end + CHUNK_MAX_BYTES` will be
        // read before FastCDC resynchronizes. Pre-collecting them lets `Hydrator` coalesce the
        // entire read window into 1–2 Range-GETs instead of serial per-`Chunk` round trips.
        let lookahead_end = d_end.saturating_add(u64::from(CHUNK_MAX_BYTES));
        let mut idx = base_idx;
        let mut contiguous_end = d_end;

        while idx < clipped_base.len() {
            let ext = &clipped_base[idx];
            if ext.logical_offset >= lookahead_end {
                break;
            }
            let touches_append_tail = ext.end() == d_start
                && idx == last_base_idx
                && ext.chunk_id.is_some()
                && ext.length < u64::from(CHUNK_MAX_BYTES);
            let in_rechunk = ext.end() > d_start && ext.logical_offset < d_end;
            let in_lookahead = ext.logical_offset >= d_end && ext.logical_offset < lookahead_end;

            if in_lookahead {
                // `StagedWindowReader` terminates the FastCDC window at any sparse hole or
                // uncovered gap past `d_end`, so stop lookahead there too.
                if ext.chunk_id.is_none() {
                    break;
                }
                if ext.logical_offset > contiguous_end
                    && uncovered_dirty_bytes(dirty_ranges, contiguous_end, ext.logical_offset) > 0
                {
                    break;
                }
            }

            if (in_rechunk || touches_append_tail || in_lookahead)
                && let Some(cid) = ext.chunk_id
                && (touches_append_tail
                    || uncovered_dirty_bytes(dirty_ranges, ext.logical_offset, ext.end()) > 0)
                && seen.insert(cid)
            {
                let guard = local_cache.acquire_chunk_read_guard(cid);
                if !local_cache.is_chunk_cached(&cid) {
                    missing_out.push(cid);
                }
                pre_guards.push(guard);
            }

            if ext.chunk_id.is_some() && (in_rechunk || in_lookahead) {
                contiguous_end = contiguous_end.max(ext.end());
            }
            if ext.end() <= d_end {
                base_idx = idx + 1;
            }
            idx += 1;
        }
    }
}

/// Convert a `StreamCDC` error back into a [`VfsError`], unwrapping any typed [`VfsError`]
/// (such as `NoSpace`, `PermissionDenied`, or `ReadOnly`) carried inside `io::Error::other(...)`
/// while preserving full OS error details for non-`VfsError` I/O failures.
fn fastcdc_error_to_vfs(err: FastCdcError) -> VfsError {
    match err {
        FastCdcError::IoError(io_err) => {
            if io_err.get_ref().is_some_and(|e| e.is::<VfsError>()) {
                let inner = io_err
                    .into_inner()
                    .expect("get_ref returned Some(VfsError)");
                return *inner
                    .downcast::<VfsError>()
                    .expect("is::<VfsError>() was true");
            }
            VfsError::Io(format!("FastCDC chunking failed: {io_err}"))
        }
        other => VfsError::Io(format!("FastCDC chunking failed: {other}")),
    }
}

/// Acquire a [`ChunkReadGuard`] on `cid` and ensure the `Chunk` is present in `LocalCache`.
///
/// Acquires the guard BEFORE checking cache presence or hydrating so a concurrent `Evictor` run
/// cannot evict `cid` between check/hydrate and read. Retries `ensure_chunk` once if the first
/// call returns `Ok(())` while `!local_cache.is_chunk_cached(&cid)` (for example, when sealing
/// joined a stale unguarded singleflight hydration whose `Chunk` was evicted before its
/// singleflight entry was removed).
fn guard_and_ensure_chunk<'a, F>(
    local_cache: &'a LocalCache,
    cid: ChunkId,
    ensure_chunks: &F,
) -> Result<ChunkReadGuard<'a>, VfsError>
where
    F: Fn(&[ChunkId]) -> Result<(), VfsError>,
{
    let guard = local_cache.acquire_chunk_read_guard(cid);
    for _ in 0..2 {
        if local_cache.is_chunk_cached(&cid) {
            return Ok(guard);
        }
        ensure_chunks(&[cid])?;
    }
    Ok(guard)
}

/// Reader adapter feeding contiguous non-hole bytes from a staged file into `StreamCDC`,
/// stopping cleanly (EOF) at any sparse hole so zero pages are never read or hashed.
struct StagedWindowReader<'a, F> {
    file: &'a File,
    local_cache: &'a LocalCache,
    base_extents: &'a [FileExtent],
    dirty_ranges: &'a [(u64, u64)],
    staged_size: u64,
    pos: u64,
    ensure_chunks: &'a F,
    /// Active read guard for the base `Chunk` currently being streamed, held from before cache
    /// presence check / hydration through all `read_chunk_exact` calls on that `Chunk`.
    active_guard: Option<(ChunkId, ChunkReadGuard<'a>)>,
}

impl<F> Read for StagedWindowReader<'_, F>
where
    F: Fn(&[ChunkId]) -> Result<(), VfsError>,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.staged_size || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.staged_size - self.pos).min(buf.len() as u64) as usize;

        if let Some((_, d_end)) = find_dirty_containing(self.dirty_ranges, self.pos) {
            let take = (d_end - self.pos).min(max_len as u64) as usize;
            self.file.read_exact_at(&mut buf[..take], self.pos)?;
            self.pos += take as u64;
            return Ok(take);
        }

        let next_dirty = next_dirty_after(self.dirty_ranges, self.pos).unwrap_or(self.staged_size);
        let limit = (self.pos + max_len as u64).min(next_dirty);

        if let Some(ext) = find_extent_containing(self.base_extents, self.pos)
            && let Some(chunk_id) = ext.chunk_id
        {
            let take = (ext.end().min(limit) - self.pos) as usize;
            let chunk_off = ext.chunk_offset as u64 + (self.pos - ext.logical_offset);
            if self
                .active_guard
                .as_ref()
                .is_none_or(|(guarded_id, _)| *guarded_id != chunk_id)
            {
                // Release any previous chunk's guard before hydrating the next chunk so a tight
                // Local Cache can reclaim already-consumed chunks if needed.
                self.active_guard = None;
                let guard = guard_and_ensure_chunk(self.local_cache, chunk_id, self.ensure_chunks)
                    .map_err(io::Error::other)?;
                self.active_guard = Some((chunk_id, guard));
            }
            self.local_cache
                .read_chunk_exact(&chunk_id, chunk_off, &mut buf[..take])
                .map_err(io::Error::other)?;
            self.pos += take as u64;
            return Ok(take);
        }

        // Hit a sparse hole: terminate this FastCDC window without reading zero pages!
        Ok(0)
    }
}

/// Detect allocated (non-hole) byte ranges in `file` using `SEEK_DATA` / `SEEK_HOLE`.
pub fn detect_data_ranges(file: &File, file_len: u64) -> io::Result<Vec<(u64, u64)>> {
    if file_len == 0 {
        return Ok(Vec::new());
    }
    let fd = file.as_raw_fd();
    let limit = i64::try_from(file_len).unwrap_or(i64::MAX);
    let mut ranges = Vec::new();
    let mut pos: i64 = 0;

    while pos < limit {
        // SAFETY: `fd` is a valid open file descriptor; `lseek` with `SEEK_DATA` queries data offset.
        let data_start = unsafe { libc::lseek(fd, pos, libc::SEEK_DATA) };
        if data_start < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            if err.raw_os_error() == Some(libc::EINVAL) || err.raw_os_error() == Some(libc::ENOTSUP)
            {
                return Ok(vec![(0, file_len)]);
            }
            return Err(err);
        }
        if data_start >= limit {
            break;
        }
        // SAFETY: `fd` is a valid open file descriptor; `lseek` with `SEEK_HOLE` queries hole offset.
        let hole_start = unsafe { libc::lseek(fd, data_start, libc::SEEK_HOLE) };
        let data_end = if hole_start < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                limit
            } else {
                return Err(err);
            }
        } else {
            hole_start.min(limit)
        };

        if data_end > data_start {
            ranges.push((data_start as u64, data_end as u64));
        }
        pos = data_end;
    }

    Ok(ranges)
}

fn push_extent(out: &mut Vec<FileExtent>, ext: FileExtent) {
    if ext.length == 0 {
        return;
    }
    if ext.chunk_id.is_none()
        && let Some(last) = out.last_mut()
        && last.chunk_id.is_none()
        && last.end() == ext.logical_offset
    {
        last.length += ext.length;
        return;
    }
    out.push(ext);
}

/// Insert `[start, end)` into sorted, non-overlapping, coalesced `ranges` in place and return
/// the exact number of newly dirtied bytes (bytes in `[start, end)` not already covered).
///
/// Runs in O(1) for tail appends and tail overlaps, and O(log R) binary search + in-place
/// merge/`drain` for interior ranges without sorting or reallocating the vector.
fn insert_dirty_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) -> u64 {
    if start >= end {
        return 0;
    }
    let Some(last) = ranges.last_mut() else {
        ranges.push((start, end));
        return end - start;
    };
    // O(1) fast path: strictly disjoint tail append.
    if start > last.1 {
        ranges.push((start, end));
        return end - start;
    }
    // O(1) fast path: adjacent or overlapping tail write starting at or after `last.0`.
    if start >= last.0 {
        if end <= last.1 {
            return 0;
        }
        let added = end - last.1;
        last.1 = end;
        return added;
    }

    // General interior case: find the first range that could overlap or touch `[start, end)`.
    let first = ranges.partition_point(|&(_, e)| e < start);
    if first == ranges.len() || ranges[first].0 > end {
        ranges.insert(first, (start, end));
        return end - start;
    }

    let merge_count = ranges[first..].partition_point(|&(s, _)| s <= end);
    let last_excl = first + merge_count;

    let mut already_covered = 0u64;
    for &(rs, re) in &ranges[first..last_excl] {
        let ov_start = rs.max(start);
        let ov_end = re.min(end);
        if ov_end > ov_start {
            already_covered += ov_end - ov_start;
        }
    }
    let added = (end - start) - already_covered;

    let merged_start = ranges[first].0.min(start);
    let merged_end = ranges[last_excl - 1].1.max(end);
    ranges[first] = (merged_start, merged_end);
    if last_excl > first + 1 {
        ranges.drain(first + 1..last_excl);
    }
    added
}

/// Compute the exact number of bytes in `[start, end)` that are NOT already covered by
/// sorted, non-overlapping `ranges`.
///
/// Runs in O(1) for empty or tail ranges and O(log R + k) for interior ranges overlapping
/// `k` intervals.
fn uncovered_dirty_bytes(ranges: &[(u64, u64)], start: u64, end: u64) -> u64 {
    if start >= end {
        return 0;
    }
    let total = end - start;
    let Some(&(last_s, last_e)) = ranges.last() else {
        return total;
    };
    if start >= last_e {
        return total;
    }
    if start >= last_s {
        return end.saturating_sub(last_e);
    }
    let first = ranges.partition_point(|&(_, e)| e <= start);
    let mut covered = 0u64;
    for &(rs, re) in &ranges[first..] {
        if rs >= end {
            break;
        }
        let ov_start = rs.max(start);
        let ov_end = re.min(end);
        if ov_end > ov_start {
            covered += ov_end - ov_start;
        }
    }
    total - covered
}

fn sum_dirty_ranges(ranges: &[(u64, u64)]) -> u64 {
    ranges
        .iter()
        .fold(0u64, |acc, &(s, e)| acc.saturating_add(e.saturating_sub(s)))
}

fn coalesce_dirty_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges.drain(..) {
        if s >= e {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
            continue;
        }
        merged.push((s, e));
    }
    *ranges = merged;
}

/// Clip sorted, non-overlapping `ranges` to `[0, max_len)` in O(log R) and return the exact
/// number of dirty bytes removed.
fn clip_dirty_ranges(ranges: &mut Vec<(u64, u64)>, max_len: u64) -> u64 {
    let cut = ranges.partition_point(|&(s, _)| s < max_len);
    let mut removed = 0u64;
    for &(s, e) in &ranges[cut..] {
        removed = removed.saturating_add(e.saturating_sub(s));
    }
    ranges.truncate(cut);
    if let Some((_, last_e)) = ranges.last_mut()
        && *last_e > max_len
    {
        removed = removed.saturating_add(*last_e - max_len);
        *last_e = max_len;
    }
    removed
}

fn find_dirty_containing(ranges: &[(u64, u64)], pos: u64) -> Option<(u64, u64)> {
    let idx = ranges.partition_point(|&(_, end)| end <= pos);
    if let Some(&(s, e)) = ranges.get(idx)
        && s <= pos
        && pos < e
    {
        return Some((s, e));
    }
    None
}

fn next_dirty_after(ranges: &[(u64, u64)], pos: u64) -> Option<u64> {
    let idx = ranges.partition_point(|&(start, _)| start <= pos);
    ranges.get(idx).map(|&(s, _)| s)
}

fn find_extent_containing(extents: &[FileExtent], pos: u64) -> Option<&FileExtent> {
    let idx = extents.partition_point(|e| e.end() <= pos);
    if let Some(ext) = extents.get(idx)
        && ext.logical_offset <= pos
        && pos < ext.end()
    {
        return Some(ext);
    }
    None
}

fn has_non_hole_base_at(extents: &[FileExtent], pos: u64) -> bool {
    find_extent_containing(extents, pos).is_some_and(|e| e.chunk_id.is_some())
}

/// Return the sub-intervals of `[range.0, range.1)` not covered by sorted, non-overlapping
/// `existing` intervals.
fn subtract_ranges(range: (u64, u64), existing: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let (mut cur, end) = range;
    if cur >= end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let start_idx = existing.partition_point(|&(_, e)| e <= cur);
    for &(es, ee) in &existing[start_idx..] {
        if es >= end {
            break;
        }
        if es > cur {
            out.push((cur, es));
        }
        cur = cur.max(ee);
        if cur >= end {
            break;
        }
    }
    if cur < end {
        out.push((cur, end));
    }
    out
}

/// Scan `[start, end)` of `file` and return maximal non-zero byte spans `[s, e)`,
/// splitting two non-zero bytes into separate runs whenever at least `min_zero_gap`
/// consecutive zero bytes lie between them (leading and trailing zeros are always omitted).
fn find_nonzero_runs(
    file: &File,
    start: u64,
    end: u64,
    min_zero_gap: u64,
) -> io::Result<Vec<(u64, u64)>> {
    if start >= end {
        return Ok(Vec::new());
    }
    const SCAN_BUF_LEN: usize = 64 * 1024;
    let mut buf = vec![0u8; SCAN_BUF_LEN.min((end - start) as usize)];
    let mut runs = Vec::new();
    let mut run_start: Option<u64> = None;
    let mut last_nonzero_end: u64 = 0;
    let mut pos = start;

    while pos < end {
        let to_read = (end - pos).min(buf.len() as u64) as usize;
        file.read_exact_at(&mut buf[..to_read], pos)?;
        for (idx, &byte) in buf[..to_read].iter().enumerate() {
            let abs = pos + idx as u64;
            if byte != 0 {
                match run_start {
                    None => {
                        run_start = Some(abs);
                    }
                    Some(s) if abs - last_nonzero_end >= min_zero_gap => {
                        runs.push((s, last_nonzero_end));
                        run_start = Some(abs);
                    }
                    Some(_) => {}
                }
                last_nonzero_end = abs + 1;
            }
        }
        pos += to_read as u64;
    }

    if let Some(s) = run_start {
        runs.push((s, last_nonzero_end));
    }
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_deadline_heap_returns_due_in_order_and_skips_stale_entries() {
        let dir = tempfile::TempDir::new().unwrap();
        let local_cache = LocalCache::open(dir.path(), 1_000).unwrap();
        let table = StagingTable::new();

        let install = |inode: InodeId, deadline: Option<i64>| {
            let mut stage =
                StagedFile::create(&local_cache, inode, 0, Vec::new(), None, 1_000).unwrap();
            stage.seal_after_ns = deadline;
            table.slot(inode).lock().set_stage(stage);
        };

        // Live deadlines: inode 2=100, 3=200, 7=220, 6=250, 1=300.
        install(InodeId(2), Some(100));
        install(InodeId(3), Some(200));
        install(InodeId(7), Some(220));
        install(InodeId(6), Some(250));
        install(InodeId(1), Some(300));
        // Stale entries: inode 4 superseded 150 -> 500; inode 5 stage removed (120).
        install(InodeId(4), Some(150));
        table.slot(InodeId(4)).lock().set_seal_after_ns(Some(500));
        install(InodeId(5), Some(120));
        table.slot(InodeId(5)).lock().take_stage();

        assert_eq!(table.next_seal_deadline_ns(), Some(100));
        assert_eq!(table.pop_due_seal_inodes(100), vec![InodeId(2)]);
        assert!(
            table.pop_due_seal_inodes(180).is_empty(),
            "superseded/removed deadline entries must be skipped"
        );
        assert_eq!(
            table.pop_due_seal_inodes(260),
            vec![InodeId(3), InodeId(7), InodeId(6)]
        );
        assert_eq!(table.pop_due_seal_inodes(300), vec![InodeId(1)]);
        assert_eq!(table.pop_due_seal_inodes(500), vec![InodeId(4)]);
        assert!(table.pop_due_seal_inodes(i64::MAX).is_empty());
        assert_eq!(table.next_seal_deadline_ns(), None);

        // Repeated deadline churn for one inode keeps exactly one active entry (O(active)).
        install(InodeId(99), None);
        for step in 1..=1_000i64 {
            assert!(
                table
                    .slot(InodeId(99))
                    .lock()
                    .set_seal_after_ns(Some(step * 10))
            );
        }
        {
            let state = table.deadline_heap.state.lock();
            assert_eq!(state.entries.len(), 1);
            assert_eq!(state.deadlines.len(), 1);
            assert_eq!(state.entries.first().copied(), Some((10_000, InodeId(99))));
        }
        assert_eq!(table.pop_due_seal_inodes(10_000), vec![InodeId(99)]);
        assert_eq!(table.deadline_heap.state.lock().entries.len(), 0);
    }

    #[test]
    fn inline_pending_seqlock_updates_in_place_and_bumps_clear_epoch_on_take() {
        let table = StagingTable::new();
        let inode = InodeId(7);
        let slot = table.slot(inode);
        let epoch_before = table.stage_clear_epoch();

        {
            let mut guard = slot.lock();
            guard.set_inline_pending(PendingInline {
                data: vec![1, 2, 3],
                mtime_ns: 10,
                ctime_ns: 20,
            });
        }
        assert_eq!(table.staged_attr_overlay(inode), Some((3, 10, 20)));
        assert_eq!(table.stage_clear_epoch(), epoch_before);

        // In-place mutation keeps the overlay continuously `Some` and does not bump clear epoch.
        {
            let mut guard = slot.lock();
            let pending = guard.inline_pending_mut().unwrap();
            pending.data.extend_from_slice(&[4, 5]);
            pending.mtime_ns = 30;
            pending.ctime_ns = 40;
            guard.sync_overlay();
        }
        assert_eq!(table.staged_attr_overlay(inode), Some((5, 30, 40)));
        assert_eq!(table.stage_clear_epoch(), epoch_before);

        // Clearing pending bumps `stage_clear_epoch` (Release) before clearing the overlay.
        let taken = slot.lock().take_inline_pending().expect("pending taken");
        assert_eq!(taken.data, vec![1, 2, 3, 4, 5]);
        assert_eq!(table.staged_attr_overlay(inode), None);
        assert_eq!(table.stage_clear_epoch(), epoch_before + 1);
    }

    #[test]
    fn dirty_range_insert_clip_and_uncovered_match_reference_oracle() {
        const DOMAIN: usize = 4096;
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut dirty_total: u64 = 0;
        let mut oracle = vec![false; DOMAIN];

        let check_invariants = |ranges: &[(u64, u64)], dirty_total: u64, oracle: &[bool]| {
            for pair in ranges.windows(2) {
                assert!(
                    pair[0].0 < pair[0].1 && pair[1].0 < pair[1].1,
                    "empty/inverted range in {ranges:?}"
                );
                assert!(
                    pair[0].1 < pair[1].0,
                    "unsorted or uncoalesced ranges in {ranges:?}"
                );
            }
            if let Some(&(s, e)) = ranges.first() {
                assert!(s < e);
            }
            let sum: u64 = ranges.iter().map(|&(s, e)| e - s).sum();
            let oracle_count = oracle.iter().filter(|&&b| b).count() as u64;
            assert_eq!(dirty_total, sum, "incremental total != range sum");
            assert_eq!(dirty_total, oracle_count, "incremental total != oracle");
            for (idx, &is_dirty) in oracle.iter().enumerate() {
                let pos = idx as u64;
                let in_ranges = ranges.iter().any(|&(s, e)| s <= pos && pos < e);
                assert_eq!(in_ranges, is_dirty, "mismatch at byte {pos}");
            }
        };

        let apply_insert = |ranges: &mut Vec<(u64, u64)>,
                            dirty_total: &mut u64,
                            oracle: &mut [bool],
                            start: u64,
                            end: u64| {
            let predicted = uncovered_dirty_bytes(ranges, start, end);
            let added = insert_dirty_range(ranges, start, end);
            assert_eq!(predicted, added, "uncovered_dirty_bytes != insert delta");
            *dirty_total += added;
            let mut oracle_added = 0u64;
            for b in &mut oracle[start as usize..end as usize] {
                if !*b {
                    *b = true;
                    oracle_added += 1;
                }
            }
            assert_eq!(added, oracle_added, "insert delta != oracle delta");
            check_invariants(ranges, *dirty_total, oracle);
        };

        let apply_clip = |ranges: &mut Vec<(u64, u64)>,
                          dirty_total: &mut u64,
                          oracle: &mut [bool],
                          max_len: u64| {
            let removed = clip_dirty_ranges(ranges, max_len);
            *dirty_total -= removed;
            let mut oracle_removed = 0u64;
            for b in &mut oracle[max_len as usize..] {
                if *b {
                    *b = false;
                    oracle_removed += 1;
                }
            }
            assert_eq!(removed, oracle_removed, "clip delta != oracle delta");
            check_invariants(ranges, *dirty_total, oracle);
        };

        assert_eq!(uncovered_dirty_bytes(&ranges, 10, 10), 0);
        assert_eq!(insert_dirty_range(&mut ranges, 10, 10), 0);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 100, 200);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 200, 250);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 220, 300);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 150, 280);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 400, 500);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 10, 50);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 50, 100);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 350, 380);
        apply_insert(&mut ranges, &mut dirty_total, &mut oracle, 290, 410);
        apply_clip(&mut ranges, &mut dirty_total, &mut oracle, 450);
        apply_clip(&mut ranges, &mut dirty_total, &mut oracle, 450);
        apply_clip(&mut ranges, &mut dirty_total, &mut oracle, 0);

        let mut state: u64 = 0x5eed_cafe_1234_5678;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for step in 0..400 {
            if step % 37 == 36 {
                let cut = next_u64() % (DOMAIN as u64 + 1);
                apply_clip(&mut ranges, &mut dirty_total, &mut oracle, cut);
            } else {
                let a = next_u64() % DOMAIN as u64;
                let len = (next_u64() % 256) + 1;
                let b = (a + len).min(DOMAIN as u64);
                apply_insert(&mut ranges, &mut dirty_total, &mut oracle, a, b);
            }
        }
    }
}

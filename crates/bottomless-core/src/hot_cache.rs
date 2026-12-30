//! 64-way sharded hot in-memory metadata cache with 64 per-shard seqlock epochs (DESIGN.md §3.3).

use std::borrow::Borrow;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lru::LruCache;
use parking_lot::RwLock;
use smallvec::SmallVec;

use crate::db::{STORAGE_KIND_CHUNKS, STORAGE_KIND_INLINE};
use crate::metrics::VolumeMetrics;
use crate::vfs::{DirEntry, FileAttr, FileExtent, InodeId, NodeKind};

/// Number of cache shards and matching per-shard seqlock epochs.
pub const CACHE_SHARDS: usize = 64;

/// Per-shard capacity for `inode_cache` (`64 * 4,096 = 262,144` entries).
pub const INODE_CACHE_PER_SHARD: usize = 4096;

/// Per-shard capacity for `dentry_cache` (`64 * 8,192 = 524,288` entries).
pub const DENTRY_CACHE_PER_SHARD: usize = 8192;

/// Per-shard capacity for multi-chunk `extent_cache` (`64 * 128 = 8,192` files).
pub const EXTENT_CACHE_PER_SHARD: usize = 128;

/// Per-shard capacity for `inline_payload_cache` (`64 * 256 = 16,384` small files, bounded `<= 64 MiB`).
pub const INLINE_PAYLOAD_CACHE_PER_SHARD: usize = 256;

/// Per-shard capacity for `symlink_cache` (`64 * 128 = 8,192` symlinks).
pub const SYMLINK_CACHE_PER_SHARD: usize = 128;

/// Per-shard capacity for `readdir_cache` (`64 * 64 = 4,096` directories).
pub const DIR_CACHE_PER_SHARD: usize = 64;

/// Maximum number of extents cached in `extent_cache` for a single file.
pub const MAX_CACHED_EXTENTS_PER_FILE: usize = 65_536;

/// Maximum number of entries cached in `readdir_cache` for a single directory.
pub const MAX_CACHED_DIR_ENTRIES: usize = 16_384;

/// Cached inode metadata held in `inode_cache`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedInode {
    pub attr: FileAttr,
    pub write_generation: u64,
    pub has_pending: bool,
    pub committed_storage_kind: i64,
    /// Inline cached extents for 1–2 `Chunk` files (DESIGN.md §3.3) so 1–2 Chunk reads
    /// skip SQLite extent queries. `None` when the file has `> 2` extents.
    pub inline_extents: Option<SmallVec<[FileExtent; 2]>>,
    /// Whether this inode has any rows in `xattrs`; `false` lets `getxattr`/`listxattr`
    /// short-circuit in memory without touching SQLite.
    pub has_xattrs: bool,
}

impl CachedInode {
    /// Construct a `CachedInode` for an inline/non-chunked inode with no xattrs.
    pub fn inline(attr: FileAttr, write_generation: u64) -> Self {
        Self {
            attr,
            write_generation,
            has_pending: false,
            committed_storage_kind: STORAGE_KIND_INLINE,
            inline_extents: Some(SmallVec::new()),
            has_xattrs: false,
        }
    }

    /// Returns `true` if this inode's data is stored as `Chunks` (either pending or committed).
    #[inline]
    pub const fn is_chunked(&self) -> bool {
        self.has_pending || self.committed_storage_kind == STORAGE_KIND_CHUNKS
    }
}

/// Compact owned dentry key `[parent_inode_le (8B) || name_folded_bytes]` implementing
/// `Borrow<[u8]>` so `HotCache::get_dentry` performs zero heap allocations on lookups.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DentryKey(Box<[u8]>);

impl DentryKey {
    #[inline]
    fn from_parts(parent: InodeId, name_folded: &str) -> Self {
        let name_bytes = name_folded.as_bytes();
        let mut buf = Vec::with_capacity(8 + name_bytes.len());
        buf.extend_from_slice(&parent.0.to_le_bytes());
        buf.extend_from_slice(name_bytes);
        Self(buf.into_boxed_slice())
    }
}

impl Borrow<[u8]> for DentryKey {
    #[inline]
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

/// Encode `(parent, name_folded)` onto a stack buffer for zero-allocation `dentry_cache` lookup.
/// Falls back to a heap `Vec` only if `name_folded.len() > 256` (above POSIX `NAME_MAX`).
#[inline]
fn with_dentry_key_slice<R>(parent: InodeId, name_folded: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    let name_bytes = name_folded.as_bytes();
    let total = 8 + name_bytes.len();
    if total <= 264 {
        let mut stack = [0u8; 264];
        stack[..8].copy_from_slice(&parent.0.to_le_bytes());
        stack[8..total].copy_from_slice(name_bytes);
        f(&stack[..total])
    } else {
        let mut heap = Vec::with_capacity(total);
        heap.extend_from_slice(&parent.0.to_le_bytes());
        heap.extend_from_slice(name_bytes);
        f(&heap)
    }
}

/// Positive cached directory entry storing child identity and an optional canonical name
/// (`None` when the stored `dentries.name` is byte-identical to `dentries.name_folded`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedDentryEntry {
    pub inode: InodeId,
    pub kind: NodeKind,
    /// Stored canonical `dentries.name`, or `None` when byte-identical to `name_folded`.
    pub canonical_name: Option<Arc<str>>,
}

impl CachedDentryEntry {
    /// Construct a positive cached dentry, storing `canonical_name` as `None` whenever
    /// `name == name_folded` to avoid extra allocations on the common case.
    #[inline]
    pub fn new(inode: InodeId, kind: NodeKind, name: &str, name_folded: &str) -> Self {
        let canonical_name = if name == name_folded {
            None
        } else {
            Some(Arc::from(name))
        };
        Self {
            inode,
            kind,
            canonical_name,
        }
    }

    /// Resolve the canonical stored name, falling back to `name_folded` when identical.
    #[inline]
    pub fn canonical_name_or<'a>(&'a self, name_folded: &'a str) -> &'a str {
        self.canonical_name.as_deref().unwrap_or(name_folded)
    }
}

/// Dentry cache value: `Some(entry)` for positive hits,
/// `None` for negative (`ENOENT`) hits.
pub type CachedDentry = Option<CachedDentryEntry>;

/// Deterministic shard index `[0..64)` for an inode.
#[inline]
pub fn inode_shard(inode: InodeId) -> usize {
    // Fibonacci hashing avoids stride-64 alignment clustering.
    ((inode.0.wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 58) as usize
}

/// Deterministic shard index `[0..64)` for a `(parent, name_folded)` dentry.
#[inline]
pub fn dentry_shard(parent: InodeId, name_folded: &str) -> usize {
    let mut hasher = Fnv1aHasher::new();
    parent.0.hash(&mut hasher);
    name_folded.hash(&mut hasher);
    (hasher.finish() as usize) & (CACHE_SHARDS - 1)
}

struct Fnv1aHasher(u64);

impl Fnv1aHasher {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for Fnv1aHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }
}

type ExtentShard = RwLock<LruCache<InodeId, Arc<[FileExtent]>>>;
type BytesShard = RwLock<LruCache<InodeId, Arc<[u8]>>>;
type DirShard = RwLock<LruCache<InodeId, Arc<[DirEntry]>>>;

/// One LRU shard plus its per-shard sampled-promotion counter so concurrent readers on
/// different shards never bounce a single global atomic cache line.
#[repr(align(64))]
struct CacheShard<K, V> {
    entries: RwLock<LruCache<K, V>>,
    promote_tick: AtomicU64,
}

impl<K: Eq + Hash, V> CacheShard<K, V> {
    fn new(capacity: NonZeroUsize) -> Self {
        Self {
            entries: RwLock::new(LruCache::new(capacity)),
            promote_tick: AtomicU64::new(0),
        }
    }
}

/// Sampled LRU promotion: only every 16th lookup per shard takes `try_write()` to promote.
#[inline]
fn should_promote(tick: &AtomicU64) -> bool {
    (tick.fetch_add(1, Ordering::Relaxed) & 15) == 0
}

/// When a lightweight inode update leaves `inline_extents` unknown (`None`) but the cached
/// metadata generation matches, retain the existing cached extents instead of forcing a SQLite
/// extent re-query on the next read.
#[inline]
fn preserve_inline_extents(entry: &mut CachedInode, existing: Option<&Arc<CachedInode>>) {
    if entry.inline_extents.is_none()
        && let Some(existing) = existing
        && existing.inline_extents.is_some()
        && existing.write_generation == entry.write_generation
        && existing.has_pending == entry.has_pending
        && existing.committed_storage_kind == entry.committed_storage_kind
    {
        entry.inline_extents = existing.inline_extents.clone();
    }
}

/// 64-way sharded hot cache for inodes, dentries (including negative `ENOENT` hits),
/// multi-chunk extent lists, bounded small inline payloads, symlink targets, and directory listings.
///
/// Inode entries are shared as [`Arc<CachedInode>`] so warm lookups only bump a refcount instead
/// of cloning the inode entry. Each shard has an independent [`AtomicU64`] seqlock epoch so write
/// invalidations in one shard never abort concurrent read-miss cache fills in unrelated shards.
pub struct HotCache {
    inode_shards: Box<[CacheShard<InodeId, Arc<CachedInode>>]>,
    inode_epochs: Box<[AtomicU64]>,
    dentry_shards: Box<[CacheShard<DentryKey, CachedDentry>]>,
    dentry_epochs: Box<[AtomicU64]>,
    extent_shards: Box<[ExtentShard]>,
    inline_payload_shards: Box<[BytesShard]>,
    symlink_shards: Box<[BytesShard]>,
    dir_shards: Box<[DirShard]>,
    dir_epochs: Box<[AtomicU64]>,
    metrics: Arc<VolumeMetrics>,
}

impl std::fmt::Debug for HotCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotCache")
            .field("shards", &CACHE_SHARDS)
            .finish_non_exhaustive()
    }
}

impl Default for HotCache {
    fn default() -> Self {
        Self::new()
    }
}

impl HotCache {
    pub fn new() -> Self {
        Self::with_shard_capacities(INODE_CACHE_PER_SHARD, DENTRY_CACHE_PER_SHARD)
    }

    /// Construct a `HotCache` sharing an existing [`VolumeMetrics`] handle.
    pub fn with_metrics(metrics: Arc<VolumeMetrics>) -> Self {
        Self::with_shard_capacities_and_metrics(
            INODE_CACHE_PER_SHARD,
            DENTRY_CACHE_PER_SHARD,
            metrics,
        )
    }

    /// Construct a `HotCache` with custom per-shard LRU capacities (clamped to `>= 1`).
    pub fn with_shard_capacities(inode_per_shard: usize, dentry_per_shard: usize) -> Self {
        Self::with_shard_capacities_and_metrics(
            inode_per_shard,
            dentry_per_shard,
            Arc::new(VolumeMetrics::new()),
        )
    }

    /// Construct a `HotCache` with custom per-shard LRU capacities and a shared [`VolumeMetrics`].
    pub fn with_shard_capacities_and_metrics(
        inode_per_shard: usize,
        dentry_per_shard: usize,
        metrics: Arc<VolumeMetrics>,
    ) -> Self {
        let inode_cap = NonZeroUsize::new(inode_per_shard.max(1)).expect("clamped >= 1");
        let dentry_cap = NonZeroUsize::new(dentry_per_shard.max(1)).expect("clamped >= 1");
        let extent_cap = NonZeroUsize::new(EXTENT_CACHE_PER_SHARD).expect("non-zero");
        let inline_cap = NonZeroUsize::new(INLINE_PAYLOAD_CACHE_PER_SHARD).expect("non-zero");
        let symlink_cap = NonZeroUsize::new(SYMLINK_CACHE_PER_SHARD).expect("non-zero");
        let dir_cap = NonZeroUsize::new(DIR_CACHE_PER_SHARD).expect("non-zero");

        let inode_shards = (0..CACHE_SHARDS)
            .map(|_| CacheShard::new(inode_cap))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let inode_epochs = (0..CACHE_SHARDS)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dentry_shards = (0..CACHE_SHARDS)
            .map(|_| CacheShard::new(dentry_cap))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dentry_epochs = (0..CACHE_SHARDS)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let extent_shards = (0..CACHE_SHARDS)
            .map(|_| RwLock::new(LruCache::new(extent_cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let inline_payload_shards = (0..CACHE_SHARDS)
            .map(|_| RwLock::new(LruCache::new(inline_cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let symlink_shards = (0..CACHE_SHARDS)
            .map(|_| RwLock::new(LruCache::new(symlink_cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dir_shards = (0..CACHE_SHARDS)
            .map(|_| RwLock::new(LruCache::new(dir_cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dir_epochs = (0..CACHE_SHARDS)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self {
            inode_shards,
            inode_epochs,
            dentry_shards,
            dentry_epochs,
            extent_shards,
            inline_payload_shards,
            symlink_shards,
            dir_shards,
            dir_epochs,
            metrics,
        }
    }

    #[inline]
    fn record_lookup<T>(&self, hit: Option<T>) -> Option<T> {
        if hit.is_some() {
            self.metrics.record_hot_cache_hit();
        } else {
            self.metrics.record_hot_cache_miss();
        }
        hit
    }

    /// Read the current seqlock epoch for `inode`'s shard before querying SQLite.
    #[inline]
    pub fn inode_epoch(&self, inode: InodeId) -> u64 {
        self.inode_epochs[inode_shard(inode)].load(Ordering::Acquire)
    }

    /// Snapshot all 64 `inode_epochs` with `Acquire` ordering before a multi-inode SQLite scan.
    #[inline]
    pub fn snapshot_inode_epochs(&self) -> [u64; CACHE_SHARDS] {
        let mut epochs = [0u64; CACHE_SHARDS];
        for (dst, src) in epochs.iter_mut().zip(self.inode_epochs.iter()) {
            *dst = src.load(Ordering::Acquire);
        }
        epochs
    }

    /// Look up `inode` in `inode_cache`, returning a shared [`Arc<CachedInode>`] so warm lookups
    /// avoid cloning the inode entry. Uses shared `read()` locks on the fast path and sampled
    /// per-shard `try_write()` LRU promotion to avoid write-lock bouncing across FUSE threads.
    #[inline]
    pub fn get_inode(&self, inode: InodeId) -> Option<Arc<CachedInode>> {
        let shard = &self.inode_shards[inode_shard(inode)];
        let res = if should_promote(&shard.promote_tick)
            && let Some(mut guard) = shard.entries.try_write()
        {
            guard.get(&inode).cloned()
        } else {
            shard.entries.read().peek(&inode).cloned()
        };
        self.record_lookup(res)
    }

    /// Non-metric read-lock peek of `has_xattrs` for `inode` if currently resident in
    /// `inode_cache`. Used by the FSKit FFI bridge to populate `HAS_XATTRS` without bumping
    /// cache hit/miss counters.
    #[inline]
    pub fn peek_has_xattrs(&self, inode: InodeId) -> Option<bool> {
        self.inode_shards[inode_shard(inode)]
            .entries
            .read()
            .peek(&inode)
            .map(|e| e.has_xattrs)
    }

    /// Insert `entry` (shared as an [`Arc`]) into `inode_cache` only if `inode`'s shard epoch
    /// still equals `expected_epoch`. Returns the stored entry when inserted, or `None` if
    /// aborted due to a concurrent write in that shard.
    ///
    /// When `entry.inline_extents` is `None` (e.g., populated from a `readdirplus` scan that did
    /// not query per-file extent rows), preserves an already-cached `inline_extents` if the
    /// existing entry has matching `write_generation`, `has_pending`, and `committed_storage_kind`.
    pub fn insert_inode_arc_if_epoch_matches(
        &self,
        inode: InodeId,
        entry: Arc<CachedInode>,
        expected_epoch: u64,
    ) -> Option<Arc<CachedInode>> {
        let shard = inode_shard(inode);
        if self.inode_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return None;
        }
        let mut guard = self.inode_shards[shard].entries.write();
        if self.inode_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return None;
        }
        let final_entry = if entry.inline_extents.is_none()
            && let Some(existing) = guard.peek(&inode)
            && existing.inline_extents.is_some()
            && existing.write_generation == entry.write_generation
            && existing.has_pending == entry.has_pending
            && existing.committed_storage_kind == entry.committed_storage_kind
        {
            let mut adjusted = (*entry).clone();
            adjusted.inline_extents = existing.inline_extents.clone();
            Arc::new(adjusted)
        } else {
            entry
        };
        guard.put(inode, Arc::clone(&final_entry));
        Some(final_entry)
    }

    /// Insert `entry` into `inode_cache` only if `inode`'s shard epoch still equals `expected_epoch`.
    /// Returns `true` if inserted, `false` if aborted due to a concurrent write in that shard.
    pub fn insert_inode_if_epoch_matches(
        &self,
        inode: InodeId,
        entry: CachedInode,
        expected_epoch: u64,
    ) -> bool {
        self.insert_inode_arc_if_epoch_matches(inode, Arc::new(entry), expected_epoch)
            .is_some()
    }

    /// Writer-side post-commit update: bumps `inode`'s shard epoch, writes the fresh entry,
    /// and invalidates any cached multi-chunk extents / inline payload / symlink for `inode`.
    pub fn update_inode(&self, mut entry: CachedInode) {
        let inode = entry.attr.inode;
        let shard = inode_shard(inode);
        let mut guard = self.inode_shards[shard].entries.write();
        self.inode_epochs[shard].fetch_add(1, Ordering::Release);
        preserve_inline_extents(&mut entry, guard.peek(&inode));
        guard.put(inode, Arc::new(entry));
        drop(guard);
        self.extent_shards[shard].write().pop(&inode);
        self.inline_payload_shards[shard].write().pop(&inode);
    }

    /// Writer-side post-commit update for an inode whose contents did not change (metadata-only).
    pub fn update_inode_attr_only(&self, mut entry: CachedInode) {
        let inode = entry.attr.inode;
        let shard = inode_shard(inode);
        let mut guard = self.inode_shards[shard].entries.write();
        self.inode_epochs[shard].fetch_add(1, Ordering::Release);
        preserve_inline_extents(&mut entry, guard.peek(&inode));
        guard.put(inode, Arc::new(entry));
    }

    /// Writer-side post-commit invalidation: bumps `inode`'s shard epoch and removes all cached state.
    pub fn invalidate_inode(&self, inode: InodeId) {
        let shard = inode_shard(inode);
        let mut guard = self.inode_shards[shard].entries.write();
        self.inode_epochs[shard].fetch_add(1, Ordering::Release);
        guard.pop(&inode);
        drop(guard);
        self.extent_shards[shard].write().pop(&inode);
        self.inline_payload_shards[shard].write().pop(&inode);
        self.symlink_shards[shard].write().pop(&inode);
        self.invalidate_dir_listing(inode);
    }

    /// Look up cached multi-chunk extents for `inode`.
    #[inline]
    pub fn get_extents(&self, inode: InodeId) -> Option<Arc<[FileExtent]>> {
        let shard = &self.extent_shards[inode_shard(inode)];
        self.record_lookup(shard.read().peek(&inode).cloned())
    }

    /// Insert multi-chunk extents into `extent_cache` if `inode`'s shard epoch still matches.
    pub fn insert_extents_if_epoch_matches(
        &self,
        inode: InodeId,
        extents: Arc<[FileExtent]>,
        expected_epoch: u64,
    ) -> bool {
        if extents.len() > MAX_CACHED_EXTENTS_PER_FILE {
            return false;
        }
        let shard = inode_shard(inode);
        let mut guard = self.extent_shards[shard].write();
        if self.inode_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        guard.put(inode, extents);
        true
    }

    /// Look up cached inline payload bytes (`<= 4 KiB`) for `inode`.
    #[inline]
    pub fn get_inline_payload(&self, inode: InodeId) -> Option<Arc<[u8]>> {
        let shard = &self.inline_payload_shards[inode_shard(inode)];
        self.record_lookup(shard.read().peek(&inode).cloned())
    }

    /// Insert inline payload bytes if `inode`'s shard epoch matches.
    pub fn insert_inline_payload_if_epoch_matches(
        &self,
        inode: InodeId,
        data: Arc<[u8]>,
        expected_epoch: u64,
    ) -> bool {
        let shard = inode_shard(inode);
        let mut guard = self.inline_payload_shards[shard].write();
        if self.inode_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        guard.put(inode, data);
        true
    }

    /// Writer-side post-commit update for an inline payload.
    pub fn update_inline_payload(&self, inode: InodeId, data: Arc<[u8]>) {
        let shard = inode_shard(inode);
        self.inline_payload_shards[shard].write().put(inode, data);
    }

    /// Look up cached symlink target bytes for `inode`.
    #[inline]
    pub fn get_symlink(&self, inode: InodeId) -> Option<Arc<[u8]>> {
        let shard = &self.symlink_shards[inode_shard(inode)];
        self.record_lookup(shard.read().peek(&inode).cloned())
    }

    /// Insert symlink target bytes if `inode`'s shard epoch matches.
    pub fn insert_symlink_if_epoch_matches(
        &self,
        inode: InodeId,
        target: Arc<[u8]>,
        expected_epoch: u64,
    ) -> bool {
        let shard = inode_shard(inode);
        let mut guard = self.symlink_shards[shard].write();
        if self.inode_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        guard.put(inode, target);
        true
    }

    /// Read the current seqlock epoch for `dir`'s directory-listing shard.
    #[inline]
    pub fn dir_epoch(&self, dir: InodeId) -> u64 {
        self.dir_epochs[inode_shard(dir)].load(Ordering::Acquire)
    }

    /// Look up cached full sorted `DirEntry` list for `dir`.
    #[inline]
    pub fn get_dir_listing(&self, dir: InodeId) -> Option<Arc<[DirEntry]>> {
        let shard = &self.dir_shards[inode_shard(dir)];
        self.record_lookup(shard.read().peek(&dir).cloned())
    }

    /// Insert a full directory listing into `dir_cache` if `dir`'s shard epoch still matches.
    pub fn insert_dir_listing_if_epoch_matches(
        &self,
        dir: InodeId,
        entries: Arc<[DirEntry]>,
        expected_epoch: u64,
    ) -> bool {
        if entries.len() > MAX_CACHED_DIR_ENTRIES {
            return false;
        }
        let shard = inode_shard(dir);
        let mut guard = self.dir_shards[shard].write();
        if self.dir_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        guard.put(dir, entries);
        true
    }

    /// Invalidate cached directory listing for `dir` and bump its shard epoch.
    pub fn invalidate_dir_listing(&self, dir: InodeId) {
        let shard = inode_shard(dir);
        let mut guard = self.dir_shards[shard].write();
        self.dir_epochs[shard].fetch_add(1, Ordering::Release);
        guard.pop(&dir);
    }

    /// Read the current seqlock epoch for `(parent, name_folded)`'s shard before querying SQLite.
    #[inline]
    pub fn dentry_epoch(&self, parent: InodeId, name_folded: &str) -> u64 {
        self.dentry_epochs[dentry_shard(parent, name_folded)].load(Ordering::Acquire)
    }

    /// Snapshot all 64 `dentry_epochs` with `Acquire` ordering before a multi-dentry SQLite scan.
    #[inline]
    pub fn snapshot_dentry_epochs(&self) -> [u64; CACHE_SHARDS] {
        let mut epochs = [0u64; CACHE_SHARDS];
        for (dst, src) in epochs.iter_mut().zip(self.dentry_epochs.iter()) {
            *dst = src.load(Ordering::Acquire);
        }
        epochs
    }

    #[inline]
    fn with_dentry_ref<R>(
        &self,
        parent: InodeId,
        name_folded: &str,
        f: impl FnOnce(&CachedDentry) -> R,
    ) -> Option<R> {
        let shard = &self.dentry_shards[dentry_shard(parent, name_folded)];
        let res = with_dentry_key_slice(parent, name_folded, |key| {
            if should_promote(&shard.promote_tick)
                && let Some(mut guard) = shard.entries.try_write()
            {
                return guard.get(key).map(f);
            }
            shard.entries.read().peek(key).map(f)
        });
        self.record_lookup(res)
    }

    /// Look up `(parent, name_folded)` in `dentry_cache` with zero heap allocation on the hot path.
    ///
    /// Returns:
    /// - `None`: cache miss
    /// - `Some(None)`: cached negative (`ENOENT`) hit
    /// - `Some(Some(entry))`: cached positive hit including optional canonical name
    #[inline]
    pub fn get_dentry(&self, parent: InodeId, name_folded: &str) -> Option<CachedDentry> {
        self.with_dentry_ref(parent, name_folded, Clone::clone)
    }

    /// Fast-path dentry lookup returning only `(InodeId, NodeKind)` without cloning `Arc<str>`.
    ///
    /// Returns:
    /// - `None`: cache miss
    /// - `Some(None)`: cached negative (`ENOENT`) hit
    /// - `Some(Some((child_inode, child_kind)))`: cached positive hit
    #[inline]
    pub fn get_dentry_id(
        &self,
        parent: InodeId,
        name_folded: &str,
    ) -> Option<Option<(InodeId, NodeKind)>> {
        self.with_dentry_ref(parent, name_folded, |val| {
            val.as_ref().map(|e| (e.inode, e.kind))
        })
    }

    /// Insert a positive or negative dentry into `dentry_cache` only if its shard epoch matches.
    pub fn insert_dentry_if_epoch_matches(
        &self,
        parent: InodeId,
        name_folded: &str,
        value: CachedDentry,
        expected_epoch: u64,
    ) -> bool {
        let shard = dentry_shard(parent, name_folded);
        if self.dentry_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        let key = DentryKey::from_parts(parent, name_folded);
        let mut guard = self.dentry_shards[shard].entries.write();
        if self.dentry_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        guard.put(key, value);
        true
    }

    /// Writer-side post-commit dentry update: bumps shard epoch, stores the new mapping,
    /// and invalidates `parent`'s cached directory listing.
    pub fn update_dentry(&self, parent: InodeId, name_folded: &str, value: CachedDentry) {
        let shard = dentry_shard(parent, name_folded);
        let key = DentryKey::from_parts(parent, name_folded);
        let mut guard = self.dentry_shards[shard].entries.write();
        self.dentry_epochs[shard].fetch_add(1, Ordering::Release);
        guard.put(key, value);
        drop(guard);
        self.invalidate_dir_listing(parent);
    }

    /// Trim rebuildable in-memory metadata caches in response to host memory pressure.
    ///
    /// When `aggressive` is `false`, evicts the older half of each shard's LRU entries;
    /// when `aggressive` is `true`, clears all shards completely.
    pub fn trim(&self, aggressive: bool) {
        fn trim_lru_shards<K: Eq + Hash, V>(shards: &[RwLock<LruCache<K, V>>], aggressive: bool) {
            for shard in shards {
                let mut guard = shard.write();
                if aggressive {
                    guard.clear();
                } else {
                    let to_evict = guard.len() / 2;
                    for _ in 0..to_evict {
                        if guard.pop_lru().is_none() {
                            break;
                        }
                    }
                }
            }
        }
        fn trim_cache_shards<K: Eq + Hash, V>(shards: &[CacheShard<K, V>], aggressive: bool) {
            for shard in shards {
                let mut guard = shard.entries.write();
                if aggressive {
                    guard.clear();
                } else {
                    let to_evict = guard.len() / 2;
                    for _ in 0..to_evict {
                        if guard.pop_lru().is_none() {
                            break;
                        }
                    }
                }
            }
        }

        trim_cache_shards(&self.inode_shards, aggressive);
        trim_cache_shards(&self.dentry_shards, aggressive);
        trim_lru_shards(&self.extent_shards, aggressive);
        trim_lru_shards(&self.inline_payload_shards, aggressive);
        trim_lru_shards(&self.symlink_shards, aggressive);
        trim_lru_shards(&self.dir_shards, aggressive);
    }
}

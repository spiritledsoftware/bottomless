//! 64-way sharded hot in-memory metadata cache with 64 per-shard seqlock epochs (DESIGN.md §3.3).

use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};

use lru::LruCache;
use parking_lot::RwLock;
use smallvec::SmallVec;

use crate::db::{STORAGE_KIND_CHUNKS, STORAGE_KIND_INLINE};
use crate::vfs::{FileAttr, FileExtent, InodeId, NodeKind};

/// Number of cache shards and matching per-shard seqlock epochs.
pub const CACHE_SHARDS: usize = 64;

/// Per-shard capacity for `inode_cache` (`64 * 4,096 = 262,144` entries).
pub const INODE_CACHE_PER_SHARD: usize = 4096;

/// Per-shard capacity for `dentry_cache` (`64 * 8,192 = 524,288` entries).
pub const DENTRY_CACHE_PER_SHARD: usize = 8192;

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
}

impl CachedInode {
    /// Construct a `CachedInode` for an inline/non-chunked inode.
    pub fn inline(attr: FileAttr, write_generation: u64) -> Self {
        Self {
            attr,
            write_generation,
            has_pending: false,
            committed_storage_kind: STORAGE_KIND_INLINE,
            inline_extents: Some(SmallVec::new()),
        }
    }

    /// Returns `true` if this inode's data is stored as `Chunks` (either pending or committed).
    #[inline]
    pub const fn is_chunked(&self) -> bool {
        self.has_pending || self.committed_storage_kind == STORAGE_KIND_CHUNKS
    }
}

/// Dentry lookup key `(parent_inode, name_folded)`.
pub type DentryKey = (InodeId, String);

/// Dentry cache value: `Some((child_inode, child_kind))` for positive hits,
/// `None` for negative (`ENOENT`) hits.
pub type CachedDentry = Option<(InodeId, NodeKind)>;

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

/// 64-way sharded hot cache for inodes and dentries (including negative `ENOENT` hits).
///
/// Each shard has an independent [`AtomicU64`] seqlock epoch so write invalidations in
/// one shard never abort concurrent read-miss cache fills in unrelated shards.
///
/// Per DESIGN.md §3.3, there is intentionally no separate `inline_cache`: `inline_payloads`
/// rely on SQLite's `mmap_size` and the OS page cache.
pub struct HotCache {
    inode_shards: Box<[RwLock<LruCache<InodeId, CachedInode>>]>,
    inode_epochs: Box<[AtomicU64]>,
    dentry_shards: Box<[RwLock<LruCache<DentryKey, CachedDentry>>]>,
    dentry_epochs: Box<[AtomicU64]>,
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

    /// Construct a `HotCache` with custom per-shard LRU capacities (clamped to `>= 1`).
    pub fn with_shard_capacities(inode_per_shard: usize, dentry_per_shard: usize) -> Self {
        let inode_cap = NonZeroUsize::new(inode_per_shard.max(1)).expect("clamped >= 1");
        let dentry_cap = NonZeroUsize::new(dentry_per_shard.max(1)).expect("clamped >= 1");

        let inode_shards = (0..CACHE_SHARDS)
            .map(|_| RwLock::new(LruCache::new(inode_cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let inode_epochs = (0..CACHE_SHARDS)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dentry_shards = (0..CACHE_SHARDS)
            .map(|_| RwLock::new(LruCache::new(dentry_cap)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dentry_epochs = (0..CACHE_SHARDS)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self {
            inode_shards,
            inode_epochs,
            dentry_shards,
            dentry_epochs,
        }
    }

    /// Read the current seqlock epoch for `inode`'s shard before querying SQLite.
    #[inline]
    pub fn inode_epoch(&self, inode: InodeId) -> u64 {
        self.inode_epochs[inode_shard(inode)].load(Ordering::Acquire)
    }

    /// Look up `inode` in `inode_cache`, promoting its LRU recency when the shard is
    /// uncontended (`try_write`) and falling back to a shared `peek` under contention.
    pub fn get_inode(&self, inode: InodeId) -> Option<CachedInode> {
        let shard = &self.inode_shards[inode_shard(inode)];
        if let Some(mut guard) = shard.try_write() {
            guard.get(&inode).cloned()
        } else {
            shard.read().peek(&inode).cloned()
        }
    }

    /// Insert `entry` into `inode_cache` only if `inode`'s shard epoch still equals `expected_epoch`.
    /// Returns `true` if inserted, `false` if aborted due to a concurrent write in that shard.
    pub fn insert_inode_if_epoch_matches(
        &self,
        inode: InodeId,
        entry: CachedInode,
        expected_epoch: u64,
    ) -> bool {
        let shard = inode_shard(inode);
        let mut guard = self.inode_shards[shard].write();
        if self.inode_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        guard.put(inode, entry);
        true
    }

    /// Writer-side post-commit update: bumps `inode`'s shard epoch and writes the fresh entry.
    pub fn update_inode(&self, entry: CachedInode) {
        let inode = entry.attr.inode;
        let shard = inode_shard(inode);
        let mut guard = self.inode_shards[shard].write();
        self.inode_epochs[shard].fetch_add(1, Ordering::Release);
        guard.put(inode, entry);
    }

    /// Writer-side post-commit invalidation: bumps `inode`'s shard epoch and evicts any stale entry.
    pub fn invalidate_inode(&self, inode: InodeId) {
        let shard = inode_shard(inode);
        let mut guard = self.inode_shards[shard].write();
        self.inode_epochs[shard].fetch_add(1, Ordering::Release);
        guard.pop(&inode);
    }

    /// Read the current seqlock epoch for `(parent, name_folded)`'s shard before querying SQLite.
    #[inline]
    pub fn dentry_epoch(&self, parent: InodeId, name_folded: &str) -> u64 {
        self.dentry_epochs[dentry_shard(parent, name_folded)].load(Ordering::Acquire)
    }

    /// Look up `(parent, name_folded)` in `dentry_cache`, promoting LRU recency when
    /// uncontended (`try_write`) and falling back to a shared `peek` under contention.
    ///
    /// Returns:
    /// - `None`: cache miss
    /// - `Some(None)`: cached negative (`ENOENT`) hit
    /// - `Some(Some((child_inode, child_kind)))`: cached positive hit
    pub fn get_dentry(&self, parent: InodeId, name_folded: &str) -> Option<CachedDentry> {
        let shard = &self.dentry_shards[dentry_shard(parent, name_folded)];
        let key = (parent, name_folded.to_owned());
        if let Some(mut guard) = shard.try_write() {
            guard.get(&key).copied()
        } else {
            shard.read().peek(&key).copied()
        }
    }

    /// Insert a positive or negative dentry into `dentry_cache` only if its shard epoch matches.
    pub fn insert_dentry_if_epoch_matches(
        &self,
        parent: InodeId,
        name_folded: String,
        value: CachedDentry,
        expected_epoch: u64,
    ) -> bool {
        let shard = dentry_shard(parent, &name_folded);
        let mut guard = self.dentry_shards[shard].write();
        if self.dentry_epochs[shard].load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        guard.put((parent, name_folded), value);
        true
    }

    /// Writer-side post-commit dentry update: bumps shard epoch and stores the new mapping.
    pub fn update_dentry(&self, parent: InodeId, name_folded: String, value: CachedDentry) {
        let shard = dentry_shard(parent, &name_folded);
        let mut guard = self.dentry_shards[shard].write();
        self.dentry_epochs[shard].fetch_add(1, Ordering::Release);
        guard.put((parent, name_folded), value);
    }
}

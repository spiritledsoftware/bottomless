//! Lock-free per-Volume counters and fixed-bucket latency histograms (`OPT-18`).
//!
//! All hot-path updates use `Ordering::Relaxed` atomics with zero lock contention so
//! instrumentation is safe to leave enabled unconditionally on FUSE, `Local Cache`,
//! `HotCache`, `Replicator`, and remote storage paths.

use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Cache-line-aligned wrapper preventing false sharing between independently updated atomics.
#[repr(align(64))]
#[derive(Debug)]
struct CachePadded<T>(T);

impl<T: Default> Default for CachePadded<T> {
    fn default() -> Self {
        Self(T::default())
    }
}

impl<T> CachePadded<T> {
    fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// Number of fixed latency buckets per [`LatencyHistogram`].
///
/// Upper bounds (milliseconds): `[1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 5_000, +Inf]`.
pub const HISTOGRAM_BUCKET_COUNT: usize = 12;

/// Inclusive upper bounds in milliseconds for the first `HISTOGRAM_BUCKET_COUNT - 1` buckets.
pub const HISTOGRAM_BUCKET_BOUNDS_MS: [u64; HISTOGRAM_BUCKET_COUNT - 1] =
    [1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 5_000];

/// Lock-free fixed-bucket millisecond latency histogram.
#[derive(Debug)]
pub struct LatencyHistogram {
    count: AtomicU64,
    sum_ms: AtomicU64,
    max_ms: AtomicU64,
    buckets: [AtomicU64; HISTOGRAM_BUCKET_COUNT],
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            sum_ms: AtomicU64::new(0),
            max_ms: AtomicU64::new(0),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Record a duration sample in milliseconds using `Ordering::Relaxed` atomics.
    #[inline]
    pub fn record_duration(&self, duration: Duration) {
        let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.record_ms(ms);
    }

    /// Record a millisecond sample using `Ordering::Relaxed` atomics.
    #[inline]
    pub fn record_ms(&self, ms: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_ms.fetch_add(ms, Ordering::Relaxed);
        self.max_ms.fetch_max(ms, Ordering::Relaxed);
        let idx = Self::bucket_index(ms);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn bucket_index(ms: u64) -> usize {
        for (idx, &bound) in HISTOGRAM_BUCKET_BOUNDS_MS.iter().enumerate() {
            if ms <= bound {
                return idx;
            }
        }
        HISTOGRAM_BUCKET_COUNT - 1
    }

    /// Capture a point-in-time snapshot of this histogram.
    pub fn snapshot(&self) -> LatencyHistogramSnapshot {
        LatencyHistogramSnapshot {
            count: self.count.load(Ordering::Relaxed),
            sum_ms: self.sum_ms.load(Ordering::Relaxed),
            max_ms: self.max_ms.load(Ordering::Relaxed),
            buckets: std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed)),
        }
    }
}

/// Serializable snapshot of a [`LatencyHistogram`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyHistogramSnapshot {
    pub count: u64,
    pub sum_ms: u64,
    pub max_ms: u64,
    pub buckets: [u64; HISTOGRAM_BUCKET_COUNT],
}

/// Shared lock-free metrics registry for a single mounted `Volume`.
///
/// Every hot counter/histogram is padded to its own 64-byte cache line so concurrent updates from
/// FUSE worker, sealer, hydrator, and replicator threads never bounce shared cache lines.
#[derive(Debug, Default)]
pub struct VolumeMetrics {
    remote_put_count: CachePadded<AtomicU64>,
    remote_get_count: CachePadded<AtomicU64>,
    remote_range_get_count: CachePadded<AtomicU64>,
    remote_list_count: CachePadded<AtomicU64>,
    remote_delete_count: CachePadded<AtomicU64>,
    drive_quota_units: CachePadded<AtomicU64>,
    rate_limit_429_count: CachePadded<AtomicU64>,
    retry_5xx_count: CachePadded<AtomicU64>,
    path_cache_hits: CachePadded<AtomicU64>,
    path_cache_misses: CachePadded<AtomicU64>,
    ram_cache_hits: CachePadded<AtomicU64>,
    ram_cache_misses: CachePadded<AtomicU64>,
    hot_cache_hits: CachePadded<AtomicU64>,
    hot_cache_misses: CachePadded<AtomicU64>,
    wal_checkpoint_pause_ms: CachePadded<LatencyHistogram>,
    remote_put_ms: CachePadded<LatencyHistogram>,
    remote_get_ms: CachePadded<LatencyHistogram>,
    remote_range_get_ms: CachePadded<LatencyHistogram>,
}

impl VolumeMetrics {
    pub fn new() -> Self {
        Self {
            remote_put_count: CachePadded::new(AtomicU64::new(0)),
            remote_get_count: CachePadded::new(AtomicU64::new(0)),
            remote_range_get_count: CachePadded::new(AtomicU64::new(0)),
            remote_list_count: CachePadded::new(AtomicU64::new(0)),
            remote_delete_count: CachePadded::new(AtomicU64::new(0)),
            drive_quota_units: CachePadded::new(AtomicU64::new(0)),
            rate_limit_429_count: CachePadded::new(AtomicU64::new(0)),
            retry_5xx_count: CachePadded::new(AtomicU64::new(0)),
            path_cache_hits: CachePadded::new(AtomicU64::new(0)),
            path_cache_misses: CachePadded::new(AtomicU64::new(0)),
            ram_cache_hits: CachePadded::new(AtomicU64::new(0)),
            ram_cache_misses: CachePadded::new(AtomicU64::new(0)),
            hot_cache_hits: CachePadded::new(AtomicU64::new(0)),
            hot_cache_misses: CachePadded::new(AtomicU64::new(0)),
            wal_checkpoint_pause_ms: CachePadded::new(LatencyHistogram::new()),
            remote_put_ms: CachePadded::new(LatencyHistogram::new()),
            remote_get_ms: CachePadded::new(LatencyHistogram::new()),
            remote_range_get_ms: CachePadded::new(LatencyHistogram::new()),
        }
    }

    #[inline]
    pub fn record_remote_put(&self, duration: Duration) {
        self.remote_put_count.fetch_add(1, Ordering::Relaxed);
        self.remote_put_ms.record_duration(duration);
    }

    #[inline]
    pub fn record_remote_get(&self, duration: Duration) {
        self.remote_get_count.fetch_add(1, Ordering::Relaxed);
        self.remote_get_ms.record_duration(duration);
    }

    #[inline]
    pub fn record_remote_range_get(&self, duration: Duration) {
        self.remote_range_get_count.fetch_add(1, Ordering::Relaxed);
        self.remote_range_get_ms.record_duration(duration);
    }

    #[inline]
    pub fn record_remote_list(&self) {
        self.remote_list_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_remote_delete(&self) {
        self.remote_delete_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_drive_quota_units(&self, units: u64) {
        if units > 0 {
            self.drive_quota_units.fetch_add(units, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_rate_limit_429(&self) {
        self.rate_limit_429_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_retry_5xx(&self) {
        self.retry_5xx_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_path_cache_hit(&self) {
        self.path_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_path_cache_miss(&self) {
        self.path_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_ram_cache_hit(&self) {
        self.ram_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_ram_cache_miss(&self) {
        self.ram_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_hot_cache_hit(&self) {
        self.hot_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_hot_cache_miss(&self) {
        self.hot_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_wal_checkpoint_pause(&self, duration: Duration) {
        self.wal_checkpoint_pause_ms.record_duration(duration);
    }

    /// Capture a point-in-time serializable snapshot of all Volume metrics.
    pub fn snapshot(&self) -> VolumeMetricsSnapshot {
        VolumeMetricsSnapshot {
            remote_put_count: self.remote_put_count.load(Ordering::Relaxed),
            remote_get_count: self.remote_get_count.load(Ordering::Relaxed),
            remote_range_get_count: self.remote_range_get_count.load(Ordering::Relaxed),
            remote_list_count: self.remote_list_count.load(Ordering::Relaxed),
            remote_delete_count: self.remote_delete_count.load(Ordering::Relaxed),
            drive_quota_units: self.drive_quota_units.load(Ordering::Relaxed),
            rate_limit_429_count: self.rate_limit_429_count.load(Ordering::Relaxed),
            retry_5xx_count: self.retry_5xx_count.load(Ordering::Relaxed),
            path_cache_hits: self.path_cache_hits.load(Ordering::Relaxed),
            path_cache_misses: self.path_cache_misses.load(Ordering::Relaxed),
            ram_cache_hits: self.ram_cache_hits.load(Ordering::Relaxed),
            ram_cache_misses: self.ram_cache_misses.load(Ordering::Relaxed),
            hot_cache_hits: self.hot_cache_hits.load(Ordering::Relaxed),
            hot_cache_misses: self.hot_cache_misses.load(Ordering::Relaxed),
            wal_checkpoint_pause_ms: self.wal_checkpoint_pause_ms.snapshot(),
            remote_put_ms: self.remote_put_ms.snapshot(),
            remote_get_ms: self.remote_get_ms.snapshot(),
            remote_range_get_ms: self.remote_range_get_ms.snapshot(),
        }
    }
}

/// Serializable snapshot of [`VolumeMetrics`] exposed on IPC `StatusReport`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMetricsSnapshot {
    pub remote_put_count: u64,
    pub remote_get_count: u64,
    pub remote_range_get_count: u64,
    pub remote_list_count: u64,
    pub remote_delete_count: u64,
    pub drive_quota_units: u64,
    pub rate_limit_429_count: u64,
    pub retry_5xx_count: u64,
    pub path_cache_hits: u64,
    pub path_cache_misses: u64,
    pub ram_cache_hits: u64,
    pub ram_cache_misses: u64,
    pub hot_cache_hits: u64,
    pub hot_cache_misses: u64,
    #[serde(default)]
    pub wal_checkpoint_pause_ms: LatencyHistogramSnapshot,
    #[serde(default)]
    pub remote_put_ms: LatencyHistogramSnapshot,
    #[serde(default)]
    pub remote_get_ms: LatencyHistogramSnapshot,
    #[serde(default)]
    pub remote_range_get_ms: LatencyHistogramSnapshot,
}

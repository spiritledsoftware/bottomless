//! Monotonic/wall clock seam for deterministic testing.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Explicit time source seam (`SystemClock` in production, `ManualClock` in tests).
pub trait Clock: Send + Sync {
    /// Current wall-clock timestamp in nanoseconds since the Unix epoch.
    fn now_ns(&self) -> i64;
}

/// Production clock backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    pub const fn new() -> Self {
        Self
    }
}

impl Clock for SystemClock {
    fn now_ns(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}

/// Deterministic clock for unit and integration tests.
#[derive(Debug)]
pub struct ManualClock {
    now_ns: AtomicI64,
}

impl ManualClock {
    pub const fn new(initial_ns: i64) -> Self {
        Self {
            now_ns: AtomicI64::new(initial_ns),
        }
    }

    pub fn set_ns(&self, timestamp_ns: i64) {
        self.now_ns.store(timestamp_ns, Ordering::SeqCst);
    }

    pub fn advance_ns(&self, delta_ns: i64) -> i64 {
        self.now_ns.fetch_add(delta_ns, Ordering::SeqCst) + delta_ns
    }
}

impl Clock for ManualClock {
    fn now_ns(&self) -> i64 {
        self.now_ns.load(Ordering::SeqCst)
    }
}

//! Monotonic/wall clock seam for deterministic testing.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

/// Explicit time source seam (`SystemClock` in production, `ManualClock` in tests).
pub trait Clock: Send + Sync {
    /// Current wall-clock timestamp in nanoseconds since the Unix epoch.
    fn now_ns(&self) -> i64;

    /// Optional notification fired whenever time is externally forced forward/backward.
    /// Only deterministic test clocks implement this so deadline-driven background loops can
    /// re-arm against simulated time jumps without polling.
    fn change_notifier(&self) -> Option<Arc<Notify>> {
        None
    }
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
    change_notify: Arc<Notify>,
}

impl ManualClock {
    pub fn new(initial_ns: i64) -> Self {
        Self {
            now_ns: AtomicI64::new(initial_ns),
            change_notify: Arc::new(Notify::new()),
        }
    }

    pub fn set_ns(&self, timestamp_ns: i64) {
        self.now_ns.store(timestamp_ns, Ordering::SeqCst);
        self.change_notify.notify_waiters();
    }

    pub fn advance_ns(&self, delta_ns: i64) -> i64 {
        let next = self.now_ns.fetch_add(delta_ns, Ordering::SeqCst) + delta_ns;
        self.change_notify.notify_waiters();
        next
    }
}

impl Clock for ManualClock {
    fn now_ns(&self) -> i64 {
        self.now_ns.load(Ordering::SeqCst)
    }

    fn change_notifier(&self) -> Option<Arc<Notify>> {
        Some(Arc::clone(&self.change_notify))
    }
}

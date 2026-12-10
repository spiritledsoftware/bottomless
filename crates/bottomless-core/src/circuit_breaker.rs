//! Transport-only offline circuit breaker for `Hydrate` fail-fast (DESIGN.md §6).
//!
//! Trips `Open` after 3 consecutive **transport/availability errors only** (DNS, timeout, TLS
//! reset, connection error, HTTP `5xx`, HTTP `429`). Never trips on `404` (`NotFound`), `403`
//! (`PermissionDenied`), `Unsupported`, or AEAD/BLAKE3/`.bpack` integrity failures.

use std::sync::Arc;

use parking_lot::Mutex;

use crate::clock::Clock;
use crate::remote::RemoteError;

/// Number of consecutive transport/availability errors required to trip `Open`.
pub const BREAKER_TRIP_THRESHOLD: u32 = 3;

/// Initial half-open probe backoff when transitioning to `Open` (`5s`).
pub const BREAKER_INITIAL_PROBE_BACKOFF_NS: i64 = 5_000_000_000;

/// Maximum half-open probe backoff (`30s`; progression `5s -> 10s -> 20s -> 30s`).
pub const BREAKER_MAX_PROBE_BACKOFF_NS: i64 = 30_000_000_000;

/// Snapshot of the [`CircuitBreaker`] state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open {
        opened_at_ns: i64,
        next_probe_at_ns: i64,
        probe_backoff_ns: i64,
    },
    HalfOpen,
}

/// Error returned when a request is rejected immediately because the circuit breaker is `Open`
/// (or a single `HalfOpen` probe is already in flight).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerOpen {
    pub next_probe_at_ns: Option<i64>,
}

#[derive(Debug)]
struct Inner {
    state: BreakerState,
    consecutive_transport_failures: u32,
    /// Backoff stored while `HalfOpen` so a failed probe doubles `5s -> 10s -> 20s -> 30s`.
    last_probe_backoff_ns: i64,
    last_opened_at_ns: i64,
}

/// Transport-only offline circuit breaker shared across `Hydrate` callers.
pub struct CircuitBreaker {
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for CircuitBreaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.inner.lock();
        f.debug_struct("CircuitBreaker")
            .field("state", &g.state)
            .field(
                "consecutive_transport_failures",
                &g.consecutive_transport_failures,
            )
            .finish()
    }
}

impl CircuitBreaker {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            inner: Mutex::new(Inner {
                state: BreakerState::Closed,
                consecutive_transport_failures: 0,
                last_probe_backoff_ns: BREAKER_INITIAL_PROBE_BACKOFF_NS,
                last_opened_at_ns: 0,
            }),
        }
    }

    /// Return the current [`BreakerState`] snapshot.
    pub fn state(&self) -> BreakerState {
        self.inner.lock().state
    }

    /// Return the current consecutive transport/availability failure streak.
    pub fn consecutive_transport_failures(&self) -> u32 {
        self.inner.lock().consecutive_transport_failures
    }

    /// Returns `true` if the breaker is currently blocking normal traffic (`Open` with
    /// `now_ns < next_probe_at_ns`, or `HalfOpen` with a probe already in flight).
    pub fn is_open_now(&self) -> bool {
        let now_ns = self.clock.now_ns();
        let g = self.inner.lock();
        match g.state {
            BreakerState::Closed => false,
            BreakerState::Open {
                next_probe_at_ns, ..
            } => now_ns < next_probe_at_ns,
            BreakerState::HalfOpen => true,
        }
    }

    /// Acquire permission to perform a remote `Hydrate` request.
    ///
    /// - `Closed`: always succeeds immediately.
    /// - `Open` and `now_ns < next_probe_at_ns`: fails fast in `< 1 ms` with [`BreakerOpen`].
    /// - `Open` and `now_ns >= next_probe_at_ns`: transitions to `HalfOpen` and grants a single
    ///   probe permit.
    /// - `HalfOpen`: fails fast with [`BreakerOpen`] while the single probe is in flight.
    pub fn acquire(self: &Arc<Self>) -> Result<BreakerPermit, BreakerOpen> {
        let now_ns = self.clock.now_ns();
        let mut g = self.inner.lock();
        match g.state {
            BreakerState::Closed => Ok(BreakerPermit {
                breaker: self.clone(),
                is_probe: false,
                resolved: false,
            }),
            BreakerState::Open {
                opened_at_ns,
                next_probe_at_ns,
                probe_backoff_ns,
            } => {
                if now_ns < next_probe_at_ns {
                    Err(BreakerOpen {
                        next_probe_at_ns: Some(next_probe_at_ns),
                    })
                } else {
                    g.last_opened_at_ns = opened_at_ns;
                    g.last_probe_backoff_ns = probe_backoff_ns;
                    g.state = BreakerState::HalfOpen;
                    Ok(BreakerPermit {
                        breaker: self.clone(),
                        is_probe: true,
                        resolved: false,
                    })
                }
            }
            BreakerState::HalfOpen => Err(BreakerOpen {
                next_probe_at_ns: None,
            }),
        }
    }

    /// Record a successful remote response: resets failure streak and closes the breaker.
    pub fn record_success(&self) {
        let mut g = self.inner.lock();
        g.state = BreakerState::Closed;
        g.consecutive_transport_failures = 0;
        g.last_probe_backoff_ns = BREAKER_INITIAL_PROBE_BACKOFF_NS;
    }

    /// Record a [`RemoteError`] from remote storage.
    ///
    /// Only errors where [`RemoteError::is_transport_or_availability`] is `true` increment the
    /// streak / trip `Open` / extend `HalfOpen` backoff. Non-transport HTTP errors (`404`, `403`,
    /// `Unsupported`, `AlreadyExists`) prove the endpoint is reachable, reset the transport
    /// failure streak, and close a `HalfOpen` probe.
    pub fn record_remote_error(&self, err: &RemoteError) {
        if err.is_transport_or_availability() {
            self.record_transport_failure();
        } else {
            self.record_reachable_non_transport_error();
        }
    }

    /// Record an AEAD / BLAKE3 / `.bpack` integrity failure.
    ///
    /// Integrity failures happen after bytes were received from the endpoint, so they NEVER
    /// trip the offline circuit breaker and reset any transport failure streak.
    pub fn record_integrity_error(&self) {
        self.record_reachable_non_transport_error();
    }

    fn record_transport_failure(&self) {
        let now_ns = self.clock.now_ns();
        let mut g = self.inner.lock();
        match g.state {
            BreakerState::Closed => {
                g.consecutive_transport_failures =
                    g.consecutive_transport_failures.saturating_add(1);
                if g.consecutive_transport_failures >= BREAKER_TRIP_THRESHOLD {
                    let backoff = BREAKER_INITIAL_PROBE_BACKOFF_NS;
                    g.last_opened_at_ns = now_ns;
                    g.last_probe_backoff_ns = backoff;
                    g.state = BreakerState::Open {
                        opened_at_ns: now_ns,
                        next_probe_at_ns: now_ns.saturating_add(backoff),
                        probe_backoff_ns: backoff,
                    };
                }
            }
            BreakerState::HalfOpen => {
                let next_backoff = g
                    .last_probe_backoff_ns
                    .saturating_mul(2)
                    .min(BREAKER_MAX_PROBE_BACKOFF_NS);
                g.last_probe_backoff_ns = next_backoff;
                g.state = BreakerState::Open {
                    opened_at_ns: g.last_opened_at_ns,
                    next_probe_at_ns: now_ns.saturating_add(next_backoff),
                    probe_backoff_ns: next_backoff,
                };
            }
            BreakerState::Open { .. } => {}
        }
    }

    fn record_reachable_non_transport_error(&self) {
        let mut g = self.inner.lock();
        g.consecutive_transport_failures = 0;
        if matches!(g.state, BreakerState::HalfOpen) {
            g.state = BreakerState::Closed;
            g.last_probe_backoff_ns = BREAKER_INITIAL_PROBE_BACKOFF_NS;
        }
    }

    fn release_abandoned_probe(&self) {
        let now_ns = self.clock.now_ns();
        let mut g = self.inner.lock();
        if matches!(g.state, BreakerState::HalfOpen) {
            let backoff = g.last_probe_backoff_ns;
            g.state = BreakerState::Open {
                opened_at_ns: g.last_opened_at_ns,
                next_probe_at_ns: now_ns.saturating_add(backoff),
                probe_backoff_ns: backoff,
            };
        }
    }
}

/// RAII permit granted by [`CircuitBreaker::acquire`].
///
/// If a `HalfOpen` probe is dropped without recording an outcome (e.g. cancelled or panicked),
/// the breaker safely returns to `Open` rather than remaining wedged in `HalfOpen`.
pub struct BreakerPermit {
    breaker: Arc<CircuitBreaker>,
    is_probe: bool,
    resolved: bool,
}

impl BreakerPermit {
    pub const fn is_probe(&self) -> bool {
        self.is_probe
    }

    pub fn record_success(mut self) {
        self.resolved = true;
        self.breaker.record_success();
    }

    pub fn record_remote_error(mut self, err: &RemoteError) {
        self.resolved = true;
        self.breaker.record_remote_error(err);
    }

    pub fn record_integrity_error(mut self) {
        self.resolved = true;
        self.breaker.record_integrity_error();
    }
}

impl Drop for BreakerPermit {
    fn drop(&mut self) {
        if !self.resolved && self.is_probe {
            self.breaker.release_abandoned_probe();
        }
    }
}

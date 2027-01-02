//! Transport-only offline circuit breaker for `Hydrate` fail-fast (DESIGN.md §6).
//!
//! Trips `Open` after 3 consecutive **transport/availability errors only** (DNS, timeout, TLS
//! reset, connection error, HTTP `5xx`, HTTP `429`). Never trips on `404` (`NotFound`), `403`
//! (`PermissionDenied`), `Unsupported`, `InvalidGrant`, `Permanent`, or AEAD/BLAKE3/`.bpack`
//! integrity failures.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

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

/// Handle to a running background [`CircuitBreaker`] recovery probe task.
pub struct ProbeHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl ProbeHandle {
    /// Signal the background probe task to stop and await its clean exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

#[derive(Debug)]
struct Inner {
    state: BreakerState,
    consecutive_transport_failures: u32,
    /// Monotonic generation incremented on every state transition (`Closed -> Open`,
    /// `Open -> HalfOpen`, `HalfOpen -> Closed/Open`) so stale pre-open permits finishing
    /// later never corrupt a newer `Open` or `HalfOpen` probe.
    generation: u64,
    /// Backoff stored while `HalfOpen` so a failed probe doubles `5s -> 10s -> 20s -> 30s`.
    last_probe_backoff_ns: i64,
    last_opened_at_ns: i64,
}

/// Transport-only offline circuit breaker shared across `Hydrate` callers.
pub struct CircuitBreaker {
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
    opened_notify: Arc<Notify>,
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
            .field("generation", &g.generation)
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
                generation: 1,
                last_probe_backoff_ns: BREAKER_INITIAL_PROBE_BACKOFF_NS,
                last_opened_at_ns: 0,
            }),
            opened_notify: Arc::new(Notify::new()),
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
    ///   probe permit tagged with the new generation.
    /// - `HalfOpen`: fails fast with [`BreakerOpen`] while the single probe is in flight.
    pub fn acquire(self: &Arc<Self>) -> Result<BreakerPermit, BreakerOpen> {
        let now_ns = self.clock.now_ns();
        let mut g = self.inner.lock();
        match g.state {
            BreakerState::Closed => Ok(BreakerPermit {
                breaker: self.clone(),
                generation: g.generation,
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
                    g.generation = g.generation.wrapping_add(1);
                    g.last_opened_at_ns = opened_at_ns;
                    g.last_probe_backoff_ns = probe_backoff_ns;
                    g.state = BreakerState::HalfOpen;
                    Ok(BreakerPermit {
                        breaker: self.clone(),
                        generation: g.generation,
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

    /// Acquire permission ONLY if the breaker is strictly `Closed` (used by background prefetch
    /// so prefetch never consumes a `HalfOpen` probe slot).
    pub fn acquire_closed_only(self: &Arc<Self>) -> Result<BreakerPermit, BreakerOpen> {
        let g = self.inner.lock();
        match g.state {
            BreakerState::Closed => Ok(BreakerPermit {
                breaker: self.clone(),
                generation: g.generation,
                is_probe: false,
                resolved: false,
            }),
            BreakerState::Open {
                next_probe_at_ns, ..
            } => Err(BreakerOpen {
                next_probe_at_ns: Some(next_probe_at_ns),
            }),
            BreakerState::HalfOpen => Err(BreakerOpen {
                next_probe_at_ns: None,
            }),
        }
    }

    /// Spawn a background recovery probe task that wakes whenever the breaker opens, sleeps
    /// until `next_probe_at_ns` (`5s -> 10s -> 20s -> 30s`), and runs `probe_fn` to restore
    /// `Closed` state once remote storage becomes reachable again.
    pub fn spawn_background_probe<F, Fut>(self: Arc<Self>, probe_fn: F) -> ProbeHandle
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), RemoteError>> + Send + 'static,
    {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let notify = self.opened_notify.clone();

        let join_handle = tokio::spawn(async move {
            loop {
                let state = self.state();
                match state {
                    BreakerState::Closed => {
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = notify.notified() => {}
                        }
                    }
                    BreakerState::HalfOpen => {
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                    BreakerState::Open {
                        next_probe_at_ns, ..
                    } => {
                        let now_ns = self.clock.now_ns();
                        if now_ns < next_probe_at_ns {
                            let wait_ns = (next_probe_at_ns - now_ns).min(500_000_000) as u64;
                            tokio::select! {
                                _ = shutdown_rx.changed() => {
                                    if *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_nanos(wait_ns)) => {}
                            }
                            continue;
                        }

                        if let Ok(permit) = self.acquire()
                            && permit.is_probe()
                        {
                            match probe_fn().await {
                                Ok(()) => permit.record_success(),
                                Err(err) => permit.record_remote_error(&err),
                            }
                        }
                    }
                }
            }
        });

        ProbeHandle {
            shutdown_tx,
            join_handle,
        }
    }

    /// Record a remote success observed by an external caller (e.g. `Packer` or startup `Lease`
    /// verification) so the breaker transitions back to `Closed` when `Open` or resets the failure
    /// streak when `Closed`, without bypassing an in-flight `HalfOpen` probe.
    pub fn record_external_success(&self) {
        let mut g = self.inner.lock();
        Self::apply_success_locked(&mut g, None, false);
    }

    /// Record a [`RemoteError`] observed by an external caller (e.g. `Packer` or startup `Lease`
    /// verification) so transport/availability failures trip `Open` and surface offline status,
    /// without bypassing an in-flight `HalfOpen` probe.
    pub fn record_external_remote_error(&self, err: &RemoteError) {
        if err.is_transport_or_availability() {
            let now_ns = self.clock.now_ns();
            let should_notify = {
                let mut g = self.inner.lock();
                Self::apply_transport_failure_locked(&mut g, now_ns, None, false)
            };
            if should_notify {
                self.opened_notify.notify_one();
            }
        } else {
            let mut g = self.inner.lock();
            Self::apply_reachable_non_transport_error_locked(&mut g, None, false);
        }
    }

    /// Record a successful remote response for `permit_gen`.
    fn record_success_for(&self, permit_gen: u64, is_probe: bool) {
        let mut g = self.inner.lock();
        Self::apply_success_locked(&mut g, Some(permit_gen), is_probe);
    }

    /// Record a [`RemoteError`] for `permit_gen`.
    fn record_remote_error_for(&self, permit_gen: u64, is_probe: bool, err: &RemoteError) {
        if err.is_transport_or_availability() {
            self.record_transport_failure_for(permit_gen, is_probe);
        } else {
            self.record_reachable_non_transport_error_for(permit_gen, is_probe);
        }
    }

    /// Record an AEAD / BLAKE3 / `.bpack` integrity failure for `permit_gen`.
    fn record_integrity_error_for(&self, permit_gen: u64, is_probe: bool) {
        self.record_reachable_non_transport_error_for(permit_gen, is_probe);
    }

    fn record_transport_failure_for(&self, permit_gen: u64, is_probe: bool) {
        let now_ns = self.clock.now_ns();
        let should_notify = {
            let mut g = self.inner.lock();
            Self::apply_transport_failure_locked(&mut g, now_ns, Some(permit_gen), is_probe)
        };
        if should_notify {
            self.opened_notify.notify_one();
        }
    }

    fn record_reachable_non_transport_error_for(&self, permit_gen: u64, is_probe: bool) {
        let mut g = self.inner.lock();
        Self::apply_reachable_non_transport_error_locked(&mut g, Some(permit_gen), is_probe);
    }

    fn apply_success_locked(g: &mut Inner, expected_gen: Option<u64>, is_probe: bool) {
        if let Some(permit_gen) = expected_gen
            && g.generation != permit_gen
        {
            return;
        }
        if matches!(g.state, BreakerState::HalfOpen) && !is_probe {
            return;
        }
        if !matches!(g.state, BreakerState::Closed) {
            g.generation = g.generation.wrapping_add(1);
        }
        g.state = BreakerState::Closed;
        g.consecutive_transport_failures = 0;
        g.last_probe_backoff_ns = BREAKER_INITIAL_PROBE_BACKOFF_NS;
    }

    fn apply_transport_failure_locked(
        g: &mut Inner,
        now_ns: i64,
        expected_gen: Option<u64>,
        is_probe: bool,
    ) -> bool {
        if let Some(permit_gen) = expected_gen
            && g.generation != permit_gen
        {
            return false;
        }
        match g.state {
            BreakerState::Closed => {
                g.consecutive_transport_failures =
                    g.consecutive_transport_failures.saturating_add(1);
                if g.consecutive_transport_failures >= BREAKER_TRIP_THRESHOLD {
                    let backoff = BREAKER_INITIAL_PROBE_BACKOFF_NS;
                    g.generation = g.generation.wrapping_add(1);
                    g.last_opened_at_ns = now_ns;
                    g.last_probe_backoff_ns = backoff;
                    g.state = BreakerState::Open {
                        opened_at_ns: now_ns,
                        next_probe_at_ns: now_ns.saturating_add(backoff),
                        probe_backoff_ns: backoff,
                    };
                    return true;
                }
                false
            }
            BreakerState::HalfOpen => {
                if !is_probe {
                    return false;
                }
                let next_backoff = g
                    .last_probe_backoff_ns
                    .saturating_mul(2)
                    .min(BREAKER_MAX_PROBE_BACKOFF_NS);
                g.generation = g.generation.wrapping_add(1);
                g.last_probe_backoff_ns = next_backoff;
                g.state = BreakerState::Open {
                    opened_at_ns: g.last_opened_at_ns,
                    next_probe_at_ns: now_ns.saturating_add(next_backoff),
                    probe_backoff_ns: next_backoff,
                };
                true
            }
            BreakerState::Open { .. } => false,
        }
    }

    fn apply_reachable_non_transport_error_locked(
        g: &mut Inner,
        expected_gen: Option<u64>,
        is_probe: bool,
    ) {
        if let Some(permit_gen) = expected_gen
            && g.generation != permit_gen
        {
            return;
        }
        if matches!(g.state, BreakerState::HalfOpen) {
            if !is_probe {
                return;
            }
            g.generation = g.generation.wrapping_add(1);
            g.state = BreakerState::Closed;
            g.consecutive_transport_failures = 0;
            g.last_probe_backoff_ns = BREAKER_INITIAL_PROBE_BACKOFF_NS;
        } else {
            g.consecutive_transport_failures = 0;
        }
    }

    fn release_abandoned_probe(&self, permit_gen: u64) {
        let now_ns = self.clock.now_ns();
        let mut should_notify = false;
        {
            let mut g = self.inner.lock();
            if matches!(g.state, BreakerState::HalfOpen) && g.generation == permit_gen {
                let backoff = g.last_probe_backoff_ns;
                g.generation = g.generation.wrapping_add(1);
                g.state = BreakerState::Open {
                    opened_at_ns: g.last_opened_at_ns,
                    next_probe_at_ns: now_ns.saturating_add(backoff),
                    probe_backoff_ns: backoff,
                };
                should_notify = true;
            }
        }
        if should_notify {
            self.opened_notify.notify_one();
        }
    }
}

/// RAII permit granted by [`CircuitBreaker::acquire`].
///
/// Tagged with the breaker `generation` at acquisition time so stale pre-open permits finishing
/// later never corrupt a newer `Open` or `HalfOpen` probe. If a `HalfOpen` probe is dropped
/// without recording an outcome, the breaker safely returns to `Open`.
pub struct BreakerPermit {
    breaker: Arc<CircuitBreaker>,
    generation: u64,
    is_probe: bool,
    resolved: bool,
}

impl BreakerPermit {
    pub const fn is_probe(&self) -> bool {
        self.is_probe
    }

    pub fn record_success(mut self) {
        self.resolved = true;
        self.breaker
            .record_success_for(self.generation, self.is_probe);
    }

    pub fn record_remote_error(mut self, err: &RemoteError) {
        self.resolved = true;
        self.breaker
            .record_remote_error_for(self.generation, self.is_probe, err);
    }

    pub fn record_integrity_error(mut self) {
        self.resolved = true;
        self.breaker
            .record_integrity_error_for(self.generation, self.is_probe);
    }
}

impl Drop for BreakerPermit {
    fn drop(&mut self) {
        if !self.resolved && self.is_probe {
            self.breaker.release_abandoned_probe(self.generation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn external_callbacks_do_not_bypass_half_open_single_probe_guard() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let breaker = Arc::new(CircuitBreaker::new(clock.clone()));

        // Trip Open via 3 external transport failures.
        for _ in 0..BREAKER_TRIP_THRESHOLD {
            breaker.record_external_remote_error(&RemoteError::Backend("timeout".into()));
        }
        assert!(matches!(breaker.state(), BreakerState::Open { .. }));

        // Advance past initial probe backoff and acquire the single HalfOpen probe permit.
        clock.advance_ns(BREAKER_INITIAL_PROBE_BACKOFF_NS);
        let probe = breaker.acquire().expect("single probe permit");
        assert!(probe.is_probe());
        assert_eq!(breaker.state(), BreakerState::HalfOpen);
        assert!(
            breaker.acquire().is_err(),
            "second concurrent acquire must be rejected while HalfOpen probe is in flight"
        );

        // Unrelated external callbacks must NOT hijack or abort the in-flight HalfOpen probe.
        breaker.record_external_remote_error(&RemoteError::Backend("bg transport err".into()));
        assert_eq!(breaker.state(), BreakerState::HalfOpen);

        breaker.record_external_remote_error(&RemoteError::NotFound("bg 404".into()));
        assert_eq!(breaker.state(), BreakerState::HalfOpen);

        breaker.record_external_success();
        assert_eq!(breaker.state(), BreakerState::HalfOpen);

        // The real probe permit still owns the transition and closes cleanly.
        probe.record_success();
        assert_eq!(breaker.state(), BreakerState::Closed);

        // Verify HalfOpen probe failure doubles backoff, and external success while Open still closes.
        for _ in 0..BREAKER_TRIP_THRESHOLD {
            breaker.record_external_remote_error(&RemoteError::Backend("timeout".into()));
        }
        clock.advance_ns(BREAKER_INITIAL_PROBE_BACKOFF_NS);
        let failing_probe = breaker.acquire().expect("probe permit");
        failing_probe.record_remote_error(&RemoteError::Backend("still offline".into()));
        match breaker.state() {
            BreakerState::Open {
                probe_backoff_ns, ..
            } => assert_eq!(probe_backoff_ns, BREAKER_INITIAL_PROBE_BACKOFF_NS * 2),
            other => panic!("expected Open with doubled backoff, got {other:?}"),
        }

        breaker.record_external_success();
        assert_eq!(breaker.state(), BreakerState::Closed);
    }
}

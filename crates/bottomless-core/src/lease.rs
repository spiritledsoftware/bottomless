//! Universal immutable-epoch `Lease` fencing protocol (DESIGN.md §7, ADR-0001, ADR-0007, ADR-0009).

use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures::StreamExt;
use futures::stream::FuturesUnordered;
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, ErrorCode, OpenFlags as SqliteOpenFlags, TransactionBehavior, params};
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::clock::Clock;
use crate::crypto::{VolumeId, VolumeKeys};
use crate::db::{DbError, open_local_db};
use crate::local_cache::LocalCache;
use crate::manifest::{LeaseRecord, ManifestError, lease_path};
use crate::remote::{
    DEFAULT_DELETE_BATCH_CONCURRENCY, RemoteError, RemoteLane, RemoteStore,
    with_default_remote_lane, with_remote_lane,
};

pub use crate::manifest::{epoch_prefix, lease_claim_path};

/// Remote prefix holding immutable `Lease` records and optional `.claim` fast-fail gates.
pub const LEASE_REMOTE_PREFIX: &str = "meta/leases/";

/// Default settle window on backends without conditional `if_not_exists` PUTs (B2, Google Drive,
/// or S3-compatible endpoints latched off after HTTP `501`).
pub const DEFAULT_LEASE_SETTLE_WINDOW: Duration = Duration::from_secs(2);

/// Maximum burst-cache TTL for [`LeaseManager::verify_lease_for_upload`] (`30s` per DESIGN.md §7).
pub const DEFAULT_LEASE_VERIFY_CACHE_TTL_NS: i64 = 30 * 1_000_000_000;

/// Minimum clock advance before persisting another `PRAGMA synchronous = FULL` update of
/// `lease_verified_at_ns` to `local.db` (`5s`). The first verification after startup and any
/// fencing transition always persist immediately.
pub const DEFAULT_LEASE_PERSIST_DEBOUNCE_NS: i64 = 5 * 1_000_000_000;

/// Maximum number of remote paths deleted per [`LeaseManager::delete_batch_checked`] stride
/// before re-running live uncached `Lease` verification (`ADR-0001`/`0007`).
pub const DEFAULT_DELETE_VERIFY_STRIDE: usize = 64;

/// Errors returned by [`LeaseManager`] and [`acquire_next_epoch`].
#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("lease acquisition contention at epoch {epoch} (winner: {winner_holder:?})")]
    Contention {
        epoch: u64,
        winner_holder: Option<Uuid>,
    },
    #[error(
        "local Lease (epoch {local_epoch}) has been fenced by epoch {winner_epoch} (holder {winner_holder}); remote writes halted"
    )]
    Fenced {
        local_epoch: u64,
        winner_epoch: u64,
        winner_holder: Uuid,
    },
    #[error("no valid AEAD-authenticated Lease records found under {LEASE_REMOTE_PREFIX}")]
    NoValidLeases,
    #[error("remote storage error: {0}")]
    Remote(#[from] RemoteError),
    #[error("manifest/lease encoding error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("local database error: {0}")]
    Db(#[from] DbError),
    #[error("invalid local_state Lease metadata: {0}")]
    InvalidLocalState(String),
}

/// Snapshot of the Lease fields persisted in `local.db`'s `local_state` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalLeaseState {
    pub lease_epoch: u64,
    pub lease_holder_id: Uuid,
    pub lease_verified_at_ns: i64,
    pub lease_fenced: bool,
}

/// Read the persisted Lease metadata from `local.db`.
pub fn read_local_lease_state(local_db_path: &Path) -> Result<LocalLeaseState, LeaseError> {
    let conn = open_local_db(local_db_path)?;
    read_local_lease_state_from_conn(&conn)
}

/// Read the persisted Lease metadata from `local.db` using a strictly read-only SQLite connection
/// (`SQLITE_OPEN_READ_ONLY` + `PRAGMA busy_timeout = 5000`, never executing `PRAGMA journal_mode = WAL`)
/// so concurrent read-only tools like `bottomless verify` never contend with a live mount.
pub fn read_local_lease_state_readonly(
    local_db_path: &Path,
) -> Result<LocalLeaseState, LeaseError> {
    let conn = Connection::open_with_flags(
        local_db_path,
        SqliteOpenFlags::SQLITE_OPEN_READ_ONLY | SqliteOpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(DbError::from)?;
    conn.busy_timeout(Duration::from_millis(5_000))
        .map_err(DbError::from)?;
    read_local_lease_state_from_conn(&conn)
}

pub(crate) fn read_local_lease_state_from_conn(
    conn: &Connection,
) -> Result<LocalLeaseState, LeaseError> {
    let (epoch_i64, holder_str, verified_at_ns, fenced_i64): (i64, String, i64, i64) = conn
        .query_row(
            "SELECT lease_epoch, lease_holder_id, lease_verified_at_ns, lease_fenced
             FROM local_state WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(DbError::from)?;

    let lease_epoch = u64::try_from(epoch_i64).map_err(|_| {
        LeaseError::InvalidLocalState(format!("negative lease_epoch {epoch_i64} in local.db"))
    })?;
    let lease_holder_id = Uuid::parse_str(&holder_str).map_err(|e| {
        LeaseError::InvalidLocalState(format!("invalid lease_holder_id '{holder_str}': {e}"))
    })?;

    Ok(LocalLeaseState {
        lease_epoch,
        lease_holder_id,
        lease_verified_at_ns: verified_at_ns,
        lease_fenced: fenced_i64 != 0,
    })
}

/// Deterministic winner selection per DESIGN.md §7:
/// highest `epoch`, breaking same-epoch ties by lexicographically smallest canonical `holder_id`
/// (`Uuid`'s big-endian byte `Ord` matches lowercase canonical UUID string order without allocating).
pub fn select_lease_winner(records: &[LeaseRecord]) -> Option<&LeaseRecord> {
    records.iter().max_by(|a, b| match a.epoch.cmp(&b.epoch) {
        CmpOrdering::Equal => b.holder_id.cmp(&a.holder_id),
        other => other,
    })
}

/// Parse `<epoch:06>_<holder_id>.json.enc` from a canonical path under `meta/leases/`.
fn parse_lease_record_path(canonical_path: &str) -> Option<(u64, Uuid)> {
    let file_name = canonical_path.strip_prefix(LEASE_REMOTE_PREFIX)?;
    let stem = file_name.strip_suffix(".json.enc")?;
    let (epoch_str, holder_str) = stem.split_once('_')?;
    let epoch = epoch_str.parse::<u64>().ok()?;
    let holder_id = Uuid::parse_str(holder_str).ok()?;
    if lease_path(epoch, holder_id) != canonical_path {
        return None;
    }
    Some((epoch, holder_id))
}

/// Parse `<epoch:06>.claim` from a canonical path under `meta/leases/`.
fn parse_lease_claim_path(canonical_path: &str) -> Option<u64> {
    let file_name = canonical_path.strip_prefix(LEASE_REMOTE_PREFIX)?;
    let epoch_str = file_name.strip_suffix(".claim")?;
    let epoch = epoch_str.parse::<u64>().ok()?;
    if lease_claim_path(epoch) != canonical_path {
        return None;
    }
    Some(epoch)
}

/// List and AEAD-verify all valid [`LeaseRecord`] objects under `meta/leases/` for `volume_id`.
pub async fn list_verified_leases(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
) -> Result<Vec<LeaseRecord>, LeaseError> {
    let objects = with_default_remote_lane(
        RemoteLane::Foreground,
        remote.list_with_ids(LEASE_REMOTE_PREFIX),
    )
    .await?;
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    for obj in objects {
        let canonical_path = obj.path.trim_start_matches('/');
        if parse_lease_record_path(canonical_path).is_none() {
            continue;
        }
        let bytes = match with_default_remote_lane(
            RemoteLane::Foreground,
            remote.get_by_id(canonical_path, obj.object_id.as_deref()),
        )
        .await
        {
            Ok(b) => b,
            Err(RemoteError::NotFound(_)) => continue,
            Err(e) => return Err(LeaseError::Remote(e)),
        };
        let Ok(record) = LeaseRecord::decrypt(canonical_path, &bytes, keys) else {
            continue;
        };
        if record.volume_id != volume_id {
            continue;
        }
        if lease_path(record.epoch, record.holder_id) != canonical_path {
            continue;
        }
        if seen.insert((record.epoch, record.holder_id)) {
            records.push(record);
        }
    }
    Ok(records)
}

/// Scan `meta/leases/` once, returning `(winning_verified_record, max_seen_epoch_including_claims)`.
///
/// Sorts `.json.enc` candidates by `(epoch desc, holder_id asc)` and stops at the FIRST AEAD-valid
/// record, passing any backend-native `object_id` from the live listing straight into
/// [`RemoteStore::get_by_id`] so steady-state verification costs `1 LIST + 1 GET` (`<= 2 RTTs`)
/// instead of `1 LIST + N GET`s or redundant folder walks.
/// Also folds any `<epoch>.claim` filenames into `max_seen_epoch` so an orphaned `.claim` left by
/// a crash before `.json.enc` write never wedges future `acquire_next_epoch` attempts.
async fn find_winning_lease_and_max_epoch(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
) -> Result<(Option<LeaseRecord>, u64), LeaseError> {
    let objects = with_remote_lane(
        RemoteLane::Foreground,
        remote.list_with_ids(LEASE_REMOTE_PREFIX),
    )
    .await?;
    let mut max_claim_epoch: u64 = 0;
    let mut candidates: Vec<(u64, Uuid, String, Option<String>)> = Vec::new();

    for obj in objects {
        let canonical = obj.path.trim_start_matches('/');
        if let Some(claim_epoch) = parse_lease_claim_path(canonical) {
            max_claim_epoch = max_claim_epoch.max(claim_epoch);
        } else if let Some((epoch, holder_id)) = parse_lease_record_path(canonical) {
            candidates.push((epoch, holder_id, canonical.to_string(), obj.object_id));
        }
    }

    // Sort highest epoch first, breaking same-epoch ties by smallest holder_id.
    candidates.sort_by_key(|(epoch, holder_id, _, _)| (Reverse(*epoch), *holder_id));

    let mut winner: Option<LeaseRecord> = None;
    for (expected_epoch, expected_holder, canonical_path, object_id) in candidates {
        let bytes = match with_remote_lane(
            RemoteLane::Foreground,
            remote.get_by_id(&canonical_path, object_id.as_deref()),
        )
        .await
        {
            Ok(b) => b,
            Err(RemoteError::NotFound(_)) => continue,
            Err(e) => return Err(LeaseError::Remote(e)),
        };
        let Ok(record) = LeaseRecord::decrypt(&canonical_path, &bytes, keys) else {
            continue;
        };
        if record.volume_id != volume_id
            || record.epoch != expected_epoch
            || record.holder_id != expected_holder
        {
            continue;
        }
        winner = Some(record);
        break;
    }

    let max_seen_epoch = winner
        .as_ref()
        .map_or(max_claim_epoch, |w| w.epoch.max(max_claim_epoch));
    Ok((winner, max_seen_epoch))
}

/// Acquire the next monotonic Lease epoch (`max_seen_epoch + 1`) for `bottomless restore` / takeover.
///
/// 1. Lists `meta/leases/`, finds the highest epoch across valid `.json.enc` records AND any
///    orphaned `.claim` objects (preventing crash deadlocks), and chooses `new_epoch = max_seen + 1`.
/// 2. If `remote.profile().if_not_exists` is `true`, attempts an atomic `.claim` fast-fail gate via
///    `put_if_not_exists`. On `Ok(false)`, aborts immediately with [`LeaseError::Contention`]. On
///    `Err(RemoteError::Unsupported)` (including `501` auto-latch), falls through cleanly to the
///    universal settle-window protocol.
/// 3. Writes the immutable AEAD-encrypted `meta/leases/<new_epoch:06>_<holder_id>.json.enc`.
/// 4. If `.claim` was NOT confirmed atomically, waits `settle_window`. In ALL cases (even when
///    `.claim` was confirmed), performs a post-write verification against `meta/leases/` to ensure
///    no concurrent host won a higher epoch or same-epoch tie.
pub async fn acquire_next_epoch(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
    holder_id: Uuid,
    clock: &dyn Clock,
    settle_window: Duration,
) -> Result<LeaseRecord, LeaseError> {
    let (_, max_seen_epoch) = find_winning_lease_and_max_epoch(remote, volume_id, keys).await?;
    let new_epoch = max_seen_epoch.saturating_add(1);

    let mut claim_confirmed = false;
    if remote.profile().if_not_exists {
        let claim_path = lease_claim_path(new_epoch);
        let claim_body = holder_id.to_string().into_bytes();
        match with_remote_lane(
            RemoteLane::Foreground,
            remote.put_if_not_exists(&claim_path, claim_body),
        )
        .await
        {
            Ok(true) => {
                claim_confirmed = true;
            }
            Ok(false) => {
                return Err(LeaseError::Contention {
                    epoch: new_epoch,
                    winner_holder: None,
                });
            }
            Err(RemoteError::Unsupported(_)) => {
                // Backend latched off `if_not_exists` (e.g. HTTP 501) or does not support it:
                // fall through cleanly to the universal settle-window path.
                claim_confirmed = false;
            }
            Err(e) => return Err(LeaseError::Remote(e)),
        }
    }

    let record = LeaseRecord {
        volume_id,
        epoch: new_epoch,
        holder_id,
        acquired_at_ns: clock.now_ns(),
    };
    let (record_path, ciphertext) = record.encrypt(keys)?;
    with_remote_lane(RemoteLane::Foreground, remote.put(&record_path, ciphertext)).await?;

    if !claim_confirmed && !settle_window.is_zero() {
        tokio::time::sleep(settle_window).await;
    }

    // Always verify post-write winner (immediately when claim_confirmed, after settle_window
    // otherwise) to prevent split-brain against a concurrent higher-epoch or settle-window writer.
    let (winner_opt, _) = find_winning_lease_and_max_epoch(remote, volume_id, keys).await?;
    let winner = winner_opt.ok_or(LeaseError::NoValidLeases)?;
    if winner.epoch != new_epoch || winner.holder_id != holder_id {
        return Err(LeaseError::Contention {
            epoch: winner.epoch,
            winner_holder: Some(winner.holder_id),
        });
    }

    Ok(record)
}

/// Perform an uncached live scan of `meta/leases/` and return the winning AEAD-verified
/// [`LeaseRecord`] (or [`LeaseError::NoValidLeases`] if none exist).
///
/// Allows cold-start paths to overlap the remote `meta/leases/` scan with `LocalVfs` open
/// without a throwaway `local.db` open; feed the result to
/// [`LeaseManager::apply_live_verify_winner`] (or [`persist_fence_if_superseded`] if local VFS
/// open failed) immediately once both finish.
pub async fn fetch_winning_lease(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
) -> Result<LeaseRecord, LeaseError> {
    let (winner_opt, _) = find_winning_lease_and_max_epoch(remote, volume_id, keys).await?;
    winner_opt.ok_or(LeaseError::NoValidLeases)
}

/// Fallback durable fencing check when `LocalVfs` open fails during parallel cold startup after
/// [`fetch_winning_lease`] already observed a remote winner.
///
/// If `local.db` exists and `winner` supersedes the locally persisted `(lease_epoch,
/// lease_holder_id)`, durably persists `lease_fenced = 1` (`PRAGMA synchronous = FULL`)
/// immediately so a superseded epoch is never forgotten (`ADR-0001`/`0007`).
pub async fn persist_fence_if_superseded(
    data_dir: &Path,
    winner: &LeaseRecord,
) -> Result<bool, LeaseError> {
    let local_db_path = data_dir.join("local.db");
    let winner_epoch = winner.epoch;
    let winner_holder = winner.holder_id;
    tokio::task::spawn_blocking(move || {
        let local_state = read_local_lease_state_readonly(&local_db_path)?;
        if local_state.lease_epoch == winner_epoch && local_state.lease_holder_id == winner_holder {
            return Ok(false);
        }
        if !local_state.lease_fenced {
            run_local_state_write_with_retry(&local_db_path, |tx| {
                tx.execute("UPDATE local_state SET lease_fenced = 1 WHERE id = 1", [])
                    .map(|_| ())
            })?;
        }
        Ok(true)
    })
    .await
    .map_err(|e| LeaseError::InvalidLocalState(format!("blocking sqlite task failed: {e}")))?
}

static NEXT_LEASE_MANAGER_ID: AtomicU64 = AtomicU64::new(1);

/// Proof of a live uncached `Lease` verification completed on a specific [`LeaseManager`]
/// instance at `(generation, verified_at_ns)`.
///
/// Returned by [`LeaseManager::verify_lease_uncached_token`] and consumed by
/// [`LeaseManager::verify_lease_uncached_or_reuse`] to coalesce back-to-back uncached checks
/// across `Packer::flush` and `Replicator::flush` inside a single `flush` while preserving
/// `ADR-0001`/`0007` fencing safety.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseVerificationToken {
    manager_id: u64,
    generation: u64,
    verified_at_ns: i64,
}

#[derive(Debug, Clone)]
struct LeaseRuntimeState {
    last_verified_ns: Option<i64>,
    verified_generation: u64,
    last_persisted_verified_ns: Option<i64>,
    pending_verified_at_ns: Option<i64>,
    fenced_by: Option<(u64, Uuid)>,
}

/// Manages Lease verification, `30s` upload burst caching, singleflight generation coalescing,
/// and durable `lease_fenced` transitions in `local.db` for an active Volume host.
pub struct LeaseManager {
    instance_id: u64,
    remote: Arc<dyn RemoteStore>,
    volume_id: VolumeId,
    keys: VolumeKeys,
    clock: Arc<dyn Clock>,
    local_db_path: PathBuf,
    local_cache: RwLock<Option<Weak<LocalCache>>>,
    local_epoch: u64,
    local_holder_id: Uuid,
    fenced: Arc<AtomicBool>,
    defer_verified_at_until_attach: bool,
    verify_cache_ttl_ns: i64,
    settle_window: Duration,
    verify_generation: AtomicU64,
    verify_lock: AsyncMutex<()>,
    state: Mutex<LeaseRuntimeState>,
}

impl std::fmt::Debug for LeaseManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseManager")
            .field("volume_id", &self.volume_id)
            .field("local_epoch", &self.local_epoch)
            .field("local_holder_id", &self.local_holder_id)
            .field("is_fenced", &self.is_fenced())
            .finish_non_exhaustive()
    }
}

impl LeaseManager {
    /// Open a [`LeaseManager`] from `<data_dir>/local.db`.
    pub fn open(
        data_dir: &Path,
        remote: Arc<dyn RemoteStore>,
        volume_id: VolumeId,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, LeaseError> {
        let local_db_path = data_dir.join("local.db");
        let local_state = read_local_lease_state(&local_db_path)?;
        Ok(Self::from_parts(
            local_db_path,
            None,
            local_state,
            remote,
            volume_id,
            keys,
            clock,
            false,
        ))
    }

    /// Construct a [`LeaseManager`] directly from an already-open [`LocalCache`], reading
    /// `LocalLeaseState` through its `local_state_db` connection with zero extra `local.db` opens.
    pub fn from_local_cache(
        local_cache: &Arc<LocalCache>,
        remote: Arc<dyn RemoteStore>,
        volume_id: VolumeId,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, LeaseError> {
        let local_db_path = local_cache.data_dir().join("local.db");
        let local_state = local_cache.read_local_lease_state()?;
        Ok(Self::from_parts(
            local_db_path,
            Some(Arc::downgrade(local_cache)),
            local_state,
            remote,
            volume_id,
            keys,
            clock,
            false,
        ))
    }

    /// Construct a [`LeaseManager`] from an already-read [`LocalLeaseState`] (e.g., from
    /// [`read_local_lease_state_readonly`]) and defer persisting `lease_verified_at_ns` until
    /// [`Self::attach_local_cache`] is called.
    ///
    /// Fencing transitions (`lease_fenced = 1`) are NEVER deferred and still persist durably
    /// (`PRAGMA synchronous = FULL`) immediately upon detection (`ADR-0001`/`0007`).
    pub fn from_local_state_deferred(
        data_dir: &Path,
        local_state: LocalLeaseState,
        remote: Arc<dyn RemoteStore>,
        volume_id: VolumeId,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::from_parts(
            data_dir.join("local.db"),
            None,
            local_state,
            remote,
            volume_id,
            keys,
            clock,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        local_db_path: PathBuf,
        local_cache: Option<Weak<LocalCache>>,
        local_state: LocalLeaseState,
        remote: Arc<dyn RemoteStore>,
        volume_id: VolumeId,
        keys: VolumeKeys,
        clock: Arc<dyn Clock>,
        defer_verified_at_until_attach: bool,
    ) -> Self {
        Self {
            instance_id: NEXT_LEASE_MANAGER_ID.fetch_add(1, Ordering::Relaxed),
            remote,
            volume_id,
            keys,
            clock,
            local_db_path,
            local_cache: RwLock::new(local_cache),
            local_epoch: local_state.lease_epoch,
            local_holder_id: local_state.lease_holder_id,
            fenced: Arc::new(AtomicBool::new(local_state.lease_fenced)),
            defer_verified_at_until_attach,
            verify_cache_ttl_ns: DEFAULT_LEASE_VERIFY_CACHE_TTL_NS,
            settle_window: DEFAULT_LEASE_SETTLE_WINDOW,
            verify_generation: AtomicU64::new(0),
            verify_lock: AsyncMutex::new(()),
            state: Mutex::new(LeaseRuntimeState {
                // Force an uncached remote verification on first upload after startup/reconnect.
                last_verified_ns: None,
                verified_generation: 0,
                last_persisted_verified_ns: None,
                pending_verified_at_ns: None,
                fenced_by: None,
            }),
        }
    }

    /// Attach the process's [`LocalCache`] so `local_state` durability writes
    /// (`lease_verified_at_ns`, `lease_fenced`) route through its dedicated `synchronous = FULL`
    /// `local_state_db` connection rather than opening an extra per-call SQLite connection.
    ///
    /// Also flushes any deferred `lease_verified_at_ns` recorded prior to attach.
    pub fn attach_local_cache(&self, local_cache: &Arc<LocalCache>) {
        if local_cache.data_dir().join("local.db") == self.local_db_path {
            let pending = {
                let mut st = self.state.lock();
                st.pending_verified_at_ns.take()
            };
            if let Some(ts) = pending
                && !self.is_fenced()
                && self
                    .state
                    .lock()
                    .last_persisted_verified_ns
                    .is_none_or(|prev| ts > prev)
                && local_cache.set_lease_verified_at(ts).is_ok()
            {
                let mut st = self.state.lock();
                if st.last_persisted_verified_ns.is_none_or(|prev| ts > prev) {
                    st.last_persisted_verified_ns = Some(ts);
                }
            }
            *self.local_cache.write() = Some(Arc::downgrade(local_cache));
        }
    }

    /// Override the burst-verification cache TTL (default `30s`).
    pub fn with_verify_cache_ttl(mut self, ttl: Duration) -> Self {
        self.verify_cache_ttl_ns = i64::try_from(ttl.as_nanos()).unwrap_or(i64::MAX);
        self
    }

    /// Override the settle window used by [`Self::acquire_next_epoch_for`].
    pub fn with_settle_window(mut self, settle_window: Duration) -> Self {
        self.settle_window = settle_window;
        self
    }

    pub fn local_epoch(&self) -> u64 {
        self.local_epoch
    }

    pub fn local_holder_id(&self) -> Uuid {
        self.local_holder_id
    }

    /// Canonical epoch-isolated remote metadata prefix for this host's active Lease.
    pub fn epoch_prefix(&self) -> String {
        epoch_prefix(self.local_epoch, self.local_holder_id)
    }

    /// Shared atomic fenced flag that mount/VFS layers can observe to switch to `EROFS`.
    pub fn fenced_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.fenced)
    }

    /// Returns `true` if this host's Lease has been fenced.
    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    /// Invalidate the `30s` upload burst cache and bump the monotonic verification generation
    /// (call on reconnect / after transport errors so the next upload always performs a fresh
    /// live `meta/leases/` verification per ADR-0001/0007).
    pub fn invalidate_verify_cache(&self) {
        let mut st = self.state.lock();
        st.last_verified_ns = None;
        self.verify_generation.fetch_add(1, Ordering::AcqRel);
    }

    fn is_verified_within_ttl(
        &self,
        st: &LeaseRuntimeState,
        required_gen: u64,
        now_ns: i64,
    ) -> bool {
        st.verified_generation >= required_gen
            && st.last_verified_ns.is_some_and(|verified_at| {
                now_ns >= verified_at
                    && now_ns.saturating_sub(verified_at) < self.verify_cache_ttl_ns
            })
    }

    fn fenced_error(&self) -> LeaseError {
        let (winner_epoch, winner_holder) = self
            .state
            .lock()
            .fenced_by
            .unwrap_or((self.local_epoch.saturating_add(1), Uuid::nil()));
        LeaseError::Fenced {
            local_epoch: self.local_epoch,
            winner_epoch,
            winner_holder,
        }
    }

    /// Acquire the next epoch on this manager's remote store (helper for `restore`/tests).
    pub async fn acquire_next_epoch_for(&self, holder_id: Uuid) -> Result<LeaseRecord, LeaseError> {
        acquire_next_epoch(
            self.remote.as_ref(),
            self.volume_id,
            &self.keys,
            holder_id,
            self.clock.as_ref(),
            self.settle_window,
        )
        .await
    }

    /// Uncached Lease verification: short-circuits if already fenced locally, otherwise ALWAYS
    /// lists `meta/leases/` and verifies that `(local_epoch, local_holder_id)` is still the
    /// deterministic winner.
    ///
    /// Must be called on startup/reconnect before first upload, before `flush`/snapshot, and
    /// immediately before every remote `DELETE` batch.
    pub async fn verify_lease_uncached(&self) -> Result<LeaseRecord, LeaseError> {
        self.verify_lease_uncached_token().await.map(|(w, _)| w)
    }

    /// Perform a live uncached `meta/leases/` verification and return both the winning
    /// [`LeaseRecord`] and a [`LeaseVerificationToken`] that can be passed to
    /// [`Self::verify_lease_uncached_or_reuse`] during a coalesced multi-phase `flush`.
    pub async fn verify_lease_uncached_token(
        &self,
    ) -> Result<(LeaseRecord, LeaseVerificationToken), LeaseError> {
        if self.is_fenced() {
            return Err(self.fenced_error());
        }

        let _guard = self.verify_lock.lock().await;
        if self.is_fenced() {
            return Err(self.fenced_error());
        }
        let check_gen = self.verify_generation.load(Ordering::Acquire);
        let (winner, verified_at_ns) = self.run_live_verify_locked(check_gen).await?;
        Ok((
            winner,
            LeaseVerificationToken {
                manager_id: self.instance_id,
                generation: check_gen,
                verified_at_ns,
            },
        ))
    }

    /// Reuse a [`LeaseVerificationToken`] obtained earlier in the same `flush` when the Lease is
    /// not fenced, no invalidation/retry bumped `verify_generation`, and the verification is still
    /// within `verify_cache_ttl_ns` without a backward clock jump; otherwise transparently run a
    /// fresh live [`Self::verify_lease_uncached`] check.
    pub async fn verify_lease_uncached_or_reuse(
        &self,
        token: Option<LeaseVerificationToken>,
    ) -> Result<(), LeaseError> {
        if self.is_fenced() {
            return Err(self.fenced_error());
        }
        if let Some(tok) = token
            && tok.manager_id == self.instance_id
        {
            let st = self.state.lock();
            let current_gen = self.verify_generation.load(Ordering::Acquire);
            let now_ns = self.clock.now_ns();
            if tok.generation == current_gen
                && st.verified_generation == current_gen
                && st.last_verified_ns.is_some_and(|v| v >= tok.verified_at_ns)
                && now_ns >= tok.verified_at_ns
                && now_ns.saturating_sub(tok.verified_at_ns) < self.verify_cache_ttl_ns
            {
                return Ok(());
            }
        }
        self.verify_lease_uncached().await.map(|_| ())
    }

    /// Apply the winning [`LeaseRecord`] obtained from a live uncached `meta/leases/` scan
    /// (e.g., [`fetch_winning_lease`] overlapped with `LocalVfs` open during cold startup).
    ///
    /// - If already fenced locally, returns [`LeaseError::Fenced`].
    /// - If `winner` matches `(local_epoch, local_holder_id)`, updates the burst cache and
    ///   persists `lease_verified_at_ns` (via the attached `LocalCache`, or deferred until attach).
    /// - If `winner` supersedes this host's Lease, sets `fenced = true` and durably persists
    ///   `lease_fenced = 1` (`PRAGMA synchronous = FULL`) IMMEDIATELY before returning
    ///   [`LeaseError::Fenced`].
    pub async fn apply_live_verify_winner(
        &self,
        winner: LeaseRecord,
    ) -> Result<LeaseRecord, LeaseError> {
        if self.is_fenced() {
            return Err(self.fenced_error());
        }

        let _guard = self.verify_lock.lock().await;
        if self.is_fenced() {
            return Err(self.fenced_error());
        }
        let check_gen = self.verify_generation.load(Ordering::Acquire);
        self.apply_winner_locked(winner, check_gen)
            .await
            .map(|(w, _)| w)
    }

    async fn run_live_verify_locked(
        &self,
        check_gen: u64,
    ) -> Result<(LeaseRecord, i64), LeaseError> {
        let (winner_opt, _) =
            find_winning_lease_and_max_epoch(self.remote.as_ref(), self.volume_id, &self.keys)
                .await?;
        let winner = winner_opt.ok_or(LeaseError::NoValidLeases)?;
        self.apply_winner_locked(winner, check_gen).await
    }

    async fn apply_winner_locked(
        &self,
        winner: LeaseRecord,
        check_gen: u64,
    ) -> Result<(LeaseRecord, i64), LeaseError> {
        if winner.epoch == self.local_epoch && winner.holder_id == self.local_holder_id {
            let now_ns = self.clock.now_ns();
            let has_local_cache = self
                .local_cache
                .read()
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some();
            if self.defer_verified_at_until_attach && !has_local_cache {
                let mut st = self.state.lock();
                st.pending_verified_at_ns = Some(now_ns);
                if self.verify_generation.load(Ordering::Acquire) == check_gen {
                    st.last_verified_ns = Some(now_ns);
                    st.verified_generation = check_gen;
                }
                return Ok((winner, now_ns));
            }

            let should_persist = {
                let st = self.state.lock();
                match st.last_persisted_verified_ns {
                    None => true,
                    Some(prev_ns) => {
                        now_ns < prev_ns
                            || now_ns.saturating_sub(prev_ns) >= DEFAULT_LEASE_PERSIST_DEBOUNCE_NS
                    }
                }
            };
            if should_persist {
                self.persist_verified_at(now_ns).await?;
            }
            {
                let mut st = self.state.lock();
                if should_persist {
                    st.last_persisted_verified_ns = Some(now_ns);
                    st.pending_verified_at_ns = None;
                }
                // Only populate the burst cache if no `invalidate_verify_cache()` bumped
                // `verify_generation` while our live `meta/leases/` listing was in flight.
                if self.verify_generation.load(Ordering::Acquire) == check_gen {
                    st.last_verified_ns = Some(now_ns);
                    st.verified_generation = check_gen;
                }
            }
            return Ok((winner, now_ns));
        }

        // Another holder has won: set the in-memory fence flag FIRST so concurrent writers/mounts
        // halt immediately, then durably persist `lease_fenced = 1` in `local.db`.
        self.fenced.store(true, Ordering::Release);
        {
            let mut st = self.state.lock();
            st.last_verified_ns = None;
            st.pending_verified_at_ns = None;
            st.fenced_by = Some((winner.epoch, winner.holder_id));
        }
        self.persist_fenced().await?;

        Err(LeaseError::Fenced {
            local_epoch: self.local_epoch,
            winner_epoch: winner.epoch,
            winner_holder: winner.holder_id,
        })
    }

    /// Burst-cached, singleflight Lease verification for normal Pack/`.bwal` upload bursts:
    /// skips re-listing if verified within `verify_cache_ttl_ns` (`30s` default) for the current
    /// invalidation generation without a backward clock jump; otherwise coalesces concurrent
    /// callers onto ONE live `meta/leases/` verification per generation.
    pub async fn verify_lease_for_upload(&self) -> Result<(), LeaseError> {
        if self.is_fenced() {
            return Err(self.fenced_error());
        }

        let required_gen = {
            let st = self.state.lock();
            let current_gen = self.verify_generation.load(Ordering::Acquire);
            let now_ns = self.clock.now_ns();
            if self.is_verified_within_ttl(&st, current_gen, now_ns) {
                return Ok(());
            }
            current_gen
        };

        let _guard = self.verify_lock.lock().await;
        if self.is_fenced() {
            return Err(self.fenced_error());
        }

        let check_gen = {
            let st = self.state.lock();
            let current_gen = self.verify_generation.load(Ordering::Acquire);
            let needed_gen = required_gen.max(current_gen);
            let now_ns = self.clock.now_ns();
            if self.is_verified_within_ttl(&st, needed_gen, now_ns) {
                return Ok(());
            }
            needed_gen
        };

        self.run_live_verify_locked(check_gen).await.map(|_| ())
    }

    /// Run an uncached `Lease` verification strictly before every bounded remote `DELETE` stride
    /// (up to [`DEFAULT_DELETE_VERIFY_STRIDE`] = `64` paths per stride, dispatching up to
    /// [`DEFAULT_DELETE_BATCH_CONCURRENCY`] = `8` concurrent `DELETE`s, checking [`Self::is_fenced`]
    /// before launching each delete future and before returning `Ok` per `ADR-0001`/`0007`).
    pub async fn delete_batch_checked(&self, paths: &[&str]) -> Result<usize, LeaseError> {
        if paths.is_empty() {
            self.verify_lease_uncached().await?;
            if self.is_fenced() {
                return Err(self.fenced_error());
            }
            return Ok(0);
        }

        let mut deleted = 0usize;
        for stride in paths.chunks(DEFAULT_DELETE_VERIFY_STRIDE) {
            self.verify_lease_uncached().await?;
            let mut iter = stride.iter();
            let mut in_flight = FuturesUnordered::new();

            loop {
                while in_flight.len() < DEFAULT_DELETE_BATCH_CONCURRENCY {
                    if self.is_fenced() {
                        return Err(self.fenced_error());
                    }
                    let Some(&path) = iter.next() else {
                        break;
                    };
                    let remote = self.remote.as_ref();
                    in_flight.push(with_remote_lane(RemoteLane::Background, async move {
                        match remote.delete(path).await {
                            Ok(()) => Ok(1usize),
                            Err(RemoteError::NotFound(_)) => Ok(0usize),
                            Err(e) => Err(e),
                        }
                    }));
                }

                let Some(res) = in_flight.next().await else {
                    break;
                };
                match res {
                    Ok(n) => deleted += n,
                    Err(e) => {
                        if e.is_transport_or_availability() {
                            self.invalidate_verify_cache();
                        }
                        if self.is_fenced() {
                            return Err(self.fenced_error());
                        }
                        return Err(LeaseError::Remote(e));
                    }
                }
                if self.is_fenced() {
                    return Err(self.fenced_error());
                }
            }
        }
        if self.is_fenced() {
            return Err(self.fenced_error());
        }
        Ok(deleted)
    }

    async fn persist_verified_at(&self, now_ns: i64) -> Result<(), LeaseError> {
        self.persist_local_state(
            "lease_verified_at_ns",
            move |lc| lc.set_lease_verified_at(now_ns),
            move |tx| {
                tx.execute(
                    "UPDATE local_state SET lease_verified_at_ns = ?1 WHERE id = 1",
                    params![now_ns],
                )
                .map(|_| ())
            },
        )
        .await
    }

    async fn persist_fenced(&self) -> Result<(), LeaseError> {
        self.persist_local_state(
            "lease_fenced",
            |lc| lc.set_lease_fenced(),
            |tx| {
                tx.execute("UPDATE local_state SET lease_fenced = 1 WHERE id = 1", [])
                    .map(|_| ())
            },
        )
        .await
    }

    async fn persist_local_state(
        &self,
        field: &'static str,
        via_cache: impl FnOnce(&LocalCache) -> Result<(), crate::vfs::VfsError> + Send + 'static,
        via_tx: impl FnMut(&rusqlite::Transaction<'_>) -> rusqlite::Result<()> + Send + 'static,
    ) -> Result<(), LeaseError> {
        let local_cache = self.local_cache.read().as_ref().and_then(Weak::upgrade);
        if let Some(local_cache) = local_cache {
            return tokio::task::spawn_blocking(move || {
                via_cache(&local_cache).map_err(|e| {
                    LeaseError::InvalidLocalState(format!(
                        "persist {field} via LocalCache failed: {e}"
                    ))
                })
            })
            .await
            .map_err(|e| {
                LeaseError::InvalidLocalState(format!("blocking sqlite task failed: {e}"))
            })?;
        }
        let path = self.local_db_path.clone();
        tokio::task::spawn_blocking(move || run_local_state_write_with_retry(&path, via_tx))
            .await
            .map_err(|e| {
                LeaseError::InvalidLocalState(format!("blocking sqlite task failed: {e}"))
            })?
    }
}

fn is_transient_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn run_local_state_write_with_retry(
    path: &Path,
    mut f: impl FnMut(&rusqlite::Transaction<'_>) -> rusqlite::Result<()>,
) -> Result<(), LeaseError> {
    const MAX_ATTEMPTS: usize = 5;
    let mut backoff_ms = 5u64;
    for attempt in 1..=MAX_ATTEMPTS {
        let res = (|| -> Result<(), DbError> {
            let mut conn = open_local_db(path)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            f(&tx)?;
            tx.commit()?;
            Ok(())
        })();
        match res {
            Ok(()) => return Ok(()),
            Err(DbError::Sqlite(e)) if is_transient_sqlite_busy(&e) && attempt < MAX_ATTEMPTS => {
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(100);
            }
            Err(e) => return Err(LeaseError::Db(e)),
        }
    }
    unreachable!("retry loop always returns on MAX_ATTEMPTS")
}

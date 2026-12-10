//! Universal immutable-epoch `Lease` fencing protocol (DESIGN.md §7, ADR-0001, ADR-0007, ADR-0009).

use std::cmp::Ordering as CmpOrdering;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rusqlite::params;
use thiserror::Error;
use uuid::Uuid;

use crate::clock::Clock;
use crate::crypto::{VolumeId, VolumeKeys};
use crate::db::{DbError, open_local_db};
use crate::manifest::{LeaseRecord, ManifestError, lease_path};
use crate::remote::{RemoteError, RemoteLane, RemoteStore, with_remote_lane};

pub use crate::manifest::{epoch_prefix, lease_claim_path};

/// Remote prefix holding immutable `Lease` records and optional `.claim` fast-fail gates.
pub const LEASE_REMOTE_PREFIX: &str = "meta/leases/";

/// Default settle window on backends without conditional `if_not_exists` PUTs (B2, Google Drive,
/// or S3-compatible endpoints latched off after HTTP `501`).
pub const DEFAULT_LEASE_SETTLE_WINDOW: Duration = Duration::from_secs(2);

/// Maximum burst-cache TTL for [`LeaseManager::verify_lease_for_upload`] (`30s` per DESIGN.md §7).
pub const DEFAULT_LEASE_VERIFY_CACHE_TTL_NS: i64 = 30 * 1_000_000_000;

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
/// highest `epoch`, breaking same-epoch ties by lexicographically smallest canonical `holder_id`.
pub fn select_lease_winner(records: &[LeaseRecord]) -> Option<&LeaseRecord> {
    records.iter().max_by(|a, b| match a.epoch.cmp(&b.epoch) {
        CmpOrdering::Equal => b.holder_id.to_string().cmp(&a.holder_id.to_string()),
        other => other,
    })
}

/// List and AEAD-verify all valid [`LeaseRecord`] objects under `meta/leases/` for `volume_id`.
pub async fn list_verified_leases(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
) -> Result<Vec<LeaseRecord>, LeaseError> {
    let paths = with_remote_lane(RemoteLane::Foreground, remote.list(LEASE_REMOTE_PREFIX)).await?;
    let mut records = Vec::new();
    for path in paths {
        let canonical_path = path.trim_start_matches('/');
        if !canonical_path.ends_with(".json.enc") {
            continue;
        }
        let bytes = match with_remote_lane(RemoteLane::Foreground, remote.get(canonical_path)).await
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
        records.push(record);
    }
    Ok(records)
}

/// Acquire the next monotonic Lease epoch (`max_seen_epoch + 1`) for `bottomless restore` / takeover.
///
/// 1. Lists and AEAD-verifies all existing records under `meta/leases/`.
/// 2. If `remote.profile().if_not_exists` is `true`, attempts an atomic `.claim` fast-fail gate via
///    `put_if_not_exists`. On `Ok(false)`, aborts immediately with [`LeaseError::Contention`]. On
///    `Err(RemoteError::Unsupported)` (including `501` auto-latch), falls through cleanly to the
///    universal settle-window protocol.
/// 3. Writes the immutable AEAD-encrypted `meta/leases/<new_epoch:06>_<holder_id>.json.enc`.
/// 4. If `.claim` was not confirmed atomically, waits `settle_window`, re-lists `meta/leases/`, and
///    verifies `(new_epoch, holder_id)` won under [`select_lease_winner`].
pub async fn acquire_next_epoch(
    remote: &dyn RemoteStore,
    volume_id: VolumeId,
    keys: &VolumeKeys,
    holder_id: Uuid,
    clock: &dyn Clock,
    settle_window: Duration,
) -> Result<LeaseRecord, LeaseError> {
    let existing = list_verified_leases(remote, volume_id, keys).await?;
    let max_seen_epoch = existing.iter().map(|r| r.epoch).max().unwrap_or(0);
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

    if !claim_confirmed {
        if !settle_window.is_zero() {
            tokio::time::sleep(settle_window).await;
        }
        let post_records = list_verified_leases(remote, volume_id, keys).await?;
        let winner = select_lease_winner(&post_records).ok_or(LeaseError::NoValidLeases)?;
        if winner.epoch != new_epoch || winner.holder_id != holder_id {
            return Err(LeaseError::Contention {
                epoch: winner.epoch,
                winner_holder: Some(winner.holder_id),
            });
        }
    }

    Ok(record)
}

#[derive(Debug, Clone)]
struct LeaseRuntimeState {
    last_verified_ns: Option<i64>,
    fenced_by: Option<(u64, Uuid)>,
}

/// Manages Lease verification, `30s` upload burst caching, and durable `lease_fenced` transitions
/// in `local.db` for an active Volume host.
pub struct LeaseManager {
    remote: Arc<dyn RemoteStore>,
    volume_id: VolumeId,
    keys: VolumeKeys,
    clock: Arc<dyn Clock>,
    local_db_path: PathBuf,
    local_epoch: u64,
    local_holder_id: Uuid,
    fenced: Arc<AtomicBool>,
    verify_cache_ttl_ns: i64,
    settle_window: Duration,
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
        Ok(Self {
            remote,
            volume_id,
            keys,
            clock,
            local_db_path,
            local_epoch: local_state.lease_epoch,
            local_holder_id: local_state.lease_holder_id,
            fenced: Arc::new(AtomicBool::new(local_state.lease_fenced)),
            verify_cache_ttl_ns: DEFAULT_LEASE_VERIFY_CACHE_TTL_NS,
            settle_window: DEFAULT_LEASE_SETTLE_WINDOW,
            state: Mutex::new(LeaseRuntimeState {
                // Force an uncached remote verification on first upload after startup/reconnect.
                last_verified_ns: None,
                fenced_by: None,
            }),
        })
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

    /// Uncached Lease verification: ALWAYS lists `meta/leases/` and verifies that
    /// `(local_epoch, local_holder_id)` is still the deterministic winner.
    ///
    /// Must be called on startup/reconnect before first upload, before `flush`/snapshot, and
    /// immediately before every remote `DELETE` batch.
    pub async fn verify_lease_uncached(&self) -> Result<LeaseRecord, LeaseError> {
        let records =
            list_verified_leases(self.remote.as_ref(), self.volume_id, &self.keys).await?;
        let winner = select_lease_winner(&records).ok_or(LeaseError::NoValidLeases)?;

        if winner.epoch == self.local_epoch && winner.holder_id == self.local_holder_id {
            if self.is_fenced() {
                // Once fenced locally, stay fenced until explicit recovery/restore.
                let (winner_epoch, winner_holder) = self
                    .state
                    .lock()
                    .fenced_by
                    .unwrap_or((winner.epoch, winner.holder_id));
                return Err(LeaseError::Fenced {
                    local_epoch: self.local_epoch,
                    winner_epoch,
                    winner_holder,
                });
            }
            let now_ns = self.clock.now_ns();
            self.persist_verified_at(now_ns)?;
            self.state.lock().last_verified_ns = Some(now_ns);
            return Ok(winner.clone());
        }

        // Another holder has won: transition immediately and durably to fenced state.
        self.persist_fenced()?;
        self.fenced.store(true, Ordering::Release);
        {
            let mut st = self.state.lock();
            st.last_verified_ns = None;
            st.fenced_by = Some((winner.epoch, winner.holder_id));
        }

        Err(LeaseError::Fenced {
            local_epoch: self.local_epoch,
            winner_epoch: winner.epoch,
            winner_holder: winner.holder_id,
        })
    }

    /// Burst-cached Lease verification for normal Pack/`.bwal` upload bursts:
    /// skips re-listing if verified within `verify_cache_ttl_ns` (`30s` default), otherwise runs
    /// [`Self::verify_lease_uncached`].
    pub async fn verify_lease_for_upload(&self) -> Result<(), LeaseError> {
        if self.is_fenced() {
            let (winner_epoch, winner_holder) = self
                .state
                .lock()
                .fenced_by
                .unwrap_or((self.local_epoch.saturating_add(1), Uuid::nil()));
            return Err(LeaseError::Fenced {
                local_epoch: self.local_epoch,
                winner_epoch,
                winner_holder,
            });
        }

        let now_ns = self.clock.now_ns();
        let within_ttl = {
            let st = self.state.lock();
            st.last_verified_ns.is_some_and(|verified_at| {
                now_ns.saturating_sub(verified_at) < self.verify_cache_ttl_ns
            })
        };
        if within_ttl {
            return Ok(());
        }

        self.verify_lease_uncached().await.map(|_| ())
    }

    fn persist_verified_at(&self, now_ns: i64) -> Result<(), LeaseError> {
        let conn = open_local_db(&self.local_db_path)?;
        conn.execute(
            "UPDATE local_state SET lease_verified_at_ns = ?1 WHERE id = 1",
            params![now_ns],
        )
        .map_err(DbError::from)?;
        Ok(())
    }

    fn persist_fenced(&self) -> Result<(), LeaseError> {
        let conn = open_local_db(&self.local_db_path)?;
        conn.execute("UPDATE local_state SET lease_fenced = 1 WHERE id = 1", [])
            .map_err(DbError::from)?;
        Ok(())
    }
}

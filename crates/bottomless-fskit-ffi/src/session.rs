//! Per-Volume FSKit session lifecycle, background tasks, and kernel cache hook bridge.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::{Notify, oneshot};
use zeroize::{Zeroize, Zeroizing};

use bottomless_core::circuit_breaker::ProbeHandle;
use bottomless_core::clock::SystemClock;
use bottomless_core::config::{
    AppConfig, KeyStoreConfig, PlatformPaths, RedirectConfig, VolumeConfig,
    fskit_app_group_socket_path, fskit_ipc_socket_path_in_container,
};
use bottomless_core::crypto::{MasterKey, VolumeId, VolumeKeys};
use bottomless_core::evictor::EvictorHandle;
use bottomless_core::gc::{GcConfig, PackGc, PackGcHandle};
use bottomless_core::hydrate::HydrateSettings;
use bottomless_core::ipc::{
    CancellationToken, IpcServer, IpcServerHandle, KernelCacheCallbacks, VolumeIpcHandler,
};
use bottomless_core::keystore::{
    InMemoryKeyStore, KeyStore, KeyStoreError, OsKeychainKeyStore, RECOVERY_KEY_ENV_VAR,
};
use bottomless_core::lease::{
    LeaseError, LeaseManager, fetch_winning_lease, persist_fence_if_superseded,
};
use bottomless_core::local_vfs::{DEFAULT_SEAL_DEBOUNCE_NS, LocalVfs};
use bottomless_core::macos_sandbox::{BootstrapClient, BootstrapSecretPayload};
use bottomless_core::manifest::{MANIFEST_REMOTE_PATH, VolumeManifest};
use bottomless_core::packer::{Packer, PackerConfig, PackerHandle};
use bottomless_core::pin::PinPropagatorHandle;
use bottomless_core::remote::{OpenDalRemoteStore, RemoteStore};
use bottomless_core::replicator::{Replicator, ReplicatorConfig, ReplicatorHandle};
use bottomless_core::space_manager::SpaceManagerConfig;
use bottomless_core::vfs::{CasePolicy, InodeId, Vfs};

use crate::BottomlessCacheHooks;

/// Periodic writeback-idle flush/seal interval (`10s`, ADR-0010).
const WRITEBACK_IDLE_INTERVAL: Duration = Duration::from_secs(10);
const WRITEBACK_IDLE_NS: i64 = 10_000_000_000;

/// Poll interval for the `Lease` fencing monitor.
const FENCE_MONITOR_INTERVAL: Duration = Duration::from_millis(250);

/// Number of per-inode `io_attr_locks` shards serializing `write` against `setattr`.
pub const IO_ATTR_LOCK_SHARDS: usize = 64;

/// Exclusive non-blocking advisory lock over `<data_dir>/volume.lock`.
pub struct VolumeLock {
    _file: File,
}

impl VolumeLock {
    pub fn acquire(data_dir: &Path) -> Result<Self, i32> {
        std::fs::create_dir_all(data_dir).map_err(|_| libc::EIO)?;
        let lock_path = data_dir.join("volume.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(libc::EBUSY);
                }
                return Err(err.raw_os_error().unwrap_or(libc::EIO));
            }
        }

        Ok(Self { _file: file })
    }
}

/// Owned, `Send + Sync` wrapper around [`BottomlessCacheHooks`].
#[derive(Clone, Copy, Default)]
pub struct OwnedCacheHooks {
    user_data: usize,
    push_all_dirty: Option<extern "C" fn(*mut c_void) -> i32>,
    invalidate_inodes: Option<extern "C" fn(*mut c_void, *const u64, usize) -> i32>,
    on_lease_fenced: Option<extern "C" fn(*mut c_void)>,
}

impl OwnedCacheHooks {
    pub fn from_raw(raw: Option<&BottomlessCacheHooks>) -> Self {
        match raw {
            Some(h) => Self {
                user_data: h.user_data as usize,
                push_all_dirty: h.push_all_dirty,
                invalidate_inodes: h.invalidate_inodes,
                on_lease_fenced: h.on_lease_fenced,
            },
            None => Self::default(),
        }
    }

    pub fn call_push_all_dirty(&self) -> Result<(), String> {
        let Some(f) = self.push_all_dirty else {
            return Ok(());
        };
        let rc = f(self.user_data as *mut c_void);
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("push_all_dirty failed with errno {rc}"))
        }
    }

    pub fn call_invalidate_inodes(&self, inodes: &[InodeId]) -> Result<(), String> {
        let Some(f) = self.invalidate_inodes else {
            return Ok(());
        };
        if inodes.is_empty() {
            return Ok(());
        }
        let raw_ids: Vec<u64> = inodes.iter().map(|id| id.0).collect();
        let rc = f(
            self.user_data as *mut c_void,
            raw_ids.as_ptr(),
            raw_ids.len(),
        );
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("invalidate_inodes failed with errno {rc}"))
        }
    }

    pub fn call_on_lease_fenced(&self) {
        if let Some(f) = self.on_lease_fenced {
            f(self.user_data as *mut c_void);
        }
    }
}

struct FfiKernelCacheCallbacks {
    hooks: OwnedCacheHooks,
}

#[async_trait]
impl KernelCacheCallbacks for FfiKernelCacheCallbacks {
    async fn push_all_dirty(&self, cancel: CancellationToken) -> Result<(), String> {
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        let hooks = self.hooks;
        tokio::task::spawn_blocking(move || hooks.call_push_all_dirty())
            .await
            .map_err(|e| format!("push_all_dirty task panicked: {e}"))?
    }

    async fn invalidate_inodes(&self, inodes: Vec<InodeId>) -> Result<(), String> {
        let hooks = self.hooks;
        tokio::task::spawn_blocking(move || hooks.call_invalidate_inodes(&inodes))
            .await
            .map_err(|e| format!("invalidate_inodes task panicked: {e}"))?
    }
}

/// Owned copy of [`crate::BottomlessOpenConfig`] safe to move onto a worker thread.
pub struct OpenParams {
    pub data_dir: PathBuf,
    pub volume_name: Option<String>,
    pub config_path: Option<PathBuf>,
    pub remote_dir_override: Option<PathBuf>,
    pub mountpoint: Option<PathBuf>,
    pub app_group_id: Option<String>,
    pub app_group_container_dir: Option<PathBuf>,
    pub keychain_access_group: Option<String>,
    pub bootstrap_socket_path: Option<PathBuf>,
    pub bootstrap_nonce: Option<String>,
    pub read_only: bool,
}

struct BgWriters {
    packer: Arc<Packer>,
    packer_handle: PackerHandle,
    replicator: Arc<Replicator>,
    replicator_handle: ReplicatorHandle,
    pack_gc_handle: PackGcHandle,
}

struct SessionLifecycle {
    ipc_handle: Option<IpcServerHandle>,
    evictor_handle: Option<EvictorHandle>,
    pin_handle: Option<PinPropagatorHandle>,
    probe_handle: Option<ProbeHandle>,
    bg_writers: Option<BgWriters>,
    idle_stop_tx: Option<oneshot::Sender<()>>,
    idle_handle: Option<tokio::task::JoinHandle<()>>,
    fence_stop_tx: Option<oneshot::Sender<()>>,
    fence_mon_handle: Option<tokio::task::JoinHandle<()>>,
    remote_rt: tokio::runtime::Runtime,
    volume_lock: VolumeLock,
}

/// RAII guard tracking an in-flight async FFI operation (`read_cold_async`, `synchronize_async`)
/// so [`BottomlessSession::close`] can wait cleanly for completion before shutting down the
/// Tokio runtime.
pub struct InFlightOpGuard {
    session: Arc<BottomlessSession>,
}

impl Drop for InFlightOpGuard {
    fn drop(&mut self) {
        if self.session.in_flight_ops.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.session.in_flight_notify.notify_waiters();
        }
    }
}

/// Live mounted Volume session held behind an opaque `Arc` raw pointer by the FSKit `.appex`.
pub struct BottomlessSession {
    pub vfs: Arc<LocalVfs>,
    pub remote_rt_handle: tokio::runtime::Handle,
    pub io_attr_locks: Box<[Mutex<()>; IO_ATTR_LOCK_SHARDS]>,
    pub read_only: bool,
    pub lease_fenced: Arc<AtomicBool>,
    pub case_policy: CasePolicy,
    pub hooks: OwnedCacheHooks,
    in_flight_ops: AtomicUsize,
    in_flight_notify: Notify,
    lifecycle: Mutex<Option<SessionLifecycle>>,
}

impl BottomlessSession {
    /// Convert an `Arc<BottomlessSession>` into an opaque C-ABI handle pointer.
    pub fn into_raw(self: Arc<Self>) -> *mut Self {
        Arc::into_raw(self).cast_mut()
    }

    /// Borrow a live C-ABI session pointer and clone an owned `Arc<BottomlessSession>` so async
    /// tasks keep the allocation alive even if `bottomless_session_close_async` runs concurrently.
    ///
    /// # Safety
    /// `ptr` must either be null or a live pointer previously returned by [`Self::into_raw`]
    /// whose caller has not yet transferred ownership to `bottomless_session_close_async`.
    pub unsafe fn clone_arc_from_raw(ptr: *const Self) -> Option<Arc<Self>> {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `ptr` points to a live `Arc<BottomlessSession>`.
        unsafe {
            Arc::increment_strong_count(ptr);
            Some(Arc::from_raw(ptr))
        }
    }

    /// Reclaim ownership of a C-ABI session pointer created by [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must either be null or a live pointer previously returned by [`Self::into_raw`],
    /// and must never be used again after this call.
    pub unsafe fn from_raw(ptr: *mut Self) -> Option<Arc<Self>> {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Caller transfers ownership of the `Arc` raw pointer.
        Some(unsafe { Arc::from_raw(ptr) })
    }

    /// Register an in-flight async operation tied to this session.
    pub fn track_in_flight(self: &Arc<Self>) -> InFlightOpGuard {
        self.in_flight_ops.fetch_add(1, Ordering::AcqRel);
        InFlightOpGuard {
            session: Arc::clone(self),
        }
    }

    #[inline]
    pub fn io_attr_lock(&self, inode: InodeId) -> &Mutex<()> {
        let idx = ((inode.0.wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 58) as usize;
        &self.io_attr_locks[idx]
    }

    #[inline]
    pub fn is_mount_readonly(&self) -> bool {
        self.read_only
    }

    #[inline]
    pub fn is_fenced(&self) -> bool {
        self.lease_fenced.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_effective_readonly(&self) -> bool {
        self.read_only || self.is_fenced()
    }

    /// Open a full production FSKit Volume session with dedicated `2..=4`-thread Tokio runtime.
    pub fn open(params: OpenParams, hooks: OwnedCacheHooks) -> Result<Self, i32> {
        let volume_lock = VolumeLock::acquire(&params.data_dir)?;

        let bootstrap = match (&params.bootstrap_socket_path, &params.bootstrap_nonce) {
            (Some(sock), Some(nonce)) => {
                let payload = BootstrapClient::exchange(sock, nonce).map_err(|_| libc::EACCES)?;
                Some(payload)
            }
            (Some(sock), None) => {
                let payload =
                    BootstrapClient::exchange_with_nonce_file(sock).map_err(|_| libc::EACCES)?;
                Some(payload)
            }
            _ => None,
        };

        let (volume_name, vol_cfg) = if let Some(json) = bootstrap
            .as_ref()
            .and_then(|b| b.volume_config_json.as_ref())
        {
            let vol_cfg: VolumeConfig = serde_json::from_str(json).map_err(|_| libc::EINVAL)?;
            let name = params
                .volume_name
                .clone()
                .or_else(|| bootstrap.as_ref().and_then(|b| b.volume_name.clone()))
                .or_else(|| {
                    params
                        .data_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(str::to_owned)
                })
                .ok_or(libc::EINVAL)?;
            (name, vol_cfg)
        } else {
            let effective_config_path = params
                .config_path
                .clone()
                .or_else(|| bootstrap.as_ref().and_then(|b| b.config_path.clone()))
                .or_else(|| {
                    PlatformPaths::resolve(None, None)
                        .ok()
                        .map(|p| p.config_file())
                })
                .ok_or(libc::ENOENT)?;

            let app_cfg = AppConfig::load(&effective_config_path).map_err(|_| libc::EIO)?;
            let (name, mut vol_cfg) = resolve_volume_config(
                &app_cfg,
                params
                    .volume_name
                    .as_deref()
                    .or_else(|| bootstrap.as_ref().and_then(|b| b.volume_name.as_deref())),
                &params.data_dir,
            )
            .ok_or(libc::ENOENT)?;
            if vol_cfg.tls_policy.is_none() {
                vol_cfg.tls_policy = app_cfg.tls_policy;
            }
            if vol_cfg.hydration.is_none() {
                vol_cfg.hydration = app_cfg.hydration;
            }
            (name, vol_cfg)
        };

        let kc_group = params
            .keychain_access_group
            .as_deref()
            .or(params.app_group_id.as_deref());
        let keystore =
            build_session_keystore(&vol_cfg, &volume_name, kc_group, bootstrap.as_ref())?;
        let master_key = load_master_key(&vol_cfg, keystore.as_ref(), bootstrap.as_ref())?;
        let keys = VolumeKeys::derive(&master_key, &vol_cfg.volume_id);

        let remote = Arc::new(
            OpenDalRemoteStore::from_config_with_s3_overrides(
                &vol_cfg,
                &volume_name,
                Some(keystore.as_ref()),
                bootstrap
                    .as_ref()
                    .and_then(|b| b.s3_access_key_id.as_deref()),
                bootstrap
                    .as_ref()
                    .and_then(|b| b.s3_secret_access_key.as_deref()),
                bootstrap
                    .as_ref()
                    .and_then(|b| b.s3_session_token.as_deref()),
                bootstrap.as_ref().and_then(|b| b.s3_region.as_deref()),
                bootstrap.as_ref().and_then(|b| b.s3_endpoint.as_deref()),
                params.remote_dir_override.as_deref(),
            )
            .map_err(|_| libc::EIO)?,
        );

        let read_only = params.read_only || bootstrap.as_ref().is_some_and(|b| b.read_only);
        let mountpoint = params
            .mountpoint
            .or_else(|| bootstrap.as_ref().and_then(|b| b.mountpoint.clone()));
        let (ipc_socket_path, ipc_required) =
            if let Some(ref container_dir) = params.app_group_container_dir {
                let path = fskit_ipc_socket_path_in_container(container_dir, &volume_name)
                    .map_err(|_| libc::ENAMETOOLONG)?;
                (Some(path), true)
            } else {
                (
                    resolve_ipc_socket_path(params.app_group_id.as_deref(), &volume_name),
                    false,
                )
            };

        let hydration: HydrateSettings = vol_cfg.hydration.clone().unwrap_or_default().into();
        let redirects = vol_cfg.redirects.clone();
        Self::open_with_components(
            volume_lock,
            &params.data_dir,
            volume_name,
            vol_cfg.volume_id,
            keys,
            remote,
            mountpoint,
            ipc_socket_path,
            ipc_required,
            read_only,
            hooks,
            hydration,
            redirects,
        )
    }

    /// Direct local test constructor bypassing `config.toml` / Keychain while exercising the
    /// exact same runtime, `Lease`, `LocalVfs`, `Packer`, `Replicator`, `Evictor`, and `IpcServer`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_local_for_test(
        data_dir: &Path,
        remote_dir: &Path,
        volume_name: String,
        volume_id: VolumeId,
        master_key: MasterKey,
        ipc_socket_path: Option<PathBuf>,
        read_only: bool,
        hooks: OwnedCacheHooks,
    ) -> Result<Self, i32> {
        let volume_lock = VolumeLock::acquire(data_dir)?;
        let keys = VolumeKeys::derive(&master_key, &volume_id);
        let remote = Arc::new(OpenDalRemoteStore::from_fs(remote_dir).map_err(|_| libc::EIO)?);
        Self::open_with_components(
            volume_lock,
            data_dir,
            volume_name,
            volume_id,
            keys,
            remote,
            None,
            ipc_socket_path,
            false,
            read_only,
            hooks,
            HydrateSettings::default(),
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_with_components(
        volume_lock: VolumeLock,
        data_dir: &Path,
        volume_name: String,
        volume_id: VolumeId,
        keys: VolumeKeys,
        remote: Arc<OpenDalRemoteStore>,
        mountpoint: Option<PathBuf>,
        ipc_socket_path: Option<PathBuf>,
        ipc_required: bool,
        requested_readonly: bool,
        hooks: OwnedCacheHooks,
        hydration: HydrateSettings,
        redirects: Vec<RedirectConfig>,
    ) -> Result<Self, i32> {
        let worker_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 4);
        let remote_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("bottomless-fskit-rt")
            .enable_all()
            .build()
            .map_err(|_| libc::ENOMEM)?;

        let clock = Arc::new(SystemClock::new());
        let (local_vfs, lease_manager, effective_readonly, initial_offline_err) = remote_rt
            .block_on(async {
                let remote_for_net = remote.clone();
                let keys_for_net = keys.clone();
                let check_remote_lease = !requested_readonly;
                let remote_fut = async move {
                    if let Err(err) = remote_for_net.prime_auth().await {
                        if err.is_transport_or_availability() {
                            let lease_res = if check_remote_lease {
                                Some(Err(LeaseError::Remote(err)))
                            } else {
                                None
                            };
                            return (Ok(()), lease_res);
                        }
                        return (Err(libc::EIO), None);
                    }

                    // Verify remote manifest key_check_tag (fail loud on MAC mismatch; allow offline start).
                    let manifest_fut = async {
                        match remote_for_net.get(MANIFEST_REMOTE_PATH).await {
                            Ok(raw) => {
                                let manifest: VolumeManifest =
                                    serde_json::from_slice(&raw).map_err(|_| libc::EIO)?;
                                manifest.verify(&keys_for_net).map_err(|_| libc::EACCES)?;
                                Ok(())
                            }
                            Err(err) if err.is_transport_or_availability() => Ok(()),
                            Err(_) => Err(libc::EIO),
                        }
                    };
                    let lease_fut = async {
                        if check_remote_lease {
                            Some(
                                fetch_winning_lease(
                                    remote_for_net.as_ref(),
                                    volume_id,
                                    &keys_for_net,
                                )
                                .await,
                            )
                        } else {
                            None
                        }
                    };
                    tokio::join!(manifest_fut, lease_fut)
                };

                let data_dir_for_open = data_dir.to_path_buf();
                let keys_for_open = keys.clone();
                let clock_for_open = clock.clone();
                let remote_for_open = remote.clone();
                let local_vfs_fut = tokio::task::spawn_blocking(move || {
                    LocalVfs::open_with_runtime_deferred_recovery_with_hydration(
                        &data_dir_for_open,
                        keys_for_open,
                        clock_for_open,
                        DEFAULT_SEAL_DEBOUNCE_NS,
                        remote_for_open,
                        SpaceManagerConfig::for_data_dir(&data_dir_for_open),
                        hydration,
                    )
                });

                let ((manifest_res, lease_winner_res), local_vfs_join) =
                    tokio::join!(remote_fut, local_vfs_fut);

                let local_vfs = match local_vfs_join {
                    Ok(Ok(vfs)) => Arc::new(vfs),
                    _ => {
                        if let Some(Ok(ref winner)) = lease_winner_res {
                            let _ = persist_fence_if_superseded(data_dir, winner).await;
                        }
                        return Err(libc::EIO);
                    }
                };

                let lease_manager = Arc::new(
                    LeaseManager::from_local_cache(
                        local_vfs.local_cache(),
                        remote.clone(),
                        volume_id,
                        keys,
                        clock,
                    )
                    .map_err(|_| libc::EIO)?,
                );

                if let Err(errno) = manifest_res {
                    if let Some(Ok(winner)) = lease_winner_res {
                        let _ = lease_manager.apply_live_verify_winner(winner).await;
                    }
                    return Err(errno);
                }

                let mut effective_readonly = requested_readonly;
                let mut initial_offline_err = None;
                if lease_manager.is_fenced() {
                    effective_readonly = true;
                } else if !effective_readonly {
                    match lease_winner_res.expect("checked when !requested_readonly") {
                        Ok(winner) => match lease_manager.apply_live_verify_winner(winner).await {
                            Ok(_) => {}
                            Err(LeaseError::Fenced { .. }) => {
                                effective_readonly = true;
                            }
                            Err(_) => return Err(libc::EIO),
                        },
                        Err(LeaseError::Remote(err)) if err.is_transport_or_availability() => {
                            initial_offline_err = Some(err);
                        }
                        Err(_) => return Err(libc::EIO),
                    }
                }

                let vfs_for_recovery = local_vfs.clone();
                tokio::task::spawn_blocking(move || vfs_for_recovery.run_startup_recovery())
                    .await
                    .map_err(|_| libc::EIO)?
                    .map_err(|_| libc::EIO)?;

                Ok((
                    local_vfs,
                    lease_manager,
                    effective_readonly,
                    initial_offline_err,
                ))
            })?;

        let case_policy = local_vfs.meta_store().case_policy();
        local_vfs.attach_remote_runtime(remote_rt.handle().clone());

        let hydrator = local_vfs.hydrator();
        let circuit_breaker = hydrator.as_ref().map(|h| h.circuit_breaker().clone());
        let auth_error_slot = hydrator.as_ref().map(|h| h.auth_error_slot());
        if let (Some(cb), Some(err)) = (&circuit_breaker, &initial_offline_err) {
            cb.record_external_remote_error(err);
        }

        let lease_fenced = lease_manager.fenced_flag();

        let (
            probe_handle,
            evictor_handle,
            pin_handle,
            bg_writers,
            ipc_handle,
            idle_stop_tx,
            idle_handle,
            fence_stop_tx,
            fence_mon_handle,
        ) = remote_rt.block_on(async {
            let probe_handle = circuit_breaker.as_ref().map(|cb| {
                let lm_probe = Arc::clone(&lease_manager);
                let auth_probe = auth_error_slot.clone();
                cb.clone().spawn_background_probe(move || {
                    let lm = Arc::clone(&lm_probe);
                    let auth = auth_probe.clone();
                    async move {
                        match lm.verify_lease_uncached().await {
                            Ok(_) => {
                                if let Some(slot) = auth {
                                    *slot.write() = None;
                                }
                                Ok(())
                            }
                            Err(LeaseError::Remote(err)) => {
                                if let bottomless_core::remote::RemoteError::InvalidGrant(
                                    ref msg,
                                ) = err
                                    && let Some(slot) = auth
                                {
                                    *slot.write() = Some(format!("invalid_grant: {msg}"));
                                }
                                Err(err)
                            }
                            Err(_) => Ok(()),
                        }
                    }
                })
            });

            let evictor_handle = local_vfs.evictor().map(|ev| ev.spawn_background());
            let pin_propagator = local_vfs.pin_propagator();
            let pin_handle = Some(pin_propagator.clone().spawn_background());

            let (bg_writers, packer_for_ipc, replicator_for_ipc, gc_for_ipc) =
                if !effective_readonly {
                    let replicator = Arc::new(Replicator::new(
                        local_vfs.clone(),
                        remote.clone(),
                        Arc::clone(&lease_manager),
                        ReplicatorConfig::default(),
                    ));
                    let mut packer = Packer::new(
                        local_vfs.clone(),
                        remote.clone(),
                        PackerConfig::for_data_dir(data_dir),
                    )
                    .with_lease_manager(Arc::clone(&lease_manager))
                    .with_pack_commit_notify(replicator.pack_commit_notifier());
                    if let Some(ref cb) = circuit_breaker {
                        packer = packer.with_circuit_breaker(Arc::clone(cb));
                    }
                    if let Some(ref auth) = auth_error_slot {
                        packer = packer.with_auth_error(Arc::clone(auth));
                    }
                    let packer = Arc::new(packer);
                    let mut pack_gc = PackGc::new(
                        local_vfs.clone(),
                        remote.clone(),
                        Arc::clone(&lease_manager),
                        Arc::clone(&replicator),
                        GcConfig::default(),
                    );
                    if let Some(ref cb) = circuit_breaker {
                        pack_gc = pack_gc.with_circuit_breaker(Arc::clone(cb));
                    }
                    if let Some(ref auth) = auth_error_slot {
                        pack_gc = pack_gc.with_auth_error(Arc::clone(auth));
                    }
                    let pack_gc = Arc::new(pack_gc);

                    let packer_handle = packer.clone().spawn_background();
                    let replicator_handle = replicator.clone().spawn_background();
                    let pack_gc_handle = pack_gc.clone().spawn_background();

                    let p_ipc = Arc::clone(&packer);
                    let r_ipc = Arc::clone(&replicator);
                    let g_ipc = Arc::clone(&pack_gc);
                    (
                        Some(BgWriters {
                            packer,
                            packer_handle,
                            replicator,
                            replicator_handle,
                            pack_gc_handle,
                        }),
                        Some(p_ipc),
                        Some(r_ipc),
                        Some(g_ipc),
                    )
                } else {
                    (None, None, None, None)
                };

            let ipc_handle = if let Some(sock_path) = ipc_socket_path {
                let mut handler = VolumeIpcHandler::new(
                    volume_name,
                    mountpoint,
                    effective_readonly,
                    local_vfs.clone(),
                    pin_propagator,
                    packer_for_ipc,
                    Some(Arc::clone(&lease_manager)),
                    None,
                )
                .with_kernel_cache(Arc::new(FfiKernelCacheCallbacks { hooks }))
                .with_redirects(redirects);
                if let Some(rep) = replicator_for_ipc {
                    handler = handler.with_replicator(rep);
                }
                if let Some(gc) = gc_for_ipc {
                    handler = handler.with_pack_gc(gc);
                }
                match IpcServer::bind(&sock_path, Arc::new(handler)) {
                    Ok(h) => Some(h),
                    Err(_) if ipc_required => return Err(libc::EIO),
                    Err(_) => None,
                }
            } else {
                None
            };

            // Periodic 10s writeback-idle push + seal_idle_staged task (ADR-0010).
            let (idle_stop_tx, mut idle_stop_rx) = oneshot::channel::<()>();
            let idle_handle = if !effective_readonly {
                let vfs_idle = local_vfs.clone();
                let fenced_idle = lease_fenced.clone();
                Some(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(WRITEBACK_IDLE_INTERVAL);
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    interval.tick().await;
                    loop {
                        tokio::select! {
                            _ = &mut idle_stop_rx => break,
                            _ = interval.tick() => {
                                if fenced_idle.load(Ordering::Acquire) {
                                    break;
                                }
                                // Skip idle blocking-pool wakeups when no writable handles
                                // (and therefore no FSKit `writableInodes`) exist.
                                if !vfs_idle.has_open_writable_handles() {
                                    continue;
                                }
                                let _ = tokio::task::spawn_blocking(move || hooks.call_push_all_dirty()).await;
                                let vfs_seal = vfs_idle.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = vfs_seal.seal_idle_staged(WRITEBACK_IDLE_NS);
                                }).await;
                            }
                        }
                    }
                }))
            } else {
                None
            };

            // Lease fencing monitor: calls `hooks.on_lease_fenced` once on false -> true transition.
            let (fence_stop_tx, mut fence_stop_rx) = oneshot::channel::<()>();
            let fence_mon_handle = if !effective_readonly {
                let fenced_mon = lease_fenced.clone();
                Some(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(FENCE_MONITOR_INTERVAL);
                    loop {
                        tokio::select! {
                            _ = &mut fence_stop_rx => break,
                            _ = interval.tick() => {
                                if fenced_mon.load(Ordering::Acquire) {
                                    let _ = tokio::task::spawn_blocking(move || {
                                        hooks.call_on_lease_fenced();
                                    }).await;
                                    break;
                                }
                            }
                        }
                    }
                }))
            } else {
                None
            };

            Ok((
                probe_handle,
                evictor_handle,
                pin_handle,
                bg_writers,
                ipc_handle,
                Some(idle_stop_tx),
                idle_handle,
                Some(fence_stop_tx),
                fence_mon_handle,
            ))
        })?;

        let io_attr_locks: Box<[Mutex<()>; IO_ATTR_LOCK_SHARDS]> = (0..IO_ATTR_LOCK_SHARDS)
            .map(|_| Mutex::new(()))
            .collect::<Vec<_>>()
            .into_boxed_slice()
            .try_into()
            .expect("exact IO_ATTR_LOCK_SHARDS length");

        let remote_rt_handle = remote_rt.handle().clone();

        Ok(Self {
            vfs: local_vfs,
            remote_rt_handle,
            io_attr_locks,
            read_only: effective_readonly,
            lease_fenced,
            case_policy,
            hooks,
            in_flight_ops: AtomicUsize::new(0),
            in_flight_notify: Notify::new(),
            lifecycle: Mutex::new(Some(SessionLifecycle {
                ipc_handle,
                evictor_handle,
                pin_handle,
                probe_handle,
                bg_writers,
                idle_stop_tx,
                idle_handle,
                fence_stop_tx,
                fence_mon_handle,
                remote_rt,
                volume_lock,
            })),
        })
    }

    /// Cleanly flush and shut down all background tasks, IPC server, runtime, and Volume lock.
    ///
    /// Releases `VolumeLock` before returning so the caller can invoke the completion callback
    /// and drop the final `Arc` without racing against a subsequent re-mount.
    pub fn close(&self) -> i32 {
        let Some(mut lc) = self.lifecycle.lock().take() else {
            return 0;
        };

        if let Some(tx) = lc.idle_stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = lc.fence_stop_tx.take() {
            let _ = tx.send(());
        }

        let mut close_errno = 0i32;
        let is_writable = !self.read_only && !self.is_fenced();
        let hooks = self.hooks;

        lc.remote_rt.block_on(async {
            if let Some(ipc) = lc.ipc_handle.take() {
                ipc.shutdown().await;
            }
            if let Some(h) = lc.idle_handle.take() {
                let _ = h.await;
            }
            if let Some(h) = lc.fence_mon_handle.take() {
                let _ = h.await;
            }
            if let Some(pin) = lc.pin_handle.take() {
                pin.shutdown().await;
            }
            if let Some(bg) = lc.bg_writers.take() {
                bg.pack_gc_handle.shutdown().await;
                if is_writable {
                    let _ = tokio::task::spawn_blocking(move || hooks.call_push_all_dirty()).await;
                    let lease_token = match bg.packer.flush_with_lease_token().await {
                        Ok((_, token)) => token,
                        Err(_) => {
                            close_errno = libc::EIO;
                            None
                        }
                    };
                    if bg
                        .replicator
                        .flush_with_lease_token(lease_token)
                        .await
                        .is_err()
                        && close_errno == 0
                    {
                        close_errno = libc::EIO;
                    }
                }
                bg.packer_handle.shutdown().await;
                bg.replicator_handle.shutdown().await;
            }
            if let Some(ev) = lc.evictor_handle.take() {
                ev.shutdown().await;
            }
            if let Some(probe) = lc.probe_handle.take() {
                probe.shutdown().await;
            }

            // Wait cleanly for any in-flight `read_cold_async` / `synchronize_async` tasks.
            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let notified = self.in_flight_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.in_flight_ops.load(Ordering::Acquire) == 0 {
                        break;
                    }
                    notified.await;
                }
            })
            .await;
        });

        lc.remote_rt.shutdown_timeout(Duration::from_secs(5));
        drop(lc.volume_lock);
        close_errno
    }
}

/// Layered [`KeyStore`] placing ephemeral bootstrap overrides in front of a persistent fallback
/// (`DataProtectionKeyStore` or `OsKeychainKeyStore`) so mixed-tier Volumes (e.g., `Keyfile`
/// master key + Keychain Google Drive OAuth) resolve both credentials seamlessly.
struct OverlayKeyStore {
    primary: InMemoryKeyStore,
    fallback: Box<dyn KeyStore>,
}

impl KeyStore for OverlayKeyStore {
    fn store_master_key(&self, volume_id: &VolumeId, key: &MasterKey) -> Result<(), KeyStoreError> {
        self.primary.store_master_key(volume_id, key)
    }

    fn load_master_key(&self, volume_id: &VolumeId) -> Result<MasterKey, KeyStoreError> {
        match self.primary.load_master_key(volume_id) {
            Ok(key) => Ok(key),
            Err(KeyStoreError::NotFound(_)) => self.fallback.load_master_key(volume_id),
            Err(e) => Err(e),
        }
    }

    fn delete_master_key(&self, volume_id: &VolumeId) -> Result<(), KeyStoreError> {
        self.primary.delete_master_key(volume_id)
    }

    fn store_secret(&self, account: &str, secret: &str) -> Result<(), KeyStoreError> {
        self.primary.store_secret(account, secret)
    }

    fn load_secret(&self, account: &str) -> Result<String, KeyStoreError> {
        match self.primary.load_secret(account) {
            Ok(secret) => Ok(secret),
            Err(KeyStoreError::SecretNotFound(_)) => self.fallback.load_secret(account),
            Err(e) => Err(e),
        }
    }

    fn delete_secret(&self, account: &str) -> Result<(), KeyStoreError> {
        self.primary.delete_secret(account)
    }
}

fn resolve_volume_config(
    app_cfg: &AppConfig,
    volume_name: Option<&str>,
    data_dir: &Path,
) -> Option<(String, VolumeConfig)> {
    if let Some(name) = volume_name
        && let Some(cfg) = app_cfg.volumes.get(name)
    {
        return Some((name.to_owned(), cfg.clone()));
    }
    let canon_target = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    for (name, cfg) in &app_cfg.volumes {
        let canon_cfg =
            std::fs::canonicalize(&cfg.data_dir).unwrap_or_else(|_| cfg.data_dir.clone());
        if canon_cfg == canon_target {
            return Some((name.clone(), cfg.clone()));
        }
    }
    None
}

fn decode_hex_master_key(hex_key: &str) -> Result<MasterKey, i32> {
    let mut raw = hex::decode(hex_key.trim()).map_err(|_| libc::EINVAL)?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err(libc::EINVAL);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    raw.zeroize();
    let mk = MasterKey::from_bytes(arr);
    arr.zeroize();
    Ok(mk)
}

fn build_session_keystore(
    vol_cfg: &VolumeConfig,
    volume_name: &str,
    keychain_access_group: Option<&str>,
    bootstrap: Option<&BootstrapSecretPayload>,
) -> Result<Box<dyn KeyStore>, i32> {
    let fallback: Box<dyn KeyStore> = {
        #[cfg(target_os = "macos")]
        {
            if let Some(group_id) = keychain_access_group {
                Box::new(bottomless_core::macos_sandbox::DataProtectionKeyStore::new(
                    group_id,
                ))
            } else {
                match &vol_cfg.key_store {
                    KeyStoreConfig::Keychain => Box::new(OsKeychainKeyStore::new()),
                    KeyStoreConfig::Keyfile { .. } | KeyStoreConfig::Env => {
                        Box::new(InMemoryKeyStore::new())
                    }
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = keychain_access_group;
            match &vol_cfg.key_store {
                KeyStoreConfig::Keychain => Box::new(OsKeychainKeyStore::new()),
                KeyStoreConfig::Keyfile { .. } | KeyStoreConfig::Env => {
                    Box::new(InMemoryKeyStore::new())
                }
            }
        }
    };

    if let Some(payload) = bootstrap
        && (payload.master_key_hex.is_some() || payload.gdrive_creds_json.is_some())
    {
        let primary = InMemoryKeyStore::new();
        if let Some(ref hex_key) = payload.master_key_hex {
            let mk = decode_hex_master_key(hex_key)?;
            let _ = primary.store_master_key(&vol_cfg.volume_id, &mk);
        }
        if let Some(ref gdrive_json) = payload.gdrive_creds_json {
            let account_key = OpenDalRemoteStore::resolve_gdrive_keystore_account(
                &vol_cfg.remote_uri,
                vol_cfg.gdrive_account.as_deref(),
                Some(volume_name),
            );
            let _ = primary.store_secret(&account_key, gdrive_json);
        }
        return Ok(Box::new(OverlayKeyStore { primary, fallback }));
    }

    Ok(fallback)
}

fn load_master_key(
    vol_cfg: &VolumeConfig,
    keystore: &dyn KeyStore,
    bootstrap: Option<&BootstrapSecretPayload>,
) -> Result<MasterKey, i32> {
    if let Some(payload) = bootstrap
        && let Some(ref hex_key) = payload.master_key_hex
    {
        return decode_hex_master_key(hex_key);
    }
    if let Ok(key) = keystore.load_master_key(&vol_cfg.volume_id) {
        return Ok(key);
    }
    if let Ok(recovery) = std::env::var(RECOVERY_KEY_ENV_VAR) {
        let recovery = Zeroizing::new(recovery);
        return MasterKey::from_recovery_key(recovery.trim()).map_err(|_| libc::EACCES);
    }
    Err(libc::EACCES)
}

fn resolve_ipc_socket_path(app_group_id: Option<&str>, volume_name: &str) -> Option<PathBuf> {
    if let Some(group_id) = app_group_id
        && let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty())
        && let Ok(path) = fskit_app_group_socket_path(Path::new(&home), group_id, volume_name)
    {
        return Some(path);
    }
    PlatformPaths::resolve(None, None)
        .ok()
        .map(|p| p.ipc_socket_path(volume_name))
}

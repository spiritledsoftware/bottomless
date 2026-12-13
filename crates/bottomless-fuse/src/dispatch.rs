//! Internal `FuseHandler` seam, remote-only `InterruptRegistry`, `SessionState`, and
//! `FuseDispatcher`.

use std::collections::{HashMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::oneshot;

use crate::reply::{
    ReplyAttr, ReplyBufOwner, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus,
    ReplyEmpty, ReplyEntry, ReplyLock, ReplyOpen, ReplyRaw, ReplyRead, ReplySink, ReplyStatfs,
    ReplyWrite, ReplyXattr,
};
use crate::types::{AccessFlags, FuseErrno, RenameFlags, SessionAcl};
use crate::wire::{
    DecodedOp, Dialect, FUSE_KERNEL_VERSION, FUSE_MIN_KERNEL_MINOR_VERSION, InitIn, InitOut,
    LockIn, Opcode, ReadIn, SetattrIn, WriteIn, decode_in_header, decode_op, encode_init_out,
    init_flags,
};

/// Maximum queued early `FUSE_INTERRUPT` IDs before FIFO eviction.
const MAX_EARLY_INTERRUPTS: usize = 64;

/// Maximum age of an unmatched early `FUSE_INTERRUPT` entry (`250 ms`).
const EARLY_INTERRUPT_TTL: Duration = Duration::from_millis(250);

/// Remote-only cancellation registry for `FUSE_INTERRUPT` targeting in-flight `remote_rt`
/// cold `Hydrate` reads.
///
/// Inline local operations never touch the internal mutex unless `early_len > 0`.
pub(crate) struct InterruptRegistry {
    state: Mutex<InterruptState>,
    early_len: AtomicUsize,
}

#[derive(Default)]
struct InterruptState {
    active: HashMap<u64, oneshot::Sender<()>>,
    early: VecDeque<(u64, Instant)>,
}

/// RAII guard removing a request's `unique` from [`InterruptRegistry`] on every exit path
/// (normal completion, cancellation, panic unwind, or runtime shutdown).
pub(crate) struct ActiveInterruptGuard {
    registry: Arc<InterruptRegistry>,
    unique: u64,
}

impl Drop for ActiveInterruptGuard {
    fn drop(&mut self) {
        self.registry.state.lock().active.remove(&self.unique);
    }
}

/// Outcome of registering a remote `Hydrate` read with [`InterruptRegistry`].
pub(crate) enum InterruptRegistration {
    /// A `FUSE_INTERRUPT` already arrived for this `unique`; reply `-EINTR` immediately.
    AlreadyInterrupted,
    /// Registered; await `cancel_rx` alongside the remote future while holding `guard`.
    Registered {
        cancel_rx: oneshot::Receiver<()>,
        guard: ActiveInterruptGuard,
    },
}

impl InterruptRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(InterruptState::default()),
            early_len: AtomicUsize::new(0),
        })
    }

    /// Record an incoming `FUSE_INTERRUPT(target_unique)`.
    pub(crate) fn interrupt(&self, target_unique: u64) {
        let mut st = self.state.lock();
        Self::prune_expired(&mut st.early, Instant::now());
        if let Some(tx) = st.active.remove(&target_unique) {
            let _ = tx.send(());
        } else {
            if !st.early.iter().any(|(u, _)| *u == target_unique) {
                if st.early.len() >= MAX_EARLY_INTERRUPTS {
                    st.early.pop_front();
                }
                st.early.push_back((target_unique, Instant::now()));
            }
        }
        self.early_len.store(st.early.len(), Ordering::Release);
    }

    /// Register a cold `Hydrate` read before spawning onto `remote_rt`.
    pub(crate) fn register_remote(self: &Arc<Self>, unique: u64) -> InterruptRegistration {
        let mut st = self.state.lock();
        Self::prune_expired(&mut st.early, Instant::now());
        if let Some(pos) = st.early.iter().position(|(u, _)| *u == unique) {
            st.early.remove(pos);
            self.early_len.store(st.early.len(), Ordering::Release);
            return InterruptRegistration::AlreadyInterrupted;
        }
        self.early_len.store(st.early.len(), Ordering::Release);
        let (tx, rx) = oneshot::channel();
        st.active.insert(unique, tx);
        InterruptRegistration::Registered {
            cancel_rx: rx,
            guard: ActiveInterruptGuard {
                registry: Arc::clone(self),
                unique,
            },
        }
    }

    /// Fast-path cleanup after an inline operation completes: only locks if `early_len > 0`.
    #[inline]
    pub(crate) fn clear_completed_inline(&self, unique: u64) {
        if self.early_len.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut st = self.state.lock();
        Self::prune_expired(&mut st.early, Instant::now());
        if let Some(pos) = st.early.iter().position(|(u, _)| *u == unique) {
            st.early.remove(pos);
        }
        self.early_len.store(st.early.len(), Ordering::Release);
    }

    fn prune_expired(early: &mut VecDeque<(u64, Instant)>, now: Instant) {
        while let Some((_, ts)) = early.front() {
            if now.saturating_duration_since(*ts) >= EARLY_INTERRUPT_TTL {
                early.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Negotiable FUSE kernel connection parameters passed to [`FuseHandler::init`].
#[derive(Debug, Clone)]
pub(crate) struct KernelConfig {
    pub dialect: Dialect,
    pub in_minor: u32,
    pub offered_flags: u32,
    pub negotiated_flags: u32,
    pub max_readahead: u32,
    pub max_write: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub time_gran: u32,
}

impl KernelConfig {
    fn from_init_in(dialect: Dialect, init: InitIn) -> Self {
        Self {
            dialect,
            in_minor: init.minor,
            offered_flags: init.flags,
            negotiated_flags: 0,
            max_readahead: init.max_readahead,
            max_write: 4096,
            max_background: 128,
            congestion_threshold: 96,
            time_gran: 1,
        }
    }

    pub(crate) fn clamp_max_readahead(&mut self, desired: u32) {
        self.max_readahead = desired.min(self.max_readahead);
    }

    pub(crate) fn to_init_out(&self) -> InitOut {
        let minor = self.in_minor.min(self.dialect.max_minor());
        let page_size = crate::transport::host_page_size().max(4096);
        let max_pages = if self.dialect == Dialect::Linux
            && (self.negotiated_flags & init_flags::LINUX_FUSE_MAX_PAGES) != 0
        {
            self.max_write.div_ceil(page_size).clamp(1, 256) as u16
        } else {
            0
        };
        InitOut {
            major: FUSE_KERNEL_VERSION,
            minor,
            max_readahead: self.max_readahead,
            flags: self.negotiated_flags,
            max_background: self.max_background,
            congestion_threshold: self.congestion_threshold,
            max_write: self.max_write,
            time_gran: if self.dialect == Dialect::Linux {
                self.time_gran.clamp(1, 1_000_000_000)
            } else {
                0
            },
            max_pages,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
        }
    }
}

/// Request metadata carried into [`FuseHandler`] callbacks.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequestCtx {
    pub uid: u32,
    pub gid: u32,
    pub dialect: Dialect,
}

/// Slim internal FUSE handler trait implemented by [`crate::fs::BottomlessFs`] and test mocks.
///
/// All methods take `&self` (including `init`) so pre-spawned worker threads on macOS `MFMount`
/// can hold `Arc<H>` directly without locking every request.
#[allow(clippy::too_many_arguments)]
pub(crate) trait FuseHandler: Send + Sync + 'static {
    fn init(&self, config: &mut KernelConfig) -> Result<(), FuseErrno>;
    fn destroy(&self) {}

    fn lookup(&self, req: &RequestCtx, parent: u64, name: &[u8], reply: ReplyEntry);
    fn forget(&self, req: &RequestCtx, ino: u64, nlookup: u64);
    fn getattr(&self, req: &RequestCtx, ino: u64, fh: Option<u64>, reply: ReplyAttr);
    fn setattr(&self, req: &RequestCtx, ino: u64, setattr: SetattrIn, reply: ReplyAttr);
    fn readlink(&self, req: &RequestCtx, ino: u64, reply: ReplyData);
    fn symlink(
        &self,
        req: &RequestCtx,
        parent: u64,
        link_name: &[u8],
        target: &[u8],
        reply: ReplyEntry,
    );
    fn mkdir(
        &self,
        req: &RequestCtx,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    );
    fn unlink(&self, req: &RequestCtx, parent: u64, name: &[u8], reply: ReplyEmpty);
    fn rmdir(&self, req: &RequestCtx, parent: u64, name: &[u8], reply: ReplyEmpty);
    fn rename(
        &self,
        req: &RequestCtx,
        parent: u64,
        name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: RenameFlags,
        reply: ReplyEmpty,
    );
    fn link(&self, req: &RequestCtx, ino: u64, new_parent: u64, new_name: &[u8], reply: ReplyEntry);
    fn open(
        &self,
        req: &RequestCtx,
        ino: u64,
        raw_flags: i32,
        kill_suid_gid: bool,
        reply: ReplyOpen,
    );
    fn read(
        &self,
        req: &RequestCtx,
        ino: u64,
        read_in: ReadIn,
        scratch: &mut Vec<u8>,
        interrupts: &Arc<InterruptRegistry>,
        reply: ReplyRead,
    );
    fn write(&self, req: &RequestCtx, ino: u64, write_in: WriteIn<'_>, reply: ReplyWrite);
    fn statfs(&self, req: &RequestCtx, ino: u64, reply: ReplyStatfs);
    fn release(
        &self,
        req: &RequestCtx,
        ino: u64,
        fh: u64,
        raw_flags: i32,
        flush: bool,
        lock_owner: u64,
        reply: ReplyEmpty,
    );
    fn fsync(&self, req: &RequestCtx, ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty);
    fn setxattr(
        &self,
        req: &RequestCtx,
        ino: u64,
        name: &[u8],
        value: &[u8],
        raw_flags: i32,
        position: u32,
        reply: ReplyEmpty,
    );
    fn getxattr(
        &self,
        req: &RequestCtx,
        ino: u64,
        name: &[u8],
        size: u32,
        position: u32,
        reply: ReplyXattr,
    );
    fn listxattr(&self, req: &RequestCtx, ino: u64, size: u32, position: u32, reply: ReplyXattr);
    fn removexattr(&self, req: &RequestCtx, ino: u64, name: &[u8], reply: ReplyEmpty);
    fn flush(&self, req: &RequestCtx, ino: u64, fh: u64, lock_owner: u64, reply: ReplyEmpty);
    fn opendir(&self, req: &RequestCtx, ino: u64, raw_flags: i32, reply: ReplyOpen);
    fn readdir(&self, req: &RequestCtx, ino: u64, fh: u64, offset: u64, reply: ReplyDirectory);
    fn readdirplus(
        &self,
        req: &RequestCtx,
        ino: u64,
        fh: u64,
        offset: u64,
        reply: ReplyDirectoryPlus,
    );
    fn releasedir(&self, req: &RequestCtx, ino: u64, fh: u64, raw_flags: i32, reply: ReplyEmpty);
    fn fsyncdir(&self, req: &RequestCtx, ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty);
    fn getlk(&self, req: &RequestCtx, ino: u64, lock: LockIn, reply: ReplyLock);
    fn setlk(&self, req: &RequestCtx, ino: u64, lock: LockIn, sleep: bool, reply: ReplyEmpty);
    fn access(&self, req: &RequestCtx, ino: u64, mask: AccessFlags, reply: ReplyEmpty);
    fn create(
        &self,
        req: &RequestCtx,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
        raw_flags: i32,
        kill_suid_gid: bool,
        reply: ReplyCreate,
    );
}

/// Shared per-session state published with `Release` / `Acquire` ordering across worker threads.
pub(crate) struct SessionState {
    pub dialect: Dialect,
    pub acl: SessionAcl,
    pub mount_uid: u32,
    initialized: AtomicBool,
    negotiated_flags: AtomicU32,
    max_write: AtomicU32,
    shutting_down: AtomicBool,
    init_error: Mutex<Option<String>>,
    pub interrupts: Arc<InterruptRegistry>,
}

impl SessionState {
    pub(crate) fn new(dialect: Dialect, acl: SessionAcl, mount_uid: u32, max_write: u32) -> Self {
        Self {
            dialect,
            acl,
            mount_uid,
            initialized: AtomicBool::new(false),
            negotiated_flags: AtomicU32::new(0),
            max_write: AtomicU32::new(max_write),
            shutting_down: AtomicBool::new(false),
            init_error: Mutex::new(None),
            interrupts: InterruptRegistry::new(),
        }
    }

    #[inline]
    pub(crate) fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn negotiated_flags(&self) -> u32 {
        self.negotiated_flags.load(Ordering::Acquire)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(crate) fn max_write(&self) -> u32 {
        self.max_write.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn darwin_reply_buf_negotiated(&self) -> bool {
        self.dialect == Dialect::Darwin
            && (self.negotiated_flags() & init_flags::DARWIN_FUSE_REPLY_BUF) != 0
    }

    pub(crate) fn mark_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn take_init_error(&self) -> Option<String> {
        self.init_error.lock().take()
    }

    fn record_init_error(&self, msg: String) {
        let mut guard = self.init_error.lock();
        if guard.is_none() {
            *guard = Some(msg);
        }
    }

    /// Check `SessionAcl` against `uid` and `opcode`.
    pub(crate) fn allows_request(&self, opcode: u32, uid: u32) -> bool {
        if Opcode::is_acl_exempt_raw(opcode) {
            return true;
        }
        match self.acl {
            SessionAcl::All => true,
            SessionAcl::RootAndOwner => uid == self.mount_uid || uid == 0,
            SessionAcl::Owner => {
                uid == self.mount_uid || (self.dialect == Dialect::Darwin && uid == 0)
            }
        }
    }
}

/// Control signal returned to the transport worker loop after dispatching one FUSE message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DispatchAction {
    Continue,
    /// `FUSE_INIT` failed fatally; caller should tear down the channel/session.
    InitFailed,
    /// `FUSE_DESTROY` completed and replied; caller should exit the worker loop cleanly.
    Destroy,
}

/// Decode and dispatch one raw FUSE message into `handler`.
///
/// - Never exits the worker loop on malformed bodies (replies `-EINVAL` unless no-reply opcode).
/// - Catches handler panics via `catch_unwind` (after `Reply*`'s drop guard sends `-EIO`).
/// - Commits `negotiated_flags` and `initialized` strictly BEFORE sending the `FUSE_INIT` reply.
pub(crate) fn dispatch_message<H: FuseHandler>(
    state: &SessionState,
    handler: &H,
    sink: ReplySink,
    buf0: &[u8],
    buf1: Option<&[u8]>,
    darwin_reply_buf: Option<ReplyBufOwner>,
    scratch: &mut Vec<u8>,
) -> DispatchAction {
    let (hdr, body0) = match decode_in_header(buf0) {
        Ok(pair) => pair,
        Err(_) => return DispatchAction::Continue,
    };

    let no_reply = Opcode::is_no_reply_raw(hdr.opcode);

    // Enforce SessionAcl (exempting kernel-context & no-reply opcodes).
    if !state.allows_request(hdr.opcode, hdr.uid) {
        if !no_reply {
            ReplyRaw::new(hdr.unique, state.dialect, sink).send_error(FuseErrno::EACCES);
        }
        return DispatchAction::Continue;
    }

    let negotiated = state.negotiated_flags();
    let op = match decode_op(state.dialect, negotiated, &hdr, body0, buf1) {
        Ok(op) => op,
        Err(errno) => {
            if !no_reply {
                ReplyRaw::new(hdr.unique, state.dialect, sink).send_error(errno);
            }
            return DispatchAction::Continue;
        }
    };

    let req = RequestCtx {
        uid: hdr.uid,
        gid: hdr.gid,
        dialect: state.dialect,
    };

    match op {
        DecodedOp::Init(init_in) => handle_init(state, handler, sink, hdr.unique, init_in),
        DecodedOp::Destroy => {
            let _ = catch_unwind(AssertUnwindSafe(|| handler.destroy()));
            ReplyEmpty::new(ReplyRaw::new(hdr.unique, state.dialect, sink)).ok();
            state.mark_shutting_down();
            DispatchAction::Destroy
        }
        DecodedOp::Interrupt { target_unique } => {
            state.interrupts.interrupt(target_unique);
            DispatchAction::Continue
        }
        DecodedOp::Forget { nlookup } => {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                handler.forget(&req, hdr.nodeid, nlookup)
            }));
            DispatchAction::Continue
        }
        DecodedOp::BatchForget { entries } => {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                for e in entries {
                    handler.forget(&req, e.nodeid, e.nlookup);
                }
            }));
            DispatchAction::Continue
        }
        DecodedOp::Unsupported(_) => {
            if !no_reply {
                ReplyRaw::new(hdr.unique, state.dialect, sink).send_error(FuseErrno::ENOSYS);
            }
            DispatchAction::Continue
        }
        DecodedOp::Read(read_in) => {
            // Only attach transport reply buffer when FUSE_DARWIN_REPLY_BUF was negotiated.
            let rb = if state.darwin_reply_buf_negotiated() {
                darwin_reply_buf
            } else {
                None
            };
            let reply = ReplyRead::new(hdr.unique, state.dialect, sink, rb);
            let _ = catch_unwind(AssertUnwindSafe(|| {
                handler.read(&req, hdr.nodeid, read_in, scratch, &state.interrupts, reply);
            }));
            state.interrupts.clear_completed_inline(hdr.unique);
            DispatchAction::Continue
        }
        other => {
            // Release any unused transport reply buffer before invoking non-READ handlers.
            if let Some(rb) = darwin_reply_buf {
                rb.release();
            }
            let raw = ReplyRaw::new(hdr.unique, state.dialect, sink);
            let _ = catch_unwind(AssertUnwindSafe(|| {
                dispatch_non_read(handler, &req, hdr.nodeid, other, raw);
            }));
            state.interrupts.clear_completed_inline(hdr.unique);
            DispatchAction::Continue
        }
    }
}

fn handle_init<H: FuseHandler>(
    state: &SessionState,
    handler: &H,
    sink: ReplySink,
    unique: u64,
    init_in: InitIn,
) -> DispatchAction {
    let raw = ReplyRaw::new(unique, state.dialect, sink);

    if state.is_initialized() {
        raw.send_error(FuseErrno::EIO);
        return DispatchAction::Continue;
    }

    if init_in.major > FUSE_KERNEL_VERSION {
        // Per FUSE spec, reply with our major/minor (64 B) and await the follow-up major == 7 INIT.
        let downgrade = InitOut {
            major: FUSE_KERNEL_VERSION,
            minor: state.dialect.max_minor(),
            max_readahead: 0,
            flags: 0,
            max_background: 0,
            congestion_threshold: 0,
            max_write: 0,
            time_gran: 0,
            max_pages: 0,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
        };
        let payload = encode_init_out(&downgrade, init_in.major, init_in.minor);
        raw.send_ok_payload(&payload);
        return DispatchAction::Continue;
    }

    if init_in.major < FUSE_KERNEL_VERSION || init_in.minor < FUSE_MIN_KERNEL_MINOR_VERSION {
        state.record_init_error(format!(
            "unsupported FUSE kernel ABI {}.{} (minimum {}.{})",
            init_in.major, init_in.minor, FUSE_KERNEL_VERSION, FUSE_MIN_KERNEL_MINOR_VERSION
        ));
        raw.send_error(FuseErrno::EPROTO);
        return DispatchAction::InitFailed;
    }

    let mut kcfg = KernelConfig::from_init_in(state.dialect, init_in);
    let init_res = catch_unwind(AssertUnwindSafe(|| handler.init(&mut kcfg)));
    match init_res {
        Ok(Ok(())) => {
            let out = kcfg.to_init_out();
            // Publish negotiated flags and initialized strictly BEFORE sending the FUSE_INIT reply
            // so concurrent workers reading subsequent requests observe them with Acquire ordering.
            state.negotiated_flags.store(out.flags, Ordering::Release);
            state.max_write.store(out.max_write, Ordering::Release);
            state.initialized.store(true, Ordering::Release);
            let payload = encode_init_out(&out, init_in.major, init_in.minor);
            raw.send_ok_payload(&payload);
            DispatchAction::Continue
        }
        Ok(Err(errno)) => {
            state.record_init_error(format!("FUSE_INIT handler rejected session: {errno:?}"));
            raw.send_error(errno);
            DispatchAction::InitFailed
        }
        Err(_) => {
            state.record_init_error("FUSE_INIT handler panicked".into());
            raw.send_error(FuseErrno::EIO);
            DispatchAction::InitFailed
        }
    }
}

fn dispatch_non_read<H: FuseHandler>(
    handler: &H,
    req: &RequestCtx,
    ino: u64,
    op: DecodedOp<'_>,
    raw: ReplyRaw,
) {
    match op {
        DecodedOp::Lookup { name } => handler.lookup(req, ino, name, ReplyEntry::new(raw)),
        DecodedOp::Getattr { fh } => handler.getattr(req, ino, fh, ReplyAttr::new(raw)),
        DecodedOp::Setattr(sa) => handler.setattr(req, ino, sa, ReplyAttr::new(raw)),
        DecodedOp::Readlink => handler.readlink(req, ino, ReplyData::new(raw)),
        DecodedOp::Symlink { link_name, target } => {
            handler.symlink(req, ino, link_name, target, ReplyEntry::new(raw))
        }
        DecodedOp::Mkdir { name, mode, umask } => {
            handler.mkdir(req, ino, name, mode, umask, ReplyEntry::new(raw))
        }
        DecodedOp::Unlink { name } => handler.unlink(req, ino, name, ReplyEmpty::new(raw)),
        DecodedOp::Rmdir { name } => handler.rmdir(req, ino, name, ReplyEmpty::new(raw)),
        DecodedOp::Rename {
            new_parent,
            name,
            new_name,
            flags,
        } => handler.rename(
            req,
            ino,
            name,
            new_parent,
            new_name,
            flags,
            ReplyEmpty::new(raw),
        ),
        DecodedOp::Link { old_ino, new_name } => {
            handler.link(req, old_ino, ino, new_name, ReplyEntry::new(raw))
        }
        DecodedOp::Open {
            raw_flags,
            kill_suid_gid,
        } => handler.open(req, ino, raw_flags, kill_suid_gid, ReplyOpen::new(raw)),
        DecodedOp::Write(w) => handler.write(req, ino, w, ReplyWrite::new(raw)),
        DecodedOp::Statfs => handler.statfs(req, ino, ReplyStatfs::new(raw)),
        DecodedOp::Release {
            fh,
            raw_flags,
            flush,
            lock_owner,
        } => handler.release(
            req,
            ino,
            fh,
            raw_flags,
            flush,
            lock_owner,
            ReplyEmpty::new(raw),
        ),
        DecodedOp::Fsync { fh, datasync } => {
            handler.fsync(req, ino, fh, datasync, ReplyEmpty::new(raw))
        }
        DecodedOp::Setxattr {
            name,
            value,
            raw_flags,
            position,
        } => handler.setxattr(
            req,
            ino,
            name,
            value,
            raw_flags,
            position,
            ReplyEmpty::new(raw),
        ),
        DecodedOp::Getxattr {
            name,
            size,
            position,
        } => handler.getxattr(req, ino, name, size, position, ReplyXattr::new(raw)),
        DecodedOp::Listxattr { size, position } => {
            handler.listxattr(req, ino, size, position, ReplyXattr::new(raw))
        }
        DecodedOp::Removexattr { name } => {
            handler.removexattr(req, ino, name, ReplyEmpty::new(raw))
        }
        DecodedOp::Flush { fh, lock_owner } => {
            handler.flush(req, ino, fh, lock_owner, ReplyEmpty::new(raw))
        }
        DecodedOp::Opendir { raw_flags } => {
            handler.opendir(req, ino, raw_flags, ReplyOpen::new(raw))
        }
        DecodedOp::Readdir { fh, offset, size } => handler.readdir(
            req,
            ino,
            fh,
            offset,
            ReplyDirectory::new(raw, size as usize),
        ),
        DecodedOp::Readdirplus { fh, offset, size } => handler.readdirplus(
            req,
            ino,
            fh,
            offset,
            ReplyDirectoryPlus::new(raw, size as usize),
        ),
        DecodedOp::Releasedir { fh, raw_flags } => {
            handler.releasedir(req, ino, fh, raw_flags, ReplyEmpty::new(raw))
        }
        DecodedOp::Fsyncdir { fh, datasync } => {
            handler.fsyncdir(req, ino, fh, datasync, ReplyEmpty::new(raw))
        }
        DecodedOp::Getlk(lk) => handler.getlk(req, ino, lk, ReplyLock::new(raw)),
        DecodedOp::Setlk { lock, sleep } => {
            handler.setlk(req, ino, lock, sleep, ReplyEmpty::new(raw))
        }
        DecodedOp::Access { mask } => handler.access(req, ino, mask, ReplyEmpty::new(raw)),
        DecodedOp::Create {
            name,
            mode,
            umask,
            raw_flags,
            kill_suid_gid,
        } => handler.create(
            req,
            ino,
            name,
            mode,
            umask,
            raw_flags,
            kill_suid_gid,
            ReplyCreate::new(raw),
        ),
        DecodedOp::Init(_)
        | DecodedOp::Destroy
        | DecodedOp::Interrupt { .. }
        | DecodedOp::Forget { .. }
        | DecodedOp::BatchForget { .. }
        | DecodedOp::Read(_)
        | DecodedOp::Unsupported(_) => unreachable!("handled in dispatch_message"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply::mock::MockSink;

    #[test]
    fn acl_exempts_linux_writeback_kernel_ops_and_allows_darwin_root_probes() {
        let linux_owner = SessionState::new(Dialect::Linux, SessionAcl::Owner, 1000, 1024 * 1024);
        assert!(linux_owner.allows_request(Opcode::Lookup as u32, 1000));
        assert!(!linux_owner.allows_request(Opcode::Lookup as u32, 1001));
        assert!(!linux_owner.allows_request(Opcode::Lookup as u32, 0));
        // Writeback kworker ops at uid=0 MUST be exempted on Linux!
        assert!(linux_owner.allows_request(Opcode::Write as u32, 0));
        assert!(linux_owner.allows_request(Opcode::Fsync as u32, 0));
        assert!(linux_owner.allows_request(Opcode::Release as u32, 0));
        assert!(linux_owner.allows_request(Opcode::Flush as u32, 0));
        assert!(linux_owner.allows_request(Opcode::Forget as u32, 0));

        // macOS 27+ Owner allows mount_uid AND uid=0 (internal macFUSE STATFS probes)
        let darwin_owner =
            SessionState::new(Dialect::Darwin, SessionAcl::Owner, 501, 4 * 1024 * 1024);
        assert!(darwin_owner.allows_request(Opcode::Statfs as u32, 0));
        assert!(darwin_owner.allows_request(Opcode::Lookup as u32, 501));
        assert!(!darwin_owner.allows_request(Opcode::Lookup as u32, 502));

        // macOS < 27 All allows every UID
        let darwin_all = SessionState::new(Dialect::Darwin, SessionAcl::All, 501, 4 * 1024 * 1024);
        assert!(darwin_all.allows_request(Opcode::Lookup as u32, 0));
        assert!(darwin_all.allows_request(Opcode::Lookup as u32, 999));
    }

    #[test]
    fn interrupt_registry_handles_early_and_active_cancellation_with_raii_cleanup() {
        let reg = InterruptRegistry::new();

        // Early interrupt before registration immediately signals AlreadyInterrupted
        reg.interrupt(101);
        assert!(matches!(
            reg.register_remote(101),
            InterruptRegistration::AlreadyInterrupted
        ));

        // Active interrupt wakes receiver and RAII guard cleans up active map
        let InterruptRegistration::Registered {
            mut cancel_rx,
            guard,
        } = reg.register_remote(202)
        else {
            panic!("expected Registered");
        };
        reg.interrupt(202);
        assert!(cancel_rx.try_recv().is_ok());
        drop(guard);
        assert!(reg.state.lock().active.is_empty());

        // Completed inline op clears matching early entry
        reg.interrupt(303);
        assert_eq!(reg.early_len.load(Ordering::Acquire), 1);
        reg.clear_completed_inline(303);
        assert_eq!(reg.early_len.load(Ordering::Acquire), 0);
    }

    #[test]
    fn no_reply_opcodes_never_emit_reply_even_on_decode_error() {
        struct DummyHandler;
        impl FuseHandler for DummyHandler {
            fn init(&self, _: &mut KernelConfig) -> Result<(), FuseErrno> {
                Ok(())
            }
            fn lookup(&self, _: &RequestCtx, _: u64, _: &[u8], r: ReplyEntry) {
                r.error(FuseErrno::ENOENT);
            }
            fn forget(&self, _: &RequestCtx, _: u64, _: u64) {}
            fn getattr(&self, _: &RequestCtx, _: u64, _: Option<u64>, r: ReplyAttr) {
                r.error(FuseErrno::ENOENT);
            }
            fn setattr(&self, _: &RequestCtx, _: u64, _: SetattrIn, r: ReplyAttr) {
                r.error(FuseErrno::ENOENT);
            }
            fn readlink(&self, _: &RequestCtx, _: u64, r: ReplyData) {
                r.error(FuseErrno::ENOENT);
            }
            fn symlink(&self, _: &RequestCtx, _: u64, _: &[u8], _: &[u8], r: ReplyEntry) {
                r.error(FuseErrno::ENOENT);
            }
            fn mkdir(&self, _: &RequestCtx, _: u64, _: &[u8], _: u32, _: u32, r: ReplyEntry) {
                r.error(FuseErrno::ENOENT);
            }
            fn unlink(&self, _: &RequestCtx, _: u64, _: &[u8], r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn rmdir(&self, _: &RequestCtx, _: u64, _: &[u8], r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn rename(
                &self,
                _: &RequestCtx,
                _: u64,
                _: &[u8],
                _: u64,
                _: &[u8],
                _: RenameFlags,
                r: ReplyEmpty,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn link(&self, _: &RequestCtx, _: u64, _: u64, _: &[u8], r: ReplyEntry) {
                r.error(FuseErrno::ENOENT);
            }
            fn open(&self, _: &RequestCtx, _: u64, _: i32, _: bool, r: ReplyOpen) {
                r.error(FuseErrno::ENOENT);
            }
            fn read(
                &self,
                _: &RequestCtx,
                _: u64,
                _: ReadIn,
                _: &mut Vec<u8>,
                _: &Arc<InterruptRegistry>,
                r: ReplyRead,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn write(&self, _: &RequestCtx, _: u64, _: WriteIn<'_>, r: ReplyWrite) {
                r.error(FuseErrno::ENOENT);
            }
            fn statfs(&self, _: &RequestCtx, _: u64, r: ReplyStatfs) {
                r.error(FuseErrno::ENOENT);
            }
            fn release(
                &self,
                _: &RequestCtx,
                _: u64,
                _: u64,
                _: i32,
                _: bool,
                _: u64,
                r: ReplyEmpty,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn fsync(&self, _: &RequestCtx, _: u64, _: u64, _: bool, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn setxattr(
                &self,
                _: &RequestCtx,
                _: u64,
                _: &[u8],
                _: &[u8],
                _: i32,
                _: u32,
                r: ReplyEmpty,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn getxattr(&self, _: &RequestCtx, _: u64, _: &[u8], _: u32, _: u32, r: ReplyXattr) {
                r.error(FuseErrno::ENOENT);
            }
            fn listxattr(&self, _: &RequestCtx, _: u64, _: u32, _: u32, r: ReplyXattr) {
                r.error(FuseErrno::ENOENT);
            }
            fn removexattr(&self, _: &RequestCtx, _: u64, _: &[u8], r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn flush(&self, _: &RequestCtx, _: u64, _: u64, _: u64, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn opendir(&self, _: &RequestCtx, _: u64, _: i32, r: ReplyOpen) {
                r.error(FuseErrno::ENOENT);
            }
            fn readdir(&self, _: &RequestCtx, _: u64, _: u64, _: u64, r: ReplyDirectory) {
                r.error(FuseErrno::ENOENT);
            }
            fn readdirplus(&self, _: &RequestCtx, _: u64, _: u64, _: u64, r: ReplyDirectoryPlus) {
                r.error(FuseErrno::ENOENT);
            }
            fn releasedir(&self, _: &RequestCtx, _: u64, _: u64, _: i32, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn fsyncdir(&self, _: &RequestCtx, _: u64, _: u64, _: bool, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn getlk(&self, _: &RequestCtx, _: u64, _: LockIn, r: ReplyLock) {
                r.error(FuseErrno::ENOENT);
            }
            fn setlk(&self, _: &RequestCtx, _: u64, _: LockIn, _: bool, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn access(&self, _: &RequestCtx, _: u64, _: AccessFlags, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn create(
                &self,
                _: &RequestCtx,
                _: u64,
                _: &[u8],
                _: u32,
                _: u32,
                _: i32,
                _: bool,
                r: ReplyCreate,
            ) {
                r.error(FuseErrno::ENOENT);
            }
        }

        let state = SessionState::new(Dialect::Linux, SessionAcl::Owner, 1000, 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        // Truncated FUSE_FORGET (header only, missing 8 B body) must emit ZERO replies.
        let mut truncated_forget = vec![0u8; 40];
        truncated_forget[0..4].copy_from_slice(&40u32.to_ne_bytes());
        truncated_forget[4..8].copy_from_slice(&(Opcode::Forget as u32).to_ne_bytes());
        truncated_forget[8..16].copy_from_slice(&5u64.to_ne_bytes());

        let action = dispatch_message(
            &state,
            &DummyHandler,
            ReplySink::Mock(sink.clone()),
            &truncated_forget,
            None,
            None,
            &mut scratch,
        );
        assert_eq!(action, DispatchAction::Continue);
        assert!(sink.take_all().is_empty());

        // Unsupported Darwin opcodes 60..=63 (MONITOR, SETVOLNAME, GETXTIMES, EXCHANGE) -> -ENOSYS
        for raw_op in [60u32, 61, 62, 63, 999] {
            let mut msg = vec![0u8; 40];
            msg[0..4].copy_from_slice(&40u32.to_ne_bytes());
            msg[4..8].copy_from_slice(&raw_op.to_ne_bytes());
            msg[8..16].copy_from_slice(&(raw_op as u64).to_ne_bytes());
            msg[24..28].copy_from_slice(&1000u32.to_ne_bytes()); // uid
            assert_eq!(
                dispatch_message(
                    &state,
                    &DummyHandler,
                    ReplySink::Mock(sink.clone()),
                    &msg,
                    None,
                    None,
                    &mut scratch,
                ),
                DispatchAction::Continue
            );
            let r = sink.take_all();
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].error, -FuseErrno::ENOSYS.to_wire(Dialect::Linux));
        }

        // Malformed body on non-no-reply opcode (OPEN missing 8 B body) -> -EINVAL & worker survives
        let mut bad_open = vec![0u8; 40];
        bad_open[0..4].copy_from_slice(&40u32.to_ne_bytes());
        bad_open[4..8].copy_from_slice(&(Opcode::Open as u32).to_ne_bytes());
        bad_open[8..16].copy_from_slice(&55u64.to_ne_bytes());
        bad_open[24..28].copy_from_slice(&1000u32.to_ne_bytes());
        assert_eq!(
            dispatch_message(
                &state,
                &DummyHandler,
                ReplySink::Mock(sink.clone()),
                &bad_open,
                None,
                None,
                &mut scratch,
            ),
            DispatchAction::Continue
        );
        let r = sink.take_all();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].error, -FuseErrno::EINVAL.to_wire(Dialect::Linux));
    }

    #[test]
    fn handle_init_downgrade_eproto_duplicate_batch_forget_and_panic_recovery() {
        use std::sync::atomic::AtomicU64;

        struct RecordingHandler {
            forgotten_sum: AtomicU64,
        }
        impl FuseHandler for RecordingHandler {
            fn init(&self, cfg: &mut KernelConfig) -> Result<(), FuseErrno> {
                cfg.negotiated_flags = init_flags::negotiate(cfg.dialect, cfg.offered_flags);
                Ok(())
            }
            fn lookup(&self, _: &RequestCtx, _: u64, _: &[u8], _r: ReplyEntry) {
                panic!("simulated handler panic");
            }
            fn forget(&self, _: &RequestCtx, ino: u64, nlookup: u64) {
                self.forgotten_sum
                    .fetch_add(ino * 100 + nlookup, Ordering::Relaxed);
            }
            fn getattr(&self, _: &RequestCtx, _: u64, _: Option<u64>, r: ReplyAttr) {
                r.error(FuseErrno::ENOENT);
            }
            fn setattr(&self, _: &RequestCtx, _: u64, _: SetattrIn, r: ReplyAttr) {
                r.error(FuseErrno::ENOENT);
            }
            fn readlink(&self, _: &RequestCtx, _: u64, r: ReplyData) {
                r.error(FuseErrno::ENOENT);
            }
            fn symlink(&self, _: &RequestCtx, _: u64, _: &[u8], _: &[u8], r: ReplyEntry) {
                r.error(FuseErrno::ENOENT);
            }
            fn mkdir(&self, _: &RequestCtx, _: u64, _: &[u8], _: u32, _: u32, r: ReplyEntry) {
                r.error(FuseErrno::ENOENT);
            }
            fn unlink(&self, _: &RequestCtx, _: u64, _: &[u8], r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn rmdir(&self, _: &RequestCtx, _: u64, _: &[u8], r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn rename(
                &self,
                _: &RequestCtx,
                _: u64,
                _: &[u8],
                _: u64,
                _: &[u8],
                _: RenameFlags,
                r: ReplyEmpty,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn link(&self, _: &RequestCtx, _: u64, _: u64, _: &[u8], r: ReplyEntry) {
                r.error(FuseErrno::ENOENT);
            }
            fn open(&self, _: &RequestCtx, _: u64, _: i32, _: bool, r: ReplyOpen) {
                r.error(FuseErrno::ENOENT);
            }
            fn read(
                &self,
                _: &RequestCtx,
                _: u64,
                _: ReadIn,
                _: &mut Vec<u8>,
                _: &Arc<InterruptRegistry>,
                r: ReplyRead,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn write(&self, _: &RequestCtx, _: u64, _: WriteIn<'_>, r: ReplyWrite) {
                r.error(FuseErrno::ENOENT);
            }
            fn statfs(&self, _: &RequestCtx, _: u64, r: ReplyStatfs) {
                r.error(FuseErrno::ENOENT);
            }
            fn release(
                &self,
                _: &RequestCtx,
                _: u64,
                _: u64,
                _: i32,
                _: bool,
                _: u64,
                r: ReplyEmpty,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn fsync(&self, _: &RequestCtx, _: u64, _: u64, _: bool, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn setxattr(
                &self,
                _: &RequestCtx,
                _: u64,
                _: &[u8],
                _: &[u8],
                _: i32,
                _: u32,
                r: ReplyEmpty,
            ) {
                r.error(FuseErrno::ENOENT);
            }
            fn getxattr(&self, _: &RequestCtx, _: u64, _: &[u8], _: u32, _: u32, r: ReplyXattr) {
                r.error(FuseErrno::ENOENT);
            }
            fn listxattr(&self, _: &RequestCtx, _: u64, _: u32, _: u32, r: ReplyXattr) {
                r.error(FuseErrno::ENOENT);
            }
            fn removexattr(&self, _: &RequestCtx, _: u64, _: &[u8], r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn flush(&self, _: &RequestCtx, _: u64, _: u64, _: u64, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn opendir(&self, _: &RequestCtx, _: u64, _: i32, r: ReplyOpen) {
                r.error(FuseErrno::ENOENT);
            }
            fn readdir(&self, _: &RequestCtx, _: u64, _: u64, _: u64, r: ReplyDirectory) {
                r.error(FuseErrno::ENOENT);
            }
            fn readdirplus(&self, _: &RequestCtx, _: u64, _: u64, _: u64, r: ReplyDirectoryPlus) {
                r.error(FuseErrno::ENOENT);
            }
            fn releasedir(&self, _: &RequestCtx, _: u64, _: u64, _: i32, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn fsyncdir(&self, _: &RequestCtx, _: u64, _: u64, _: bool, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn getlk(&self, _: &RequestCtx, _: u64, _: LockIn, r: ReplyLock) {
                r.error(FuseErrno::ENOENT);
            }
            fn setlk(&self, _: &RequestCtx, _: u64, _: LockIn, _: bool, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn access(&self, _: &RequestCtx, _: u64, _: AccessFlags, r: ReplyEmpty) {
                r.error(FuseErrno::ENOENT);
            }
            fn create(
                &self,
                _: &RequestCtx,
                _: u64,
                _: &[u8],
                _: u32,
                _: u32,
                _: i32,
                _: bool,
                r: ReplyCreate,
            ) {
                r.error(FuseErrno::ENOENT);
            }
        }

        let handler = RecordingHandler {
            forgotten_sum: AtomicU64::new(0),
        };
        let state = SessionState::new(Dialect::Linux, SessionAcl::Owner, 1000, 1024 * 1024);
        let sink = MockSink::new();
        let mut scratch = Vec::new();

        let make_init = |unique: u64, major: u32, minor: u32| {
            let mut m = vec![0u8; 56];
            m[0..4].copy_from_slice(&56u32.to_ne_bytes());
            m[4..8].copy_from_slice(&(Opcode::Init as u32).to_ne_bytes());
            m[8..16].copy_from_slice(&unique.to_ne_bytes());
            m[40..44].copy_from_slice(&major.to_ne_bytes());
            m[44..48].copy_from_slice(&minor.to_ne_bytes());
            m
        };

        // 1. major > 7 -> 64 B downgrade reply, stays uninitialized
        assert_eq!(
            dispatch_message(
                &state,
                &handler,
                ReplySink::Mock(sink.clone()),
                &make_init(1, 8, 0),
                None,
                None,
                &mut scratch,
            ),
            DispatchAction::Continue
        );
        assert!(!state.is_initialized());
        let r = sink.take_all();
        assert_eq!(r[0].error, 0);
        assert_eq!(r[0].payload.len(), 64);
        assert_eq!(
            u32::from_ne_bytes(r[0].payload[0..4].try_into().unwrap()),
            7
        );

        // 2. minor < 19 -> -EPROTO + InitFailed
        assert_eq!(
            dispatch_message(
                &state,
                &handler,
                ReplySink::Mock(sink.clone()),
                &make_init(2, 7, 18),
                None,
                None,
                &mut scratch,
            ),
            DispatchAction::InitFailed
        );
        let r = sink.take_all();
        assert_eq!(r[0].error, -FuseErrno::EPROTO.to_wire(Dialect::Linux));

        // 3. Valid 7.36 INIT succeeds; duplicate INIT replies -EIO
        assert_eq!(
            dispatch_message(
                &state,
                &handler,
                ReplySink::Mock(sink.clone()),
                &make_init(3, 7, 36),
                None,
                None,
                &mut scratch,
            ),
            DispatchAction::Continue
        );
        assert!(state.is_initialized());
        let r = sink.take_all();
        assert_eq!(r[0].error, 0);
        assert_eq!(r[0].payload.len(), 64);
        // time_gran == 1 at offset 24..28
        assert_eq!(
            u32::from_ne_bytes(r[0].payload[24..28].try_into().unwrap()),
            1
        );

        assert_eq!(
            dispatch_message(
                &state,
                &handler,
                ReplySink::Mock(sink.clone()),
                &make_init(4, 7, 36),
                None,
                None,
                &mut scratch,
            ),
            DispatchAction::Continue
        );
        assert_eq!(
            sink.take_all()[0].error,
            -FuseErrno::EIO.to_wire(Dialect::Linux)
        );

        // 4. BATCH_FORGET invokes forget() for every entry with no reply
        let mut bf = vec![0u8; 40 + 8 + 32];
        let bf_len = bf.len() as u32;
        bf[0..4].copy_from_slice(&bf_len.to_ne_bytes());
        bf[4..8].copy_from_slice(&(Opcode::BatchForget as u32).to_ne_bytes());
        bf[8..16].copy_from_slice(&5u64.to_ne_bytes());
        bf[40..44].copy_from_slice(&2u32.to_ne_bytes()); // count = 2
        bf[48..56].copy_from_slice(&10u64.to_ne_bytes()); // nodeid 10
        bf[56..64].copy_from_slice(&3u64.to_ne_bytes()); // nlookup 3
        bf[64..72].copy_from_slice(&20u64.to_ne_bytes()); // nodeid 20
        bf[72..80].copy_from_slice(&5u64.to_ne_bytes()); // nlookup 5
        assert_eq!(
            dispatch_message(
                &state,
                &handler,
                ReplySink::Mock(sink.clone()),
                &bf,
                None,
                None,
                &mut scratch,
            ),
            DispatchAction::Continue
        );
        assert!(sink.take_all().is_empty());
        assert_eq!(handler.forgotten_sum.load(Ordering::Relaxed), 3008);

        // 5. Handler panic is caught by catch_unwind, Reply* drop guard sends -EIO, worker survives
        let mut panic_lookup = vec![0u8; 40 + 2];
        let pl_len = panic_lookup.len() as u32;
        panic_lookup[0..4].copy_from_slice(&pl_len.to_ne_bytes());
        panic_lookup[4..8].copy_from_slice(&(Opcode::Lookup as u32).to_ne_bytes());
        panic_lookup[8..16].copy_from_slice(&6u64.to_ne_bytes());
        panic_lookup[24..28].copy_from_slice(&1000u32.to_ne_bytes());
        panic_lookup[40..42].copy_from_slice(b"a\0");
        assert_eq!(
            dispatch_message(
                &state,
                &handler,
                ReplySink::Mock(sink.clone()),
                &panic_lookup,
                None,
                None,
                &mut scratch,
            ),
            DispatchAction::Continue
        );
        let r = sink.take_all();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].unique, 6);
        assert_eq!(r[0].error, -FuseErrno::EIO.to_wire(Dialect::Linux));
    }
}

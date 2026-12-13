//! Linux FUSE3 (`/dev/fuse`, direct `mount(2)` / `fusermount3`, and `FUSE_DEV_IOC_CLONE`)
//! transport.

use std::ffi::{CString, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::dispatch::{DispatchAction, FuseHandler, SessionState, dispatch_message};
use crate::fs::DEFAULT_MAX_IO_BYTES;
use crate::platform::unmount_path;
use crate::reply::ReplySink;
use crate::transport::{escape_mount_option_value, resolve_mountpoint};
use crate::types::{MountOption, SessionAcl, SessionConfig};
use crate::wire::Dialect;

/// Linux `_IOR(229, 0, uint32_t)` (`FUSE_DEV_IOC_CLONE`).
const FUSE_DEV_IOC_CLONE: u32 = 0x8004_e500;

/// Minimum `/dev/fuse` read buffer size enforced by `fs/fuse/dev.c` (`FUSE_MIN_READ_BUFFER`).
const FUSE_MIN_READ_BUFFER: usize = 8192;

/// Extra header headroom added above `max_write` (`FUSE_BUFFER_HEADER_SIZE`).
const FUSE_BUFFER_HEADER_SIZE: usize = 4096;

/// Bounded wait in `Drop` for `/dev/fuse` `POLLERR` so lazy `umount -l` never hangs forever.
const LINUX_DROP_POLL_TIMEOUT_MS: i32 = 5_000;

/// Send a FUSE reply via `writev(2)` to the exact `/dev/fuse` fd that read the request.
///
/// Retries `EINTR` and treats `ENOENT` (interrupted/aborted request) as benign `Ok(())`.
pub(crate) fn writev_reply(fd: &OwnedFd, iovs: &[&[u8]]) -> io::Result<()> {
    debug_assert!(!iovs.is_empty() && iovs.len() <= 4);
    let mut c_iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 4];
    let count = iovs.len().min(4);
    for (dst, src) in c_iovs.iter_mut().zip(iovs.iter()).take(count) {
        dst.iov_base = src.as_ptr() as *mut c_void;
        dst.iov_len = src.len();
    }
    loop {
        // SAFETY: `fd` is a valid open `/dev/fuse` descriptor and `c_iovs[..count]` borrow live
        // slices for the duration of the syscall.
        let rc = unsafe { libc::writev(fd.as_raw_fd(), c_iovs.as_ptr(), count as libc::c_int) };
        if rc >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::ENOENT) => return Ok(()),
            _ => return Err(err),
        }
    }
}

struct ParsedLinuxMountOpts {
    source: String,
    subtype: Option<String>,
    ms_flags: libc::c_ulong,
    kernel_data_opts: Vec<String>,
    fusermount_opts: Vec<String>,
    auto_unmount: bool,
}

fn parse_linux_mount_options(options: &[MountOption], acl: SessionAcl) -> ParsedLinuxMountOpts {
    let mut source = "/dev/fuse".to_string();
    let mut subtype: Option<String> = None;
    let mut ms_flags: libc::c_ulong = 0;
    let mut kernel_data_opts = Vec::new();
    let mut fusermount_opts = Vec::new();
    let mut auto_unmount = false;
    let mut has_allow_other = false;

    for opt in options {
        match opt {
            MountOption::FSName(v) => {
                source = v.clone();
                fusermount_opts.push(format!("fsname={}", escape_mount_option_value(v)));
            }
            MountOption::Subtype(v) => {
                subtype = Some(v.clone());
                fusermount_opts.push(format!("subtype={}", escape_mount_option_value(v)));
            }
            MountOption::AutoUnmount => {
                auto_unmount = true;
                fusermount_opts.push("auto_unmount".into());
            }
            MountOption::DefaultPermissions => {
                kernel_data_opts.push("default_permissions".into());
                fusermount_opts.push("default_permissions".into());
            }
            MountOption::Dev => {
                ms_flags &= !libc::MS_NODEV;
                fusermount_opts.push("dev".into());
            }
            MountOption::NoDev => {
                ms_flags |= libc::MS_NODEV;
                fusermount_opts.push("nodev".into());
            }
            MountOption::Suid => {
                ms_flags &= !libc::MS_NOSUID;
                fusermount_opts.push("suid".into());
            }
            MountOption::NoSuid => {
                ms_flags |= libc::MS_NOSUID;
                fusermount_opts.push("nosuid".into());
            }
            MountOption::RO => {
                ms_flags |= libc::MS_RDONLY;
                fusermount_opts.push("ro".into());
            }
            MountOption::RW => {
                ms_flags &= !libc::MS_RDONLY;
                fusermount_opts.push("rw".into());
            }
            MountOption::Exec => {
                ms_flags &= !libc::MS_NOEXEC;
                fusermount_opts.push("exec".into());
            }
            MountOption::NoExec => {
                ms_flags |= libc::MS_NOEXEC;
                fusermount_opts.push("noexec".into());
            }
            MountOption::Atime => {
                ms_flags &= !libc::MS_NOATIME;
                fusermount_opts.push("atime".into());
            }
            MountOption::NoAtime => {
                ms_flags |= libc::MS_NOATIME;
                fusermount_opts.push("noatime".into());
            }
            MountOption::DirSync => {
                ms_flags |= libc::MS_DIRSYNC;
                fusermount_opts.push("dirsync".into());
            }
            MountOption::Sync => {
                ms_flags |= libc::MS_SYNCHRONOUS;
                fusermount_opts.push("sync".into());
            }
            MountOption::Async => {
                ms_flags &= !libc::MS_SYNCHRONOUS;
                fusermount_opts.push("async".into());
            }
            MountOption::CUSTOM(raw) => {
                if raw == "allow_other" {
                    has_allow_other = true;
                }
                let formatted = if let Some((k, v)) = raw.split_once('=') {
                    format!("{k}={}", escape_mount_option_value(v))
                } else {
                    raw.clone()
                };
                kernel_data_opts.push(formatted.clone());
                fusermount_opts.push(formatted);
            }
        }
    }

    if acl != SessionAcl::Owner && !has_allow_other {
        kernel_data_opts.push("allow_other".into());
        fusermount_opts.push("allow_other".into());
    }

    ParsedLinuxMountOpts {
        source,
        subtype,
        ms_flags,
        kernel_data_opts,
        fusermount_opts,
        auto_unmount,
    }
}

fn open_dev_fuse() -> io::Result<OwnedFd> {
    // SAFETY: `/dev/fuse` is a static NUL-terminated path; `O_CLOEXEC` prevents fd leaks.
    let raw = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn try_direct_mount(
    mountpoint: &Path,
    parsed: &ParsedLinuxMountOpts,
    uid: u32,
    gid: u32,
) -> io::Result<OwnedFd> {
    let dev_fd = open_dev_fuse()?;
    let c_mp = CString::new(mountpoint.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mountpoint has NUL byte"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_mp` is valid and `st` is writable.
    if unsafe { libc::stat(c_mp.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let rootmode = st.st_mode & libc::S_IFMT;
    let c_source = CString::new(parsed.source.as_str())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "fsname has NUL byte"))?;

    let mut data_parts = vec![
        format!("fd={}", dev_fd.as_raw_fd()),
        format!("rootmode={rootmode:o}"),
        format!("user_id={uid}"),
        format!("group_id={gid}"),
    ];
    data_parts.extend(parsed.kernel_data_opts.iter().cloned());

    let primary_fstype = match &parsed.subtype {
        Some(sub) => format!("fuse.{sub}"),
        None => "fuse".to_string(),
    };
    let c_fstype = CString::new(primary_fstype.as_str())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "subtype has NUL byte"))?;
    let c_data = CString::new(data_parts.join(","))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mount data has NUL byte"))?;

    // SAFETY: All C strings are NUL-terminated for the duration of `mount(2)`.
    let rc = unsafe {
        libc::mount(
            c_source.as_ptr(),
            c_mp.as_ptr(),
            c_fstype.as_ptr(),
            parsed.ms_flags,
            c_data.as_ptr().cast(),
        )
    };
    if rc == 0 {
        return Ok(dev_fd);
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENODEV)
        && let Some(sub) = &parsed.subtype
    {
        data_parts.push(format!("subtype={}", escape_mount_option_value(sub)));
        let c_fallback_data = CString::new(data_parts.join(",")).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "fallback mount data has NUL")
        })?;
        // SAFETY: Valid NUL-terminated strings.
        let rc2 = unsafe {
            libc::mount(
                c_source.as_ptr(),
                c_mp.as_ptr(),
                c"fuse".as_ptr(),
                parsed.ms_flags,
                c_fallback_data.as_ptr().cast(),
            )
        };
        if rc2 == 0 {
            return Ok(dev_fd);
        }
        return Err(io::Error::last_os_error());
    }

    Err(err)
}

/// Receive one `/dev/fuse` fd over `sock` using `SCM_RIGHTS` with strict alignment and
/// `MSG_CMSG_CLOEXEC` / `MSG_CTRUNC` hygiene.
fn recv_fuse_fd(sock: &OwnedFd) -> io::Result<OwnedFd> {
    #[repr(C, align(8))]
    struct AlignedCmsgBuf([u8; 64]);

    let mut data_byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data_byte.as_mut_ptr().cast(),
        iov_len: data_byte.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.0.len();

    let n = loop {
        // SAFETY: `sock` is valid and `msg` points to live aligned buffers.
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break rc;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    };

    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "fusermount closed control socket before sending /dev/fuse fd",
        ));
    }
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCM_RIGHTS control message truncated",
        ));
    }

    let mut received_fd: Option<OwnedFd> = None;
    // SAFETY: `msg` was populated by `recvmsg` using our aligned `cmsg_buf`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let header_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len >= header_len {
                    let payload_bytes = total_len - header_len;
                    let fd_count = payload_bytes / std::mem::size_of::<RawFd>();
                    for i in 0..fd_count {
                        let fd = std::ptr::read_unaligned(
                            data_ptr
                                .add(i * std::mem::size_of::<RawFd>())
                                .cast::<RawFd>(),
                        );
                        if fd >= 0 {
                            let owned = OwnedFd::from_raw_fd(fd);
                            if received_fd.is_none() {
                                received_fd = Some(owned);
                            } else {
                                drop(owned);
                            }
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    received_fd.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "fusermount did not pass a /dev/fuse file descriptor via SCM_RIGHTS",
        )
    })
}

fn mount_via_fusermount(
    mountpoint: &Path,
    parsed: &ParsedLinuxMountOpts,
) -> io::Result<(OwnedFd, Option<OwnedFd>)> {
    let mut last_err = None;
    for prog in ["fusermount3", "fusermount"] {
        let mut fds = [-1 as RawFd; 2];
        // SAFETY: `fds` is a valid 2-int array; `SOCK_CLOEXEC` avoids fd leaks in other threads.
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Both descriptors are freshly created by `socketpair`.
        let child_sock = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let parent_sock = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let child_raw = child_sock.as_raw_fd();

        let mut cmd = Command::new(prog);
        if !parsed.fusermount_opts.is_empty() {
            cmd.arg("-o").arg(parsed.fusermount_opts.join(","));
        }
        cmd.arg("--").arg(mountpoint);
        cmd.env("_FUSE_COMMFD", child_raw.to_string());
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::piped());

        // SAFETY: `fcntl(child_raw, F_SETFD, 0)` is async-signal-safe and clears `FD_CLOEXEC`
        // solely on the inherited `_FUSE_COMMFD` descriptor in the forked child.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(child_raw, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        };

        // Close parent's copy of child_sock so EOF is observed if fusermount exits without sending.
        drop(child_sock);

        let fd_res = recv_fuse_fd(&parent_sock);
        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(io::Error::other(format!(
                "{prog} exited with {}: {stderr}",
                output.status
            )));
        }

        let fuse_fd = fd_res?;
        let keep_sock = parsed.auto_unmount.then_some(parent_sock);
        return Ok((fuse_fd, keep_sock));
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "neither fusermount3 nor fusermount is available in PATH",
        )
    }))
}

fn mount_linux_dev_fuse(
    mountpoint: &Path,
    options: &[MountOption],
    acl: SessionAcl,
    uid: u32,
    gid: u32,
) -> io::Result<(OwnedFd, Option<OwnedFd>)> {
    let parsed = parse_linux_mount_options(options, acl);
    if uid == 0 && !parsed.auto_unmount {
        match try_direct_mount(mountpoint, &parsed, uid, gid) {
            Ok(fd) => return Ok((fd, None)),
            Err(err) if matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) => {}
            Err(err) => return Err(err),
        }
    }
    mount_via_fusermount(mountpoint, &parsed)
}

fn clone_worker_fd(master: &Arc<OwnedFd>) -> Arc<OwnedFd> {
    let cloned = match open_dev_fuse() {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!(
                "bottomless-fuse: failed to open /dev/fuse for FUSE_DEV_IOC_CLONE ({err}); \
                 sharing master fd across workers"
            );
            return Arc::clone(master);
        }
    };
    let mut master_raw: u32 = master.as_raw_fd() as u32;
    // SAFETY: `cloned` is a valid `/dev/fuse` fd and `master_raw` is a valid `u32` pointer
    // matching `_IOR(229, 0, uint32_t)`.
    let rc = unsafe {
        libc::ioctl(
            cloned.as_raw_fd(),
            FUSE_DEV_IOC_CLONE as libc::Ioctl,
            &mut master_raw,
        )
    };
    if rc == 0 {
        Arc::new(cloned)
    } else {
        let err = io::Error::last_os_error();
        eprintln!(
            "bottomless-fuse: FUSE_DEV_IOC_CLONE failed ({err}); sharing master fd across workers"
        );
        Arc::clone(master)
    }
}

fn poll_fd_dead(fd: &OwnedFd, timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLERR,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` is a valid 1-element `pollfd` array for an open descriptor.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        return (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0;
    }
}

/// Shared Linux teardown handle surviving `wait_or_shutdown`.
pub(crate) struct LinuxTeardown {
    mountpoint: PathBuf,
    master_fd: Arc<OwnedFd>,
    _auto_unmount_sock: Option<OwnedFd>,
    state: Arc<SessionState>,
}

impl LinuxTeardown {
    fn is_dead(&self) -> bool {
        poll_fd_dead(&self.master_fd, 0)
    }

    pub(crate) fn unmount_clean(&self) -> io::Result<()> {
        self.state.mark_shutting_down();
        if self.is_dead() {
            return Ok(());
        }
        unmount_path(&self.mountpoint).map_err(|e| io::Error::other(e.to_string()))
    }

    pub(crate) fn force_cleanup_on_drop(&self) {
        self.state.mark_shutting_down();
        if !self.is_dead() {
            let _ = unmount_path(&self.mountpoint);
        }
    }
}

pub(crate) struct LinuxSession {
    teardown: Arc<LinuxTeardown>,
    workers: Vec<JoinHandle<()>>,
}

impl LinuxSession {
    pub(crate) fn spawn<H: FuseHandler>(
        handler: H,
        mountpoint: &Path,
        config: &SessionConfig,
    ) -> io::Result<(Self, PathBuf, Arc<LinuxTeardown>)> {
        let canonical_mp = resolve_mountpoint(mountpoint)?;
        // SAFETY: `geteuid()` and `getegid()` are always safe.
        let mount_uid = unsafe { libc::geteuid() };
        let mount_gid = unsafe { libc::getegid() };

        let (master_raw_fd, auto_unmount_sock) = mount_linux_dev_fuse(
            &canonical_mp,
            &config.mount_options,
            config.acl,
            mount_uid,
            mount_gid,
        )?;
        let master_fd = Arc::new(master_raw_fd);
        let state = Arc::new(SessionState::new(
            Dialect::Linux,
            config.acl,
            mount_uid,
            DEFAULT_MAX_IO_BYTES,
        ));
        let handler = Arc::new(handler);
        let n_threads = config.n_threads.unwrap_or(4).max(1);

        let mut workers = Vec::with_capacity(n_threads);
        for idx in 0..n_threads {
            let worker_fd = if config.clone_fd && n_threads > 1 {
                clone_worker_fd(&master_fd)
            } else {
                Arc::clone(&master_fd)
            };
            let w_state = Arc::clone(&state);
            let w_handler = Arc::clone(&handler);
            let handle = thread::Builder::new()
                .name(format!("bottomless-fuse-{idx}"))
                .spawn(move || {
                    linux_worker_loop(w_state, w_handler, worker_fd);
                })?;
            workers.push(handle);
        }

        let teardown = Arc::new(LinuxTeardown {
            mountpoint: canonical_mp.clone(),
            master_fd,
            _auto_unmount_sock: auto_unmount_sock,
            state,
        });

        Ok((
            Self {
                teardown: Arc::clone(&teardown),
                workers,
            },
            canonical_mp,
            teardown,
        ))
    }

    pub(crate) fn negotiated_flags(&self) -> u32 {
        self.teardown.state.negotiated_flags()
    }

    pub(crate) fn join(mut self) -> io::Result<()> {
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
        Ok(())
    }

    pub(crate) fn unmount_and_join(mut self) -> io::Result<()> {
        self.teardown.unmount_clean()?;
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
        Ok(())
    }

    pub(crate) fn drop_cleanup(mut self) {
        self.teardown.force_cleanup_on_drop();
        // Bound join behind `poll(master_fd, POLLERR, 5s)` so a lazy `umount -l` or `EBUSY`
        // mount does not block `Drop` indefinitely in `read(/dev/fuse)`.
        if poll_fd_dead(&self.teardown.master_fd, LINUX_DROP_POLL_TIMEOUT_MS) {
            for w in self.workers.drain(..) {
                let _ = w.join();
            }
        }
    }
}

fn linux_worker_loop<H: FuseHandler>(
    state: Arc<SessionState>,
    handler: Arc<H>,
    worker_fd: Arc<OwnedFd>,
) {
    let initial_len =
        (DEFAULT_MAX_IO_BYTES as usize + FUSE_BUFFER_HEADER_SIZE).max(FUSE_MIN_READ_BUFFER);
    let mut read_buf = vec![0u8; initial_len];
    let mut scratch = Vec::new();

    loop {
        let needed =
            (state.max_write() as usize + FUSE_BUFFER_HEADER_SIZE).max(FUSE_MIN_READ_BUFFER);
        if read_buf.len() < needed {
            read_buf.resize(needed, 0);
        }

        // SAFETY: `worker_fd` is a valid open `/dev/fuse` fd and `read_buf` is writable.
        let n = unsafe {
            libc::read(
                worker_fd.as_raw_fd(),
                read_buf.as_mut_ptr().cast(),
                read_buf.len(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {
                    if state.is_shutting_down() {
                        break;
                    }
                    continue;
                }
                Some(libc::ENOENT) | Some(libc::EAGAIN) => continue,
                Some(libc::ENODEV) | Some(libc::ECONNABORTED) => break,
                _ => break,
            }
        }
        let n = n as usize;
        if n == 0 {
            break;
        }

        // Per-queue reply affinity: always reply on the exact cloned fd that read the request.
        let sink = ReplySink::LinuxFd(Arc::clone(&worker_fd));
        let action = dispatch_message(
            &state,
            &*handler,
            sink,
            &read_buf[..n],
            None,
            None,
            &mut scratch,
        );
        match action {
            DispatchAction::Continue => {}
            DispatchAction::InitFailed | DispatchAction::Destroy => {
                state.mark_shutting_down();
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_mount_options_separate_vfs_flags_from_fuse_kernel_data() {
        let opts = vec![
            MountOption::FSName("bottomless:work,1".into()),
            MountOption::Subtype("bottomless".into()),
            MountOption::DefaultPermissions,
            MountOption::NoDev,
            MountOption::NoSuid,
            MountOption::NoAtime,
            MountOption::RO,
        ];
        let parsed = parse_linux_mount_options(&opts, SessionAcl::Owner);
        assert_eq!(parsed.source, "bottomless:work,1");
        assert_eq!(parsed.subtype.as_deref(), Some("bottomless"));
        assert_ne!(parsed.ms_flags & libc::MS_NODEV, 0);
        assert_ne!(parsed.ms_flags & libc::MS_NOSUID, 0);
        assert_ne!(parsed.ms_flags & libc::MS_NOATIME, 0);
        assert_ne!(parsed.ms_flags & libc::MS_RDONLY, 0);
        assert_eq!(parsed.kernel_data_opts, vec!["default_permissions"]);
        assert!(
            parsed
                .fusermount_opts
                .contains(&r"fsname=bottomless:work\,1".to_string())
        );
        assert!(!parsed.kernel_data_opts.contains(&"allow_other".to_string()));

        let parsed_all = parse_linux_mount_options(&opts, SessionAcl::All);
        assert!(
            parsed_all
                .kernel_data_opts
                .contains(&"allow_other".to_string())
        );
        assert!(
            parsed_all
                .fusermount_opts
                .contains(&"allow_other".to_string())
        );
    }
}

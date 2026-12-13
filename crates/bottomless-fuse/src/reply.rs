//! Typed `Send + 'static` FUSE reply handles with drop-guard `-EIO` safety and
//! zero-copy macOS `FUSE_DARWIN_REPLY_BUF` (`fuse_reply_buf_out`) support.

use std::io;
use std::time::Duration;

use bottomless_core::vfs::{ByteRangeLockKind, StatFs};

use crate::types::{FopenFlags, FuseErrno, FuseFileAttr, FuseFileType};
use crate::wire::{
    Dialect, DirEntryList, DirEntryPlusList, FUSE_OUT_HEADER_SIZE, FUSE_REPLY_BUF_OUT_SIZE,
    encode_attr_out, encode_create_out, encode_entry_out, encode_getxattr_out, encode_lk_out,
    encode_open_out, encode_out_header, encode_reply_buf_out, encode_statfs_out, encode_write_out,
};

/// Closed transport sink for sending serialized FUSE replies.
#[derive(Clone)]
pub(crate) enum ReplySink {
    #[cfg(target_os = "linux")]
    LinuxFd(std::sync::Arc<std::os::fd::OwnedFd>),
    #[cfg(target_os = "macos")]
    MacOsChannel(std::sync::Arc<crate::transport::macos::MfChannel>),
    #[cfg(test)]
    Mock(std::sync::Arc<mock::MockSink>),
}

impl ReplySink {
    pub(crate) fn send_iov(&self, iovs: &[&[u8]]) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxFd(fd) => crate::transport::linux::writev_reply(fd, iovs),
            #[cfg(target_os = "macos")]
            Self::MacOsChannel(ch) => ch.send_iov(iovs),
            #[cfg(test)]
            Self::Mock(m) => m.record(iovs),
            #[cfg(all(not(target_os = "linux"), not(target_os = "macos"), not(test)))]
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FUSE reply sink unavailable on this platform",
            )),
        }
    }
}

/// Optional borrowed reply buffer owned by a retained macOS `MFMessageRef` (or test buffer).
///
/// The backing memory stays valid until this struct is dropped (strictly AFTER `send_iov`
/// completes).
pub(crate) enum ReplyBufOwner {
    #[cfg(target_os = "macos")]
    MacOs {
        _msg: crate::transport::macos::OwnedMfMessage,
        ptr: *mut u8,
        cap: usize,
    },
    #[cfg(test)]
    Mock(std::sync::Arc<parking_lot::Mutex<Vec<u8>>>),
}

// SAFETY: On macOS, `ptr` points into the transport-owned reply buffer of `msg`
// (`MFMessageRef`), which is uniquely owned by this `ReplyRead` instance and remains valid
// until `msg` is released on drop (strictly after `MFChannelSendMessage` returns).
#[cfg(target_os = "macos")]
unsafe impl Send for ReplyBufOwner {}

impl ReplyBufOwner {
    pub(crate) fn capacity(&self) -> usize {
        #[cfg(any(target_os = "macos", test))]
        match self {
            #[cfg(target_os = "macos")]
            Self::MacOs { cap, .. } => *cap,
            #[cfg(test)]
            Self::Mock(buf) => buf.lock().len(),
        }
        #[cfg(not(any(target_os = "macos", test)))]
        match *self {}
    }

    /// Copy `src` into the transport reply buffer. Caller must verify `src.len() <= self.capacity()`.
    pub(crate) fn copy_from_slice(&mut self, src: &[u8]) {
        if src.is_empty() {
            return;
        }
        #[cfg(any(target_os = "macos", test))]
        match self {
            #[cfg(target_os = "macos")]
            Self::MacOs { ptr, cap, .. } => {
                debug_assert!(src.len() <= *cap);
                debug_assert!(!ptr.is_null());
                // SAFETY: `ptr` is valid for `cap` writable bytes owned exclusively by this
                // `ReplyRead` until `_msg` drops, and `src` does not overlap `ptr`.
                unsafe {
                    std::ptr::copy_nonoverlapping(src.as_ptr(), *ptr, src.len());
                }
            }
            #[cfg(test)]
            Self::Mock(buf) => {
                let mut guard = buf.lock();
                guard[..src.len()].copy_from_slice(src);
            }
        }
        #[cfg(not(any(target_os = "macos", test)))]
        match *self {}
    }
}

struct ReplyInner {
    unique: u64,
    dialect: Dialect,
    sink: ReplySink,
}

/// Core unanswered-reply guard. Dropping without replying sends a 1-iovec `-EIO` reply so
/// panics or aborted async tasks never leave the kernel / FSKit hung until `daemon_timeout`.
pub(crate) struct ReplyRaw {
    inner: Option<ReplyInner>,
}

impl ReplyRaw {
    pub(crate) fn new(unique: u64, dialect: Dialect, sink: ReplySink) -> Self {
        Self {
            inner: Some(ReplyInner {
                unique,
                dialect,
                sink,
            }),
        }
    }

    pub(crate) fn unique(&self) -> u64 {
        self.inner.as_ref().map_or(0, |i| i.unique)
    }

    pub(crate) fn dialect(&self) -> Dialect {
        self.inner.as_ref().map_or(Dialect::host(), |i| i.dialect)
    }

    pub(crate) fn send_ok_payload(mut self, payload: &[u8]) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        let total_len = match u32::try_from(FUSE_OUT_HEADER_SIZE + payload.len()) {
            Ok(n) => n,
            Err(_) => {
                let hdr = encode_out_header(
                    FUSE_OUT_HEADER_SIZE as u32,
                    -FuseErrno::EIO.to_wire(inner.dialect),
                    inner.unique,
                );
                let _ = inner.sink.send_iov(&[&hdr]);
                return;
            }
        };
        let hdr = encode_out_header(total_len, 0, inner.unique);
        if payload.is_empty() {
            let _ = inner.sink.send_iov(&[&hdr]);
        } else {
            let _ = inner.sink.send_iov(&[&hdr, payload]);
        }
    }

    pub(crate) fn send_error(mut self, err: FuseErrno) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        let hdr = encode_out_header(
            FUSE_OUT_HEADER_SIZE as u32,
            -err.to_wire(inner.dialect),
            inner.unique,
        );
        let _ = inner.sink.send_iov(&[&hdr]);
    }
}

impl Drop for ReplyRaw {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let hdr = encode_out_header(
                FUSE_OUT_HEADER_SIZE as u32,
                -FuseErrno::EIO.to_wire(inner.dialect),
                inner.unique,
            );
            if let Err(err) = inner.sink.send_iov(&[&hdr]) {
                let raw = err.raw_os_error();
                let benign = raw == Some(libc::ENODEV) || raw == Some(libc::ENOENT);
                if !benign {
                    eprintln!(
                        "bottomless-fuse: dropped unanswered reply (unique={}), fallback -EIO failed: {err}",
                        inner.unique
                    );
                }
            }
        }
    }
}

/// Reply handle for `FUSE_READ`, supporting zero-copy writes directly into macOS
/// `MFMessageGetReplyBuffer` (`FUSE_DARWIN_REPLY_BUF`) or a worker-reused scratch buffer.
pub(crate) struct ReplyRead {
    raw: ReplyRaw,
    reply_buf: Option<ReplyBufOwner>,
    used_direct_reply_buf: bool,
}

impl ReplyRead {
    pub(crate) fn new(
        unique: u64,
        dialect: Dialect,
        sink: ReplySink,
        reply_buf: Option<ReplyBufOwner>,
    ) -> Self {
        Self {
            raw: ReplyRaw::new(unique, dialect, sink),
            reply_buf,
            used_direct_reply_buf: false,
        }
    }

    pub(crate) fn unique(&self) -> u64 {
        self.raw.unique()
    }

    /// Obtain a `&mut [u8]` slice of exact length `req_size` for inline `Vfs::try_read_inline_into`.
    ///
    /// Because this borrows `&mut self`, Rust's borrow checker statically guarantees the
    /// `ReplyRead` (and any retained `MFMessageRef`) cannot move or drop while the slice is live.
    pub(crate) fn inline_buf<'a>(
        &'a mut self,
        req_size: u32,
        scratch: &'a mut Vec<u8>,
    ) -> &'a mut [u8] {
        let len = req_size as usize;
        self.used_direct_reply_buf = false;

        #[cfg(target_os = "macos")]
        if let Some(ReplyBufOwner::MacOs { ptr, cap, .. }) = self.reply_buf.as_mut()
            && *cap >= len
        {
            self.used_direct_reply_buf = true;
            if len == 0 || ptr.is_null() {
                return &mut [];
            }
            // SAFETY: `ptr` is valid for `cap >= len` writable bytes exclusively owned by
            // `self` for lifetime `'a`. Zero-initializing before creating `&mut [u8]` ensures
            // initialized memory under Rust 2024 even if `MFMount` hands out uninit pages.
            unsafe {
                std::ptr::write_bytes(*ptr, 0, len);
                return std::slice::from_raw_parts_mut(*ptr, len);
            }
        }

        if scratch.len() < len {
            scratch.resize(len, 0);
        }
        &mut scratch[..len]
    }

    /// Complete an inline read that wrote `n` bytes into the slice returned by [`Self::inline_buf`].
    pub(crate) fn finish_inline(mut self, n: usize, scratch: &[u8]) {
        let Some(inner) = self.raw.inner.take() else {
            return;
        };
        let mut rb_opt = self.reply_buf.take();
        if let Some(ref mut rb) = rb_opt {
            if !self.used_direct_reply_buf {
                if n > rb.capacity() {
                    send_error_inner(&inner, FuseErrno::EIO);
                    drop(rb_opt);
                    return;
                }
                rb.copy_from_slice(&scratch[..n]);
            } else if n > rb.capacity() {
                send_error_inner(&inner, FuseErrno::EIO);
                drop(rb_opt);
                return;
            }
            send_reply_buf_out(&inner, n);
            // Explicitly drop `rb_opt` (`MFRelease`) strictly AFTER `send_iov` returns.
            drop(rb_opt);
        } else {
            send_inline_data(&inner, &scratch[..n]);
        }
    }

    /// Complete a read (typically a cold async `Hydrate` read on `remote_rt`) with `bytes`.
    pub(crate) fn data(mut self, bytes: &[u8]) {
        let Some(inner) = self.raw.inner.take() else {
            return;
        };
        let mut rb_opt = self.reply_buf.take();
        if let Some(ref mut rb) = rb_opt {
            if bytes.len() > rb.capacity() {
                send_error_inner(&inner, FuseErrno::EIO);
                drop(rb_opt);
                return;
            }
            rb.copy_from_slice(bytes);
            send_reply_buf_out(&inner, bytes.len());
            drop(rb_opt);
        } else {
            send_inline_data(&inner, bytes);
        }
    }

    /// Complete a read with an error (`-errno`), sending a 1-iovec header without `fuse_reply_buf_out`.
    pub(crate) fn error(mut self, err: FuseErrno) {
        let rb_opt = self.reply_buf.take();
        self.raw.send_error(err);
        drop(rb_opt);
    }
}

fn send_error_inner(inner: &ReplyInner, err: FuseErrno) {
    let hdr = encode_out_header(
        FUSE_OUT_HEADER_SIZE as u32,
        -err.to_wire(inner.dialect),
        inner.unique,
    );
    let _ = inner.sink.send_iov(&[&hdr]);
}

fn send_inline_data(inner: &ReplyInner, bytes: &[u8]) {
    let Ok(total_len) = u32::try_from(FUSE_OUT_HEADER_SIZE + bytes.len()) else {
        send_error_inner(inner, FuseErrno::EIO);
        return;
    };
    let hdr = encode_out_header(total_len, 0, inner.unique);
    if bytes.is_empty() {
        let _ = inner.sink.send_iov(&[&hdr]);
    } else {
        let _ = inner.sink.send_iov(&[&hdr, bytes]);
    }
}

fn send_reply_buf_out(inner: &ReplyInner, payload_len: usize) {
    let Ok(size_u32) = u32::try_from(payload_len) else {
        send_error_inner(inner, FuseErrno::EIO);
        return;
    };
    let hdr = encode_out_header(
        (FUSE_OUT_HEADER_SIZE + FUSE_REPLY_BUF_OUT_SIZE) as u32,
        0,
        inner.unique,
    );
    let out = encode_reply_buf_out(size_u32);
    let _ = inner.sink.send_iov(&[&hdr, &out]);
}

/// Empty (`error = 0`, 16-byte header) reply handle.
pub(crate) struct ReplyEmpty(ReplyRaw);

impl ReplyEmpty {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn ok(self) {
        self.0.send_ok_payload(&[]);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `fuse_entry_out` reply handle (`LOOKUP`, `MKDIR`, `LINK`, `SYMLINK`).
pub(crate) struct ReplyEntry(ReplyRaw);

impl ReplyEntry {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn entry_with_ttls(
        self,
        attr_ttl: Duration,
        entry_ttl: Duration,
        attr: &FuseFileAttr,
        generation: u64,
    ) {
        let buf = encode_entry_out(self.0.dialect(), attr_ttl, entry_ttl, attr, generation);
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `fuse_attr_out` reply handle (`GETATTR`, `SETATTR`).
pub(crate) struct ReplyAttr(ReplyRaw);

impl ReplyAttr {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn attr(self, attr_ttl: Duration, attr: &FuseFileAttr) {
        let buf = encode_attr_out(self.0.dialect(), attr_ttl, attr);
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `fuse_open_out` reply handle (`OPEN`, `OPENDIR`).
pub(crate) struct ReplyOpen(ReplyRaw);

impl ReplyOpen {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn opened(self, fh: u64, flags: FopenFlags) {
        let buf = encode_open_out(fh, flags, 0);
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `[fuse_entry_out | fuse_open_out]` reply handle (`CREATE`).
pub(crate) struct ReplyCreate(ReplyRaw);

impl ReplyCreate {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn created_with_ttls(
        self,
        attr_ttl: Duration,
        entry_ttl: Duration,
        attr: &FuseFileAttr,
        generation: u64,
        fh: u64,
        flags: FopenFlags,
    ) {
        let buf = encode_create_out(
            self.0.dialect(),
            attr_ttl,
            entry_ttl,
            attr,
            generation,
            fh,
            flags,
        );
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `fuse_write_out` reply handle (`WRITE`).
pub(crate) struct ReplyWrite(ReplyRaw);

impl ReplyWrite {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn written(self, size: u32) {
        let buf = encode_write_out(size);
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `fuse_statfs_out` reply handle (`STATFS`).
pub(crate) struct ReplyStatfs(ReplyRaw);

impl ReplyStatfs {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn statfs(self, stat: &StatFs) {
        let buf = encode_statfs_out(stat);
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// Inline byte-slice reply handle (`READLINK`).
pub(crate) struct ReplyData(ReplyRaw);

impl ReplyData {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn data(self, bytes: &[u8]) {
        self.0.send_ok_payload(bytes);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `GETXATTR` / `LISTXATTR` reply handle.
pub(crate) struct ReplyXattr(ReplyRaw);

impl ReplyXattr {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn size(self, size: u32) {
        let buf = encode_getxattr_out(size);
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn data(self, bytes: &[u8]) {
        self.0.send_ok_payload(bytes);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `fuse_lk_out` reply handle (`GETLK`).
pub(crate) struct ReplyLock(ReplyRaw);

impl ReplyLock {
    pub(crate) fn new(raw: ReplyRaw) -> Self {
        Self(raw)
    }

    pub(crate) fn locked(self, start: u64, end: u64, kind: ByteRangeLockKind, pid: u32) {
        let buf = encode_lk_out(self.0.dialect(), start, end, kind, pid);
        self.0.send_ok_payload(&buf);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.0.send_error(err);
    }
}

/// `FUSE_READDIR` reply handle.
pub(crate) struct ReplyDirectory {
    raw: ReplyRaw,
    list: DirEntryList,
}

impl ReplyDirectory {
    pub(crate) fn new(raw: ReplyRaw, max_size: usize) -> Self {
        Self {
            raw,
            list: DirEntryList::new(max_size),
        }
    }

    pub(crate) fn add(&mut self, ino: u64, offset: u64, kind: FuseFileType, name: &[u8]) -> bool {
        self.list.add(ino, offset, kind, name)
    }

    pub(crate) fn ok(self) {
        let bytes = self.list.into_bytes();
        self.raw.send_ok_payload(&bytes);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.raw.send_error(err);
    }
}

/// `FUSE_READDIRPLUS` reply handle.
pub(crate) struct ReplyDirectoryPlus {
    raw: ReplyRaw,
    list: DirEntryPlusList,
}

impl ReplyDirectoryPlus {
    pub(crate) fn new(raw: ReplyRaw, max_size: usize) -> Self {
        let dialect = raw.dialect();
        Self {
            raw,
            list: DirEntryPlusList::new(dialect, max_size),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_with_ttls(
        &mut self,
        ino: u64,
        offset: u64,
        name: &[u8],
        attr_ttl: Duration,
        entry_ttl: Duration,
        attr: &FuseFileAttr,
        generation: u64,
    ) -> bool {
        self.list
            .add(ino, offset, name, attr_ttl, entry_ttl, attr, generation)
    }

    pub(crate) fn ok(self) {
        let bytes = self.list.into_bytes();
        self.raw.send_ok_payload(&bytes);
    }

    pub(crate) fn error(self, err: FuseErrno) {
        self.raw.send_error(err);
    }
}

#[cfg(test)]
pub(crate) mod mock {
    use std::io;
    use std::sync::Arc;

    use parking_lot::{Condvar, Mutex};

    use super::*;

    /// Captured wire reply recorded by [`MockSink`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct RecordedReply {
        pub len: u32,
        pub error: i32,
        pub unique: u64,
        pub payload: Vec<u8>,
    }

    #[derive(Default)]
    pub(crate) struct MockSink {
        replies: Mutex<Vec<RecordedReply>>,
        cv: Condvar,
    }

    impl MockSink {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        pub(crate) fn record(&self, iovs: &[&[u8]]) -> io::Result<()> {
            let mut flat = Vec::new();
            for s in iovs {
                flat.extend_from_slice(s);
            }
            assert!(
                flat.len() >= FUSE_OUT_HEADER_SIZE,
                "FUSE reply shorter than 16 B header"
            );
            let len = u32::from_ne_bytes(flat[0..4].try_into().unwrap());
            let error = i32::from_ne_bytes(flat[4..8].try_into().unwrap());
            let unique = u64::from_ne_bytes(flat[8..16].try_into().unwrap());
            assert_eq!(
                len as usize,
                flat.len(),
                "fuse_out_header.len must match total iov bytes"
            );
            let mut guard = self.replies.lock();
            guard.push(RecordedReply {
                len,
                error,
                unique,
                payload: flat[16..].to_vec(),
            });
            self.cv.notify_all();
            Ok(())
        }

        pub(crate) fn take_all(&self) -> Vec<RecordedReply> {
            std::mem::take(&mut *self.replies.lock())
        }

        pub(crate) fn wait_for_count(&self, count: usize, timeout: Duration) -> Vec<RecordedReply> {
            let mut guard = self.replies.lock();
            let deadline = std::time::Instant::now() + timeout;
            while guard.len() < count {
                let res = self.cv.wait_until(&mut guard, deadline);
                if res.timed_out() {
                    break;
                }
            }
            std::mem::take(&mut *guard)
        }
    }

    #[test]
    fn dropped_unanswered_reply_sends_eio_automatically() {
        let sink = MockSink::new();
        {
            let _reply = ReplyEmpty::new(ReplyRaw::new(
                42,
                Dialect::Linux,
                ReplySink::Mock(sink.clone()),
            ));
        }
        let replies = sink.take_all();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].unique, 42);
        assert_eq!(replies[0].len, 16);
        assert_eq!(replies[0].error, -FuseErrno::EIO.to_wire(Dialect::Linux));
    }

    #[test]
    fn darwin_reply_buf_encodes_24_byte_reply_buf_out_and_handles_eof_overflow_and_errors() {
        // 1. Normal payload N > 0
        let sink = MockSink::new();
        let shared_buf = Arc::new(Mutex::new(vec![0u8; 16]));
        let reply = ReplyRead::new(
            7,
            Dialect::Darwin,
            ReplySink::Mock(sink.clone()),
            Some(ReplyBufOwner::Mock(shared_buf.clone())),
        );
        reply.data(b"hello");
        assert_eq!(&shared_buf.lock()[..5], b"hello");
        let r = sink.take_all();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].len, 24);
        assert_eq!(r[0].error, 0);
        assert_eq!(r[0].payload, encode_reply_buf_out(5));

        // 2. N == 0 EOF still sends 24 B [header, fuse_reply_buf_out { size: 0, padding: 0 }]
        let reply = ReplyRead::new(
            8,
            Dialect::Darwin,
            ReplySink::Mock(sink.clone()),
            Some(ReplyBufOwner::Mock(shared_buf.clone())),
        );
        reply.data(b"");
        let r = sink.take_all();
        assert_eq!(r[0].len, 24);
        assert_eq!(r[0].error, 0);
        assert_eq!(r[0].payload, encode_reply_buf_out(0));

        // 3. Payload > cap replies 1-iovec -EIO (16 B)
        let reply = ReplyRead::new(
            9,
            Dialect::Darwin,
            ReplySink::Mock(sink.clone()),
            Some(ReplyBufOwner::Mock(shared_buf.clone())),
        );
        reply.data(&[0xAB; 32]);
        let r = sink.take_all();
        assert_eq!(r[0].len, 16);
        assert_eq!(r[0].error, -FuseErrno::EIO.to_wire(Dialect::Darwin));
        assert!(r[0].payload.is_empty());

        // 4. Error sends 1-iovec header (16 B) without fuse_reply_buf_out
        let reply = ReplyRead::new(
            10,
            Dialect::Darwin,
            ReplySink::Mock(sink.clone()),
            Some(ReplyBufOwner::Mock(shared_buf)),
        );
        reply.error(FuseErrno::ENOENT);
        let r = sink.take_all();
        assert_eq!(r[0].len, 16);
        assert_eq!(r[0].error, -FuseErrno::ENOENT.to_wire(Dialect::Darwin));
        assert!(r[0].payload.is_empty());

        // 5. Fallback (cap == 0 / None) sends inline [header(16 + n), data]
        let reply = ReplyRead::new(11, Dialect::Darwin, ReplySink::Mock(sink.clone()), None);
        reply.data(b"inline");
        let r = sink.take_all();
        assert_eq!(r[0].len, 22);
        assert_eq!(r[0].error, 0);
        assert_eq!(r[0].payload, b"inline");
    }
}

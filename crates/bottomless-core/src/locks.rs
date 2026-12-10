//! Local advisory lock tables (`flock` and POSIX byte-range `fcntl` locks).

use std::collections::HashMap;

use parking_lot::{Condvar, Mutex};

use crate::vfs::{
    ByteRangeLock, ByteRangeLockKind, FileHandle, FlockKind, FlockOp, InodeId, LockOwner, VfsError,
};

#[derive(Debug, Clone, Copy)]
struct FlockEntry {
    fh: FileHandle,
    kind: FlockKind,
}

#[derive(Debug, Clone, Copy)]
struct PosixLockEntry {
    owner: LockOwner,
    start: u64,
    end: u64,
    kind: ByteRangeLockKind,
    pid: u32,
}

#[derive(Default)]
struct LockState {
    flocks: HashMap<InodeId, Vec<FlockEntry>>,
    /// Reverse index from `FileHandle` -> `InodeId` for O(1) cleanup on `release(fh)`.
    flock_handles: HashMap<FileHandle, InodeId>,
    posix: HashMap<InodeId, Vec<PosixLockEntry>>,
}

/// Concurrency-safe local advisory lock manager supporting BSD `flock` and
/// POSIX byte-range `fcntl` locks (`getlk`/`setlk`).
pub struct LockManager {
    state: Mutex<LockState>,
    cvar: Condvar,
}

impl std::fmt::Debug for LockManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockManager").finish_non_exhaustive()
    }
}

impl Default for LockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LockManager {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(LockState::default()),
            cvar: Condvar::new(),
        }
    }

    /// Acquire, upgrade/downgrade, or release a BSD `flock` lock on `inode` for `fh`.
    pub fn flock(&self, inode: InodeId, fh: FileHandle, op: FlockOp) -> Result<(), VfsError> {
        let mut state = self.state.lock();

        if op.kind == FlockKind::Unlock {
            if Self::remove_flock_locked(&mut state, inode, fh) {
                self.cvar.notify_all();
            }
            return Ok(());
        }

        loop {
            let conflict = state.flocks.get(&inode).is_some_and(|entries| {
                entries.iter().any(|e| {
                    e.fh != fh
                        && (op.kind == FlockKind::Exclusive || e.kind == FlockKind::Exclusive)
                })
            });

            if !conflict {
                let entries = state.flocks.entry(inode).or_default();
                if let Some(existing) = entries.iter_mut().find(|e| e.fh == fh) {
                    let downgraded =
                        existing.kind == FlockKind::Exclusive && op.kind == FlockKind::Shared;
                    existing.kind = op.kind;
                    if downgraded {
                        self.cvar.notify_all();
                    }
                } else {
                    entries.push(FlockEntry { fh, kind: op.kind });
                    state.flock_handles.insert(fh, inode);
                }
                return Ok(());
            }

            if op.non_blocking {
                return Err(VfsError::WouldBlock);
            }

            // BSD flock semantics: drop any prior lock held by this handle while
            // blocking on an upgrade so two shared holders upgrading cannot deadlock.
            if Self::remove_flock_locked(&mut state, inode, fh) {
                self.cvar.notify_all();
            }
            self.cvar.wait(&mut state);
        }
    }

    /// Release any `flock` held by `fh` (called automatically on `Vfs::release`).
    pub fn release_flock_handle(&self, fh: FileHandle) {
        let mut state = self.state.lock();
        if let Some(inode) = state.flock_handles.remove(&fh) {
            if let Some(entries) = state.flocks.get_mut(&inode) {
                entries.retain(|e| e.fh != fh);
                if entries.is_empty() {
                    state.flocks.remove(&inode);
                }
            }
            self.cvar.notify_all();
        }
    }

    /// Test whether a POSIX byte-range lock would conflict (`F_GETLK`).
    pub fn getlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
    ) -> Result<Option<ByteRangeLock>, VfsError> {
        if lock.start > lock.end {
            return Err(VfsError::InvalidArgument(
                "lock start offset exceeds end offset".into(),
            ));
        }
        if lock.kind == ByteRangeLockKind::Unlock {
            return Ok(None);
        }

        let state = self.state.lock();
        Ok(Self::find_posix_conflict(&state, inode, owner, lock))
    }

    /// Set or clear a POSIX byte-range lock (`F_SETLK` / `F_SETLKW`).
    pub fn setlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
        blocking: bool,
    ) -> Result<(), VfsError> {
        if lock.start > lock.end {
            return Err(VfsError::InvalidArgument(
                "lock start offset exceeds end offset".into(),
            ));
        }

        let mut state = self.state.lock();

        if lock.kind == ByteRangeLockKind::Unlock {
            if let Some(entries) = state.posix.get_mut(&inode) {
                let changed = Self::subtract_range(entries, owner, lock.start, lock.end);
                if entries.is_empty() {
                    state.posix.remove(&inode);
                }
                if changed {
                    self.cvar.notify_all();
                }
            }
            return Ok(());
        }

        loop {
            if Self::find_posix_conflict(&state, inode, owner, lock).is_none() {
                let entries = state.posix.entry(inode).or_default();
                Self::subtract_range(entries, owner, lock.start, lock.end);
                entries.push(PosixLockEntry {
                    owner,
                    start: lock.start,
                    end: lock.end,
                    kind: lock.kind,
                    pid: lock.pid,
                });
                Self::coalesce_owner_locks(entries, owner);
                // Notify waiters in case an exclusive range was downgraded to shared.
                self.cvar.notify_all();
                return Ok(());
            }

            if !blocking {
                return Err(VfsError::WouldBlock);
            }
            self.cvar.wait(&mut state);
        }
    }

    /// Release all POSIX byte-range locks held by `owner` on `inode`.
    pub fn release_posix_locks(&self, inode: InodeId, owner: LockOwner) {
        let mut state = self.state.lock();
        if let Some(entries) = state.posix.get_mut(&inode) {
            let before = entries.len();
            entries.retain(|e| e.owner != owner);
            let changed = entries.len() != before;
            if entries.is_empty() {
                state.posix.remove(&inode);
            }
            if changed {
                self.cvar.notify_all();
            }
        }
    }

    fn remove_flock_locked(state: &mut LockState, inode: InodeId, fh: FileHandle) -> bool {
        let mut removed = false;
        if let Some(entries) = state.flocks.get_mut(&inode) {
            let before = entries.len();
            entries.retain(|e| e.fh != fh);
            removed = entries.len() != before;
            if entries.is_empty() {
                state.flocks.remove(&inode);
            }
        }
        state.flock_handles.remove(&fh);
        removed
    }

    fn find_posix_conflict(
        state: &LockState,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
    ) -> Option<ByteRangeLock> {
        let entries = state.posix.get(&inode)?;
        for e in entries {
            if e.owner == owner {
                continue;
            }
            let overlaps = e.start <= lock.end && lock.start <= e.end;
            let incompatible =
                e.kind == ByteRangeLockKind::Exclusive || lock.kind == ByteRangeLockKind::Exclusive;
            if overlaps && incompatible {
                return Some(ByteRangeLock {
                    start: e.start,
                    end: e.end,
                    kind: e.kind,
                    pid: e.pid,
                });
            }
        }
        None
    }

    /// Remove or split all ranges owned by `owner` that overlap `[start, end]`.
    fn subtract_range(
        entries: &mut Vec<PosixLockEntry>,
        owner: LockOwner,
        start: u64,
        end: u64,
    ) -> bool {
        let mut changed = false;
        let mut next = Vec::with_capacity(entries.len() + 1);
        for e in entries.drain(..) {
            if e.owner != owner || e.end < start || e.start > end {
                next.push(e);
                continue;
            }
            changed = true;
            // Left remainder [e.start, start - 1]
            if e.start < start {
                next.push(PosixLockEntry {
                    end: start - 1,
                    ..e
                });
            }
            // Right remainder [end + 1, e.end]
            if e.end > end {
                next.push(PosixLockEntry {
                    start: end + 1,
                    ..e
                });
            }
        }
        *entries = next;
        changed
    }

    /// Sort and merge adjacent or overlapping locks belonging to `owner` with the same kind.
    fn coalesce_owner_locks(entries: &mut Vec<PosixLockEntry>, owner: LockOwner) {
        let mut others = Vec::with_capacity(entries.len());
        let mut mine = Vec::new();
        for e in entries.drain(..) {
            if e.owner == owner {
                mine.push(e);
            } else {
                others.push(e);
            }
        }
        mine.sort_by_key(|e| e.start);

        let mut merged: Vec<PosixLockEntry> = Vec::with_capacity(mine.len());
        for e in mine {
            if let Some(last) = merged.last_mut()
                && last.kind == e.kind
                && last.end.saturating_add(1) >= e.start
            {
                if e.end > last.end {
                    last.end = e.end;
                }
                continue;
            }
            merged.push(e);
        }

        others.extend(merged);
        *entries = others;
    }
}

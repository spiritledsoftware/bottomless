//! Concrete local POSIX `Vfs` engine backed by `meta.db`, 64-shard [`HotCache`],
//! and local advisory [`LockManager`].

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use parking_lot::RwLock;

use crate::clock::Clock;
use crate::hot_cache::HotCache;
use crate::locks::LockManager;
use crate::meta_store::{HandleHooks, MetaStore, WriteOp, WriteOutcome};
use crate::vfs::{
    ByteRangeLock, CasePolicy, DEFAULT_VIRTUAL_CAPACITY_BYTES, DirEntry, DirEntryPlus, FileAttr,
    FileHandle, FlockOp, INLINE_MAX_BYTES, InodeId, LockOwner, NodeKind, OpenFlags, OpenResult,
    PrincipalId, SetAttr, StatFs, VFS_BLOCK_SIZE, VFS_MAX_NAME_LEN, Vfs, VfsError, XattrFlags,
    fold_filename, validate_filename_bytes, validate_xattr_name,
};

#[derive(Debug, Clone, Copy)]
struct OpenHandleState {
    inode: InodeId,
    flags: OpenFlags,
}

#[derive(Default)]
struct HandleTable {
    next_fh: u64,
    handles: HashMap<FileHandle, OpenHandleState>,
    inode_counts: HashMap<InodeId, usize>,
    /// Inodes that reached `nlink == 0` while still open; swept when the final handle closes.
    pending_unlinks: HashSet<InodeId>,
    /// Inodes currently undergoing hard deletion inside the writer batch until after
    /// `COMMIT` + `HotCache` invalidation (or `ROLLBACK`).
    deleting_inodes: HashMap<InodeId, usize>,
}

impl HandleTable {
    /// Reserve an open reference on `inode` for `open()`, rejecting inodes that already
    /// have an in-flight hard deletion in the SQLite writer batch.
    fn reserve_for_open(&mut self, inode: InodeId) -> Result<(), VfsError> {
        if self.deleting_inodes.contains_key(&inode) {
            return Err(VfsError::NotFound);
        }
        *self.inode_counts.entry(inode).or_insert(0) += 1;
        Ok(())
    }

    /// Reserve an open reference on `inode` from the writer thread during `create`.
    fn reserve_on_create(&mut self, inode: InodeId) {
        *self.inode_counts.entry(inode).or_insert(0) += 1;
    }

    /// Promote an existing reservation on `inode` into a concrete [`FileHandle`].
    fn promote_reservation(&mut self, inode: InodeId, flags: OpenFlags) -> FileHandle {
        self.next_fh = self.next_fh.wrapping_add(1).max(1);
        let fh = FileHandle(self.next_fh);
        self.handles.insert(fh, OpenHandleState { inode, flags });
        fh
    }

    /// Release an unpromoted reservation; returns `true` if the inode must now be swept.
    fn release_reservation(&mut self, inode: InodeId) -> bool {
        if let Some(count) = self.inode_counts.get_mut(&inode) {
            *count -= 1;
            if *count == 0 {
                self.inode_counts.remove(&inode);
                return self.pending_unlinks.remove(&inode);
            }
            false
        } else {
            self.pending_unlinks.remove(&inode)
        }
    }

    fn get(&self, fh: FileHandle) -> Option<OpenHandleState> {
        self.handles.get(&fh).copied()
    }

    fn release(&mut self, fh: FileHandle) -> Option<(InodeId, bool)> {
        let state = self.handles.remove(&fh)?;
        let should_sweep = self.release_reservation(state.inode);
        Some((state.inode, should_sweep))
    }

    /// Atomically checks whether `inode` has open handles/reservations; if so, marks it for
    /// sweep on final close. Otherwise marks it as in-flight deleting until the writer batch
    /// finishes `COMMIT` + `HotCache` invalidation (or `ROLLBACK`).
    fn retain_if_open(&mut self, inode: InodeId) -> bool {
        if self.inode_counts.get(&inode).copied().unwrap_or(0) > 0 {
            self.pending_unlinks.insert(inode);
            true
        } else {
            *self.deleting_inodes.entry(inode).or_insert(0) += 1;
            false
        }
    }

    /// Clear one in-flight hard-deletion guard after `COMMIT` + cache invalidation (or rollback).
    fn finish_delete(&mut self, inode: InodeId) {
        if let Some(count) = self.deleting_inodes.get_mut(&inode) {
            *count -= 1;
            if *count == 0 {
                self.deleting_inodes.remove(&inode);
            }
        }
    }
}

/// Local POSIX VFS implementation for `bottomless-core`.
pub struct LocalVfs {
    meta: MetaStore,
    locks: LockManager,
    clock: Arc<dyn Clock>,
    handles: Arc<RwLock<HandleTable>>,
    virtual_capacity_bytes: u64,
}

impl std::fmt::Debug for LocalVfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVfs")
            .field("case_policy", &self.meta.case_policy())
            .finish_non_exhaustive()
    }
}

impl LocalVfs {
    /// Open a Volume's `meta.db` in `data_dir`, sweeping any orphaned `nlink == 0` inodes.
    pub fn open(data_dir: &Path, clock: Arc<dyn Clock>) -> Result<Self, VfsError> {
        let cache = Arc::new(HotCache::new());
        let handles = Arc::new(RwLock::new(HandleTable::default()));

        let h_retain = handles.clone();
        let h_finish_del = handles.clone();
        let h_reserve = handles.clone();
        let h_cancel = handles.clone();
        let handle_hooks = HandleHooks {
            retain_if_open: Arc::new(move |inode| h_retain.write().retain_if_open(inode)),
            finish_delete: Arc::new(move |inode| h_finish_del.write().finish_delete(inode)),
            reserve_on_create: Arc::new(move |inode| h_reserve.write().reserve_on_create(inode)),
            cancel_reservation: Arc::new(move |inode| {
                let _ = h_cancel.write().release_reservation(inode);
            }),
        };

        let meta = MetaStore::open(data_dir, cache, handle_hooks)?;
        Ok(Self {
            meta,
            locks: LockManager::new(),
            clock,
            handles,
            virtual_capacity_bytes: DEFAULT_VIRTUAL_CAPACITY_BYTES,
        })
    }

    pub const fn case_policy(&self) -> CasePolicy {
        self.meta.case_policy()
    }

    pub fn hot_cache(&self) -> &Arc<HotCache> {
        self.meta.cache()
    }

    pub fn commit_batches(&self) -> u64 {
        self.meta.commit_batches()
    }

    fn release_open_reservation(&self, inode: InodeId) {
        let should_sweep = self.handles.write().release_reservation(inode);
        if should_sweep {
            let _ = self.meta.submit(WriteOp::SweepIfUnlinked { inode });
        }
    }
}

impl Vfs for LocalVfs {
    fn statfs(&self) -> Result<StatFs, VfsError> {
        let bsize = u64::from(VFS_BLOCK_SIZE);
        let blocks = self.virtual_capacity_bytes / bsize;
        let used_files = self.meta.count_inodes()?;
        let max_files = u64::MAX / 2;
        Ok(StatFs {
            blocks,
            bfree: blocks,
            bavail: blocks,
            files: max_files,
            ffree: max_files.saturating_sub(used_files),
            bsize: VFS_BLOCK_SIZE,
            namelen: VFS_MAX_NAME_LEN,
            frsize: VFS_BLOCK_SIZE,
        })
    }

    fn lookup(&self, parent: InodeId, name: &[u8]) -> Result<FileAttr, VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let parent_entry = self.meta.get_inode(parent)?;
        if parent_entry.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }

        let folded = fold_filename(name_str, self.meta.case_policy());
        let (child_inode, _) = self
            .meta
            .lookup_dentry(parent, &folded)?
            .ok_or(VfsError::NotFound)?;
        Ok(self.meta.get_inode(child_inode)?.attr)
    }

    fn getattr(&self, inode: InodeId) -> Result<FileAttr, VfsError> {
        Ok(self.meta.get_inode(inode)?.attr)
    }

    fn setattr(&self, inode: InodeId, attr: SetAttr) -> Result<FileAttr, VfsError> {
        let now_ns = self.clock.now_ns();
        match self.meta.submit(WriteOp::SetAttr {
            inode,
            attr,
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => Ok(entry.attr),
            _ => Err(VfsError::Io("unexpected writer outcome for setattr".into())),
        }
    }

    fn readdir(&self, inode: InodeId, offset: u64) -> Result<Vec<DirEntry>, VfsError> {
        let dir = self.meta.get_inode(inode)?;
        if dir.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        self.meta.readdir(inode, offset)
    }

    fn readdirplus(&self, inode: InodeId, offset: u64) -> Result<Vec<DirEntryPlus>, VfsError> {
        let dir = self.meta.get_inode(inode)?;
        if dir.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        self.meta.readdirplus(inode, offset)
    }

    fn open(&self, inode: InodeId, flags: OpenFlags) -> Result<OpenResult, VfsError> {
        // Reserve an open-ref BEFORE reading metadata so a concurrent `unlink`/`rename`
        // cannot hard-delete `inode` while `open` is in flight, and fail fast if an
        // uncommited hard-deletion has already claimed `inode`.
        self.handles.write().reserve_for_open(inode)?;

        let result = (|| {
            let entry = self.meta.get_inode(inode)?;
            if entry.attr.nlink == 0 {
                return Err(VfsError::NotFound);
            }
            match entry.attr.kind {
                NodeKind::Directory => {
                    if flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::TRUNCATE) {
                        return Err(VfsError::IsDirectory);
                    }
                    Ok(entry.write_generation)
                }
                NodeKind::Symlink => {
                    if flags.contains(OpenFlags::TRUNCATE) {
                        return Err(VfsError::InvalidArgument(
                            "cannot truncate a symlink".into(),
                        ));
                    }
                    Ok(entry.write_generation)
                }
                NodeKind::RegularFile => {
                    if flags.contains(OpenFlags::TRUNCATE) {
                        let now_ns = self.clock.now_ns();
                        match self
                            .meta
                            .submit(WriteOp::TruncateOnOpen { inode, now_ns })?
                        {
                            WriteOutcome::Attr(updated) => Ok(updated.write_generation),
                            _ => Err(VfsError::Io(
                                "unexpected writer outcome for truncate_on_open".into(),
                            )),
                        }
                    } else {
                        Ok(entry.write_generation)
                    }
                }
            }
        })();

        match result {
            Ok(write_generation) => {
                let fh = self.handles.write().promote_reservation(inode, flags);
                self.locks.register_handle(fh);
                Ok(OpenResult {
                    fh,
                    write_generation,
                })
            }
            Err(err) => {
                self.release_open_reservation(inode);
                Err(err)
            }
        }
    }

    fn read(&self, fh: FileHandle, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let state = self.handles.read().get(fh).ok_or(VfsError::BadFileHandle)?;
        let entry = self.meta.get_inode(state.inode)?;
        match entry.attr.kind {
            NodeKind::RegularFile => {}
            NodeKind::Directory => return Err(VfsError::IsDirectory),
            NodeKind::Symlink => {
                return Err(VfsError::InvalidArgument("cannot read a symlink".into()));
            }
        }

        // DESIGN.md §9: allow reads on any valid open regular-file handle (including O_WRONLY)
        // to support Linux FUSE_WRITEBACK_CACHE read-modify-write page fills.
        let payload = self.meta.read_inline_payload(state.inode)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= payload.len() || size == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(size as usize).min(payload.len());
        Ok(payload[start..end].to_vec())
    }

    fn write(&self, fh: FileHandle, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        let state = self.handles.read().get(fh).ok_or(VfsError::BadFileHandle)?;
        if !state.flags.contains(OpenFlags::WRITE) && !state.flags.contains(OpenFlags::APPEND) {
            return Err(VfsError::BadFileHandle);
        }

        if data.is_empty() {
            let entry = self.meta.get_inode(state.inode)?;
            return match entry.attr.kind {
                NodeKind::RegularFile => Ok(0),
                NodeKind::Directory => Err(VfsError::IsDirectory),
                NodeKind::Symlink => Err(VfsError::InvalidArgument(
                    "cannot write to a symlink".into(),
                )),
            };
        }

        let append = state.flags.contains(OpenFlags::APPEND);
        if !append {
            let end = offset
                .checked_add(data.len() as u64)
                .ok_or(VfsError::FileTooLarge)?;
            if end > INLINE_MAX_BYTES as u64 {
                return Err(VfsError::FileTooLarge);
            }
        }

        let now_ns = self.clock.now_ns();
        match self.meta.submit(WriteOp::WriteInline {
            inode: state.inode,
            offset,
            append,
            data: data.to_vec(),
            now_ns,
        })? {
            WriteOutcome::Written(n) => Ok(n),
            _ => Err(VfsError::Io("unexpected writer outcome for write".into())),
        }
    }

    fn create(
        &self,
        parent: InodeId,
        name: &[u8],
        mode: u32,
        flags: OpenFlags,
        owner: PrincipalId,
    ) -> Result<(FileAttr, OpenResult), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        // `op_create` reserves the open-ref on the writer thread before any subsequent
        // `unlink`/`rename` can observe `open_count == 0`.
        let created = match self.meta.submit(WriteOp::Create {
            parent,
            name: name_str.to_owned(),
            mode,
            flags,
            owner,
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => entry,
            _ => return Err(VfsError::Io("unexpected writer outcome for create".into())),
        };

        let fh = self
            .handles
            .write()
            .promote_reservation(created.attr.inode, flags);
        self.locks.register_handle(fh);
        Ok((
            created.attr,
            OpenResult {
                fh,
                write_generation: created.write_generation,
            },
        ))
    }

    fn mkdir(
        &self,
        parent: InodeId,
        name: &[u8],
        mode: u32,
        owner: PrincipalId,
    ) -> Result<FileAttr, VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        match self.meta.submit(WriteOp::Mkdir {
            parent,
            name: name_str.to_owned(),
            mode,
            owner,
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => Ok(entry.attr),
            _ => Err(VfsError::Io("unexpected writer outcome for mkdir".into())),
        }
    }

    fn unlink(&self, parent: InodeId, name: &[u8]) -> Result<(), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        self.meta.submit(WriteOp::Unlink {
            parent,
            name: name_str.to_owned(),
            now_ns,
        })?;
        Ok(())
    }

    fn rmdir(&self, parent: InodeId, name: &[u8]) -> Result<(), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let now_ns = self.clock.now_ns();
        self.meta.submit(WriteOp::Rmdir {
            parent,
            name: name_str.to_owned(),
            now_ns,
        })?;
        Ok(())
    }

    fn rename(
        &self,
        parent: InodeId,
        name: &[u8],
        new_parent: InodeId,
        new_name: &[u8],
    ) -> Result<(), VfsError> {
        let name_str = validate_filename_bytes(name)?;
        let new_name_str = validate_filename_bytes(new_name)?;
        let now_ns = self.clock.now_ns();
        self.meta.submit(WriteOp::Rename {
            parent,
            name: name_str.to_owned(),
            new_parent,
            new_name: new_name_str.to_owned(),
            now_ns,
        })?;
        Ok(())
    }

    fn link(
        &self,
        inode: InodeId,
        new_parent: InodeId,
        new_name: &[u8],
    ) -> Result<FileAttr, VfsError> {
        let new_name_str = validate_filename_bytes(new_name)?;
        let now_ns = self.clock.now_ns();
        match self.meta.submit(WriteOp::Link {
            inode,
            new_parent,
            new_name: new_name_str.to_owned(),
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => Ok(entry.attr),
            _ => Err(VfsError::Io("unexpected writer outcome for link".into())),
        }
    }

    fn symlink(
        &self,
        parent: InodeId,
        name: &[u8],
        target: &[u8],
        owner: PrincipalId,
    ) -> Result<FileAttr, VfsError> {
        let name_str = validate_filename_bytes(name)?;
        if target.is_empty() || target.contains(&0) {
            return Err(VfsError::InvalidArgument(
                "symlink target must be non-empty and contain no NUL bytes".into(),
            ));
        }
        let now_ns = self.clock.now_ns();
        match self.meta.submit(WriteOp::Symlink {
            parent,
            name: name_str.to_owned(),
            target: target.to_vec(),
            owner,
            now_ns,
        })? {
            WriteOutcome::Attr(entry) => Ok(entry.attr),
            _ => Err(VfsError::Io("unexpected writer outcome for symlink".into())),
        }
    }

    fn readlink(&self, inode: InodeId) -> Result<Vec<u8>, VfsError> {
        let entry = self.meta.get_inode(inode)?;
        if entry.attr.kind != NodeKind::Symlink {
            return Err(VfsError::InvalidArgument("inode is not a symlink".into()));
        }
        self.meta.read_symlink(inode)
    }

    fn setxattr(
        &self,
        inode: InodeId,
        name: &[u8],
        value: &[u8],
        flags: XattrFlags,
    ) -> Result<(), VfsError> {
        let name_str = validate_xattr_name(name)?;
        let now_ns = self.clock.now_ns();
        self.meta.submit(WriteOp::SetXattr {
            inode,
            name: name_str.to_owned(),
            value: value.to_vec(),
            flags,
            now_ns,
        })?;
        Ok(())
    }

    fn getxattr(&self, inode: InodeId, name: &[u8]) -> Result<Vec<u8>, VfsError> {
        let name_str = validate_xattr_name(name)?;
        let _ = self.meta.get_inode(inode)?;
        self.meta.get_xattr(inode, name_str)
    }

    fn listxattr(&self, inode: InodeId) -> Result<Vec<String>, VfsError> {
        let _ = self.meta.get_inode(inode)?;
        self.meta.list_xattrs(inode)
    }

    fn removexattr(&self, inode: InodeId, name: &[u8]) -> Result<(), VfsError> {
        let name_str = validate_xattr_name(name)?;
        let now_ns = self.clock.now_ns();
        self.meta.submit(WriteOp::RemoveXattr {
            inode,
            name: name_str.to_owned(),
            now_ns,
        })?;
        Ok(())
    }

    fn flock(&self, fh: FileHandle, op: FlockOp) -> Result<(), VfsError> {
        let state = self.handles.read().get(fh).ok_or(VfsError::BadFileHandle)?;
        self.locks.flock(state.inode, fh, op)
    }

    fn getlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
    ) -> Result<Option<ByteRangeLock>, VfsError> {
        let _ = self.meta.get_inode(inode)?;
        self.locks.getlk(inode, owner, lock)
    }

    fn setlk(
        &self,
        inode: InodeId,
        owner: LockOwner,
        lock: ByteRangeLock,
        blocking: bool,
    ) -> Result<(), VfsError> {
        let _ = self.meta.get_inode(inode)?;
        self.locks.setlk(inode, owner, lock, blocking)
    }

    fn release_posix_locks(&self, inode: InodeId, owner: LockOwner) -> Result<(), VfsError> {
        self.locks.release_posix_locks(inode, owner);
        Ok(())
    }

    fn fsync(&self, fh: FileHandle, _datasync: bool) -> Result<(), VfsError> {
        let _ = self.handles.read().get(fh).ok_or(VfsError::BadFileHandle)?;
        self.meta.submit(WriteOp::FsyncWal)?;
        Ok(())
    }

    fn fsyncdir(&self, inode: InodeId, _datasync: bool) -> Result<(), VfsError> {
        let entry = self.meta.get_inode(inode)?;
        if entry.attr.kind != NodeKind::Directory {
            return Err(VfsError::NotDirectory);
        }
        self.meta.submit(WriteOp::FsyncWal)?;
        Ok(())
    }

    fn release(&self, fh: FileHandle) -> Result<(), VfsError> {
        let (inode, should_sweep) = self
            .handles
            .write()
            .release(fh)
            .ok_or(VfsError::BadFileHandle)?;
        self.locks.release_flock_handle(fh);

        if should_sweep {
            self.meta.submit(WriteOp::SweepIfUnlinked { inode })?;
        }
        Ok(())
    }
}

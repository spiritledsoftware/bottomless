import CBottomlessFSKit
import Foundation
import os

/// Thread-safe parent-inode map restricted exclusively to `NodeKind::Directory` entries.
///
/// Only `".."` synthesis during directory enumeration queries `parent(for:)`; regular files
/// and symlinks never need entries. Reclaimed directory inodes are evicted via `remove(inode:)`
/// (always preserving the root inode mapping `1 -> 1`) to prevent unbounded memory growth.
public final class DirectoryParentMap: @unchecked Sendable {
    private static let rootInode: UInt64 = 1

    private let lock: OSAllocatedUnfairLock<[UInt64: UInt64]>

    public init() {
        self.lock = OSAllocatedUnfairLock(initialState: [Self.rootInode: Self.rootInode])
    }

    /// Records `parent` for `child` only when `kind == BOTTOMLESS_NODE_DIRECTORY`.
    /// Regular files and symlinks are ignored.
    public func record(child: UInt64, kind: UInt8, parent: UInt64) {
        guard kind == UInt8(BOTTOMLESS_NODE_DIRECTORY), child != 0, parent != 0 else {
            return
        }
        lock.withLock { $0[child] = parent }
    }

    /// Returns the recorded parent inode for `inode`, defaulting to root (`1`).
    public func parent(for inode: UInt64) -> UInt64 {
        if inode == Self.rootInode {
            return Self.rootInode
        }
        return lock.withLock { $0[inode] ?? Self.rootInode }
    }

    /// Evicts `inode` on `reclaimItem` (never removing root `1`).
    public func remove(inode: UInt64) {
        guard inode != Self.rootInode else { return }
        lock.withLock { _ = $0.removeValue(forKey: inode) }
    }
}

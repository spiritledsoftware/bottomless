import CBottomlessFSKit
import Darwin
import Dispatch
import Foundation
import os

/// Pure-Swift mirror of `FSVolume.DataCacheMode` so `BottomlessFSKitCore`
/// remains testable without linking the live FSKit kernel runtime.
public enum DataCacheMode: Equatable, Sendable {
    case none
    case readWithCache
    case readWriteWithCache
}

/// Pure-Swift mirror of `FSVolume.KernelCacheCoherencyType`.
public enum CacheCoherencyType: Equatable, Sendable {
    case noCache
    case readCache
    case writeThrough
    case writeBack
}

/// Pure-Swift mirror of `FSVolume.KernelCacheCoherencyAction`.
public enum CacheCoherencyAction: Equatable, Sendable {
    case push
    case pushInvalidate
    case invalidate
    case update
    case revoke
}

/// 4-state per-item handle machine for FSKit V3 `WriteBack` deferred close (ADR-0010).
public enum FSItemHandleState: Equatable, Sendable {
    case closed
    case openRead(fh: UInt64)
    case openReadWrite(fh: UInt64)
    case drainingFence(fh: UInt64)

    public var fileHandle: UInt64? {
        switch self {
        case .closed:
            return nil
        case .openRead(let fh), .openReadWrite(let fh), .drainingFence(let fh):
            return fh
        }
    }
}

/// Result of a write operation through `VolumeBackend`.
public struct WriteResult: Equatable, Sendable {
    public let bytesWritten: UInt32
    public let attr: BottomlessFileAttr

    public init(bytesWritten: UInt32, attr: BottomlessFileAttr) {
        self.bytesWritten = bytesWritten
        self.attr = attr
    }

    public static func == (lhs: WriteResult, rhs: WriteResult) -> Bool {
        lhs.bytesWritten == rhs.bytesWritten
            && lhs.attr.inode == rhs.attr.inode
            && lhs.attr.size == rhs.attr.size
            && lhs.attr.mtime_ns == rhs.attr.mtime_ns
            && lhs.attr.generation == rhs.attr.generation
            && lhs.attr.mode == rhs.attr.mode
            && lhs.attr.nlink == rhs.attr.nlink
    }
}

/// Result of an open operation through `VolumeBackend`.
public struct OpenHandleResult: Equatable, Sendable {
    public let fh: UInt64
    public let writeGeneration: UInt64

    public init(fh: UInt64, writeGeneration: UInt64) {
        self.fh = fh
        self.writeGeneration = writeGeneration
    }
}

/// Typed POSIX `errno` wrapper conforming to `Error` for `Result` and FSKit `NSError` bridging.
public struct PosixErrno: Error, Equatable, Hashable, Sendable {
    public let code: Int32

    public init(_ code: Int32) {
        self.code = code
    }

    public var nsError: NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: nil)
    }
}

/// Seam over the Rust VFS handle and write calls so `WriteBackCoordinator`
/// is 100% unit-testable with a mock backend.
public protocol VolumeBackend: AnyObject {
    func open(inode: UInt64, openFlags: UInt32) -> Result<OpenHandleResult, PosixErrno>
    func release(fh: UInt64) -> Int32
    func downgradeReadonly(fh: UInt64) -> Int32
    func write(
        fh: UInt64,
        offset: UInt64,
        data: Data,
        preserveMtime: Bool
    ) -> Result<WriteResult, PosixErrno>
}

/// Seam over `FSVolume.setCacheState(for:cacheMode:coherencyType:action:)`.
/// Implementations MUST be called strictly outside all module-internal locks.
public protocol KernelCacheController: AnyObject, Sendable {
    func setCacheState(
        inode: UInt64,
        cacheMode: DataCacheMode,
        coherencyType: CacheCoherencyType,
        action: CacheCoherencyAction
    ) -> Int32
}

/// Per-inode record stored in `WriteBackCoordinator`.
public struct ItemRecord<ItemRef: Sendable>: Sendable {
    public let inode: UInt64
    public let item: ItemRef
    public var state: FSItemHandleState
    public var writeGeneration: UInt64

    public init(
        inode: UInt64,
        item: ItemRef,
        state: FSItemHandleState = .closed,
        writeGeneration: UInt64 = 0
    ) {
        self.inode = inode
        self.item = item
        self.state = state
        self.writeGeneration = writeGeneration
    }
}

/// Coordinates active items, the 4-state `WriteBack` handle machine, `tryReclaim`
/// lookup exclusion, in-flight read handle pinning, and lock-free kernel cache
/// push/invalidation/fencing sweeps.
///
/// Strict lock hierarchy (at most one shard per sharded table held at a time):
/// `opShardLocks[inode]` -> `tableShards[inode]` -> `writableInodesLock` -> `readerShards[fh]`.
/// No internal lock is ever held across `KernelCacheController.setCacheState(...)` or
/// `VolumeBackend` I/O calls.
public final class WriteBackCoordinator<ItemRef: Sendable>: @unchecked Sendable {
    private static var shardCount: Int { 64 }

    @inline(__always)
    private static func shardIndex(_ key: UInt64) -> Int {
        Int((key &* 0x9E37_79B9_7F4A_7C15) >> 58)
    }

    private struct TableShardState: Sendable {
        var table: [UInt64: ItemRecord<ItemRef>] = [:]
    }

    private struct ReaderShardState: Sendable {
        var activeReaders: [UInt64: Int] = [:]
        var deferredReleases: Set<UInt64> = []
    }

    private let opShardLocks: [NSLock]
    private let tableShards: [OSAllocatedUnfairLock<TableShardState>]
    private let writableInodesLock: OSAllocatedUnfairLock<Set<UInt64>>
    private let readerShards: [OSAllocatedUnfairLock<ReaderShardState>]
    private let backend: any VolumeBackend
    private weak var cacheController: (any KernelCacheController)?

    public init(
        backend: any VolumeBackend,
        cacheController: (any KernelCacheController)? = nil
    ) {
        self.opShardLocks = (0..<Self.shardCount).map { _ in NSLock() }
        self.tableShards = (0..<Self.shardCount).map { _ in
            OSAllocatedUnfairLock(initialState: TableShardState())
        }
        self.writableInodesLock = OSAllocatedUnfairLock(initialState: Set<UInt64>())
        self.readerShards = (0..<Self.shardCount).map { _ in
            OSAllocatedUnfairLock(initialState: ReaderShardState())
        }
        self.backend = backend
        self.cacheController = cacheController
    }

    /// Attaches or replaces the kernel cache controller after `FSVolume` initialization.
    public func attachCacheController(_ controller: any KernelCacheController) {
        self.cacheController = controller
    }

    /// Returns `true` if any internal item-table, writable-set, or reader-pin lock is currently held.
    /// Internal test helper for pre-existing lock-free callback assertions.
    var isTableLockHeld: Bool {
        for shard in tableShards {
            if (shard.withLockIfAvailable { _ in false } ?? true) {
                return true
            }
        }
        if (writableInodesLock.withLockIfAvailable { _ in false } ?? true) {
            return true
        }
        for shard in readerShards {
            if (shard.withLockIfAvailable { _ in false } ?? true) {
                return true
            }
        }
        return false
    }

    /// Inserts a new item or returns the already-tracked item for `inode`.
    public func getOrInsertItem(
        inode: UInt64,
        makeItem: () -> ItemRef
    ) -> ItemRef {
        tableShards[Self.shardIndex(inode)].withLockUnchecked { state in
            if let existing = state.table[inode] {
                return existing.item
            }
            let item = makeItem()
            state.table[inode] = ItemRecord(inode: inode, item: item)
            return item
        }
    }

    /// Returns the currently tracked item for `inode`, if any.
    public func item(for inode: UInt64) -> ItemRef? {
        tableShards[Self.shardIndex(inode)].withLock { $0.table[inode]?.item }
    }

    /// Returns the current handle state for `inode`, or `nil` if not tracked.
    func state(for inode: UInt64) -> FSItemHandleState? {
        tableShards[Self.shardIndex(inode)].withLock { $0.table[inode]?.state }
    }

    /// Pins the currently open handle for `inode` for an in-flight read (inline or async cold `Hydrate`).
    /// Every non-nil handle returned MUST be paired with exactly one call to `releaseReadHandle(fh:)`.
    public func acquireReadHandle(for inode: UInt64) -> UInt64? {
        tableShards[Self.shardIndex(inode)].withLock { state in
            guard let fh = state.table[inode]?.state.fileHandle else {
                return nil
            }
            readerShards[Self.shardIndex(fh)].withLock { readerState in
                readerState.activeReaders[fh, default: 0] += 1
            }
            return fh
        }
    }

    /// Releases a previously pinned read handle. If `upgradeItem`, `closeItem`, or `reclaim`
    /// superseded `fh` while readers were in flight, the last reader releases `fh` in `backend`
    /// strictly outside all internal locks.
    public func releaseReadHandle(fh: UInt64) {
        let shouldRelease: Bool = readerShards[Self.shardIndex(fh)].withLock { state in
            guard let count = state.activeReaders[fh], count > 0 else {
                return false
            }
            if count == 1 {
                state.activeReaders.removeValue(forKey: fh)
                return state.deferredReleases.remove(fh) != nil
            } else {
                state.activeReaders[fh] = count - 1
                return false
            }
        }
        if shouldRelease {
            _ = backend.release(fh: fh)
        }
    }

    /// Atomically runs `tryReclaim` under the inode's shard lock so concurrent `getOrInsertItem`
    /// lookups cannot return an item that is being reclaimed (ADR-0010).
    ///
    /// If `tryReclaim` returns `false`, the item remains intact in the table.
    /// If `tryReclaim` returns `true`, the item is removed and any lingering handle is released
    /// outside all internal locks (or deferred until active readers finish).
    @discardableResult
    public func reclaim(
        inode: UInt64,
        tryReclaim: (ItemRef) -> Bool
    ) -> Bool {
        var lingeringHandle: UInt64? = nil
        let reclaimed: Bool = tableShards[Self.shardIndex(inode)].withLockUnchecked { state in
            guard let record = state.table[inode] else {
                return false
            }
            let didReclaim = tryReclaim(record.item)
            if didReclaim {
                if case .openReadWrite = record.state {
                    writableInodesLock.withLock { _ = $0.remove(inode) }
                }
                if let fh = record.state.fileHandle {
                    lingeringHandle = scheduleRelease(fh: fh)
                }
                state.table.removeValue(forKey: inode)
            }
            return didReclaim
        }
        if let fh = lingeringHandle {
            _ = backend.release(fh: fh)
        }
        return reclaimed
    }

    /// Opens an item with 1:1 per-item handle tracking under FSKit V3 `FSVolumeDataCacheHandler`.
    ///
    /// - Rejects write opens with `EROFS` when `isFenced` is `true`.
    /// - Strips `BOTTOMLESS_OPEN_APPEND` on `WriteBack` opens (kernel flushes dirty pages at exact offsets).
    /// - Never opens duplicate handles on repeated opens of an already-open item.
    /// - Serializes per-inode transitions via `opShardLocks` so concurrent opens/upgrades/closes cannot race.
    /// - When promoting `.openRead` to `.openReadWrite`, opens the new RW handle BEFORE releasing
    ///   the old read handle so open-unlinked inodes never transiently drop to zero handles.
    public func openItem(
        inode: UInt64,
        wantWrite: Bool,
        requestedCacheMode: DataCacheMode = .readWriteWithCache,
        isFenced: Bool
    ) -> Result<CacheCoherencyType, PosixErrno> {
        if wantWrite && isFenced {
            return .failure(PosixErrno(EROFS))
        }

        let shardIdx = Self.shardIndex(inode)
        let shardLock = opShardLocks[shardIdx]
        shardLock.lock()
        defer { shardLock.unlock() }

        let currentState: FSItemHandleState? = tableShards[shardIdx].withLock { $0.table[inode]?.state }
        guard let state = currentState else {
            return .failure(PosixErrno(ENOENT))
        }

        switch state {
        case .closed:
            let openFlags: UInt32 = wantWrite
                ? (BOTTOMLESS_OPEN_READ | BOTTOMLESS_OPEN_WRITE)
                : BOTTOMLESS_OPEN_READ
            switch backend.open(inode: inode, openFlags: openFlags) {
            case .failure(let errno):
                return .failure(errno)
            case .success(let opened):
                let (outcome, handleToRelease): (Result<CacheCoherencyType, PosixErrno>, UInt64?) = tableShards[shardIdx].withLock { tableState in
                    guard var record = tableState.table[inode] else {
                        // Item was reclaimed while backend.open was running; release and report ENOENT.
                        return (.failure(PosixErrno(ENOENT)), opened.fh)
                    }
                    if record.state == .closed {
                        record.state = wantWrite
                            ? .openReadWrite(fh: opened.fh)
                            : .openRead(fh: opened.fh)
                        record.writeGeneration = opened.writeGeneration
                        tableState.table[inode] = record
                        if wantWrite {
                            writableInodesLock.withLock { _ = $0.insert(inode) }
                        }
                        return (
                            .success(
                                grantedCoherency(
                                    wantWrite: wantWrite,
                                    requestedCacheMode: requestedCacheMode,
                                    isFenced: isFenced
                                )
                            ),
                            nil
                        )
                    }
                    // Defensive fallback if state changed concurrently: release redundant handle
                    // and compute coherency strictly from the actual state.
                    switch record.state {
                    case .openReadWrite:
                        return (
                            .success(
                                grantedCoherency(
                                    wantWrite: true,
                                    requestedCacheMode: requestedCacheMode,
                                    isFenced: isFenced
                                )
                            ),
                            opened.fh
                        )
                    case .openRead:
                        if wantWrite {
                            return (.failure(PosixErrno(EAGAIN)), opened.fh)
                        }
                        return (
                            .success(
                                grantedCoherency(
                                    wantWrite: false,
                                    requestedCacheMode: requestedCacheMode,
                                    isFenced: isFenced
                                )
                            ),
                            opened.fh
                        )
                    case .drainingFence:
                        if wantWrite {
                            return (.failure(PosixErrno(EROFS)), opened.fh)
                        }
                        return (
                            .success(
                                grantedCoherency(
                                    wantWrite: false,
                                    requestedCacheMode: requestedCacheMode,
                                    isFenced: true
                                )
                            ),
                            opened.fh
                        )
                    case .closed:
                        return (.failure(PosixErrno(EIO)), opened.fh)
                    }
                }
                if let stale = handleToRelease {
                    _ = backend.release(fh: stale)
                }
                return outcome
            }

        case .openRead(let oldFh):
            if !wantWrite {
                return .success(
                    grantedCoherency(
                        wantWrite: false,
                        requestedCacheMode: requestedCacheMode,
                        isFenced: isFenced
                    )
                )
            }
            return promoteReadToReadWriteLocked(
                inode: inode,
                shardIdx: shardIdx,
                expectedOldFh: oldFh,
                requestedCacheMode: requestedCacheMode,
                isFenced: isFenced
            )

        case .openReadWrite:
            return .success(
                grantedCoherency(
                    wantWrite: true,
                    requestedCacheMode: requestedCacheMode,
                    isFenced: isFenced
                )
            )

        case .drainingFence:
            if wantWrite {
                return .failure(PosixErrno(EROFS))
            }
            return .success(
                grantedCoherency(
                    wantWrite: false,
                    requestedCacheMode: requestedCacheMode,
                    isFenced: true
                )
            )
        }
    }

    /// Upgrades an item's cache mode (e.g. `.openRead` -> `.openReadWrite`).
    /// Opens the new RW handle before releasing the old read handle so open-unlinked files stay alive.
    public func upgradeItem(
        inode: UInt64,
        wantWrite: Bool,
        requestedCacheMode: DataCacheMode = .readWriteWithCache,
        isFenced: Bool
    ) -> Result<CacheCoherencyType, PosixErrno> {
        if wantWrite && isFenced {
            return .failure(PosixErrno(EROFS))
        }
        return openItem(
            inode: inode,
            wantWrite: wantWrite,
            requestedCacheMode: requestedCacheMode,
            isFenced: isFenced
        )
    }

    /// Closes an item once after deferred kernel closing completes, transitioning any open state
    /// to `.closed` and releasing its single handle outside all internal locks (or deferring release
    /// until in-flight readers finish).
    public func closeItem(inode: UInt64) {
        let shardIdx = Self.shardIndex(inode)
        let shardLock = opShardLocks[shardIdx]
        shardLock.lock()
        defer { shardLock.unlock() }

        let handleToRelease: UInt64? = tableShards[shardIdx].withLock { state in
            guard var record = state.table[inode] else {
                return nil
            }
            if case .openReadWrite = record.state {
                writableInodesLock.withLock { _ = $0.remove(inode) }
            }
            let fh = record.state.fileHandle
            record.state = .closed
            state.table[inode] = record
            if let fh {
                return scheduleRelease(fh: fh)
            }
            return nil
        }
        if let fh = handleToRelease {
            _ = backend.release(fh: fh)
        }
    }

    /// Writes bytes for `inode`, permitting writes ONLY in `.openReadWrite` or `.drainingFence`
    /// and returning `EROFS` in `.openRead` or `.closed`.
    /// Always passes `preserveMtime = true` under `WriteBack` so deferred page flushes never
    /// clobber explicit `setAttributes(modifyTime)`.
    public func write(
        inode: UInt64,
        offset: UInt64,
        data: Data
    ) -> Result<WriteResult, PosixErrno> {
        let fhOrErr: Result<UInt64, PosixErrno> = tableShards[Self.shardIndex(inode)].withLock { state in
            guard let record = state.table[inode] else {
                return .failure(PosixErrno(EROFS))
            }
            switch record.state {
            case .openReadWrite(let fh):
                return .success(fh)
            case .drainingFence(let fh):
                // Permit in-flight kernel dirty-page flushes during fence drain.
                return .success(fh)
            case .openRead, .closed:
                return .failure(PosixErrno(EROFS))
            }
        }
        switch fhOrErr {
        case .failure(let errno):
            return .failure(errno)
        case .success(let fh):
            return backend.write(fh: fh, offset: offset, data: data, preserveMtime: true)
        }
    }

    /// Whether any inode currently holds an open read-write handle.
    public var hasWritableInodes: Bool {
        writableInodesLock.withLock { !$0.isEmpty }
    }

    /// Snapshots the active writable-inode set (O(active writable items), zero 64-shard scan),
    /// releases the lock, and fans dirty-page pushes out across up to 8 concurrent workers via
    /// `setCacheState(..., .readWriteWithCache, .writeBack, .push)` strictly outside all locks.
    @discardableResult
    public func pushAllDirtyCaches() -> Int32 {
        let writableInodes: [UInt64] = writableInodesLock.withLock { Array($0) }
        guard !writableInodes.isEmpty, let controller = cacheController else {
            return 0
        }
        if writableInodes.count == 1 {
            return controller.setCacheState(
                inode: writableInodes[0],
                cacheMode: .readWriteWithCache,
                coherencyType: .writeBack,
                action: .push
            )
        }
        let workerCount = min(Self.maxFlushWorkers, writableInodes.count)
        let group = DispatchGroup()
        let results = (0..<workerCount).map { _ in
            OSAllocatedUnfairLock<Int32>(initialState: 0)
        }
        let queue = DispatchQueue.global(qos: .userInitiated)
        for worker in 0..<workerCount {
            let slot = results[worker]
            group.enter()
            queue.async {
                var firstError: Int32 = 0
                var index = worker
                while index < writableInodes.count {
                    let rc = controller.setCacheState(
                        inode: writableInodes[index],
                        cacheMode: .readWriteWithCache,
                        coherencyType: .writeBack,
                        action: .push
                    )
                    if rc != 0 && firstError == 0 {
                        firstError = rc
                    }
                    index += workerCount
                }
                let workerError = firstError
                slot.withLock { $0 = workerError }
                group.leave()
            }
        }
        group.wait()
        for slot in results {
            let rc = slot.withLock { $0 }
            if rc != 0 {
                return rc
            }
        }
        return 0
    }

    private static var maxFlushWorkers: Int { 8 }

    /// Invalidates kernel page caches for explicitly evicted inodes using `.pushInvalidate`
    /// strictly outside all locks (never `.invalidate` on writable items).
    @discardableResult
    public func invalidateEvictedInodes(_ inodes: [UInt64]) -> Int32 {
        var targets: [(inode: UInt64, mode: DataCacheMode, coherency: CacheCoherencyType)] = []
        targets.reserveCapacity(inodes.count)
        for inode in inodes {
            let entry: (inode: UInt64, mode: DataCacheMode, coherency: CacheCoherencyType)? =
                tableShards[Self.shardIndex(inode)].withLock { state in
                    guard let record = state.table[inode] else {
                        return nil
                    }
                    switch record.state {
                    case .openReadWrite:
                        return (inode, .readWriteWithCache, .writeBack)
                    case .openRead, .drainingFence, .closed:
                        return (inode, .readWithCache, .readCache)
                    }
                }
            if let entry {
                targets.append(entry)
            }
        }
        guard let controller = cacheController else {
            return 0
        }
        var firstError: Int32 = 0
        for target in targets {
            let rc = controller.setCacheState(
                inode: target.inode,
                cacheMode: target.mode,
                coherencyType: target.coherency,
                action: .pushInvalidate
            )
            if rc != 0 && firstError == 0 {
                firstError = rc
            }
        }
        return firstError
    }

    /// Handles `Lease` fencing (ADR-0010):
    /// 1. Snapshots the active writable-inode set, then for each inode acquires its shard lock,
    ///    atomically transitions `.openReadWrite(fh) -> .drainingFence(fh)`, and removes it from `writableInodes`.
    /// 2. Outside all locks, calls `setCacheState(inode, .readWithCache, .readCache, .pushInvalidate)`
    ///    so the kernel flushes dirty pages and downgrades coherency without revoking local readability.
    /// 3. For each entry where `setCacheState` returned `0` or `ENOENT` (leaving entries with other flush
    ///    errors in `.drainingFence(fh)`), verifies it is still draining, calls `backend.downgradeReadonly(fh:)`
    ///    strictly OUTSIDE all locks, then transitions `.drainingFence(fh) -> .openRead(fh)`.
    public func handleLeaseFenced() {
        let candidates: [UInt64] = writableInodesLock.withLock { Array($0) }
        var draining: [(inode: UInt64, fh: UInt64)] = []
        draining.reserveCapacity(candidates.count)
        for inode in candidates {
            let maybeFh: UInt64? = tableShards[Self.shardIndex(inode)].withLock { state in
                guard var record = state.table[inode],
                      case .openReadWrite(let fh) = record.state else {
                    return nil
                }
                record.state = .drainingFence(fh: fh)
                state.table[inode] = record
                writableInodesLock.withLock { _ = $0.remove(inode) }
                return fh
            }
            if let fh = maybeFh {
                draining.append((inode, fh))
            }
        }

        var flushed: [(inode: UInt64, fh: UInt64)] = []
        if let controller = cacheController {
            for entry in draining {
                let rc = controller.setCacheState(
                    inode: entry.inode,
                    cacheMode: .readWithCache,
                    coherencyType: .readCache,
                    action: .pushInvalidate
                )
                if rc == 0 || rc == ENOENT {
                    flushed.append(entry)
                }
            }
        } else {
            flushed = draining
        }

        let toDowngrade: [(inode: UInt64, fh: UInt64)] = flushed.filter { entry in
            tableShards[Self.shardIndex(entry.inode)].withLock { state in
                state.table[entry.inode]?.state == .drainingFence(fh: entry.fh)
            }
        }

        var downgraded: [(inode: UInt64, fh: UInt64)] = []
        for entry in toDowngrade {
            let rc = backend.downgradeReadonly(fh: entry.fh)
            if rc == 0 || rc == EBADF {
                downgraded.append(entry)
            }
        }

        for entry in downgraded {
            tableShards[Self.shardIndex(entry.inode)].withLock { state in
                guard var record = state.table[entry.inode],
                      record.state == .drainingFence(fh: entry.fh) else {
                    return
                }
                record.state = .openRead(fh: entry.fh)
                state.table[entry.inode] = record
            }
        }
    }

    // MARK: - Private helpers

    private func scheduleRelease(fh: UInt64) -> UInt64? {
        readerShards[Self.shardIndex(fh)].withLock { state in
            if state.activeReaders[fh, default: 0] > 0 {
                state.deferredReleases.insert(fh)
                return nil
            }
            return fh
        }
    }

    /// Caller MUST hold `opShardLocks[shardIdx]`.
    private func promoteReadToReadWriteLocked(
        inode: UInt64,
        shardIdx: Int,
        expectedOldFh: UInt64,
        requestedCacheMode: DataCacheMode,
        isFenced: Bool
    ) -> Result<CacheCoherencyType, PosixErrno> {
        let rwFlags: UInt32 = BOTTOMLESS_OPEN_READ | BOTTOMLESS_OPEN_WRITE
        switch backend.open(inode: inode, openFlags: rwFlags) {
        case .failure(let errno):
            return .failure(errno)
        case .success(let opened):
            let (outcome, handleToRelease): (Result<CacheCoherencyType, PosixErrno>, UInt64?) = tableShards[shardIdx].withLock { state in
                guard var record = state.table[inode] else {
                    return (.failure(PosixErrno(ENOENT)), opened.fh)
                }
                if record.state == .openRead(fh: expectedOldFh) {
                    record.state = .openReadWrite(fh: opened.fh)
                    record.writeGeneration = opened.writeGeneration
                    state.table[inode] = record
                    writableInodesLock.withLock { _ = $0.insert(inode) }
                    let releaseFh = scheduleRelease(fh: expectedOldFh)
                    return (
                        .success(
                            grantedCoherency(
                                wantWrite: true,
                                requestedCacheMode: requestedCacheMode,
                                isFenced: isFenced
                            )
                        ),
                        releaseFh
                    )
                }
                switch record.state {
                case .openReadWrite:
                    return (
                        .success(
                            grantedCoherency(
                                wantWrite: true,
                                requestedCacheMode: requestedCacheMode,
                                isFenced: isFenced
                            )
                        ),
                        opened.fh
                    )
                case .drainingFence:
                    return (.failure(PosixErrno(EROFS)), opened.fh)
                case .openRead, .closed:
                    return (.failure(PosixErrno(EAGAIN)), opened.fh)
                }
            }
            if let fh = handleToRelease {
                _ = backend.release(fh: fh)
            }
            return outcome
        }
    }

    private func grantedCoherency(
        wantWrite: Bool,
        requestedCacheMode: DataCacheMode,
        isFenced: Bool
    ) -> CacheCoherencyType {
        switch requestedCacheMode {
        case .none:
            return .noCache
        case .readWithCache:
            return .readCache
        case .readWriteWithCache:
            if wantWrite && !isFenced {
                return .writeBack
            }
            return .readCache
        }
    }
}

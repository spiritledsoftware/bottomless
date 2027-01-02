@testable import BottomlessFSKitCore
import CBottomlessFSKit
import Darwin
import Foundation
import os
import Testing

// MARK: - Test Doubles

private final class MockVolumeBackend: VolumeBackend, @unchecked Sendable {
    enum Event: Equatable {
        case open(inode: UInt64, flags: UInt32, assignedFh: UInt64)
        case release(fh: UInt64)
        case downgradeReadonly(fh: UInt64)
    }

    private struct State {
        var nextFh: UInt64 = 100
        var activeHandles: [UInt64: (inode: UInt64, writable: Bool)] = [:]
        var events: [Event] = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    var onOpen: ((UInt64, UInt32) -> Void)?
    var onDowngradeReadonly: ((UInt64) -> Void)?

    var events: [Event] {
        state.withLock { $0.events }
    }

    var activeHandleCount: Int {
        state.withLock { $0.activeHandles.count }
    }

    func activeHandles(for inode: UInt64) -> [UInt64] {
        state.withLock { s in
            s.activeHandles.compactMap { $0.value.inode == inode ? $0.key : nil }
        }
    }

    func open(inode: UInt64, openFlags: UInt32) -> Result<OpenHandleResult, PosixErrno> {
        onOpen?(inode, openFlags)
        return state.withLock { s in
            let fh = s.nextFh
            s.nextFh += 1
            let writable = (openFlags & BOTTOMLESS_OPEN_WRITE) != 0
            s.activeHandles[fh] = (inode: inode, writable: writable)
            s.events.append(.open(inode: inode, flags: openFlags, assignedFh: fh))
            return .success(OpenHandleResult(fh: fh, writeGeneration: fh))
        }
    }

    func release(fh: UInt64) -> Int32 {
        state.withLock { s in
            s.activeHandles.removeValue(forKey: fh)
            s.events.append(.release(fh: fh))
            return 0
        }
    }

    func downgradeReadonly(fh: UInt64) -> Int32 {
        onDowngradeReadonly?(fh)
        return state.withLock { s in
            if var entry = s.activeHandles[fh] {
                entry.writable = false
                s.activeHandles[fh] = entry
            }
            s.events.append(.downgradeReadonly(fh: fh))
            return 0
        }
    }

    func write(
        fh: UInt64,
        offset: UInt64,
        data: Data,
        preserveMtime: Bool
    ) -> Result<WriteResult, PosixErrno> {
        state.withLock { s in
            guard let entry = s.activeHandles[fh] else {
                return .failure(PosixErrno(EBADF))
            }
            guard entry.writable else {
                return .failure(PosixErrno(EROFS))
            }
            var attr = BottomlessFileAttr()
            attr.inode = entry.inode
            attr.size = offset + UInt64(data.count)
            return .success(WriteResult(bytesWritten: UInt32(data.count), attr: attr))
        }
    }
}

private final class MockKernelCacheController: KernelCacheController, @unchecked Sendable {
    struct Call: Equatable {
        let inode: UInt64
        let cacheMode: DataCacheMode
        let coherencyType: CacheCoherencyType
        let action: CacheCoherencyAction
    }

    var onSetCacheState: ((Call) -> Int32)?

    func setCacheState(
        inode: UInt64,
        cacheMode: DataCacheMode,
        coherencyType: CacheCoherencyType,
        action: CacheCoherencyAction
    ) -> Int32 {
        let call = Call(
            inode: inode,
            cacheMode: cacheMode,
            coherencyType: coherencyType,
            action: action
        )
        return onSetCacheState?(call) ?? 0
    }
}

private final class ParallelFlushProbe: @unchecked Sendable {
    private let condition = NSCondition()
    private let targetConcurrency: Int
    private var active = 0
    private var peak = 0
    private var released = false
    private var timedOut = false
    private var sawHeldLock = false
    private var pushed: [UInt64] = []

    init(targetConcurrency: Int) {
        self.targetConcurrency = targetConcurrency
    }

    func record(inode: UInt64, coordinatorLockHeld: Bool) {
        condition.lock()
        if coordinatorLockHeld {
            sawHeldLock = true
        }
        active += 1
        peak = max(peak, active)
        pushed.append(inode)
        if active >= targetConcurrency && !released {
            released = true
            condition.broadcast()
        }
        let deadline = Date().addingTimeInterval(2.0)
        while !released {
            if !condition.wait(until: deadline) {
                timedOut = true
                released = true
                condition.broadcast()
                break
            }
        }
        condition.unlock()
        // Keep the overlap window open long enough to observe peak worker fan-out.
        Thread.sleep(forTimeInterval: 0.01)
        condition.lock()
        active -= 1
        condition.unlock()
    }

    func snapshot() -> (peak: Int, timedOut: Bool, sawHeldLock: Bool, pushed: [UInt64]) {
        condition.lock()
        defer { condition.unlock() }
        return (peak, timedOut, sawHeldLock, pushed)
    }
}

// MARK: - 1. 4-State Handle Machine Tests

@Suite("WriteBackCoordinator 4-state handle machine")
struct WriteBackHandleMachineTests {
    @Test("upgradeItem opens RW handle before releasing RO handle for open-unlinked safety")
    func upgradeOpensBeforeReleasing() {
        let backend = MockVolumeBackend()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend)
        _ = coordinator.getOrInsertItem(inode: 7) { 7 }

        let openRO = coordinator.openItem(inode: 7, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: false)
        #expect(openRO == .success(.readCache))

        let upgraded = coordinator.upgradeItem(inode: 7, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        #expect(upgraded == .success(.writeBack))
        #expect(coordinator.state(for: 7) == .openReadWrite(fh: 101))

        // Verify exact event ordering: open(RO=100), open(RW=101), release(100)
        // ensuring active handle count never dropped to 0 during upgrade.
        #expect(backend.events == [
            .open(inode: 7, flags: BOTTOMLESS_OPEN_READ, assignedFh: 100),
            .open(inode: 7, flags: BOTTOMLESS_OPEN_READ | BOTTOMLESS_OPEN_WRITE, assignedFh: 101),
            .release(fh: 100),
        ])
    }

    @Test("openItem and upgradeItem release newly opened handles when reclaimed mid-open")
    func openAndUpgradeReleaseHandlesOnConcurrentReclaim() {
        let backend = MockVolumeBackend()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend)

        // 1. Reclaim while openItem is inside backend.open -> returns ENOENT and releases handle.
        _ = coordinator.getOrInsertItem(inode: 11) { 11 }
        backend.onOpen = { inode, _ in
            if inode == 11 {
                _ = coordinator.reclaim(inode: 11) { _ in true }
            }
        }
        let openRes = coordinator.openItem(
            inode: 11,
            wantWrite: true,
            requestedCacheMode: .readWriteWithCache,
            isFenced: false
        )
        #expect(openRes == .failure(PosixErrno(ENOENT)))
        #expect(backend.activeHandleCount == 0)
        #expect(coordinator.hasWritableInodes == false)

        // 2. Reclaim + re-insert while upgradeItem is inside backend.open -> returns EAGAIN,
        //    leaves replacement item .closed, and releases both old and new handles.
        backend.onOpen = nil
        _ = coordinator.getOrInsertItem(inode: 12) { 12 }
        #expect(
            coordinator.openItem(
                inode: 12,
                wantWrite: false,
                requestedCacheMode: .readWithCache,
                isFenced: false
            ) == .success(.readCache)
        )
        backend.onOpen = { inode, flags in
            if inode == 12 && (flags & BOTTOMLESS_OPEN_WRITE) != 0 {
                _ = coordinator.reclaim(inode: 12) { _ in true }
                _ = coordinator.getOrInsertItem(inode: 12) { 12 }
            }
        }
        let upgradeRes = coordinator.upgradeItem(
            inode: 12,
            wantWrite: true,
            requestedCacheMode: .readWriteWithCache,
            isFenced: false
        )
        #expect(upgradeRes == .failure(PosixErrno(EAGAIN)))
        #expect(coordinator.state(for: 12) == .closed)
        #expect(backend.activeHandleCount == 0)
        #expect(coordinator.hasWritableInodes == false)
    }
}

// MARK: - 2. Reclaim vs Lookup Race Tests

@Suite("WriteBackCoordinator tryReclaim race prevention")
struct ReclaimTests {
    @Test("tryReclaim returning false preserves item; returning true removes it atomically")
    func tryReclaimPreserveAndRemove() {
        let backend = MockVolumeBackend()
        let coordinator = WriteBackCoordinator<String>(backend: backend)
        let item = coordinator.getOrInsertItem(inode: 55) { "item-55" }
        #expect(item == "item-55")
        _ = coordinator.openItem(inode: 55, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)

        // When tryReclaim returns false, lock MUST be held during callback and item stays intact.
        var lockHeldDuringReclaim = false
        let firstAttempt = coordinator.reclaim(inode: 55) { candidate in
            lockHeldDuringReclaim = coordinator.isTableLockHeld
            #expect(candidate == "item-55")
            return false
        }
        #expect(firstAttempt == false)
        #expect(lockHeldDuringReclaim == true)
        #expect(coordinator.item(for: 55) == "item-55")
        #expect(backend.activeHandleCount == 1)

        // When tryReclaim returns true, item is removed and any lingering handle is released.
        let secondAttempt = coordinator.reclaim(inode: 55) { _ in true }
        #expect(secondAttempt == true)
        #expect(coordinator.item(for: 55) == nil)
        #expect(backend.activeHandleCount == 0)
    }
}

// MARK: - 3. Lock-Free setCacheState Re-entrancy & Fencing Tests

@Suite("Lock-free setCacheState re-entrancy and Lease fencing")
struct CacheControlReentrancyTests {
    @Test("pushAllDirtyCaches calls setCacheState unlocked and handles re-entrant write without deadlock")
    func pushAllDirtyCachesReentrantWrite() {
        let backend = MockVolumeBackend()
        let controller = MockKernelCacheController()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend, cacheController: controller)
        _ = coordinator.getOrInsertItem(inode: 20) { 20 }
        _ = coordinator.openItem(inode: 20, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)

        var reentrantWriteSucceeded = false
        controller.onSetCacheState = { call in
            // Lock MUST NOT be held when calling into kernel cache control.
            #expect(coordinator.isTableLockHeld == false)
            #expect(call.action == .push)
            #expect(call.cacheMode == .readWriteWithCache)
            #expect(call.coherencyType == .writeBack)
            // Synchronously inject a re-entrant dirty-page flush from the kernel.
            let res = coordinator.write(inode: call.inode, offset: 0, data: Data("flushed".utf8))
            if case .success(let w) = res, w.bytesWritten == 7 {
                reentrantWriteSucceeded = true
            }
            return 0
        }

        let rc = coordinator.pushAllDirtyCaches()
        #expect(rc == 0)
        #expect(reentrantWriteSucceeded == true)
        #expect(coordinator.state(for: 20) == .openReadWrite(fh: 100))
    }

    @Test("pushAllDirtyCaches fans out unlocked workers bounded to 8 and pushes every writable inode once")
    func pushAllDirtyCachesParallelUnlockedWorkers() {
        let backend = MockVolumeBackend()
        let controller = MockKernelCacheController()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend, cacheController: controller)
        let inodeCount: UInt64 = 24
        for inode in UInt64(1)...inodeCount {
            _ = coordinator.getOrInsertItem(inode: inode) { inode }
            let opened = coordinator.openItem(
                inode: inode,
                wantWrite: true,
                requestedCacheMode: .readWriteWithCache,
                isFenced: false
            )
            #expect(opened == .success(.writeBack))
        }
        #expect(coordinator.hasWritableInodes == true)

        let probe = ParallelFlushProbe(targetConcurrency: 2)
        let checkLock = NSLock()
        controller.onSetCacheState = { call in
            #expect(call.cacheMode == .readWriteWithCache)
            #expect(call.coherencyType == .writeBack)
            #expect(call.action == .push)
            checkLock.lock()
            let held = coordinator.isTableLockHeld
            checkLock.unlock()
            probe.record(inode: call.inode, coordinatorLockHeld: held)
            return 0
        }

        #expect(coordinator.pushAllDirtyCaches() == 0)
        let snapshot = probe.snapshot()
        #expect(snapshot.timedOut == false)
        #expect(snapshot.sawHeldLock == false)
        #expect(snapshot.peak >= 2)
        #expect(snapshot.peak <= 8)
        #expect(snapshot.pushed.count == Int(inodeCount))
        #expect(Set(snapshot.pushed) == Set(UInt64(1)...inodeCount))
    }

    @Test("pushAllDirtyCaches skips empty writable sets without invoking cache controller")
    func pushAllDirtyCachesSkipsIdleWritableSet() {
        let backend = MockVolumeBackend()
        let controller = MockKernelCacheController()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend, cacheController: controller)
        var controllerCalls = 0
        controller.onSetCacheState = { _ in
            controllerCalls += 1
            return 0
        }

        #expect(coordinator.hasWritableInodes == false)
        #expect(coordinator.pushAllDirtyCaches() == 0)
        #expect(controllerCalls == 0)

        // Closed and read-only items do not populate the writable set.
        _ = coordinator.getOrInsertItem(inode: 1) { 1 }
        _ = coordinator.getOrInsertItem(inode: 2) { 2 }
        _ = coordinator.openItem(inode: 1, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: false)
        #expect(coordinator.hasWritableInodes == false)
        #expect(coordinator.pushAllDirtyCaches() == 0)
        #expect(controllerCalls == 0)

        // Opening RW then closing empties the writable set again.
        _ = coordinator.openItem(inode: 2, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        #expect(coordinator.hasWritableInodes == true)
        coordinator.closeItem(inode: 2)
        #expect(coordinator.hasWritableInodes == false)
        #expect(coordinator.pushAllDirtyCaches() == 0)
        #expect(controllerCalls == 0)
    }

    @Test("handleLeaseFenced drains dirty pages re-entrantly, downgrades handle, then rejects post-fence writes with EROFS")
    func leaseFenceDrainAndDowngrade() {
        let backend = MockVolumeBackend()
        let controller = MockKernelCacheController()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend, cacheController: controller)
        _ = coordinator.getOrInsertItem(inode: 30) { 30 }
        _ = coordinator.openItem(inode: 30, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)

        var stateDuringCallback: FSItemHandleState?
        var drainWriteSucceeded = false

        controller.onSetCacheState = { call in
            #expect(coordinator.isTableLockHeld == false)
            #expect(call.cacheMode == .readWithCache)
            #expect(call.coherencyType == .readCache)
            #expect(call.action == .pushInvalidate)

            stateDuringCallback = coordinator.state(for: call.inode)
            // Re-entrant write during DrainingFence MUST succeed!
            let res = coordinator.write(inode: call.inode, offset: 4096, data: Data("dirty".utf8))
            if case .success(let w) = res, w.bytesWritten == 5 {
                drainWriteSucceeded = true
            }
            return 0
        }

        coordinator.handleLeaseFenced()

        #expect(stateDuringCallback == .drainingFence(fh: 100))
        #expect(drainWriteSucceeded == true)
        // After fence completes, state is OpenRead and handle was downgraded readonly.
        #expect(coordinator.state(for: 30) == .openRead(fh: 100))
        #expect(backend.events.contains(.downgradeReadonly(fh: 100)))

        // Post-fence writes MUST fail with EROFS.
        let postFenceWrite = coordinator.write(inode: 30, offset: 0, data: Data("nope".utf8))
        #expect(postFenceWrite == .failure(PosixErrno(EROFS)))
    }
}

// MARK: - 4. PackedDirEntryDecoder, DirectoryEnumerator & DirectoryParentMap Tests

private func packTestDirEntries(_ items: [(cookie: UInt64, inode: UInt64, kind: UInt8, name: String)]) -> Data {
    var bytes = Data()
    let headerSize = MemoryLayout<BottomlessDirEntryHeader>.size
    for item in items {
        let nameData = Data(item.name.utf8)
        let unaligned = headerSize + nameData.count
        let stride = (unaligned + 7) & ~7
        var attr = BottomlessFileAttr()
        attr.inode = item.inode
        attr.kind = item.kind
        var hdr = BottomlessDirEntryHeader(
            cookie: item.cookie,
            attr: attr,
            name_len: UInt32(nameData.count),
            entry_stride: UInt32(stride)
        )
        withUnsafeBytes(of: &hdr) { bytes.append(contentsOf: $0) }
        bytes.append(nameData)
        let pad = stride - unaligned
        if pad > 0 {
            bytes.append(Data(repeating: 0, count: pad))
        }
    }
    return bytes
}

private func packTestLiteDirEntries(_ items: [(cookie: UInt64, inode: UInt64, kind: UInt8, name: String)]) -> Data {
    var bytes = Data()
    let headerSize = MemoryLayout<BottomlessDirEntryLiteHeader>.size
    for item in items {
        let nameData = Data(item.name.utf8)
        let unaligned = headerSize + nameData.count
        let stride = (unaligned + 7) & ~7
        var hdr = BottomlessDirEntryLiteHeader(
            cookie: item.cookie,
            inode: item.inode,
            name_len: UInt32(nameData.count),
            entry_stride: UInt32(stride),
            kind: item.kind,
            _pad: (0, 0, 0, 0, 0, 0, 0)
        )
        withUnsafeBytes(of: &hdr) { bytes.append(contentsOf: $0) }
        bytes.append(nameData)
        let pad = stride - unaligned
        if pad > 0 {
            bytes.append(Data(repeating: 0, count: pad))
        }
    }
    return bytes
}

@Suite("PackedDirEntryDecoder and streaming DirectoryEnumerator")
struct PackedDirEntryDecoderTests {
    @Test("PackedDirEntryDecoder.forEach decodes aligned entries, supports early stop, and rejects malformed buffers")
    func forEachDecodingAndEarlyStop() throws {
        let bytes = packTestDirEntries([
            (cookie: 1, inode: 10, kind: UInt8(BOTTOMLESS_NODE_REGULAR), name: "alpha.txt"),
            (cookie: 2, inode: 11, kind: UInt8(BOTTOMLESS_NODE_DIRECTORY), name: "beta"),
            (cookie: 3, inode: 12, kind: UInt8(BOTTOMLESS_NODE_SYMLINK), name: "gamma.lnk"),
        ])

        var visited: [(UInt64, UInt64, UInt8, String)] = []
        let stoppedAll = try bytes.withUnsafeBytes { raw in
            try PackedDirEntryDecoder.forEach(raw) { cookie, attr, nameRaw in
                let name = String(decoding: nameRaw, as: UTF8.self)
                visited.append((cookie, attr.inode, attr.kind, name))
                return true
            }
        }
        #expect(stoppedAll == false)
        #expect(visited.count == 3)
        #expect(visited[0] == (1, 10, UInt8(BOTTOMLESS_NODE_REGULAR), "alpha.txt"))
        #expect(visited[1] == (2, 11, UInt8(BOTTOMLESS_NODE_DIRECTORY), "beta"))
        #expect(visited[2] == (3, 12, UInt8(BOTTOMLESS_NODE_SYMLINK), "gamma.lnk"))

        // Early stop after entry 2 must NOT decode entry 3.
        var partial: [UInt64] = []
        let stoppedEarly = try bytes.withUnsafeBytes { raw in
            try PackedDirEntryDecoder.forEach(raw) { cookie, _, _ in
                partial.append(cookie)
                return partial.count < 2
            }
        }
        #expect(stoppedEarly == true)
        #expect(partial == [1, 2])

        // Compatibility `decode` still returns all entries.
        let decoded = try PackedDirEntryDecoder.decode(bytes)
        #expect(decoded.count == 3)
        #expect(decoded[0].nameString == "alpha.txt")

        // Truncated payload must throw.
        let truncated = Data(bytes.dropLast(4))
        #expect(throws: PackedDirEntryError.self) {
            _ = try truncated.withUnsafeBytes { raw in
                try PackedDirEntryDecoder.forEach(raw) { _, _, _ in true }
            }
        }
    }

    @Test("DirectoryEnumerator.streamPages streams bounded pages across packer refills with exact cookie continuity")
    func multiPageStreamingWithCookieResume() {
        // 25 entries with non-contiguous cookies (simulating unlinks) plus a defensive "." entry.
        var backing: [(cookie: UInt64, inode: UInt64, kind: UInt8, name: String)] = [
            (cookie: 1, inode: 1, kind: UInt8(BOTTOMLESS_NODE_DIRECTORY), name: "."),
        ]
        for i in 1...25 {
            let cookie = UInt64(i * 3)
            let kind: UInt8 = (i % 5 == 0) ? UInt8(BOTTOMLESS_NODE_DIRECTORY) : UInt8(BOTTOMLESS_NODE_REGULAR)
            backing.append((cookie: cookie, inode: UInt64(100 + i), kind: kind, name: "entry_\(i)"))
        }
        let expectedNames = (1...25).map { "entry_\($0)" }

        for includeDots in [true, false] {
            // Simulate kernel calling `enumerateDirectory` repeatedly where each packer accepts
            // at most 6 entries while each FFI fetch is bounded to `pageSize = 4` entries.
            var startCookie: UInt64 = includeDots ? 2 : 0
            var collected: [(UInt64, String)] = []
            var fetchCalls = 0

            while true {
                let vfsOffset = DirectoryEnumerator.initialVfsOffset(
                    startCookie: startCookie,
                    includeDots: includeDots
                )
                var packedThisCall = 0
                var lastNextCookie: UInt64? = nil

                let rc = DirectoryEnumerator.streamPages(
                    startOffset: vfsOffset,
                    pageSize: 4,
                    fetchPage: { offset, maxEntries, eof, consume in
                        fetchCalls += 1
                        #expect(maxEntries == 4)
                        let remaining = backing.filter { $0.cookie > offset }
                        let slice = Array(remaining.prefix(maxEntries))
                        eof = remaining.count <= maxEntries
                        let packed = packTestDirEntries(slice)
                        try packed.withUnsafeBytes { raw in
                            try consume(raw)
                        }
                        return 0
                    },
                    onEntry: { cookie, _, nameBytes in
                        if packedThisCall >= 6 {
                            return false
                        }
                        let name = String(decoding: nameBytes, as: UTF8.self)
                        let nextCookie = DirectoryEnumerator.nextFSCookie(
                            entryCookie: cookie,
                            includeDots: includeDots
                        )
                        collected.append((cookie, name))
                        packedThisCall += 1
                        lastNextCookie = nextCookie
                        return true
                    }
                )
                #expect(rc == 0)
                guard let resumeCookie = lastNextCookie else {
                    break
                }
                startCookie = resumeCookie
            }

            #expect(collected.map(\.1) == expectedNames)
            #expect(fetchCalls > 5)
        }

        // Exact-multiple directory (8 entries, pageSize 4) finishes in 2 calls when eof=true
        // (eliminating the extra 0-entry EOF round-trip) for both full and lite streams.
        let exact = (1...8).map {
            (cookie: UInt64($0), inode: UInt64(200 + $0), kind: UInt8(BOTTOMLESS_NODE_REGULAR), name: "f\($0)")
        }
        var seenExact: [String] = []
        var exactCalls = 0
        let rcExact = DirectoryEnumerator.streamPages(
            startOffset: 0,
            pageSize: 4,
            fetchPage: { offset, maxEntries, eof, consume in
                exactCalls += 1
                let remaining = exact.filter { $0.cookie > offset }
                let slice = Array(remaining.prefix(maxEntries))
                eof = remaining.count <= maxEntries
                let packed = packTestDirEntries(slice)
                try packed.withUnsafeBytes { raw in try consume(raw) }
                return 0
            },
            onEntry: { _, _, nameBytes in
                seenExact.append(String(decoding: nameBytes, as: UTF8.self))
                return true
            }
        )
        #expect(rcExact == 0)
        #expect(seenExact == (1...8).map { "f\($0)" })
        #expect(exactCalls == 2) // 4 (eof=false) + 4 (eof=true)

        var seenLite: [(UInt64, UInt64, UInt8, String)] = []
        var liteCalls = 0
        let rcLite = DirectoryEnumerator.streamLitePages(
            startOffset: 0,
            pageSize: 4,
            fetchPage: { offset, maxEntries, eof, consume in
                liteCalls += 1
                let remaining = exact.filter { $0.cookie > offset }
                let slice = Array(remaining.prefix(maxEntries))
                eof = remaining.count <= maxEntries
                let packed = packTestLiteDirEntries(slice)
                try packed.withUnsafeBytes { raw in try consume(raw) }
                return 0
            },
            onEntry: { cookie, inode, kind, nameBytes in
                seenLite.append((cookie, inode, kind, String(decoding: nameBytes, as: UTF8.self)))
                return true
            }
        )
        #expect(rcLite == 0)
        #expect(seenLite.map(\.3) == (1...8).map { "f\($0)" })
        #expect(seenLite.first?.1 == 201)
        #expect(liteCalls == 2)

        // Truncated lite payload must throw.
        let truncatedLite = Data(packTestLiteDirEntries(Array(exact.prefix(2))).dropLast(3))
        #expect(throws: PackedDirEntryError.self) {
            _ = try truncatedLite.withUnsafeBytes { raw in
                try PackedDirEntryDecoder.forEachLite(raw) { _, _, _, _ in true }
            }
        }

        // Backend errno propagates cleanly.
        let rcErr = DirectoryEnumerator.streamPages(
            startOffset: 0,
            pageSize: 4,
            fetchPage: { _, _, _, _ in ENOENT },
            onEntry: { _, _, _ in true }
        )
        #expect(rcErr == ENOENT)
    }
}

@Suite("XattrHintTracker and ActivateOptionsParser noxattr")
struct XattrHintAndOptionsTests {
    @Test("XattrHintTracker never clears mayHaveXattrs on stale refresh racing setXattr")
    func xattrHintRaceAndAbiFlag() {
        var rawAttr = BottomlessFileAttr()
        #expect(rawAttr.hasXattrs == false)
        rawAttr._pad.0 = UInt8(BOTTOMLESS_ATTR_FLAG_HAS_XATTRS)
        #expect(rawAttr.hasXattrs == true)

        let epoch = XattrWriteEpoch()
        let hint = XattrHintTracker(mayHaveXattrs: false)
        #expect(hint.mayHaveXattrs == false)

        // A lookup/getattr begins before setXattr starts.
        let beforeEpoch = epoch.current()
        hint.beginSetXattr()
        #expect(hint.mayHaveXattrs == true)

        // Stale refresh arriving while setXattr is still in flight MUST NOT clear mayHaveXattrs.
        hint.refresh(hasXattrs: false, observedAtEpoch: beforeEpoch)
        #expect(hint.mayHaveXattrs == true)

        // Complete setXattr -> bumps epoch.
        let afterEpoch = epoch.advance()
        hint.endSetXattr(completedAtEpoch: afterEpoch)
        #expect(hint.mayHaveXattrs == true)

        // Stale refresh captured before setXattr completed MUST STILL NOT clear mayHaveXattrs.
        hint.refresh(hasXattrs: false, observedAtEpoch: beforeEpoch)
        #expect(hint.mayHaveXattrs == true)

        // Fresh observation captured at/after completion cleanly clears mayHaveXattrs.
        hint.refresh(hasXattrs: false, observedAtEpoch: epoch.current())
        #expect(hint.mayHaveXattrs == false)

        // Stale-construct race across setXattr + reclaimItem:
        // T1 snapshots `staleEpoch` and reads `hasXattrs == false`; before T1 inserts a new item,
        // T2+T3 complete `setXattr` (advancing `epoch`) and `reclaimItem` evicts the old item.
        // Constructing the new tracker with `(mayHaveXattrs: true, initialEpoch: epoch.current())`
        // prevents T1's trailing `refresh(false, staleEpoch)` from clearing `mayHaveXattrs`.
        let staleEpoch = epoch.current()
        let firstItemHint = XattrHintTracker(mayHaveXattrs: true, initialEpoch: epoch.current())
        firstItemHint.beginSetXattr()
        firstItemHint.endSetXattr(completedAtEpoch: epoch.advance())
        // Reclaim evicts `firstItemHint`; T1 now constructs a fresh tracker and runs trailing refresh.
        let recreatedHint = XattrHintTracker(mayHaveXattrs: true, initialEpoch: epoch.current())
        recreatedHint.refresh(hasXattrs: false, observedAtEpoch: staleEpoch)
        #expect(recreatedHint.mayHaveXattrs == true)

        // When no setXattr advanced the epoch between snapshot and construction, trailing refresh
        // clears `mayHaveXattrs` to `false` immediately.
        let uncontestedEpoch = epoch.current()
        let freshItemHint = XattrHintTracker(mayHaveXattrs: true, initialEpoch: epoch.current())
        freshItemHint.refresh(hasXattrs: false, observedAtEpoch: uncontestedEpoch)
        #expect(freshItemHint.mayHaveXattrs == false)

        // Opt-in noxattr option parsing defaults to false and enables on `-o noxattr` / `--noxattr`.
        #expect(ActivateOptionsParser.parse(taskOptions: []).noXattr == false)
        #expect(ActivateOptionsParser.parse(taskOptions: ["-o", "noxattr"]).noXattr == true)
        #expect(ActivateOptionsParser.parse(taskOptions: ["--noxattr"]).noXattr == true)
        #expect(ActivateOptionsParser.parse(taskOptions: ["-o", "noxattr=0"]).noXattr == false)
    }
}

@Suite("DirectoryParentMap directory-only tracking and reclaim cleanup")
struct DirectoryParentMapTests {
    @Test("DirectoryParentMap tracks directories only, updates on rename, and resets to root on remove")
    func directoryOnlyTrackingRenameAndRemove() {
        let parentMap = DirectoryParentMap()

        // Root always resolves to itself.
        #expect(parentMap.parent(for: 1) == 1)

        // Recording under a non-root parent (10) stores directories only; regular files and symlinks are ignored.
        parentMap.record(child: 20, kind: UInt8(BOTTOMLESS_NODE_DIRECTORY), parent: 10)
        parentMap.record(child: 21, kind: UInt8(BOTTOMLESS_NODE_REGULAR), parent: 10)
        parentMap.record(child: 22, kind: UInt8(BOTTOMLESS_NODE_SYMLINK), parent: 10)

        #expect(parentMap.parent(for: 20) == 10)
        #expect(parentMap.parent(for: 21) == 1)
        #expect(parentMap.parent(for: 22) == 1)

        // Reparenting a directory updates its parent; non-directories remain untracked.
        parentMap.record(child: 20, kind: UInt8(BOTTOMLESS_NODE_DIRECTORY), parent: 30)
        parentMap.record(child: 21, kind: UInt8(BOTTOMLESS_NODE_REGULAR), parent: 30)
        #expect(parentMap.parent(for: 20) == 30)
        #expect(parentMap.parent(for: 21) == 1)

        // Removing a reclaimed directory resets its parent lookup to root (1); root itself is never removed.
        parentMap.remove(inode: 20)
        #expect(parentMap.parent(for: 20) == 1)

        parentMap.remove(inode: 1)
        #expect(parentMap.parent(for: 1) == 1)
    }
}

// MARK: - 5. Concurrency, In-Flight Read Pinning, and Fence Error Safety Tests

@Suite("WriteBackCoordinator concurrency, read-handle pinning, and fence error handling")
struct ConcurrencyAndFenceHardeningTests {
    @Test("Concurrent openItem (read vs write race) never returns .writeBack on an .openRead handle")
    func concurrentOpenItemReadVsWriteRace() async {
        for iteration in 0..<25 {
            let backend = MockVolumeBackend()
            let coordinator = WriteBackCoordinator<UInt64>(backend: backend)
            let inode = UInt64(1000 + iteration)
            _ = coordinator.getOrInsertItem(inode: inode) { inode }

            let results = await withTaskGroup(of: (Bool, Result<CacheCoherencyType, PosixErrno>).self) { group in
                group.addTask {
                    let res = coordinator.openItem(
                        inode: inode,
                        wantWrite: false,
                        requestedCacheMode: .readWithCache,
                        isFenced: false
                    )
                    return (false, res)
                }
                group.addTask {
                    let res = coordinator.openItem(
                        inode: inode,
                        wantWrite: true,
                        requestedCacheMode: .readWriteWithCache,
                        isFenced: false
                    )
                    return (true, res)
                }
                var collected: [(Bool, Result<CacheCoherencyType, PosixErrno>)] = []
                for await pair in group {
                    collected.append(pair)
                }
                return collected
            }

            // Because a writer participated, final state MUST be .openReadWrite with a single active handle,
            // and the write opener must have received .writeBack on a genuinely writable handle.
            let writeOutcome = results.first(where: { $0.0 == true })?.1
            #expect(writeOutcome == .success(.writeBack))
            if case .openReadWrite = coordinator.state(for: inode) {
                // Expected.
            } else {
                Issue.record("Expected .openReadWrite after concurrent read+write open, got \(String(describing: coordinator.state(for: inode)))")
            }
            #expect(backend.activeHandleCount == 1)
            // Verify a write succeeds (handle is truly writable, not .openRead).
            let writeCheck = coordinator.write(inode: inode, offset: 0, data: Data("ok".utf8))
            if case .failure(let err) = writeCheck {
                Issue.record("Write failed on handle granted .writeBack: \(err)")
            }
        }
    }

    @Test("In-flight acquireReadHandle + upgradeItem defers backend.release(oldFh) until releaseReadHandle runs")
    func inFlightReadHandleDeferredRelease() {
        let backend = MockVolumeBackend()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend)
        _ = coordinator.getOrInsertItem(inode: 77) { 77 }

        // Open read-only -> fh 100.
        let openRes = coordinator.openItem(inode: 77, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: false)
        #expect(openRes == .success(.readCache))
        #expect(coordinator.state(for: 77) == .openRead(fh: 100))

        // Pin fh 100 for an in-flight cold Hydrate read.
        let pinnedFh = coordinator.acquireReadHandle(for: 77)
        #expect(pinnedFh == 100)

        // Upgrade to read-write while read is still in flight -> opens fh 101, MUST NOT release fh 100 yet!
        let upRes = coordinator.upgradeItem(inode: 77, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        #expect(upRes == .success(.writeBack))
        #expect(coordinator.state(for: 77) == .openReadWrite(fh: 101))
        #expect(!backend.events.contains(.release(fh: 100)))
        #expect(backend.activeHandles(for: 77).contains(100))
        #expect(backend.activeHandles(for: 77).contains(101))

        // Once the in-flight cold read finishes and releases its pin, fh 100 is released cleanly.
        coordinator.releaseReadHandle(fh: 100)
        #expect(backend.events.contains(.release(fh: 100)))
        #expect(!backend.activeHandles(for: 77).contains(100))
        #expect(backend.activeHandles(for: 77) == [101])
    }

    @Test("handleLeaseFenced calls downgradeReadonly outside tableLock and keeps .drainingFence on non-ENOENT setCacheState error")
    func leaseFenceDowngradeOutsideLockAndErrorPreservation() {
        let backend = MockVolumeBackend()
        let controller = MockKernelCacheController()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend, cacheController: controller)

        _ = coordinator.getOrInsertItem(inode: 81) { 81 }
        _ = coordinator.openItem(inode: 81, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        _ = coordinator.getOrInsertItem(inode: 82) { 82 }
        _ = coordinator.openItem(inode: 82, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        _ = coordinator.getOrInsertItem(inode: 83) { 83 }
        _ = coordinator.openItem(inode: 83, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)

        let lockHeldAtDowngrade = OSAllocatedUnfairLock(initialState: false)
        backend.onDowngradeReadonly = { _ in
            if coordinator.isTableLockHeld {
                lockHeldAtDowngrade.withLock { $0 = true }
            }
        }

        // inode 81 -> 0 (ok), inode 82 -> ENOENT (ok), inode 83 -> EIO (flush error: must NOT downgrade!)
        controller.onSetCacheState = { call in
            switch call.inode {
            case 81: return 0
            case 82: return ENOENT
            case 83: return EIO
            default: return 0
            }
        }

        coordinator.handleLeaseFenced()

        #expect(lockHeldAtDowngrade.withLock { $0 } == false)
        #expect(coordinator.state(for: 81) == .openRead(fh: 100))
        #expect(coordinator.state(for: 82) == .openRead(fh: 101))
        #expect(coordinator.state(for: 83) == .drainingFence(fh: 102))
        #expect(backend.events.contains(.downgradeReadonly(fh: 100)))
        #expect(backend.events.contains(.downgradeReadonly(fh: 101)))
        #expect(!backend.events.contains(.downgradeReadonly(fh: 102)))
    }

    @Test("Sharded WriteBackCoordinator tracks active writableInodes accurately across >64 shards under concurrency")
    func shardedWritableInodesTrackingAndConcurrentSafety() async {
        let backend = MockVolumeBackend()
        let controller = MockKernelCacheController()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend, cacheController: controller)

        let pushed = OSAllocatedUnfairLock(initialState: [UInt64]())
        controller.onSetCacheState = { call in
            // Verify lock-freedom behaviorally via re-entrant coordinator calls during cache push/drain.
            let reentrantWrite = coordinator.write(
                inode: call.inode,
                offset: 0,
                data: Data("flush".utf8)
            )
            if case .failure(let err) = reentrantWrite {
                Issue.record("Unexpected re-entrant write error during \(call.action) on inode \(call.inode): \(err)")
            }
            if call.action == .push {
                pushed.withLock { $0.append(call.inode) }
            }
            return 0
        }

        // Populate 160 inodes across all 64 shards:
        // - inodes 1...80 opened RW
        // - inodes 81...120 opened RO
        // - inodes 121...160 left closed
        await withTaskGroup(of: Void.self) { group in
            for inode in UInt64(1)...UInt64(160) {
                group.addTask {
                    _ = coordinator.getOrInsertItem(inode: inode) { inode }
                    if inode <= 80 {
                        let res = coordinator.openItem(
                            inode: inode,
                            wantWrite: true,
                            requestedCacheMode: .readWriteWithCache,
                            isFenced: false
                        )
                        #expect(res == .success(.writeBack))
                        if let pinned = coordinator.acquireReadHandle(for: inode) {
                            coordinator.releaseReadHandle(fh: pinned)
                        }
                        let w = coordinator.write(inode: inode, offset: 0, data: Data("abc".utf8))
                        if case .failure(let err) = w {
                            Issue.record("Unexpected write error on inode \(inode): \(err)")
                        }
                    } else if inode <= 120 {
                        let res = coordinator.openItem(
                            inode: inode,
                            wantWrite: false,
                            requestedCacheMode: .readWithCache,
                            isFenced: false
                        )
                        #expect(res == .success(.readCache))
                    }
                }
            }
        }

        // Close half of the RW inodes (1...20) and reclaim another quarter (21...40).
        for inode in UInt64(1)...UInt64(20) {
            coordinator.closeItem(inode: inode)
        }
        for inode in UInt64(21)...UInt64(40) {
            #expect(coordinator.reclaim(inode: inode) { _ in true } == true)
        }

        // pushAllDirtyCaches must push EXACTLY the remaining active RW inodes (41...80).
        #expect(coordinator.pushAllDirtyCaches() == 0)
        let pushedSet = Set(pushed.withLock { $0 })
        #expect(pushedSet == Set(UInt64(41)...UInt64(80)))

        // Fencing drains and clears all remaining writable inodes; a follow-up push sees 0 inodes,
        // writes fail with EROFS, and open handles remain pinned & readable.
        coordinator.handleLeaseFenced()
        pushed.withLock { $0.removeAll() }
        #expect(coordinator.pushAllDirtyCaches() == 0)
        #expect(pushed.withLock { $0 }.isEmpty)
        for inode in UInt64(41)...UInt64(80) {
            #expect(
                coordinator.write(inode: inode, offset: 0, data: Data("post".utf8))
                    == .failure(PosixErrno(EROFS))
            )
            let pinnedFh = coordinator.acquireReadHandle(for: inode)
            #expect(pinnedFh != nil)
            if let pinnedFh {
                coordinator.releaseReadHandle(fh: pinnedFh)
            }
        }
    }

    @Test("DeterministicVolumeUUID derives stable RFC 9562 v8 container and Volume UUIDs")
    func deterministicVolumeUUIDStableAndDomainSeparated() {
        let volA = "550e8400-e29b-41d4-a716-446655440000"
        let volAUpper = "  550E8400-E29B-41D4-A716-446655440000 \n"
        let volB = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"

        let c1 = DeterministicVolumeUUID.containerUUID(volumeID: volA)
        let c2 = DeterministicVolumeUUID.containerUUID(volumeID: volAUpper)
        let v1 = DeterministicVolumeUUID.volumeUUID(volumeID: volA)
        let v2 = DeterministicVolumeUUID.volumeUUID(volumeID: volAUpper)
        let cB = DeterministicVolumeUUID.containerUUID(volumeID: volB)
        let vB = DeterministicVolumeUUID.volumeUUID(volumeID: volB)

        // Stable across remounts & case/whitespace normalization.
        #expect(c1 == c2)
        #expect(v1 == v2)
        // Domain-separated between container and Volume identifiers.
        #expect(c1 != v1)
        // Distinct across different Volume IDs.
        #expect(c1 != cB)
        #expect(v1 != vB)

        // RFC 9562 version 8 (0x80) and variant 1 (0x80) bits set.
        for derived in [c1, v1, cB, vB] {
            let b = derived.uuid
            #expect((b.6 & 0xF0) == 0x80)
            #expect((b.8 & 0xC0) == 0x80)
        }
    }
}

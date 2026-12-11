import BottomlessFSKitCore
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
        case write(fh: UInt64, offset: UInt64, byteCount: Int, preserveMtime: Bool)
    }

    private struct State {
        var nextFh: UInt64 = 100
        var activeHandles: [UInt64: (inode: UInt64, writable: Bool)] = [:]
        var events: [Event] = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    var onDowngradeReadonly: ((UInt64) -> Void)?
    var onOpen: ((UInt64, UInt32) -> Void)?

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
            s.events.append(.write(fh: fh, offset: offset, byteCount: data.count, preserveMtime: preserveMtime))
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

    private let callsLock = OSAllocatedUnfairLock(initialState: [Call]())
    var onSetCacheState: ((Call) -> Int32)?

    var calls: [Call] {
        callsLock.withLock { $0 }
    }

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
        callsLock.withLock { $0.append(call) }
        return onSetCacheState?(call) ?? 0
    }
}

// MARK: - 1. 4-State Handle Machine Tests

@Suite("WriteBackCoordinator 4-state handle machine")
struct WriteBackHandleMachineTests {
    @Test("Repeated opens never leak duplicate handles and close releases once")
    func repeatedOpenNoLeak() {
        let backend = MockVolumeBackend()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend)
        _ = coordinator.getOrInsertItem(inode: 42) { 42 }

        let first = coordinator.openItem(inode: 42, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: false)
        #expect(first == .success(.readCache))
        #expect(coordinator.state(for: 42) == .openRead(fh: 100))
        #expect(backend.activeHandleCount == 1)

        // Repeated read open reuses the single handle.
        let second = coordinator.openItem(inode: 42, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: false)
        #expect(second == .success(.readCache))
        #expect(coordinator.state(for: 42) == .openRead(fh: 100))
        #expect(backend.activeHandleCount == 1)

        // Repeated write open after promotion reuses the single RW handle.
        let third = coordinator.openItem(inode: 42, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        #expect(third == .success(.writeBack))
        #expect(coordinator.state(for: 42) == .openReadWrite(fh: 101))
        #expect(backend.activeHandleCount == 1)

        let fourth = coordinator.openItem(inode: 42, wantWrite: false, requestedCacheMode: .readWriteWithCache, isFenced: false)
        #expect(fourth == .success(.writeBack))
        #expect(coordinator.state(for: 42) == .openReadWrite(fh: 101))
        #expect(backend.activeHandleCount == 1)

        // Deferred close releases once.
        coordinator.closeItem(inode: 42)
        #expect(coordinator.state(for: 42) == .closed)
        #expect(backend.activeHandleCount == 0)

        // Redundant close is a no-op.
        coordinator.closeItem(inode: 42)
        #expect(backend.activeHandleCount == 0)
    }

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

    @Test("Write opens and upgrades are rejected with EROFS when fenced")
    func fencedRejectsWriteOpenAndUpgrade() {
        let backend = MockVolumeBackend()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend)
        _ = coordinator.getOrInsertItem(inode: 9) { 9 }

        let writeOpen = coordinator.openItem(inode: 9, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: true)
        #expect(writeOpen == .failure(PosixErrno(EROFS)))
        #expect(coordinator.state(for: 9) == .closed)

        let readOpen = coordinator.openItem(inode: 9, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: true)
        #expect(readOpen == .success(.readCache))

        let upgrade = coordinator.upgradeItem(inode: 9, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: true)
        #expect(upgrade == .failure(PosixErrno(EROFS)))
        #expect(coordinator.state(for: 9) == .openRead(fh: 100))
    }

    @Test("WriteBack write passes preserveMtime=true and rejects writes on openRead/closed")
    func writePreserveMtimeAndStateGuards() {
        let backend = MockVolumeBackend()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend)
        _ = coordinator.getOrInsertItem(inode: 11) { 11 }

        // Closed -> EROFS
        #expect(coordinator.write(inode: 11, offset: 0, data: Data("a".utf8)) == .failure(PosixErrno(EROFS)))

        // OpenRead -> EROFS
        _ = coordinator.openItem(inode: 11, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: false)
        #expect(coordinator.write(inode: 11, offset: 0, data: Data("a".utf8)) == .failure(PosixErrno(EROFS)))

        // OpenReadWrite -> succeeds with preserveMtime = true
        _ = coordinator.upgradeItem(inode: 11, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        let writeRes = coordinator.write(inode: 11, offset: 16, data: Data("hello".utf8))
        switch writeRes {
        case .success(let res):
            #expect(res.bytesWritten == 5)
        case .failure(let err):
            Issue.record("Unexpected write failure: \(err)")
        }

        let writeEvents = backend.events.filter {
            if case .write = $0 { return true }
            return false
        }
        #expect(writeEvents == [
            .write(fh: 101, offset: 16, byteCount: 5, preserveMtime: true),
        ])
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

    @Test("Explicit Evict uses pushInvalidate outside locks and never raw invalidate")
    func evictUsesPushInvalidate() {
        let backend = MockVolumeBackend()
        let controller = MockKernelCacheController()
        let coordinator = WriteBackCoordinator<UInt64>(backend: backend, cacheController: controller)
        _ = coordinator.getOrInsertItem(inode: 40) { 40 }
        _ = coordinator.openItem(inode: 40, wantWrite: true, requestedCacheMode: .readWriteWithCache, isFenced: false)
        _ = coordinator.getOrInsertItem(inode: 41) { 41 }
        _ = coordinator.openItem(inode: 41, wantWrite: false, requestedCacheMode: .readWithCache, isFenced: false)

        controller.onSetCacheState = { call in
            #expect(coordinator.isTableLockHeld == false)
            #expect(call.action == .pushInvalidate)
            #expect(call.action != .invalidate)
            return 0
        }

        let rc = coordinator.invalidateEvictedInodes([40, 41, 999])
        #expect(rc == 0)
        #expect(controller.calls.count == 2)
        #expect(controller.calls[0] == .init(inode: 40, cacheMode: .readWriteWithCache, coherencyType: .writeBack, action: .pushInvalidate))
        #expect(controller.calls[1] == .init(inode: 41, cacheMode: .readWithCache, coherencyType: .readCache, action: .pushInvalidate))
    }
}

// MARK: - 4. OnceReply Tests

@Suite("OnceReply single-invocation guarantees")
struct OnceReplyTests {
    @Test("OnceVoidReply and OnceResultReply fire at most once under concurrency")
    func concurrentOnceReply() async {
        let voidCounter = OSAllocatedUnfairLock(initialState: 0)
        let voidReply = OnceVoidReply {
            voidCounter.withLock { $0 += 1 }
        }

        let resultCounter = OSAllocatedUnfairLock(initialState: 0)
        let resultReply = OnceResultReply<Int> { value, _ in
            if value == 42 {
                resultCounter.withLock { $0 += 1 }
            }
        }

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<32 {
                group.addTask {
                    voidReply.callOnce()
                    resultReply.succeed(42)
                }
            }
        }

        #expect(voidReply.hasFired == true)
        #expect(voidCounter.withLock { $0 } == 1)
        #expect(resultReply.hasFired == true)
        #expect(resultCounter.withLock { $0 } == 1)
    }
}

// MARK: - 5. ActivateOptionsParser, PackedDirEntryDecoder, AppGroupSocketPath Tests

@Suite("Options parser, readdirplus decoder, and App Group socket paths")
struct UtilityTests {
    @Test("ActivateOptionsParser parses comma-separated -o options and security-scoped URLs")
    func parseCommaSeparatedOptions() {
        let cfgURL = URL(fileURLWithPath: "/Users/dev/config.toml")
        let remoteURL = URL(fileURLWithPath: "/Users/dev/remote-store")
        let opts = ActivateOptionsParser.parse(
            taskOptions: [
                "-o",
                "v=work,b=boot1234,n=deadbeef,g=TEAMID.bottomless,k=TEAMID.bottomless,c=/ignored,r=/ignored2,m=/Users/dev/work,rdonly",
            ],
            urlForOption: { key in
                if key == "c" { return cfgURL }
                if key == "r" { return remoteURL }
                return nil
            }
        )

        #expect(opts.volumeName == "work")
        #expect(opts.bootstrapId == "boot1234")
        #expect(opts.bootstrapNonce == "deadbeef")
        #expect(opts.appGroupId == "TEAMID.bottomless")
        #expect(opts.keychainAccessGroup == "TEAMID.bottomless")
        #expect(opts.configURL == cfgURL)
        #expect(opts.configPath == cfgURL.path)
        #expect(opts.remoteURL == remoteURL)
        #expect(opts.remoteDirOverride == remoteURL.path)
        #expect(opts.mountpoint == "/Users/dev/work")
        #expect(opts.readOnly == true)
    }

    @Test("ActivateOptionsParser parses standalone flags")
    func parseStandaloneFlags() {
        let opts = ActivateOptionsParser.parse(
            taskOptions: [
                "-v", "devvol",
                "-b", "b99",
                "-n", "nonce99",
                "-g", "ABCDE12345.bottomless",
                "-k", "ABCDE12345.keychain",
                "-c", "/etc/bottomless.toml",
                "-r", "/tmp/remote",
                "-m", "/Volumes/devvol",
                "--rdonly",
            ]
        )

        #expect(opts.volumeName == "devvol")
        #expect(opts.bootstrapId == "b99")
        #expect(opts.bootstrapNonce == "nonce99")
        #expect(opts.appGroupId == "ABCDE12345.bottomless")
        #expect(opts.keychainAccessGroup == "ABCDE12345.keychain")
        #expect(opts.configPath == "/etc/bottomless.toml")
        #expect(opts.remoteDirOverride == "/tmp/remote")
        #expect(opts.mountpoint == "/Volumes/devvol")
        #expect(opts.readOnly == true)
    }

    @Test("PackedDirEntryDecoder decodes aligned entries and rejects truncated payloads")
    func decodePackedDirEntries() throws {
        var bytes = Data()
        let headerSize = MemoryLayout<BottomlessDirEntryHeader>.size
        let names = ["alpha.txt", "beta"]

        for (idx, name) in names.enumerated() {
            let nameData = Data(name.utf8)
            let unaligned = headerSize + nameData.count
            let stride = (unaligned + 7) & ~7
            var attr = BottomlessFileAttr()
            attr.inode = UInt64(10 + idx)
            attr.kind = UInt8(BOTTOMLESS_NODE_REGULAR)
            var hdr = BottomlessDirEntryHeader(
                cookie: UInt64(idx + 1),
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

        let decoded = try PackedDirEntryDecoder.decode(bytes)
        #expect(decoded.count == 2)
        #expect(decoded[0].cookie == 1)
        #expect(decoded[0].attr.inode == 10)
        #expect(decoded[0].nameString == "alpha.txt")
        #expect(decoded[1].cookie == 2)
        #expect(decoded[1].attr.inode == 11)
        #expect(decoded[1].nameString == "beta")

        // Truncated payload must throw.
        let truncated = bytes.dropLast(4)
        #expect(throws: PackedDirEntryError.self) {
            _ = try PackedDirEntryDecoder.decode(Data(truncated))
        }
    }

    @Test("AppGroupSocketPath accepts valid <=103 B paths and rejects >103 B paths")
    func validateAppGroupSocketPaths() throws {
        let validContainer = URL(fileURLWithPath: "/Users/ian/Library/Group Containers/TEAM123456.bottomless")
        let sock = try AppGroupSocketPath.ipcSocketPath(containerURL: validContainer, volumeHashHex8: "a1b2c3d4")
        #expect(sock.utf8.count <= AppGroupSocketPath.maxSunPathBytes)
        #expect(sock.hasSuffix("/a1b2c3d4.s"))

        let bootSock = try AppGroupSocketPath.bootstrapSocketPath(containerURL: validContainer, bootstrapId: "deadbeef")
        #expect(bootSock.utf8.count <= AppGroupSocketPath.maxSunPathBytes)
        #expect(bootSock.hasSuffix("/b-deadbeef.s"))

        let longUser = String(repeating: "x", count: 60)
        let tooLongContainer = URL(fileURLWithPath: "/Users/\(longUser)/Library/Group Containers/TEAM123456.bottomless")
        #expect(throws: AppGroupSocketPathError.self) {
            _ = try AppGroupSocketPath.ipcSocketPath(containerURL: tooLongContainer, volumeHashHex8: "a1b2c3d4")
        }
    }

    @Test("InodeFlags <-> BSD st_flags round-trip maps HIDDEN to 0x8000, IMMUTABLE to 0x0002, ARCHIVE to 0x10000")
    func inodeFlagsBsdRoundTrip() {
        // HIDDEN (1<<1) MUST map to UF_HIDDEN (0x8000), NOT UF_IMMUTABLE (0x0002).
        #expect(inodeFlagsToBsdFlags(BottomlessInodeFlags.hidden) == 0x8000)
        #expect(inodeFlagsToBsdFlags(BottomlessInodeFlags.hidden) != 0x0002)
        #expect(inodeFlagsToBsdFlags(BottomlessInodeFlags.immutable) == 0x0002)
        #expect(inodeFlagsToBsdFlags(BottomlessInodeFlags.archive) == 0x10000)

        let allCore = BottomlessInodeFlags.hidden | BottomlessInodeFlags.immutable | BottomlessInodeFlags.archive
        let allBsd: UInt32 = 0x8000 | 0x0002 | 0x10000
        #expect(inodeFlagsToBsdFlags(allCore) == allBsd)
        #expect(bsdFlagsToInodeFlags(allBsd) == allCore)
        #expect(bsdFlagsToInodeFlags(0x8000) == BottomlessInodeFlags.hidden)
        #expect(bsdFlagsToInodeFlags(0x0002) == BottomlessInodeFlags.immutable)
        #expect(bsdFlagsToInodeFlags(0x10000) == BottomlessInodeFlags.archive)
        #expect(inodeFlagsToBsdFlags(0) == 0)
        #expect(bsdFlagsToInodeFlags(0) == 0)
    }
}

// MARK: - 6. Concurrency, In-Flight Read Pinning, and Fence Error Safety Tests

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
}

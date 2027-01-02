#if canImport(FSKit)
import BottomlessFSKitCore
import CBottomlessFSKit
import Darwin
import Dispatch
import FSKit
import Foundation
import os

/// FSKit `FSItem` subclass carrying the `bottomless-core` inode number, kind, and conservative
/// extended-attribute presence hint.
@available(macOS 27.0, *)
final class BottomlessFSItem: FSItem, @unchecked Sendable {
    let inode: UInt64
    let kind: UInt8
    let xattrHint: XattrHintTracker

    init(inode: UInt64, kind: UInt8, initialXattrEpoch: UInt64 = 0) {
        self.inode = inode
        self.kind = kind
        self.xattrHint = XattrHintTracker(mayHaveXattrs: true, initialEpoch: initialXattrEpoch)
        super.init()
    }
}

/// Live C-ABI backend connecting `WriteBackCoordinator` to `bottomless-fskit-ffi`.
@available(macOS 27.0, *)
final class LiveFFIVolumeBackend: VolumeBackend, @unchecked Sendable {
    private let session: OpaquePointer

    init(session: OpaquePointer) {
        self.session = session
    }

    func open(inode: UInt64, openFlags: UInt32) -> Result<OpenHandleResult, PosixErrno> {
        var fh: UInt64 = 0
        var writeGen: UInt64 = 0
        let rc = bottomless_vfs_open(session, inode, openFlags, &fh, &writeGen)
        if rc != 0 {
            return .failure(PosixErrno(rc))
        }
        return .success(OpenHandleResult(fh: fh, writeGeneration: writeGen))
    }

    func release(fh: UInt64) -> Int32 {
        bottomless_vfs_release(session, fh)
    }

    func downgradeReadonly(fh: UInt64) -> Int32 {
        bottomless_vfs_downgrade_readonly(session, fh)
    }

    func write(
        fh: UInt64,
        offset: UInt64,
        data: Data,
        preserveMtime: Bool
    ) -> Result<WriteResult, PosixErrno> {
        var written: UInt32 = 0
        var attr = BottomlessFileAttr()
        let rc: Int32 = data.withUnsafeBytes { raw in
            let ptr = raw.bindMemory(to: UInt8.self).baseAddress
            return bottomless_vfs_write(
                session,
                fh,
                offset,
                ptr,
                raw.count,
                preserveMtime,
                &written,
                &attr
            )
        }
        if rc != 0 {
            return .failure(PosixErrno(rc))
        }
        return .success(WriteResult(bytesWritten: written, attr: attr))
    }
}

// MARK: - Async FFI Callback Contexts

@available(macOS 27.0, *)
private final class VolumeOpenContext: @unchecked Sendable {
    let volume: BottomlessVolume
    let volumeName: String?
    let hooksContext: CacheHooksContext
    let hooksRetainedPtr: UnsafeMutableRawPointer
    let activateScopedURLs: [URL]
    let reply: OnceResultReply<FSActivateResult>

    init(
        volume: BottomlessVolume,
        volumeName: String?,
        hooksContext: CacheHooksContext,
        hooksRetainedPtr: UnsafeMutableRawPointer,
        activateScopedURLs: [URL],
        reply: OnceResultReply<FSActivateResult>
    ) {
        self.volume = volume
        self.volumeName = volumeName
        self.hooksContext = hooksContext
        self.hooksRetainedPtr = hooksRetainedPtr
        self.activateScopedURLs = activateScopedURLs
        self.reply = reply
    }
}

@available(macOS 27.0, *)
private func bottomlessVolumeOpenCallback(
    _ ctxPtr: UnsafeMutableRawPointer?,
    _ errnoCode: Int32,
    _ session: OpaquePointer?
) {
    guard let ctxPtr else { return }
    let box = Unmanaged<VolumeOpenContext>.fromOpaque(ctxPtr).takeRetainedValue()
    box.volume.finishActivate(
        errnoCode: errnoCode,
        session: session,
        volumeName: box.volumeName,
        hooksContext: box.hooksContext,
        hooksRetainedPtr: box.hooksRetainedPtr,
        activateScopedURLs: box.activateScopedURLs,
        reply: box.reply
    )
}

@available(macOS 27.0, *)
private final class VolumeCloseContext: @unchecked Sendable {
    let volume: BottomlessVolume
    let hooksRetainedPtr: UnsafeMutableRawPointer
    let activateScopedURLs: [URL]

    init(
        volume: BottomlessVolume,
        hooksRetainedPtr: UnsafeMutableRawPointer,
        activateScopedURLs: [URL]
    ) {
        self.volume = volume
        self.hooksRetainedPtr = hooksRetainedPtr
        self.activateScopedURLs = activateScopedURLs
    }
}

@available(macOS 27.0, *)
private func bottomlessVolumeCloseCallback(
    _ ctxPtr: UnsafeMutableRawPointer?,
    _ errnoCode: Int32
) {
    guard let ctxPtr else { return }
    let box = Unmanaged<VolumeCloseContext>.fromOpaque(ctxPtr).takeRetainedValue()
    box.volume.finishTeardown(
        errnoCode: errnoCode,
        hooksRetainedPtr: box.hooksRetainedPtr,
        activateScopedURLs: box.activateScopedURLs
    )
}

@available(macOS 27.0, *)
private final class SyncCallbackContext: @unchecked Sendable {
    let onComplete: @Sendable (Int32) -> Void

    init(_ onComplete: @escaping @Sendable (Int32) -> Void) {
        self.onComplete = onComplete
    }
}

@available(macOS 27.0, *)
private func bottomlessSyncCallback(_ ctxPtr: UnsafeMutableRawPointer?, _ errnoCode: Int32) {
    guard let ctxPtr else { return }
    let box = Unmanaged<SyncCallbackContext>.fromOpaque(ctxPtr).takeRetainedValue()
    box.onComplete(errnoCode)
}

@available(macOS 27.0, *)
private final class ColdReadCallbackContext: @unchecked Sendable {
    let fsItem: BottomlessFSItem
    let xattrObservedEpoch: UInt64
    let mountUid: UInt32
    let mountGid: UInt32
    let pinnedHandle: UInt64?
    let coordinator: WriteBackCoordinator<BottomlessFSItem>?
    let buffer: FSMutableFileDataBuffer
    let reply: OnceResultReply<FSReadFileResult>

    init(
        fsItem: BottomlessFSItem,
        xattrObservedEpoch: UInt64,
        mountUid: UInt32,
        mountGid: UInt32,
        pinnedHandle: UInt64?,
        coordinator: WriteBackCoordinator<BottomlessFSItem>?,
        buffer: FSMutableFileDataBuffer,
        reply: OnceResultReply<FSReadFileResult>
    ) {
        self.fsItem = fsItem
        self.xattrObservedEpoch = xattrObservedEpoch
        self.mountUid = mountUid
        self.mountGid = mountGid
        self.pinnedHandle = pinnedHandle
        self.coordinator = coordinator
        self.buffer = buffer
        self.reply = reply
    }
}

@available(macOS 27.0, *)
private func bottomlessColdReadCallback(
    _ ctxPtr: UnsafeMutableRawPointer?,
    _ errnoCode: Int32,
    _ dataPtr: UnsafePointer<UInt8>?,
    _ len: Int,
    _ attrPtr: UnsafePointer<BottomlessFileAttr>?
) {
    guard let ctxPtr else { return }
    let box = Unmanaged<ColdReadCallbackContext>.fromOpaque(ctxPtr).takeRetainedValue()
    defer {
        if let pinned = box.pinnedHandle, let coord = box.coordinator {
            coord.releaseReadHandle(fh: pinned)
        }
    }

    if errnoCode != 0 {
        box.reply.fail(PosixErrno(errnoCode).nsError)
        return
    }
    guard let attrPtr else {
        box.reply.fail(PosixErrno(EIO).nsError)
        return
    }

    let rawAttr = attrPtr.pointee
    box.fsItem.xattrHint.refresh(
        hasXattrs: rawAttr.hasXattrs,
        observedAtEpoch: box.xattrObservedEpoch
    )

    let copiedBytes: Int = box.buffer.withUnsafeMutableBytes { dst in
        let count = min(len, dst.count)
        if count > 0, let src = dataPtr, let dstBase = dst.baseAddress {
            dstBase.copyMemory(from: src, byteCount: count)
        }
        return count
    }

    let attrs = makeFSAttributes(
        from: rawAttr,
        mountUid: box.mountUid,
        mountGid: box.mountGid
    )
    guard let result = FSReadFileResult(bytesRead: copiedBytes, itemAttributes: attrs) else {
        box.reply.fail(PosixErrno(EIO).nsError)
        return
    }
    box.reply.succeed(result)
}

// MARK: - BottomlessVolume

@available(macOS 27.0, *)
final class BottomlessVolume: FSVolume,
    FSVolume.Handler,
    FSVolume.PathConfOperations,
    FSVolume.ReadWriteHandler,
    FSVolume.DataCacheHandler,
    FSVolume.XattrHandler,
    FSVolume.ItemDeactivationHandler,
    FSVolume.AccessCheckHandler,
    FSVolume.SeekRegionHandler,
    FSVolume.RenameHandler,
    KernelCacheController,
    @unchecked Sendable
{
    private static let rootCoreInode: UInt64 = 1

    private struct ActiveSessionState: @unchecked Sendable {
        let session: OpaquePointer
        let backend: LiveFFIVolumeBackend
        let coordinator: WriteBackCoordinator<BottomlessFSItem>
        let hooksContext: CacheHooksContext
        let hooksRetainedPtr: UnsafeMutableRawPointer
        let memoryPressureSource: any DispatchSourceMemoryPressure
        let activateScopedURLs: [URL]
        var mounted: Bool = false
    }

    private struct LifecycleState: @unchecked Sendable {
        var active: ActiveSessionState? = nil
        var isClosing: Bool = false
        var closeWaiters: [OnceErrorReply] = []
        var resourceScopeActive: Bool
        var releaseResourceScopeOnClose: Bool = false
    }

    private weak var fileSystem: BottomlessFileSystem?
    private let pathResource: FSPathURLResource
    private let loadReadOnly: Bool
    private let loadNoXattr: Bool
    private let mountUid: UInt32
    private let mountGid: UInt32
    private let sessionLock: OSAllocatedUnfairLock<LifecycleState>
    private let parentMap = DirectoryParentMap()
    private let xattrEpoch = XattrWriteEpoch()

    init(
        fileSystem: BottomlessFileSystem,
        pathResource: FSPathURLResource,
        resourceSecurityScopedAccessed: Bool,
        loadReadOnly: Bool,
        loadNoXattr: Bool = false,
        volumeID: FSVolume.Identifier,
        volumeName: FSFileName
    ) {
        self.fileSystem = fileSystem
        self.pathResource = pathResource
        self.loadReadOnly = loadReadOnly
        self.loadNoXattr = loadNoXattr
        self.mountUid = geteuid()
        self.mountGid = getegid()
        self.sessionLock = OSAllocatedUnfairLock(
            initialState: LifecycleState(resourceScopeActive: resourceSecurityScopedAccessed)
        )
        super.init(volumeID: volumeID, volumeName: volumeName)
    }

    private func activeSession() -> (session: OpaquePointer, coordinator: WriteBackCoordinator<BottomlessFSItem>)? {
        sessionLock.withLockUnchecked { state in
            guard let active = state.active else { return nil }
            return (active.session, active.coordinator)
        }
    }

    private func recordParent(child: UInt64, kind: UInt8, parent: UInt64) {
        parentMap.record(child: child, kind: kind, parent: parent)
    }

    private func parentInode(for inode: UInt64) -> UInt64 {
        parentMap.parent(for: inode)
    }

    // MARK: - Cache Control & Memory Pressure Entrypoints

    @discardableResult
    func pushAllDirtyCaches() -> Int32 {
        guard let active = activeSession() else { return 0 }
        return active.coordinator.pushAllDirtyCaches()
    }

    @discardableResult
    func invalidateEvictedInodes(_ inodes: [UInt64]) -> Int32 {
        guard let active = activeSession() else { return 0 }
        return active.coordinator.invalidateEvictedInodes(inodes)
    }

    func handleLeaseFenced() {
        guard let active = activeSession() else { return }
        active.coordinator.handleLeaseFenced()
    }

    func trimMemory(aggressive: Bool) {
        guard let active = activeSession() else { return }
        _ = bottomless_session_trim_memory(active.session, aggressive)
    }

    // MARK: - KernelCacheController

    func setCacheState(
        inode: UInt64,
        cacheMode: BottomlessFSKitCore.DataCacheMode,
        coherencyType: BottomlessFSKitCore.CacheCoherencyType,
        action: BottomlessFSKitCore.CacheCoherencyAction
    ) -> Int32 {
        guard let active = activeSession(),
              let item = active.coordinator.item(for: inode) else {
            return 0
        }
        let err = self.setCacheState(
            for: item,
            cacheMode: toFSDataCacheMode(cacheMode),
            coherencyType: toFSCoherencyType(coherencyType),
            action: toFSCoherencyAction(action)
        )
        if let nsErr = err as NSError? {
            return Int32(nsErr.code)
        }
        return 0
    }

    // MARK: - FSVolume.CommonOperations & FSVolume.Handler Properties

    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let caps = FSVolume.SupportedCapabilities()
        caps.supportsPersistentObjectIDs = true
        caps.supportsSymbolicLinks = true
        caps.supportsHardLinks = true
        caps.supportsSparseFiles = true
        caps.supportsZeroRuns = true
        caps.supportsFastStatFS = true
        caps.supports2TBFiles = true
        caps.supportsHiddenFiles = true
        caps.supports64BitObjectIDs = true
        if let active = activeSession() {
            let policy = bottomless_session_case_policy(active.session)
            caps.caseFormat = (policy == UInt8(BOTTOMLESS_CASE_INSENSITIVE))
                ? .insensitiveCasePreserving
                : .sensitive
        } else {
            caps.caseFormat = .sensitive
        }
        return caps
    }

    var volumeStatistics: FSStatFSResult {
        let result = FSStatFSResult(fileSystemTypeName: "bottomless")
        var st = BottomlessStatFs()
        if let active = activeSession(), bottomless_vfs_statfs(active.session, &st) == 0 {
            let blockSize = st.frsize > 0 ? Int(st.frsize) : 4096
            result.blockSize = blockSize
            result.ioSize = max(Int(st.bsize), 1_048_576)
            result.totalBlocks = st.blocks
            result.freeBlocks = st.bfree
            result.availableBlocks = st.bavail
            result.usedBlocks = st.blocks >= st.bfree ? (st.blocks - st.bfree) : 0
            result.totalFiles = st.files
            result.freeFiles = st.ffree
        } else {
            result.blockSize = 4096
            result.ioSize = 1_048_576
        }
        return result
    }

    var enableOpenUnlinkEmulation: Bool {
        false
    }

    private var isEffectiveReadOnly: Bool {
        if let active = activeSession() {
            return bottomless_session_is_readonly(active.session)
        }
        return loadReadOnly
    }

    var requestedMountOptions: FSVolume.MountOptions {
        isEffectiveReadOnly ? [.readOnly] : []
    }

    // MARK: - FSVolume.PathConfOperations

    var maximumLinkCount: Int { 32767 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { false }
    var truncatesLongNames: Bool { false }
    var maximumFileSizeInBits: Int { 64 }
    var maximumXattrSize: Int { 64 * 1024 }

    // MARK: - FSVolume.Handler Lifecycle

    func activateVolume(
        options: FSTaskOptions,
        replyHandler reply: @escaping (FSActivateResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)

        if let active = activeSession() {
            let rootItem = active.coordinator.getOrInsertItem(inode: Self.rootCoreInode) {
                BottomlessFSItem(
                    inode: Self.rootCoreInode,
                    kind: UInt8(BOTTOMLESS_NODE_DIRECTORY),
                    initialXattrEpoch: self.xattrEpoch.current()
                )
            }
            guard let result = FSActivateResult(rootItem: rootItem) else {
                onceReply.fail(PosixErrno(EIO).nsError)
                return
            }
            onceReply.succeed(result)
            return
        }

        let parsed = ActivateOptionsParser.parse(
            taskOptions: options.taskOptions,
            urlForOption: { options.url(forOption: $0) }
        )

        var activateScopedURLs: [URL] = []
        if let cfgURL = parsed.configURL, cfgURL.startAccessingSecurityScopedResource() {
            activateScopedURLs.append(cfgURL)
        }
        if let remURL = parsed.remoteURL, remURL.startAccessingSecurityScopedResource() {
            activateScopedURLs.append(remURL)
        }

        let stopActivateURLs = {
            for url in activateScopedURLs {
                url.stopAccessingSecurityScopedResource()
            }
        }

        var containerURL: URL? = nil
        if let groupId = parsed.appGroupId {
            containerURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId)
        }

        var bootstrapSocketPath: String? = nil
        if let bootstrapId = parsed.bootstrapId {
            guard parsed.appGroupId != nil else {
                stopActivateURLs()
                onceReply.fail(PosixErrno(EINVAL).nsError)
                return
            }
            guard let resolvedContainer = containerURL else {
                stopActivateURLs()
                onceReply.fail(PosixErrno(ENOENT).nsError)
                return
            }
            do {
                bootstrapSocketPath = try AppGroupSocketPath.bootstrapSocketPath(
                    containerURL: resolvedContainer,
                    bootstrapId: bootstrapId
                )
            } catch AppGroupSocketPathError.pathTooLong {
                stopActivateURLs()
                onceReply.fail(PosixErrno(ENAMETOOLONG).nsError)
                return
            } catch {
                stopActivateURLs()
                onceReply.fail(PosixErrno(EINVAL).nsError)
                return
            }
        }

        let dataDirPath = pathResource.url.path
        let readOnly = loadReadOnly || parsed.readOnly
        let keychainAccessGroup = parsed.keychainAccessGroup ?? parsed.appGroupId
        let appGroupContainerDir = containerURL?.path

        let hooksContext = CacheHooksContext()
        let hooksRetainedPtr = Unmanaged.passRetained(hooksContext).toOpaque()
        var hooks = BottomlessCacheHooks(
            user_data: hooksRetainedPtr,
            push_all_dirty: bottomlessPushAllDirtyCallback,
            invalidate_inodes: bottomlessInvalidateInodesCallback,
            on_lease_fenced: bottomlessOnLeaseFencedCallback
        )

        let openCtx = VolumeOpenContext(
            volume: self,
            volumeName: parsed.volumeName,
            hooksContext: hooksContext,
            hooksRetainedPtr: hooksRetainedPtr,
            activateScopedURLs: activateScopedURLs,
            reply: onceReply
        )
        let openCtxPtr = Unmanaged.passRetained(openCtx).toOpaque()

        withOptionalCString(dataDirPath) { cDataDir in
            withOptionalCString(parsed.volumeName) { cVolumeName in
                withOptionalCString(parsed.configPath) { cConfigPath in
                    withOptionalCString(parsed.remoteDirOverride) { cRemoteDir in
                        withOptionalCString(parsed.mountpoint) { cMountpoint in
                            withOptionalCString(parsed.appGroupId) { cAppGroupId in
                                withOptionalCString(appGroupContainerDir) { cContainerDir in
                                    withOptionalCString(keychainAccessGroup) { cKeychainGroup in
                                        withOptionalCString(bootstrapSocketPath) { cBootstrapSock in
                                            // Pass bootstrap_nonce = nil; Rust session.rs automatically
                                            // reads and unlinks the sibling 0600 `b-<id>.n` file.
                                            var cfg = BottomlessOpenConfig(
                                                data_dir: cDataDir,
                                                volume_name: cVolumeName,
                                                config_path: cConfigPath,
                                                remote_dir_override: cRemoteDir,
                                                mountpoint: cMountpoint,
                                                app_group_id: cAppGroupId,
                                                app_group_container_dir: cContainerDir,
                                                keychain_access_group: cKeychainGroup,
                                                bootstrap_socket_path: cBootstrapSock,
                                                bootstrap_nonce: nil,
                                                read_only: readOnly
                                            )
                                            bottomless_session_open_async(
                                                &cfg,
                                                &hooks,
                                                openCtxPtr,
                                                bottomlessVolumeOpenCallback
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    func finishActivate(
        errnoCode: Int32,
        session: OpaquePointer?,
        volumeName: String?,
        hooksContext: CacheHooksContext,
        hooksRetainedPtr: UnsafeMutableRawPointer,
        activateScopedURLs: [URL],
        reply: OnceResultReply<FSActivateResult>
    ) {
        if errnoCode != 0 || session == nil {
            for url in activateScopedURLs {
                url.stopAccessingSecurityScopedResource()
            }
            Unmanaged<CacheHooksContext>.fromOpaque(hooksRetainedPtr).release()
            let code = errnoCode != 0 ? errnoCode : EIO
            let err = PosixErrno(code).nsError
            fileSystem?.containerStatus = .notReady(status: err)
            reply.fail(err)
            return
        }

        let sessionPtr = session!
        let backend = LiveFFIVolumeBackend(session: sessionPtr)
        let coordinator = WriteBackCoordinator<BottomlessFSItem>(backend: backend)
        let rootItem = coordinator.getOrInsertItem(inode: Self.rootCoreInode) {
            BottomlessFSItem(
                inode: Self.rootCoreInode,
                kind: UInt8(BOTTOMLESS_NODE_DIRECTORY),
                initialXattrEpoch: self.xattrEpoch.current()
            )
        }
        guard let result = FSActivateResult(rootItem: rootItem) else {
            // Do not install `state.active` or start memory-pressure monitoring if activation
            // fails; drain any queued hook callbacks and cleanly close the opened Rust session
            // via `finishTeardown` before failing the activation reply.
            let err = PosixErrno(EIO).nsError
            let closeReply = OnceErrorReply { _ in
                self.fileSystem?.containerStatus = .notReady(status: err)
                reply.fail(err)
            }
            sessionLock.withLockUnchecked { state in
                state.isClosing = true
                state.closeWaiters.append(closeReply)
            }
            hooksContext.detach()
            hooksContext.queue.sync(flags: .barrier) {}
            let closeCtx = VolumeCloseContext(
                volume: self,
                hooksRetainedPtr: hooksRetainedPtr,
                activateScopedURLs: activateScopedURLs
            )
            let closeCtxPtr = Unmanaged.passRetained(closeCtx).toOpaque()
            bottomless_session_close_async(sessionPtr, closeCtxPtr, bottomlessVolumeCloseCallback)
            return
        }

        coordinator.attachCacheController(self)
        hooksContext.attach(volume: self)

        let pressureSource = DispatchSource.makeMemoryPressureSource(
            eventMask: [.warning, .critical],
            queue: hooksContext.queue
        )
        pressureSource.setEventHandler { [weak self] in
            guard let self else { return }
            let aggressive = pressureSource.data.contains(.critical)
            self.trimMemory(aggressive: aggressive)
        }
        pressureSource.resume()

        let activeState = ActiveSessionState(
            session: sessionPtr,
            backend: backend,
            coordinator: coordinator,
            hooksContext: hooksContext,
            hooksRetainedPtr: hooksRetainedPtr,
            memoryPressureSource: pressureSource,
            activateScopedURLs: activateScopedURLs,
            mounted: false
        )
        sessionLock.withLockUnchecked { state in
            state.active = activeState
        }

        if let volumeName, !volumeName.isEmpty {
            self.name = FSFileName(string: volumeName)
        }
        reply.succeed(result)
    }

    func deactivateVolume(
        options: FSDeactivateOptions,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        teardownSession(releaseResourceScope: false, reply: OnceErrorReply(reply))
    }

    /// Idempotently tears down the active `BottomlessSession` (invoked by `deactivateVolume`
    /// and/or `BottomlessFileSystem.unloadResource`).
    func teardownSession(releaseResourceScope: Bool, reply: OnceErrorReply) {
        enum Action {
            case close(ActiveSessionState)
            case waiting
            case alreadyClosed(stopResourceScope: Bool)
        }

        let action: Action = sessionLock.withLockUnchecked { state in
            if let active = state.active {
                state.active = nil
                state.isClosing = true
                state.closeWaiters = [reply]
                if releaseResourceScope {
                    state.releaseResourceScopeOnClose = true
                }
                return .close(active)
            }
            if state.isClosing {
                state.closeWaiters.append(reply)
                if releaseResourceScope {
                    state.releaseResourceScopeOnClose = true
                }
                return .waiting
            }
            var stopResource = false
            if releaseResourceScope && state.resourceScopeActive {
                state.resourceScopeActive = false
                stopResource = true
            }
            return .alreadyClosed(stopResourceScope: stopResource)
        }

        switch action {
        case .waiting:
            return
        case .alreadyClosed(let stopResourceScope):
            if stopResourceScope {
                pathResource.url.stopAccessingSecurityScopedResource()
            }
            reply.callOnce(nil)
            return
        case .close(let active):
            // 1. Cancel memory pressure notifications.
            active.memoryPressureSource.cancel()
            // 2. Detach cache hooks so no new callbacks can resolve `self`.
            active.hooksContext.detach()
            // 3. Barrier-drain all queued hook/memory-pressure blocks so zero concurrent
            //    blocks can touch `active.session` after close begins.
            active.hooksContext.queue.sync(flags: .barrier) {}
            // 4. Push dirty caches if the Volume is still mounted.
            if active.mounted {
                _ = active.coordinator.pushAllDirtyCaches()
            }

            let closeCtx = VolumeCloseContext(
                volume: self,
                hooksRetainedPtr: active.hooksRetainedPtr,
                activateScopedURLs: active.activateScopedURLs
            )
            let closeCtxPtr = Unmanaged.passRetained(closeCtx).toOpaque()
            bottomless_session_close_async(active.session, closeCtxPtr, bottomlessVolumeCloseCallback)
        }
    }

    func finishTeardown(
        errnoCode: Int32,
        hooksRetainedPtr: UnsafeMutableRawPointer,
        activateScopedURLs: [URL]
    ) {
        for url in activateScopedURLs {
            url.stopAccessingSecurityScopedResource()
        }

        let (waiters, stopResourceScope): ([OnceErrorReply], Bool) = sessionLock.withLockUnchecked { state in
            state.isClosing = false
            let pending = state.closeWaiters
            state.closeWaiters = []
            var stopResource = false
            if state.releaseResourceScopeOnClose && state.resourceScopeActive {
                state.resourceScopeActive = false
                stopResource = true
            }
            state.releaseResourceScopeOnClose = false
            return (pending, stopResource)
        }

        if stopResourceScope {
            pathResource.url.stopAccessingSecurityScopedResource()
        }
        Unmanaged<CacheHooksContext>.fromOpaque(hooksRetainedPtr).release()

        let err: NSError? = errnoCode == 0 ? nil : PosixErrno(errnoCode).nsError
        if let err {
            fileSystem?.containerStatus = .notReady(status: err)
        }
        for waiter in waiters {
            waiter.callOnce(err)
        }
    }

    func mount(
        options: FSTaskOptions,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        sessionLock.withLockUnchecked { state in
            state.active?.mounted = true
        }
        OnceErrorReply(reply).callOnce(nil)
    }

    func unmount(replyHandler reply: @escaping () -> Void) {
        let onceReply = OnceVoidReply(reply)
        let active: (session: OpaquePointer, coordinator: WriteBackCoordinator<BottomlessFSItem>)? =
            sessionLock.withLockUnchecked { state in
                state.active?.mounted = false
                guard let a = state.active else { return nil }
                return (a.session, a.coordinator)
            }
        guard let active else {
            onceReply.callOnce()
            return
        }
        _ = active.coordinator.pushAllDirtyCaches()
        let syncCtx = SyncCallbackContext { _ in
            onceReply.callOnce()
        }
        let ctxPtr = Unmanaged.passRetained(syncCtx).toOpaque()
        bottomless_session_synchronize_async(active.session, ctxPtr, bottomlessSyncCallback)
    }

    func synchronize(
        flags: FSSyncFlags,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        let onceReply = OnceErrorReply(reply)
        guard let active = activeSession() else {
            onceReply.callOnce(nil)
            return
        }
        _ = active.coordinator.pushAllDirtyCaches()
        let syncCtx = SyncCallbackContext { rc in
            let err: NSError? = rc == 0 ? nil : PosixErrno(rc).nsError
            onceReply.callOnce(err)
        }
        let ctxPtr = Unmanaged.passRetained(syncCtx).toOpaque()
        bottomless_session_synchronize_async(active.session, ctxPtr, bottomlessSyncCallback)
    }

    // MARK: - FSVolume.Handler Namespace & Metadata

    func lookupItem(
        named name: FSFileName,
        in directory: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSLookupItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let attrEpoch = xattrEpoch.current()
        var rawAttr = BottomlessFileAttr()
        var canonicalBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            bottomless_vfs_lookup(
                active.session,
                dirItem.inode,
                raw.bindMemory(to: UInt8.self).baseAddress,
                raw.count,
                &rawAttr,
                &canonicalBuf
            )
        }
        defer {
            bottomless_byte_buf_free(canonicalBuf)
        }

        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let foundItem = active.coordinator.getOrInsertItem(inode: rawAttr.inode) {
            BottomlessFSItem(
                inode: rawAttr.inode,
                kind: rawAttr.kind,
                initialXattrEpoch: self.xattrEpoch.current()
            )
        }
        foundItem.xattrHint.refresh(hasXattrs: rawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        recordParent(child: rawAttr.inode, kind: rawAttr.kind, parent: dirItem.inode)
        let canonicalName: FSFileName
        if let ptr = canonicalBuf.ptr, canonicalBuf.len > 0 {
            // Zero-allocation fast path: reuse the requested FSFileName when canonical bytes
            // are byte-identical (the common ASCII lookup case).
            let identical: Bool = canonicalBuf.len == nameData.count && nameData.withUnsafeBytes { raw in
                guard let base = raw.bindMemory(to: UInt8.self).baseAddress else {
                    return false
                }
                return memcmp(ptr, base, canonicalBuf.len) == 0
            }
            if identical {
                canonicalName = name
            } else {
                canonicalName = FSFileName(data: Data(bytes: ptr, count: canonicalBuf.len))
            }
        } else {
            canonicalName = name
        }
        let attrs = makeFSAttributes(
            from: rawAttr,
            mountUid: mountUid,
            mountGid: mountGid,
            parentCoreInode: dirItem.inode
        )
        guard let result = FSLookupItemResult(
            foundItem: foundItem,
            itemName: canonicalName,
            itemAttributes: attrs
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func reclaimItem(
        _ item: FSItem,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        let onceReply = OnceErrorReply(reply)
        guard let active = activeSession(),
              let fsItem = item as? BottomlessFSItem else {
            onceReply.callOnce(nil)
            return
        }
        _ = active.coordinator.reclaim(inode: fsItem.inode) { candidate in
            candidate.tryReclaim {
                // Cleanup runs atomically while itemTable lock prevents concurrent lookup.
                if candidate.kind == UInt8(BOTTOMLESS_NODE_DIRECTORY) {
                    self.parentMap.remove(inode: candidate.inode)
                }
            }
        }
        onceReply.callOnce(nil)
    }

    func createItem(
        named name: FSFileName,
        type: FSItem.ItemType,
        in directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest,
        context: FSContext,
        replyHandler reply: @escaping (FSCreateItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let mode = newAttributes.isValid(.mode)
            ? newAttributes.mode
            : (type == .directory ? 0o755 : 0o644)
        let uid = newAttributes.isValid(.uid)
            ? newAttributes.uid
            : UInt32(clamping: context.effectiveUserID)
        let gid = newAttributes.isValid(.gid)
            ? newAttributes.gid
            : UInt32(clamping: context.effectiveGroupID)

        let attrEpoch = xattrEpoch.current()
        var rawAttr = BottomlessFileAttr()
        var dirRawAttr = BottomlessFileAttr()
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            let ptr = raw.bindMemory(to: UInt8.self).baseAddress
            switch type {
            case .file:
                return bottomless_vfs_create(
                    active.session,
                    dirItem.inode,
                    ptr,
                    raw.count,
                    mode,
                    uid,
                    gid,
                    &rawAttr,
                    &dirRawAttr
                )
            case .directory:
                return bottomless_vfs_mkdir(
                    active.session,
                    dirItem.inode,
                    ptr,
                    raw.count,
                    mode,
                    uid,
                    gid,
                    &rawAttr,
                    &dirRawAttr
                )
            default:
                return ENOTSUP
            }
        }

        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var consumed: FSItem.Attribute = []
        if newAttributes.isValid(.mode) { consumed.insert(.mode) }
        if newAttributes.isValid(.uid) { consumed.insert(.uid) }
        if newAttributes.isValid(.gid) { consumed.insert(.gid) }

        if let extraSetAttr = buildExtraSetAttr(
            from: newAttributes,
            excludingModeOwner: true,
            ignoreSize: type != .file,
            consumed: &consumed
        ) {
            var mutableSet = extraSetAttr
            var updatedAttr = BottomlessFileAttr()
            let setRc = bottomless_vfs_setattr(active.session, rawAttr.inode, &mutableSet, &updatedAttr)
            if setRc != 0 {
                onceReply.fail(PosixErrno(setRc).nsError)
                return
            }
            rawAttr = updatedAttr
        }
        newAttributes.consumedAttributes = consumed

        let newItem = active.coordinator.getOrInsertItem(inode: rawAttr.inode) {
            BottomlessFSItem(
                inode: rawAttr.inode,
                kind: rawAttr.kind,
                initialXattrEpoch: self.xattrEpoch.current()
            )
        }
        newItem.xattrHint.refresh(hasXattrs: rawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        dirItem.xattrHint.refresh(hasXattrs: dirRawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        recordParent(child: rawAttr.inode, kind: rawAttr.kind, parent: dirItem.inode)
        let itemAttrs = makeFSAttributes(
            from: rawAttr,
            mountUid: mountUid,
            mountGid: mountGid,
            parentCoreInode: dirItem.inode
        )
        let dirAttrs = makeFSAttributes(from: dirRawAttr, mountUid: mountUid, mountGid: mountGid)

        guard let result = FSCreateItemResult(
            newItem: newItem,
            newItemName: name,
            newItemAttributes: itemAttrs,
            directoryAttributes: dirAttrs,
            freeSpace: .noUpdate
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func createSymbolicLink(
        named name: FSFileName,
        in directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest,
        linkContents contents: FSFileName,
        context: FSContext,
        replyHandler reply: @escaping (FSCreateSymlinkResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let uid = newAttributes.isValid(.uid)
            ? newAttributes.uid
            : UInt32(clamping: context.effectiveUserID)
        let gid = newAttributes.isValid(.gid)
            ? newAttributes.gid
            : UInt32(clamping: context.effectiveGroupID)

        let attrEpoch = xattrEpoch.current()
        var rawAttr = BottomlessFileAttr()
        var dirRawAttr = BottomlessFileAttr()
        let nameData = name.data
        let targetData = contents.data
        let rc: Int32 = nameData.withUnsafeBytes { nameRaw in
            targetData.withUnsafeBytes { targetRaw in
                bottomless_vfs_symlink(
                    active.session,
                    dirItem.inode,
                    nameRaw.bindMemory(to: UInt8.self).baseAddress,
                    nameRaw.count,
                    targetRaw.bindMemory(to: UInt8.self).baseAddress,
                    targetRaw.count,
                    uid,
                    gid,
                    &rawAttr,
                    &dirRawAttr
                )
            }
        }

        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var consumed: FSItem.Attribute = []
        if newAttributes.isValid(.uid) { consumed.insert(.uid) }
        if newAttributes.isValid(.gid) { consumed.insert(.gid) }
        newAttributes.consumedAttributes = consumed

        let newItem = active.coordinator.getOrInsertItem(inode: rawAttr.inode) {
            BottomlessFSItem(
                inode: rawAttr.inode,
                kind: rawAttr.kind,
                initialXattrEpoch: self.xattrEpoch.current()
            )
        }
        newItem.xattrHint.refresh(hasXattrs: rawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        dirItem.xattrHint.refresh(hasXattrs: dirRawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        let itemAttrs = makeFSAttributes(
            from: rawAttr,
            mountUid: mountUid,
            mountGid: mountGid,
            parentCoreInode: dirItem.inode
        )
        let dirAttrs = makeFSAttributes(from: dirRawAttr, mountUid: mountUid, mountGid: mountGid)

        guard let result = FSCreateSymlinkResult(
            newItem: newItem,
            newItemName: name,
            newItemAttributes: itemAttrs,
            directoryAttributes: dirAttrs,
            freeSpace: .noUpdate
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func createLink(
        to item: FSItem,
        named name: FSFileName,
        in directory: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSCreateLinkResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let targetItem = item as? BottomlessFSItem,
              let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let attrEpoch = xattrEpoch.current()
        var rawAttr = BottomlessFileAttr()
        var dirRawAttr = BottomlessFileAttr()
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            bottomless_vfs_link(
                active.session,
                targetItem.inode,
                dirItem.inode,
                raw.bindMemory(to: UInt8.self).baseAddress,
                raw.count,
                &rawAttr,
                &dirRawAttr
            )
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        targetItem.xattrHint.refresh(hasXattrs: rawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        dirItem.xattrHint.refresh(hasXattrs: dirRawAttr.hasXattrs, observedAtEpoch: attrEpoch)

        guard let result = FSCreateLinkResult(
            linkName: name,
            linkAttributes: makeFSAttributes(
                from: rawAttr,
                mountUid: mountUid,
                mountGid: mountGid,
                parentCoreInode: dirItem.inode
            ),
            directoryAttributes: makeFSAttributes(from: dirRawAttr, mountUid: mountUid, mountGid: mountGid),
            freeSpace: .noUpdate
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func renameItem(
        _ item: FSItem,
        inDirectory sourceDirectory: FSItem,
        named sourceName: FSFileName,
        to destinationName: FSFileName,
        inDirectory destinationDirectory: FSItem,
        overItem: FSItem?,
        context: FSContext,
        replyHandler reply: @escaping (FSRenameItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem,
              let srcDir = sourceDirectory as? BottomlessFSItem,
              let dstDir = destinationDirectory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let overFS = overItem as? BottomlessFSItem
        let overInode: UInt64 = overFS?.inode ?? 0
        let overKind: UInt8 = overFS?.kind ?? 0

        var itemRaw = BottomlessFileAttr()
        var srcDirRaw = BottomlessFileAttr()
        var dstDirRaw = BottomlessFileAttr()
        var overRaw = BottomlessFileAttr()
        let srcData = sourceName.data
        let dstData = destinationName.data
        let rc: Int32 = srcData.withUnsafeBytes { srcRaw in
            dstData.withUnsafeBytes { dstRaw in
                bottomless_vfs_rename_with_attrs(
                    active.session,
                    srcDir.inode,
                    srcRaw.bindMemory(to: UInt8.self).baseAddress,
                    srcRaw.count,
                    dstDir.inode,
                    dstRaw.bindMemory(to: UInt8.self).baseAddress,
                    dstRaw.count,
                    false,
                    fsItem.inode,
                    overInode,
                    overKind,
                    &itemRaw,
                    &srcDirRaw,
                    &dstDirRaw,
                    &overRaw
                )
            }
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        recordParent(child: fsItem.inode, kind: fsItem.kind, parent: dstDir.inode)

        let overAttrs: FSItem.Attributes? = overFS == nil
            ? nil
            : makeFSAttributes(from: overRaw, mountUid: mountUid, mountGid: mountGid)

        guard let result = FSRenameItemResult(
            newName: destinationName,
            renamedItemAttributes: makeFSAttributes(
                from: itemRaw,
                mountUid: mountUid,
                mountGid: mountGid,
                parentCoreInode: dstDir.inode
            ),
            sourceDirectoryAttributes: makeFSAttributes(from: srcDirRaw, mountUid: mountUid, mountGid: mountGid),
            destinationDirectoryAttributes: makeFSAttributes(from: dstDirRaw, mountUid: mountUid, mountGid: mountGid),
            overItemAttributes: overAttrs,
            freeSpace: .noUpdate
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func removeItem(
        _ item: FSItem,
        named name: FSFileName,
        from directory: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSRemoveItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem,
              let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var itemRaw = BottomlessFileAttr()
        var dirRaw = BottomlessFileAttr()
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            bottomless_vfs_remove_with_attrs(
                active.session,
                dirItem.inode,
                raw.bindMemory(to: UInt8.self).baseAddress,
                raw.count,
                fsItem.inode,
                fsItem.kind,
                &itemRaw,
                &dirRaw
            )
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        guard let result = FSRemoveItemResult(
            itemAttributes: makeFSAttributes(from: itemRaw, mountUid: mountUid, mountGid: mountGid),
            directoryAttributes: makeFSAttributes(from: dirRaw, mountUid: mountUid, mountGid: mountGid),
            freeSpace: .noUpdate
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func getAttributes(
        _ desiredAttributes: FSItem.GetAttributesRequest,
        of item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSGetAttributesResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let attrEpoch = xattrEpoch.current()
        var rawAttr = BottomlessFileAttr()
        let rc = bottomless_vfs_getattr(active.session, fsItem.inode, &rawAttr)
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        fsItem.xattrHint.refresh(hasXattrs: rawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        let attrs = makeFSAttributes(from: rawAttr, mountUid: mountUid, mountGid: mountGid)
        guard let result = FSGetAttributesResult(attributes: attrs) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func setAttributes(
        _ newAttributes: FSItem.SetAttributesRequest,
        on item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSSetAttributesResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        // Per FSVolume.h:987, ignore `.size` on directories and symlinks without error.
        let ignoreSize = (fsItem.kind == UInt8(BOTTOMLESS_NODE_DIRECTORY)
            || fsItem.kind == UInt8(BOTTOMLESS_NODE_SYMLINK))

        let attrEpoch = xattrEpoch.current()
        var consumed: FSItem.Attribute = []
        var outAttr = BottomlessFileAttr()
        if var req = buildExtraSetAttr(
            from: newAttributes,
            excludingModeOwner: false,
            ignoreSize: ignoreSize,
            consumed: &consumed
        ) {
            let rc = bottomless_vfs_setattr(active.session, fsItem.inode, &req, &outAttr)
            if rc != 0 {
                onceReply.fail(PosixErrno(rc).nsError)
                return
            }
        } else {
            let rc = bottomless_vfs_getattr(active.session, fsItem.inode, &outAttr)
            if rc != 0 {
                onceReply.fail(PosixErrno(rc).nsError)
                return
            }
        }

        fsItem.xattrHint.refresh(hasXattrs: outAttr.hasXattrs, observedAtEpoch: attrEpoch)
        newAttributes.consumedAttributes = consumed
        guard let result = FSSetAttributesResult(
            attributes: makeFSAttributes(from: outAttr, mountUid: mountUid, mountGid: mountGid),
            freeSpace: .noUpdate
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    private func replyDirectoryVerifierFromGetAttr(
        session: OpaquePointer,
        dirItem: BottomlessFSItem,
        reply: OnceResultReply<FSEnumerateDirectoryResult>
    ) {
        let attrEpoch = xattrEpoch.current()
        var dirAttr = BottomlessFileAttr()
        let dirAttrRc = bottomless_vfs_getattr(session, dirItem.inode, &dirAttr)
        if dirAttrRc != 0 {
            reply.fail(PosixErrno(dirAttrRc).nsError)
            return
        }
        dirItem.xattrHint.refresh(hasXattrs: dirAttr.hasXattrs, observedAtEpoch: attrEpoch)
        let rawVerifier = UInt64(bitPattern: dirAttr.mtime_ns) ^ dirAttr.generation
        let dirVerifier: UInt64 = rawVerifier == 0 ? 1 : rawVerifier
        guard let result = FSEnumerateDirectoryResult(verifier: dirVerifier) else {
            reply.fail(PosixErrno(EIO).nsError)
            return
        }
        reply.succeed(result)
    }

    func enumerateDirectory(
        _ directory: FSItem,
        startingAt cookie: FSDirectoryCookie,
        verifier: FSDirectoryVerifier,
        attributes: FSItem.GetAttributesRequest?,
        packer: FSDirectoryEntryPacker,
        context: FSContext,
        replyHandler reply: @escaping (FSEnumerateDirectoryResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let includeDots = (attributes == nil)
        let startCookie = cookie.rawValue

        if includeDots {
            if startCookie == 0 {
                let packedDot = packer.packEntry(
                    name: FSFileName(string: "."),
                    itemType: .directory,
                    itemID: fsItemIdentifier(forCoreInode: dirItem.inode),
                    nextCookie: FSDirectoryCookie(rawValue: 1),
                    attributes: nil
                )
                if !packedDot {
                    replyDirectoryVerifierFromGetAttr(
                        session: active.session,
                        dirItem: dirItem,
                        reply: onceReply
                    )
                    return
                }
            }
            if startCookie <= 1 {
                let parent = parentInode(for: dirItem.inode)
                let packedDotDot = packer.packEntry(
                    name: FSFileName(string: ".."),
                    itemType: .directory,
                    itemID: fsItemIdentifier(forCoreInode: parent),
                    nextCookie: FSDirectoryCookie(rawValue: 2),
                    attributes: nil
                )
                if !packedDotDot {
                    replyDirectoryVerifierFromGetAttr(
                        session: active.session,
                        dirItem: dirItem,
                        reply: onceReply
                    )
                    return
                }
            }
        }

        let vfsOffset = DirectoryEnumerator.initialVfsOffset(
            startCookie: startCookie,
            includeDots: includeDots
        )
        var dirVerifier: UInt64 = 0

        let rc: Int32
        if attributes != nil {
            rc = DirectoryEnumerator.streamPages(
                startOffset: vfsOffset,
                pageSize: DirectoryEnumerator.defaultPageSize,
                fetchPage: { offset, maxEntries, eof, consume in
                    var packedBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
                    var pageVerifier: UInt64 = 0
                    var pageEof = false
                    let pageRc = bottomless_vfs_readdirplus_limited(
                        active.session,
                        dirItem.inode,
                        offset,
                        maxEntries,
                        &packedBuf,
                        nil,
                        &pageVerifier,
                        &pageEof
                    )
                    defer {
                        bottomless_byte_buf_free(packedBuf)
                    }
                    if pageRc != 0 {
                        return pageRc
                    }
                    if dirVerifier == 0 && pageVerifier != 0 {
                        dirVerifier = pageVerifier
                    }
                    eof = pageEof
                    if let ptr = packedBuf.ptr, packedBuf.len > 0 {
                        let raw = UnsafeRawBufferPointer(start: ptr, count: packedBuf.len)
                        try consume(raw)
                    }
                    return 0
                },
                onEntry: { entryCookie, entryAttr, nameBytes in
                    let fsName = FSFileName(data: Data(nameBytes))
                    let itemType = toFSItemType(entryAttr.kind)
                    let itemID = fsItemIdentifier(forCoreInode: entryAttr.inode)
                    let nextCookieRaw = DirectoryEnumerator.nextFSCookie(
                        entryCookie: entryCookie,
                        includeDots: false
                    )
                    let nextCookie = FSDirectoryCookie(rawValue: nextCookieRaw)
                    let entryAttrs = makeFSAttributes(
                        from: entryAttr,
                        mountUid: mountUid,
                        mountGid: mountGid,
                        parentCoreInode: dirItem.inode
                    )
                    return packer.packEntry(
                        name: fsName,
                        itemType: itemType,
                        itemID: itemID,
                        nextCookie: nextCookie,
                        attributes: entryAttrs
                    )
                }
            )
        } else {
            rc = DirectoryEnumerator.streamLitePages(
                startOffset: vfsOffset,
                pageSize: DirectoryEnumerator.defaultPageSize,
                fetchPage: { offset, maxEntries, eof, consume in
                    var packedBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
                    var pageVerifier: UInt64 = 0
                    var pageEof = false
                    let pageRc = bottomless_vfs_readdir_limited(
                        active.session,
                        dirItem.inode,
                        offset,
                        maxEntries,
                        &packedBuf,
                        nil,
                        &pageVerifier,
                        &pageEof
                    )
                    defer {
                        bottomless_byte_buf_free(packedBuf)
                    }
                    if pageRc != 0 {
                        return pageRc
                    }
                    if dirVerifier == 0 && pageVerifier != 0 {
                        dirVerifier = pageVerifier
                    }
                    eof = pageEof
                    if let ptr = packedBuf.ptr, packedBuf.len > 0 {
                        let raw = UnsafeRawBufferPointer(start: ptr, count: packedBuf.len)
                        try consume(raw)
                    }
                    return 0
                },
                onEntry: { entryCookie, entryInode, entryKind, nameBytes in
                    let fsName = FSFileName(data: Data(nameBytes))
                    let itemType = toFSItemType(entryKind)
                    let itemID = fsItemIdentifier(forCoreInode: entryInode)
                    let nextCookieRaw = DirectoryEnumerator.nextFSCookie(
                        entryCookie: entryCookie,
                        includeDots: true
                    )
                    let nextCookie = FSDirectoryCookie(rawValue: nextCookieRaw)
                    return packer.packEntry(
                        name: fsName,
                        itemType: itemType,
                        itemID: itemID,
                        nextCookie: nextCookie,
                        attributes: nil
                    )
                }
            )
        }

        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let finalVerifier: UInt64 = dirVerifier != 0 ? dirVerifier : 1
        guard let result = FSEnumerateDirectoryResult(verifier: finalVerifier) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func readSymbolicLink(
        _ item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSReadSymlinkResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let attrEpoch = xattrEpoch.current()
        var targetBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        var rawAttr = BottomlessFileAttr()
        let rc = bottomless_vfs_readlink(active.session, fsItem.inode, &targetBuf, &rawAttr)
        defer {
            bottomless_byte_buf_free(targetBuf)
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        fsItem.xattrHint.refresh(hasXattrs: rawAttr.hasXattrs, observedAtEpoch: attrEpoch)

        let targetData: Data
        if let ptr = targetBuf.ptr, targetBuf.len > 0 {
            targetData = Data(bytes: ptr, count: targetBuf.len)
        } else {
            targetData = Data()
        }

        guard let result = FSReadSymlinkResult(
            contents: FSFileName(data: targetData),
            symlinkAttributes: makeFSAttributes(from: rawAttr, mountUid: mountUid, mountGid: mountGid)
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    // MARK: - FSVolume.ReadWriteHandler

    func read(
        from item: FSItem,
        at offset: off_t,
        length: Int,
        into buffer: FSMutableFileDataBuffer,
        replyHandler reply: @escaping (FSReadFileResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem, offset >= 0, length >= 0 else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let attrEpoch = xattrEpoch.current()
        let requestedLen = min(length, buffer.length)
        var bytesRead: Int = 0
        var rawAttr = BottomlessFileAttr()

        if let pinned = active.coordinator.acquireReadHandle(for: fsItem.inode) {
            let inlineRc: Int32 = buffer.withUnsafeMutableBytes { rawBuf in
                let copyLen = min(requestedLen, rawBuf.count)
                let basePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return bottomless_vfs_try_read_inline_into(
                    active.session,
                    pinned,
                    UInt64(offset),
                    basePtr,
                    copyLen,
                    &bytesRead,
                    &rawAttr
                )
            }

            if inlineRc == BOTTOMLESS_READ_NEEDS_HYDRATE {
                // Buffer pointer did NOT escape withUnsafeMutableBytes; Hydrate asynchronously.
                // Ownership of pinned handle transfers to ColdReadCallbackContext.
                let coldCtx = ColdReadCallbackContext(
                    fsItem: fsItem,
                    xattrObservedEpoch: attrEpoch,
                    mountUid: mountUid,
                    mountGid: mountGid,
                    pinnedHandle: pinned,
                    coordinator: active.coordinator,
                    buffer: buffer,
                    reply: onceReply
                )
                let ctxPtr = Unmanaged.passRetained(coldCtx).toOpaque()
                let readSize = UInt32(clamping: requestedLen)
                bottomless_vfs_read_cold_async(
                    active.session,
                    pinned,
                    UInt64(offset),
                    readSize,
                    ctxPtr,
                    bottomlessColdReadCallback
                )
                return
            }

            active.coordinator.releaseReadHandle(fh: pinned)
            if inlineRc != 0 {
                onceReply.fail(PosixErrno(inlineRc).nsError)
                return
            }
        } else {
            // Unopened stateless read fast path (CS-06): single handle-less FFI crossing
            // returning bytes + inline attributes without open/release or LockManager churn.
            let inlineRc: Int32 = buffer.withUnsafeMutableBytes { rawBuf in
                let copyLen = min(requestedLen, rawBuf.count)
                let basePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return bottomless_vfs_try_read_inode_into(
                    active.session,
                    fsItem.inode,
                    UInt64(offset),
                    basePtr,
                    copyLen,
                    &bytesRead,
                    &rawAttr
                )
            }

            if inlineRc == BOTTOMLESS_READ_NEEDS_HYDRATE {
                let coldCtx = ColdReadCallbackContext(
                    fsItem: fsItem,
                    xattrObservedEpoch: attrEpoch,
                    mountUid: mountUid,
                    mountGid: mountGid,
                    pinnedHandle: nil,
                    coordinator: nil,
                    buffer: buffer,
                    reply: onceReply
                )
                let ctxPtr = Unmanaged.passRetained(coldCtx).toOpaque()
                let readSize = UInt32(clamping: requestedLen)
                bottomless_vfs_read_inode_cold_async(
                    active.session,
                    fsItem.inode,
                    UInt64(offset),
                    readSize,
                    ctxPtr,
                    bottomlessColdReadCallback
                )
                return
            }

            if inlineRc != 0 {
                onceReply.fail(PosixErrno(inlineRc).nsError)
                return
            }
        }

        fsItem.xattrHint.refresh(hasXattrs: rawAttr.hasXattrs, observedAtEpoch: attrEpoch)
        guard let result = FSReadFileResult(
            bytesRead: bytesRead,
            itemAttributes: makeFSAttributes(from: rawAttr, mountUid: mountUid, mountGid: mountGid)
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func write(
        contents: Data,
        to item: FSItem,
        at offset: off_t,
        replyHandler reply: @escaping (FSWriteFileResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem, offset >= 0 else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let attrEpoch = xattrEpoch.current()
        switch active.coordinator.write(
            inode: fsItem.inode,
            offset: UInt64(offset),
            data: contents
        ) {
        case .failure(let errno):
            onceReply.fail(errno.nsError)
        case .success(let writeRes):
            fsItem.xattrHint.refresh(hasXattrs: writeRes.attr.hasXattrs, observedAtEpoch: attrEpoch)
            guard let result = FSWriteFileResult(
                bytesWritten: Int(writeRes.bytesWritten),
                itemAttributes: makeFSAttributes(from: writeRes.attr, mountUid: mountUid, mountGid: mountGid),
                freeSpace: .noUpdate
            ) else {
                onceReply.fail(PosixErrno(EIO).nsError)
                return
            }
            onceReply.succeed(result)
        }
    }

    // MARK: - FSVolume.DataCacheHandler

    func open(
        _ item: FSItem,
        modes: FSVolume.OpenModes,
        cacheMode: FSVolume.DataCacheMode,
        context: FSContext,
        replyHandler reply: @escaping (FSOpenItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let wantWrite = modes.contains(.write)
        let isReadOnly = bottomless_session_is_readonly(active.session)
        switch active.coordinator.openItem(
            inode: fsItem.inode,
            wantWrite: wantWrite,
            requestedCacheMode: fromFSDataCacheMode(cacheMode),
            isFenced: isReadOnly
        ) {
        case .failure(let errno):
            onceReply.fail(errno.nsError)
        case .success(let granted):
            let result = FSOpenItemResult(grantedCoherency: toFSCoherencyType(granted))
            onceReply.succeed(result)
        }
    }

    func close(
        _ item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping () -> Void
    ) {
        let onceReply = OnceVoidReply(reply)
        if let active = activeSession(), let fsItem = item as? BottomlessFSItem {
            active.coordinator.closeItem(inode: fsItem.inode)
        }
        onceReply.callOnce()
    }

    func upgrade(
        _ item: FSItem,
        cacheMode: FSVolume.DataCacheMode,
        context: FSContext,
        replyHandler reply: @escaping (FSUpgradeItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let wantWrite = (cacheMode == .readWriteWithCache)
        let isReadOnly = bottomless_session_is_readonly(active.session)
        switch active.coordinator.upgradeItem(
            inode: fsItem.inode,
            wantWrite: wantWrite,
            requestedCacheMode: fromFSDataCacheMode(cacheMode),
            isFenced: isReadOnly
        ) {
        case .failure(let errno):
            onceReply.fail(errno.nsError)
        case .success(let granted):
            let result = FSUpgradeItemResult(grantedCoherency: toFSCoherencyType(granted))
            onceReply.succeed(result)
        }
    }

    // MARK: - FSVolume.XattrHandler

    var xattrOperationsInhibited: Bool {
        loadNoXattr
    }

    func getXattr(
        named name: FSFileName,
        of item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSGetXattrResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        // Fast path: items known to have zero extended attributes short-circuit `com.apple.*`
        // and any other xattr lookups directly in Swift without an FFI crossing.
        if !fsItem.xattrHint.mayHaveXattrs {
            onceReply.fail(PosixErrno(ENOATTR).nsError)
            return
        }

        var valueBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            bottomless_vfs_getxattr(
                active.session,
                fsItem.inode,
                raw.bindMemory(to: UInt8.self).baseAddress,
                raw.count,
                &valueBuf
            )
        }
        if rc != 0 {
            bottomless_byte_buf_free(valueBuf)
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let data: Data
        if let ptr = valueBuf.ptr, valueBuf.len > 0 {
            let ownedBuf = valueBuf
            data = Data(
                bytesNoCopy: UnsafeMutableRawPointer(ptr),
                count: ownedBuf.len,
                deallocator: .custom { _, _ in
                    bottomless_byte_buf_free(ownedBuf)
                }
            )
        } else {
            bottomless_byte_buf_free(valueBuf)
            data = Data()
        }
        guard let result = FSGetXattrResult(xattrValue: data) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func setXattr(
        named name: FSFileName,
        to value: Data?,
        on item: FSItem,
        policy: FSVolume.SetXattrPolicy,
        context: FSContext,
        replyHandler reply: @escaping (FSSetXattrResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let nameData = name.data
        let rc: Int32
        if policy == .delete {
            rc = nameData.withUnsafeBytes { raw in
                bottomless_vfs_removexattr(
                    active.session,
                    fsItem.inode,
                    raw.bindMemory(to: UInt8.self).baseAddress,
                    raw.count
                )
            }
        } else {
            fsItem.xattrHint.beginSetXattr()
            defer {
                fsItem.xattrHint.endSetXattr(completedAtEpoch: xattrEpoch.advance())
            }
            let flags: UInt32
            switch policy {
            case .alwaysSet:
                flags = BOTTOMLESS_XATTR_CREATE_OR_REPLACE
            case .mustCreate:
                flags = BOTTOMLESS_XATTR_CREATE
            case .mustReplace:
                flags = BOTTOMLESS_XATTR_REPLACE
            default:
                flags = BOTTOMLESS_XATTR_CREATE_OR_REPLACE
            }
            let payload = value ?? Data()
            rc = nameData.withUnsafeBytes { nameRaw in
                payload.withUnsafeBytes { valRaw in
                    bottomless_vfs_setxattr(
                        active.session,
                        fsItem.inode,
                        nameRaw.bindMemory(to: UInt8.self).baseAddress,
                        nameRaw.count,
                        valRaw.bindMemory(to: UInt8.self).baseAddress,
                        valRaw.count,
                        flags
                    )
                }
            }
        }

        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        guard let result = FSSetXattrResult(freeSpace: .noUpdate) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func listXattrs(
        of item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSListXattrsResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        if !fsItem.xattrHint.mayHaveXattrs {
            guard let result = FSListXattrsResult(xattrNames: []) else {
                onceReply.fail(PosixErrno(EIO).nsError)
                return
            }
            onceReply.succeed(result)
            return
        }

        let attrEpoch = xattrEpoch.current()
        var listBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        let rc = bottomless_vfs_listxattr(active.session, fsItem.inode, &listBuf)
        if rc != 0 {
            bottomless_byte_buf_free(listBuf)
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var names: [FSFileName] = []
        if let base = listBuf.ptr, listBuf.len > 0 {
            // Zero-copy views over the FFI NUL-delimited buffer; FSFileName(data:) copies once.
            var nameStart = 0
            var index = 0
            while index <= listBuf.len {
                if index == listBuf.len || base[index] == 0 {
                    let nameLen = index - nameStart
                    if nameLen > 0 {
                        let nameData = Data(
                            bytesNoCopy: UnsafeMutableRawPointer(base + nameStart),
                            count: nameLen,
                            deallocator: .none
                        )
                        names.append(FSFileName(data: nameData))
                    }
                    nameStart = index + 1
                }
                index += 1
            }
        }
        bottomless_byte_buf_free(listBuf)
        if names.isEmpty {
            fsItem.xattrHint.refresh(hasXattrs: false, observedAtEpoch: attrEpoch)
        }

        guard let result = FSListXattrsResult(xattrNames: names) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    // MARK: - FSVolume.ItemDeactivationHandler

    var itemDeactivationPolicy: FSVolume.ItemDeactivationOptions {
        .forRemovedItems
    }

    func deactivateItem(
        _ item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSDeactivateItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        if let active = activeSession(), let fsItem = item as? BottomlessFSItem {
            // `itemDeactivationPolicy` is `.forRemovedItems`, so `item` is unlinked with zero
            // remaining active references. Discard cached/dirty UBC pages strictly outside all
            // locks, then close `WriteBackCoordinator` handles so `bottomless_vfs_release` sweeps
            // `work/<inode>.dat` and the `nlink == 0` inode promptly.
            if fsItem.kind == UInt8(BOTTOMLESS_NODE_REGULAR) {
                _ = self.setCacheState(
                    for: fsItem,
                    cacheMode: .none,
                    coherencyType: .noCache,
                    action: .invalidate
                )
            }
            active.coordinator.closeItem(inode: fsItem.inode)
        }
        guard let result = FSDeactivateItemResult(freeSpace: .noUpdate) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    // MARK: - FSVolume.AccessCheckHandler

    var isAccessCheckInhibited: Bool {
        !isEffectiveReadOnly
    }

    func checkAccess(
        to theItem: FSItem,
        requestedAccess access: FSVolume.AccessMask,
        context: FSContext,
        replyHandler reply: @escaping (FSCheckAccessResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = theItem as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let writeMask: FSVolume.AccessMask = [
            .writeData,
            .appendData,
            .delete,
            .deleteChild,
            .writeAttributes,
            .writeXattr,
            .writeSecurity,
            .takeOwnership,
        ]
        if !access.intersection(writeMask).isEmpty && bottomless_session_is_readonly(active.session) {
            onceReply.fail(PosixErrno(EROFS).nsError)
            return
        }

        var rawAttr = BottomlessFileAttr()
        let rc = bottomless_vfs_getattr(active.session, fsItem.inode, &rawAttr)
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let allowed = evaluatePosixAccess(
            attr: rawAttr,
            mountUid: mountUid,
            mountGid: mountGid,
            access: access,
            context: context
        )
        guard let result = FSCheckAccessResult(accessAllowed: allowed) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    // MARK: - FSVolume.SeekRegionHandler

    var isSeekRegionInhibited: Bool { false }

    func seek(
        within item: FSItem,
        from offset: off_t,
        region: FSVolume.SeekRegion,
        context: FSContext,
        replyHandler reply: @escaping (FSSeekRegionResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        guard let fsItem = item as? BottomlessFSItem, offset >= 0 else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }
        guard fsItem.kind == UInt8(BOTTOMLESS_NODE_REGULAR) else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }

        var rawAttr = BottomlessFileAttr()
        let rc = bottomless_vfs_getattr(active.session, fsItem.inode, &rawAttr)
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let requested = UInt64(offset)
        let returned: UInt64?
        switch region {
        case .data:
            returned = requested < rawAttr.size ? requested : nil
        case .hole:
            // Conservative all-data view of a regular file: EOF is the next hole boundary.
            returned = requested < rawAttr.size ? rawAttr.size : nil
        @unknown default:
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }
        guard let returned else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        onceReply.succeed(FSSeekRegionResult(returnedOffset: off_t(clamping: returned)))
    }

    // MARK: - FSVolume.RenameHandler

    func setVolumeName(
        _ name: FSFileName,
        context: FSContext,
        replyHandler reply: @escaping (FSVolumeRenameResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let active = activeSession() else {
            onceReply.fail(PosixErrno(ENXIO).nsError)
            return
        }
        if bottomless_session_is_readonly(active.session) {
            onceReply.fail(PosixErrno(EROFS).nsError)
            return
        }
        self.name = name
        guard let result = FSVolumeRenameResult(newName: name) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }
}

// MARK: - Attribute & Type Conversion Helpers

@available(macOS 27.0, *)
private func fsItemIdentifier(forCoreInode inode: UInt64) -> FSItem.Identifier {
    if inode == 0 {
        return .invalid
    }
    if inode == 1 {
        return .rootDirectory
    }
    return FSItem.Identifier(inode + 1)
}

@available(macOS 27.0, *)
private func toFSItemType(_ kind: UInt8) -> FSItem.ItemType {
    switch kind {
    case UInt8(BOTTOMLESS_NODE_REGULAR):
        return .file
    case UInt8(BOTTOMLESS_NODE_DIRECTORY):
        return .directory
    case UInt8(BOTTOMLESS_NODE_SYMLINK):
        return .symlink
    default:
        return .unknown
    }
}

private func remapSeededOwner(
    uid: UInt32,
    gid: UInt32,
    mountUid: UInt32,
    mountGid: UInt32
) -> (uid: UInt32, gid: UInt32) {
    if mountUid != 0 && uid == 0 && gid == 0 {
        return (mountUid, mountGid)
    }
    return (uid, gid)
}

private func timespecFromNanoseconds(_ ns: Int64) -> timespec {
    let sec: Int64
    if ns >= 0 {
        sec = ns / 1_000_000_000
    } else {
        sec = ((ns + 1) / 1_000_000_000) - 1
    }
    let (secNs, mulOverflow) = sec.multipliedReportingOverflow(by: 1_000_000_000)
    let nsec: Int64
    if mulOverflow {
        nsec = 0
    } else {
        let (diff, subOverflow) = ns.subtractingReportingOverflow(secNs)
        nsec = subOverflow ? 0 : diff
    }
    return timespec(tv_sec: Int(clamping: sec), tv_nsec: Int(clamping: nsec))
}

private func nanosecondsFromTimespec(_ ts: timespec) -> Int64 {
    let sec64 = Int64(ts.tv_sec)
    let (secNs, mulOverflow) = sec64.multipliedReportingOverflow(by: 1_000_000_000)
    if mulOverflow {
        return sec64 >= 0 ? Int64.max : Int64.min
    }
    let nsec64 = Int64(ts.tv_nsec)
    let (total, addOverflow) = secNs.addingReportingOverflow(nsec64)
    if addOverflow {
        return nsec64 >= 0 ? Int64.max : Int64.min
    }
    return total
}

@available(macOS 27.0, *)
private func makeFSAttributes(
    from raw: BottomlessFileAttr,
    mountUid: UInt32,
    mountGid: UInt32,
    parentCoreInode: UInt64? = nil
) -> FSItem.Attributes {
    let attrs = FSItem.Attributes()
    let owner = remapSeededOwner(uid: raw.uid, gid: raw.gid, mountUid: mountUid, mountGid: mountGid)
    attrs.type = toFSItemType(raw.kind)
    attrs.mode = raw.mode
    attrs.linkCount = raw.nlink
    attrs.uid = owner.uid
    attrs.gid = owner.gid
    attrs.flags = inodeFlagsToBsdFlags(raw.flags)
    attrs.size = raw.size
    let (rounded, allocOverflow) = raw.size.addingReportingOverflow(4095)
    attrs.allocSize = allocOverflow ? (UInt64.max & ~4095) : ((rounded / 4096) * 4096)
    attrs.fileID = fsItemIdentifier(forCoreInode: raw.inode)
    if let parent = parentCoreInode {
        attrs.parentID = fsItemIdentifier(forCoreInode: parent)
    } else if raw.inode == 1 {
        attrs.parentID = .parentOfRoot
    }
    attrs.accessTime = timespecFromNanoseconds(raw.atime_ns)
    attrs.modifyTime = timespecFromNanoseconds(raw.mtime_ns)
    attrs.changeTime = timespecFromNanoseconds(raw.ctime_ns)
    attrs.birthTime = timespecFromNanoseconds(raw.crtime_ns)
    return attrs
}

@available(macOS 27.0, *)
private func buildExtraSetAttr(
    from req: FSItem.SetAttributesRequest,
    excludingModeOwner: Bool,
    ignoreSize: Bool = false,
    consumed: inout FSItem.Attribute
) -> BottomlessSetAttr? {
    var out = BottomlessSetAttr()
    var mask: UInt32 = 0

    if !excludingModeOwner {
        if req.isValid(.mode) {
            out.mode = req.mode
            mask |= BOTTOMLESS_SETATTR_MODE
            consumed.insert(.mode)
        }
        if req.isValid(.uid) {
            out.uid = req.uid
            mask |= BOTTOMLESS_SETATTR_UID
            consumed.insert(.uid)
        }
        if req.isValid(.gid) {
            out.gid = req.gid
            mask |= BOTTOMLESS_SETATTR_GID
            consumed.insert(.gid)
        }
    }
    if req.isValid(.size) && !ignoreSize {
        out.size = req.size
        mask |= BOTTOMLESS_SETATTR_SIZE
        consumed.insert(.size)
    }
    if req.isValid(.accessTime) {
        out.atime_ns = nanosecondsFromTimespec(req.accessTime)
        mask |= BOTTOMLESS_SETATTR_ATIME
        consumed.insert(.accessTime)
    }
    if req.isValid(.modifyTime) {
        out.mtime_ns = nanosecondsFromTimespec(req.modifyTime)
        mask |= BOTTOMLESS_SETATTR_MTIME
        consumed.insert(.modifyTime)
    }
    if req.isValid(.changeTime) {
        out.ctime_ns = nanosecondsFromTimespec(req.changeTime)
        mask |= BOTTOMLESS_SETATTR_CTIME
        consumed.insert(.changeTime)
    }
    if req.isValid(.birthTime) {
        out.crtime_ns = nanosecondsFromTimespec(req.birthTime)
        mask |= BOTTOMLESS_SETATTR_CRTIME
        consumed.insert(.birthTime)
    }
    if req.isValid(.flags) {
        out.flags = bsdFlagsToInodeFlags(req.flags)
        mask |= BOTTOMLESS_SETATTR_FLAGS
        consumed.insert(.flags)
    }

    if mask == 0 {
        return nil
    }
    out.valid_mask = mask
    return out
}

@available(macOS 27.0, *)
private func evaluatePosixAccess(
    attr: BottomlessFileAttr,
    mountUid: UInt32,
    mountGid: UInt32,
    access: FSVolume.AccessMask,
    context: FSContext
) -> Bool {
    let euid = context.effectiveUserID
    if euid == 0 {
        return true
    }

    let owner = remapSeededOwner(uid: attr.uid, gid: attr.gid, mountUid: mountUid, mountGid: mountGid)
    let mode = attr.mode
    let shift: UInt32
    if UInt32(clamping: euid) == owner.uid {
        shift = 6
    } else if UInt32(clamping: context.effectiveGroupID) == owner.gid {
        shift = 3
    } else {
        shift = 0
    }
    let perms = (mode >> shift) & 0o7

    if access.contains(.readData) && (perms & 0o4) == 0 {
        return false
    }
    if (access.contains(.writeData) || access.contains(.appendData) || access.contains(.deleteChild))
        && (perms & 0o2) == 0
    {
        return false
    }
    if access.contains(.execute) && (perms & 0o1) == 0 {
        return false
    }
    return true
}

@available(macOS 27.0, *)
private func fromFSDataCacheMode(_ mode: FSVolume.DataCacheMode) -> DataCacheMode {
    switch mode {
    case .none:
        return .none
    case .readWithCache:
        return .readWithCache
    case .readWriteWithCache:
        return .readWriteWithCache
    @unknown default:
        return .none
    }
}

@available(macOS 27.0, *)
private func toFSDataCacheMode(_ mode: DataCacheMode) -> FSVolume.DataCacheMode {
    switch mode {
    case .none:
        return .none
    case .readWithCache:
        return .readWithCache
    case .readWriteWithCache:
        return .readWriteWithCache
    }
}

@available(macOS 27.0, *)
private func toFSCoherencyType(_ type: CacheCoherencyType) -> FSVolume.KernelCacheCoherencyType {
    switch type {
    case .noCache:
        return .noCache
    case .readCache:
        return .readCache
    case .writeThrough:
        return .writeThrough
    case .writeBack:
        return .writeBack
    }
}

@available(macOS 27.0, *)
private func toFSCoherencyAction(_ action: CacheCoherencyAction) -> FSVolume.KernelCacheCoherencyAction {
    switch action {
    case .push:
        return .push
    case .pushInvalidate:
        return .pushInvalidate
    case .invalidate:
        return .invalidate
    case .update:
        return .update
    case .revoke:
        return .revoke
    }
}

private func withOptionalCString<R>(
    _ string: String?,
    _ body: (UnsafePointer<CChar>?) -> R
) -> R {
    guard let string else {
        return body(nil)
    }
    return string.withCString { ptr in
        body(ptr)
    }
}
#endif

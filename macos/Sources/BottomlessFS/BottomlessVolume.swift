#if canImport(FSKit)
import BottomlessFSKitCore
import CBottomlessFSKit
import Darwin
import FSKit
import Foundation

/// FSKit `FSItem` subclass carrying the `bottomless-core` inode number and kind.
@available(macOS 27.0, *)
final class BottomlessFSItem: FSItem, @unchecked Sendable {
    let inode: UInt64
    let kind: UInt8

    init(inode: UInt64, kind: UInt8) {
        self.inode = inode
        self.kind = kind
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
    let session: OpaquePointer
    let inode: UInt64
    let transientHandleToRelease: UInt64?
    let buffer: FSMutableFileDataBuffer
    let reply: OnceResultReply<FSReadFileResult>

    init(
        session: OpaquePointer,
        inode: UInt64,
        transientHandleToRelease: UInt64?,
        buffer: FSMutableFileDataBuffer,
        reply: OnceResultReply<FSReadFileResult>
    ) {
        self.session = session
        self.inode = inode
        self.transientHandleToRelease = transientHandleToRelease
        self.buffer = buffer
        self.reply = reply
    }
}

@available(macOS 27.0, *)
private func bottomlessColdReadCallback(
    _ ctxPtr: UnsafeMutableRawPointer?,
    _ errnoCode: Int32,
    _ dataPtr: UnsafePointer<UInt8>?,
    _ len: Int
) {
    guard let ctxPtr else { return }
    let box = Unmanaged<ColdReadCallbackContext>.fromOpaque(ctxPtr).takeRetainedValue()
    defer {
        if let fh = box.transientHandleToRelease {
            _ = bottomless_vfs_release(box.session, fh)
        }
    }

    if errnoCode != 0 {
        box.reply.fail(PosixErrno(errnoCode).nsError)
        return
    }

    let copiedBytes: Int = box.buffer.withUnsafeMutableBytes { dst in
        let count = min(len, dst.count)
        if count > 0, let src = dataPtr, let dstBase = dst.baseAddress {
            dstBase.copyMemory(from: src, byteCount: count)
        }
        return count
    }

    var rawAttr = BottomlessFileAttr()
    let attrRc = bottomless_vfs_getattr(box.session, box.inode, &rawAttr)
    if attrRc != 0 {
        box.reply.fail(PosixErrno(attrRc).nsError)
        return
    }
    let attrs = makeFSAttributes(from: rawAttr)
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
    FSVolume.RenameHandler,
    KernelCacheController,
    @unchecked Sendable
{
    private static let rootCoreInode: UInt64 = 1

    private let session: OpaquePointer
    private let backend: LiveFFIVolumeBackend
    private let coordinator: WriteBackCoordinator<BottomlessFSItem>

    init(
        session: OpaquePointer,
        volumeID: FSVolume.Identifier,
        volumeName: FSFileName
    ) {
        self.session = session
        self.backend = LiveFFIVolumeBackend(session: session)
        self.coordinator = WriteBackCoordinator<BottomlessFSItem>(backend: backend)
        super.init(volumeID: volumeID, volumeName: volumeName)
        self.coordinator.attachCacheController(self)
    }

    // MARK: - Cache Control & Memory Pressure Entrypoints

    @discardableResult
    func pushAllDirtyCaches() -> Int32 {
        coordinator.pushAllDirtyCaches()
    }

    @discardableResult
    func invalidateEvictedInodes(_ inodes: [UInt64]) -> Int32 {
        coordinator.invalidateEvictedInodes(inodes)
    }

    func handleLeaseFenced() {
        coordinator.handleLeaseFenced()
    }

    func trimMemory(aggressive: Bool) {
        _ = bottomless_session_trim_memory(session, aggressive)
    }

    // MARK: - KernelCacheController

    func setCacheState(
        inode: UInt64,
        cacheMode: BottomlessFSKitCore.DataCacheMode,
        coherencyType: BottomlessFSKitCore.CacheCoherencyType,
        action: BottomlessFSKitCore.CacheCoherencyAction
    ) -> Int32 {
        guard let item = coordinator.item(for: inode) else {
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
        let policy = bottomless_session_case_policy(session)
        caps.caseFormat = (policy == UInt8(BOTTOMLESS_CASE_INSENSITIVE))
            ? .insensitiveCasePreserving
            : .sensitive
        return caps
    }

    var volumeStatistics: FSStatFSResult {
        let result = FSStatFSResult(fileSystemTypeName: "bottomless")
        var st = BottomlessStatFs()
        if bottomless_vfs_statfs(session, &st) == 0 {
            let blockSize = max(Int(st.bsize), 4096)
            result.blockSize = blockSize
            result.ioSize = max(Int(st.frsize), blockSize)
            result.totalBlocks = st.blocks
            result.freeBlocks = st.bfree
            result.availableBlocks = st.bavail
            result.usedBlocks = st.blocks >= st.bfree ? (st.blocks - st.bfree) : 0
            result.totalFiles = st.files
            result.freeFiles = st.ffree
        } else {
            result.blockSize = 4096
            result.ioSize = 65536
        }
        return result
    }

    var enableOpenUnlinkEmulation: Bool {
        false
    }

    var requestedMountOptions: FSVolume.MountOptions {
        bottomless_session_is_readonly(session) ? [.readOnly] : []
    }

    // MARK: - FSVolume.PathConfOperations

    var maximumLinkCount: Int { 32767 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { false }
    var truncatesLongNames: Bool { false }
    var maximumFileSizeInBits: Int { 64 }

    // MARK: - FSVolume.Handler Lifecycle

    func activateVolume(
        options: FSTaskOptions,
        replyHandler reply: @escaping (FSActivateResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        let rootItem = coordinator.getOrInsertItem(inode: Self.rootCoreInode) {
            BottomlessFSItem(inode: Self.rootCoreInode, kind: UInt8(BOTTOMLESS_NODE_DIRECTORY))
        }
        guard let result = FSActivateResult(rootItem: rootItem) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    func deactivateVolume(
        options: FSDeactivateOptions,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        // Per FSKit contract, avoid I/O here; unmount/synchronize already flushed state.
        OnceErrorReply(reply).callOnce(nil)
    }

    func mount(
        options: FSTaskOptions,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        OnceErrorReply(reply).callOnce(nil)
    }

    func unmount(replyHandler reply: @escaping () -> Void) {
        let onceReply = OnceVoidReply(reply)
        _ = coordinator.pushAllDirtyCaches()
        let syncCtx = SyncCallbackContext { _ in
            onceReply.callOnce()
        }
        let ctxPtr = Unmanaged.passRetained(syncCtx).toOpaque()
        bottomless_session_synchronize_async(session, ctxPtr, bottomlessSyncCallback)
    }

    func synchronize(
        flags: FSSyncFlags,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        let onceReply = OnceErrorReply(reply)
        _ = coordinator.pushAllDirtyCaches()
        let syncCtx = SyncCallbackContext { rc in
            let err: NSError? = rc == 0 ? nil : PosixErrno(rc).nsError
            onceReply.callOnce(err)
        }
        let ctxPtr = Unmanaged.passRetained(syncCtx).toOpaque()
        bottomless_session_synchronize_async(session, ctxPtr, bottomlessSyncCallback)
    }

    // MARK: - FSVolume.Handler Namespace & Metadata

    func lookupItem(
        named name: FSFileName,
        in directory: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSLookupItemResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var rawAttr = BottomlessFileAttr()
        var canonicalBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            bottomless_vfs_lookup(
                session,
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

        let foundItem = coordinator.getOrInsertItem(inode: rawAttr.inode) {
            BottomlessFSItem(inode: rawAttr.inode, kind: rawAttr.kind)
        }
        let canonicalName: FSFileName
        if let ptr = canonicalBuf.ptr, canonicalBuf.len > 0 {
            canonicalName = FSFileName(data: Data(bytes: ptr, count: canonicalBuf.len))
        } else {
            canonicalName = name
        }
        let attrs = makeFSAttributes(from: rawAttr, parentCoreInode: dirItem.inode)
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.callOnce(nil)
            return
        }
        _ = coordinator.reclaim(inode: fsItem.inode) { candidate in
            candidate.tryReclaim {
                // Cleanup runs atomically while itemTable lock prevents concurrent lookup.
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

        var rawAttr = BottomlessFileAttr()
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            let ptr = raw.bindMemory(to: UInt8.self).baseAddress
            switch type {
            case .file:
                return bottomless_vfs_create(session, dirItem.inode, ptr, raw.count, mode, uid, gid, &rawAttr)
            case .directory:
                return bottomless_vfs_mkdir(session, dirItem.inode, ptr, raw.count, mode, uid, gid, &rawAttr)
            default:
                return ENOTSUP
            }
        }

        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var consumed: FSItem.Attribute = [.mode, .uid, .gid]
        if let extraSetAttr = buildExtraSetAttr(from: newAttributes, excludingModeOwner: true, consumed: &consumed) {
            var mutableSet = extraSetAttr
            var updatedAttr = BottomlessFileAttr()
            if bottomless_vfs_setattr(session, rawAttr.inode, &mutableSet, &updatedAttr) == 0 {
                rawAttr = updatedAttr
            }
        }
        newAttributes.consumedAttributes = consumed

        let newItem = coordinator.getOrInsertItem(inode: rawAttr.inode) {
            BottomlessFSItem(inode: rawAttr.inode, kind: rawAttr.kind)
        }
        let itemAttrs = makeFSAttributes(from: rawAttr, parentCoreInode: dirItem.inode)

        var dirRawAttr = BottomlessFileAttr()
        _ = bottomless_vfs_getattr(session, dirItem.inode, &dirRawAttr)
        let dirAttrs = makeFSAttributes(from: dirRawAttr)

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

        var rawAttr = BottomlessFileAttr()
        let nameData = name.data
        let targetData = contents.data
        let rc: Int32 = nameData.withUnsafeBytes { nameRaw in
            targetData.withUnsafeBytes { targetRaw in
                bottomless_vfs_symlink(
                    session,
                    dirItem.inode,
                    nameRaw.bindMemory(to: UInt8.self).baseAddress,
                    nameRaw.count,
                    targetRaw.bindMemory(to: UInt8.self).baseAddress,
                    targetRaw.count,
                    uid,
                    gid,
                    &rawAttr
                )
            }
        }

        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        newAttributes.consumedAttributes = [.uid, .gid]
        let newItem = coordinator.getOrInsertItem(inode: rawAttr.inode) {
            BottomlessFSItem(inode: rawAttr.inode, kind: rawAttr.kind)
        }
        let itemAttrs = makeFSAttributes(from: rawAttr, parentCoreInode: dirItem.inode)

        var dirRawAttr = BottomlessFileAttr()
        _ = bottomless_vfs_getattr(session, dirItem.inode, &dirRawAttr)
        let dirAttrs = makeFSAttributes(from: dirRawAttr)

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
        guard let targetItem = item as? BottomlessFSItem,
              let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var rawAttr = BottomlessFileAttr()
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            bottomless_vfs_link(
                session,
                targetItem.inode,
                dirItem.inode,
                raw.bindMemory(to: UInt8.self).baseAddress,
                raw.count,
                &rawAttr
            )
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var dirRawAttr = BottomlessFileAttr()
        _ = bottomless_vfs_getattr(session, dirItem.inode, &dirRawAttr)

        guard let result = FSCreateLinkResult(
            linkName: name,
            linkAttributes: makeFSAttributes(from: rawAttr, parentCoreInode: dirItem.inode),
            directoryAttributes: makeFSAttributes(from: dirRawAttr),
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
        guard let fsItem = item as? BottomlessFSItem,
              let srcDir = sourceDirectory as? BottomlessFSItem,
              let dstDir = destinationDirectory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let srcData = sourceName.data
        let dstData = destinationName.data
        let rc: Int32 = srcData.withUnsafeBytes { srcRaw in
            dstData.withUnsafeBytes { dstRaw in
                bottomless_vfs_rename(
                    session,
                    srcDir.inode,
                    srcRaw.bindMemory(to: UInt8.self).baseAddress,
                    srcRaw.count,
                    dstDir.inode,
                    dstRaw.bindMemory(to: UInt8.self).baseAddress,
                    dstRaw.count,
                    false
                )
            }
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var itemRaw = BottomlessFileAttr()
        _ = bottomless_vfs_getattr(session, fsItem.inode, &itemRaw)
        var srcDirRaw = BottomlessFileAttr()
        _ = bottomless_vfs_getattr(session, srcDir.inode, &srcDirRaw)
        var dstDirRaw = BottomlessFileAttr()
        _ = bottomless_vfs_getattr(session, dstDir.inode, &dstDirRaw)

        var overAttrs: FSItem.Attributes? = nil
        if let overFS = overItem as? BottomlessFSItem {
            var overRaw = BottomlessFileAttr()
            if bottomless_vfs_getattr(session, overFS.inode, &overRaw) == 0 {
                overAttrs = makeFSAttributes(from: overRaw)
            } else {
                let attrs = FSItem.Attributes()
                attrs.fileID = fsItemIdentifier(forCoreInode: overFS.inode)
                attrs.linkCount = 0
                overAttrs = attrs
            }
        }

        guard let result = FSRenameItemResult(
            newName: destinationName,
            renamedItemAttributes: makeFSAttributes(from: itemRaw, parentCoreInode: dstDir.inode),
            sourceDirectoryAttributes: makeFSAttributes(from: srcDirRaw),
            destinationDirectoryAttributes: makeFSAttributes(from: dstDirRaw),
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
        guard let fsItem = item as? BottomlessFSItem,
              let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            let ptr = raw.bindMemory(to: UInt8.self).baseAddress
            if fsItem.kind == UInt8(BOTTOMLESS_NODE_DIRECTORY) {
                return bottomless_vfs_rmdir(session, dirItem.inode, ptr, raw.count)
            } else {
                return bottomless_vfs_unlink(session, dirItem.inode, ptr, raw.count)
            }
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var itemRaw = BottomlessFileAttr()
        let itemAttrs: FSItem.Attributes
        if bottomless_vfs_getattr(session, fsItem.inode, &itemRaw) == 0 {
            itemAttrs = makeFSAttributes(from: itemRaw)
        } else {
            let synthetic = FSItem.Attributes()
            synthetic.fileID = fsItemIdentifier(forCoreInode: fsItem.inode)
            synthetic.linkCount = 0
            itemAttrs = synthetic
        }

        var dirRaw = BottomlessFileAttr()
        _ = bottomless_vfs_getattr(session, dirItem.inode, &dirRaw)

        guard let result = FSRemoveItemResult(
            itemAttributes: itemAttrs,
            directoryAttributes: makeFSAttributes(from: dirRaw),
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var rawAttr = BottomlessFileAttr()
        let rc = bottomless_vfs_getattr(session, fsItem.inode, &rawAttr)
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let attrs = makeFSAttributes(from: rawAttr)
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var consumed: FSItem.Attribute = []
        var req = buildExtraSetAttr(from: newAttributes, excludingModeOwner: false, consumed: &consumed)
            ?? BottomlessSetAttr()
        var outAttr = BottomlessFileAttr()
        let rc = bottomless_vfs_setattr(session, fsItem.inode, &req, &outAttr)
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        newAttributes.consumedAttributes = consumed
        guard let result = FSSetAttributesResult(
            attributes: makeFSAttributes(from: outAttr),
            freeSpace: .noUpdate
        ) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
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
        guard let dirItem = directory as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var packedBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        var entryCount: Int = 0
        let rc = bottomless_vfs_readdirplus(
            session,
            dirItem.inode,
            cookie.rawValue,
            &packedBuf,
            &entryCount
        )
        defer {
            bottomless_byte_buf_free(packedBuf)
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let entries: [DecodedDirEntry]
        if let ptr = packedBuf.ptr, packedBuf.len > 0 {
            let raw = UnsafeRawBufferPointer(start: ptr, count: packedBuf.len)
            do {
                entries = try PackedDirEntryDecoder.decode(raw)
            } catch {
                onceReply.fail(PosixErrno(EIO).nsError)
                return
            }
        } else {
            entries = []
        }

        let includeDots = (attributes == nil)
        for entry in entries {
            if !includeDots {
                if let nameStr = entry.nameString, (nameStr == "." || nameStr == "..") {
                    continue
                }
            }
            let fsName = FSFileName(data: entry.nameBytes)
            let itemType = toFSItemType(entry.attr.kind)
            let itemID = fsItemIdentifier(forCoreInode: entry.attr.inode)
            let nextCookie = FSDirectoryCookie(rawValue: entry.cookie)
            let entryAttrs: FSItem.Attributes? = attributes != nil
                ? makeFSAttributes(from: entry.attr, parentCoreInode: dirItem.inode)
                : nil
            let packed = packer.packEntry(
                name: fsName,
                itemType: itemType,
                itemID: itemID,
                nextCookie: nextCookie,
                attributes: entryAttrs
            )
            if !packed {
                break
            }
        }

        guard let result = FSEnumerateDirectoryResult(verifier: 1) else {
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var targetBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        let rc = bottomless_vfs_readlink(session, fsItem.inode, &targetBuf)
        defer {
            bottomless_byte_buf_free(targetBuf)
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let targetData: Data
        if let ptr = targetBuf.ptr, targetBuf.len > 0 {
            targetData = Data(bytes: ptr, count: targetBuf.len)
        } else {
            targetData = Data()
        }

        var rawAttr = BottomlessFileAttr()
        let attrRc = bottomless_vfs_getattr(session, fsItem.inode, &rawAttr)
        if attrRc != 0 {
            onceReply.fail(PosixErrno(attrRc).nsError)
            return
        }

        guard let result = FSReadSymlinkResult(
            contents: FSFileName(data: targetData),
            symlinkAttributes: makeFSAttributes(from: rawAttr)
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
        guard let fsItem = item as? BottomlessFSItem, offset >= 0, length >= 0 else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var transientHandle: UInt64? = nil
        let fh: UInt64
        if let existing = coordinator.activeHandle(for: fsItem.inode) {
            fh = existing
        } else {
            var openedFh: UInt64 = 0
            var gen: UInt64 = 0
            let openRc = bottomless_vfs_open(session, fsItem.inode, BOTTOMLESS_OPEN_READ, &openedFh, &gen)
            if openRc != 0 {
                onceReply.fail(PosixErrno(openRc).nsError)
                return
            }
            fh = openedFh
            transientHandle = openedFh
        }

        let requestedLen = min(length, buffer.length)
        var bytesRead: Int = 0
        let inlineRc: Int32 = buffer.withUnsafeMutableBytes { rawBuf in
            let copyLen = min(requestedLen, rawBuf.count)
            let basePtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
            return bottomless_vfs_try_read_inline_into(
                session,
                fh,
                UInt64(offset),
                basePtr,
                copyLen,
                &bytesRead
            )
        }

        if inlineRc == BOTTOMLESS_READ_NEEDS_HYDRATE {
            // Buffer pointer did NOT escape withUnsafeMutableBytes; hydrate asynchronously.
            let coldCtx = ColdReadCallbackContext(
                session: session,
                inode: fsItem.inode,
                transientHandleToRelease: transientHandle,
                buffer: buffer,
                reply: onceReply
            )
            let ctxPtr = Unmanaged.passRetained(coldCtx).toOpaque()
            let readSize = UInt32(clamping: requestedLen)
            bottomless_vfs_read_cold_async(
                session,
                fh,
                UInt64(offset),
                readSize,
                ctxPtr,
                bottomlessColdReadCallback
            )
            return
        }

        if let tempFh = transientHandle {
            _ = bottomless_vfs_release(session, tempFh)
        }

        if inlineRc != 0 {
            onceReply.fail(PosixErrno(inlineRc).nsError)
            return
        }

        var rawAttr = BottomlessFileAttr()
        let attrRc = bottomless_vfs_getattr(session, fsItem.inode, &rawAttr)
        if attrRc != 0 {
            onceReply.fail(PosixErrno(attrRc).nsError)
            return
        }

        guard let result = FSReadFileResult(
            bytesRead: bytesRead,
            itemAttributes: makeFSAttributes(from: rawAttr)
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
        guard let fsItem = item as? BottomlessFSItem, offset >= 0 else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let isFenced = bottomless_session_is_fenced(session)
        switch coordinator.write(
            inode: fsItem.inode,
            offset: UInt64(offset),
            data: contents,
            isFenced: isFenced
        ) {
        case .failure(let errno):
            onceReply.fail(errno.nsError)
        case .success(let writeRes):
            guard let result = FSWriteFileResult(
                bytesWritten: Int(writeRes.bytesWritten),
                itemAttributes: makeFSAttributes(from: writeRes.attr),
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let wantWrite = modes.contains(.write) || cacheMode == .readWriteWithCache
        let isReadOnly = bottomless_session_is_readonly(session)
        switch coordinator.openItem(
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
        if let fsItem = item as? BottomlessFSItem {
            coordinator.closeItem(inode: fsItem.inode)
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let wantWrite = (cacheMode == .readWriteWithCache)
        let isReadOnly = bottomless_session_is_readonly(session)
        switch coordinator.upgradeItem(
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

    func getXattr(
        named name: FSFileName,
        of item: FSItem,
        context: FSContext,
        replyHandler reply: @escaping (FSGetXattrResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var valueBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        let nameData = name.data
        let rc: Int32 = nameData.withUnsafeBytes { raw in
            bottomless_vfs_getxattr(
                session,
                fsItem.inode,
                raw.bindMemory(to: UInt8.self).baseAddress,
                raw.count,
                &valueBuf
            )
        }
        defer {
            bottomless_byte_buf_free(valueBuf)
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let data: Data
        if let ptr = valueBuf.ptr, valueBuf.len > 0 {
            data = Data(bytes: ptr, count: valueBuf.len)
        } else {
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let nameData = name.data
        let rc: Int32
        if policy == .delete {
            rc = nameData.withUnsafeBytes { raw in
                bottomless_vfs_removexattr(
                    session,
                    fsItem.inode,
                    raw.bindMemory(to: UInt8.self).baseAddress,
                    raw.count
                )
            }
        } else {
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
                        session,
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
        guard let fsItem = item as? BottomlessFSItem else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        var listBuf = BottomlessByteBuf(ptr: nil, len: 0, cap: 0)
        let rc = bottomless_vfs_listxattr(session, fsItem.inode, &listBuf)
        defer {
            bottomless_byte_buf_free(listBuf)
        }
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        var names: [FSFileName] = []
        if let ptr = listBuf.ptr, listBuf.len > 0 {
            let bytes = Data(bytes: ptr, count: listBuf.len)
            for slice in bytes.split(separator: 0, omittingEmptySubsequences: true) {
                names.append(FSFileName(data: Data(slice)))
            }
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
        guard let result = FSDeactivateItemResult(freeSpace: .noUpdate) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    // MARK: - FSVolume.AccessCheckHandler

    func checkAccess(
        to theItem: FSItem,
        requestedAccess access: FSVolume.AccessMask,
        context: FSContext,
        replyHandler reply: @escaping (FSCheckAccessResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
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
        if !access.intersection(writeMask).isEmpty && bottomless_session_is_readonly(session) {
            onceReply.fail(PosixErrno(EROFS).nsError)
            return
        }

        var rawAttr = BottomlessFileAttr()
        let rc = bottomless_vfs_getattr(session, fsItem.inode, &rawAttr)
        if rc != 0 {
            onceReply.fail(PosixErrno(rc).nsError)
            return
        }

        let allowed = evaluatePosixAccess(attr: rawAttr, access: access, context: context)
        guard let result = FSCheckAccessResult(accessAllowed: allowed) else {
            onceReply.fail(PosixErrno(EIO).nsError)
            return
        }
        onceReply.succeed(result)
    }

    // MARK: - FSVolume.RenameHandler

    func setVolumeName(
        _ name: FSFileName,
        context: FSContext,
        replyHandler reply: @escaping (FSVolumeRenameResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        if bottomless_session_is_readonly(session) {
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

private func timespecFromNanoseconds(_ ns: Int64) -> timespec {
    let sec: Int64
    if ns >= 0 {
        sec = ns / 1_000_000_000
    } else {
        sec = ((ns + 1) / 1_000_000_000) - 1
    }
    let nsec = ns - sec * 1_000_000_000
    return timespec(tv_sec: Int(sec), tv_nsec: Int(nsec))
}

private func nanosecondsFromTimespec(_ ts: timespec) -> Int64 {
    Int64(ts.tv_sec) * 1_000_000_000 + Int64(ts.tv_nsec)
}

@available(macOS 27.0, *)
private func makeFSAttributes(
    from raw: BottomlessFileAttr,
    parentCoreInode: UInt64? = nil
) -> FSItem.Attributes {
    let attrs = FSItem.Attributes()
    attrs.type = toFSItemType(raw.kind)
    attrs.mode = raw.mode
    attrs.linkCount = raw.nlink
    attrs.uid = raw.uid
    attrs.gid = raw.gid
    attrs.flags = raw.flags
    attrs.size = raw.size
    attrs.allocSize = ((raw.size + 4095) / 4096) * 4096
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
    if req.isValid(.size) {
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
        out.flags = req.flags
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
    access: FSVolume.AccessMask,
    context: FSContext
) -> Bool {
    let euid = context.effectiveUserID
    if euid == 0 {
        return true
    }

    let mode = attr.mode
    let shift: UInt32
    if UInt32(clamping: euid) == attr.uid {
        shift = 6
    } else if UInt32(clamping: context.effectiveGroupID) == attr.gid {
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
#endif

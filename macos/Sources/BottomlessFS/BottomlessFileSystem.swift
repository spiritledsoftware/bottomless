#if canImport(FSKit)
import BottomlessFSKitCore
import CBottomlessFSKit
import Darwin
import Dispatch
import FSKit
import Foundation
import os

/// Bridge context passed as `BottomlessCacheHooks.user_data` from Rust background threads
/// into `BottomlessVolume` on a dedicated concurrent GCD queue.
@available(macOS 27.0, *)
final class CacheHooksContext: @unchecked Sendable {
    let queue = DispatchQueue(
        label: "io.bottomless.fskit.cache-control",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let volumeLock = OSAllocatedUnfairLock<BottomlessVolume?>(initialState: nil)

    func attach(volume: BottomlessVolume) {
        volumeLock.withLock { $0 = volume }
    }

    func detach() {
        volumeLock.withLock { $0 = nil }
    }

    func currentVolume() -> BottomlessVolume? {
        volumeLock.withLock { $0 }
    }
}

@available(macOS 27.0, *)
private func bottomlessPushAllDirtyCallback(_ userData: UnsafeMutableRawPointer?) -> Int32 {
    guard let userData else { return 0 }
    let ctx = Unmanaged<CacheHooksContext>.fromOpaque(userData).takeUnretainedValue()
    guard let volume = ctx.currentVolume() else { return 0 }
    return ctx.queue.sync {
        volume.pushAllDirtyCaches()
    }
}

@available(macOS 27.0, *)
private func bottomlessInvalidateInodesCallback(
    _ userData: UnsafeMutableRawPointer?,
    _ inodesPtr: UnsafePointer<UInt64>?,
    _ count: Int
) -> Int32 {
    guard let userData, let inodesPtr, count > 0 else { return 0 }
    let ctx = Unmanaged<CacheHooksContext>.fromOpaque(userData).takeUnretainedValue()
    guard let volume = ctx.currentVolume() else { return 0 }
    let inodes = Array(UnsafeBufferPointer(start: inodesPtr, count: count))
    return ctx.queue.sync {
        volume.invalidateEvictedInodes(inodes)
    }
}

@available(macOS 27.0, *)
private func bottomlessOnLeaseFencedCallback(_ userData: UnsafeMutableRawPointer?) {
    guard let userData else { return }
    let ctx = Unmanaged<CacheHooksContext>.fromOpaque(userData).takeUnretainedValue()
    guard let volume = ctx.currentVolume() else { return }
    ctx.queue.async {
        volume.handleLeaseFenced()
    }
}

/// Callback box for `bottomless_session_open_async`.
@available(macOS 27.0, *)
private final class OpenSessionContext: @unchecked Sendable {
    let reply: OnceResultReply<FSVolume>
    let fileSystem: BottomlessFileSystem
    let volumeName: String
    let hooksContext: CacheHooksContext
    let hooksRetainedPtr: UnsafeMutableRawPointer
    let securityScopedURLs: [URL]

    init(
        reply: OnceResultReply<FSVolume>,
        fileSystem: BottomlessFileSystem,
        volumeName: String,
        hooksContext: CacheHooksContext,
        hooksRetainedPtr: UnsafeMutableRawPointer,
        securityScopedURLs: [URL]
    ) {
        self.reply = reply
        self.fileSystem = fileSystem
        self.volumeName = volumeName
        self.hooksContext = hooksContext
        self.hooksRetainedPtr = hooksRetainedPtr
        self.securityScopedURLs = securityScopedURLs
    }
}

@available(macOS 27.0, *)
private func bottomlessSessionOpenCallback(
    _ ctxPtr: UnsafeMutableRawPointer?,
    _ errnoCode: Int32,
    _ session: OpaquePointer?
) {
    guard let ctxPtr else { return }
    let box = Unmanaged<OpenSessionContext>.fromOpaque(ctxPtr).takeRetainedValue()
    if errnoCode != 0 || session == nil {
        for url in box.securityScopedURLs {
            url.stopAccessingSecurityScopedResource()
        }
        Unmanaged<CacheHooksContext>.fromOpaque(box.hooksRetainedPtr).release()
        let code = errnoCode != 0 ? errnoCode : EIO
        let err = PosixErrno(code).nsError
        box.fileSystem.containerStatus = .notReady(status: err)
        box.reply.fail(err)
        return
    }

    let sessionPtr = session!
    let volumeID = FSVolume.Identifier()
    let volume = BottomlessVolume(
        session: sessionPtr,
        volumeID: volumeID,
        volumeName: FSFileName(string: box.volumeName)
    )
    box.hooksContext.attach(volume: volume)

    let pressureSource = DispatchSource.makeMemoryPressureSource(
        eventMask: [.warning, .critical],
        queue: box.hooksContext.queue
    )
    pressureSource.setEventHandler { [weak volume] in
        guard let volume else { return }
        let aggressive = pressureSource.data.contains(.critical)
        volume.trimMemory(aggressive: aggressive)
    }
    pressureSource.resume()

    box.fileSystem.installLoadedState(
        volume: volume,
        session: sessionPtr,
        hooksContext: box.hooksContext,
        hooksRetainedPtr: box.hooksRetainedPtr,
        memoryPressureSource: pressureSource,
        securityScopedURLs: box.securityScopedURLs
    )
    box.fileSystem.containerStatus = .ready
    box.reply.succeed(volume)
}

/// Callback box for `bottomless_session_close_async`.
@available(macOS 27.0, *)
private final class CloseSessionContext: @unchecked Sendable {
    let reply: OnceErrorReply
    let fileSystem: BottomlessFileSystem
    let hooksRetainedPtr: UnsafeMutableRawPointer
    let securityScopedURLs: [URL]

    init(
        reply: OnceErrorReply,
        fileSystem: BottomlessFileSystem,
        hooksRetainedPtr: UnsafeMutableRawPointer,
        securityScopedURLs: [URL]
    ) {
        self.reply = reply
        self.fileSystem = fileSystem
        self.hooksRetainedPtr = hooksRetainedPtr
        self.securityScopedURLs = securityScopedURLs
    }
}

@available(macOS 27.0, *)
private func bottomlessSessionCloseCallback(
    _ ctxPtr: UnsafeMutableRawPointer?,
    _ errnoCode: Int32
) {
    guard let ctxPtr else { return }
    let box = Unmanaged<CloseSessionContext>.fromOpaque(ctxPtr).takeRetainedValue()
    for url in box.securityScopedURLs {
        url.stopAccessingSecurityScopedResource()
    }
    Unmanaged<CacheHooksContext>.fromOpaque(box.hooksRetainedPtr).release()
    let err: NSError? = errnoCode == 0 ? nil : PosixErrno(errnoCode).nsError
    if let err {
        box.fileSystem.containerStatus = .notReady(status: err)
    }
    box.reply.callOnce(err)
}

/// Unary FSKit filesystem delegating Volume lifecycle to `bottomless-fskit-ffi`.
@available(macOS 15.4, *)
final class BottomlessFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations, @unchecked Sendable {
    private struct LoadedState: @unchecked Sendable {
        var volume: AnyObject?
        var session: OpaquePointer?
        var hooksContext: AnyObject?
        var hooksRetainedPtr: UnsafeMutableRawPointer?
        var memoryPressureSource: (any DispatchSourceMemoryPressure)?
        var securityScopedURLs: [URL] = []
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: LoadedState())

    @available(macOS 27.0, *)
    func installLoadedState(
        volume: BottomlessVolume,
        session: OpaquePointer,
        hooksContext: CacheHooksContext,
        hooksRetainedPtr: UnsafeMutableRawPointer,
        memoryPressureSource: any DispatchSourceMemoryPressure,
        securityScopedURLs: [URL]
    ) {
        stateLock.withLockUnchecked { state in
            state.volume = volume
            state.session = session
            state.hooksContext = hooksContext
            state.hooksRetainedPtr = hooksRetainedPtr
            state.memoryPressureSource = memoryPressureSource
            state.securityScopedURLs = securityScopedURLs
        }
    }

    func probeResource(
        resource: FSResource,
        replyHandler reply: @escaping (FSProbeResult?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard #available(macOS 26.0, *), let pathResource = resource as? FSPathURLResource else {
            onceReply.succeed(.notRecognized)
            return
        }

        let url = pathResource.url
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let rc = url.path.withCString { cPath in
            bottomless_probe_data_dir(cPath)
        }
        if rc == 0 {
            let name = url.lastPathComponent.isEmpty ? "bottomless" : url.lastPathComponent
            onceReply.succeed(.usable(name: name, containerID: FSContainerIdentifier()))
        } else {
            onceReply.succeed(.notRecognized)
        }
    }

    func loadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler reply: @escaping (FSVolume?, (any Error)?) -> Void
    ) {
        let onceReply = OnceResultReply(reply)
        guard #available(macOS 27.0, *) else {
            onceReply.fail(PosixErrno(ENOTSUP).nsError)
            return
        }

        guard let pathResource = resource as? FSPathURLResource else {
            onceReply.fail(PosixErrno(EINVAL).nsError)
            return
        }

        let parsed = ActivateOptionsParser.parse(
            taskOptions: options.taskOptions,
            urlForOption: { options.url(forOption: $0) }
        )

        var accessedURLs: [URL] = []
        if pathResource.url.startAccessingSecurityScopedResource() {
            accessedURLs.append(pathResource.url)
        }
        if let cfgURL = parsed.configURL, cfgURL.startAccessingSecurityScopedResource() {
            accessedURLs.append(cfgURL)
        }
        if let remURL = parsed.remoteURL, remURL.startAccessingSecurityScopedResource() {
            accessedURLs.append(remURL)
        }

        var bootstrapSocketPath: String?
        if let groupId = parsed.appGroupId,
           let bootstrapId = parsed.bootstrapId,
           let containerURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId) {
            do {
                bootstrapSocketPath = try AppGroupSocketPath.bootstrapSocketPath(
                    containerURL: containerURL,
                    bootstrapId: bootstrapId
                )
            } catch {
                for url in accessedURLs {
                    url.stopAccessingSecurityScopedResource()
                }
                onceReply.fail(PosixErrno(ENAMETOOLONG).nsError)
                return
            }
        }

        let dataDirPath = pathResource.url.path
        let volumeName = parsed.volumeName ?? (pathResource.url.lastPathComponent.isEmpty ? "bottomless" : pathResource.url.lastPathComponent)
        let readOnly = parsed.readOnly || !pathResource.isWritable

        let hooksContext = CacheHooksContext()
        let hooksRetainedPtr = Unmanaged.passRetained(hooksContext).toOpaque()
        var hooks = BottomlessCacheHooks(
            user_data: hooksRetainedPtr,
            push_all_dirty: bottomlessPushAllDirtyCallback,
            invalidate_inodes: bottomlessInvalidateInodesCallback,
            on_lease_fenced: bottomlessOnLeaseFencedCallback
        )

        let openCtx = OpenSessionContext(
            reply: onceReply,
            fileSystem: self,
            volumeName: volumeName,
            hooksContext: hooksContext,
            hooksRetainedPtr: hooksRetainedPtr,
            securityScopedURLs: accessedURLs
        )
        let openCtxPtr = Unmanaged.passRetained(openCtx).toOpaque()

        withOptionalCString(dataDirPath) { cDataDir in
            withOptionalCString(parsed.volumeName) { cVolumeName in
                withOptionalCString(parsed.configPath) { cConfigPath in
                    withOptionalCString(parsed.remoteDirOverride) { cRemoteDir in
                        withOptionalCString(parsed.mountpoint) { cMountpoint in
                            withOptionalCString(parsed.appGroupId) { cAppGroupId in
                                withOptionalCString(bootstrapSocketPath) { cBootstrapSock in
                                    withOptionalCString(parsed.bootstrapNonce) { cBootstrapNonce in
                                        var cfg = BottomlessOpenConfig(
                                            data_dir: cDataDir,
                                            volume_name: cVolumeName,
                                            config_path: cConfigPath,
                                            remote_dir_override: cRemoteDir,
                                            mountpoint: cMountpoint,
                                            app_group_id: cAppGroupId,
                                            bootstrap_socket_path: cBootstrapSock,
                                            bootstrap_nonce: cBootstrapNonce,
                                            read_only: readOnly
                                        )
                                        bottomless_session_open_async(
                                            &cfg,
                                            &hooks,
                                            openCtxPtr,
                                            bottomlessSessionOpenCallback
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

    func unloadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        let onceReply = OnceErrorReply(reply)
        guard #available(macOS 27.0, *) else {
            onceReply.callOnce(nil)
            return
        }

        let snapshot: LoadedState = stateLock.withLock { state in
            let current = state
            state = LoadedState()
            return current
        }

        snapshot.memoryPressureSource?.cancel()
        if let hooksCtx = snapshot.hooksContext as? CacheHooksContext {
            hooksCtx.detach()
        }
        if let volume = snapshot.volume as? BottomlessVolume {
            volume.pushAllDirtyCaches()
        }

        guard let session = snapshot.session, let hooksPtr = snapshot.hooksRetainedPtr else {
            for url in snapshot.securityScopedURLs {
                url.stopAccessingSecurityScopedResource()
            }
            onceReply.callOnce(nil)
            return
        }

        let closeCtx = CloseSessionContext(
            reply: onceReply,
            fileSystem: self,
            hooksRetainedPtr: hooksPtr,
            securityScopedURLs: snapshot.securityScopedURLs
        )
        let closeCtxPtr = Unmanaged.passRetained(closeCtx).toOpaque()
        bottomless_session_close_async(session, closeCtxPtr, bottomlessSessionCloseCallback)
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

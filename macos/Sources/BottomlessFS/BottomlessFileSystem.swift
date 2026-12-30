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
func bottomlessPushAllDirtyCallback(_ userData: UnsafeMutableRawPointer?) -> Int32 {
    guard let userData else { return 0 }
    let ctx = Unmanaged<CacheHooksContext>.fromOpaque(userData).takeUnretainedValue()
    guard let volume = ctx.currentVolume() else { return 0 }
    return ctx.queue.sync {
        volume.pushAllDirtyCaches()
    }
}

@available(macOS 27.0, *)
func bottomlessInvalidateInodesCallback(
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
func bottomlessOnLeaseFencedCallback(_ userData: UnsafeMutableRawPointer?) {
    guard let userData else { return }
    let ctx = Unmanaged<CacheHooksContext>.fromOpaque(userData).takeUnretainedValue()
    guard let volume = ctx.currentVolume() else { return }
    ctx.queue.async {
        volume.handleLeaseFenced()
    }
}

/// Unary FSKit filesystem delegating Volume lifecycle to `BottomlessVolume` and `bottomless-fskit-ffi`.
///
/// Per `FSUnaryFileSystem.h:51` and `FSVolume.h:761-765`, `loadResource` validates the
/// `FSPathURLResource` and constructs `BottomlessVolume` without opening the Rust session yet;
/// `BottomlessVolume.activateVolume(options:replyHandler:)` parses activate options and opens
/// `BottomlessSession` asynchronously.
@available(macOS 15.4, *)
final class BottomlessFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations, @unchecked Sendable {
    private struct VolumeState: @unchecked Sendable {
        var volume: AnyObject? = nil
    }

    private let volumeLock = OSAllocatedUnfairLock(initialState: VolumeState())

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
            let volumeIDSeed = resolveVolumeIDSeed(for: url)
            let containerUUID = DeterministicVolumeUUID.containerUUID(volumeID: volumeIDSeed)
            onceReply.succeed(.usable(name: name, containerID: FSContainerIdentifier(uuid: containerUUID)))
        } else {
            onceReply.succeed(.notRecognized)
        }
    }

    private func resolveVolumeIDSeed(for url: URL) -> String {
        var buf = [CChar](repeating: 0, count: 64)
        let rc = url.path.withCString { cPath in
            buf.withUnsafeMutableBufferPointer { ptr in
                bottomless_probe_volume_id(cPath, ptr.baseAddress, ptr.count)
            }
        }
        if rc == 0 {
            let nulIdx = buf.firstIndex(of: 0) ?? buf.count
            let bytes = buf[..<nulIdx].map { UInt8(bitPattern: $0) }
            if let probed = String(bytes: bytes, encoding: .utf8), !probed.isEmpty {
                return probed
            }
        }
        return url.standardizedFileURL.path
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

        let loadOptions = ActivateOptionsParser.parse(
            taskOptions: options.taskOptions,
            urlForOption: { options.url(forOption: $0) }
        )
        let loadReadOnly = loadOptions.readOnly || !pathResource.isWritable
        let resourceAccessed = pathResource.url.startAccessingSecurityScopedResource()
        let defaultName = loadOptions.volumeName
            ?? (pathResource.url.lastPathComponent.isEmpty ? "bottomless" : pathResource.url.lastPathComponent)

        let volumeIDSeed = resolveVolumeIDSeed(for: pathResource.url)
        let volumeUUID = DeterministicVolumeUUID.volumeUUID(volumeID: volumeIDSeed)

        let volume = BottomlessVolume(
            fileSystem: self,
            pathResource: pathResource,
            resourceSecurityScopedAccessed: resourceAccessed,
            loadReadOnly: loadReadOnly,
            loadNoXattr: loadOptions.noXattr,
            volumeID: FSVolume.Identifier(uuid: volumeUUID),
            volumeName: FSFileName(string: defaultName)
        )
        volumeLock.withLockUnchecked { $0.volume = volume }
        self.containerStatus = .ready
        onceReply.succeed(volume)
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

        let volume = volumeLock.withLockUnchecked { state -> BottomlessVolume? in
            let v = state.volume as? BottomlessVolume
            state.volume = nil
            return v
        }
        guard let volume else {
            onceReply.callOnce(nil)
            return
        }

        volume.teardownSession(releaseResourceScope: true, reply: onceReply)
    }
}
#endif

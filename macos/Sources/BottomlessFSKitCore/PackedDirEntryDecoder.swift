import CBottomlessFSKit
import Darwin
import Foundation

/// A single decoded directory entry from `bottomless_vfs_readdirplus[_limited]`.
public struct DecodedDirEntry: Sendable {
    public let cookie: UInt64
    public let attr: BottomlessFileAttr
    public let nameBytes: Data

    public var nameString: String? {
        String(data: nameBytes, encoding: .utf8)
    }

    public init(cookie: UInt64, attr: BottomlessFileAttr, nameBytes: Data) {
        self.cookie = cookie
        self.attr = attr
        self.nameBytes = nameBytes
    }
}

public enum PackedDirEntryError: Error, Equatable, Sendable {
    case truncatedHeader(offset: Int, available: Int)
    case invalidStride(offset: Int, stride: Int, minRequired: Int)
    case truncatedEntry(offset: Int, stride: Int, available: Int)
}

/// Safe bounds-checked decoder for `BottomlessDirEntryHeader` + UTF-8 name bytes
/// packed by `bottomless_vfs_readdirplus` and `bottomless_vfs_readdirplus_limited`.
public enum PackedDirEntryDecoder {
    /// Returns `true` if `nameBytes` is `"."` or `".."` without allocating a `String`.
    @inline(__always)
    static func isDotOrDotDot(_ nameBytes: UnsafeRawBufferPointer) -> Bool {
        if nameBytes.count == 1 {
            return nameBytes[0] == 0x2E
        }
        if nameBytes.count == 2 {
            return nameBytes[0] == 0x2E && nameBytes[1] == 0x2E
        }
        return false
    }

    /// Iterates packed directory entries directly over `raw` without allocating an intermediate
    /// array or copying entry name bytes.
    ///
    /// `body` receives `(cookie, attr, nameBytes)` where `nameBytes` borrows directly into `raw`
    /// for the duration of the call, and returns `true` to continue or `false` to stop early.
    ///
    /// - Returns: `true` if iteration stopped early because `body` returned `false`; `false` if
    ///   all entries in `raw` were visited.
    @discardableResult
    public static func forEach(
        _ raw: UnsafeRawBufferPointer,
        _ body: (_ cookie: UInt64, _ attr: BottomlessFileAttr, _ nameBytes: UnsafeRawBufferPointer) throws -> Bool
    ) throws -> Bool {
        let headerSize = MemoryLayout<BottomlessDirEntryHeader>.size
        var offset = 0

        while offset < raw.count {
            let remaining = raw.count - offset
            guard remaining >= headerSize else {
                throw PackedDirEntryError.truncatedHeader(offset: offset, available: remaining)
            }

            let header = raw.loadUnaligned(
                fromByteOffset: offset,
                as: BottomlessDirEntryHeader.self
            )
            let nameLen = Int(header.name_len)
            let stride = Int(header.entry_stride)
            let minRequired = headerSize + nameLen

            guard stride > 0, stride >= minRequired else {
                throw PackedDirEntryError.invalidStride(
                    offset: offset,
                    stride: stride,
                    minRequired: minRequired
                )
            }
            guard stride <= remaining else {
                throw PackedDirEntryError.truncatedEntry(
                    offset: offset,
                    stride: stride,
                    available: remaining
                )
            }

            let nameStart = offset + headerSize
            let nameEnd = nameStart + nameLen
            let nameSlice = UnsafeRawBufferPointer(rebasing: raw[nameStart..<nameEnd])

            let shouldContinue = try body(header.cookie, header.attr, nameSlice)
            offset += stride
            if !shouldContinue {
                return true
            }
        }

        return false
    }

    /// Iterates packed lightweight directory entries (`BottomlessDirEntryLiteHeader`) produced by
    /// `bottomless_vfs_readdir_limited` without allocating intermediate arrays or copying names.
    @discardableResult
    public static func forEachLite(
        _ raw: UnsafeRawBufferPointer,
        _ body: (_ cookie: UInt64, _ inode: UInt64, _ kind: UInt8, _ nameBytes: UnsafeRawBufferPointer) throws -> Bool
    ) throws -> Bool {
        let headerSize = MemoryLayout<BottomlessDirEntryLiteHeader>.size
        var offset = 0

        while offset < raw.count {
            let remaining = raw.count - offset
            guard remaining >= headerSize else {
                throw PackedDirEntryError.truncatedHeader(offset: offset, available: remaining)
            }

            let header = raw.loadUnaligned(
                fromByteOffset: offset,
                as: BottomlessDirEntryLiteHeader.self
            )
            let nameLen = Int(header.name_len)
            let stride = Int(header.entry_stride)
            let minRequired = headerSize + nameLen

            guard stride > 0, stride >= minRequired else {
                throw PackedDirEntryError.invalidStride(
                    offset: offset,
                    stride: stride,
                    minRequired: minRequired
                )
            }
            guard stride <= remaining else {
                throw PackedDirEntryError.truncatedEntry(
                    offset: offset,
                    stride: stride,
                    available: remaining
                )
            }

            let nameStart = offset + headerSize
            let nameEnd = nameStart + nameLen
            let nameSlice = UnsafeRawBufferPointer(rebasing: raw[nameStart..<nameEnd])

            let shouldContinue = try body(header.cookie, header.inode, header.kind, nameSlice)
            offset += stride
            if !shouldContinue {
                return true
            }
        }

        return false
    }

    public static func decode(_ raw: UnsafeRawBufferPointer) throws -> [DecodedDirEntry] {
        var entries: [DecodedDirEntry] = []
        try forEach(raw) { cookie, attr, nameSlice in
            entries.append(
                DecodedDirEntry(
                    cookie: cookie,
                    attr: attr,
                    nameBytes: Data(nameSlice)
                )
            )
            return true
        }
        return entries
    }

    public static func decode(_ data: Data) throws -> [DecodedDirEntry] {
        try data.withUnsafeBytes { raw in
            try decode(raw)
        }
    }
}

/// Bounded streaming paginator for FSKit `enumerateDirectory` backed by
/// `bottomless_vfs_readdirplus_limited` and `PackedDirEntryDecoder.forEach`.
public enum DirectoryEnumerator {
    /// Default number of entries fetched per bounded `readdirplus_limited` page.
    public static let defaultPageSize: Int = 128

    /// Maps an FSKit starting cookie to the VFS cookie offset passed to `readdirplus_limited`.
    @inline(__always)
    public static func initialVfsOffset(startCookie: UInt64, includeDots: Bool) -> UInt64 {
        includeDots ? (startCookie > 2 ? startCookie - 2 : 0) : startCookie
    }

    /// Maps a VFS entry cookie to the next FSKit directory cookie.
    @inline(__always)
    public static func nextFSCookie(entryCookie: UInt64, includeDots: Bool) -> UInt64 {
        includeDots
            ? (entryCookie <= UInt64.max - 2 ? entryCookie + 2 : UInt64.max)
            : entryCookie
    }

    /// Streams bounded packed `readdirplus` pages starting after `startOffset` and invokes
    /// `onEntry` for each non-dot entry without intermediate array allocations.
    ///
    /// Stops immediately when `onEntry` returns `false` (packer full), when `fetchPage` sets
    /// `eof = true` (avoiding extra 128-multiple EOF round-trips), when a page returns fewer than
    /// `pageSize` entries, or when `fetchPage` returns a non-zero POSIX errno.
    public static func streamPages(
        startOffset: UInt64,
        pageSize: Int = defaultPageSize,
        fetchPage: (
            _ offset: UInt64,
            _ maxEntries: Int,
            _ eof: inout Bool,
            _ consume: (UnsafeRawBufferPointer) throws -> Void
        ) throws -> Int32,
        onEntry: (
            _ cookie: UInt64,
            _ attr: BottomlessFileAttr,
            _ nameBytes: UnsafeRawBufferPointer
        ) -> Bool
    ) -> Int32 {
        let limit = max(pageSize, 1)
        var currentOffset = startOffset

        return withoutActuallyEscaping(onEntry) { visitEntry in
            while true {
                var visitedCount = 0
                var lastCookie = currentOffset
                var stoppedEarly = false
                var pageEof = false

                let rc: Int32
                do {
                    rc = try fetchPage(currentOffset, limit, &pageEof) { raw in
                        stoppedEarly = try PackedDirEntryDecoder.forEach(raw) { cookie, attr, nameBytes in
                            visitedCount += 1
                            lastCookie = cookie
                            if PackedDirEntryDecoder.isDotOrDotDot(nameBytes) {
                                return true
                            }
                            return visitEntry(cookie, attr, nameBytes)
                        }
                    }
                } catch {
                    return EIO
                }

                if rc != 0 {
                    return rc
                }
                if stoppedEarly || pageEof || visitedCount == 0 || visitedCount < limit {
                    return 0
                }
                if lastCookie <= currentOffset || lastCookie == UInt64.max {
                    return 0
                }
                currentOffset = lastCookie
            }
        }
    }

    /// Streams bounded packed lightweight `readdir` pages (`BottomlessDirEntryLiteHeader`)
    /// starting after `startOffset` for `enumerateDirectory` calls with `attributes == nil`.
    public static func streamLitePages(
        startOffset: UInt64,
        pageSize: Int = defaultPageSize,
        fetchPage: (
            _ offset: UInt64,
            _ maxEntries: Int,
            _ eof: inout Bool,
            _ consume: (UnsafeRawBufferPointer) throws -> Void
        ) throws -> Int32,
        onEntry: (
            _ cookie: UInt64,
            _ inode: UInt64,
            _ kind: UInt8,
            _ nameBytes: UnsafeRawBufferPointer
        ) -> Bool
    ) -> Int32 {
        let limit = max(pageSize, 1)
        var currentOffset = startOffset

        return withoutActuallyEscaping(onEntry) { visitEntry in
            while true {
                var visitedCount = 0
                var lastCookie = currentOffset
                var stoppedEarly = false
                var pageEof = false

                let rc: Int32
                do {
                    rc = try fetchPage(currentOffset, limit, &pageEof) { raw in
                        stoppedEarly = try PackedDirEntryDecoder.forEachLite(raw) { cookie, inode, kind, nameBytes in
                            visitedCount += 1
                            lastCookie = cookie
                            if PackedDirEntryDecoder.isDotOrDotDot(nameBytes) {
                                return true
                            }
                            return visitEntry(cookie, inode, kind, nameBytes)
                        }
                    }
                } catch {
                    return EIO
                }

                if rc != 0 {
                    return rc
                }
                if stoppedEarly || pageEof || visitedCount == 0 || visitedCount < limit {
                    return 0
                }
                if lastCookie <= currentOffset || lastCookie == UInt64.max {
                    return 0
                }
                currentOffset = lastCookie
            }
        }
    }
}

import CBottomlessFSKit
import Foundation

/// A single decoded directory entry from `bottomless_vfs_readdirplus`.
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
/// packed by `bottomless_vfs_readdirplus`.
public enum PackedDirEntryDecoder {
    public static func decode(_ raw: UnsafeRawBufferPointer) throws -> [DecodedDirEntry] {
        var entries: [DecodedDirEntry] = []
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
            let nameData = Data(nameSlice)

            entries.append(
                DecodedDirEntry(
                    cookie: header.cookie,
                    attr: header.attr,
                    nameBytes: nameData
                )
            )
            offset += stride
        }

        return entries
    }

    public static func decode(_ data: Data) throws -> [DecodedDirEntry] {
        try data.withUnsafeBytes { raw in
            try decode(raw)
        }
    }
}

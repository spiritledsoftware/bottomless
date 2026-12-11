import Foundation

public enum AppGroupSocketPathError: Error, Equatable, Sendable {
    case emptyComponent
    case invalidVolumeHash(String)
    case pathTooLong(byteCount: Int, limit: Int)
}

/// Validates and builds compact App Group Unix domain socket paths within macOS's
/// 104-byte `sockaddr_un.sun_path` ceiling (103 payload bytes + NUL terminator, ADR-0011).
public enum AppGroupSocketPath {
    public static let maxSunPathBytes: Int = 103

    /// Validates that a Unix domain socket path fits within macOS's `sun_path` limit.
    public static func validate(_ path: String) throws {
        let byteCount = path.utf8.count
        guard byteCount > 0 else {
            throw AppGroupSocketPathError.emptyComponent
        }
        guard byteCount <= maxSunPathBytes else {
            throw AppGroupSocketPathError.pathTooLong(
                byteCount: byteCount,
                limit: maxSunPathBytes
            )
        }
    }

    /// Builds `<container>/<8-hex>.s` and validates its UTF-8 byte length is `<= 103`.
    public static func ipcSocketPath(
        containerURL: URL,
        volumeHashHex8: String
    ) throws -> String {
        guard volumeHashHex8.count == 8,
              volumeHashHex8.allSatisfy({ $0.isHexDigit }) else {
            throw AppGroupSocketPathError.invalidVolumeHash(volumeHashHex8)
        }
        let path = containerURL
            .appendingPathComponent("\(volumeHashHex8.lowercased()).s")
            .path
        try validate(path)
        return path
    }

    /// Builds `<container>/b-<bootstrapId>.s` and validates its UTF-8 byte length is `<= 103`.
    public static func bootstrapSocketPath(
        containerURL: URL,
        bootstrapId: String
    ) throws -> String {
        guard !bootstrapId.isEmpty, !bootstrapId.contains("/") else {
            throw AppGroupSocketPathError.emptyComponent
        }
        let path = containerURL
            .appendingPathComponent("b-\(bootstrapId).s")
            .path
        try validate(path)
        return path
    }
}

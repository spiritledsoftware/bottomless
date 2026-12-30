import CryptoKit
import Foundation

/// Deterministically derives stable RFC 9562 (v8) UUIDs for FSKit container and Volume
/// identifiers from a Bottomless `Volume` ID so macOS Finder, Spotlight, and bookmark/alias
/// caches remain stable across remounts instead of churning on random `UUID()`.
public enum DeterministicVolumeUUID {
    private static let containerDomain = "bottomless.fskit.container.v1:"
    private static let volumeDomain = "bottomless.fskit.volume.v1:"

    /// Derive a deterministic `FSContainerIdentifier` UUID from `volumeID`.
    public static func containerUUID(volumeID: String) -> UUID {
        deriveUUID(domain: containerDomain, volumeID: volumeID)
    }

    /// Derive a deterministic `FSVolume.Identifier` UUID from `volumeID`.
    public static func volumeUUID(volumeID: String) -> UUID {
        deriveUUID(domain: volumeDomain, volumeID: volumeID)
    }

    private static func deriveUUID(domain: String, volumeID: String) -> UUID {
        let normalized = volumeID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let digest = SHA256.hash(data: Data((domain + normalized).utf8))
        var bytes = Array(digest.prefix(16))
        // Stamp RFC 9562 version 8 (0x80) for SHA-256-derived custom UUID and variant 1 (0x80).
        bytes[6] = (bytes[6] & 0x0F) | 0x80
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        let uuidBytes: uuid_t = (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        )
        return UUID(uuid: uuidBytes)
    }
}

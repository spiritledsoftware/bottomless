import Darwin

/// Platform-neutral `InodeFlags` bit positions from `bottomless-core`.
public enum BottomlessInodeFlags {
    public static let hidden: UInt32 = 1 << 1
    public static let archive: UInt32 = 1 << 3
    public static let immutable: UInt32 = 1 << 4
}

/// Translates platform-neutral `bottomless-core` `InodeFlags` to macOS BSD `st_flags`.
public func inodeFlagsToBsdFlags(_ raw: UInt32) -> UInt32 {
    var bsd: UInt32 = 0
    if (raw & BottomlessInodeFlags.hidden) != 0 {
        bsd |= UInt32(UF_HIDDEN)
    }
    if (raw & BottomlessInodeFlags.immutable) != 0 {
        bsd |= UInt32(UF_IMMUTABLE)
    }
    if (raw & BottomlessInodeFlags.archive) != 0 {
        bsd |= UInt32(SF_ARCHIVED)
    }
    return bsd
}

/// Translates macOS BSD `st_flags` to platform-neutral `bottomless-core` `InodeFlags`.
public func bsdFlagsToInodeFlags(_ bsd: UInt32) -> UInt32 {
    var raw: UInt32 = 0
    if (bsd & UInt32(UF_HIDDEN)) != 0 {
        raw |= BottomlessInodeFlags.hidden
    }
    if (bsd & UInt32(UF_IMMUTABLE)) != 0 {
        raw |= BottomlessInodeFlags.immutable
    }
    if (bsd & UInt32(SF_ARCHIVED)) != 0 {
        raw |= BottomlessInodeFlags.archive
    }
    return raw
}

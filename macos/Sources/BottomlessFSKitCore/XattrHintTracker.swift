import CBottomlessFSKit
import os

public extension BottomlessFileAttr {
    /// Returns `true` when the FFI layer reported `BOTTOMLESS_ATTR_FLAG_HAS_XATTRS` in `_pad[0]`.
    @inline(__always)
    var hasXattrs: Bool {
        (_pad.0 & UInt8(BOTTOMLESS_ATTR_FLAG_HAS_XATTRS)) != 0
    }
}

/// Monotonic per-volume epoch bumped on every non-delete `setXattr` completion so concurrent
/// attribute refreshes cannot overwrite `mayHaveXattrs` back to `false` with a stale snapshot.
public final class XattrWriteEpoch: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<UInt64>(initialState: 0)

    public init() {}

    @inline(__always)
    public func current() -> UInt64 {
        lock.withLock { $0 }
    }

    @inline(__always)
    public func advance() -> UInt64 {
        lock.withLock { epoch in
            epoch &+= 1
            return epoch
        }
    }
}

/// Conservative per-item extended-attribute presence tracker for `BottomlessFSItem`.
///
/// Guarantees zero false negatives: `mayHaveXattrs` only transitions from `true` to `false` when
/// an FFI observation captured AFTER all prior `setXattr` completions reports `hasXattrs == false`
/// and zero `setXattr` calls are currently in flight on this item.
public final class XattrHintTracker: @unchecked Sendable {
    private struct State {
        var mayHaveXattrs: Bool
        var inFlightSetXattr: UInt32 = 0
        var lastSetEpoch: UInt64 = 0
    }

    private let state: OSAllocatedUnfairLock<State>

    public init(mayHaveXattrs: Bool = true, initialEpoch: UInt64 = 0) {
        self.state = OSAllocatedUnfairLock(
            initialState: State(mayHaveXattrs: mayHaveXattrs, lastSetEpoch: initialEpoch)
        )
    }

    @inline(__always)
    public var mayHaveXattrs: Bool {
        state.withLock { $0.mayHaveXattrs }
    }

    /// Marks the item as potentially having extended attributes BEFORE calling `bottomless_vfs_setxattr`.
    public func beginSetXattr() {
        state.withLock { s in
            s.inFlightSetXattr &+= 1
            s.mayHaveXattrs = true
        }
    }

    /// Completes an in-flight `setXattr` call after advancing the volume's `XattrWriteEpoch`.
    public func endSetXattr(completedAtEpoch epoch: UInt64) {
        state.withLock { s in
            if s.inFlightSetXattr > 0 {
                s.inFlightSetXattr -= 1
            }
            if epoch > s.lastSetEpoch {
                s.lastSetEpoch = epoch
            }
            s.mayHaveXattrs = true
        }
    }

    /// Updates `mayHaveXattrs` from an attribute/listxattr observation whose FFI call began at
    /// `observedAtEpoch`.
    public func refresh(hasXattrs: Bool, observedAtEpoch epoch: UInt64) {
        state.withLock { s in
            if hasXattrs {
                s.mayHaveXattrs = true
            } else if s.inFlightSetXattr == 0 && s.lastSetEpoch <= epoch {
                s.mayHaveXattrs = false
            }
        }
    }
}

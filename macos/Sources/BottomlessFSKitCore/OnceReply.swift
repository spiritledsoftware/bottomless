import Foundation
import os

/// Enforces `FSKIT_CALLED_ONCE` for reply closures taking no arguments.
public final class OnceVoidReply: @unchecked Sendable {
    private let state: OSAllocatedUnfairLock<(() -> Void)?>

    public init(_ reply: @escaping () -> Void) {
        self.state = OSAllocatedUnfairLock(uncheckedState: reply)
    }

    public var hasFired: Bool {
        state.withLockUnchecked { $0 == nil }
    }

    @discardableResult
    public func callOnce() -> Bool {
        let handler: (() -> Void)? = state.withLockUnchecked { slot in
            guard let existing = slot else { return nil }
            slot = nil
            return existing
        }
        guard let handler else { return false }
        handler()
        return true
    }
}

/// Enforces `FSKIT_CALLED_ONCE` for reply closures taking an optional error.
public final class OnceErrorReply: @unchecked Sendable {
    private let state: OSAllocatedUnfairLock<(((any Error)?) -> Void)?>

    public init(_ reply: @escaping ((any Error)?) -> Void) {
        self.state = OSAllocatedUnfairLock(uncheckedState: reply)
    }

    public var hasFired: Bool {
        state.withLockUnchecked { $0 == nil }
    }

    @discardableResult
    public func callOnce(_ error: (any Error)?) -> Bool {
        let handler: (((any Error)?) -> Void)? = state.withLockUnchecked { slot in
            guard let existing = slot else { return nil }
            slot = nil
            return existing
        }
        guard let handler else { return false }
        handler(error)
        return true
    }
}

/// Enforces `FSKIT_CALLED_ONCE` for reply closures returning `(Value?, (any Error)?)`.
public final class OnceResultReply<Value>: @unchecked Sendable {
    private let state: OSAllocatedUnfairLock<((Value?, (any Error)?) -> Void)?>

    public init(_ reply: @escaping (Value?, (any Error)?) -> Void) {
        self.state = OSAllocatedUnfairLock(uncheckedState: reply)
    }

    public var hasFired: Bool {
        state.withLockUnchecked { $0 == nil }
    }

    @discardableResult
    public func callOnce(value: Value?, error: (any Error)?) -> Bool {
        let handler: ((Value?, (any Error)?) -> Void)? = state.withLockUnchecked { slot in
            guard let existing = slot else { return nil }
            slot = nil
            return existing
        }
        guard let handler else { return false }
        handler(value, error)
        return true
    }

    @discardableResult
    public func succeed(_ value: Value) -> Bool {
        callOnce(value: value, error: nil)
    }

    @discardableResult
    public func fail(_ error: any Error) -> Bool {
        callOnce(value: nil, error: error)
    }
}

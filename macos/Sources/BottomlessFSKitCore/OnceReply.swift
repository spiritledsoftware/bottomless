import Foundation
import os

/// Shared take-once slot backing the typed reply guards below.
private final class OnceReplyCore<Handler>: @unchecked Sendable {
    private let state: OSAllocatedUnfairLock<Handler?>
    init(_ handler: Handler) { self.state = OSAllocatedUnfairLock(uncheckedState: handler) }
    var hasFired: Bool { state.withLockUnchecked { $0 == nil } }
    func take() -> Handler? {
        state.withLockUnchecked { slot in
            guard let existing = slot else { return nil }
            slot = nil
            return existing
        }
    }
}

/// Enforces `FSKIT_CALLED_ONCE` for reply closures taking no arguments.
public final class OnceVoidReply: @unchecked Sendable {
    private let core: OnceReplyCore<() -> Void>
    public init(_ reply: @escaping () -> Void) { self.core = OnceReplyCore(reply) }
    public var hasFired: Bool { core.hasFired }
    @discardableResult
    public func callOnce() -> Bool {
        guard let handler = core.take() else { return false }
        handler()
        return true
    }
}

/// Enforces `FSKIT_CALLED_ONCE` for reply closures taking an optional error.
public final class OnceErrorReply: @unchecked Sendable {
    private let core: OnceReplyCore<((any Error)?) -> Void>
    public init(_ reply: @escaping ((any Error)?) -> Void) { self.core = OnceReplyCore(reply) }
    public var hasFired: Bool { core.hasFired }
    @discardableResult
    public func callOnce(_ error: (any Error)?) -> Bool {
        guard let handler = core.take() else { return false }
        handler(error)
        return true
    }
}

/// Enforces `FSKIT_CALLED_ONCE` for reply closures returning `(Value?, (any Error)?)`.
public final class OnceResultReply<Value>: @unchecked Sendable {
    private let core: OnceReplyCore<((Value?, (any Error)?) -> Void)>
    public init(_ reply: @escaping (Value?, (any Error)?) -> Void) { self.core = OnceReplyCore(reply) }
    public var hasFired: Bool { core.hasFired }
    @discardableResult
    public func callOnce(value: Value?, error: (any Error)?) -> Bool {
        guard let handler = core.take() else { return false }
        handler(value, error)
        return true
    }
    @discardableResult
    public func succeed(_ value: Value) -> Bool { callOnce(value: value, error: nil) }
    @discardableResult
    public func fail(_ error: any Error) -> Bool { callOnce(value: nil, error: error) }
}

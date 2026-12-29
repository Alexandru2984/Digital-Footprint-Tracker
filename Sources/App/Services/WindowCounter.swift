import Foundation
import NIOConcurrencyHelpers

/// Counts requests per key in fixed windows, with bounded memory. Shared by the
/// request limiters.
final class WindowCounter: @unchecked Sendable {
    private struct Entry {
        var count: Int
        var windowStart: Date
    }

    private let window: TimeInterval
    private let maxTrackedKeys: Int
    private let lock = NIOLock()
    private var entries: [String: Entry] = [:]

    init(window: TimeInterval, maxTrackedKeys: Int) {
        precondition(maxTrackedKeys > 0)
        self.window = window
        self.maxTrackedKeys = maxTrackedKeys
    }

    /// Records one request for `key`. Returns nil while it is within `limit`,
    /// otherwise the whole seconds until its window ends.
    func hit(_ key: String, limit: Int, now: Date = Date()) -> Int? {
        lock.withLock {
            if entries[key] == nil, entries.count >= maxTrackedKeys {
                entries = entries.filter { now.timeIntervalSince($0.value.windowStart) < window }
                // During a distributed flood, fail closed for new keys instead
                // of letting the table grow without bound.
                guard entries.count < maxTrackedKeys else { return Int(window) }
            }
            var entry = entries[key] ?? Entry(count: 0, windowStart: now)
            if now.timeIntervalSince(entry.windowStart) >= window {
                entry = Entry(count: 0, windowStart: now)
            }
            entry.count += 1
            entries[key] = entry
            guard entry.count > limit else { return nil }
            return max(1, Int((window - now.timeIntervalSince(entry.windowStart)).rounded(.up)))
        }
    }
}

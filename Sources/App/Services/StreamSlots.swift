import NIOConcurrencyHelpers

/// Bounds concurrent result streams, in total and per client.
///
/// A slot belongs to a `Lease` and is given back when the lease ends or is
/// deallocated. The deallocation matters: a response body may never run (Vapor
/// answers `HEAD` through the `GET` route and drops the stream, or the client
/// leaves before the first byte), and a slot released only by the body would
/// then stay taken until the process restarts.
final class StreamSlots: Sendable {
    /// Every stream polls the database once a second.
    static let results = StreamSlots(total: 30, perClient: 6)

    final class Lease: Sendable {
        private let slots: StreamSlots
        private let client: String
        private let ended = NIOLockedValueBox(false)

        fileprivate init(slots: StreamSlots, client: String) {
            self.slots = slots
            self.client = client
        }

        func end() {
            let first = ended.withLockedValue { ended -> Bool in
                defer { ended = true }
                return !ended
            }
            if first { slots.release(client) }
        }

        deinit { end() }
    }

    private let total: Int
    private let perClient: Int
    private let active = NIOLockedValueBox<[String: Int]>([:])

    init(total: Int, perClient: Int) {
        self.total = total
        self.perClient = perClient
    }

    /// Nil when the client, or everyone together, already holds the maximum.
    func acquire(for client: String) -> Lease? {
        let granted = active.withLockedValue { active -> Bool in
            guard active[client, default: 0] < perClient,
                  active.values.reduce(0, +) < total else { return false }
            active[client, default: 0] += 1
            return true
        }
        return granted ? Lease(slots: self, client: client) : nil
    }

    var activeCount: Int { active.withLockedValue { $0.values.reduce(0, +) } }

    private func release(_ client: String) {
        active.withLockedValue { active in
            guard let held = active[client] else { return }
            active[client] = held > 1 ? held - 1 : nil
        }
    }
}

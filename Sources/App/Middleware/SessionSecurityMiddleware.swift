import Fluent
import SQLKit
import Vapor

/// Central session rotation, lifetime, and recent-authentication policy.
enum SessionSecurity {
    static let absoluteTTL: TimeInterval = 7 * 86_400
    static let idleTTL: TimeInterval = 24 * 3_600
    static let recentAuthenticationTTL: TimeInterval = 10 * 60
    private static let touchInterval: TimeInterval = 5 * 60

    struct ActiveSessionSummary: Content, Sendable {
        let id: UUID
        let isCurrent: Bool
        let startedAt: Double
        let lastSeenAt: Double
        let isRecentAuth: Bool
    }

    /// The stored sessions signed in as `userID`. Matched in the database: the
    /// table also holds everyone else's sessions.
    private static func records(for userID: UUID, on db: Database) async throws -> [SessionRecord] {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let ids = try await sql.raw(
            "SELECT id FROM _fluent_sessions WHERE data->>'userID' = \(bind: userID.uuidString)"
        ).all().map { try $0.decode(column: "id", as: UUID.self) }
        guard !ids.isEmpty else { return [] }
        return try await SessionRecord.query(on: db).filter(\.$id ~~ ids).all()
    }

    static func activeSessions(
        for userID: UUID,
        currentSessionKey: SessionID?,
        on db: Database,
        now: Date = Date()
    ) async throws -> [ActiveSessionSummary] {
        let epoch = now.timeIntervalSince1970
        let rows = try await records(for: userID, on: db)
        var active: [ActiveSessionSummary] = []
        for row in rows {
            guard let rowID = row.id,
                  let startedRaw = row.data["sessionStartedAt"],
                  let lastSeenRaw = row.data["lastSeenAt"],
                  let started = TimeInterval(startedRaw),
                  let lastSeen = TimeInterval(lastSeenRaw),
                  epoch >= started, epoch >= lastSeen,
                  epoch - started <= absoluteTTL,
                  epoch - lastSeen <= idleTTL else {
                continue
            }
            let recent: Bool
            if let authRaw = row.data["authenticatedAt"], let authTime = TimeInterval(authRaw) {
                let age = epoch - authTime
                recent = age >= 0 && age <= recentAuthenticationTTL
            } else {
                recent = false
            }
            active.append(ActiveSessionSummary(
                id: rowID,
                isCurrent: currentSessionKey != nil && row.key == currentSessionKey,
                startedAt: started,
                lastSeenAt: lastSeen,
                isRecentAuth: recent
            ))
        }
        return active.sorted { lhs, rhs in
            if lhs.isCurrent != rhs.isCurrent { return lhs.isCurrent }
            return lhs.lastSeenAt > rhs.lastSeenAt
        }
    }

    static func revokeOtherSessions(
        for userID: UUID,
        keeping currentSessionKey: SessionID?,
        on db: Database
    ) async throws -> Int {
        let idsToDelete = try await records(for: userID, on: db).compactMap { row -> UUID? in
            if let currentSessionKey, row.key == currentSessionKey { return nil }
            return row.id
        }
        guard !idsToDelete.isEmpty else { return 0 }
        try await SessionRecord.query(on: db).filter(\.$id ~~ idsToDelete).delete()
        return idsToDelete.count
    }

    enum SingleRevokeOutcome {
        case revoked
        case notFound
        case cannotRevokeCurrent
    }

    static func revokeSingleSession(
        recordID: UUID,
        for userID: UUID,
        currentSessionKey: SessionID?,
        on db: Database
    ) async throws -> SingleRevokeOutcome {
        guard let row = try await SessionRecord.find(recordID, on: db),
              row.data["userID"] == userID.uuidString else {
            return .notFound
        }
        if let currentSessionKey, row.key == currentSessionKey {
            return .cannotRevokeCurrent
        }
        try await row.delete(on: db)
        return .revoked
    }

    static func establishAuthenticated(userID: UUID, on req: Request) async throws {
        let now = Date().timeIntervalSince1970
        try await rotate(on: req, data: .init(initialData: [
            "userID": userID.uuidString,
            "sessionStartedAt": String(now),
            "lastSeenAt": String(now),
            "authenticatedAt": String(now),
        ]))
    }

    static func establishPendingTwoFactor(userID: UUID, on req: Request) async throws {
        let now = Date().timeIntervalSince1970
        try await rotate(on: req, data: .init(initialData: [
            "pending2FAUserID": userID.uuidString,
            "pending2FAAt": String(now),
        ]))
    }

    /// Delete the old server-side row before forcing Vapor to mint a fresh ID.
    /// Merely clearing `session.data` leaves the identifier fixed and is not a
    /// defense against session fixation.
    static func rotate(on req: Request, data: SessionData) async throws {
        let oldID = req.hasSession ? req.session.id : nil
        if let oldID {
            try await req.application.sessions.driver.deleteSession(oldID, for: req).get()
        }
        req.session.id = nil
        req.session.data = data
    }

    /// Deletes the session from the store directly. `req.session.destroy()` alone
    /// is only persisted when the response succeeds: Vapor's SessionsMiddleware
    /// saves in the success path, so a destroy followed by a thrown error left
    /// the session in place. Use this wherever the request then fails.
    static func invalidate(on req: Request) async throws {
        if let oldID = req.session.id {
            try await req.application.sessions.driver.deleteSession(oldID, for: req).get()
        }
        req.session.data = .init()
        req.session.destroy()
    }

    static func markReauthenticated(on req: Request) {
        req.session.data["authenticatedAt"] = String(Date().timeIntervalSince1970)
    }

    static func isRecent(_ req: Request, now: Date = Date()) -> Bool {
        guard req.hasSession,
              let raw = req.session.data["authenticatedAt"],
              let timestamp = TimeInterval(raw) else { return false }
        let age = now.timeIntervalSince1970 - timestamp
        return age >= 0 && age <= recentAuthenticationTTL
    }

    fileprivate static func validateAndTouch(_ req: Request, now: Date = Date()) async throws {
        guard req.hasSession else { return }
        let canEstablishSession = req.method == .POST
            && ["/auth/login", "/auth/register", "/auth/passkeys/login/options"].contains(req.url.path)

        // Vapor materializes an empty, id-less Session when an attacker sends
        // an unknown cookie. Destroy it so arbitrary cookie values cannot force
        // one new database row per request. Login/register are the exception:
        // they need the valid in-request container to establish a new session.
        if req.session.id == nil, req.session.data.snapshot.isEmpty {
            if !canEstablishSession { req.session.destroy() }
            return
        }

        guard req.session.data["userID"] != nil else { return }
        let epoch = now.timeIntervalSince1970
        guard let startedRaw = req.session.data["sessionStartedAt"],
              let lastSeenRaw = req.session.data["lastSeenAt"],
              let started = TimeInterval(startedRaw),
              let lastSeen = TimeInterval(lastSeenRaw),
              epoch >= started, epoch >= lastSeen,
              epoch - started <= absoluteTTL,
              epoch - lastSeen <= idleTTL else {
            if canEstablishSession {
                // Let a login request carrying an expired cookie recover in one
                // round trip, but ensure it cannot retain the old identifier.
                try await rotate(on: req, data: .init())
            } else {
                try await invalidate(on: req)
            }
            return
        }
        if epoch - lastSeen >= touchInterval {
            req.session.data["lastSeenAt"] = String(epoch)
        }
    }
}

struct SessionSecurityMiddleware: AsyncMiddleware {
    func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        try await SessionSecurity.validateAndTouch(request)
        return try await next.respond(to: request)
    }
}

extension Request {
    func requireRecentSessionUser() async throws -> User {
        let user = try await requireSessionUser()
        guard SessionSecurity.isRecent(self) else {
            throw Abort(.unauthorized, reason: "Recent authentication is required for this operation.")
        }
        return user
    }
}

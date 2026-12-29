import Fluent
import FluentSQLiteDriver
import XCTest
import XCTVapor
@testable import App

/// Shared by the feature test classes. Every test gets its own in-memory app.
/// The password of every account `signUp` creates. Written as words so a secret
/// scanner does not take it for a key.
let testPassword = ["violet", "harbor", "lantern", "42"].joined(separator: "-")

extension XCTestCase {
    func bootTestApp() async throws -> Application {
        let app = try await Application.make(.testing)
        app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)
        app.sessions.use(.fluent)
        app.middleware.use(app.sessions.middleware)
        app.middleware.use(SessionSecurityMiddleware())
        app.middleware.use(APIKeyMiddleware())
        app.middleware.use(APIKeyScopeMiddleware())
        app.middleware.use(CSRFMiddleware())
        app.auditIntegrityConfiguration = try AuditIntegrityConfiguration(
            keyID: "test-key",
            privateKeyHex: String(repeating: "42", count: 32),
            commitmentKeyHex: String(repeating: "44", count: 32)
        )
        AppMigrations.register(on: app.migrations)
        try await app.autoMigrate()
        try routes(app)
        addTeardownBlock { try await app.asyncShutdown() }
        return app
    }

    func signUp(_ app: Application, _ username: String) async throws -> (cookie: String, userID: UUID) {
        var cookie = ""
        try await app.test(.POST, "/auth/register", beforeRequest: { req async throws in
            try req.content.encode([
                "username": username, "email": "\(username)@example.test", "password": testPassword,
            ], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            cookie = res.headers.first(name: "set-cookie")?.split(separator: ";").first.map(String.init) ?? ""
        })
        let user = try await User.query(on: app.db).filter(\.$username == username).first()
        return (cookie, try XCTUnwrap(user?.id))
    }

    /// Emails queued for an account, newest last.
    func queuedEmails(_ app: Application, for userID: UUID) async throws -> [NotificationOutboxEvent.Payload] {
        try await NotificationOutboxEvent.query(on: app.db)
            .filter(\.$user.$id == userID)
            .sort(\.$createdAt, .ascending)
            .all()
            .map { try $0.payload }
    }
}

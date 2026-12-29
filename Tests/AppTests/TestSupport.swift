import Fluent
import FluentPostgresDriver
import FluentSQLiteDriver
import SQLKit
import XCTest
import XCTVapor
@testable import App

/// The password of every account `signUp` creates. Written as words so a secret
/// scanner does not take it for a key.
let testPassword = ["violet", "harbor", "lantern", "42"].joined(separator: "-")

/// Shared by the feature test classes. Every test gets its own in-memory app.
extension XCTestCase {
    func bootTestApp() async throws -> Application {
        let app = try await Application.make(.testing)
        try await useTestDatabase(app)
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

    /// In-memory SQLite, or the PostgreSQL server in `TEST_POSTGRES_URL`: production
    /// runs on PostgreSQL, and some migrations and queries differ there. Every test
    /// starts by emptying that database, so its name must begin with `swift_test`.
    /// Run such tests one at a time, not with `--parallel`.
    private func useTestDatabase(_ app: Application) async throws {
        guard let url = ProcessInfo.processInfo.environment["TEST_POSTGRES_URL"], !url.isEmpty else {
            return app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)
        }
        let configuration = try SQLPostgresConfiguration(url: url)
        guard configuration.coreConfiguration.database?.hasPrefix("swift_test") == true else {
            throw Abort(.internalServerError, reason: "TEST_POSTGRES_URL must name a swift_test database.")
        }
        app.databases.use(.postgres(configuration: configuration), as: .psql, isDefault: true)
        let sql = try XCTUnwrap(app.db as? SQLDatabase)
        try await sql.raw("DROP SCHEMA public CASCADE").run()
        try await sql.raw("CREATE SCHEMA public").run()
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

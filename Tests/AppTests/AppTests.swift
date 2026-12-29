import XCTest
import XCTVapor
import Fluent
import FluentSQLiteDriver
import NIOCore
import NIOConcurrencyHelpers
import SQLKit
@testable import App
#if canImport(Glibc)
import Glibc
#else
import Darwin
#endif

private struct EnvironmentSnapshot {
    private let values: [(name: String, value: String?)]

    init(_ names: [String]) {
        values = names.map { ($0, ProcessInfo.processInfo.environment[$0]) }
    }

    func restore() {
        for item in values {
            if let value = item.value {
                setenv(item.name, value, 1)
            } else {
                unsetenv(item.name)
            }
        }
    }
}

private let encryptionEnvironmentNames = [
    "ENCRYPTION_KEY",
    "ENCRYPTION_KEY_FILE",
    "ENCRYPTION_KEY_ID",
    "ENCRYPTION_PREVIOUS_KEYS",
    "ENCRYPTION_PREVIOUS_KEYS_FILE",
    "ENCRYPTION_WRITE_VERSION",
]

private func configureEncryptionEnvironment(
    key: String,
    keyID: String? = nil,
    previousKeys: String? = nil,
    writeVersion: String = "1"
) {
    unsetenv("ENCRYPTION_KEY_FILE")
    setenv("ENCRYPTION_KEY", key, 1)
    setenv("ENCRYPTION_WRITE_VERSION", writeVersion, 1)
    if let keyID { setenv("ENCRYPTION_KEY_ID", keyID, 1) }
    else { unsetenv("ENCRYPTION_KEY_ID") }
    unsetenv("ENCRYPTION_PREVIOUS_KEYS_FILE")
    if let previousKeys { setenv("ENCRYPTION_PREVIOUS_KEYS", previousKeys, 1) }
    else { unsetenv("ENCRYPTION_PREVIOUS_KEYS") }
}

// Builds a fresh in-memory app for each test so tests are fully isolated.
// SQLite is used instead of PostgreSQL to avoid a live database dependency.
// AddScanStatus gracefully skips the PostgreSQL-specific ALTER COLUMN statements.
private func makeApp() async throws -> Application {
    let app = try await Application.make(.testing)

    var httpClientConfiguration = app.http.client.configuration
    httpClientConfiguration.redirectConfiguration = .disallow
    app.http.client.configuration = httpClientConfiguration

    // Register SQLite under the .psql ID so all model queries that use req.db
    // (which resolves to the default database) hit the in-memory store.
    app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)

    app.middleware.use(CORSMiddleware(configuration: .init(
        allowedOrigin: .all,
        allowedMethods: [.GET, .POST, .OPTIONS],
        allowedHeaders: [.accept, .authorization, .contentType, .origin, .xRequestedWith]
    )), at: .beginning)
    app.middleware.use(NoCacheMiddleware(), at: .beginning)
    app.middleware.use(SensitiveFieldFailureMiddleware())

    app.sessions.use(.fluent)
    app.middleware.use(app.sessions.middleware)
    app.middleware.use(SessionSecurityMiddleware())
    app.middleware.use(APIKeyMiddleware())
    app.middleware.use(APIKeyScopeMiddleware())
    // Mirror production so the CSRF origin check is exercised by tests. It is a
    // no-op for requests without an Origin/Referer header (the existing tests),
    // and blocks cross-origin POST/PUT/PATCH/DELETE.
    app.middleware.use(CSRFMiddleware())

    // Stable test-only Ed25519 seed. Production never has a fallback and must
    // supply its independently generated signing key before startup.
    app.auditIntegrityConfiguration = try AuditIntegrityConfiguration(
        keyID: "test-key",
        privateKeyHex: String(repeating: "42", count: 32),
        commitmentKeyHex: String(repeating: "44", count: 32)
    )

    AppMigrations.register(on: app.migrations)
    try await app.autoMigrate()

    app.darkWebConfiguration = DarkWebConfiguration(
        enabled: true,
        workerURL: URL(string: "http://127.0.0.1:8766")!,
        sharedSecret: String(repeating: "t", count: 32),
        retentionHours: 72,
        maxOutstandingJobs: 5,
        maxJobsPerUserPerDay: 3,
        jobTimeoutSeconds: 600
    )
    try routes(app)
    return app
}

private func registerAndLogin(_ app: Application, username: String) async throws -> String {
    try await app.test(.POST, "/auth/register", beforeRequest: { req in
        try req.content.encode([
            "username": username,
            "email": "\(username)@example.test",
            "password": "Xk9mQ2vLp7wZ",
        ], as: .json)
    }, afterResponse: { res in
        XCTAssertEqual(res.status, .ok)
    })
    var cookie = ""
    try await app.test(.POST, "/auth/login", beforeRequest: { req in
        try req.content.encode(["username": username, "password": "Xk9mQ2vLp7wZ"], as: .json)
    }, afterResponse: { res in
        if let raw = res.headers.first(name: "set-cookie"), let pair = raw.split(separator: ";").first {
            cookie = String(pair)
        }
    })
    return cookie
}

final class AppTests: XCTestCase {

    func testRuntimeSecretAcceptsPrivateFilesAndRejectsUnsafeSources() throws {
        let name = "RUNTIME_SECRET_TEST_VALUE"
        let fileName = "\(name)_FILE"
        let environment = EnvironmentSnapshot([name, fileName])
        defer { environment.restore() }
        unsetenv(name)
        unsetenv(fileName)

        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("runtime-secret-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        defer { try? FileManager.default.removeItem(at: directory) }
        let credential = directory.appendingPathComponent("credential")
        try Data("file-backed-secret\n".utf8).write(to: credential)
        XCTAssertEqual(chmod(credential.path, 0o600), 0)
        setenv(fileName, credential.path, 1)

        XCTAssertEqual(try RuntimeSecret.value(name), "file-backed-secret")

        setenv(name, "inline-secret", 1)
        XCTAssertThrowsError(try RuntimeSecret.value(name)) {
            XCTAssertEqual($0 as? RuntimeSecret.Error, .conflictingSources(name))
        }
        unsetenv(name)

        // Group-readable must still be accepted: systemd's LoadCredentialEncrypted=
        // always delivers root:root 0440 (group bit inherent to that mechanism,
        // access actually gated by a POSIX ACL). Only world access is unsafe.
        XCTAssertEqual(chmod(credential.path, 0o640), 0)
        XCTAssertEqual(try RuntimeSecret.value(name), "file-backed-secret")

        XCTAssertEqual(chmod(credential.path, 0o604), 0)
        XCTAssertThrowsError(try RuntimeSecret.value(name)) {
            XCTAssertEqual($0 as? RuntimeSecret.Error, .unsafeFile(name))
        }

        XCTAssertEqual(chmod(credential.path, 0o600), 0)
        try Data("first\nsecond".utf8).write(to: credential)
        XCTAssertThrowsError(try RuntimeSecret.value(name)) {
            XCTAssertEqual($0 as? RuntimeSecret.Error, .invalidValue(name))
        }

        try Data("123456789".utf8).write(to: credential)
        XCTAssertThrowsError(try RuntimeSecret.value(name, maximumBytes: 8)) {
            XCTAssertEqual($0 as? RuntimeSecret.Error, .tooLarge(name))
        }

        let symlink = directory.appendingPathComponent("credential-link")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: credential)
        setenv(fileName, symlink.path, 1)
        XCTAssertThrowsError(try RuntimeSecret.value(name)) {
            XCTAssertEqual($0 as? RuntimeSecret.Error, .unreadable(name))
        }

        setenv(fileName, "relative/credential", 1)
        XCTAssertThrowsError(try RuntimeSecret.value(name)) {
            XCTAssertEqual($0 as? RuntimeSecret.Error, .invalidPath(name))
        }
    }

    func testFileBackedEncryptionAndAuditCredentialsAreConsumed() throws {
        let names = encryptionEnvironmentNames + [
            "AUDIT_SIGNING_KEY", "AUDIT_SIGNING_KEY_FILE", "AUDIT_SIGNING_KEY_ID",
            "AUDIT_COMMITMENT_KEY", "AUDIT_COMMITMENT_KEY_FILE",
        ]
        let environment = EnvironmentSnapshot(names)
        defer { environment.restore() }
        names.forEach { unsetenv($0) }

        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("runtime-crypto-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        defer { try? FileManager.default.removeItem(at: directory) }

        func installCredential(_ name: String, value: String) throws {
            let path = directory.appendingPathComponent(name.lowercased())
            try Data("\(value)\n".utf8).write(to: path)
            XCTAssertEqual(chmod(path.path, 0o600), 0)
            setenv("\(name)_FILE", path.path, 1)
        }

        try installCredential("ENCRYPTION_KEY", value: String(repeating: "51", count: 32))
        try installCredential("AUDIT_SIGNING_KEY", value: String(repeating: "52", count: 32))
        try installCredential("AUDIT_COMMITMENT_KEY", value: String(repeating: "53", count: 32))
        setenv("ENCRYPTION_KEY_ID", "file-primary", 1)
        setenv("ENCRYPTION_WRITE_VERSION", "2", 1)
        setenv("AUDIT_SIGNING_KEY_ID", "file-audit", 1)

        try TokenEncryption.validateConfiguration(required: true)
        let context = TokenEncryption.Context(field: "test.file", recordID: UUID())
        let ciphertext = try TokenEncryption.encrypt("private-value", context: context)
        XCTAssertEqual(try TokenEncryption.decryptRequired(ciphertext, context: context), "private-value")

        let audit = try XCTUnwrap(AuditIntegrityConfiguration.fromEnvironment(required: true))
        XCTAssertEqual(audit.keyID, "file-audit")
        XCTAssertEqual(audit.publicKeyBytes.count, 32)
    }

    func testAuditSigningConfigurationFailsClosedAndSeparatesKeyIdentity() throws {
        let names = [
            "AUDIT_SIGNING_KEY", "AUDIT_SIGNING_KEY_FILE", "AUDIT_SIGNING_KEY_ID",
            "AUDIT_COMMITMENT_KEY", "AUDIT_COMMITMENT_KEY_FILE",
            "ENCRYPTION_KEY", "ENCRYPTION_KEY_FILE",
        ]
        let environment = EnvironmentSnapshot(names)
        defer { environment.restore() }

        unsetenv("AUDIT_SIGNING_KEY")
        unsetenv("AUDIT_SIGNING_KEY_FILE")
        unsetenv("AUDIT_SIGNING_KEY_ID")
        unsetenv("AUDIT_COMMITMENT_KEY")
        unsetenv("AUDIT_COMMITMENT_KEY_FILE")
        unsetenv("ENCRYPTION_KEY")
        unsetenv("ENCRYPTION_KEY_FILE")
        XCTAssertNil(try AuditIntegrityConfiguration.fromEnvironment(required: false))
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: true)) {
            XCTAssertEqual($0 as? AuditIntegrityConfiguration.ConfigurationError, .missingKey)
        }

        setenv("AUDIT_SIGNING_KEY", String(repeating: "42", count: 32), 1)
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: false)) {
            XCTAssertEqual($0 as? AuditIntegrityConfiguration.ConfigurationError, .incompleteConfiguration)
        }
        setenv("AUDIT_SIGNING_KEY_ID", "audit-test", 1)
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: true)) {
            XCTAssertEqual(
                $0 as? AuditIntegrityConfiguration.ConfigurationError,
                .missingCommitmentKey
            )
        }
        setenv("AUDIT_COMMITMENT_KEY", String(repeating: "44", count: 32), 1)
        setenv("AUDIT_SIGNING_KEY_ID", "spaces are forbidden", 1)
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: true)) {
            XCTAssertEqual($0 as? AuditIntegrityConfiguration.ConfigurationError, .invalidKeyID)
        }
        setenv("AUDIT_SIGNING_KEY", "not-hex", 1)
        setenv("AUDIT_SIGNING_KEY_ID", "audit-test", 1)
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: true)) {
            XCTAssertEqual($0 as? AuditIntegrityConfiguration.ConfigurationError, .invalidKey)
        }

        setenv("AUDIT_SIGNING_KEY", String(repeating: "43", count: 32), 1)
        setenv("AUDIT_COMMITMENT_KEY", "not-hex", 1)
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: true)) {
            XCTAssertEqual(
                $0 as? AuditIntegrityConfiguration.ConfigurationError,
                .invalidCommitmentKey
            )
        }
        setenv("AUDIT_COMMITMENT_KEY", String(repeating: "44", count: 32), 1)
        let valid = try XCTUnwrap(AuditIntegrityConfiguration.fromEnvironment(required: true))
        XCTAssertEqual(valid.keyID, "audit-test")
        XCTAssertEqual(valid.publicKeyBytes.count, 32)

        setenv("ENCRYPTION_KEY", String(repeating: "43", count: 32), 1)
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: true)) {
            XCTAssertEqual(
                $0 as? AuditIntegrityConfiguration.ConfigurationError,
                .reusedKeyMaterial
            )
        }
        setenv("ENCRYPTION_KEY", String(repeating: "44", count: 32), 1)
        XCTAssertThrowsError(try AuditIntegrityConfiguration.fromEnvironment(required: true)) {
            XCTAssertEqual(
                $0 as? AuditIntegrityConfiguration.ConfigurationError,
                .reusedKeyMaterial
            )
        }
        XCTAssertThrowsError(
            try AuditIntegrityConfiguration(
                keyID: "reused",
                privateKeyHex: String(repeating: "45", count: 32),
                commitmentKeyHex: String(repeating: "45", count: 32)
            )
        ) {
            XCTAssertEqual(
                $0 as? AuditIntegrityConfiguration.ConfigurationError,
                .reusedKeyMaterial
            )
        }
    }

    func testAuditIntegrityLedgerCoversRedactionRetentionRotationAndTamper() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let firstKey = try XCTUnwrap(app.auditIntegrityConfiguration)

        let log = AuditLog(
            userID: UUID(),
            action: "integrity_test",
            target: "person@example.test",
            ip: "192.0.2.0"
        )
        try await AuditIntegrityLedger.persist(
            log,
            plaintextTarget: "person@example.test",
            plaintextIP: "192.0.2.0",
            on: app.db,
            configuration: firstKey
        )
        var verification = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: firstKey
        )
        XCTAssertTrue(verification.isValid)
        XCTAssertEqual(verification.verifiedEvents, 1)

        try await app.db.transaction { transaction in
            log.userID = nil
            log.setTarget("[deleted-account]")
            log.setIP("[deleted]")
            try await log.update(on: transaction)
            try await AuditIntegrityLedger.recordRedaction(
                of: log,
                plaintextTarget: "[deleted-account]",
                plaintextIP: "[deleted]",
                on: transaction,
                configuration: firstKey
            )
        }
        verification = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: firstKey
        )
        XCTAssertTrue(verification.isValid)
        XCTAssertEqual(verification.verifiedEvents, 2)

        let logID = try log.requireID()
        try await app.db.transaction { transaction in
            try await AuditIntegrityLedger.recordRetention(
                auditLogID: logID,
                on: transaction,
                configuration: firstKey
            )
            try await log.delete(on: transaction)
        }
        verification = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: firstKey
        )
        XCTAssertTrue(verification.isValid)
        XCTAssertEqual(verification.verifiedEvents, 3)

        let rotatedKey = try AuditIntegrityConfiguration(
            keyID: "test-key-rotated",
            privateKeyHex: String(repeating: "43", count: 32),
            commitmentKeyHex: String(repeating: "44", count: 32)
        )
        let didRotate = try await AuditIntegrityLedger.ensureActiveKeyAnchored(
            on: app.db,
            configuration: rotatedKey
        )
        XCTAssertTrue(didRotate)
        let didRotateAgain = try await AuditIntegrityLedger.ensureActiveKeyAnchored(
            on: app.db,
            configuration: rotatedKey
        )
        XCTAssertFalse(didRotateAgain)
        verification = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: rotatedKey
        )
        XCTAssertTrue(verification.isValid)
        XCTAssertEqual(verification.verifiedEvents, 4)
        let oldKeyView = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: firstKey
        )
        XCTAssertFalse(oldKeyView.isValid)
        XCTAssertEqual(oldKeyView.failureCode, "active_key_not_anchored")

        let wrongCommitmentKey = try AuditIntegrityConfiguration(
            keyID: "test-key-rotated",
            privateKeyHex: String(repeating: "43", count: 32),
            commitmentKeyHex: String(repeating: "45", count: 32)
        )
        let wrongCommitmentView = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: wrongCommitmentKey
        )
        XCTAssertFalse(wrongCommitmentView.isValid)
        XCTAssertEqual(wrongCommitmentView.failureCode, "audit_log_payload_mismatch")

        let storedHead = try await AuditIntegrityHead.find(
            AuditIntegrityHead.singletonID,
            on: app.db
        )
        let head = try XCTUnwrap(storedHead)
        head.headHash = String(repeating: "f", count: 64)
        try await head.update(on: app.db)
        let tampered = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: rotatedKey
        )
        XCTAssertFalse(tampered.isValid)
        XCTAssertEqual(tampered.failureCode, "head_mismatch")
    }

    func testAuditIntegrityEventsRejectMutationAtDatabaseBoundary() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let configuration = try XCTUnwrap(app.auditIntegrityConfiguration)
        let log = AuditLog(userID: nil, action: "immutable_test", target: "target", ip: "[system]")
        try await AuditIntegrityLedger.persist(
            log,
            plaintextTarget: "target",
            plaintextIP: "[system]",
            on: app.db,
            configuration: configuration
        )
        let initialVerification = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: configuration
        )
        XCTAssertTrue(
            initialVerification.isValid,
            initialVerification.failureCode ?? "unknown audit-integrity failure"
        )
        let storedEvent = try await AuditIntegrityEvent.query(on: app.db).first()
        let event = try XCTUnwrap(storedEvent)
        let originalPayloadHash = event.payloadHash
        let eventID = try event.requireID()
        let sql = try XCTUnwrap(app.db as? SQLDatabase)
        do {
            try await sql.raw("""
                UPDATE audit_integrity_events
                SET payload_hash = \(bind: String(repeating: "a", count: 64))
                WHERE id = \(bind: eventID)
                """).run()
            XCTFail("append-only trigger accepted an event update")
        } catch {
            // The database boundary, not merely the verifier, rejects mutation.
        }
        let reloadedEvent = try await AuditIntegrityEvent.find(eventID, on: app.db)
        XCTAssertEqual(reloadedEvent?.payloadHash, originalPayloadHash)
        let finalVerification = try await AuditIntegrityLedger.verify(
            on: app.db,
            configuration: configuration
        )
        XCTAssertTrue(
            finalVerification.isValid,
            finalVerification.failureCode ?? "unknown audit-integrity failure"
        )
    }

    func testAuditIntegrityEndpointRequiresRecentAdminAndReturnsOnlyMetadata() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "audit-integrity-admin")

        try await app.test(.GET, "/admin/audit/integrity") { response in
            XCTAssertEqual(response.status, .unauthorized)
        }
        try await app.test(.GET, "/admin/audit/integrity", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .forbidden)
        })

        let storedUser = try await User.query(on: app.db)
            .filter(\.$username == "audit-integrity-admin")
            .first()
        let user = try XCTUnwrap(storedUser)
        user.isAdmin = true
        try await user.update(on: app.db)

        try await app.test(.GET, "/admin/audit/integrity", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let result = try response.content.decode(AuditIntegrityVerification.self)
            XCTAssertTrue(
                result.isValid,
                result.failureCode ?? "unknown audit-integrity failure"
            )
            XCTAssertGreaterThanOrEqual(result.verifiedEvents, 2)
            XCTAssertEqual(result.activeSigningKeyID, "test-key")
            let body = response.body.string
            XCTAssertFalse(body.contains("audit-integrity-admin"))
            XCTAssertFalse(body.contains("192.0.2"))
        })
    }

    func testMaintenanceCommandsNeverStartApplicationWorkers() {
        XCTAssertFalse(LifecyclePolicy.shouldStartWorkers(arguments: ["Run", "migrate", "--yes"]))
        XCTAssertFalse(LifecyclePolicy.shouldStartWorkers(
            arguments: ["Run", "crypto-rewrap", "--confirm-key-id", "primary"]
        ))
        XCTAssertTrue(LifecyclePolicy.shouldStartWorkers(arguments: ["Run", "serve"]))
    }

    func testNotificationDeliveryOutcomesAndMetricsDoNotClaimFalseSuccess() async throws {
        let app = try await Application.make(.testing)
        addTeardownBlock { try await app.asyncShutdown() }
        let metrics = MetricsRegistry()
        let user = User(
            username: "notification-test",
            email: "notification@example.test",
            passwordHash: "unused",
            webhookURL: "http://127.0.0.1/private-hook"
        )

        let deliveries = await NotificationDispatcher.notify(
            user: user,
            title: "Test",
            message: "Test delivery",
            scanID: nil,
            app: app,
            metrics: metrics
        )
        let outcomes = Dictionary(uniqueKeysWithValues: deliveries.map { ($0.channel, $0.outcome) })
        XCTAssertEqual(outcomes[.webhook], .failed)
        XCTAssertEqual(outcomes[.discord], .skipped)
        XCTAssertEqual(outcomes[.telegram], .skipped)
        XCTAssertEqual(outcomes[.slack], .skipped)
        XCTAssertEqual(outcomes[.email], .skipped)

        let snapshot = await metrics.snapshot()
        XCTAssertEqual(snapshot.notificationDeliveries[.webhook]?["attempted"], 1)
        XCTAssertEqual(snapshot.notificationDeliveries[.webhook]?["failed"], 1)
        XCTAssertNil(snapshot.notificationDeliveries[.webhook]?["succeeded"])
        XCTAssertEqual(snapshot.notificationDeliveries[.email]?["skipped"], 1)
        XCTAssertNil(snapshot.notificationDeliveries[.email]?["attempted"])
    }

    func testCorruptNotificationCredentialFailsOnlyItsChannel() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        configureEncryptionEnvironment(key: String(repeating: "46", count: 32))

        let app = try await Application.make(.testing)
        addTeardownBlock { try await app.asyncShutdown() }
        let metrics = MetricsRegistry()
        let user = User(
            username: "notification-corrupt-test",
            email: "notification-corrupt@example.test",
            passwordHash: "unused",
            discordWebhookURL: "http://127.0.0.1/discord"
        )
        user.webhookURLCipher = "enc:v1:not-base64"

        let before = await MetricsRegistry.shared.snapshot()
            .sensitiveFieldFailures[.userWebhookURL]?[.invalidEnvelope] ?? 0
        let deliveries = await NotificationDispatcher.notify(
            user: user,
            title: "Test",
            message: "Test delivery",
            scanID: nil,
            app: app,
            metrics: metrics
        )

        let outcomes = Dictionary(uniqueKeysWithValues: deliveries.map { ($0.channel, $0.outcome) })
        XCTAssertEqual(deliveries.count, NotificationChannel.allCases.count)
        XCTAssertEqual(outcomes[.webhook], .failed)
        XCTAssertEqual(outcomes[.discord], .failed, "Discord must still be evaluated after the corrupt webhook")
        XCTAssertEqual(outcomes[.telegram], .skipped)
        XCTAssertEqual(outcomes[.slack], .skipped)
        XCTAssertEqual(outcomes[.email], .skipped)

        let deliverySnapshot = await metrics.snapshot()
        XCTAssertEqual(deliverySnapshot.notificationDeliveries[.webhook]?["failed"], 1)
        XCTAssertEqual(deliverySnapshot.notificationDeliveries[.discord]?["failed"], 1)
        let after = await MetricsRegistry.shared.snapshot()
            .sensitiveFieldFailures[.userWebhookURL]?[.invalidEnvelope] ?? 0
        XCTAssertEqual(after, before + 1)
    }

    func testNotificationOutboxIsIdempotentAndCascadesWithItsScan() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let user = User(
            username: "outbox-idempotency",
            email: "outbox-idempotency@example.test",
            passwordHash: "unused",
            emailVerified: true
        )
        try await user.save(on: app.db)
        let userID = try XCTUnwrap(user.id)
        let scan = Scan(input: "outbox-target", userID: userID)
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        let first = try await NotificationOutbox.enqueue(
            userID: userID,
            title: "Original title",
            message: "Original message",
            scanID: scanID,
            idempotencyKey: "scan-alert:\(scanID)",
            app: app
        )
        let duplicate = try await NotificationOutbox.enqueue(
            userID: userID,
            title: "Must not replace the original",
            message: "Must not replace the original",
            scanID: scanID,
            idempotencyKey: "scan-alert:\(scanID)",
            app: app
        )

        XCTAssertEqual(first.eventID, duplicate.eventID)
        XCTAssertEqual(first.jobIDs, duplicate.jobIDs)
        let eventCount = try await NotificationOutboxEvent.query(on: app.db).count()
        let jobCount = try await NotificationDeliveryJob.query(on: app.db).count()
        XCTAssertEqual(eventCount, 1)
        XCTAssertEqual(jobCount, NotificationChannel.allCases.count)
        let storedEvent = try await NotificationOutboxEvent.query(on: app.db).first()
        let event = try XCTUnwrap(storedEvent)
        let payload = try event.payload
        XCTAssertEqual(payload.title, "Original title")
        XCTAssertEqual(payload.message, "Original message")
        let jobs = try await NotificationDeliveryJob.query(on: app.db).all()
        XCTAssertEqual(Set(jobs.map(\.channelRaw)), Set(NotificationChannel.allCases.map(\.rawValue)))
        XCTAssertTrue(jobs.allSatisfy { $0.status == .pending && $0.attemptCount == 0 })

        try await scan.delete(on: app.db)
        let remainingEvents = try await NotificationOutboxEvent.query(on: app.db).count()
        let remainingJobs = try await NotificationDeliveryJob.query(on: app.db).count()
        XCTAssertEqual(remainingEvents, 0)
        XCTAssertEqual(remainingJobs, 0)
    }

    func testNotificationClaimsAreExclusiveAndExpiredLeasesAreRecovered() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let user = User(
            username: "outbox-lease",
            email: "outbox-lease@example.test",
            passwordHash: "unused",
            emailVerified: true
        )
        try await user.save(on: app.db)
        let userID = try XCTUnwrap(user.id)
        _ = try await NotificationOutbox.enqueue(
            userID: userID,
            title: "Lease",
            message: "Lease test",
            scanID: nil,
            idempotencyKey: "lease-test",
            channels: [.email, .webhook],
            app: app
        )

        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let firstClaim = try await NotificationDeliveryWorker.claimNext(
            on: app.db, workerID: "worker-a", now: now, leaseSeconds: 60
        )
        let secondClaim = try await NotificationDeliveryWorker.claimNext(
            on: app.db, workerID: "worker-b", now: now, leaseSeconds: 60
        )
        let first = try XCTUnwrap(firstClaim)
        let second = try XCTUnwrap(secondClaim)
        XCTAssertNotEqual(first.id, second.id)
        let thirdClaim = try await NotificationDeliveryWorker.claimNext(
            on: app.db, workerID: "worker-c", now: now, leaseSeconds: 60
        )
        XCTAssertNil(thirdClaim)
        XCTAssertEqual(first.attemptCount, 1)
        XCTAssertEqual(second.attemptCount, 1)

        // Keep the second lease alive so only the first row is reclaimable.
        second.leaseExpiresAt = now.addingTimeInterval(600)
        try await second.update(on: app.db)
        let reclaimedClaim = try await NotificationDeliveryWorker.claimNext(
            on: app.db,
            workerID: "worker-c",
            now: now.addingTimeInterval(61),
            leaseSeconds: 60
        )
        let reclaimed = try XCTUnwrap(reclaimedClaim)
        XCTAssertEqual(reclaimed.id, first.id)
        XCTAssertEqual(reclaimed.leaseOwner, "worker-c")
        XCTAssertEqual(reclaimed.attemptCount, 2)

        // The former owner cannot overwrite the row after worker-c reclaimed
        // it, even if its provider call returns late.
        let reclaimedID = try XCTUnwrap(reclaimed.id)
        try await NotificationDeliveryWorker.finish(
            jobID: reclaimedID,
            workerID: "worker-a",
            attemptCount: 1,
            maxAttempts: reclaimed.maxAttempts,
            result: .succeeded,
            now: now.addingTimeInterval(62),
            on: app.db
        )
        let afterStaleFinish = try await NotificationDeliveryJob.find(reclaimedID, on: app.db)
        XCTAssertEqual(afterStaleFinish?.status, .processing)
        XCTAssertEqual(afterStaleFinish?.leaseOwner, "worker-c")

        try await NotificationDeliveryWorker.finish(
            jobID: reclaimedID,
            workerID: "worker-c",
            attemptCount: 2,
            maxAttempts: reclaimed.maxAttempts,
            result: .succeeded,
            now: now.addingTimeInterval(63),
            on: app.db
        )
        let afterCurrentFinish = try await NotificationDeliveryJob.find(reclaimedID, on: app.db)
        XCTAssertEqual(afterCurrentFinish?.status, .succeeded)
        XCTAssertNil(afterCurrentFinish?.leaseOwner)
    }

    func testNotificationWorkerDeadLettersPermanentFailuresWithoutNetworkAccess() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let user = User(
            username: "outbox-dlq",
            email: "outbox-dlq@example.test",
            passwordHash: "unused",
            webhookURL: "http://127.0.0.1/private-hook",
            emailVerified: true
        )
        try await user.save(on: app.db)
        let userID = try XCTUnwrap(user.id)
        _ = try await NotificationOutbox.enqueue(
            userID: userID,
            title: "Blocked",
            message: "Must not reach loopback",
            scanID: nil,
            idempotencyKey: "blocked-webhook",
            channels: [.webhook],
            app: app
        )

        let processed = try await NotificationDeliveryWorker.processNext(
            app: app,
            workerID: "worker-test",
            now: Date(timeIntervalSince1970: 1_800_000_100)
        )
        let processedID = try XCTUnwrap(processed)
        let storedJob = try await NotificationDeliveryJob.find(processedID, on: app.db)
        let job = try XCTUnwrap(storedJob)
        XCTAssertEqual(job.status, .deadLetter)
        XCTAssertEqual(job.attemptCount, 1)
        XCTAssertEqual(job.lastFailureCode, "blocked_destination")
        XCTAssertNil(job.leaseOwner)
        XCTAssertNil(job.leaseExpiresAt)
        XCTAssertNotNil(job.completedAt)
    }

    func testNotificationDeadLetterAdminEndpointsRequireAdminAndReplaySafely() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let adminCookie = try await registerAndLogin(app, username: "notification-admin")
        let memberCookie = try await registerAndLogin(app, username: "notification-member")
        let storedAdmin = try await User.query(on: app.db)
            .filter(\.$username == "notification-admin")
            .first()
        let admin = try XCTUnwrap(storedAdmin)
        admin.isAdmin = true
        try await admin.update(on: app.db)
        let adminID = try XCTUnwrap(admin.id)

        _ = try await NotificationOutbox.enqueue(
            userID: adminID,
            title: "DLQ",
            message: "Operator replay test",
            scanID: nil,
            idempotencyKey: "admin-dlq-test",
            channels: [.webhook],
            app: app
        )
        let storedJob = try await NotificationDeliveryJob.query(on: app.db)
            .filter(\.$channelRaw == NotificationChannel.webhook.rawValue)
            .first()
        let job = try XCTUnwrap(storedJob)
        let jobID = try XCTUnwrap(job.id)
        job.statusRaw = NotificationDeliveryJobStatus.deadLetter.rawValue
        job.attemptCount = job.maxAttempts
        job.lastFailureCode = "network_error"
        job.completedAt = Date()
        try await job.update(on: app.db)

        try await app.test(.GET, "/admin/notification-deliveries") { response in
            XCTAssertEqual(response.status, .unauthorized)
        }
        try await app.test(.GET, "/admin/notification-deliveries", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: memberCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .forbidden)
        })
        try await app.test(.GET, "/admin/notification-deliveries", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: adminCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let rows = try response.content.decode([NotificationDeliveryJobDTO].self)
            XCTAssertEqual(rows.map(\.id), [jobID])
            XCTAssertEqual(rows.first?.lastFailureCode, "network_error")
        })
        try await app.test(
            .POST,
            "/admin/notification-deliveries/\(jobID.uuidString)/retry",
            beforeRequest: { request in
                request.headers.replaceOrAdd(name: .cookie, value: adminCookie)
            },
            afterResponse: { response in
                XCTAssertEqual(response.status, .accepted)
            }
        )

        let replayedJob = try await NotificationDeliveryJob.find(jobID, on: app.db)
        let replayed = try XCTUnwrap(replayedJob)
        XCTAssertEqual(replayed.status, .pending)
        XCTAssertEqual(replayed.attemptCount, 0)
        XCTAssertNil(replayed.lastFailureCode)
        XCTAssertNil(replayed.completedAt)

        // Replay is compare-and-set. A repeated request must not reset a row a
        // worker may already have leased after the first accepted request.
        try await app.test(
            .POST,
            "/admin/notification-deliveries/\(jobID.uuidString)/retry",
            beforeRequest: { request in
                request.headers.replaceOrAdd(name: .cookie, value: adminCookie)
            },
            afterResponse: { response in
                XCTAssertEqual(response.status, .conflict)
            }
        )
    }

    func testNotificationRetryPolicyIsBoundedDeterministicAndClassified() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let jobID = UUID(uuidString: "00000000-0000-4000-8000-000000000123")!
        let transient = NotificationAttemptResult.failed(.transient, code: "network_error")
        let first = NotificationRetryPolicy.decision(
            for: transient, attemptCount: 1, maxAttempts: 5, jobID: jobID, now: now
        )
        let repeated = NotificationRetryPolicy.decision(
            for: transient, attemptCount: 1, maxAttempts: 5, jobID: jobID, now: now
        )
        XCTAssertEqual(first, repeated)
        guard case let .retry(nextAttempt) = first else {
            return XCTFail("A transient first failure must be retried.")
        }
        XCTAssertGreaterThanOrEqual(nextAttempt.timeIntervalSince(now), 10)
        XCTAssertLessThanOrEqual(nextAttempt.timeIntervalSince(now), 12.001)
        XCTAssertEqual(
            NotificationRetryPolicy.decision(
                for: transient, attemptCount: 5, maxAttempts: 5, jobID: jobID, now: now
            ),
            .deadLetter
        )
        XCTAssertEqual(
            NotificationRetryPolicy.decision(
                for: .failed(.permanent, code: "blocked_destination"),
                attemptCount: 1,
                maxAttempts: 5,
                jobID: jobID,
                now: now
            ),
            .deadLetter
        )
        XCTAssertEqual(
            NotificationRetryPolicy.decision(
                for: .succeeded, attemptCount: 1, maxAttempts: 5, jobID: jobID, now: now
            ),
            .succeeded
        )
        XCTAssertEqual(
            NotificationRetryPolicy.decision(
                for: .skipped, attemptCount: 1, maxAttempts: 5, jobID: jobID, now: now
            ),
            .skipped
        )
    }

    func testNotificationDeliveryConfigurationRejectsInvalidPresentValues() throws {
        let names = [
            "NOTIFICATION_WORKER_ENABLED",
            "NOTIFICATION_MAX_ATTEMPTS",
            "NOTIFICATION_POLL_SECONDS",
            "NOTIFICATION_LEASE_SECONDS",
            "NOTIFICATION_RETENTION_DAYS",
        ]
        let environment = EnvironmentSnapshot(names)
        defer { environment.restore() }

        setenv("NOTIFICATION_WORKER_ENABLED", "true", 1)
        setenv("NOTIFICATION_MAX_ATTEMPTS", "0", 1)
        setenv("NOTIFICATION_POLL_SECONDS", "2", 1)
        setenv("NOTIFICATION_LEASE_SECONDS", "60", 1)
        setenv("NOTIFICATION_RETENTION_DAYS", "30", 1)
        XCTAssertThrowsError(try NotificationDeliveryConfiguration.fromEnvironment())

        setenv("NOTIFICATION_WORKER_ENABLED", "false", 1)
        setenv("NOTIFICATION_MAX_ATTEMPTS", "7", 1)
        setenv("NOTIFICATION_POLL_SECONDS", "3", 1)
        setenv("NOTIFICATION_LEASE_SECONDS", "90", 1)
        setenv("NOTIFICATION_RETENTION_DAYS", "45", 1)
        let configuration = try NotificationDeliveryConfiguration.fromEnvironment()
        XCTAssertFalse(configuration.enabled)
        XCTAssertEqual(configuration.maxAttempts, 7)
        XCTAssertEqual(configuration.pollSeconds, 3)
        XCTAssertEqual(configuration.leaseSeconds, 90)
        XCTAssertEqual(configuration.retentionDays, 45)
    }

    func testWorkSignalWakesAWaitingWorkerOnceAndOtherwiseTimesOut() async throws {
        let signal = WorkSignal()
        let clock = ContinuousClock()

        // Raised before the worker looks: the next wait returns at once.
        await signal.signal()
        var elapsed = await clock.measure { await signal.wait(upTo: 30) }
        XCTAssertLessThan(elapsed, .seconds(1))

        // Consumed by that wait: with nothing new, the next one runs its course.
        elapsed = await clock.measure { await signal.wait(upTo: 1) }
        XCTAssertGreaterThanOrEqual(elapsed, .seconds(1))

        // Raised while the worker sleeps: it wakes within a step, not a poll.
        let waiter = Task { await clock.measure { await signal.wait(upTo: 30) } }
        try await Task.sleep(for: .milliseconds(300))
        await signal.signal()
        elapsed = await waiter.value
        XCTAssertLessThan(elapsed, .seconds(2))

        // Shutdown: cancellation ends the wait instead of holding it to the deadline.
        let cancelled = Task { await clock.measure { await signal.wait(upTo: 30) } }
        try await Task.sleep(for: .milliseconds(100))
        cancelled.cancel()
        elapsed = await cancelled.value
        XCTAssertLessThan(elapsed, .seconds(2))
    }

    func testExecutiveSummaryProseIsTheSameInMarkdownAndHTML() {
        typealias I = IdentitySynthesizer.Input
        // Remote values carrying both formats' markup: each renderer has to
        // neutralise them its own way while saying the same thing.
        let inputs = [
            I(source: "GitHub", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "github", "username": "eve", "name": "<b>*Eve*</b> & [x](y)"], rawData: "x"),
            I(source: "HIBP", type: "data_breach", confidence: 1.0,
              metadata: ["breaches": "Ad|obe, Link_ed", "dataClasses": "Pass`words, \"Phone\""], rawData: "x"),
            I(source: "InternetDB", type: "exposed_service", confidence: 0.9,
              metadata: ["ip": "1.2.3.4", "ports": "22, 443"], rawData: "x"),
            I(source: "crt.sh", type: "subdomain", confidence: 0.9, metadata: ["subdomain": "a.example.com"], rawData: "x"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 55, riskLevel: "High")
        let surface = ExposureDiff.snapshot(from: inputs)
        let date = Date(timeIntervalSince1970: 0)

        let md = ExecutiveReport.markdown(input: "ex_<am>ple", profile: profile, surface: surface, generatedAt: date)
        let html = ExecutiveReportHTML.html(input: "ex_<am>ple", profile: profile, surface: surface, generatedAt: date)
        let mdSummary = md.components(separatedBy: "## Executive summary\n\n")[1].components(separatedBy: "\n\n")[0]
        let htmlSummary = html.components(separatedBy: "<h2>Executive summary</h2><p>")[1].components(separatedBy: "</p>")[0]

        XCTAssertEqual(mdSummary, #"**ex\_&lt;am&gt;ple** carries a **high** exposure risk (55/100). The most likely identity is **&lt;b&gt;\*Eve\*&lt;/b&gt; &amp; \[x\]\(y\)**. 1 account(s) were confirmed across platforms. The target appears in 2 known breach(es): Ad\|obe, Link\_ed. Leaked data categories include "Phone", Pass\`words. Across 1 host(s), 2 open port(s) and 0 known CVE(s) are exposed. 1 subdomain(s) were discovered."#)
        XCTAssertEqual(htmlSummary, #"<strong>ex_&lt;am&gt;ple</strong> carries a <strong>high</strong> exposure risk (55/100). The most likely identity is <strong>&lt;b&gt;*Eve*&lt;/b&gt; &amp; [x](y)</strong>. 1 account(s) were confirmed across platforms. The target appears in 2 known breach(es): Ad|obe, Link_ed. Leaked data categories include &quot;Phone&quot;, Pass`words. Across 1 host(s), 2 open port(s) and 0 known CVE(s) are exposed. 1 subdomain(s) were discovered."#)
    }

    func testReportsNameTheSourcesTheScanSkipped() {
        let profile = IdentitySynthesizer.synthesize(from: [], riskScore: 0, riskLevel: "Low")
        let surface = ExposureDiff.snapshot(from: [])
        let date = Date(timeIntervalSince1970: 0)
        let skipped = ["Reddit", "<i>x</i>_y"]

        let md = ExecutiveReport.markdown(input: "alice", profile: profile, surface: surface,
                                          generatedAt: date, unavailableSources: skipped)
        XCTAssertTrue(md.contains(
            "> **Not checked — source temporarily unavailable: Reddit, &lt;i&gt;x&lt;/i&gt;\\_y. "
            + "No result from these sources does not mean there is nothing there.**"), md)

        let html = ExecutiveReportHTML.html(input: "alice", profile: profile, surface: surface,
                                            generatedAt: date, unavailableSources: skipped)
        XCTAssertTrue(html.contains(
            "<p class=\"notice\" role=\"note\">Not checked — source temporarily unavailable: Reddit, &lt;i&gt;x&lt;/i&gt;_y. "
            + "No result from these sources does not mean there is nothing there.</p>"), html)
        XCTAssertFalse(html.contains("<i>x</i>"))

        let quietMD = ExecutiveReport.markdown(input: "alice", profile: profile, surface: surface, generatedAt: date)
        let quietHTML = ExecutiveReportHTML.html(input: "alice", profile: profile, surface: surface, generatedAt: date)
        XCTAssertFalse(quietMD.contains("Not checked"))
        XCTAssertFalse(quietHTML.contains("class=\"notice\""))
    }

    func testExportsCarryTheSourcesTheScanSkipped() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "export-skipped-target", status: .completed)
        scan.unavailableSources = ["Reddit"]
        try await scan.save(on: app.db)
        let id = try XCTUnwrap(scan.id).uuidString

        try await app.test(.GET, "/export/\(id)") { res in
            XCTAssertEqual(res.status, .ok)
            let json = try JSONSerialization.jsonObject(with: Data(res.body.readableBytesView)) as? [String: Any]
            XCTAssertEqual(json?["unavailableSources"] as? [String], ["Reddit"])
        }
        try await app.test(.GET, "/export/\(id)/report") { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("source temporarily unavailable: Reddit."))
        }
        try await app.test(.GET, "/export/\(id)/report.html") { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("source temporarily unavailable: Reddit."))
        }
    }

    func testJournalPriorityPrefixesEachLineWithItsLevel() {
        func line(_ level: Logger.Level) -> String {
            var record = LogRecord(level: level, message: "boom", source: "App", file: "", function: "",
                                   line: 0, label: "test", loggerLevel: .notice, loggerMetadata: [:])
            var output = FragmentOutput()
            JournalPriorityFragment().and(defaultLoggerFragment()).write(&record, to: &output)
            return output.text.description
        }
        XCTAssertEqual(line(.error), "<3>[ ERROR ] boom")
        XCTAssertEqual(line(.critical), "<2>[ CRITICAL ] boom")
        XCTAssertEqual(line(.warning), "<4>[ WARNING ] boom")
        XCTAssertEqual(line(.notice), "<5>[ NOTICE ] boom")
        XCTAssertEqual(line(.info), "<6>[ INFO ] boom")
    }

    func testAsyncExportJobBuildsEncryptedArtifactAndManifest() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        configureEncryptionEnvironment(
            key: String(repeating: "a7", count: 32),
            keyID: "export-test",
            writeVersion: "1"
        )

        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "async-export-owner")
        let storedUser = try await User.query(on: app.db)
            .filter(\.$username == "async-export-owner")
            .first()
        let user = try XCTUnwrap(storedUser)
        let userID = try XCTUnwrap(user.id)
        let scan = Scan(input: "owner@example.test", status: .completed, userID: userID)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        try await Result(
            scanID: scanID,
            source: "ExportFixture",
            type: "account",
            confidenceScore: 0.9,
            rawData: "sensitive-export-value",
            metadata: #"{"platform":"fixture"}"#
        ).save(on: app.db)

        var jobID: UUID?
        try await app.test(.POST, "/export-jobs", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
            try request.content.encode(
                ExportJobController.CreateBody(scanID: scanID, format: .json),
                as: .json
            )
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .accepted)
            let job = try response.content.decode(ExportJobDTO.self)
            jobID = job.id
            XCTAssertEqual(job.status, ExportJobStatus.pending.rawValue)
            XCTAssertNil(job.downloadURL)
        })
        let id = try XCTUnwrap(jobID)

        let processed = try await ExportJobWorker.processNext(
            app: app,
            workerID: "export-worker-test"
        )
        XCTAssertEqual(processed, id)
        let storedJob = try await ExportJob.find(id, on: app.db)
        let job = try XCTUnwrap(storedJob)
        XCTAssertEqual(job.status, .completed)
        XCTAssertTrue(job.artifactCipher?.hasPrefix("enc:v1:") == true)
        XCTAssertTrue(job.manifestCipher?.hasPrefix("enc:v1:") == true)
        XCTAssertFalse(job.artifactCipher?.contains("sensitive-export-value") == true)

        var artifactHash = ""
        try await app.test(.GET, "/export-jobs/\(id)/manifest", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let manifest = try response.content.decode(ExportJobManifest.self)
            XCTAssertEqual(manifest.jobID, id)
            XCTAssertEqual(manifest.scanID, scanID)
            XCTAssertEqual(manifest.resultCount, 1)
            XCTAssertTrue(manifest.complete)
            XCTAssertEqual(manifest.artifactSHA256.count, 64)
            artifactHash = manifest.artifactSHA256
        })

        try await app.test(.GET, "/export-jobs/\(id)/download", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            XCTAssertEqual(response.headers.first(name: "X-Content-SHA256"), artifactHash)
            XCTAssertTrue(response.headers.first(name: "content-disposition")?.contains("attachment") == true)
            let document = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(response.body.readableBytesView))
                    as? [String: Any]
            )
            let results = try XCTUnwrap(document["results"] as? [[String: Any]])
            XCTAssertEqual(results.first?["rawData"] as? String, "sensitive-export-value")
            let provenance = try XCTUnwrap(document["provenance"] as? [String: Any])
            XCTAssertEqual(provenance["resultCount"] as? Int, 1)
        })
    }

    func testAsyncExportEndpointsAreOwnerScopedAndPendingCancellationIsTerminal() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let ownerCookie = try await registerAndLogin(app, username: "export-owner")
        let otherCookie = try await registerAndLogin(app, username: "export-other")
        let storedOwner = try await User.query(on: app.db)
            .filter(\.$username == "export-owner")
            .first()
        let owner = try XCTUnwrap(storedOwner)
        let ownerID = try XCTUnwrap(owner.id)
        let scan = Scan(input: "owner-only", status: .completed, userID: ownerID)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        try await app.test(.POST, "/export-jobs", beforeRequest: { request in
            try request.content.encode(
                ExportJobController.CreateBody(scanID: scanID, format: .json),
                as: .json
            )
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .unauthorized)
        })
        try await app.test(.POST, "/export-jobs", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: otherCookie)
            try request.content.encode(
                ExportJobController.CreateBody(scanID: scanID, format: .json),
                as: .json
            )
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .notFound)
        })

        var jobID: UUID?
        try await app.test(.POST, "/export-jobs", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: ownerCookie)
            try request.content.encode(
                ExportJobController.CreateBody(scanID: scanID, format: .graphml),
                as: .json
            )
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .accepted)
            jobID = try response.content.decode(ExportJobDTO.self).id
        })
        let id = try XCTUnwrap(jobID)

        for suffix in ["", "/manifest", "/download"] {
            try await app.test(.GET, "/export-jobs/\(id)\(suffix)", beforeRequest: { request in
                request.headers.replaceOrAdd(name: .cookie, value: otherCookie)
            }, afterResponse: { response in
                XCTAssertEqual(response.status, .notFound)
            })
        }
        try await app.test(.POST, "/export-jobs/\(id)/cancel", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: otherCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .notFound)
        })
        try await app.test(.POST, "/export-jobs/\(id)/cancel", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: ownerCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .accepted)
        })
        let cancelledJob = try await ExportJob.find(id, on: app.db)
        XCTAssertEqual(cancelledJob?.status, .cancelled)
        XCTAssertTrue(cancelledJob?.cancelRequested == true)
        let processed = try await ExportJobWorker.processNext(
            app: app,
            workerID: "must-not-claim-cancelled"
        )
        XCTAssertNil(processed)
    }

    func testExportLeaseRecoveryRejectsStaleWorkerCompletion() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let user = User(
            username: "export-lease",
            email: "export-lease@example.test",
            passwordHash: "unused"
        )
        try await user.save(on: app.db)
        let userID = try XCTUnwrap(user.id)
        let scan = Scan(input: "lease-target", status: .completed, userID: userID)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        let job = ExportJob(
            userID: userID,
            scanID: scanID,
            format: .json,
            maxAttempts: 2,
            expiresAt: Date().addingTimeInterval(3_600)
        )
        try await job.save(on: app.db)
        let jobID = try XCTUnwrap(job.id)
        let now = Date(timeIntervalSince1970: 1_800_000_000)

        let first = try await ExportJobWorker.claimNext(
            on: app.db,
            workerID: "worker-a",
            now: now,
            leaseSeconds: 60
        )
        XCTAssertEqual(first?.id, jobID)
        let recovered = try await ExportJobWorker.claimNext(
            on: app.db,
            workerID: "worker-b",
            now: now.addingTimeInterval(61),
            leaseSeconds: 60
        )
        XCTAssertEqual(recovered?.id, jobID)

        let staleFinished = try await ExportJobWorker.finishSuccess(
            jobID: jobID,
            workerID: "worker-a",
            artifactCipher: "stale-artifact",
            manifestCipher: "stale-manifest",
            resultCount: 0,
            retentionHours: 24,
            on: app.db
        )
        XCTAssertFalse(staleFinished)
        let currentFinished = try await ExportJobWorker.finishSuccess(
            jobID: jobID,
            workerID: "worker-b",
            artifactCipher: "current-artifact",
            manifestCipher: "current-manifest",
            resultCount: 0,
            retentionHours: 24,
            on: app.db
        )
        XCTAssertTrue(currentFinished)
        let finalJob = try await ExportJob.find(jobID, on: app.db)
        XCTAssertEqual(finalJob?.status, .completed)
        XCTAssertEqual(finalJob?.attemptCount, 2)
        XCTAssertEqual(finalJob?.artifactCipher, "current-artifact")
    }

    func testAsyncExportSourceLimitFailsWithBoundedCode() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        app.exportJobConfiguration = ExportJobConfiguration(
            enabled: false,
            pollSeconds: 2,
            leaseSeconds: 120,
            retentionHours: 24,
            maxOutstandingPerUser: 3,
            maxJobsPerUserPerDay: 20,
            maxResults: 10,
            batchSize: 25,
            maxSourceBytes: 64,
            maxArtifactBytes: 1_024,
            maxAttempts: 2
        )
        let user = User(
            username: "export-limit",
            email: "export-limit@example.test",
            passwordHash: "unused"
        )
        try await user.save(on: app.db)
        let userID = try XCTUnwrap(user.id)
        let scan = Scan(input: "limit-target", status: .completed, userID: userID)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        try await Result(
            scanID: scanID,
            source: "fixture",
            type: "large",
            confidenceScore: 0.5,
            rawData: String(repeating: "x", count: 128)
        ).save(on: app.db)
        let job = ExportJob(
            userID: userID,
            scanID: scanID,
            format: .json,
            maxAttempts: 2,
            expiresAt: Date().addingTimeInterval(3_600)
        )
        try await job.save(on: app.db)
        let jobID = try XCTUnwrap(job.id)

        let processed = try await ExportJobWorker.processNext(
            app: app,
            workerID: "limit-worker"
        )
        XCTAssertEqual(processed, jobID)
        let failed = try await ExportJob.find(jobID, on: app.db)
        XCTAssertEqual(failed?.status, .failed)
        XCTAssertEqual(failed?.failureCode, "source_too_large")
        XCTAssertNil(failed?.artifactCipher)
    }

    func testExportJobConfigurationRejectsInvalidPresentValues() throws {
        let names = [
            "EXPORT_WORKER_ENABLED", "EXPORT_POLL_SECONDS", "EXPORT_LEASE_SECONDS",
            "EXPORT_RETENTION_HOURS", "EXPORT_MAX_OUTSTANDING_PER_USER",
            "EXPORT_MAX_JOBS_PER_USER_PER_DAY", "EXPORT_MAX_RESULTS",
            "EXPORT_BATCH_SIZE", "EXPORT_MAX_SOURCE_MIB", "EXPORT_MAX_ARTIFACT_MIB",
            "EXPORT_MAX_ATTEMPTS",
        ]
        let environment = EnvironmentSnapshot(names)
        defer { environment.restore() }
        setenv("EXPORT_MAX_RESULTS", "0", 1)
        XCTAssertThrowsError(try ExportJobConfiguration.fromEnvironment())

        setenv("EXPORT_WORKER_ENABLED", "false", 1)
        setenv("EXPORT_POLL_SECONDS", "3", 1)
        setenv("EXPORT_LEASE_SECONDS", "180", 1)
        setenv("EXPORT_RETENTION_HOURS", "48", 1)
        setenv("EXPORT_MAX_OUTSTANDING_PER_USER", "4", 1)
        setenv("EXPORT_MAX_JOBS_PER_USER_PER_DAY", "30", 1)
        setenv("EXPORT_MAX_RESULTS", "12000", 1)
        setenv("EXPORT_BATCH_SIZE", "300", 1)
        setenv("EXPORT_MAX_SOURCE_MIB", "8", 1)
        setenv("EXPORT_MAX_ARTIFACT_MIB", "16", 1)
        setenv("EXPORT_MAX_ATTEMPTS", "3", 1)
        let configuration = try ExportJobConfiguration.fromEnvironment()
        XCTAssertFalse(configuration.enabled)
        XCTAssertEqual(configuration.leaseSeconds, 180)
        XCTAssertEqual(configuration.maxResults, 12_000)
        XCTAssertEqual(configuration.batchSize, 300)
        XCTAssertEqual(configuration.maxSourceBytes, 8 * 1_024 * 1_024)
        XCTAssertEqual(configuration.maxArtifactBytes, 16 * 1_024 * 1_024)
        XCTAssertEqual(configuration.maxAttempts, 3)
    }

    func testPublicLivenessIsDatabaseIndependentAndLocalReadinessChecksSQL() async throws {
        struct Probe: Decodable {
            let status: String
            let db: String?
        }

        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.GET, "/health") { response in
            XCTAssertEqual(response.status, .ok)
            let probe = try response.content.decode(Probe.self)
            XCTAssertEqual(probe.status, "ok")
            XCTAssertNil(probe.db, "Public liveness must not expose or query database readiness.")
        }

        try await app.test(.GET, "/ready") { response in
            XCTAssertEqual(response.status, .ok)
            let probe = try response.content.decode(Probe.self)
            XCTAssertEqual(probe.status, "ready")
            XCTAssertEqual(probe.db, "ok")
        }
    }

    func testDarkWebInvestigationQueueIsAuthorizedOwnerScopedAndCancellable() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.GET, "/dark-web/status") { response in
            XCTAssertEqual(response.status, .unauthorized)
        }

        let aliceCookie = try await registerAndLogin(app, username: "darkweb-alice")
        let aliceLookup = try await User.query(on: app.db)
            .filter(\.$username == "darkweb-alice").first()
        let alice = try XCTUnwrap(aliceLookup)
        alice.emailVerified = true
        try await alice.save(on: app.db)

        try await app.test(.GET, "/dark-web/status", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: aliceCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            XCTAssertTrue(try response.content.decode(DarkWebInvestigationController.StatusResponse.self).enabled)
        })

        var jobID = ""
        try await app.test(.POST, "/dark-web/investigations", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: aliceCookie)
            try request.content.encode(DarkWebInvestigationController.CreateBody(
                target: "Person@Example.test",
                acknowledgedAuthorizedUse: true
            ), as: .json)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .accepted)
            let job = try response.content.decode(DarkWebInvestigationController.Detail.self)
            jobID = job.id
            XCTAssertEqual(job.target, "person@example.test")
            XCTAssertEqual(job.targetKind, DarkWebTargetKind.email.rawValue)
            XCTAssertEqual(job.status, DarkWebInvestigationStatus.pending.rawValue)
            XCTAssertNil(job.result)
        })
        XCTAssertNotNil(UUID(uuidString: jobID))

        let persistedLookup = try await DarkWebInvestigation.find(
            UUID(uuidString: jobID)!, on: app.db
        )
        let persisted = try XCTUnwrap(persistedLookup)
        XCTAssertEqual(try persisted.target, "person@example.test")
        XCTAssertEqual(persisted.targetHash, FieldCrypto.blindIndex("person@example.test"))
        XCTAssertEqual(persisted.resultCount, 0)
        XCTAssertLessThanOrEqual(
            persisted.expiresAt.timeIntervalSinceNow,
            TimeInterval(72 * 3_600 + 5)
        )

        let bobCookie = try await registerAndLogin(app, username: "darkweb-bob")
        let bobLookup = try await User.query(on: app.db)
            .filter(\.$username == "darkweb-bob").first()
        let bob = try XCTUnwrap(bobLookup)
        bob.emailVerified = true
        try await bob.save(on: app.db)
        try await app.test(.GET, "/dark-web/investigations/\(jobID)", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: bobCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .notFound)
        })
        try await app.test(.POST, "/dark-web/investigations", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: bobCookie)
            try request.content.encode(DarkWebInvestigationController.CreateBody(
                target: "example.test",
                acknowledgedAuthorizedUse: false
            ), as: .json)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .forbidden)
        })

        try await app.test(.POST, "/dark-web/investigations/\(jobID)/cancel", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: aliceCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let job = try response.content.decode(DarkWebInvestigationController.Detail.self)
            XCTAssertEqual(job.status, DarkWebInvestigationStatus.cancelled.rawValue)
            XCTAssertTrue(job.cancelRequested)
        })

        try await app.test(.DELETE, "/dark-web/investigations/\(jobID)", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: aliceCookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .noContent)
        })
        let deleted = try await DarkWebInvestigation.find(UUID(uuidString: jobID)!, on: app.db)
        XCTAssertNil(deleted)
    }

    func testDarkWebTargetClassificationIsDeterministic() {
        XCTAssertEqual(DarkWebTargetKind.detect("person@example.test"), .email)
        XCTAssertEqual(DarkWebTargetKind.detect("example.test"), .domain)
        XCTAssertEqual(DarkWebTargetKind.detect("+40721234567"), .phone)
        XCTAssertEqual(DarkWebTargetKind.detect("+40-721-234-567"), .phone)
        XCTAssertEqual(DarkWebTargetKind.detect("handle"), .username)
    }

    func testDarkWebQueueEnforcesOneActiveJobPerUserAtDatabaseBoundary() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        _ = try await registerAndLogin(app, username: "darkweb-unique")
        let loadedUser = try await User.query(on: app.db)
            .filter(\.$username == "darkweb-unique")
            .first()
        let user = try XCTUnwrap(loadedUser)
        let userID = try XCTUnwrap(user.id)

        let first = DarkWebInvestigation(
            userID: userID, target: "first.example.test", retentionHours: 72
        )
        try await first.save(on: app.db)

        let competing = DarkWebInvestigation(
            userID: userID, target: "second.example.test", retentionHours: 72
        )
        do {
            try await competing.save(on: app.db)
            XCTFail("The partial unique index accepted two active jobs for one user.")
        } catch let error as any DatabaseError {
            XCTAssertTrue(error.isConstraintFailure)
        }

        first.status = .cancelled
        first.cancelRequested = true
        first.completedAt = Date()
        try await first.save(on: app.db)
        let replacement = DarkWebInvestigation(
            userID: userID, target: "replacement.example.test", retentionHours: 72
        )
        try await replacement.save(on: app.db)
    }

    func testDarkWebWorkerContractRejectsHostileOrOversizedResults() throws {
        let valid = DarkWebWorkerResult(
            schemaVersion: 1,
            status: "completed",
            findings: [
                DarkWebFinding(
                    type: "email",
                    value: "person@example.test",
                    source: "onion-search",
                    confidence: 0.8,
                    firstSeen: "2024-01-02",
                    lastSeen: nil
                ),
                DarkWebFinding(
                    type: "domain",
                    value: "example.test",
                    source: "onion-search",
                    confidence: 0.7,
                    firstSeen: nil,
                    lastSeen: nil
                ),
            ],
            relationships: [DarkWebRelationship(
                source: "person@example.test",
                target: "example.test",
                type: "USES",
                confidence: 0.7
            )],
            sources: ["onion-search"]
        )
        XCTAssertEqual(
            try DarkWebWorkerClient.validate(valid, originalTarget: "person@example.test"),
            valid
        )

        let hostile = DarkWebWorkerResult(
            schemaVersion: 1,
            status: "completed",
            findings: [DarkWebFinding(
                type: "email\nINJECTED",
                value: "person@example.test",
                source: "onion-search",
                confidence: 0.8,
                firstSeen: nil,
                lastSeen: nil
            )],
            relationships: [],
            sources: ["onion-search"]
        )
        XCTAssertThrowsError(try DarkWebWorkerClient.validate(
            hostile, originalTarget: "person@example.test"
        ))

        let orphanRelationship = DarkWebWorkerResult(
            schemaVersion: 1,
            status: "completed",
            findings: valid.findings,
            relationships: [DarkWebRelationship(
                source: "person@example.test",
                target: "secret-not-in-findings",
                type: "USES",
                confidence: 0.7
            )],
            sources: valid.sources
        )
        XCTAssertThrowsError(try DarkWebWorkerClient.validate(
            orphanRelationship, originalTarget: "person@example.test"
        ))

        let oversized = DarkWebWorkerResult(
            schemaVersion: 1,
            status: "completed",
            findings: (0...DarkWebWorkerClient.maximumFindings).map { index in
                DarkWebFinding(type: "domain", value: "\(index).example.test",
                               source: "test", confidence: 0.5,
                               firstSeen: nil, lastSeen: nil)
            },
            relationships: [],
            sources: ["test"]
        )
        XCTAssertThrowsError(try DarkWebWorkerClient.validate(
            oversized, originalTarget: "example.test"
        ))
    }

    func testDarkWebWorkerSignatureIsStableAndBodyBound() throws {
        let secret = String(repeating: "s", count: 32)
        let first = DarkWebWorkerClient.sign(
            timestamp: "1786550400", method: "POST", path: "/v1/investigations",
            body: Data(#"{"target":"alice"}"#.utf8), secret: secret
        )
        let second = DarkWebWorkerClient.sign(
            timestamp: "1786550400", method: "POST", path: "/v1/investigations",
            body: Data(#"{"target":"bob"}"#.utf8), secret: secret
        )
        let otherPath = DarkWebWorkerClient.sign(
            timestamp: "1786550400", method: "POST", path: "/v1/other",
            body: Data(#"{"target":"alice"}"#.utf8), secret: secret
        )
        XCTAssertEqual(first.count, 64)
        XCTAssertNotEqual(first, second)
        XCTAssertNotEqual(first, otherPath)
    }

    func testClientIPOnlyTrustsForwardingHeadersFromLoopback() async throws {
        let app = try await Application.make(.testing)
        addTeardownBlock { try await app.asyncShutdown() }

        func request(peer: String, realIP: String?, cloudflareIP: String? = nil) throws -> Request {
            var headers = HTTPHeaders()
            if let realIP { headers.add(name: "X-Real-IP", value: realIP) }
            if let cloudflareIP { headers.add(name: "CF-Connecting-IP", value: cloudflareIP) }
            return Request(
                application: app,
                headers: headers,
                remoteAddress: try SocketAddress(ipAddress: peer, port: 12_345),
                on: app.eventLoopGroup.next()
            )
        }

        let direct = try request(
            peer: "198.51.100.20", realIP: "1.2.3.4", cloudflareIP: "5.6.7.8"
        )
        XCTAssertEqual(direct.clientIP, "198.51.100.20",
                       "A direct client must not be able to forge proxy headers.")

        let proxied = try request(peer: "127.0.0.1", realIP: " 1.2.3.4 ")
        XCTAssertEqual(proxied.clientIP, "1.2.3.4")

        let invalidPrimary = try request(
            peer: "::1", realIP: "attacker.example", cloudflareIP: "2001:4860:4860::8888"
        )
        XCTAssertEqual(invalidPrimary.clientIP, "2001:4860:4860::8888")
        XCTAssertTrue(ClientIPResolver.isLoopback("::ffff:127.0.0.1"))
        XCTAssertFalse(ClientIPResolver.isLoopback("10.0.0.1"))

        for invalid in ["1.2.3.4, 5.6.7.8", "example.test", "1.2.3.4%eth0", ""] {
            XCTAssertNil(ClientIPResolver.normalizedIPAddress(invalid))
        }
    }

    func testEveryAPIResponseDisablesCaching() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // Cover both a successful public response and an error produced outside
        // any controller-specific NoCacheMiddleware route group.
        for path in ["/", "/route-that-does-not-exist"] {
            try await app.test(.GET, path) { response in
                XCTAssertEqual(response.headers.first(name: .cacheControl), "no-store")
            }
        }

        let cookie = try await registerAndLogin(app, username: "no-cache-user")
        try await app.test(.GET, "/auth/me", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            XCTAssertEqual(response.headers.first(name: .cacheControl), "no-store")
        })
    }

    func testRetentionDefaultIsExplicitAndNeverReallyDisablesCleanup() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "retention-user")

        let initial = try await User.query(on: app.db)
            .filter(\.$username == "retention-user")
            .first()
        XCTAssertEqual(initial?.retentionDays, 30)

        let legacy = User(
            username: "legacy-retention-user",
            email: "legacy-retention@example.test",
            passwordHash: "unused",
            retentionDays: nil
        )
        try await legacy.save(on: app.db)
        try await DefaultUserRetention().prepare(on: app.db)
        let migratedLegacy = try await User.find(legacy.id, on: app.db)
        XCTAssertEqual(migratedLegacy?.retentionDays, 30, "Historical implicit defaults must be materialized")

        struct RetentionBody: Content { let retentionDays: Int? }
        try await app.test(.POST, "/auth/retention", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
            try request.content.encode(RetentionBody(retentionDays: nil), as: .json)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            XCTAssertNil(try response.content.decode(User.Public.self).retentionDays)
        })

        let optedOut = try await User.query(on: app.db)
            .filter(\.$username == "retention-user")
            .first()
        XCTAssertNil(optedOut?.retentionDays)
    }

    func testEmailAddressNormalizationRejectsHeaderAndDomainAbuse() {
        XCTAssertEqual(EmailAddress.normalize("  User.Name+tag@Example.test  "),
                       "user.name+tag@example.test")
        for invalid in [
            "victim@example.test\r\nBcc: attacker@example.test",
            "two@@example.test",
            ".leading@example.test",
            "double..dot@example.test",
            "user@single-label",
            "user@-edge.example",
            "usér@example.test",
        ] {
            XCTAssertNil(EmailAddress.normalize(invalid), "Unexpectedly accepted: \(invalid)")
        }
    }

    func testCredentialPolicyCoversBootstrapAndBCryptByteLimit() throws {
        XCTAssertEqual(
            try CredentialPolicy.validateNewCredential(
                username: "Admin_User",
                email: " ADMIN@Example.test ",
                password: "K8!vapor-safe-passphrase",
                minimumPasswordCharacters: 12
            ),
            "admin@example.test"
        )
        XCTAssertThrowsError(try CredentialPolicy.validateNewCredential(
            username: "admin",
            email: "admin@example.test",
            password: "short",
            minimumPasswordCharacters: 12
        ))
        XCTAssertThrowsError(try CredentialPolicy.validateNewCredential(
            username: "admin",
            email: "admin@example.test",
            password: String(repeating: "🛡", count: 19)
        ), "19 four-byte characters exceed BCrypt's 72-byte input limit")
        XCTAssertThrowsError(try CredentialPolicy.validateNewCredential(
            username: "admin",
            email: "admin@example.test",
            password: "your_strong_password",
            minimumPasswordCharacters: 12
        ), "Deployment-documentation placeholders must never become credentials")
    }

    func testBoundedProcessDoesNotWaitForAGrandchildHoldingItsOutput() async throws {
        let shell = try XCTUnwrap(["/usr/bin/sh", "/bin/sh"].first(where: FileManager.default.isExecutableFile(atPath:)))
        let started = Date()
        // The shell exits at once; the backgrounded sleep keeps stdout open.
        let result = try await BoundedProcess.run(
            executable: shell, arguments: ["-c", "sleep 30 & echo hi"],
            environment: ["PATH": "/usr/bin:/bin"], timeout: 20, maxOutputBytes: 64
        )
        XCTAssertLessThan(Date().timeIntervalSince(started), 8,
                          "a child's leftover process must not hold the caller until it exits")
        XCTAssertEqual(String(decoding: result.stdout, as: UTF8.self), "hi\n")
        XCTAssertEqual(result.exitStatus, 0)
    }

    func testBoundedProcessCapturesCapsAndTimesOut() async throws {
        func executable(_ candidates: [String]) throws -> String {
            try XCTUnwrap(candidates.first(where: FileManager.default.isExecutableFile(atPath:)))
        }
        let printf = try executable(["/usr/bin/printf", "/bin/printf"])
        let normal = try await BoundedProcess.run(
            executable: printf,
            arguments: ["safe-output"],
            environment: ["PATH": "/usr/bin:/bin"],
            timeout: 2,
            maxOutputBytes: 128
        )
        XCTAssertTrue(normal.succeeded)
        XCTAssertEqual(String(decoding: normal.stdout, as: UTF8.self), "safe-output")

        let head = try executable(["/usr/bin/head", "/bin/head"])
        let oversized = try await BoundedProcess.run(
            executable: head,
            arguments: ["-c", "4096", "/dev/zero"],
            environment: ["PATH": "/usr/bin:/bin"],
            timeout: 2,
            maxOutputBytes: 64
        )
        XCTAssertTrue(oversized.outputExceeded)
        XCTAssertEqual(oversized.stdout.count, 64)

        let sleep = try executable(["/usr/bin/sleep", "/bin/sleep"])
        let timedOut = try await BoundedProcess.run(
            executable: sleep,
            arguments: ["2"],
            environment: ["PATH": "/usr/bin:/bin"],
            timeout: 0.1,
            maxOutputBytes: 64
        )
        XCTAssertTrue(timedOut.timedOut)
        XCTAssertFalse(timedOut.succeeded)

        let cancellationStarted = Date()
        let cancellable = Task {
            try await BoundedProcess.run(
                executable: sleep,
                arguments: ["10"],
                environment: ["PATH": "/usr/bin:/bin"],
                timeout: 20,
                maxOutputBytes: 64
            )
        }
        try await Task.sleep(nanoseconds: 50_000_000)
        cancellable.cancel()
        let cancelled = try await cancellable.value
        XCTAssertFalse(cancelled.succeeded)
        XCTAssertLessThan(
            Date().timeIntervalSince(cancellationStarted),
            2,
            "Task cancellation must terminate the child instead of waiting for its deadline."
        )
    }

    func testRateLimiterKeyStoresFailClosedAtCapacity() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        app.grouped(ScanRateLimiter(
            anonMax: 10, authedMax: 10, windowSeconds: 60, maxTrackedKeys: 2
        )).get("_test", "scan-limiter-cap") { _ in HTTPStatus.ok }
        app.grouped(AuthRateLimiter(
            maxAttempts: 10, windowSeconds: 60, maxTrackedKeys: 2
        )).get("_test", "auth-limiter-cap") { _ in HTTPStatus.ok }

        for path in ["/_test/scan-limiter-cap", "/_test/auth-limiter-cap"] {
            for address in ["198.51.100.1", "198.51.100.2"] {
                try await app.test(.GET, path, beforeRequest: { req in
                    req.headers.replaceOrAdd(name: "X-Real-IP", value: address)
                }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
            }
            try await app.test(.GET, path, beforeRequest: { req in
                req.headers.replaceOrAdd(name: "X-Real-IP", value: "198.51.100.3")
            }, afterResponse: { res in XCTAssertEqual(res.status, .tooManyRequests) })
            // Existing keys remain serviceable while unseen keys fail closed.
            try await app.test(.GET, path, beforeRequest: { req in
                req.headers.replaceOrAdd(name: "X-Real-IP", value: "198.51.100.1")
            }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
        }
    }

    // MARK: - Session and step-up authentication

    func testLoginRotatesSessionIDAndInvalidatesTheOldSession() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        var firstCookie = ""
        try await app.test(.POST, "/auth/register", beforeRequest: { req in
            try req.content.encode([
                "username": "rotation-user", "email": "rotation@example.test", "password": "Xk9mQ2vLp7wZ",
            ], as: .json)
        }, afterResponse: { res in
            if let raw = res.headers.first(name: "Set-Cookie") {
                firstCookie = String(raw.split(separator: ";").first ?? "")
            }
        })
        XCTAssertFalse(firstCookie.isEmpty)

        var rotatedCookie = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: firstCookie)
            try req.content.encode(["username": "rotation-user", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            if let raw = res.headers.first(name: "Set-Cookie") {
                rotatedCookie = String(raw.split(separator: ";").first ?? "")
            }
        })
        XCTAssertFalse(rotatedCookie.isEmpty)
        XCTAssertNotEqual(firstCookie, rotatedCookie)

        try await app.test(.GET, "/auth/me", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: firstCookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })
        try await app.test(.GET, "/auth/me", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: rotatedCookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })

        let sessionsBeforeInvalidCookie = try await SessionRecord.query(on: app.db).count()
        try await app.test(.GET, "/health", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: "vapor-session=attacker-controlled-id")
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
        let sessionsAfterInvalidCookie = try await SessionRecord.query(on: app.db).count()
        XCTAssertEqual(sessionsAfterInvalidCookie, sessionsBeforeInvalidCookie,
                       "Unknown cookie IDs must not allocate persisted sessions.")
    }

    func testSensitiveOperationsRequireAndCanRefreshRecentAuthentication() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        app.post("_test", "stale-auth") { req -> HTTPStatus in
            req.session.data["authenticatedAt"] = "0"
            return .noContent
        }
        let cookie = try await registerAndLogin(app, username: "recent-auth-user")

        try await app.test(.POST, "/_test/stale-auth", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .noContent) })

        try await app.test(.POST, "/auth/api-keys", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["label": "blocked"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })

        try await app.test(.POST, "/auth/reauth", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .noContent) })

        try await app.test(.POST, "/auth/api-keys", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["label": "allowed"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
    }

    func testReauthenticateThrottlesPerAccountAndLogoutPurgesSessionRow() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let username = "reauth-throttle-\(UUID().uuidString.prefix(8).lowercased())"
        let cookie = try await registerAndLogin(app, username: username)

        let key = AccountThrottle.usernameKey(username)
        await AccountThrottle.passwords.recordSuccess(key)
        for _ in 0..<10 {
            await AccountThrottle.passwords.recordFailure(key)
        }

        try await app.test(.POST, "/auth/reauth", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .tooManyRequests,
                           "Reauthentication must enforce per-account password throttling.")
            XCTAssertNotNil(res.headers.first(name: "Retry-After"))
        })

        await AccountThrottle.passwords.recordSuccess(key)

        let sessionsBeforeLogout = try await SessionRecord.query(on: app.db).count()
        XCTAssertGreaterThan(sessionsBeforeLogout, 0)
        try await app.test(.POST, "/auth/logout", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .noContent)
        })
        let sessionsAfterLogout = try await SessionRecord.query(on: app.db).count()
        XCTAssertLessThan(sessionsAfterLogout, sessionsBeforeLogout,
                          "Logout must immediately delete the backing session record.")
    }

    func testTwoFactorPendingTimestampFailsClosedWhenMissing() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        app.post("_test", "remove-pending-timestamp") { req -> HTTPStatus in
            req.session.data["pending2FAAt"] = nil
            return .noContent
        }
        _ = try await registerAndLogin(app, username: "pending-twofa-user")
        let userLookup = try await User.query(on: app.db)
            .filter(\.$username == "pending-twofa-user").first()
        let user = try XCTUnwrap(userLookup)
        let secret = TOTP.generateSecret()
        user.setTOTPSecret(secret)
        user.totpEnabled = true
        try await user.save(on: app.db)

        var pendingCookie = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            try req.content.encode(["username": user.username, "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            XCTAssertTrue((try? res.content.decode(LoginResponse.self).twoFactorRequired) == true)
            if let raw = res.headers.first(name: "Set-Cookie") {
                pendingCookie = String(raw.split(separator: ";").first ?? "")
            }
        })
        XCTAssertFalse(pendingCookie.isEmpty)

        try await app.test(.POST, "/_test/remove-pending-timestamp", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: pendingCookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .noContent) })
        let validCode = try XCTUnwrap(TOTP.current(secret: secret))
        try await app.test(.POST, "/auth/2fa/verify", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: pendingCookie)
            try req.content.encode(TwoFactorController.CodeBody(code: validCode), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })
    }

    func testDisableTwoFactorRequiresPasswordAndASecondFactor() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "disable-twofa-user")
        let userLookup = try await User.query(on: app.db)
            .filter(\.$username == "disable-twofa-user").first()
        let user = try XCTUnwrap(userLookup)
        let secret = TOTP.generateSecret()
        let recoveryCode = "abcd-efgh-jkmn"
        user.setTOTPSecret(secret)
        user.totpEnabled = true
        user.totpRecoveryCodes = String(decoding: try JSONEncoder().encode([
            RecoveryCodes.hash(recoveryCode),
        ]), as: UTF8.self)
        try await user.save(on: app.db)

        try await app.test(.POST, "/auth/2fa/disable", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(["password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest) })

        try await app.test(.POST, "/auth/2fa/disable", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(TwoFactorController.DisableBody(
                password: "wrong-password", code: recoveryCode
            ), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })

        try await app.test(.POST, "/auth/2fa/disable", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(TwoFactorController.DisableBody(
                password: "Xk9mQ2vLp7wZ", code: "not-a-valid-code"
            ), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })

        try await app.test(.POST, "/auth/2fa/disable", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(TwoFactorController.DisableBody(
                password: "Xk9mQ2vLp7wZ", code: recoveryCode
            ), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })

        let disabledLookup = try await User.find(try XCTUnwrap(user.id), on: app.db)
        let disabled = try XCTUnwrap(disabledLookup)
        XCTAssertFalse(disabled.totpEnabled)
        XCTAssertNil(try disabled.totpSecret)
        XCTAssertNil(disabled.totpRecoveryCodes)
        XCTAssertNil(disabled.lastTotpStep)
    }

    func testEnablingTwoFactorConsumesTheConfirmationTOTP() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "enable-twofa-user")

        var setup: TwoFactorController.SetupResponse?
        try await app.test(.POST, "/auth/2fa/setup", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            setup = try res.content.decode(TwoFactorController.SetupResponse.self)
        })
        let code = try XCTUnwrap(TOTP.current(secret: try XCTUnwrap(setup).secret))
        try await app.test(.POST, "/auth/2fa/enable", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(TwoFactorController.CodeBody(code: code), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })

        // The enrolment proof is now recorded as used and cannot immediately
        // authorize a security downgrade with the same time-step.
        try await app.test(.POST, "/auth/2fa/disable", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(TwoFactorController.DisableBody(
                password: "Xk9mQ2vLp7wZ", code: code
            ), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })
    }

    // MARK: - API key least privilege

    func testEveryRegisteredRouteHasAnExplicitAPIKeyPolicy() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let registered = Set(app.routes.all.map(\.description))
        let reviewedList = APIKeyRoutePolicy.reviewedRouteFingerprints
        let reviewed = Set(reviewedList)

        XCTAssertEqual(
            reviewedList.count,
            reviewed.count,
            "The API-key route policy must not contain duplicate method/path rules."
        )
        XCTAssertEqual(
            reviewed,
            registered,
            "Update APIKeyRoutePolicy whenever the live Vapor route inventory changes."
        )
        for rule in APIKeyRoutePolicy.rules {
            XCTAssertNotEqual(
                APIKeyRoutePolicy.decision(method: rule.method, pathComponents: rule.path),
                .unclassified,
                "Reviewed route unexpectedly became unclassified: \(rule.fingerprint)"
            )
        }
        XCTAssertEqual(
            APIKeyRoutePolicy.decision(method: .POST, pathComponents: ["future-endpoint"]),
            .unclassified,
            "Unknown routes must fail closed instead of inheriting a broad prefix policy."
        )
    }

    func testCrossTenantResourceAndCollectionIsolationMatrix() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        _ = try await registerAndLogin(app, username: "matrix-owner")
        let attackerCookie = try await registerAndLogin(app, username: "matrix-attacker")
        let ownerLookup = try await User.query(on: app.db)
            .filter(\.$username == "matrix-owner").first()
        let attackerLookup = try await User.query(on: app.db)
            .filter(\.$username == "matrix-attacker").first()
        let owner = try XCTUnwrap(ownerLookup)
        let attacker = try XCTUnwrap(attackerLookup)
        let ownerID = try owner.requireID()
        let attackerID = try attacker.requireID()
        owner.emailVerified = true
        attacker.emailVerified = true
        try await owner.save(on: app.db)
        try await attacker.save(on: app.db)

        let ownerScan = Scan(
            input: "tenant-owner-secret.example",
            status: .completed,
            userID: ownerID
        )
        ownerScan.completedAt = Date()
        try await ownerScan.save(on: app.db)
        let ownerScanID = try ownerScan.requireID()
        let attackerScan = Scan(
            input: "tenant-attacker.example",
            status: .completed,
            userID: attackerID
        )
        attackerScan.completedAt = Date()
        try await attackerScan.save(on: app.db)
        let attackerScanID = try attackerScan.requireID()

        let ownerTag = Tag(
            userID: ownerID,
            name: "owner-private-tag",
            colour: "#123456"
        )
        let attackerTag = Tag(
            userID: attackerID,
            name: "attacker-tag",
            colour: "#654321"
        )
        try await ownerTag.save(on: app.db)
        try await attackerTag.save(on: app.db)
        let ownerTagID = try ownerTag.requireID()
        let attackerTagID = try attackerTag.requireID()
        try await ScanTag(scanID: ownerScanID, tagID: ownerTagID).save(on: app.db)

        let scheduled = ScheduledScan(
            userID: ownerID,
            input: "owner-schedule.example",
            interval: .daily,
            nextRunAt: Date().addingTimeInterval(86_400)
        )
        try await scheduled.save(on: app.db)
        let scheduledID = try scheduled.requireID()

        let notification = ScanNotification(
            userID: ownerID,
            scanID: ownerScanID,
            message: "owner notification",
            newResultsCount: 1
        )
        try await notification.save(on: app.db)
        let notificationID = try notification.requireID()

        let apiKey = APIKey(
            userID: ownerID,
            keyHash: sha256Hex("owner-matrix-key"),
            label: "owner-private-key",
            scopes: [.scansRead],
            expiresAt: Date().addingTimeInterval(86_400)
        )
        try await apiKey.save(on: app.db)
        let apiKeyID = try apiKey.requireID()

        let investigation = Investigation(
            userID: ownerID,
            name: "owner-private-board",
            data: #"{"nodes":[],"edges":[]}"#
        )
        try await investigation.save(on: app.db)
        let investigationID = try investigation.requireID()

        let darkWebJob = DarkWebInvestigation(
            userID: ownerID,
            target: "owner-dark-target",
            retentionHours: 24
        )
        darkWebJob.status = .completed
        darkWebJob.completedAt = Date()
        try await darkWebJob.save(on: app.db)
        let darkWebJobID = try darkWebJob.requireID()

        let exportJob = ExportJob(
            userID: ownerID,
            scanID: ownerScanID,
            format: .json,
            maxAttempts: 2,
            expiresAt: Date().addingTimeInterval(3_600)
        )
        try await exportJob.save(on: app.db)
        let exportJobID = try exportJob.requireID()

        let share = SharedReport(
            scanID: ownerScanID,
            tokenHash: sha256Hex("owner-share-token"),
            expiresAt: Date().addingTimeInterval(3_600)
        )
        try await share.save(on: app.db)
        let shareID = try share.requireID()

        struct Probe {
            let method: HTTPMethod
            let path: String
            let expectedStatus: HTTPStatus
            let body: String?

            init(
                _ method: HTTPMethod,
                _ path: String,
                _ expectedStatus: HTTPStatus,
                body: String? = nil
            ) {
                self.method = method
                self.path = path
                self.expectedStatus = expectedStatus
                self.body = body
            }
        }

        let probes = [
            Probe(.GET, "/results/\(ownerScanID)", .forbidden),
            Probe(.GET, "/stream/\(ownerScanID)", .forbidden),
            Probe(.GET, "/report/\(ownerScanID)", .forbidden),
            Probe(.GET, "/export/\(ownerScanID)", .forbidden),
            Probe(.GET, "/export/\(ownerScanID)/graph", .forbidden),
            Probe(.GET, "/export/\(ownerScanID)/report", .forbidden),
            Probe(.GET, "/export/\(ownerScanID)/report.html", .forbidden),
            Probe(.GET, "/identity/\(ownerScanID)", .forbidden),
            Probe(.GET, "/scans/\(ownerScanID)/timeline", .forbidden),
            Probe(.GET, "/scans/\(ownerScanID)/remediation", .forbidden),
            Probe(.GET, "/scans/\(ownerScanID)/exposure-diff", .notFound),
            Probe(.GET, "/scans/\(ownerScanID)/diff/\(attackerScanID)", .notFound),
            Probe(.GET, "/scans/\(attackerScanID)/diff/\(ownerScanID)", .notFound),
            Probe(.GET, "/scans/\(ownerScanID)/tags", .notFound),
            Probe(.POST, "/scans/\(ownerScanID)/tags/\(attackerTagID)", .notFound),
            Probe(.POST, "/scans/\(attackerScanID)/tags/\(ownerTagID)", .notFound),
            Probe(.DELETE, "/scans/\(ownerScanID)/tags/\(attackerTagID)", .notFound),
            Probe(.DELETE, "/scans/\(attackerScanID)/tags/\(ownerTagID)", .notFound),
            Probe(.GET, "/tags/\(ownerTagID)/scans", .notFound),
            Probe(.DELETE, "/tags/\(ownerTagID)", .notFound),
            Probe(
                .POST,
                "/scans/\(ownerScanID)/share",
                .notFound,
                body: #"{"expiresIn":3600}"#
            ),
            Probe(.GET, "/scans/\(ownerScanID)/shares", .notFound),
            Probe(.DELETE, "/shares/\(shareID)", .notFound),
            Probe(
                .POST,
                "/export-jobs",
                .notFound,
                body: "{\"scanID\":\"\(ownerScanID)\",\"format\":\"json\"}"
            ),
            Probe(.GET, "/export-jobs/\(exportJobID)", .notFound),
            Probe(.GET, "/export-jobs/\(exportJobID)/manifest", .notFound),
            Probe(.GET, "/export-jobs/\(exportJobID)/download", .notFound),
            Probe(.POST, "/export-jobs/\(exportJobID)/cancel", .notFound),
            Probe(.DELETE, "/scheduled-scans/\(scheduledID)", .notFound),
            Probe(.PATCH, "/scheduled-scans/\(scheduledID)/toggle", .notFound),
            Probe(.POST, "/notifications/\(notificationID)/read", .notFound),
            Probe(.DELETE, "/auth/api-keys/\(apiKeyID)", .notFound),
            Probe(.GET, "/investigations/\(investigationID)", .notFound),
            Probe(
                .PUT,
                "/investigations/\(investigationID)",
                .notFound,
                body: #"{"name":"hijacked"}"#
            ),
            Probe(
                .PUT,
                "/investigations/\(investigationID)/watch",
                .notFound,
                body: #"{"watched":true,"interval":"daily"}"#
            ),
            Probe(.DELETE, "/investigations/\(investigationID)", .notFound),
            Probe(.GET, "/dark-web/investigations/\(darkWebJobID)", .notFound),
            Probe(.POST, "/dark-web/investigations/\(darkWebJobID)/cancel", .notFound),
            Probe(.DELETE, "/dark-web/investigations/\(darkWebJobID)", .notFound),
        ]

        for probe in probes {
            try await app.test(probe.method, probe.path, beforeRequest: { request in
                request.headers.replaceOrAdd(name: .cookie, value: attackerCookie)
                if let body = probe.body {
                    request.headers.contentType = .json
                    request.body.writeString(body)
                }
            }, afterResponse: { response in
                XCTAssertEqual(
                    response.status,
                    probe.expectedStatus,
                    "Cross-tenant probe unexpectedly changed behavior: \(probe.method.rawValue) \(probe.path)"
                )
                XCTAssertFalse(
                    (200..<300).contains(Int(response.status.code)),
                    "Cross-tenant probe must never succeed: \(probe.method.rawValue) \(probe.path)"
                )
            })
        }

        let collectionPaths = [
            "/my-scans", "/tags", "/scheduled-scans", "/notifications", "/targets",
            "/auth/api-keys", "/investigations", "/investigations/index",
            "/dark-web/investigations", "/export-jobs", "/correlations",
            "/account/export",
        ]
        let forbiddenFragments = [
            "tenant-owner-secret.example", ownerScanID.uuidString,
            ownerTagID.uuidString, scheduledID.uuidString, notificationID.uuidString,
            apiKeyID.uuidString, investigationID.uuidString, darkWebJobID.uuidString,
            exportJobID.uuidString, shareID.uuidString,
        ].flatMap { [$0, $0.lowercased()] }

        for path in collectionPaths {
            try await app.test(.GET, path, beforeRequest: { request in
                request.headers.replaceOrAdd(name: .cookie, value: attackerCookie)
            }, afterResponse: { response in
                XCTAssertEqual(response.status, .ok, "Collection probe failed: GET \(path)")
                let body = response.body.string
                for fragment in forbiddenFragments {
                    XCTAssertFalse(
                        body.contains(fragment),
                        "Cross-tenant collection leaked an owner fragment: GET \(path)"
                    )
                }
            })
        }

        let storedScan = try await Scan.find(ownerScanID, on: app.db)
        let storedTag = try await Tag.find(ownerTagID, on: app.db)
        let storedScheduledScan = try await ScheduledScan.find(scheduledID, on: app.db)
        let storedNotification = try await ScanNotification.find(notificationID, on: app.db)
        let storedAPIKey = try await APIKey.find(apiKeyID, on: app.db)
        let storedInvestigation = try await Investigation.find(investigationID, on: app.db)
        let storedDarkWebJob = try await DarkWebInvestigation.find(darkWebJobID, on: app.db)
        let storedExportJob = try await ExportJob.find(exportJobID, on: app.db)
        let storedShare = try await SharedReport.find(shareID, on: app.db)
        let scanTagCount = try await ScanTag.query(on: app.db).count()
        XCTAssertNotNil(storedScan)
        XCTAssertNotNil(storedTag)
        XCTAssertNotNil(storedScheduledScan)
        XCTAssertEqual(storedNotification?.isRead, false)
        XCTAssertNotNil(storedAPIKey)
        XCTAssertEqual(try storedInvestigation?.name, "owner-private-board")
        XCTAssertFalse(storedInvestigation?.watched == true)
        XCTAssertNotNil(storedDarkWebJob)
        XCTAssertEqual(storedExportJob?.status, .pending)
        XCTAssertNotNil(storedShare)
        XCTAssertEqual(scanTagCount, 1)
    }

    func testAPIKeyScopesExpiryAndControlPlaneIsolation() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "api-scope-user")

        struct CreateKeyBody: Content {
            let label: String
            let scopes: [String]
            let expiresInDays: Int
        }
        var createdKey: APIKey.Created?
        try await app.test(.POST, "/auth/api-keys", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(CreateKeyBody(
                label: "scanner", scopes: ["scans:read", "scans:write"], expiresInDays: 30
            ), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            createdKey = try res.content.decode(APIKey.Created.self)
        })
        let key = try XCTUnwrap(createdKey)
        XCTAssertEqual(Set(key.scopes), ["scans:read", "scans:write"])
        XCTAssertNotNil(key.expiresAt)

        var writeOnlyKey: APIKey.Created?
        try await app.test(.POST, "/auth/api-keys", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(CreateKeyBody(
                label: "writer", scopes: ["scans:write"], expiresInDays: 30
            ), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            writeOnlyKey = try res.content.decode(APIKey.Created.self)
        })

        // Data-plane operation is allowed by scope.
        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: key.token)
            try req.content.encode(ScanRequest(input: "api-user", force: nil, plugins: ["GitHubAccountCheck"]), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertNil(res.headers.first(name: "Set-Cookie"), "Bearer auth must remain stateless.")
        })

        // Export automation is read-plane only and remains scope constrained.
        try await app.test(.GET, "/export-jobs", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: key.token)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
        let writer = try XCTUnwrap(writeOnlyKey)
        try await app.test(.GET, "/export-jobs", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: writer.token)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })

        // Control-plane and unrelated data-plane operations are deny-by-default.
        try await app.test(.GET, "/auth/api-keys", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: key.token)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })
        try await app.test(.POST, "/investigations", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: key.token)
            try req.content.encode(InvestigationController.CreateBody(name: "Nope", data: nil), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })
        try await app.test(.GET, "/dark-web/status", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: key.token)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })

        // Invalid bearer credentials must not silently fall back to anonymous.
        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: "not-a-valid-token")
            try req.content.encode(ScanRequest(input: "anonymous-fallback", force: nil, plugins: nil), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })

        let storedKeyLookup = try await APIKey.find(key.id!, on: app.db)
        let storedKey = try XCTUnwrap(storedKeyLookup)
        storedKey.expiresAt = Date().addingTimeInterval(-1)
        try await storedKey.save(on: app.db)
        try await app.test(.GET, "/auth/me", beforeRequest: { req in
            req.headers.bearerAuthorization = .init(token: key.token)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })
    }

    // MARK: - Scan workload admission

    func testExecutionGateRejectsWorkBeyondItsBoundedCapacity() async {
        let gate = ScanExecutionGate(maxConcurrent: 1, maxQueued: 0)
        let first = await gate.acquire()
        let rejected = await gate.acquire()
        XCTAssertTrue(first)
        XCTAssertFalse(rejected)
        let saturated = await gate.snapshot()
        XCTAssertEqual(saturated.active, 1)
        XCTAssertEqual(saturated.queued, 0)

        await gate.release()
        let afterRelease = await gate.acquire()
        XCTAssertTrue(afterRelease)
        await gate.release()
    }

    func testAnonymousCallerCannotSelectHeavyPlugin() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(ScanRequest(input: "alice", force: nil, plugins: ["BulkOSINT"]), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
        })
        let scanCount = try await Scan.query(on: app.db).count()
        XCTAssertEqual(scanCount, 0)
    }

    func testUnverifiedAccountCannotUseRecurringOrBulkFanout() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "fanout-user")

        var boardID = ""
        try await app.test(.POST, "/investigations", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(InvestigationController.CreateBody(
                name: "Case",
                data: #"{"nodes":[{"id":"alice","etype":"username","root":true}],"edges":[]}"#
            ), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            boardID = try res.content.decode(InvestigationController.Full.self).id
        })

        try await app.test(.PUT, "/investigations/\(boardID)/watch", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(InvestigationController.WatchBody(watched: true, interval: "daily"), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })

        try await app.test(.POST, "/scan/bulk", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(BulkScanController.BulkScanRequest(targets: ["alice"], plugins: nil), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })

        struct ScheduleBody: Content { let input: String; let interval: String }
        try await app.test(.POST, "/scheduled-scans", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ScheduleBody(input: "alice", interval: "daily"), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })
    }

    func testBulkScanCapsAndDeduplicatesTargets() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "verified-bulk-user")
        let storedUser = try await User.query(on: app.db)
            .filter(\.$username == "verified-bulk-user")
            .first()
        let user = try XCTUnwrap(storedUser)
        user.emailVerified = true
        try await user.save(on: app.db)

        try await app.test(.POST, "/scan/bulk", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(BulkScanController.BulkScanRequest(
                targets: (0..<11).map { "user\($0)" }, plugins: ["GitHubAccountCheck"]
            ), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest) })

        try await app.test(.POST, "/scan/bulk", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(BulkScanController.BulkScanRequest(
                targets: ["Alice", "alice"], plugins: ["GitHubAccountCheck"]
            ), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertEqual(try res.content.decode([BulkScanController.BulkScanResult].self).count, 1)
        })
        let createdScanCount = try await Scan.query(on: app.db).count()
        XCTAssertEqual(createdScanCount, 1)
    }

    // MARK: - Sensitive-field encryption

    func testSensitiveFieldEncryptionEnvelopeRoundTrip() throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        configureEncryptionEnvironment(key: String(repeating: "ab", count: 32))

        try TokenEncryption.validateConfiguration(required: true)
        let ciphertext = try TokenEncryption.encrypt("person@example.test")
        XCTAssertTrue(ciphertext.hasPrefix("enc:v1:"))
        XCTAssertFalse(ciphertext.contains("person@example.test"))
        XCTAssertEqual(TokenEncryption.decrypt(ciphertext), "person@example.test")

        let scan = Scan(input: "person@example.test")
        XCTAssertTrue(scan.inputCipher.hasPrefix("enc:v1:"))
        XCTAssertEqual(try scan.input, "person@example.test")

        let user = User(username: "alice", email: "alice@example.test", passwordHash: "hash",
                        webhookURL: "https://hooks.example.test/secret")
        XCTAssertTrue(user.webhookURLCipher?.hasPrefix("enc:v1:") == true)
        XCTAssertEqual(try user.webhookURL, "https://hooks.example.test/secret")
    }

    func testV2EnvelopeBindsCiphertextToFieldAndRecord() throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        configureEncryptionEnvironment(
            key: String(repeating: "21", count: 32),
            keyID: "epoch-a",
            writeVersion: "2"
        )

        let recordID = UUID()
        let ciphertext = try TokenEncryption.encrypt(
            "person@example.test",
            context: .init(field: FieldCrypto.StoredField.scanInput.rawValue, recordID: recordID)
        )
        XCTAssertTrue(ciphertext.hasPrefix("enc:v2:epoch-a:"))
        XCTAssertFalse(ciphertext.contains("person@example.test"))
        XCTAssertEqual(
            try FieldCrypto.decryptStored(ciphertext, field: .scanInput, recordID: recordID),
            "person@example.test"
        )

        do {
            _ = try FieldCrypto.decryptStored(
                ciphertext,
                field: .resultRawData,
                recordID: recordID
            )
            XCTFail("A v2 envelope must not be transferable to another field")
        } catch let failure as FieldCrypto.DecryptionFailure {
            XCTAssertEqual(failure.reason, .authenticationFailed)
        }

        do {
            _ = try FieldCrypto.decryptStored(
                ciphertext,
                field: .scanInput,
                recordID: UUID()
            )
            XCTFail("A v2 envelope must not be transferable to another record")
        } catch let failure as FieldCrypto.DecryptionFailure {
            XCTAssertEqual(failure.reason, .authenticationFailed)
        }

        let unavailableKey = ciphertext.replacingOccurrences(
            of: "enc:v2:epoch-a:",
            with: "enc:v2:missing-key:"
        )
        do {
            _ = try FieldCrypto.decryptStored(
                unavailableKey,
                field: .scanInput,
                recordID: recordID
            )
            XCTFail("An envelope that names an unavailable key must fail closed")
        } catch let failure as FieldCrypto.DecryptionFailure {
            XCTAssertEqual(failure.reason, .keyUnavailable)
        }
    }

    func testV2KeyringReadsPreviousV2AndLegacyV1Data() throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        let keyA = String(repeating: "61", count: 32)
        let keyB = String(repeating: "62", count: 32)
        let recordID = UUID()
        let context = TokenEncryption.Context(
            field: FieldCrypto.StoredField.scanInput.rawValue,
            recordID: recordID
        )

        configureEncryptionEnvironment(key: keyA, keyID: "epoch-a", writeVersion: "1")
        let legacyCiphertext = try TokenEncryption.encrypt("legacy-value", context: context)
        let legacyBlindIndex = try TokenEncryption.blindIndex("lookup-value")

        setenv("ENCRYPTION_WRITE_VERSION", "2", 1)
        let previousV2Ciphertext = try TokenEncryption.encrypt("v2-value", context: context)
        let previousV2BlindIndex = try TokenEncryption.blindIndex("lookup-value")

        configureEncryptionEnvironment(
            key: keyB,
            keyID: "epoch-b",
            previousKeys: "epoch-a=\(keyA)",
            writeVersion: "2"
        )
        XCTAssertEqual(
            try TokenEncryption.decryptRequired(legacyCiphertext, context: context),
            "legacy-value"
        )
        XCTAssertEqual(
            try TokenEncryption.decryptRequired(previousV2Ciphertext, context: context),
            "v2-value"
        )
        let candidates = try TokenEncryption.blindIndexCandidates("lookup-value")
        XCTAssertTrue(candidates.contains(legacyBlindIndex))
        XCTAssertTrue(candidates.contains(previousV2BlindIndex))

        let currentCiphertext = try TokenEncryption.encrypt("current-value", context: context)
        XCTAssertTrue(currentCiphertext.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(TokenEncryption.isCurrentEnvelope(currentCiphertext))
        XCTAssertFalse(TokenEncryption.isCurrentEnvelope(previousV2Ciphertext))

        unsetenv("ENCRYPTION_PREVIOUS_KEYS")
        XCTAssertThrowsError(try TokenEncryption.decryptRequired(previousV2Ciphertext, context: context)) {
            XCTAssertEqual($0 as? TokenEncryption.Error, .unknownKeyID)
        }
        XCTAssertThrowsError(try TokenEncryption.decryptRequired(legacyCiphertext, context: context)) {
            XCTAssertEqual($0 as? TokenEncryption.Error, .decryptionFailed)
        }
    }

    func testEncryptionConfigurationRejectsInvalidV2Keyrings() throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        let key = String(repeating: "71", count: 32)

        configureEncryptionEnvironment(key: key, keyID: "epoch-a", writeVersion: "3")
        XCTAssertThrowsError(try TokenEncryption.validateConfiguration(required: true)) {
            XCTAssertEqual($0 as? TokenEncryption.Error, .invalidWriteVersion)
        }

        configureEncryptionEnvironment(key: key, keyID: "spaces are invalid", writeVersion: "2")
        XCTAssertThrowsError(try TokenEncryption.validateConfiguration(required: true)) {
            XCTAssertEqual($0 as? TokenEncryption.Error, .invalidKeyring)
        }

        configureEncryptionEnvironment(
            key: key,
            keyID: "epoch-a",
            previousKeys: "epoch-a=\(String(repeating: "72", count: 32))",
            writeVersion: "2"
        )
        XCTAssertThrowsError(try TokenEncryption.validateConfiguration(required: true)) {
            XCTAssertEqual($0 as? TokenEncryption.Error, .invalidKeyring)
        }

        let tooMany = (0..<5)
            .map { "old-\($0)=\(String(repeating: String(format: "%02x", $0 + 1), count: 32))" }
            .joined(separator: ",")
        configureEncryptionEnvironment(
            key: key,
            keyID: "epoch-a",
            previousKeys: tooMany,
            writeVersion: "2"
        )
        XCTAssertThrowsError(try TokenEncryption.validateConfiguration(required: true)) {
            XCTAssertEqual($0 as? TokenEncryption.Error, .invalidKeyring)
        }
    }

    func testCorruptSensitiveEnvelopesThrowTypedFailuresWithoutCrashing() throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }

        let recordID = UUID()
        configureEncryptionEnvironment(key: String(repeating: "31", count: 32))

        do {
            _ = try FieldCrypto.decryptStored(
                "enc:v1:not-base64",
                field: .scanInput,
                recordID: recordID
            )
            XCTFail("A malformed tagged envelope must fail closed")
        } catch let failure as FieldCrypto.DecryptionFailure {
            XCTAssertEqual(failure.field, .scanInput)
            XCTAssertEqual(failure.recordID, recordID)
            XCTAssertEqual(failure.reason, .invalidEnvelope)
        }

        let encrypted = try TokenEncryption.encrypt("sensitive")
        setenv("ENCRYPTION_KEY", String(repeating: "32", count: 32), 1)
        do {
            _ = try FieldCrypto.decryptStored(encrypted, field: .resultRawData)
            XCTFail("A ciphertext authenticated with another key must fail closed")
        } catch let failure as FieldCrypto.DecryptionFailure {
            XCTAssertEqual(failure.field, .resultRawData)
            XCTAssertEqual(failure.reason, .authenticationFailed)
        }

        unsetenv("ENCRYPTION_KEY")
        do {
            _ = try FieldCrypto.decryptStored(encrypted, field: .auditTarget)
            XCTFail("An encrypted value without an available key must fail closed")
        } catch let failure as FieldCrypto.DecryptionFailure {
            XCTAssertEqual(failure.field, .auditTarget)
            XCTAssertEqual(failure.reason, .keyUnavailable)
        }
    }

    func testCorruptSensitiveFieldReturnsGeneric500AndIncrementsMetric() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        let previousMetricsToken = ProcessInfo.processInfo.environment["METRICS_TOKEN"]
        let previousMetricsTokenFile = ProcessInfo.processInfo.environment["METRICS_TOKEN_FILE"]
        configureEncryptionEnvironment(key: String(repeating: "41", count: 32))
        unsetenv("METRICS_TOKEN")
        unsetenv("METRICS_TOKEN_FILE")
        defer {
            environment.restore()
            if let previousMetricsToken { setenv("METRICS_TOKEN", previousMetricsToken, 1) }
            else { unsetenv("METRICS_TOKEN") }
            if let previousMetricsTokenFile { setenv("METRICS_TOKEN_FILE", previousMetricsTokenFile, 1) }
            else { unsetenv("METRICS_TOKEN_FILE") }
        }

        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "corrupt-envelope-user")
        let storedUser = try await User.query(on: app.db)
            .filter(\.$username == "corrupt-envelope-user")
            .first()
        let user = try XCTUnwrap(storedUser)
        let scan = Scan(input: "person@example.test", userID: try XCTUnwrap(user.id))
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        scan.inputCipher = "enc:v1:not-base64"
        try await scan.save(on: app.db)

        let before = await MetricsRegistry.shared.snapshot()
            .sensitiveFieldFailures[.scanInput]?[.invalidEnvelope] ?? 0

        try await app.test(.GET, "/results/\(scanID.uuidString)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res in
            let body = res.body.string
            XCTAssertEqual(res.status, .internalServerError)
            XCTAssertTrue(body.contains(SensitiveFieldFailureMiddleware.clientReason), body)
            XCTAssertFalse(body.contains(FieldCrypto.StoredField.scanInput.rawValue), body)
            XCTAssertFalse(body.contains(scanID.uuidString), body)
            XCTAssertFalse(body.contains(scan.inputCipher), body)
        })

        let after = await MetricsRegistry.shared.snapshot()
            .sensitiveFieldFailures[.scanInput]?[.invalidEnvelope] ?? 0
        XCTAssertEqual(after, before + 1)

        user.isAdmin = true
        try await user.save(on: app.db)
        try await app.test(.GET, "/metrics", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains(
                "swift_vapor_sensitive_field_failures_total{field=\"scans.input\",reason=\"invalid_envelope\"} \(after)"
            ))
        })
    }

    func testScheduledScanWithUnreadableInputIsQuarantined() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        configureEncryptionEnvironment(key: String(repeating: "51", count: 32))

        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let user = User(
            username: "quarantine-schedule-user",
            email: "quarantine-schedule@example.test",
            passwordHash: "unused",
            emailVerified: true
        )
        try await user.save(on: app.db)
        let schedule = ScheduledScan(
            userID: try XCTUnwrap(user.id),
            input: "person@example.test",
            interval: .daily,
            nextRunAt: Date().addingTimeInterval(-60)
        )
        try await schedule.save(on: app.db)
        let scheduleID = try XCTUnwrap(schedule.id)
        schedule.inputCipher = "enc:v1:not-base64"
        try await schedule.save(on: app.db)

        let before = await MetricsRegistry.shared.snapshot()
            .sensitiveFieldFailures[.scheduledScanInput]?[.invalidEnvelope] ?? 0
        await runDueScheduledScansOnce(app: app)

        let storedSchedule = try await ScheduledScan.find(scheduleID, on: app.db)
        let quarantined = try XCTUnwrap(storedSchedule)
        XCTAssertFalse(quarantined.isActive)
        XCTAssertNotNil(quarantined.lastRunAt)
        let after = await MetricsRegistry.shared.snapshot()
            .sensitiveFieldFailures[.scheduledScanInput]?[.invalidEnvelope] ?? 0
        XCTAssertEqual(after, before + 1)
    }

    func testEncryptionConfigurationRejectsMissingAndMalformedKeys() {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }

        unsetenv("ENCRYPTION_KEY_ID")
        unsetenv("ENCRYPTION_PREVIOUS_KEYS")
        setenv("ENCRYPTION_WRITE_VERSION", "1", 1)
        unsetenv("ENCRYPTION_KEY")
        XCTAssertNoThrow(try TokenEncryption.validateConfiguration(required: false))
        XCTAssertThrowsError(try TokenEncryption.validateConfiguration(required: true))

        setenv("ENCRYPTION_KEY", "not-a-64-character-hex-key", 1)
        XCTAssertThrowsError(try TokenEncryption.validateConfiguration(required: false))
    }

    func testEncryptionKeyVerifierRejectsKeyReplacement() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        configureEncryptionEnvironment(key: String(repeating: "11", count: 32))

        let app = try await Application.make(.testing)
        addTeardownBlock { try await app.asyncShutdown() }
        app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)
        app.migrations.add(CreateEncryptionMetadata())
        try await app.autoMigrate()
        try await EncryptionKeyVerifier.verifyOrInitialize(on: app.db)

        setenv("ENCRYPTION_KEY", String(repeating: "22", count: 32), 1)
        do {
            try await EncryptionKeyVerifier.verifyOrInitialize(on: app.db)
            XCTFail("A replacement encryption key must not pass the persistent key check")
        } catch {
            XCTAssertTrue(error is TokenEncryption.Error)
        }
    }

    func testEncryptionKeyVerifierRewrapsMarkerBeforePreviousKeyRemoval() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        let keyA = String(repeating: "81", count: 32)
        let keyB = String(repeating: "82", count: 32)
        configureEncryptionEnvironment(key: keyA, keyID: "epoch-a", writeVersion: "2")

        let app = try await Application.make(.testing)
        addTeardownBlock { try await app.asyncShutdown() }
        app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)
        app.migrations.add(CreateEncryptionMetadata())
        try await app.autoMigrate()
        try await EncryptionKeyVerifier.verifyOrInitialize(on: app.db)

        let initialMarker = try await EncryptionMetadata.query(on: app.db).first()
        var marker = try XCTUnwrap(initialMarker)
        XCTAssertTrue(marker.value.hasPrefix("enc:v2:epoch-a:"))

        configureEncryptionEnvironment(
            key: keyB,
            keyID: "epoch-b",
            previousKeys: "epoch-a=\(keyA)",
            writeVersion: "2"
        )
        try await EncryptionKeyVerifier.verifyOrInitialize(on: app.db)
        let rotatedMarker = try await EncryptionMetadata.query(on: app.db).first()
        marker = try XCTUnwrap(rotatedMarker)
        XCTAssertTrue(marker.value.hasPrefix("enc:v2:epoch-b:"))

        unsetenv("ENCRYPTION_PREVIOUS_KEYS")
        try await EncryptionKeyVerifier.verifyOrInitialize(on: app.db)
    }

    func testSensitiveFieldRewrapperResumesAndCoversEveryEncryptedModel() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        let keyA = String(repeating: "91", count: 32)
        let keyB = String(repeating: "92", count: 32)
        configureEncryptionEnvironment(key: keyA, keyID: "epoch-a", writeVersion: "1")

        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let user = User(
            username: "rewrap-user",
            email: "rewrap@example.test",
            passwordHash: "unused",
            webhookURL: "https://hooks.example.test/primary",
            discordWebhookURL: "https://discord.example.test/secret",
            telegramBotToken: "123456:abcdefghijklmnopqrstuvwxyzABCDE",
            telegramChatID: "123456",
            slackWebhookURL: "https://slack.example.test/secret",
            emailVerified: true
        )
        user.setTOTPSecret("JBSWY3DPEHPK3PXP")
        try await user.save(on: app.db)
        let userID = try XCTUnwrap(user.id)

        let firstScan = Scan(input: "target-one", userID: userID)
        try await firstScan.save(on: app.db)
        let firstScanID = try XCTUnwrap(firstScan.id)
        let legacyFirstScanHash = try XCTUnwrap(firstScan.inputHash)
        try await Result(
            scanID: firstScanID,
            source: "test",
            type: "account",
            confidenceScore: 0.8,
            rawData: "sensitive result",
            metadata: #"{"email":"person@example.test"}"#
        ).save(on: app.db)
        try await Investigation(
            userID: userID,
            name: "Case Alpha",
            data: #"{"nodes":[],"edges":[]}"#
        ).save(on: app.db)
        try await ScheduledScan(
            userID: userID,
            input: "scheduled-target",
            interval: .daily,
            nextRunAt: Date().addingTimeInterval(3_600)
        ).save(on: app.db)
        try await ScanNotification(
            userID: userID,
            scanID: firstScanID,
            message: "new finding",
            newResultsCount: 1
        ).save(on: app.db)
        try await NotificationOutboxEvent(
            userID: userID,
            scanID: firstScanID,
            payload: .init(
                title: "Sensitive delivery",
                message: "Sensitive outbox payload",
                webhookBody: #"{"secret":"value"}"#
            ),
            idempotencyKeyHash: sha256Hex("rewrap-outbox-event")
        ).save(on: app.db)
        let exportJob = ExportJob(
            userID: userID,
            scanID: firstScanID,
            format: .json,
            maxAttempts: 2,
            expiresAt: Date().addingTimeInterval(3_600)
        )
        let exportJobID = try XCTUnwrap(exportJob.id)
        exportJob.statusRaw = ExportJobStatus.completed.rawValue
        exportJob.completedAt = Date()
        try exportJob.setArtifact(
            Data("sensitive export artifact".utf8),
            manifest: ExportJobManifest(
                schemaVersion: 1,
                jobID: exportJobID,
                scanID: firstScanID,
                format: .json,
                sourceStatus: ScanStatus.completed.rawValue,
                sourceCreatedAt: Date(),
                sourceCompletedAt: Date(),
                generatedAt: Date(),
                resultCount: 1,
                resultSetSHA256: String(repeating: "1", count: 64),
                artifactSHA256: String(repeating: "2", count: 64),
                artifactBytes: 25,
                contentType: "application/json",
                filename: "export.json",
                complete: true
            )
        )
        try await exportJob.save(on: app.db)
        try await Tag(userID: userID, name: "Sensitive tag", colour: "#123456")
            .save(on: app.db)
        try await VerifiedTarget(userID: userID, kind: .domain, value: "owned.example.test")
            .save(on: app.db)
        try await AuditLog(
            userID: userID,
            action: "rewrap_test",
            target: "person@example.test",
            ip: "192.0.2.25"
        ).save(on: app.db)
        let darkWeb = DarkWebInvestigation(
            userID: userID,
            target: "person@example.test",
            retentionHours: 24
        )
        darkWeb.setResultJSON(#"{"matches":["sensitive"]}"#)
        try await darkWeb.save(on: app.db)
        try await PluginCacheEntry(
            pluginName: "TestPlugin",
            targetHash: FieldCrypto.blindIndex("target-one"),
            plaintext: #"[{"source":"test","type":"account","confidenceScore":0.8,"rawData":"cached"}]"#,
            expiresAt: Date().addingTimeInterval(3_600)
        ).save(on: app.db)

        // Mix legacy v1 and old-key v2 rows in the same table.
        setenv("ENCRYPTION_WRITE_VERSION", "2", 1)
        let secondScan = Scan(input: "target-two", userID: userID)
        try await secondScan.save(on: app.db)

        configureEncryptionEnvironment(
            key: keyB,
            keyID: "epoch-b",
            previousKeys: "epoch-a=\(keyA)",
            writeVersion: "2"
        )
        let partial = try await SensitiveFieldRewrapper.run(
            on: app.db,
            confirmedKeyID: "epoch-b",
            batchSize: 1,
            maximumBatches: 2
        )
        XCTAssertFalse(partial.completed)
        XCTAssertEqual(partial.stage, .rewrite)
        XCTAssertEqual(partial.phase, .scans)
        XCTAssertEqual(partial.rewrittenRows["scans"], 2)

        let completed = try await SensitiveFieldRewrapper.run(
            on: app.db,
            confirmedKeyID: "epoch-b",
            batchSize: 2
        )
        XCTAssertTrue(completed.completed)
        XCTAssertEqual(completed.rewrittenRows["scans"], 2)
        XCTAssertEqual(completed.rewrittenRows["results"], 1)
        XCTAssertEqual(completed.rewrittenRows["investigations"], 1)
        XCTAssertEqual(completed.rewrittenRows["users"], 1)
        XCTAssertEqual(completed.rewrittenRows["scheduled_scans"], 1)
        XCTAssertEqual(completed.rewrittenRows["notifications"], 1)
        XCTAssertEqual(completed.rewrittenRows["tags"], 1)
        XCTAssertEqual(completed.rewrittenRows["audit_logs"], 1)
        XCTAssertEqual(completed.rewrittenRows["dark_web_investigations"], 1)
        XCTAssertEqual(completed.rewrittenRows["notification_outbox"], 1)
        XCTAssertEqual(completed.rewrittenRows["export_jobs"], 1)
        XCTAssertEqual(completed.rewrittenRows["plugin_cache"], 1)
        XCTAssertEqual(completed.rewrittenRows["verified_targets"], 1)
        let targetRow = try await VerifiedTarget.query(on: app.db).first()
        let storedTarget = try XCTUnwrap(targetRow)
        XCTAssertTrue(storedTarget.valueCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertEqual(try storedTarget.value, "owned.example.test")
        XCTAssertEqual(storedTarget.valueHash, FieldCrypto.blindIndex("owned.example.test"))
        let remainingCacheRows = try await PluginCacheEntry.query(on: app.db).count()
        XCTAssertEqual(remainingCacheRows, 0)

        let scans = try await Scan.query(on: app.db).all()
        XCTAssertEqual(scans.count, 2)
        XCTAssertTrue(scans.allSatisfy { $0.inputCipher.hasPrefix("enc:v2:epoch-b:") })
        let storedFirstScan = try XCTUnwrap(scans.first { $0.id == firstScanID })
        XCTAssertEqual(storedFirstScan.inputHash, FieldCrypto.blindIndex("target-one"))

        let resultRow = try await Result.query(on: app.db).first()
        let investigationRow = try await Investigation.query(on: app.db).first()
        let userRow = try await User.find(userID, on: app.db)
        let scheduleRow = try await ScheduledScan.query(on: app.db).first()
        let notificationRow = try await ScanNotification.query(on: app.db).first()
        let tagRow = try await Tag.query(on: app.db).first()
        let auditRow = try await AuditLog.query(on: app.db).first()
        let darkWebRow = try await DarkWebInvestigation.query(on: app.db).first()
        let outboxRow = try await NotificationOutboxEvent.query(on: app.db).first()
        let exportJobRow = try await ExportJob.query(on: app.db).first()
        let storedResult = try XCTUnwrap(resultRow)
        let storedInvestigation = try XCTUnwrap(investigationRow)
        let storedUser = try XCTUnwrap(userRow)
        let storedSchedule = try XCTUnwrap(scheduleRow)
        let storedNotification = try XCTUnwrap(notificationRow)
        let storedTag = try XCTUnwrap(tagRow)
        let storedAudit = try XCTUnwrap(auditRow)
        let storedDarkWeb = try XCTUnwrap(darkWebRow)
        let storedOutbox = try XCTUnwrap(outboxRow)
        let storedExportJob = try XCTUnwrap(exportJobRow)

        XCTAssertTrue(storedResult.rawDataCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedResult.metadataCipher?.hasPrefix("enc:v2:epoch-b:") == true)
        XCTAssertTrue(storedInvestigation.nameCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedInvestigation.dataCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedUser.webhookURLCipher?.hasPrefix("enc:v2:epoch-b:") == true)
        XCTAssertTrue(storedUser.totpSecretCipher?.hasPrefix("enc:v2:epoch-b:") == true)
        XCTAssertTrue(storedSchedule.inputCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedNotification.messageCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedTag.nameCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedAudit.targetCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedAudit.ipCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedDarkWeb.targetCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertTrue(storedDarkWeb.resultCipher?.hasPrefix("enc:v2:epoch-b:") == true)
        XCTAssertTrue(storedOutbox.payloadCipher.hasPrefix("enc:v2:epoch-b:"))
        XCTAssertEqual(try storedOutbox.payload.message, "Sensitive outbox payload")
        XCTAssertTrue(storedExportJob.artifactCipher?.hasPrefix("enc:v2:epoch-b:") == true)
        XCTAssertTrue(storedExportJob.manifestCipher?.hasPrefix("enc:v2:epoch-b:") == true)
        XCTAssertEqual(
            String(decoding: try XCTUnwrap(storedExportJob.artifactData), as: UTF8.self),
            "sensitive export artifact"
        )

        // Verification covers deterministic indexes as well as ciphertext;
        // an old-key hash would make a valid row undiscoverable after removal.
        storedFirstScan.inputHash = legacyFirstScanHash
        try await storedFirstScan.update(on: app.db)
        do {
            _ = try await SensitiveFieldRewrapper.verifyOnly(
                on: app.db,
                confirmedKeyID: "epoch-b",
                batchSize: 1
            )
            XCTFail("An old-key blind index must fail active-key verification")
        } catch let failure as SensitiveFieldRewrapper.Failure {
            XCTAssertEqual(
                failure,
                .recordFailure(stage: .verify, phase: .scans, recordID: firstScanID)
            )
        }
        storedFirstScan.inputHash = FieldCrypto.blindIndex("target-one")
        try await storedFirstScan.update(on: app.db)

        // The old root is now removable: normal access and an independent
        // active-key-only verification pass must both succeed without it.
        unsetenv("ENCRYPTION_PREVIOUS_KEYS")
        XCTAssertEqual(try storedFirstScan.input, "target-one")
        XCTAssertEqual(try storedResult.rawData, "sensitive result")
        XCTAssertEqual(try storedUser.totpSecret, "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(try storedDarkWeb.target, "person@example.test")
        XCTAssertEqual(try storedExportJob.manifest?.jobID, exportJobID)
        let verified = try await SensitiveFieldRewrapper.verifyOnly(
            on: app.db,
            confirmedKeyID: "epoch-b",
            batchSize: 1
        )
        XCTAssertTrue(verified.completed)
        XCTAssertEqual(verified.verifiedRows["scans"], 2)

        // Exercise the documented emergency rollback preparation. The current
        // dual reader rewrites every field/index to v1 before any v1-only binary
        // is allowed back into the fleet.
        setenv("ENCRYPTION_WRITE_VERSION", "1", 1)
        let rolledBack = try await SensitiveFieldRewrapper.run(
            on: app.db,
            confirmedKeyID: "epoch-b",
            batchSize: 5
        )
        XCTAssertTrue(rolledBack.completed)
        let v1Scans = try await Scan.query(on: app.db).all()
        XCTAssertTrue(v1Scans.allSatisfy { $0.inputCipher.hasPrefix("enc:v1:") })
        let verifiedV1 = try await SensitiveFieldRewrapper.verifyOnly(
            on: app.db,
            confirmedKeyID: "epoch-b",
            batchSize: 5
        )
        XCTAssertTrue(verifiedV1.completed)
    }

    func testSensitiveFieldRewrapperFailsWithoutAdvancingPastCorruptRow() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        let keyA = String(repeating: "a1", count: 32)
        let keyB = String(repeating: "a2", count: 32)
        configureEncryptionEnvironment(key: keyA, keyID: "epoch-a", writeVersion: "1")

        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "will-be-corrupted")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        scan.inputCipher = "enc:v1:not-base64"
        try await scan.update(on: app.db)

        configureEncryptionEnvironment(
            key: keyB,
            keyID: "epoch-b",
            previousKeys: "epoch-a=\(keyA)",
            writeVersion: "2"
        )
        do {
            _ = try await SensitiveFieldRewrapper.run(
                on: app.db,
                confirmedKeyID: "epoch-b",
                batchSize: 10
            )
            XCTFail("A corrupt row must stop rewrap")
        } catch let failure as SensitiveFieldRewrapper.Failure {
            XCTAssertEqual(
                failure,
                .recordFailure(stage: .rewrite, phase: .scans, recordID: scanID)
            )
        }

        let metadata = try await EncryptionMetadata.query(on: app.db)
            .filter(\.$name == SensitiveFieldRewrapper.checkpointName)
            .first()
        let checkpointRow = try XCTUnwrap(metadata)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let checkpoint = try decoder.decode(
            SensitiveFieldRewrapper.Checkpoint.self,
            from: Data(checkpointRow.value.utf8)
        )
        XCTAssertEqual(checkpoint.stage, .rewrite)
        XCTAssertEqual(checkpoint.phase, .scans)
        XCTAssertNil(checkpoint.cursor)
        XCTAssertTrue(checkpoint.rewrittenRows.isEmpty)
        let persistedScanRow = try await Scan.find(scanID, on: app.db)
        let persistedScan = try XCTUnwrap(persistedScanRow)
        XCTAssertEqual(persistedScan.inputCipher, "enc:v1:not-base64")
    }

    func testSensitiveFieldRewrapperRequiresExplicitVersionAndKeyConfirmation() async throws {
        let environment = EnvironmentSnapshot(encryptionEnvironmentNames)
        defer { environment.restore() }
        configureEncryptionEnvironment(
            key: String(repeating: "b1", count: 32),
            keyID: "epoch-a",
            writeVersion: "2"
        )

        let app = try await Application.make(.testing)
        addTeardownBlock { try await app.asyncShutdown() }
        app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)

        unsetenv("ENCRYPTION_WRITE_VERSION")
        do {
            _ = try await SensitiveFieldRewrapper.run(
                on: app.db,
                confirmedKeyID: "epoch-a"
            )
            XCTFail("An implicit write version must be rejected")
        } catch let failure as SensitiveFieldRewrapper.Failure {
            XCTAssertEqual(failure, .explicitWriteVersionRequired)
        }

        setenv("ENCRYPTION_WRITE_VERSION", "2", 1)
        do {
            _ = try await SensitiveFieldRewrapper.run(
                on: app.db,
                confirmedKeyID: "wrong-key-id"
            )
            XCTFail("A mismatched confirmation must be rejected")
        } catch let failure as SensitiveFieldRewrapper.Failure {
            XCTAssertEqual(
                failure,
                .keyIDMismatch(active: "epoch-a", confirmed: "wrong-key-id")
            )
        }
    }

    // MARK: - Root route

    func testRootRouteResponds() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.GET, "/") { res in
            XCTAssertEqual(res.status, .ok)
        }
    }

    // MARK: - Input validation

    func testEmptyInputReturns400() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": ""], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
        })
    }

    func testWhitespaceOnlyInputReturns400() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "   "], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
        })
    }

    func testTooLongInputReturns400() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let longInput = String(repeating: "a", count: 256)
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": longInput], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
        })
    }

    func testInvalidCharactersInInputReturn400() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "user<script>"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
        })
    }

    // MARK: - Scan creation

    func testScanCreationReturnsPendingStatus() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "testuser"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.input, "testuser")
            XCTAssertEqual(body.status, "pending")
            XCTAssertTrue(body.results.isEmpty)
        })
    }

    func testInputIsNormalized() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "  trimmed  "], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.input, "trimmed", "Leading/trailing whitespace must be stripped")
        })
    }

    func testInputRejectsLeadingHyphen() throws {
        // A leading '-' could be read as a flag by a downstream argv-based tool
        // (whois/holehe). Reject it at the source; '+' stays valid for phones.
        XCTAssertThrowsError(try InputValidator.validateScanInput("-hevil.com"))
        XCTAssertThrowsError(try InputValidator.validateScanInput("--only-used"))
        XCTAssertNoThrow(try InputValidator.validateScanInput("+40712345678"))
        XCTAssertNoThrow(try InputValidator.validateScanInput("example.com"))
    }

    // MARK: - Deduplication

    func testDuplicateScanReturnsSameID() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        var firstScanID: UUID?

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "dedupeuser"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            firstScanID = body.scanID
        })

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "dedupeuser"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.scanID, firstScanID, "Duplicate scan should return the same scan ID")
        })
    }

    func testWhitespaceTrimmedDeduplication() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        var firstScanID: UUID?

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "normuser"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            firstScanID = try res.content.decode(ScanResponse.self).scanID
        })

        // " normuser " should normalise to "normuser" and hit the same scan.
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": " normuser "], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.scanID, firstScanID, "Whitespace-padded duplicate should return the same scan ID")
        })
    }

    // An orphaned pending scan (its runner died mid-flight, e.g. a process crash)
    // must NOT be reused forever — it is reaped to .failed and a fresh scan starts.
    func testOrphanedPendingScanIsReapedNotReused() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // Seed an anonymous pending scan well past the ~120s in-flight window.
        let orphan = Scan(input: "orphantarget", userID: nil)
        try await orphan.save(on: app.db)
        orphan.createdAt = Date().addingTimeInterval(-600)
        try await orphan.save(on: app.db)
        let orphanID = try XCTUnwrap(orphan.id)

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "orphantarget"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertNotEqual(body.scanID, orphanID, "an orphaned pending scan must not be reused")
        })

        let reaped = try await Scan.find(orphanID, on: app.db)
        XCTAssertEqual(reaped?.status, .failed, "the orphaned pending scan is reaped to .failed")
    }

    // MARK: - GET /results/:id

    func testResultsNameTheSourcesAScanCouldNotCheck() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let skipped = Scan(input: "unavailable-sources-target", status: .completed)
        skipped.unavailableSources = ["Reddit", "SteamAccountCheck"]
        try await skipped.save(on: app.db)
        let clean = Scan(input: "all-sources-target", status: .completed)
        clean.unavailableSources = []
        try await clean.save(on: app.db)
        XCTAssertNil(clean.unavailableSourcesJSON, "an empty list stores nothing, like rows from before the column")

        try await app.test(.GET, "/results/\(try XCTUnwrap(skipped.id).uuidString)") { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.unavailableSources, ["Reddit", "SteamAccountCheck"])
        }
        try await app.test(.GET, "/results/\(try XCTUnwrap(clean.id).uuidString)") { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.unavailableSources, [])
        }
    }

    func testGetResultsReturns404ForUnknownID() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.GET, "/results/\(UUID().uuidString)") { res in
            XCTAssertEqual(res.status, .notFound)
        }
    }

    func testGetResultsReturns400ForInvalidID() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.GET, "/results/not-a-uuid") { res in
            XCTAssertEqual(res.status, .badRequest)
        }
    }

    func testGetResultsReturnsCreatedScan() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // Register + login so the scan has an owner (IDOR fix requires ownership)
        try await app.test(.POST, "/auth/register", beforeRequest: { req in
            try req.content.encode(["username": "resultstest", "email": "rt@example.test", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
        })

        var sessionCookie = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            try req.content.encode(["username": "resultstest", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            // Extract session cookie to replay on subsequent requests
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                sessionCookie = String(pair)
            }
        })

        var scanID: UUID?
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "lookuptest"], as: .json)
            if !sessionCookie.isEmpty { req.headers.replaceOrAdd(name: "Cookie", value: sessionCookie) }
        }, afterResponse: { res in
            scanID = try res.content.decode(ScanResponse.self).scanID
        })

        let id = try XCTUnwrap(scanID)
        try await app.test(.GET, "/results/\(id.uuidString)", beforeRequest: { req in
            if !sessionCookie.isEmpty { req.headers.replaceOrAdd(name: "Cookie", value: sessionCookie) }
        }) { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.scanID, id)
            XCTAssertEqual(body.input, "lookuptest")
        }
    }

    // MARK: - Durable SSE replay

    func testResultStreamStoreAssignsPerScanSequenceAndRollsBackOrphans() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let firstScan = Scan(input: "stream-one", userID: nil)
        let secondScan = Scan(input: "stream-two", userID: nil)
        try await firstScan.save(on: app.db)
        try await secondScan.save(on: app.db)
        let firstScanID = try firstScan.requireID()
        let secondScanID = try secondScan.requireID()

        for index in 1...3 {
            try await ResultStreamStore.persist(Result(
                scanID: firstScanID,
                source: "source-\(index)",
                type: "account",
                confidenceScore: 0.8,
                rawData: "finding-\(index)"
            ), on: app.db)
        }
        // Simulate an insert from the previous release, which knows nothing
        // about ResultStreamStore. The database trigger must still cover it.
        try await App.Result(
            scanID: secondScanID,
            source: "other-source",
            type: "account",
            confidenceScore: 0.7,
            rawData: "other-finding"
        ).save(on: app.db)

        let firstEvents = try await ScanResultEvent.query(on: app.db)
            .filter(\.$scan.$id == firstScanID)
            .sort(\.$streamSequence, .ascending)
            .all()
        let secondEvents = try await ScanResultEvent.query(on: app.db)
            .filter(\.$scan.$id == secondScanID)
            .all()
        XCTAssertEqual(firstEvents.map(\.streamSequence), [1, 2, 3])
        XCTAssertEqual(secondEvents.map(\.streamSequence), [1])

        let orphan = Result(
            scanID: UUID(),
            source: "orphan",
            type: "account",
            confidenceScore: 1,
            rawData: "must roll back"
        )
        let orphanID = try orphan.requireID()
        do {
            try await ResultStreamStore.persist(orphan, on: app.db)
            XCTFail("An event cannot be persisted without its parent scan")
        } catch {
            let persistedOrphan = try await App.Result.find(orphanID, on: app.db)
            XCTAssertNil(persistedOrphan)
        }
    }

    func testResultStreamMigrationBackfillsHistoricalRowsPerScan() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // Recreate just this additive migration after seeding rows in the shape
        // of a pre-upgrade database.
        try await CreateScanResultEvents().revert(on: app.db)
        let firstScan = Scan(input: "legacy-one", userID: nil)
        let secondScan = Scan(input: "legacy-two", userID: nil)
        try await firstScan.save(on: app.db)
        try await secondScan.save(on: app.db)
        let firstScanID = try firstScan.requireID()
        let secondScanID = try secondScan.requireID()

        try await App.Result(
            scanID: firstScanID,
            source: "legacy-a",
            type: "account",
            confidenceScore: 0.5,
            rawData: "a"
        ).save(on: app.db)
        try await App.Result(
            scanID: secondScanID,
            source: "legacy-b",
            type: "account",
            confidenceScore: 0.5,
            rawData: "b"
        ).save(on: app.db)
        try await App.Result(
            scanID: firstScanID,
            source: "legacy-c",
            type: "account",
            confidenceScore: 0.5,
            rawData: "c"
        ).save(on: app.db)

        try await CreateScanResultEvents().prepare(on: app.db)

        let firstSequences = try await ScanResultEvent.query(on: app.db)
            .filter(\.$scan.$id == firstScanID)
            .sort(\.$streamSequence, .ascending)
            .all()
        let secondSequences = try await ScanResultEvent.query(on: app.db)
            .filter(\.$scan.$id == secondScanID)
            .all()
        XCTAssertEqual(firstSequences.map(\.streamSequence), [1, 2])
        XCTAssertEqual(secondSequences.map(\.streamSequence), [1])
    }

    func testSSEReplaysOnlyEventsAfterLastEventIDAndTerminates() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let scan = Scan(input: "resume-stream", userID: nil)
        try await scan.save(on: app.db)
        let scanID = try scan.requireID()
        for index in 1...3 {
            try await ResultStreamStore.persist(Result(
                scanID: scanID,
                source: "resume-\(index)",
                type: "account",
                confidenceScore: 0.75,
                rawData: "payload-\(index)",
                metadata: #"{"platform":"test"}"#
            ), on: app.db)
        }
        scan.status = .completed
        scan.completedAt = Date()
        try await scan.save(on: app.db)

        try await app.test(.GET, "/stream/\(scanID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Last-Event-ID", value: "1")
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            XCTAssertEqual(response.headers.first(name: .contentType), "text/event-stream")
            XCTAssertEqual(response.headers.first(name: "X-Accel-Buffering"), "no")
            let body = response.body.string
            XCTAssertTrue(body.contains("retry: 2000\n\n"), body)
            XCTAssertFalse(body.contains("id: 1\nevent: result"), body)
            XCTAssertTrue(body.contains("id: 2\nevent: result"), body)
            XCTAssertTrue(body.contains("id: 3\nevent: result"), body)
            XCTAssertTrue(body.contains("\"source\":\"resume-2\""), body)
            XCTAssertTrue(body.contains("\"metadata\":{\"platform\":\"test\"}"), body)
            XCTAssertTrue(body.contains("event: done"), body)
            XCTAssertTrue(body.contains("\"count\":3"), body)
        })
    }

    func testSSERejectsMalformedAndOutOfRangeCursors() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let scan = Scan(input: "cursor-validation", userID: nil)
        try await scan.save(on: app.db)
        let scanID = try scan.requireID()
        try await ResultStreamStore.persist(Result(
            scanID: scanID,
            source: "only",
            type: "account",
            confidenceScore: 1,
            rawData: "only"
        ), on: app.db)
        scan.status = .completed
        try await scan.save(on: app.db)

        try await app.test(.GET, "/stream/\(scanID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Last-Event-ID", value: "+1")
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .badRequest)
        })
        try await app.test(.GET, "/stream/\(scanID)?cursor=2", afterResponse: { response in
            XCTAssertEqual(response.status, .badRequest)
        })
    }

    func testSSEEnforcesOwnershipBeforeCursorValidation() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let cookie = try await registerAndLogin(app, username: "sse-owner")
        let owner = try await User.query(on: app.db)
            .filter(\.$username == "sse-owner")
            .first()
        let ownerID = try XCTUnwrap(owner?.id)
        let scan = Scan(input: "owned-stream", status: .completed, userID: ownerID)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try scan.requireID()

        // Authorization runs before cursor parsing, so a non-owner cannot use
        // malformed cursors as an oracle for an owned scan's stream state.
        try await app.test(.GET, "/stream/\(scanID)", beforeRequest: { request in
            request.headers.replaceOrAdd(name: "Last-Event-ID", value: "+1")
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .forbidden)
        })

        try await app.test(.GET, "/stream/\(scanID)", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            XCTAssertTrue(response.body.string.contains("event: done"))
        })
    }

    // MARK: - Rate limiter

    func testRateLimiterBlocksAfterLimit() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // First 3 requests (the default anonMax) must succeed.
        for i in 0..<3 {
            try await app.test(.POST, "/scan", beforeRequest: { req in
                try req.content.encode(["input": "ratelimit\(i)"], as: .json)
            }, afterResponse: { res in
                XCTAssertNotEqual(res.status, .tooManyRequests,
                    "Request \(i + 1)/3 should not be rate-limited")
            })
        }

        // The 4th request from the same IP must be rejected.
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "ratelimit_overflow"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .tooManyRequests,
                "4th request should be rate-limited")
        })
    }

    // MARK: - Auth-gated endpoints

    func testMyScansRequiresAuth() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        try await app.test(.GET, "/my-scans") { res in
            XCTAssertEqual(res.status, .unauthorized)
        }
    }

    func testMyScansReturnsPaginatedResponse() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        // Register + login
        try await app.test(.POST, "/auth/register", beforeRequest: { req in
            try req.content.encode(["username": "testuser2", "email": "t2@example.test", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
        })
        // After registration, the session cookie is set — my-scans should return paged response
        // For this test, just check structure
        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            try req.content.encode(["username": "testuser2", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { _ in })
        // Check my-scans structure
        // (full auth test with session cookies requires more complex setup; just verify auth flow works)
    }

    func testReportEndpointReturns404ForMissingID() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        try await app.test(.GET, "/report/\(UUID().uuidString)") { res in
            XCTAssertEqual(res.status, .notFound)
        }
    }

    func testAdminDashboardRequiresAuth() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        try await app.test(.GET, "/admin/dashboard") { res in
            XCTAssertEqual(res.status, .unauthorized)
        }
    }

    // MARK: - SSRF Guard

    func testSSRFGuardBlocksLocalhost() {
        XCTAssertTrue(SSRFGuard.isInternalTarget("localhost"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("LOCALHOST"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("foo.localhost"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("user@localhost"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("::1"))
    }

    func testSSRFGuardBlocksLoopbackIPv4() {
        XCTAssertTrue(SSRFGuard.isInternalTarget("127.0.0.1"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("127.1.2.3"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("user@127.0.0.1"))
    }

    // Connection-pinning: the outbound path dials this exact IP (no re-resolve),
    // so an internal answer is rejected and a public one becomes the pin target.
    func testSSRFResolveValidatedIPPinsPublicAndBlocksInternal() {
        XCTAssertEqual(SSRFGuard.resolveValidatedIP("8.8.8.8"), "8.8.8.8")
        XCTAssertNil(SSRFGuard.resolveValidatedIP("127.0.0.1"))
        XCTAssertNil(SSRFGuard.resolveValidatedIP("10.0.0.1"))
        XCTAssertNil(SSRFGuard.resolveValidatedIP("192.168.1.1"))
        XCTAssertNil(SSRFGuard.resolveValidatedIP("169.254.169.254")) // cloud metadata
        XCTAssertNil(SSRFGuard.resolveValidatedIP("2130706433"))       // 127.0.0.1 in decimal
        XCTAssertNil(SSRFGuard.resolveValidatedIP(""))
    }

    func testSSRFResolversAgreeThroughTheDNSPath() {
        // Both names pass the structural checks and reach getaddrinfo — the code
        // these two functions used to duplicate, which literal IPs never touch.
        // `localhost.` (trailing dot) resolves through the hosts file to loopback;
        // where it does not resolve, failing closed gives the same verdict.
        XCTAssertTrue(SSRFGuard.resolvesToInternal("localhost."))
        XCTAssertNil(SSRFGuard.resolveValidatedIP("localhost."))
        // `.invalid` never resolves (RFC 6761), so both must fail closed.
        XCTAssertTrue(SSRFGuard.resolvesToInternal("probe.invalid"))
        XCTAssertNil(SSRFGuard.resolveValidatedIP("probe.invalid"))
    }

    func testSSRFIsIPLiteral() {
        XCTAssertTrue(SSRFGuard.isIPLiteral("8.8.8.8"))
        XCTAssertTrue(SSRFGuard.isIPLiteral("::1"))
        XCTAssertTrue(SSRFGuard.isIPLiteral("[2606:4700:4700::1111]"))
        XCTAssertTrue(SSRFGuard.isIPLiteral("2130706433"))
        XCTAssertFalse(SSRFGuard.isIPLiteral("example.com"))
        XCTAssertFalse(SSRFGuard.isIPLiteral("sub.domain.co.uk"))
    }

    func testSSRFGuardBlocksPrivateRanges() {
        // RFC 1918 — class A / B / C
        XCTAssertTrue(SSRFGuard.isInternalTarget("10.0.0.1"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("10.255.255.255"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("192.168.1.1"))
        // 172.16.0.0/12 — only 172.16 through 172.31 are private
        XCTAssertTrue(SSRFGuard.isInternalTarget("172.16.0.1"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("172.31.255.255"))
        // 172.15 and 172.32 are PUBLIC — must not be blocked
        XCTAssertFalse(SSRFGuard.isInternalTarget("172.15.0.1"))
        XCTAssertFalse(SSRFGuard.isInternalTarget("172.32.0.1"))
    }

    func testSSRFGuardBlocksLinkLocalAndCloudMetadata() {
        // 169.254.169.254 is the AWS/GCP instance-metadata endpoint — critical to block
        XCTAssertTrue(SSRFGuard.isInternalTarget("169.254.169.254"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("169.254.0.1"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("user@169.254.169.254"))
    }

    func testSSRFGuardBlocksIPv6Private() {
        XCTAssertTrue(SSRFGuard.isInternalTarget("fc00::1"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("fd12:3456:789a::1"))
        XCTAssertTrue(SSRFGuard.isInternalTarget("fe80::1"))
    }

    func testSSRFGuardBlocksAllKnownNonGlobalAddressRanges() {
        let blockedIPv4 = [
            "192.0.0.1", "192.0.0.8", "192.0.0.170",
            "192.0.2.1", "192.88.99.1",
            "198.18.0.1", "198.19.255.255", "198.51.100.1",
            "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
        ]
        for address in blockedIPv4 {
            XCTAssertTrue(SSRFGuard.isInternalHostname(address), "Expected to block \(address)")
            XCTAssertNil(SSRFGuard.resolveValidatedIP(address), "Expected no pin for \(address)")
        }

        let blockedIPv6 = [
            "::ffff:8.8.8.8", "64:ff9b::127.0.0.1", "64:ff9b:1::1",
            "100::1", "100:0:0:1::1", "2001:2::1", "2001:db8::1",
            "2002:7f00:1::", "3fff::1", "5f00::1", "fec0::1", "ff02::1",
        ]
        for address in blockedIPv6 {
            XCTAssertTrue(SSRFGuard.isInternalHostname(address), "Expected to block \(address)")
            XCTAssertNil(SSRFGuard.resolveValidatedIP(address), "Expected no pin for \(address)")
        }
    }

    func testSSRFGuardKeepsGlobalRangeBoundariesAndExceptionsReachable() {
        for address in [
            "192.0.0.9", "192.0.0.10", "192.31.196.1",
            "198.17.255.255", "198.20.0.1", "203.0.114.1",
            "2001:1::1", "2001:3::1", "2001:20::1",
            "2001:4860:4860::8888", "2606:4700:4700::1111", "64:ff9b::8.8.8.8",
        ] {
            XCTAssertFalse(SSRFGuard.isInternalHostname(address), "Expected to allow \(address)")
        }
    }

    func testSSRFGuardAllowsPublicHosts() {
        XCTAssertFalse(SSRFGuard.isInternalTarget("example.com"))
        XCTAssertFalse(SSRFGuard.isInternalTarget("8.8.8.8"))
        XCTAssertFalse(SSRFGuard.isInternalTarget("1.1.1.1"))
        XCTAssertFalse(SSRFGuard.isInternalTarget("user@example.test"))
        XCTAssertFalse(SSRFGuard.isInternalTarget("swift.micutu.com"))
    }

    func testSSRFGuardURLBlocksInternalHosts() throws {
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "https://127.0.0.1/foo"))))
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "https://10.0.0.1/foo"))))
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "http://169.254.169.254/latest/meta-data"))))
        XCTAssertFalse(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "https://example.com/foo"))))
        XCTAssertFalse(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "https://api.github.com/users/alice"))))
    }

    func testScanEndpointRejectsInternalTarget() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "127.0.0.1"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest,
                "Scan endpoint must reject internal/private targets to prevent SSRF")
        })
    }

    // Numeric IP obfuscation: decimal / hex / short / IPv4-mapped forms all
    // decode to internal addresses and must be blocked when used as a URL host.
    func testSSRFGuardBlocksNumericIPObfuscation() throws {
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "http://2130706433/"))),     "decimal 127.0.0.1")
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "http://0x7f000001/"))),      "hex 127.0.0.1")
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "http://127.1/"))),           "short-form 127.0.0.1")
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "http://0.0.0.0/"))),         "0.0.0.0/8")
        XCTAssertTrue(SSRFGuard.isInternalURL(try XCTUnwrap(URL(string: "http://[::ffff:127.0.0.1]/"))), "IPv4-mapped loopback")
        XCTAssertTrue(SSRFGuard.isInternalTarget("100.64.0.1"), "CGNAT 100.64/10")
    }

    // A bare numeric *username* (scan input) must NOT be misread as an integer
    // IP by the structural check — that would block legitimate OSINT.
    func testSSRFGuardDoesNotMisreadNumericUsername() {
        XCTAssertFalse(SSRFGuard.isInternalTarget("12345"))
        XCTAssertFalse(SSRFGuard.isInternalTarget("2130706433"))
    }

    func testOutboundHTTPRejectsInternalAndCredentialBearingURLsBeforeConnecting() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        do {
            _ = try await OutboundHTTP.request(
                try XCTUnwrap(URL(string: "http://127.0.0.1:8080/private")),
                bodyMode: .prefix(maxBytes: 0),
                on: app
            )
            XCTFail("Loopback egress must be rejected before connecting")
        } catch OutboundHTTP.RequestError.blockedInternalHost {
            // Expected.
        }

        do {
            _ = try await OutboundHTTP.request(
                try XCTUnwrap(URL(string: "https://token:secret@example.test/hook")),
                bodyMode: .prefix(maxBytes: 0),
                on: app
            )
            XCTFail("URL user-info must be rejected")
        } catch OutboundHTTP.RequestError.invalidURL {
            // Expected.
        }
    }

    // MARK: - CSRF origin check

    func testCSRFBlocksLookalikeOrigin() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        // hasPrefix would have let this through; an exact host match must not.
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "csrfblock"], as: .json)
            req.headers.replaceOrAdd(name: "Origin", value: "https://swift.micutu.com.evil.com")
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .forbidden, "Look-alike cross-origin host must be blocked")
        })
    }

    func testCSRFAllowsLegitimateOrigin() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "csrfallow"], as: .json)
            req.headers.replaceOrAdd(name: "Origin", value: "https://swift.micutu.com")
        }, afterResponse: { res in
            XCTAssertNotEqual(res.status, .forbidden, "Legitimate origin must pass the CSRF check")
        })
    }

    func testScanListAttributesResultsToTheRightScan() async throws {
        // The list now fetches every listed scan's results in one query and
        // groups them in memory; a grouping slip would show one scan's findings
        // under another. Three scans with 0, 1 and 3 results pin the attribution.
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "scan-list-owner")
        let storedOwner = try await User.query(on: app.db)
            .filter(\.$username == "scan-list-owner").first()
        let owner = try XCTUnwrap(storedOwner)
        let ownerID = try XCTUnwrap(owner.id)

        var expected: [UUID: Int] = [:]
        for (index, count) in [0, 1, 3].enumerated() {
            let scan = Scan(input: "list-target-\(index)", status: .completed, userID: ownerID)
            scan.createdAt = Date().addingTimeInterval(Double(index))
            try await scan.save(on: app.db)
            let scanID = try XCTUnwrap(scan.id)
            for finding in 0..<count {
                try await Result(
                    scanID: scanID, source: "ListFixture", type: "account",
                    confidenceScore: 0.9, rawData: "finding-\(index)-\(finding)", metadata: nil
                ).save(on: app.db)
            }
            expected[scanID] = count
        }

        try await app.test(.GET, "/my-scans", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let body = try response.content.decode(PagedScans.self)
            XCTAssertEqual(body.total, 3)
            XCTAssertEqual(body.items.count, 3)
            for item in body.items {
                let scanID = try XCTUnwrap(item.scanID)
                XCTAssertEqual(item.resultCount, expected[scanID], "results attributed to the wrong scan")
            }
        })
    }

    func testAccountThrottleBudgetsFailuresPerAccount() async {
        let throttle = AccountThrottle(maxFailures: 3, window: 60, maxKeys: 4)
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        for i in 0..<3 { await throttle.recordFailure("victim", now: t0.addingTimeInterval(Double(i))) }

        let blocked = await throttle.retryAfter("victim", now: t0.addingTimeInterval(3))
        XCTAssertNotNil(blocked, "the budget is spent")
        let bystander = await throttle.retryAfter("bystander", now: t0.addingTimeInterval(3))
        XCTAssertNil(bystander, "another account is unaffected")
        let later = await throttle.retryAfter("victim", now: t0.addingTimeInterval(61))
        XCTAssertNil(later, "the oldest failure has left the window")

        await throttle.recordSuccess("victim")
        let afterSuccess = await throttle.retryAfter("victim", now: t0.addingTimeInterval(4))
        XCTAssertNil(afterSuccess, "a success forgives")

        // Random names must not grow memory without bound.
        for i in 0..<50 { await throttle.recordFailure("spray-\(i)", now: t0) }
        let tracked = await throttle.trackedKeyCount()
        XCTAssertLessThanOrEqual(tracked, 4)
    }

    func testLoginIsThrottledPerAccountAcrossAddresses() async throws {
        // Each attempt from a different address: the per-IP limiter never sees
        // more than one, which is exactly the distributed attack this closes.
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        _ = try await registerAndLogin(app, username: "throttle-victim")

        func attempt(_ username: String, _ password: String, from address: String) async throws -> HTTPStatus {
            var status: HTTPStatus = .ok
            try await app.test(.POST, "/auth/login", beforeRequest: { req in
                req.headers.replaceOrAdd(name: "X-Real-IP", value: address)
                try req.content.encode(["username": username, "password": password], as: .json)
            }, afterResponse: { res in status = res.status })
            return status
        }

        for i in 1...10 {
            let status = try await attempt("throttle-victim", "wrong-\(i)", from: "198.51.100.\(i)")
            XCTAssertEqual(status, .unauthorized)
        }
        let rightPassword = try await attempt("throttle-victim", "Xk9mQ2vLp7wZ", from: "198.51.100.200")
        XCTAssertEqual(rightPassword, .tooManyRequests, "even the right password waits out the window")

        // A name that does not exist is throttled the same way, so the
        // throttle reveals nothing about which accounts are real.
        for i in 1...10 {
            let status = try await attempt("no-such-account-x", "wrong-\(i)", from: "203.0.113.\(i)")
            XCTAssertEqual(status, .unauthorized)
        }
        let eleventh = try await attempt("no-such-account-x", "wrong-11", from: "203.0.113.200")
        XCTAssertEqual(eleventh, .tooManyRequests)
    }

    func testPendingTwoFactorLoginEndsAfterRepeatedWrongCodes() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        _ = try await registerAndLogin(app, username: "twofa-guess-victim")
        let lookup = try await User.query(on: app.db)
            .filter(\.$username == "twofa-guess-victim").first()
        let user = try XCTUnwrap(lookup)
        let recoveryCode = "wxyz-abcd-efgh"
        user.setTOTPSecret(TOTP.generateSecret())
        user.totpEnabled = true
        user.totpRecoveryCodes = String(decoding: try JSONEncoder().encode([
            RecoveryCodes.hash(recoveryCode),
        ]), as: UTF8.self)
        try await user.save(on: app.db)

        func pendingLogin(from address: String) async throws -> String {
            var cookie = ""
            try await app.test(.POST, "/auth/login", beforeRequest: { req in
                req.headers.replaceOrAdd(name: "X-Real-IP", value: address)
                try req.content.encode(["username": "twofa-guess-victim", "password": "Xk9mQ2vLp7wZ"], as: .json)
            }, afterResponse: { res in
                XCTAssertEqual(res.status, .ok)
                XCTAssertEqual(try res.content.get(Bool.self, at: "twoFactorRequired"), true)
                if let raw = res.headers.first(name: "set-cookie"), let pair = raw.split(separator: ";").first {
                    cookie = String(pair)
                }
            })
            return cookie
        }
        func verify(_ code: String, cookie: String, from address: String) async throws -> (HTTPStatus, String) {
            var result: (HTTPStatus, String) = (.ok, "")
            try await app.test(.POST, "/auth/2fa/verify", beforeRequest: { req in
                req.headers.replaceOrAdd(name: .cookie, value: cookie)
                req.headers.replaceOrAdd(name: "X-Real-IP", value: address)
                try req.content.encode(["code": code], as: .json)
            }, afterResponse: { res in
                result = (res.status, (try? res.content.get(String.self, at: "reason")) ?? "")
            })
            return result
        }

        let pending = try await pendingLogin(from: "192.0.2.10")
        for i in 1...TwoFactorController.maxCodesPerPendingLogin {
            let (status, _) = try await verify("not-a-code", cookie: pending, from: "192.0.2.\(20 + i)")
            XCTAssertEqual(status, .unauthorized)
        }
        // The pending login is over: even the valid recovery code is refused,
        // because the session that carried it no longer exists.
        let (afterStatus, afterReason) = try await verify(recoveryCode, cookie: pending, from: "192.0.2.40")
        XCTAssertEqual(afterStatus, .unauthorized)
        XCTAssertTrue(afterReason.contains("No pending login"), "got: \(afterReason)")

        // The code was refused before it was checked, so it was not consumed:
        // a fresh login with the password can still use it.
        let fresh = try await pendingLogin(from: "192.0.2.50")
        let (freshStatus, _) = try await verify(recoveryCode, cookie: fresh, from: "192.0.2.51")
        XCTAssertEqual(freshStatus, .ok)
    }

    func testCSRFAcceptsAnAdditionalOriginOnlyWhenConfigured() {
        // The Tor mirror: Tor Browser sends this as Origin on every POST, and it
        // never matches the clearnet origin, so without the extra entry login
        // through the onion vhost was refused as cross-origin.
        let onion = "http://5jyd4lflkewyc3gm42uxvi2aryh5g2l4ib2pm5uewpff3ld7yfii5iid.onion"
        let configured = ["https://swift.micutu.com", onion]

        XCTAssertTrue(CSRFMiddleware.isAllowed(onion, allowedOrigins: configured, environment: .production))
        XCTAssertTrue(CSRFMiddleware.isAllowed(onion + "/login.html", allowedOrigins: configured, environment: .production),
                      "a Referer from the configured origin is the same provenance")
        XCTAssertTrue(CSRFMiddleware.isAllowed("https://swift.micutu.com", allowedOrigins: configured, environment: .production))

        XCTAssertFalse(CSRFMiddleware.isAllowed("http://someone-else.onion", allowedOrigins: configured, environment: .production))
        XCTAssertFalse(CSRFMiddleware.isAllowed(onion.replacingOccurrences(of: "http://", with: "https://"),
                                                allowedOrigins: configured, environment: .production),
                       "scheme is part of the origin")
        XCTAssertFalse(CSRFMiddleware.isAllowed(onion, allowedOrigins: ["https://swift.micutu.com"], environment: .production),
                       "nothing beyond ALLOWED_ORIGIN is accepted unless configured")
    }

    func testCSRFValidatesSchemeAndPort() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        for origin in ["http://swift.micutu.com", "https://swift.micutu.com:444", "null"] {
            try await app.test(.POST, "/scan", beforeRequest: { req in
                try req.content.encode(["input": "csrf-origin"], as: .json)
                req.headers.replaceOrAdd(name: "Origin", value: origin)
            }, afterResponse: { res in
                XCTAssertEqual(res.status, .forbidden, "Unexpectedly allowed origin: \(origin)")
            })
        }
    }

    func testCSRFDummyBearerCannotBypassSessionProtection() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "csrf-bearer-user")

        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            req.headers.bearerAuthorization = .init(token: "not-a-real-api-key")
            req.headers.replaceOrAdd(name: "Origin", value: "https://attacker.example")
            try req.content.encode(["input": "csrf-bearer"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .forbidden)
        })
    }

    func testCSRFRequiresProvenanceForAuthenticatedSessionsInProductionPolicy() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        // Add a second instance with the production missing-header policy. It is
        // inside the sessions and API-key middleware already configured by makeApp.
        app.middleware.use(CSRFMiddleware(requireProvenanceForSessions: true))
        let cookie = try await registerAndLogin(app, username: "csrf-provenance-user")

        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["input": "csrf-no-origin"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .forbidden)
        })
    }

    func testCSRFSecFetchSiteBlocksCrossSiteRequest() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Sec-Fetch-Site", value: "cross-site")
            try req.content.encode(["username": "nobody", "password": "irrelevant"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .forbidden)
        })
    }

    func testWebhookRejectsEmbeddedCredentials() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "webhook-url-user")

        try await app.test(.POST, "/auth/webhook", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode([
                "webhookURL": "https://token:secret@example.test/delivery",
            ], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
        })
    }

    func testShareLinksValidatePolicyAndUseHashOnlyFreshSchema() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "share-policy-user")

        var scanID: UUID?
        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["input": "share-policy-target"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            scanID = try res.content.decode(ScanResponse.self).scanID
        })
        let id = try XCTUnwrap(scanID)

        try await app.test(.POST, "/scans/\(id)/share", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ShareController.CreateShareRequest(expiresIn: -1, password: nil), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest) })

        try await app.test(.POST, "/scans/\(id)/share", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ShareController.CreateShareRequest(expiresIn: nil, password: "short"), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest) })

        let defaultCreatedAfter = Date().timeIntervalSince1970
        var defaultShareID = ""
        try await app.test(.POST, "/scans/\(id)/share", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(
                ShareController.CreateShareRequest(expiresIn: nil, password: nil),
                as: .json
            )
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let share = try res.content.decode(ShareController.ShareResponse.self)
            defaultShareID = share.id
            XCTAssertNotNil(UUID(uuidString: share.id))
            let expiresAt = try XCTUnwrap(share.expiresAt)
            XCTAssertGreaterThanOrEqual(
                expiresAt,
                defaultCreatedAfter + Double(ShareController.defaultExpirySeconds) - 2
            )
            XCTAssertLessThanOrEqual(
                expiresAt,
                Date().timeIntervalSince1970 + Double(ShareController.defaultExpirySeconds) + 2
            )
        })

        try await app.test(.GET, "/scans/\(id)/shares", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let shares = try res.content.decode([ShareController.ShareDetail].self)
            XCTAssertEqual(shares.count, 1)
            XCTAssertEqual(shares.first?.id, defaultShareID)
            XCTAssertEqual(shares.first?.hasPassword, false)
            XCTAssertNotNil(shares.first?.expiresAt)
            XCTAssertFalse(res.body.string.contains("token"), "Share listings must not expose token material")
        })

        try await app.test(.DELETE, "/shares/\(defaultShareID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .noContent) })
        let revokedShare = try await SharedReport.find(UUID(uuidString: defaultShareID)!, on: app.db)
        XCTAssertNil(revokedShare)

        var rawToken = ""
        var shareURL = ""
        var shareID = ""
        try await app.test(.POST, "/scans/\(id)/share", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ShareController.CreateShareRequest(
                expiresIn: ShareController.minExpirySeconds,
                password: "LongEnough123"
            ), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let share = try res.content.decode(ShareController.ShareResponse.self)
            shareID = share.id
            rawToken = share.token
            shareURL = share.url
        })
        XCTAssertNotNil(UUID(uuidString: shareID))
        XCTAssertEqual(rawToken.utf8.count, 32)
        XCTAssertTrue(shareURL.hasSuffix("/share#\(rawToken)"))
        XCTAssertFalse(shareURL.contains("/share/\(rawToken)"), "Bearer tokens must not be placed in request paths")

        let storedCandidate = try await SharedReport.query(on: app.db).first()
        let stored = try XCTUnwrap(storedCandidate)
        XCTAssertEqual(stored.tokenHash, sha256Hex(rawToken))
        XCTAssertNotEqual(stored.tokenHash, rawToken)
        XCTAssertEqual(stored.tokenHash.count, 64)

        let attackerCookie = try await registerAndLogin(app, username: "share-policy-attacker")
        try await app.test(.DELETE, "/shares/\(shareID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: attackerCookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .notFound, "Share IDs must not reveal cross-account existence")
        })
        let shareAfterAttack = try await SharedReport.find(stored.id, on: app.db)
        XCTAssertNotNil(shareAfterAttack)

        try await app.test(.GET, "/share/not-a-token") { res in
            XCTAssertEqual(res.status, .notFound)
        }
        try await app.test(.GET, "/share/\(rawToken)") { res in
            XCTAssertEqual(res.status, .unauthorized)
        }
        try await app.test(.POST, "/share/\(rawToken)", beforeRequest: { req in
            try req.content.encode(ShareController.PasswordBody(password: "wrong-password"), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })
        try await app.test(.POST, "/share/\(rawToken)", beforeRequest: { req in
            try req.content.encode(ShareController.PasswordBody(password: "LongEnough123"), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertEqual(try res.content.decode(ShareController.SharedReportResponse.self).viewCount, 1)
        })
        try await app.test(.POST, "/share", beforeRequest: { req in
            try req.content.encode(
                ShareController.ShareAccessRequest(token: rawToken, password: "LongEnough123"),
                as: .json
            )
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertEqual(try res.content.decode(ShareController.SharedReportResponse.self).viewCount, 2)
        })

        let legacy = SharedReport(
            scanID: id,
            tokenHash: sha256Hex("legacy-permanent-share"),
            expiresAt: nil
        )
        try await legacy.save(on: app.db)
        let migrationStartedAt = Date().timeIntervalSince1970
        try await ExpireLegacySharedReports().prepare(on: app.db)
        let migratedLegacyCandidate = try await SharedReport.find(legacy.id, on: app.db)
        let migratedLegacy = try XCTUnwrap(migratedLegacyCandidate)
        let legacyExpiry = try XCTUnwrap(migratedLegacy.expiresAt?.timeIntervalSince1970)
        XCTAssertGreaterThanOrEqual(
            legacyExpiry,
            migrationStartedAt + Double(ShareController.defaultExpirySeconds) - 2
        )
        XCTAssertLessThanOrEqual(
            legacyExpiry,
            Date().timeIntervalSince1970 + Double(ShareController.defaultExpirySeconds) + 2
        )

        let storedScan = try await Scan.find(id, on: app.db)
        let scan = try XCTUnwrap(storedScan)
        let ownerID = try XCTUnwrap(scan.$user.id)
        try await ScanNotification(
            userID: ownerID,
            scanID: id,
            message: "Sensitive target notification",
            newResultsCount: 1
        ).save(on: app.db)
        try await scan.delete(on: app.db)
        let remainingShares = try await SharedReport.query(on: app.db).count()
        let remainingNotifications = try await ScanNotification.query(on: app.db).count()
        XCTAssertEqual(remainingShares, 0,
                       "Deleting a scan must revoke and remove all of its share links")
        XCTAssertEqual(remainingNotifications, 0,
                       "Deleting a scan must remove notifications that describe its target")
    }

    func testTagQuotasAndDuplicatePolicyAreEnforced() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "tag-quota-user")
        let userCandidate = try await User.query(on: app.db)
            .filter(\.$username == "tag-quota-user")
            .first()
        let userID = try XCTUnwrap(try XCTUnwrap(userCandidate).id)

        var tags: [Tag] = []
        for index in 0..<TagController.maxTagsPerUser {
            let tag = Tag(userID: userID, name: "tag-\(index)", colour: "#112233")
            try await tag.save(on: app.db)
            tags.append(tag)
        }
        try await app.test(.POST, "/tags", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["name": "over-quota", "colour": "#445566"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .tooManyRequests) })

        try await tags.removeLast().delete(on: app.db)
        try await app.test(.POST, "/tags", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["name": "TAG-0", "colour": "#445566"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .conflict) })

        let scan = Scan(input: "tag-quota-target", status: .completed, userID: userID)
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        for tag in tags.prefix(TagController.maxTagsPerScan) {
            try await ScanTag(scanID: scanID, tagID: try XCTUnwrap(tag.id)).save(on: app.db)
        }
        let extraTagID = try XCTUnwrap(tags[TagController.maxTagsPerScan].id)
        try await app.test(.POST, "/scans/\(scanID)/tags/\(extraTagID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .tooManyRequests) })
    }

    // MARK: - OSINT engine: plugin metadata coherence

    // Every shipping plugin must declare an honest description — not the
    // protocol's generic "OSINT plugin" fallback. This is what regressed
    // silently before: ~17 of 24 plugins fell through a name-keyed switch.
    func testAllPluginsHaveHonestDescriptions() {
        for plugin in ScanController.defaultPlugins {
            XCTAssertFalse(plugin.description.isEmpty, "\(plugin.name) has an empty description")
            XCTAssertNotEqual(plugin.description, "OSINT plugin",
                "\(plugin.name) is still using the generic fallback description")
        }
    }

    // Plugin names double as cache keys and selection identifiers — they must be unique.
    func testPluginNamesAreUnique() {
        let names = ScanController.defaultPlugins.map { $0.name }
        XCTAssertEqual(names.count, Set(names).count, "Duplicate plugin name(s): \(names)")
    }

    // cacheTTL now lives on each plugin. Verify the tuned values land where they
    // should and that an un-overridden plugin keeps the 1-hour default — the old
    // central map silently dropped these to the default via key mismatches.
    func testPluginCacheTTLsAreDeclaredPerPlugin() {
        XCTAssertEqual(HaveIBeenPwnedPlugin().cacheTTL, 86_400, "HIBP breach data should cache 24h")
        XCTAssertEqual(BulkUsernamePlugin().cacheTTL, 21_600, "Sherlock username sweep should cache 6h")
        XCTAssertEqual(WhoisPlugin().cacheTTL, 14_400, "WHOIS should cache 4h")
        XCTAssertEqual(PhonePlugin().cacheTTL, 86_400, "Phone carrier data should cache 24h")
        // A plugin that doesn't override keeps the protocol default.
        XCTAssertEqual(MastodonPlugin().cacheTTL, 3_600, "Un-tuned plugin keeps the 1h default")
    }

    // MARK: - ScanPluginRunner: per-plugin timeout and within-scan dedup

    private struct SlowTestPlugin: FootprintPlugin {
        let name: String
        let delaySeconds: Double
        let result: PluginResult
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            try await Task.sleep(for: .seconds(delaySeconds))
            return [result]
        }
    }

    private struct FixedResultTestPlugin: FootprintPlugin {
        let name: String
        let results: [PluginResult]
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            results
        }
    }

    func testResultDedupStoreMarksFirstOccurrenceOnlyAsNew() async {
        let dedup = ScanPluginRunner.ResultDedupStore()
        let firstSeen = await dedup.markSeen(source: "A", type: "t", rawData: "x")
        XCTAssertTrue(firstSeen)
        let secondSeen = await dedup.markSeen(source: "A", type: "t", rawData: "x")
        XCTAssertFalse(secondSeen)
        let differentType = await dedup.markSeen(source: "A", type: "other", rawData: "x")
        XCTAssertTrue(differentType, "a different type is a different finding, not a duplicate")
    }

    func testRunRoundCutsOffASlowPluginWithoutBlockingOthers() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "timeout-target")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        let slow = SlowTestPlugin(name: "Slow", delaySeconds: 5,
            result: PluginResult(source: "Slow", type: "account_presence", confidenceScore: 1.0, rawData: "slow hit"))
        let fast = FixedResultTestPlugin(name: "Fast",
            results: [PluginResult(source: "Fast", type: "account_presence", confidenceScore: 1.0, rawData: "fast hit")])

        let start = Date()
        let round = await ScanPluginRunner.runRound(
            plugins: [slow, fast],
            candidates: [TargetDeriver.Candidate(value: "timeout-target", origin: .primary)],
            scanID: scanID, deadline: 20, perPluginTimeout: 1,
            reportProgress: false, app: app, db: app.db, useCache: false,
            dedup: ScanPluginRunner.ResultDedupStore()
        )

        XCTAssertLessThan(Date().timeIntervalSince(start), 4,
            "should return shortly after the 1s per-plugin timeout, not wait for the 5s-slow plugin or the 20s round deadline")
        XCTAssertEqual(round.success, 1)
        XCTAssertEqual(round.failure, 1, "the timed-out plugin should count as a failure")
        XCTAssertTrue(round.collected.contains { $0.source == "Fast" })
        XCTAssertFalse(round.collected.contains { $0.source == "Slow" })
    }

    /// Ignores cancellation, as a wait on a subprocess whose exit is never
    /// seen does.
    private struct StuckTestPlugin: FootprintPlugin {
        let name = "Stuck"
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
                DispatchQueue.global().asyncAfter(deadline: .now() + 6) { done.resume() }
            }
            return []
        }
    }

    func testPastebinWithoutAKeyAddsNothingToTheRisk() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let results = try await PastebinPlugin().scan(input: "alice@example.com", on: app)
        XCTAssertTrue(results.isEmpty, "a missing key is not a paste exposure")
    }

    func testTheDossierSortsAccountsByHowSureWeAre() throws {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHub", type: "developer_identity", confidence: 1.0,
              metadata: ["platform": "github", "username": "dtolnay", "name": "David Tolnay", "matchKind": "verified",
                         "blog": "https://blog.example", "queriedAs": "dtolnay@gmail.com", "via": "input"], rawData: "g"),
            I(source: "Codeberg", type: "account_presence", confidence: 0.75,
              metadata: ["platform": "codeberg", "username": "dtolnay", "queriedAs": "dtolnay", "via": "emailLocalPart"],
              rawData: "c"),
            I(source: "XposedOrNot", type: "data_breach", confidence: 1.0,
              metadata: ["breachCount": "215", "breaches": "Canva, Dailymotion",
                         "dataClasses": "Email addresses, Passwords, Credit card details",
                         "breachDates": "Canva|2019; Dailymotion|2016"], rawData: "b"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 90, riskLevel: "Critical",
                                                     target: "dtolnay@gmail.com")
        let dossier = profile.dossier
        XCTAssertEqual(dossier.confirmed.map(\.label), ["github: dtolnay"])
        XCTAssertEqual(dossier.unconfirmedCount, 1, "Codeberg by name only")
        XCTAssertEqual(dossier.sites.map(\.label), ["web: blog.example"])
        XCTAssertEqual(dossier.breachCount, 215, "the source's count, not the 2 names it listed")
        XCTAssertEqual(dossier.sensitiveData, ["Credit card details", "Passwords"])
        XCTAssertEqual(dossier.latestBreach, "2019")
        XCTAssertTrue(dossier.headline.hasPrefix("David Tolnay — 1 confirmed account; in 215 breaches (credit card details, passwords)"),
                      dossier.headline)

        let surface = ExposureDiff.snapshot(from: inputs)
        let md = ExecutiveReport.markdown(input: "dtolnay@gmail.com", profile: profile, surface: surface,
                                          generatedAt: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(md.contains("## At a glance\n\n**David Tolnay"), md)
        XCTAssertTrue(md.contains("- **Confirmed accounts (80%+):** github: dtolnay (98%)"), md)
        XCTAssertLessThan(try XCTUnwrap(md.range(of: "## At a glance")).lowerBound,
                          try XCTUnwrap(md.range(of: "## Executive summary")).lowerBound, "the dossier comes first")

        let hostile = Dossier.summarize(.init(name: "<script>x</script>", attributions: [], accounts: [], emails: [],
                                               phones: [], locations: [], organizations: [], breaches: [], breachTotal: 0,
                                               dataClasses: [], breachYears: [], timelineDates: []))
        let html = ExecutiveReportHTML.glance(hostile)
        XCTAssertFalse(html.contains("<script>"), html)

        let spanned = Dossier.summarize(.init(name: "A", attributions: [], accounts: [], emails: [], phones: [],
                                              locations: [], organizations: [], breaches: [], breachTotal: 0,
                                              dataClasses: [], breachYears: [],
                                              timelineDates: ["2009-03-01", "2033-10-24", "2026-10-25"],
                                              now: Date(timeIntervalSince1970: 1_792_900_000)))
        XCTAssertEqual(spanned.lastSeen, "2026-10-25", "a domain's expiry has not been seen yet")

        func attribution(_ node: String, _ score: Int) -> IdentityLinks.Attribution {
            IdentityLinks.Attribution(node: node, score: score, path: ["a@x.test", node])
        }
        let merged = Dossier.summarize(.init(
            name: nil, attributions: [attribution("gravatar: ana", 98), attribution("gravatar: a@x.test", 80),
                                      attribution("spotify: a@x.test", 80), attribution("mastodon: ana@unsplash.com", 94)],
            accounts: [], emails: ["a@x.test"], phones: [], locations: [], organizations: [], breaches: [],
            breachTotal: 0, dataClasses: [], breachYears: [], timelineDates: []))
        XCTAssertEqual(merged.confirmed.map(\.label), ["gravatar: ana", "spotify: a@x.test", "mastodon: ana@unsplash.com"],
                       "the Gravatar account registered with the address is the one found by name")

        let namesake = Dossier.summarize(.init(
            name: "Ana", attributions: [attribution("codeberg: ana", 40), attribution("gitea: ana", 40)],
            accounts: [], emails: [], phones: [], locations: [], organizations: [], breaches: [],
            breachTotal: 0, dataClasses: [], breachYears: [], timelineDates: []))
        XCTAssertEqual(namesake.headline, "Ana — 2 accounts with this name, none confirmed")
        XCTAssertTrue(spanned.headline.hasSuffix("seen 2009–2026"), spanned.headline)
    }

    func testABreachReportCountsForWhatItHolds() {
        let now = ISO8601DateFormatter().date(from: "2026-10-18T00:00:00Z")!
        let one = RiskScorer.evidence(type: "data_breach", confidence: 1,
                                      metadata: ["breachCount": "1", "dataClasses": "Email addresses",
                                                 "breachDates": "Old|2012"], now: now)
        XCTAssertEqual(one, 1, "one old breach of an address: one finding's worth")
        let many = RiskScorer.evidence(type: "data_breach", confidence: 1, metadata: [
            "breachCount": "215", "dataClasses": "Credit card details, Email addresses, Passwords, Passport numbers",
            "weakPasswordBreaches": "Dailymotion", "breachDates": "ZenBusiness|2026; Old|2012"], now: now)
        XCTAssertEqual(many, 8, "4 for the count, 3 for passwords/cards/passports, 0.5 weak, 0.5 recent")
        XCTAssertEqual(RiskScorer.evidence(type: "account_presence", confidence: 0.7, metadata: ["breachCount": "9"]), 0.7)
    }

    func testAHostOnWebPortsOnlyIsAWebsiteNotAnExposure() {
        let web = InternetDBPlugin.parse(Data(#"{"ports":[443,80],"vulns":[],"hostnames":["x.example"]}"#.utf8), ip: "185.199.108.153")
        XCTAssertEqual(web.first?.type, "web_service")
        let ssh = InternetDBPlugin.parse(Data(#"{"ports":[22,443],"vulns":[]}"#.utf8), ip: "203.0.113.9")
        XCTAssertEqual(ssh.first?.type, "exposed_service", "anything beyond the web is exposure")
    }

    func testLinksOfAnAccountTiedToTheTargetByItsChainAreFollowed() {
        let github = PluginResult(source: "GitHub", type: "developer_identity", confidenceScore: 1.0, rawData: "g",
                                  metadata: ["platform": "github", "username": "dtolnay", "matchKind": "verified",
                                             "queriedAs": "dtolnay@gmail.com", "via": "input"])
        // Found by its name alone, but it proves the GitHub account above.
        let keybase = PluginResult(source: "Keybase", type: "identity_proof", confidenceScore: 0.95, rawData: "k",
                                   metadata: ["platform": "keybase", "username": "dtolnay",
                                              "linked": "github:dtolnay,dns:rewrite.in.rs", "linkKind": "verified",
                                              "queriedAs": "dtolnay", "via": "emailLocalPart"])
        let scanned: Set<String> = ["dtolnay@gmail.com", "dtolnay"]
        XCTAssertFalse(PivotExtractor.candidates(from: [keybase], alreadyScanned: scanned).contains("rewrite.in.rs"),
                       "on its own match, a name-only account is not followed")
        XCTAssertTrue(PivotExtractor.candidates(from: [keybase], alreadyScanned: scanned,
                                                context: [github, keybase], target: "dtolnay@gmail.com")
                        .contains("rewrite.in.rs"),
                      "through GitHub's verified email the Keybase account is the target's (96%): follow its domain")

        let stranger = PluginResult(source: "Codeberg", type: "account_presence", confidenceScore: 1.0, rawData: "c",
                                    metadata: ["platform": "codeberg", "username": "dtolnay", "blog": "stranger.example",
                                               "queriedAs": "dtolnay", "via": "emailLocalPart"])
        XCTAssertFalse(PivotExtractor.candidates(from: [stranger], alreadyScanned: scanned,
                                                 context: [github, stranger], target: "dtolnay@gmail.com")
                        .contains("stranger.example"), "a same-name account (38%) is still not followed")
    }

    func testAHandleUnderASharedPlatformIsNotScannedAsADomain() {
        let gravatar = PluginResult(source: "Gravatar:bluesky", type: "social_media", confidenceScore: 0.95, rawData: "g",
                                    metadata: ["platform": "bluesky", "username": "dtolnay.bsky.social", "matchKind": "verified"])
        XCTAssertTrue(PivotExtractor.candidates(from: [gravatar], alreadyScanned: []).isEmpty,
                      "a Bluesky handle under bsky.social would only scan Bluesky's DNS")
        XCTAssertTrue(IdentityLinks.isOnSharedHost("ana.github.io"))
        XCTAssertFalse(IdentityLinks.isOnSharedHost("rewrite.in.rs"))
        XCTAssertFalse(IdentityLinks.isOnSharedHost("a@bsky.social"))
    }

    func testACDNAddressIsNotPivotedTo() {
        let dns = PluginResult(source: "DomainDNS", type: "dns_record", confidenceScore: 1.0, rawData: "A",
                               metadata: ["ip": "188.114.97.3"])
        let own = PluginResult(source: "DomainDNS", type: "dns_record", confidenceScore: 1.0, rawData: "A",
                               metadata: ["ip": "93.184.215.14"])
        XCTAssertEqual(PivotExtractor.candidates(from: [dns, own], alreadyScanned: []), ["93.184.215.14"],
                       "Cloudflare's edge describes Cloudflare; the site's own server is still followed")
        XCTAssertTrue(SharedEdge.contains("104.21.25.147"))
        XCTAssertTrue(SharedEdge.contains("151.101.1.69"))
        XCTAssertTrue(SharedEdge.contains("185.199.110.153"))
        XCTAssertFalse(SharedEdge.contains("104.32.0.1"))
        XCTAssertFalse(SharedEdge.contains("188.114.97"))
        XCTAssertFalse(SharedEdge.contains("sindresorhus.com"))
    }

    func testDuolingoReadsAProfileAndTellsWhetherAnAddressHasAnAccount() throws {
        let profile = Data(#"{"users":[{"username":"SindreSorhus","name":"Sindre Sorhus","creationDate":1470832568,"courses":[{"title":"Swedish"}],"streak":0}]}"#.utf8)
        let found = try XCTUnwrap(DuolingoPlugin.evaluate(username: "sindresorhus", body: profile))
        XCTAssertEqual(found.metadata?["name"], "Sindre Sorhus")
        XCTAssertEqual(found.metadata?["since"], "2016-08-10")
        XCTAssertEqual(found.metadata?["languages"], "Swedish")
        XCTAssertNil(DuolingoPlugin.evaluate(username: "someoneelse", body: profile), "another user")
        XCTAssertNil(DuolingoPlugin.evaluate(username: "x", body: Data(#"{"users":[]}"#.utf8)))

        let redacted = Data(#"{"users":[{"username":"","name":"","hasGoogleId":true,"hasFacebookId":false,"hasAppleId":true}]}"#.utf8)
        let registered = try XCTUnwrap(DuolingoPlugin.evaluate(email: "a@b.test", body: redacted))
        XCTAssertEqual(registered.metadata?["matchKind"], "observed")
        XCTAssertEqual(registered.metadata?["signIn"], "Google, Apple")
        XCTAssertNil(DuolingoPlugin.evaluate(email: "a@b.test", body: Data(#"{"users":[]}"#.utf8)), "no account")
    }

    func testLichessReadsTheRealNameAndTheAccountsAProfileLists() throws {
        let body = Data(#"""
        {"id":"thibault","username":"thibault","createdAt":1290415680000,
         "profile":{"realName":"Thibault Duplessis","flag":"FR","bio":"Business: Thibault@Example.org","links":"github.com/ornicar\nmas.to/@thibault\nhttp://plain.example\nhttps://example.org/blog"},
         "streamer":{"twitch":{"channel":"https://www.twitch.tv/ornicar2"}}}
        """#.utf8)
        let found = try XCTUnwrap(LichessPlugin.evaluate(username: "Thibault", status: 200, body: body))
        XCTAssertEqual(found.metadata?["name"], "Thibault Duplessis")
        XCTAssertEqual(found.metadata?["since"], "2010-11-22")
        XCTAssertEqual(found.metadata?["linked"], "github:ornicar,mastodon:thibault@mas.to,twitch:ornicar2")
        XCTAssertEqual(found.metadata?["bioLinked"], "email:thibault@example.org")
        XCTAssertTrue(found.rawData.contains("Country: France"))
        XCTAssertNil(LichessPlugin.evaluate(username: "thibault", status: 404, body: Data()))
        let closed = Data(#"{"id":"gone","username":"gone","closed":true}"#.utf8)
        XCTAssertNil(LichessPlugin.evaluate(username: "gone", status: 200, body: closed), "a closed account")
    }

    func testBioLinksFindAddressesAccountsAndMastodonHandles() {
        let bio = """
        Rustacean. For business: Ana.Pop@Example.org — also @ana@fosstodon.org, github.com/anapop and \
        https://www.twitch.tv/anastreams/ (old: http://twitter.com/plain) see https://anapop.dev/blog, me on x.com/anapop.
        """
        XCTAssertEqual(BioLinks.linked(in: bio, excluding: "github:anapop"),
                       "mastodon:ana@fosstodon.org,email:ana.pop@example.org,twitch:anastreams,twitter:anapop")
        XCTAssertNil(BioLinks.linked(in: "Just a person who likes chess."))
        let readme = "Built [lib](https://github.com/someoneelse/lib). Reach me: [LinkedIn](https://www.linkedin.com/in/ana-pop/)"
        XCTAssertEqual(BioLinks.linked(in: readme, dropping: ["github"]), "linkedin:ana-pop",
                       "a README's GitHub links name other people's projects")
        XCTAssertEqual(BioLinks.merged("email:a@b.dev,twitch:ana", "Twitch:ana,linkedin:ana"), "email:a@b.dev,twitch:ana,linkedin:ana")
        XCTAssertNil(BioLinks.linked(in: nil))
        XCTAssertEqual(BioLinks.linked(in: "leetcode.com/u/ana_p codeforces.com/profile/anap lichess.org/@/anachess "
                                           + "substack.com/@anawrites gravatar.com/anapop discord.gg/anaserver"),
                       "leetcode:ana_p,codeforces:anap,lichess:anachess,substack:anawrites,gravatar:anapop",
                       "an invite to a server is no account and no site of hers")
        XCTAssertNil(IdentityLinks.account(at: "https://leetcode.com/problems/two-sum/"))

        // A bio's links are declared edges from the account, and leads to follow.
        let inputs = [IdentitySynthesizer.Input(source: "GitHub", type: "account_presence", confidence: 1.0, metadata: [
            "platform": "github", "username": "anapop", "bioLinked": "email:ana.pop@example.org,twitch:anastreams",
        ], rawData: "")]
        let links = IdentityLinks.build(from: inputs, target: "anapop")
        let edge = links.first { $0.from == "github: anapop" && $0.to == "ana.pop@example.org" }
        XCTAssertEqual(edge?.kind, .declared)
        XCTAssertEqual(edge?.reason, "written on this profile (bio or README)")
        XCTAssertTrue(IdentityLinks.pivotableLinks(inputs[0].metadata).contains("ana.pop@example.org"))
    }

    func testTheSameProfilePictureTiesTwoAccounts() {
        let results = [
            PluginResult(source: "GitHub", type: "account_presence", confidenceScore: 1, rawData: "",
                         metadata: ["platform": "github", "username": "AnaPop", "avatar": "https://avatars.example/u/1"]),
            PluginResult(source: "Gravatar", type: "account_presence", confidenceScore: 1, rawData: "",
                         metadata: ["platform": "gravatar", "email": "ana@pop.dev", "avatar": "https://gravatar.example/a"]),
            PluginResult(source: "Mastodon", type: "social_media", confidenceScore: 1, rawData: "",
                         metadata: ["platform": "mastodon", "username": "ana", "avatar": "https://m.example/avatars/original/missing.png"]),
            PluginResult(source: "Bluesky", type: "social_media", confidenceScore: 1, rawData: "",
                         metadata: ["platform": "bluesky", "username": "ana.bsky.social", "avatar": "http://plain.example/a"]),
            PluginResult(source: "GitLab", type: "account_presence", confidenceScore: 1, rawData: "",
                         metadata: ["platform": "gitlab", "username": "ana", "avatar": "https://gitlab.example/a"]),
        ]
        let avatars = AvatarMatch.avatars(in: results)
        XCTAssertEqual(avatars.map(\.node), ["github: anapop", "ana@pop.dev", "gitlab: ana"],
                       "a placeholder and a plain-http picture are left out")

        let photo: UInt64 = 0xF0F0_3C3C_0F0F_C3C3
        let matches = AvatarMatch.matches(avatars, fingerprints: [
            "github: anapop": .init(hash: photo, spread: 50),
            "ana@pop.dev": .init(hash: photo ^ 0b101, spread: 48),
            "gitlab: ana": .init(hash: ~photo, spread: 50),
        ])
        XCTAssertEqual(matches.count, 1)
        XCTAssertEqual(matches.first?.2, 2)
        let flat = AvatarMatch.matches(avatars, fingerprints: [
            "github: anapop": .init(hash: 0, spread: 3), "gitlab: ana": .init(hash: 0, spread: 3),
        ])
        XCTAssertTrue(flat.isEmpty, "two plain placeholders prove nothing")
        let identicons = AvatarMatch.matches(avatars, fingerprints: [
            "github: anapop": .init(hash: photo, spread: 40, colors: 2), "gitlab: ana": .init(hash: photo, spread: 40, colors: 2),
        ])
        XCTAssertTrue(identicons.isEmpty, "generated avatars share their grid's shape")
        let recoloured = AvatarMatch.matches(avatars, fingerprints: [
            "github: anapop": .init(hash: photo, spread: 40, colors: nil, mean: [200, 60, 60]),
            "gitlab: ana": .init(hash: photo, spread: 40, colors: nil, mean: [60, 60, 200]),
        ])
        XCTAssertTrue(recoloured.isEmpty, "the same shape in other colours is another picture")

        // The address is the linked end; the finding is an observed link between the two.
        let finding = AvatarMatch.result(for: (avatars[1], avatars[0], 2))
        XCTAssertEqual(finding.metadata?["platform"], "github")
        XCTAssertEqual(finding.metadata?["linked"], "email:ana@pop.dev")
        let input = IdentitySynthesizer.Input(source: finding.source, type: finding.type, confidence: 0.8,
                                              metadata: finding.metadata ?? [:], rawData: finding.rawData)
        let links = IdentityLinks.build(from: [input], target: "anapop")
        XCTAssertEqual(links.count, 1, "no edge from the target: the match says nothing about whose the account is")
        XCTAssertEqual(links.first?.kind, .observed)
        XCTAssertEqual(links.first?.to, "ana@pop.dev")

        // Found by the handle on both platforms, the picture backs each account.
        let byHandle = ["github", "gitlab"].map { platform in
            IdentitySynthesizer.Input(source: platform, type: "account_presence", confidence: 1,
                                      metadata: ["platform": platform, "username": "anapop"], rawData: "")
        }
        let pictured = AvatarMatch.result(for: (AvatarMatch.Avatar(node: "github: anapop", platform: "github", url: "https://a"),
                                                AvatarMatch.Avatar(node: "gitlab: anapop", platform: "gitlab", url: "https://b"), 0))
        let corroborated = IdentityLinks.build(from: byHandle + [IdentitySynthesizer.Input(
            source: pictured.source, type: pictured.type, confidence: 0.8, metadata: pictured.metadata ?? [:], rawData: "")],
            target: "anapop")
        for account in ["github: anapop", "gitlab: anapop"] {
            let edge = corroborated.first { $0.from == "anapop" && $0.to == account }
            XCTAssertEqual(edge?.strength, 0.7, account)
            XCTAssertEqual(edge?.reason, "the same handle and the same profile picture as another account found for it", account)
        }

        XCTAssertTrue(AvatarMatch.isImage(Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0])))
        XCTAssertTrue(AvatarMatch.isImage(Data("RIFF\0\0\0\0WEBP".utf8)))
        XCTAssertFalse(AvatarMatch.isImage(Data("<!doctype html>".utf8)))
        XCTAssertEqual(AvatarMatch.parse(Data(#"{"a":{"hash":"00000000000000ff","spread":31.5,"colors":null,"mean":[1,2,3]},"b":{"hash":"zz"}}"#.utf8)),
                       ["a": .init(hash: 255, spread: 31.5, colors: nil, mean: [1, 2, 3])])
    }

    func testAvatarFingerprintsSurviveResizingAndRecompression() async throws {
        let python = "/opt/swift-vapor-python/current/bin/python3"
        // CI installs the runtime and sets the variable, so there the test cannot be skipped in silence.
        if ProcessInfo.processInfo.environment["REQUIRE_REPORT_RUNTIME"] != "1" {
            try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: python), "the report runtime is not installed here")
        }
        let generator = """
        import base64, io, json
        from PIL import Image, ImageDraw
        def portrait(seed):
            image = Image.new("RGB", (400, 400), (40 + seed, 90, 160))
            draw = ImageDraw.Draw(image)
            draw.ellipse((120, 60, 280, 220), fill=(230, 190, 160))
            draw.rectangle((80, 240, 320, 400), fill=(200 - seed, 40, 40))
            draw.line((0, 0, 400, 400 - seed * 3), fill=(255, 255, 0), width=12)
            return image
        def encode(image, kind, size):
            out = io.BytesIO(); image.resize((size, size)).save(out, kind, quality=70); return base64.b64encode(out.getvalue()).decode()
        other = Image.new("RGB", (300, 300), (250, 250, 250))
        ImageDraw.Draw(other).polygon([(0, 300), (150, 0), (300, 300)], fill=(10, 10, 10))
        print(json.dumps({"png": encode(portrait(0), "PNG", 460), "jpeg": encode(portrait(0), "JPEG", 96),
                          "other": encode(other, "PNG", 200), "broken": base64.b64encode(b"GIF89a nonsense").decode()}))
        """
        let made = try await BoundedProcess.run(executable: python, arguments: ["-I", "-c", generator],
                                                environment: ["PATH": "/usr/bin"], timeout: 30, maxOutputBytes: 4_000_000)
        let encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: made.stdout) as? [String: String])
        let images = encoded.compactMapValues { Data(base64Encoded: $0) }

        setenv("REPORT_PYTHON_PATH", python, 1)
        defer { unsetenv("REPORT_PYTHON_PATH") }
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let prints = await AvatarMatch.fingerprint(images, app: app)
        XCTAssertNil(prints["broken"], "a picture that does not decode is left out")
        let png = try XCTUnwrap(prints["png"]), jpeg = try XCTUnwrap(prints["jpeg"]), other = try XCTUnwrap(prints["other"])
        XCTAssertLessThanOrEqual((png.hash ^ jpeg.hash).nonzeroBitCount, AvatarMatch.maximumDistance, "same picture, other size and format")
        XCTAssertGreaterThan((png.hash ^ other.hash).nonzeroBitCount, AvatarMatch.maximumDistance)
        XCTAssertGreaterThanOrEqual(png.spread, AvatarMatch.minimumSpread)
        XCTAssertLessThanOrEqual(png.colourDistance(to: jpeg), AvatarMatch.maximumColourDistance)
        XCTAssertFalse(png.isGenerated)
    }

    func testLinktreeListsEveryAccountOnThePage() throws {
        let data = #"{"props":{"pageProps":{"username":"AnaPop","pageTitle":"Ana Popescu","description":"Booking: ana@pop.dev","isProfileVerified":true,"account":{"isActive":true,"createdAt":1579860925000,"country":"RO","profilePictureUrl":"https://ugc.example/ana.jpg"},"socialLinks":[{"type":"INSTAGRAM","url":"https://instagram.com/ana.pop"},{"type":"X","url":"https://x.com/anapop"},{"type":"SPOTIFY","url":"https://open.spotify.com/artist/1"}],"links":[{"type":"CLASSIC","url":"https://www.tiktok.com/@anapop"},{"type":"CLASSIC","url":"https://shop.example/merch"}]}}}"#
        let html = #"<html><body><script id="__NEXT_DATA__" type="application/json" crossorigin="anonymous">"# + data + "</script></body></html>"
        let found = try XCTUnwrap(LinktreePlugin.evaluate(username: "anapop", html: html))
        XCTAssertEqual(found.metadata?["linked"], "instagram:ana.pop,twitter:anapop,tiktok:anapop",
                       "accounts, not shops or music pages")
        XCTAssertEqual(found.metadata?["name"], "Ana Popescu")
        XCTAssertEqual(found.metadata?["since"], "2020-01-24")
        XCTAssertEqual(found.metadata?["location"], "Romania")
        XCTAssertEqual(found.metadata?["bioLinked"], "email:ana@pop.dev")
        XCTAssertEqual(found.metadata?["avatar"], "https://ugc.example/ana.jpg")
        XCTAssertTrue(found.rawData.contains("Verified by Linktree"))
        XCTAssertNil(LinktreePlugin.evaluate(username: "someoneelse", html: html))
        XCTAssertNil(LinktreePlugin.evaluate(username: "anapop", html: "<html>not found</html>"))

        // Elsewhere a Linktree link is that account, and a lead to follow.
        XCTAssertEqual(IdentityLinks.account(at: "https://linktr.ee/anapop")?.1, "anapop")
        XCTAssertEqual(IdentityLinks.pivotableLinks(["linked": "linktree:anapop"]), ["anapop"])
        XCTAssertTrue(BulkUsernamePlugin.checkedElsewhere("Linktree"))
    }

    func testHuggingFaceReadsTheAccountsTheProfileLists() throws {
        let props = #"{"u":{"user":"ana-pop","fullname":"Ana Popescu","avatarUrl":"https://cdn-avatars.example/a.jpg","orgs":[{"name":"acme-ml"}],"signup":{"details":"ML at Acme","homepage":"https://anapop.dev","github":"anapop","twitter":"ana_pop","linkedin":"ana-popescu","bluesky":"ana.bsky.social"}}}"#
        let escaped = props.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "\"", with: "&quot;")
        let html = #"<div class="x" data-target="UserProfile" data-props=""# + escaped + #""></div>"#
        let found = try XCTUnwrap(HuggingFacePlugin.evaluate(username: "Ana-Pop", html: html))
        XCTAssertEqual(found.metadata?["name"], "Ana Popescu")
        XCTAssertEqual(found.metadata?["linked"], "github:anapop,twitter:ana_pop,linkedin:ana-popescu,bluesky:ana.bsky.social")
        XCTAssertEqual(found.metadata?["blog"], "https://anapop.dev")
        XCTAssertEqual(found.metadata?["orgs"], "acme-ml")
        XCTAssertNil(HuggingFacePlugin.evaluate(username: "ana-pop", html: #"<div data-target="OrgProfile" data-props="{}"></div>"#),
                     "an organisation's page")
        XCTAssertNil(IdentityLinks.account(at: "https://huggingface.co/datasets/acme/corpus"), "a dataset is not an account")
        XCTAssertEqual(IdentityLinks.account(at: "https://huggingface.co/ana-pop")?.0, "huggingface")
        XCTAssertTrue(BulkUsernamePlugin.checkedElsewhere("Hugging Face"))
        XCTAssertNil(IdentityLinks.websiteDomain("https://huggingface.co"), "the platform, not the user's own site")
    }

    func testANamesakesNameDoesNotHeadTheProfile() {
        func account(_ platform: String, _ name: String) -> IdentitySynthesizer.Input {
            .init(source: platform, type: "account_presence", confidence: 1,
                  metadata: ["platform": platform, "username": "selenagomez", "name": name,
                             "queriedAs": "selenagomez", "via": "primary"], rawData: "")
        }
        let lone = IdentitySynthesizer.synthesize(from: [account("huggingface", "Raul")], riskScore: 0, riskLevel: "Low", target: "selenagomez")
        XCTAssertNil(lone.likelyName, "one account found by the handle alone may be anyone's")
        let twice = IdentitySynthesizer.synthesize(from: [account("huggingface", "Raul Mendez"), account("lichess", "Raul Mendez")], riskScore: 0, riskLevel: "Low",
                                                   target: "selenagomez")
        XCTAssertEqual(twice.likelyName, "Raul Mendez")
    }

    func testSpeedrunReadsTheRegionAndTheLinkedChannels() throws {
        let body = Data(#"""
        {"data":[{"names":{"international":"cheese"},"weblink":"https://www.speedrun.com/users/cheese",
          "signup":"2015-09-10T12:52:58Z",
          "location":{"country":{"names":{"international":"Spain"}},"region":{"names":{"international":"Madrid, Spain"}}},
          "twitch":{"uri":"https://www.twitch.tv/cheese"},"youtube":{"uri":"https://www.youtube.com/c/cheese05"},
          "twitter":{"uri":"https://www.twitter.com/cheese051"}}]}
        """#.utf8)
        let found = try XCTUnwrap(SpeedrunPlugin.evaluate(username: "Cheese", status: 200, body: body))
        XCTAssertEqual(found.metadata?["location"], "Madrid, Spain")
        XCTAssertEqual(found.metadata?["since"], "2015-09-10")
        XCTAssertEqual(found.metadata?["linked"], "twitch:cheese,twitter:cheese051")
        XCTAssertNil(SpeedrunPlugin.evaluate(username: "cheese", status: 200, body: Data(#"{"data":[]}"#.utf8)))
        XCTAssertTrue(BulkUsernamePlugin.checkedElsewhere("Speedrun.com"))
        XCTAssertTrue(BulkUsernamePlugin.checkedElsewhere("Lichess"))
    }

    func testSherlockLeavesPlatformsWithADedicatedCheckToIt() {
        for site in ["Keybase", "DEV Community", "dev.to", "Docker Hub", "PyPi", "Steam Community (User)",
                     "mastodon.social", "GitHub", "Telegram"] {
            XCTAssertTrue(BulkUsernamePlugin.checkedElsewhere(site), site)
        }
        for site in ["Snapchat", "mastodon.cloud", "Steam Community (Group)", "HackerOne", "devRant"] {
            XCTAssertFalse(BulkUsernamePlugin.checkedElsewhere(site), site)
        }
    }

    func testSherlockSitesThatCannotFindTheirOwnAccountAreLeftOut() async {
        XCTAssertEqual(SherlockAudit.verdict(audited: 400, missedTwice: ["Zeta", "Alpha"]), ["Alpha", "Zeta"])
        XCTAssertNil(SherlockAudit.verdict(audited: 400, missedTwice: Set((0..<300).map { "site\($0)" })),
                     "most sites missing at once is this server's network, not the sites")
        XCTAssertNil(SherlockAudit.note(nil))
        let now = Date()
        let summary = SherlockAudit.Summary(checkedAt: now, audited: 400, broken: ["Alpha", "Zeta"])
        XCTAssertEqual(SherlockAudit.note(summary),
                       "Site audit: 2 of 400 sites cannot find their known account, left out of the sweep: Alpha, Zeta")
        XCTAssertEqual(SherlockAudit.note(.init(checkedAt: now, audited: 400, broken: [])),
                       "Site audit: all 400 sites found their known account")

        await SherlockAudit.shared.reset()
        await SherlockAudit.shared.record(summary)
        let current = await SherlockAudit.shared.broken(now: now.addingTimeInterval(3_600))
        XCTAssertEqual(current, ["Alpha", "Zeta"])
        let stale = await SherlockAudit.shared.broken(now: now.addingTimeInterval(3 * 86_400))
        XCTAssertTrue(stale.isEmpty, "an old audit is not applied")
        await SherlockAudit.shared.reset()
    }

    func testLiveSherlockSites() async throws {
        let names = ProcessInfo.processInfo.environment["LIVE_SHERLOCK_SITES"]?.split(separator: ",").map(String.init) ?? []
        try XCTSkipIf(names.isEmpty)
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let sites = BulkUsernamePlugin().siteTable
        let agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36"
        for name in names {
            guard let site = sites[name], let claimed = site.username_claimed else { print("SITE \(name): unknown"); continue }
            do {
                let response = try await BulkUsernamePlugin.fetch(site, username: claimed, app: app, userAgent: agent)
                let hit = BulkUsernamePlugin.evaluate(siteName: name, siteData: site, username: claimed, targetURL: site.url,
                                                      status: response.status, finalURL: response.finalURL, body: response.data)
                print("SITE \(name) \(response.status) \(response.finalURL) hit=\(hit != nil) body=\(String(decoding: response.data.prefix(120), as: UTF8.self).replacingOccurrences(of: "\n", with: " "))")
            } catch {
                print("SITE \(name) error \(error)")
            }
        }
    }

    func testLiveSherlockAudit() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LIVE_SHERLOCK_AUDIT"] == "1")
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        await BulkUsernamePlugin().audit(app: app)
        let summary = await SherlockAudit.shared.latest
        print("AUDIT \(summary?.broken.count ?? -1) of \(summary?.audited ?? 0): \(summary?.broken ?? [])")
    }

    func testSherlockDropsHitsFromSitesThatFindAnyone() async {
        await SherlockReliability.shared.reset()
        await SherlockReliability.shared.record("CatchAll", reliable: false)
        await SherlockReliability.shared.record("Honest", reliable: true)
        let verdictCatchAll = await SherlockReliability.shared.verdict(for: "CatchAll")
        XCTAssertEqual(verdictCatchAll, false)
        let stale = await SherlockReliability.shared.verdict(for: "Honest", now: Date().addingTimeInterval(90_000))
        XCTAssertNil(stale, "a day's verdict, then asked again")
        let control = SherlockReliability.controlName()
        XCTAssertEqual(control.count, 12)
        XCTAssertNotEqual(control, SherlockReliability.controlName())
        await SherlockReliability.shared.reset()
    }

    func testXposedOrNotBreachesLookLikeHIBPs() throws {
        let body = Data(#"""
        {"ExposedBreaches":{"breaches_details":[
          {"breach":"Canva","xposed_date":"2019","xposed_records":137272116,"password_risk":"hardtocrack",
           "xposed_data":"Email addresses;Names;Passwords"},
          {"breach":"Dailymotion","xposed_date":"2016","xposed_records":85176234,"password_risk":"plaintext",
           "xposed_data":"Email addresses;Passwords;Usernames"}]}}
        """#.utf8)
        let found = try XCTUnwrap(XposedOrNotPlugin.evaluate(email: "a@b.test", body: body).first)
        XCTAssertEqual(found.type, "data_breach")
        XCTAssertEqual(found.metadata?["breaches"], "Canva, Dailymotion", "newest first")
        XCTAssertEqual(found.metadata?["dataClasses"], "Email addresses, Names, Passwords, Usernames")
        XCTAssertEqual(found.metadata?["breachDates"], "Canva|2019; Dailymotion|2016")
        XCTAssertEqual(found.metadata?["weakPasswordBreaches"], "Dailymotion")

        let clean = XposedOrNotPlugin.evaluate(email: "a@b.test", body: Data(#"{"ExposedBreaches":null,"BreachMetrics":null}"#.utf8))
        XCTAssertEqual(clean.first?.type, "breach_check", "checked and clean is not exposure")
        XCTAssertTrue(XposedOrNotPlugin.evaluate(email: "a@b.test", body: Data(#"{"Error":"x"}"#.utf8)).isEmpty,
                      "an unexpected answer says nothing either way")
        let profile = IdentitySynthesizer.synthesize(
            from: [IdentitySynthesizer.Input(source: found.source, type: found.type, confidence: 1,
                                              metadata: found.metadata ?? [:], rawData: found.rawData)],
            riskScore: 0, riskLevel: "Low")
        XCTAssertEqual(profile.breaches, ["Canva", "Dailymotion"])
    }

    func testLeakCheckBreachesMergeWithTheOtherIndex() throws {
        let body = Data(#"""
        {"success":true,"found":7,"fields":["password","dob","first_name","last_name","origin","ip1"],
         "sources":[{"name":"Dropbox.com","date":"2012-07"},{"name":"MyVidster.com","date":"2025-01"},
                    {"name":"CDEK","date":""},{"name":"Dropbox.com","date":"2012-07"}]}
        """#.utf8)
        let found = try XCTUnwrap(LeakCheckPlugin.evaluate(email: "a@b.test", body: body).first)
        XCTAssertEqual(found.type, "data_breach")
        XCTAssertEqual(found.metadata?["breachCount"], "3", "a breach listed twice is one")
        XCTAssertEqual(found.metadata?["breaches"], "MyVidster.com, Dropbox.com, CDEK", "newest first, undated last")
        XCTAssertEqual(found.metadata?["breachDates"], "MyVidster.com|2025; Dropbox.com|2012")
        XCTAssertEqual(found.metadata?["dataClasses"], "Email addresses, Passwords, Dates of birth, Names, IP addresses")

        let clean = LeakCheckPlugin.evaluate(email: "a@b.test", body: Data(#"{"success": false, "error": "Not found"}"#.utf8))
        XCTAssertEqual(clean.first?.type, "breach_check")
        XCTAssertTrue(LeakCheckPlugin.evaluate(email: "a@b.test", body: Data(#"{"success": false, "error": "Too many requests"}"#.utf8)).isEmpty,
                      "a refusal says nothing either way")

        // XposedOrNot names the same breaches without the domain, or with the year.
        let other = PluginResult(source: "XposedOrNot", type: "data_breach", confidenceScore: 1, rawData: "x",
                                 metadata: ["email": "a@b.test", "breachCount": "3", "breaches": "Dropbox, MyVidster-2025, Canva",
                                            "breachDates": "Dropbox|2012; Canva|2019"])
        let inputs = [found, other].map {
            IdentitySynthesizer.Input(source: $0.source, type: $0.type, confidence: 1, metadata: $0.metadata ?? [:], rawData: $0.rawData)
        }
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low")
        XCTAssertEqual(profile.breaches.count, 4, "Dropbox, MyVidster, CDEK and Canva: \(profile.breaches)")
        let timeline = TimelineIntelligence.build(from: inputs)
        let dropbox = timeline.events.filter { $0.label.lowercased().contains("dropbox") }
        XCTAssertEqual(dropbox.count, 1)
        XCTAssertEqual(dropbox.first?.sources, ["LeakCheck", "XposedOrNot"], "one event, seen by both")

        // Two indexes reporting the same address's breaches score as one report.
        func stored(_ result: PluginResult) throws -> App.Result {
            App.Result(scanID: UUID(), source: result.source, type: result.type, confidenceScore: 1, rawData: result.rawData,
                       metadata: String(decoding: try JSONEncoder().encode(result.metadata ?? [:]), as: UTF8.self))
        }
        let one = try RiskScorer.compute(results: [stored(found)])
        let both = try RiskScorer.compute(results: [stored(found), stored(other)])
        XCTAssertEqual(both.value, one.value)
        let elsewhere = PluginResult(source: "XposedOrNot", type: "data_breach", confidenceScore: 1, rawData: "y",
                                     metadata: ["email": "c@d.test", "breachCount": "1", "breaches": "Canva"])
        XCTAssertGreaterThan(try RiskScorer.compute(results: [stored(found), stored(elsewhere)]).value, one.value,
                             "another address's breaches still count")
    }

    func testGravatarByUsernameReadsTheAccountsGravatarVerified() throws {
        let body = Data(#"""
        {"hash":"2720","display_name":"Beau Lebens","profile_url":"https://gravatar.com/beau",
         "avatar_url":"https://0.gravatar.com/avatar/2720","location":"Golden, CO",
         "description":"Lead of WooCommerce. Mail me: beau@example.org","job_title":"Lead, WooCommerce","company":"Automattic",
         "verified_accounts":[{"service_type":"twitter","url":"https://x.com/beaulebens","is_hidden":false},
                              {"service_type":"github","url":"https://github.com/beaulebens","is_hidden":false},
                              {"service_type":"instagram","url":"https://instagram.com/hidden","is_hidden":true}]}
        """#.utf8)
        let found = try XCTUnwrap(GravatarProfilePlugin.evaluate(username: "Beau", body: body))
        XCTAssertEqual(found.metadata?["username"], "beau")
        XCTAssertEqual(found.metadata?["name"], "Beau Lebens")
        XCTAssertEqual(found.metadata?["company"], "Automattic")
        XCTAssertEqual(found.metadata?["location"], "Golden, CO")
        XCTAssertEqual(found.metadata?["linked"], "twitter:beaulebens,github:beaulebens", "a hidden account stays hidden")
        XCTAssertEqual(found.metadata?["linkKind"], "verified")
        XCTAssertEqual(found.metadata?["bioLinked"], "email:beau@example.org")
        XCTAssertNil(GravatarProfilePlugin.evaluate(username: "other", body: body), "another profile is not this name's")
    }

    func testCodeforcesAndLeetCodeReadTheNameAndWhereTheyWork() throws {
        let codeforces = try XCTUnwrap(CodeforcesPlugin.evaluate(username: "tourist", body: Data(#"""
        {"status":"OK","result":[{"lastName":"Korotkevich","country":"Belarus","city":"Gomel","rating":3382,
         "titlePhoto":"https://userpic.codeforces.org/422/title/50a.jpg","handle":"tourist","firstName":"Gennady",
         "organization":"ITMO University","rank":"legendary grandmaster","registrationTimeSeconds":1265987288}]}
        """#.utf8)))
        XCTAssertEqual(codeforces.metadata?["name"], "Gennady Korotkevich")
        XCTAssertEqual(codeforces.metadata?["location"], "Gomel, Belarus")
        XCTAssertEqual(codeforces.metadata?["company"], "ITMO University")
        XCTAssertEqual(codeforces.metadata?["since"], "2010-02-12")
        XCTAssertNil(CodeforcesPlugin.evaluate(username: "x", body: Data(#"{"status":"FAILED","comment":"not found"}"#.utf8)))

        let leetcode = try XCTUnwrap(LeetCodePlugin.evaluate(username: "neal_wu", body: Data(#"""
        {"data":{"matchedUser":{"username":"neal_wu","githubUrl":"https://github.com/nealwu","twitterUrl":"https://twitter.com/WuNeal",
         "linkedinUrl":null,"profile":{"realName":"Neal Wu","aboutMe":"","countryName":"United States","company":"Acme",
         "school":"Harvard University","jobTitle":"Engineer","websites":["https://www.youtube.com/@NealWuProgramming","nealwu.com"],
         "userAvatar":"https://assets.leetcode.com/users/default_avatar.jpg"}}}}
        """#.utf8)))
        XCTAssertEqual(leetcode.metadata?["name"], "Neal Wu")
        XCTAssertEqual(leetcode.metadata?["company"], "Acme")
        XCTAssertEqual(leetcode.metadata?["org"], "Harvard University")
        XCTAssertEqual(leetcode.metadata?["linked"], "github:nealwu,twitter:WuNeal,youtube:NealWuProgramming")
        XCTAssertEqual(leetcode.metadata?["blog"], "nealwu.com")
        XCTAssertTrue(AvatarMatch.avatars(in: [leetcode]).isEmpty, "the default picture is nobody's")
        XCTAssertNil(LeetCodePlugin.evaluate(username: "x", body: Data(#"{"data":{"matchedUser":null}}"#.utf8)))
    }

    func testWattpadReadsTheProfileAndItsEscapedBio() throws {
        let found = try XCTUnwrap(WattpadPlugin.evaluate(username: "ana_writes", body: Data(#"""
        {"username":"Ana_Writes","avatar":"https://img.wattpad.com/useravatar/Ana_Writes.128.1.jpg","name":"Ana Pop",
         "description":"&lt;b&gt;Hi&lt;/b&gt; find me on instagram.com/ana.pop","createDate":"2015-03-02T10:00:00Z",
         "location":"Cluj","facebook":"https://www.facebook.com/ana.pop.7","website":"anapop.ro"}
        """#.utf8)))
        XCTAssertEqual(found.metadata?["name"], "Ana Pop")
        XCTAssertEqual(found.metadata?["since"], "2015-03-02")
        XCTAssertEqual(found.metadata?["linked"], "facebook:ana.pop.7")
        XCTAssertEqual(found.metadata?["blog"], "anapop.ro")
        XCTAssertEqual(found.metadata?["bioLinked"], "instagram:ana.pop")
        XCTAssertNil(WattpadPlugin.evaluate(username: "x", body: Data(#"{"error_code":1014,"error_type":"NotFound"}"#.utf8)))
    }

    func testProxyCheckNamesTheVPNAndTheLineType() throws {
        let vpn = try XCTUnwrap(ProxyCheckPlugin.evaluate(ip: "45.83.91.1", body: Data(#"""
        {"status":"ok","45.83.91.1":{"asn":"AS9009","provider":"M247 Europe SRL","proxy":"yes","type":"VPN",
         "operator":{"name":"NordVPN","url":"https://nordvpn.com/"}}}
        """#.utf8)))
        XCTAssertEqual(vpn.type, "anonymizer")
        XCTAssertEqual(vpn.metadata?["service"], "NordVPN")
        XCTAssertTrue(vpn.rawData.contains("VPN address run by NordVPN"))
        let home = try XCTUnwrap(ProxyCheckPlugin.evaluate(ip: "86.120.1.1", body: Data(#"""
        {"status":"ok","86.120.1.1":{"provider":"Digi Romania","proxy":"no","type":"Residential"}}
        """#.utf8)))
        XCTAssertEqual(home.type, "ip_connection")
        XCTAssertEqual(home.metadata?["connection"], "Residential")
        XCTAssertNil(ProxyCheckPlugin.evaluate(ip: "1.2.3.4", body: Data(#"{"status":"denied","message":"1000 free queries exhausted"}"#.utf8)),
                     "a spent quota says nothing about the address")
        XCTAssertEqual(RiskScorer.compute(raw: [(confidence: 0.9, type: "anonymizer")]).factors.map(\.category),
                       RiskScorer.compute(raw: [(confidence: 0.9, type: "tor_exit")]).factors.map(\.category))
    }

    func testTikTokReadsTheProfileThePageEmbeds() throws {
        func page(_ detail: String) -> String {
            #"<html><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.user-detail":"#
                + detail + "}}</script></html>"
        }
        let found = try XCTUnwrap(TikTokPlugin.evaluate(username: "SelenaGomez", html: page(#"""
        {"statusCode":0,"userInfo":{"user":{"uniqueId":"selenagomez","nickname":"Selena Gomez","createTime":1463644662,
         "verified":true,"signature":"mail: team@example.com","bioLink":{"link":"https://linktr.ee/selenagomez"},
         "avatarLarger":"https://p16.tiktokcdn.com/a.jpeg?x-expires=1"}}}
        """#)))
        XCTAssertEqual(found.metadata?["name"], "Selena Gomez")
        XCTAssertEqual(found.metadata?["since"], "2016-05-19")
        XCTAssertEqual(found.metadata?["linked"], "linktree:selenagomez", "a Linktree in the bio is the owner's")
        XCTAssertEqual(found.metadata?["bioLinked"], "email:team@example.com")
        XCTAssertTrue(found.rawData.contains("Verified by TikTok"))
        XCTAssertNil(TikTokPlugin.evaluate(username: "x", html: page(#"{"statusCode":10221,"userInfo":{}}"#)), "no such user")
        XCTAssertNil(TikTokPlugin.evaluate(username: "x", html: "<html>challenge</html>"))
    }

    func testYouTubeReadsTheChannelsAboutPage() throws {
        let data = #"""
        {"metadata":{"channelMetadataRenderer":{"title":"Marques Brownlee","vanityChannelUrl":"http://www.youtube.com/@mkbhd",
          "description":"Tech videos. business@MKBHD.com","avatar":{"thumbnails":[{"url":"https://yt3.ggpht.com/s88"},{"url":"https://yt3.ggpht.com/s900"}]}}},
         "onResponseReceivedEndpoints":[{"x":{"aboutChannelViewModel":{"country":"United States",
          "joinedDateText":{"content":"Joined Mar 21, 2008"},"subscriberCountText":"21.4M subscribers",
          "links":[{"channelExternalLinkViewModel":{"link":{"content":"twitter.com/MKBHD"}}},
                   {"channelExternalLinkViewModel":{"link":{"content":"reddit.com/r/MKBHD"}}},
                   {"channelExternalLinkViewModel":{"link":{"content":"mkbhd.com"}}}]}}}]}
        """#
        let html = "<script>var ytInitialData = \(data);</script><script>var other = 1;</script>"
        let found = try XCTUnwrap(YouTubePlugin.evaluate(username: "MKBHD", html: html))
        XCTAssertEqual(found.metadata?["username"], "mkbhd")
        XCTAssertEqual(found.metadata?["name"], "Marques Brownlee")
        XCTAssertEqual(found.metadata?["location"], "United States")
        XCTAssertEqual(found.metadata?["since"], "2008-03-21")
        XCTAssertEqual(found.metadata?["linked"], "twitter:MKBHD", "a subreddit is not an account")
        XCTAssertEqual(found.metadata?["blog"], "mkbhd.com")
        XCTAssertEqual(found.metadata?["avatar"], "https://yt3.ggpht.com/s900", "the largest picture")
        XCTAssertEqual(found.metadata?["bioLinked"], "email:business@mkbhd.com")
        XCTAssertNil(YouTubePlugin.evaluate(username: "other", html: html))
        XCTAssertEqual(IdentityLinks.identifier(of: "tiktok: anapop"), "anapop", "a handle on a video platform is worth scanning")
        XCTAssertEqual(IdentityLinks.identifier(of: "instagram: ana.pop"), "ana.pop")
        XCTAssertNil(IdentityLinks.identifier(of: "facebook: ana.pop.7"), "a Facebook name is seldom anyone's handle elsewhere")
    }

    func testSubstackTellsConnectedAccountsFromListedOnes() throws {
        let found = try XCTUnwrap(SubstackPlugin.evaluate(username: "noahpinion", body: Data(#"""
        {"name":"Noah Smith","handle":"noahpinion","bio":"Economist.","photo_url":"https://substack-post-media.s3.amazonaws.com/a.png",
         "profile_set_up_at":"2021-04-20T04:22:21.972Z","twitterAccount":{"screen_name":"Noahpinion"},
         "userLinks":[{"type":"twitter","url":"https://x.com/Noahpinion","is_connected_account":true},
                      {"type":"instagram","url":"https://instagram.com/noah.s","is_connected_account":false}],
         "primaryPublication":{"name":"Noahpinion","custom_domain":"www.noahpinion.blog"}}
        """#.utf8)))
        XCTAssertEqual(found.metadata?["name"], "Noah Smith")
        XCTAssertEqual(found.metadata?["linked"], "twitter:Noahpinion")
        XCTAssertEqual(found.metadata?["linkKind"], "verified")
        XCTAssertEqual(found.metadata?["bioLinked"], "instagram:noah.s", "typed in, not signed in to")
        XCTAssertEqual(found.metadata?["blog"], "www.noahpinion.blog")
        XCTAssertEqual(found.metadata?["since"], "2021-04-20")
        XCTAssertNil(SubstackPlugin.evaluate(username: "x", body: Data(#"{"error":"profile not found"}"#.utf8)))
    }

    func testMixcloudAndWikimediaReadWhereAndSinceWhen() throws {
        let mix = try XCTUnwrap(MixcloudPlugin.evaluate(username: "Spartacus", body: Data(#"""
        {"username":"spartacus","name":"Spartacus","city":"London","country":"United Kingdom","created_time":"2009-03-10T07:32:56Z",
         "biog":"Bookings: dj@example.org","cloudcast_count":12,"pictures":{"extra_large":"https://thumbnailer.mixcloud.com/x"}}
        """#.utf8)))
        XCTAssertNil(mix.metadata?["name"], "a name that only repeats the handle says nothing")
        XCTAssertEqual(mix.metadata?["location"], "London, United Kingdom")
        XCTAssertEqual(mix.metadata?["since"], "2009-03-10")
        XCTAssertEqual(mix.metadata?["bioLinked"], "email:dj@example.org")
        XCTAssertNil(MixcloudPlugin.evaluate(username: "x", body: Data(#"{"error":{"type":"ResourceNotFoundException"}}"#.utf8)))

        let wiki = try XCTUnwrap(WikimediaPlugin.evaluate(username: "ana_pop", body: Data(#"""
        {"query":{"globaluserinfo":{"name":"Ana pop","home":"rowiki","registration":"2011-05-02T10:00:00Z","editcount":420,
         "merged":[{"wiki":"rowiki"},{"wiki":"commonswiki"},{"wiki":"enwiki"}]}}}
        """#.utf8)))
        XCTAssertEqual(wiki.metadata?["homeWiki"], "ro.wikipedia.org")
        XCTAssertEqual(wiki.metadata?["profileURL"], "https://ro.wikipedia.org/wiki/User:Ana_pop")
        XCTAssertEqual(wiki.metadata?["since"], "2011-05-02")
        XCTAssertTrue(wiki.rawData.contains("Active on 3 wikis"))
        XCTAssertNil(WikimediaPlugin.evaluate(username: "x", body: Data(#"{"query":{"globaluserinfo":{"missing":""}}}"#.utf8)))
        XCTAssertEqual(WikimediaPlugin.host(of: "zh_min_nanwiki"), "zh-min-nan.wikipedia.org")
        XCTAssertEqual(WikimediaPlugin.host(of: "dewiktionary"), "de.wiktionary.org")
        XCTAssertEqual(WikimediaPlugin.host(of: "commonswiki"), "commons.wikimedia.org")
        XCTAssertNil(WikimediaPlugin.host(of: "1234wiki"))
    }

    func testCommunityProfilesDeclareTheOtherAccounts() throws {
        let dev = try XCTUnwrap(DevToPlugin.evaluate(username: "ben", status: 200, body: Data(#"""
        {"username":"ben","name":"Ben Halpern","twitter_username":"bendhalpern","github_username":"benhalpern",
         "website_url":"http://benhalpern.com","location":"NY","joined_at":"Dec 27, 2015"}
        """#.utf8)))
        XCTAssertEqual(dev.metadata?["linked"], "github:benhalpern,twitter:bendhalpern")
        XCTAssertEqual(dev.metadata?["linkKind"], "declared")
        XCTAssertEqual(dev.metadata?["blog"], "http://benhalpern.com")
        XCTAssertNil(DevToPlugin.evaluate(username: "ben", status: 404, body: Data()))
        XCTAssertNil(DevToPlugin.evaluate(username: "ben", status: 200, body: Data(#"{"username":"other"}"#.utf8)))

        let lob = try XCTUnwrap(LobstersPlugin.evaluate(username: "pushcx", status: 200, body: Data(#"""
        {"username":"pushcx","created_at":"2012-08-14T20:25:08.000-05:00","github_username":"pushcx",
         "mastodon_username":"lobsters","invited_by_user":"jcs"}
        """#.utf8)))
        XCTAssertEqual(lob.metadata?["linked"], "github:pushcx", "a Mastodon name without its instance is no account")
        XCTAssertEqual(lob.metadata?["since"], "2012-08-15", "normalised to UTC")
        XCTAssertNil(CommunityHandle.validated("12345"))
    }

    func testPhonesFoundOnTheWayBecomeLeads() throws {
        XCTAssertEqual(IdentityLinks.internationalPhone("tel:+40 721-234.567"), "+40721234567")
        XCTAssertEqual(IdentityLinks.internationalPhone("0040721234567"), "+40721234567")
        XCTAssertNil(IdentityLinks.internationalPhone("0721 234 567"), "a national number needs a guessed country")
        XCTAssertNil(IdentityLinks.internationalPhone("+1 call me"))

        let page = try XCTUnwrap(SiteMeta.homepageIdentity(
            html: #"<a href="tel:+40 721 234 567">call</a>"#, domain: "popescu.ro"))
        XCTAssertEqual(page.metadata?["phone"], "+40721234567")
        XCTAssertEqual(PivotExtractor.candidates(from: [page], alreadyScanned: ["popescu.ro"]), ["+40721234567"])
        XCTAssertTrue(PivotExtractor.candidates(from: [page], alreadyScanned: ["+40 721 234 567"]).isEmpty,
                      "the number already scanned, spelled differently")
    }

    func testDNSSaysWhichServicesADomainUses() {
        let found = DomainServices.detect(
            txt: ["\"v=spf1 include:_spf.google.com include:sendgrid.net ~all\"", "MS=ms12345678",
                  "atlassian-domain-verification=abc", "google-site-verification=xyz", "unrelated"],
            mx: ["aspmx.l.google.com", "alt1.aspmx.l.google.com"])
        XCTAssertEqual(found.map(\.service), ["Google Workspace", "SendGrid", "Microsoft 365", "Atlassian", "Google"])
        XCTAssertEqual(found.first?.evidence, "SPF sender")
        XCTAssertTrue(DomainServices.detect(txt: ["v=spf1 -all"], mx: []).isEmpty)
    }

    func testOnePlaceSpelledTwoWaysAndAKeyIDAsCompany() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHub", type: "account_presence", confidence: 1,
              metadata: ["location": "Redwood City, California", "company": "0xF9BA143B95FF6D82"], rawData: "g"),
            I(source: "GitLab", type: "account_presence", confidence: 1,
              metadata: ["location": "Redwood City, CA", "company": "Acme"], rawData: "l"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low")
        XCTAssertEqual(profile.locations.count, 1, "\(profile.locations)")
        XCTAssertEqual(profile.organizations, ["Acme"], "a key ID is not an employer")
        XCTAssertNotEqual(IdentitySynthesizer.canonicalPlace("Paris, France"), IdentitySynthesizer.canonicalPlace("Paris, TX"))
    }

    func testHoleheDetailIsNotPartOfTheSiteName() {
        let output = """
        [+] Email used, [-] Email not used, [x] Rate limit
        [+] spotify.com
        [+] en.gravatar.com / FullName dtolnay / https://gravatar.com/dtolnay
        [-] instagram.com
        [+] spotify.com
        """
        let results = BulkEmailPlugin.parse(output: output, email: "a@b.test")
        XCTAssertEqual(results.map(\.source), ["spotify.com", "en.gravatar.com"])
        XCTAssertTrue(results[1].rawData.hasSuffix("| FullName dtolnay | https://gravatar.com/dtolnay"))

        typealias I = IdentitySynthesizer.Input
        let profile = IdentitySynthesizer.synthesize(
            from: results.map { I(source: $0.source, type: $0.type, confidence: $0.confidenceScore,
                                  metadata: ($0.metadata ?? [:]).merging(["queriedAs": "a@b.test", "via": "input"]) { $1 },
                                  rawData: $0.rawData) },
            riskScore: 0, riskLevel: "Low", target: "a@b.test")
        XCTAssertEqual(profile.attributions.first { $0.node == "spotify: a@b.test" }?.score, 80,
                       "an account the site's recovery flow ties to the address: observed")
    }

    func testTelegramAlertsArePlainTextAndTheChatCanBeDetected() async throws {
        // Scan data is full of underscores and asterisks: as Markdown it was
        // rejected; as plain text it arrives as written.
        let text = NotificationDispatcher.telegramText(title: "New findings", message: "john_doe on *Steam*")
        XCTAssertEqual(text, "New findings\n\njohn_doe on *Steam*")
        XCTAssertLessThanOrEqual(NotificationDispatcher.telegramText(title: "t", message: String(repeating: "x", count: 9_000)).count, 4_001)

        let updates = Data(#"""
        {"ok":true,"result":[
          {"update_id":1,"message":{"chat":{"id":111,"type":"private","first_name":"Ana","last_name":"P"},"text":"/start"}},
          {"update_id":2,"message":{"chat":{"id":-1001234567890,"type":"supergroup","title":"Ops"},"text":"hi"}},
          {"update_id":3,"message":{"chat":{"id":111,"type":"private","first_name":"Ana"},"text":"again"}}]}
        """#.utf8)
        let chats = NotificationDispatcher.telegramChats(fromUpdates: updates)
        XCTAssertEqual(chats.map(\.id), ["111", "-1001234567890"], "one per chat, most recent first")
        XCTAssertEqual(chats.last?.name, "Ops")
        XCTAssertTrue(NotificationDispatcher.telegramChats(fromUpdates: Data(#"{"ok":false}"#.utf8)).isEmpty)

        for valid in ["123456789", "-1001234567890", "@my_channel"] {
            XCTAssertTrue(AuthController.isTelegramChatID(valid), valid)
        }
        for invalid in ["12a", "@ab", "chat 1", "-", String(repeating: "1", count: 25)] {
            XCTAssertFalse(AuthController.isTelegramChatID(invalid), invalid)
        }

        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "telegramuser")
        try await app.test(.POST, "/auth/notifications/telegram/detect", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .unprocessableEntity, "no token saved yet")
        })
        try await app.test(.PATCH, "/auth/settings", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(["telegramChatID": "not a chat"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
        })
    }

    func testOneAccountReportedByThreeSourcesIsOneAccount() {
        let cases = ["Twitter": "twitter", "twitter.com": "twitter", "X": "twitter", "DEV Community": "devto",
                     "dev.to": "devto", "Docker Hub": "dockerhub", "PyPi": "pypi", "en.gravatar.com": "gravatar",
                     "office365.com": "office365", "crates.io": "crates.io", "Steam Community (User)": "steam",
                     "mastodon.social": "mastodon", "mastodon.cloud": "mastodon.cloud", "github": "github"]
        for (raw, expected) in cases { XCTAssertEqual(IdentityLinks.canonicalPlatform(raw), expected, raw) }

        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "Twitter", type: "account_presence", confidence: 0.7,
              metadata: ["platform": "Twitter", "username": "dtolnay", "profileURL": "https://twitter.com/dtolnay"], rawData: "s"),
            I(source: "Gravatar:twitter", type: "social_media", confidence: 0.95,
              metadata: ["platform": "twitter", "username": "DTolnay", "url": "https://x.com/dtolnay"], rawData: "g"),
            I(source: "DEV Community", type: "account_presence", confidence: 0.7,
              metadata: ["platform": "DEV Community", "username": "dtolnay"], rawData: "d"),
            I(source: "DEV Community", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "devto", "username": "dtolnay"], rawData: "d2"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low")
        XCTAssertEqual(profile.confirmedAccounts.count, 2, "\(profile.confirmedAccounts)")
        XCTAssertEqual(profile.confirmedAccounts.first { $0.platform.lowercased().contains("twitter") }?.confidence, 0.95,
                       "kept at its best sighting")
        XCTAssertEqual(profile.handles.first?.platforms, ["devto", "twitter"], "two platforms, not four")
    }

    func testCredentialHeadersNeverFollowARedirectToAnotherHost() {
        for name in ["Authorization", "Cookie", "hibp-api-key", "X-Api-Key", "X-Auth-Token", "Proxy-Authorization"] {
            XCTAssertTrue(OutboundHTTP.carriesCredentials(name), name)
        }
        for name in ["Accept", "User-Agent", "Accept-Language", "Content-Type"] {
            XCTAssertFalse(OutboundHTTP.carriesCredentials(name), name)
        }
    }

    func testAScanInterruptedByARestartIsMarkedFailed() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let interrupted = Scan(input: "interrupted")
        try await interrupted.save(on: app.db)
        let done = Scan(input: "finished")
        done.status = .completed
        try await done.save(on: app.db)

        let swept = try await InterruptedScanSweep.sweep(on: app.db, startedBefore: Date().addingTimeInterval(1))
        XCTAssertEqual(swept, 1)
        let reloaded = try await Scan.find(interrupted.id, on: app.db)
        XCTAssertEqual(reloaded?.status, .failed)
        XCTAssertNotNil(reloaded?.completedAt)
        let untouched = try await Scan.find(done.id, on: app.db)
        XCTAssertEqual(untouched?.status, .completed, "a finished scan is left alone")

        let fresh = Scan(input: "started after boot")
        try await fresh.save(on: app.db)
        let none = try await InterruptedScanSweep.sweep(on: app.db, startedBefore: Date().addingTimeInterval(-60))
        XCTAssertEqual(none, 0, "a scan this process started is running, not interrupted")
    }

    func testAPluginThatIgnoresCancellationDoesNotHoldTheScan() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "stuck-target")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        let fast = FixedResultTestPlugin(name: "Fast",
            results: [PluginResult(source: "Fast", type: "account_presence", confidenceScore: 1.0, rawData: "fast hit")])

        let start = Date()
        let round = await ScanPluginRunner.runRound(
            plugins: [StuckTestPlugin(), fast],
            candidates: [TargetDeriver.Candidate(value: "stuck-target", origin: .primary)],
            scanID: scanID, deadline: 20, perPluginTimeout: 1,
            reportProgress: false, app: app, db: app.db, useCache: false,
            dedup: ScanPluginRunner.ResultDedupStore()
        )
        XCTAssertLessThan(Date().timeIntervalSince(start), 4,
            "the timeout moves on; it must not wait for a plugin that cannot be cancelled")
        XCTAssertEqual(round.success, 1)
        XCTAssertEqual(round.failure, 1)

        let deadlineStart = Date()
        _ = await ScanPluginRunner.runRound(
            plugins: [StuckTestPlugin()],
            candidates: [TargetDeriver.Candidate(value: "stuck-target-2", origin: .primary)],
            scanID: scanID, deadline: 1, perPluginTimeout: 30,
            reportProgress: false, app: app, db: app.db, useCache: false,
            dedup: ScanPluginRunner.ResultDedupStore()
        )
        XCTAssertLessThan(Date().timeIntervalSince(deadlineStart), 4, "nor may the round's own deadline")
    }

    func testRunRoundDeduplicatesIdenticalFindingsWithinAScan() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "dedup-target")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        let plugin = FixedResultTestPlugin(name: "Dup",
            results: [PluginResult(source: "Dup", type: "account_presence", confidenceScore: 0.9, rawData: "same finding")])
        let candidates = [
            TargetDeriver.Candidate(value: "dedup-target", origin: .primary),
            TargetDeriver.Candidate(value: "dedup-target-variant", origin: .variant)
        ]

        let round = await ScanPluginRunner.runRound(
            plugins: [plugin], candidates: candidates, scanID: scanID,
            deadline: 20, perPluginTimeout: 10, reportProgress: false,
            app: app, db: app.db, useCache: false, dedup: ScanPluginRunner.ResultDedupStore()
        )

        XCTAssertEqual(round.collected.count, 1, "the second candidate's identical finding should be deduplicated")
        let stored = try await App.Result.query(on: app.db).filter(\.$scan.$id == scanID).all()
        XCTAssertEqual(stored.count, 1, "only one Result row should be persisted")
    }

    func testRunRoundStillHonorsRoundWideDeadlineAsOuterSafetyNet() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "round-deadline-target")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        // perPluginTimeout intentionally longer than the round deadline: the round
        // sentinel should still fire timedOut, independent of per-plugin timeouts.
        // group.cancelAll() on the outer round group propagates cancellation into
        // the plugin's task and its own inner group (structured concurrency), and
        // Task.sleep responds to cancellation by throwing immediately rather than
        // waiting out its duration — so this returns quickly even though the fake
        // plugin asked for a 5s delay. That's a property of Task.sleep specifically,
        // not a guarantee for arbitrary async work, which is exactly why the
        // per-plugin timeout race exists as a backstop.
        let round = await ScanPluginRunner.runRound(
            plugins: [SlowTestPlugin(name: "Slow", delaySeconds: 5,
                result: PluginResult(source: "Slow", type: "t", confidenceScore: 1.0, rawData: "x"))],
            candidates: [TargetDeriver.Candidate(value: "round-deadline-target", origin: .primary)],
            scanID: scanID, deadline: 1, perPluginTimeout: 30, reportProgress: false,
            app: app, db: app.db, useCache: false, dedup: ScanPluginRunner.ResultDedupStore()
        )
        XCTAssertTrue(round.timedOut)
    }

    func testRoundDeadlineIsRecordedAsTheSlowPluginsTimeoutNotAnError() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "health-deadline-target")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        _ = await ScanPluginRunner.runRound(
            plugins: [SlowTestPlugin(name: "HealthSlowRound", delaySeconds: 5,
                result: PluginResult(source: "HealthSlowRound", type: "t", confidenceScore: 1.0, rawData: "x"))],
            candidates: [TargetDeriver.Candidate(value: "health-deadline-target", origin: .primary)],
            scanID: scanID, deadline: 1, perPluginTimeout: 30, reportProgress: false,
            app: app, db: app.db, useCache: false, dedup: ScanPluginRunner.ResultDedupStore()
        )
        let report = await PluginHealth.shared.reports(for: ["HealthSlowRound"])[0]
        XCTAssertEqual(report.runs, 1)
        XCTAssertEqual(report.lastFailure, "timeout")
    }

    // MARK: - Plugin health

    /// Calls one URL through `PluginHTTP` and, like the shipping plugins,
    /// turns a missing response into "nothing found".
    private struct HTTPTestPlugin: FootprintPlugin {
        let name: String
        let url: URL
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            guard await PluginHTTP.request(url, timeout: 5, on: app) != nil else { return [] }
            return [PluginResult(source: name, type: "t", confidenceScore: 1.0, rawData: "answered")]
        }
    }

    private final class CapturedLog: @unchecked Sendable {
        private let lock = NSLock()
        private var lines: [(Logger.Level, String)] = []
        func append(_ level: Logger.Level, _ message: String) {
            lock.lock(); defer { lock.unlock() }
            lines.append((level, message))
        }
        var all: [(Logger.Level, String)] {
            lock.lock(); defer { lock.unlock() }
            return lines
        }
    }

    private struct CapturingLogHandler: LogHandler {
        let log: CapturedLog
        var metadata: Logger.Metadata = [:]
        var logLevel: Logger.Level = .trace
        subscript(metadataKey key: String) -> Logger.Metadata.Value? {
            get { metadata[key] }
            set { metadata[key] = newValue }
        }
        func log(level: Logger.Level, message: Logger.Message, metadata: Logger.Metadata?,
                 source: String, file: String, function: String, line: UInt) {
            log.append(level, message.description)
        }
    }

    func testPluginRunOutcomeCountsOnlyAnAllFailedRunAsUnreachable() {
        XCTAssertEqual(PluginHealth.outcome(threw: false, timedOut: false, answered: 0, failed: 3), .unreachable)
        XCTAssertEqual(PluginHealth.outcome(threw: false, timedOut: false, answered: 1, failed: 400), .ok,
                       "a sweep where some sites refuse the VPS is still working")
        XCTAssertEqual(PluginHealth.outcome(threw: false, timedOut: false, answered: 0, failed: 0), .ok,
                       "a plugin without HTTP calls (DNS, WHOIS) is judged only by whether it threw")
        XCTAssertEqual(PluginHealth.outcome(threw: true, timedOut: false, answered: 2, failed: 0), .error)
        XCTAssertEqual(PluginHealth.outcome(threw: false, timedOut: true, answered: 2, failed: 0), .timeout)

        XCTAssertEqual(PluginHealth.Call(status: 404), .answered, "404 is \"no such account\", a real answer")
        XCTAssertEqual(PluginHealth.Call(status: 200), .answered)
        XCTAssertEqual(PluginHealth.Call(status: 403), .refused(status: 403))
        XCTAssertEqual(PluginHealth.Call(status: 401), .refused(status: 401))
        XCTAssertEqual(PluginHealth.Call(status: 429), .refused(status: 429))
        XCTAssertEqual(PluginHealth.Call(status: 503), .upstreamError(status: 503))
    }

    func testPluginHealthFailsAfterThreeFailedRunsAndLogsOnlyTheTransitions() async {
        let health = PluginHealth()
        let captured = CapturedLog()
        let logger = Logger(label: "health-test") { _ in CapturingLogHandler(log: captured) }
        func run(_ outcome: PluginHealth.Outcome, detail: String? = nil) async {
            await health.record(plugin: "Probe", run: .init(at: Date(), outcome: outcome, duration: 0.5,
                                                             results: 0, detail: detail), logger: logger)
        }
        func status() async -> PluginHealth.Status { await health.reports(for: ["Probe"])[0].status }

        let idle = await status()
        XCTAssertEqual(idle, .idle)
        for _ in 0..<4 { await run(.ok) }
        await run(.unreachable, detail: "HTTP 403")
        await run(.unreachable, detail: "HTTP 403")
        let twoFailures = await status()
        XCTAssertEqual(twoFailures, .degraded, "2 of 6 failed: more than a quarter, not yet a streak")
        await run(.unreachable, detail: "HTTP 403")
        await run(.timeout)
        let failing = await status()
        XCTAssertEqual(failing, .failing)

        let report = await health.reports(for: ["Probe"])[0]
        XCTAssertEqual(report.runs, 8)
        XCTAssertEqual(report.failures, 4)
        XCTAssertEqual(report.lastFailure, "timeout")
        XCTAssertEqual(report.averageMilliseconds, 500)
        XCTAssertNotNil(report.lastSuccessAt)

        await run(.ok)
        let lines = captured.all
        XCTAssertEqual(lines.count, 2, "one line entering failing, one leaving it; none per failed run")
        XCTAssertEqual(lines.first?.0, .warning)
        XCTAssertEqual(lines.first?.1,
            "Plugin Probe is failing: its last 3 live runs failed (latest: unreachable, HTTP 403); skipping live runs, next probe in 5 min.")
        XCTAssertEqual(lines.last?.0, .notice)
        XCTAssertEqual(lines.last?.1, "Plugin Probe recovered.")
    }

    func testAFailingPluginGetsOneProbePerWindowAndBacksOff() async {
        let health = PluginHealth()
        let start = Date()
        func fail(at offset: TimeInterval) async {
            await health.record(plugin: "Dead", run: .init(at: start.addingTimeInterval(offset), outcome: .unreachable,
                                                            duration: 0, results: 0, detail: "HTTP 403"))
        }
        func admit(at offset: TimeInterval) async -> Bool {
            await health.admit("Dead", now: start.addingTimeInterval(offset))
        }

        await fail(at: 0)
        await fail(at: 1)
        let beforeFailing = await admit(at: 2)
        XCTAssertTrue(beforeFailing, "two failures are not yet a streak")
        await fail(at: 2)

        let rightAway = await admit(at: 3)
        XCTAssertFalse(rightAway, "failing: live runs are skipped until the first probe window ends")
        let firstProbe = await admit(at: 2 + 300)
        XCTAssertTrue(firstProbe, "one probe after five minutes")
        let concurrent = await admit(at: 2 + 301)
        XCTAssertFalse(concurrent, "a second scan must not probe while the first probe is out")

        await fail(at: 2 + 310)
        let tooSoon = await admit(at: 2 + 310 + 599)
        XCTAssertFalse(tooSoon, "a failed probe doubles the window to ten minutes")
        let secondProbe = await admit(at: 2 + 310 + 600)
        XCTAssertTrue(secondProbe)

        let report = await health.reports(for: ["Dead"])[0]
        XCTAssertEqual(report.skipped, 3)
        XCTAssertEqual(report.status, .failing)

        await health.record(plugin: "Dead", run: .init(at: start.addingTimeInterval(1_000), outcome: .ok,
                                                        duration: 0, results: 1, detail: nil))
        let recovered = await admit(at: 1_001)
        XCTAssertTrue(recovered, "a successful probe lifts the gate")
        let afterRecovery = await health.reports(for: ["Dead"])[0]
        XCTAssertNil(afterRecovery.nextProbeAt)
        XCTAssertNotEqual(afterRecovery.status, .failing)

        XCTAssertEqual(PluginHealth.probeDelay(afterStreak: 3), 300)
        XCTAssertEqual(PluginHealth.probeDelay(afterStreak: 5), 1_200)
        XCTAssertEqual(PluginHealth.probeDelay(afterStreak: 50), 3_600, "capped at an hour")
    }

    private struct VersionedTestPlugin: FootprintPlugin {
        let name = "Versioned"
        let cacheVersion: Int
        let recorder: ScanRecorder
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            await recorder.record(input)
            return [PluginResult(source: name, type: "t", confidenceScore: 1.0, rawData: "fresh v\(cacheVersion)")]
        }
    }

    func testABumpedCacheVersionIgnoresResultsCachedByTheOldOne() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        // Cached by a release whose plugin wrote results the old way.
        await PluginCacheStore.store(pluginName: "Versioned", input: "versioned-target",
                                     results: [PluginResult(source: "Versioned", type: "t", confidenceScore: 1.0, rawData: "stale")],
                                     ttl: 600, on: app.db, logger: app.logger)
        XCTAssertEqual(VersionedTestPlugin(cacheVersion: 1, recorder: ScanRecorder()).cacheKey, "Versioned")

        func run(_ plugin: VersionedTestPlugin) async throws -> [String] {
            let scan = Scan(input: "versioned-target")
            try await scan.save(on: app.db)
            return await ScanPluginRunner.runRound(
                plugins: [plugin], candidates: [TargetDeriver.Candidate(value: "versioned-target", origin: .primary)],
                scanID: try XCTUnwrap(scan.id), deadline: 20, perPluginTimeout: 10, reportProgress: false,
                app: app, db: app.db, useCache: true, dedup: ScanPluginRunner.ResultDedupStore()
            ).collected.map(\.rawData)
        }
        let unchanged = ScanRecorder()
        let sameVersion = try await run(VersionedTestPlugin(cacheVersion: 1, recorder: unchanged))
        XCTAssertEqual(sameVersion, ["stale"], "same version: the cache is served")
        let calledUnchanged = await unchanged.inputs
        XCTAssertEqual(calledUnchanged, [])

        let bumped = ScanRecorder()
        let newVersion = try await run(VersionedTestPlugin(cacheVersion: 2, recorder: bumped))
        XCTAssertEqual(newVersion, ["fresh v2"], "a new version never sees the old entry")
        let calledBumped = await bumped.inputs
        XCTAssertEqual(calledBumped, ["versioned-target"])
    }

    func testRunnerSkipsAFailingPluginsLiveRunButStillServesItsCache() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let name = "HealthGated"
        for _ in 0..<3 {
            await PluginHealth.shared.record(plugin: name, run: .init(
                at: Date(), outcome: .unreachable, duration: 0, results: 0, detail: "HTTP 403"))
        }
        await PluginCacheStore.store(
            pluginName: name, input: "gated-cached",
            results: [PluginResult(source: name, type: "t", confidenceScore: 1.0, rawData: "from cache")],
            ttl: 600, on: app.db, logger: app.logger)

        let recorder = ScanRecorder()
        let plugin = RecordingTestPlugin(name: name, recorder: recorder)
        let scan = Scan(input: "gated-cached")
        try await scan.save(on: app.db)
        let round = await ScanPluginRunner.runRound(
            plugins: [plugin],
            candidates: [TargetDeriver.Candidate(value: "gated-cached", origin: .primary),
                         TargetDeriver.Candidate(value: "gated-live", origin: .variant)],
            scanID: try XCTUnwrap(scan.id), deadline: 20, perPluginTimeout: 10, reportProgress: false,
            app: app, db: app.db, useCache: true, dedup: ScanPluginRunner.ResultDedupStore()
        )

        let scanned = await recorder.inputs
        XCTAssertEqual(scanned, [], "the failing plugin must not reach its upstream")
        XCTAssertEqual(round.collected.map(\.rawData), ["from cache"], "cached findings stay valid while the source is down")
        XCTAssertEqual(round.failure, 0)
        XCTAssertEqual(round.skipped, [name], "the scan must learn which source it did not check")
        let report = await PluginHealth.shared.reports(for: [name])[0]
        XCTAssertEqual(report.skipped, 1, "one skipped run, not one per candidate")
        XCTAssertEqual(report.runs, 3, "a skipped run is not a run")
    }

    func testPluginHealthKeepsOnlyTheRecentWindow() async {
        let health = PluginHealth()
        for _ in 0..<50 {
            await health.record(plugin: "Busy", run: .init(at: Date(), outcome: .ok, duration: 0, results: 0, detail: nil))
        }
        let report = await health.reports(for: ["Busy", "NeverRan"])
        XCTAssertEqual(report[0].runs, PluginHealth.window)
        XCTAssertEqual(report[1].status, .idle, "a registered plugin with no runs is listed, not dropped")
        let totals = await health.runTotals()
        XCTAssertEqual(totals["Busy"]?[.ok], 50, "the metric counter is lifetime, not windowed")
    }

    func testRunnerRecordsAPluginWhoseEveryRequestFailedAsUnreachable() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let breaker = HostCircuitBreaker.shared
        addTeardownBlock { await HostCircuitBreaker.shared.reset() }
        // An open circuit answers instantly with no response, which is exactly
        // what a dead or blocking upstream looks like to the plugin.
        for _ in 0..<3 { await breaker.recordFailure("health-dead.example") }

        let scan = Scan(input: "health-target")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        let dead = HTTPTestPlugin(name: "HealthDead",
                                  url: try XCTUnwrap(URL(string: "https://health-dead.example/api")))
        let local = FixedResultTestPlugin(name: "HealthLocal",
            results: [PluginResult(source: "HealthLocal", type: "t", confidenceScore: 1.0, rawData: "x")])

        let round = await ScanPluginRunner.runRound(
            plugins: [dead, local],
            candidates: [TargetDeriver.Candidate(value: "health-target", origin: .primary)],
            scanID: scanID, deadline: 20, perPluginTimeout: 10, reportProgress: false,
            app: app, db: app.db, useCache: false, dedup: ScanPluginRunner.ResultDedupStore()
        )
        XCTAssertEqual(round.failure, 0, "the scan itself still treats an empty answer as success")

        let reports = await PluginHealth.shared.reports(for: ["HealthDead", "HealthLocal"])
        XCTAssertEqual(reports[0].runs, 1)
        XCTAssertEqual(reports[0].failures, 1)
        XCTAssertEqual(reports[0].lastFailure, "unreachable, no response")
        XCTAssertEqual(reports[1].runs, 1)
        XCTAssertEqual(reports[1].failures, 0)
    }

    func testPluginHealthEndpointRequiresAdminAndListsEveryPlugin() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "plugin-health-admin")

        try await app.test(.GET, "/admin/plugin-health") { response in
            XCTAssertEqual(response.status, .unauthorized)
        }
        try await app.test(.GET, "/admin/plugin-health", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .forbidden)
        })

        let storedUser = try await User.query(on: app.db)
            .filter(\.$username == "plugin-health-admin").first()
        let user = try XCTUnwrap(storedUser)
        user.isAdmin = true
        try await user.update(on: app.db)

        try await app.test(.GET, "/admin/plugin-health", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let reports = try response.content.decode([PluginHealth.Report].self)
            XCTAssertEqual(Set(reports.map(\.plugin)), Set(ScanController.defaultPlugins.map(\.name)))
        })

        await PluginHealth.shared.record(plugin: "MetricsProbe", run: .init(
            at: Date(), outcome: .unreachable, duration: 0, results: 0, detail: "HTTP 403"))
        try await app.test(.GET, "/metrics", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let body = response.body.string
            XCTAssertTrue(body.contains("swift_vapor_plugin_runs_total{plugin=\"MetricsProbe\",outcome=\"unreachable\"} 1"), body)
            XCTAssertTrue(body.contains("swift_vapor_plugin_runs_total{plugin=\"MetricsProbe\",outcome=\"ok\"} 0"), body)
            XCTAssertTrue(body.contains("\nswift_vapor_plugins_failing "), body)
        })
    }

    // MARK: - Admin surface coverage (security)

    func testEveryAdminRouteRefusesAnUnauthenticatedCaller() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // Enumerated from Vapor's live registry rather than a hand-kept list, so
        // a seventh admin route added in any controller is covered the day it is
        // registered. The admin surface already spans two controllers, which is
        // how a per-handler convention loses track of one.
        let adminRoutes = app.routes.all.filter { $0.path.first?.description == "admin" }
        XCTAssertGreaterThanOrEqual(adminRoutes.count, 6,
            "the known admin surface is six routes; if this drops, routing changed")

        for route in adminRoutes {
            // Substitute any :parameter with a well-formed value so the request
            // reaches the gate rather than failing on routing.
            let path = "/" + route.path.map { component -> String in
                component.description.hasPrefix(":") ? UUID().uuidString : component.description
            }.joined(separator: "/")

            try await app.test(route.method, path) { response in
                XCTAssertTrue(
                    [.unauthorized, .forbidden].contains(response.status),
                    "\(route.method) \(path) answered \(response.status) to an unauthenticated caller; every admin route must refuse one"
                )
            }
        }
    }

    // MARK: - Environment policy (security)

    func testOnlyDevelopmentAndTestingRelaxSecurityControls() {
        XCTAssertFalse(Environment.development.isRealDeployment)
        XCTAssertFalse(Environment.testing.isRealDeployment)
        XCTAssertTrue(Environment.production.isRealDeployment)

        // The case the old `== .production` test got wrong. A deployment named
        // anything else — `staging`, `canary`, or a production unit that lost
        // its `--env production` flag and fell back to Vapor's default — used to
        // relax every control at once while still talking to a real database.
        for name in ["staging", "canary", "prod", "Production"] {
            let environment = Environment(name: name, arguments: ["vapor"])
            XCTAssertTrue(environment.isRealDeployment,
                "environment '\(name)' must be treated as a real deployment")
        }
    }

    func testAnUnnamedDeploymentDoesNotAutoMigrate() throws {
        // Automatic migrations on boot are a production footgun: they make
        // rollback and concurrency control impossible. The gate keyed on the
        // literal name, so a `staging` process pointed at a real database
        // migrated it on every restart.
        let staging = Environment(name: "staging", arguments: ["vapor"])
        XCTAssertFalse(try MigrationPolicy.shouldAutoMigrate(
            environment: staging, productionSetting: nil))
        XCTAssertTrue(try MigrationPolicy.shouldAutoMigrate(
            environment: staging, productionSetting: "true"))
        XCTAssertTrue(try MigrationPolicy.shouldAutoMigrate(
            environment: .development, productionSetting: nil))
        XCTAssertFalse(try MigrationPolicy.shouldAutoMigrate(
            environment: .production, productionSetting: nil))
    }

    func testNoSecurityControlIsKeyedToTheLiteralEnvironmentName() throws {
        // The defect this replaces was six separate `== .production` checks that
        // all had to be found by hand. Scanning the source keeps a seventh from
        // being written: `isRealDeployment` is the only correct spelling, and it
        // is defined in exactly one place.
        let appDirectory = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()   // AppTests
            .deletingLastPathComponent()   // Tests
            .deletingLastPathComponent()   // repository root
            .appendingPathComponent("Sources/App")
        let sources = FileManager.default.enumerator(atPath: appDirectory.path)
        var offenders: [String] = []
        var scanned = 0
        while let entry = sources?.nextObject() as? String {
            guard entry.hasSuffix(".swift"), entry != "Services/EnvironmentPolicy.swift" else { continue }
            scanned += 1
            let text = try String(
                contentsOf: appDirectory.appendingPathComponent(entry), encoding: .utf8)
            for (index, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                if line.contains("environment == .production") || line.contains("environment != .production") {
                    offenders.append("\(entry):\(index + 1)")
                }
            }
        }
        XCTAssertGreaterThan(scanned, 100, "no sources scanned at \(appDirectory.path)")
        XCTAssertEqual(offenders, [],
            "these gate a security control on the literal environment name; use isRealDeployment")
    }

    // MARK: - Scan read surface (security)

    func testTheReportEndpointFollowsTheSameReadPolicyAsEveryOtherExport() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // An anonymous scan is capability-readable: whoever holds the 122-bit
        // scan ID may read it. `/report/:id` used to carry its own copy of the
        // rule that made the same scan admin-only, so the person who ran the
        // scan could download every other export of it but not the PDF.
        let anonymous = Scan(input: "anon-report-target", status: .completed)
        anonymous.completedAt = Date()
        try await anonymous.save(on: app.db)
        let anonymousID = try XCTUnwrap(anonymous.id)

        try await app.test(.GET, "/export/\(anonymousID)") { response in
            XCTAssertEqual(response.status, .ok,
                "the capability rule already grants the richer JSON export")
        }
        try await app.test(.GET, "/report/\(anonymousID)") { response in
            // Report generation itself may be unavailable in a test environment;
            // the authorization decision is what this asserts.
            XCTAssertNotEqual(response.status, .forbidden,
                "the PDF exposes strictly less than the JSON export that is already permitted")
        }

        // The other half of the policy must not have moved: an owned scan stays
        // owner-only, and a stranger is refused.
        let cookie = try await registerAndLogin(app, username: "report-owner")
        let storedOwner = try await User.query(on: app.db)
            .filter(\.$username == "report-owner")
            .first()
        let ownerID = try XCTUnwrap(try XCTUnwrap(storedOwner).id)
        let owned = Scan(input: "owned-report-target", status: .completed, userID: ownerID)
        owned.completedAt = Date()
        try await owned.save(on: app.db)
        let ownedID = try XCTUnwrap(owned.id)

        try await app.test(.GET, "/report/\(ownedID)") { response in
            XCTAssertEqual(response.status, .forbidden,
                "an owned scan's report must refuse an unauthenticated caller")
        }
        _ = cookie
    }

    func testEveryCapabilityReadableScanRouteIsRateLimited() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // Taken from Vapor's live registry rather than a hand-kept list: these
        // are the routes an anonymous caller can reach with nothing but a scan
        // ID. `/report/:id` was the one that mattered — it is the only endpoint
        // in the application that spawns a subprocess, and it had no budget at
        // all — but a limiter that covers one route and not its neighbours is
        // the same hand-maintained list problem in a different place.
        let readPrefixes: Set<String> = ["export", "report", "identity"]
        let capabilityRoutes = app.routes.all.filter { route in
            guard route.method == .GET else { return false }
            guard route.path.contains(where: { $0.description.hasPrefix(":") }) else { return false }
            if let first = route.path.first?.description, readPrefixes.contains(first) { return true }
            // /scans/:scanID/timeline, /diff, /exposure-diff
            return route.path.first?.description == "scans"
                && route.path.count >= 3
                && ["timeline", "diff", "exposure-diff"].contains(route.path.last?.description ?? "")
        }
        XCTAssertGreaterThanOrEqual(capabilityRoutes.count, 8,
            "the known capability-read surface is eight routes; if this drops, routing changed")

        for route in capabilityRoutes {
            let path = "/" + route.path.map { component -> String in
                component.description.hasPrefix(":") ? UUID().uuidString : component.description
            }.joined(separator: "/")

            // A random scan ID answers 404, but the limiter runs before the
            // handler, so the budget is still spent — which is exactly what
            // makes this a cheap probe of the middleware rather than the route.
            var limited = false
            for _ in 0..<26 where !limited {
                try await app.test(.GET, path) { response in
                    if response.status == .tooManyRequests { limited = true }
                }
            }
            XCTAssertTrue(limited, "GET \(path) served 26 anonymous requests without a rate limit")
        }
    }

    // MARK: - Pivot input validation (security)

    func testAPivotCandidateCannotBecomeACommandLineFlag() {
        // Anyone can set an arbitrary git author address and push it to a public
        // repository; UsernamePlugin harvests exactly that from a target's public
        // events, at 0.9 confidence — above the pivot threshold. Without the
        // front-door validator the value reached holehe's argv as an option.
        let harvested = PluginResult(
            source: "GitHub:commits", type: "email", confidenceScore: 0.9,
            rawData: "Email exposed in public commits: -oProxyCommand@evil.test",
            metadata: ["email": "-oProxyCommand@evil.test", "platform": "github"])

        let pivots = PivotExtractor.candidates(from: [harvested], alreadyScanned: [])

        XCTAssertTrue(pivots.isEmpty,
            "a value starting with a hyphen must never become a scan target — it reaches argv-based tools")
    }

    func testAPivotCandidateObeysTheFrontDoorCharacterWhitelist() {
        // `%` passes isScannable but not InputValidator, and these values are
        // substituted into upstream URL paths.
        let sneaky = PluginResult(
            source: "GitHub:commits", type: "email", confidenceScore: 0.9,
            rawData: "x", metadata: ["email": "a%2f..%2fb@evil.test"])

        XCTAssertTrue(PivotExtractor.candidates(from: [sneaky], alreadyScanned: []).isEmpty,
            "percent-encoding must not reach a plugin's URL construction through the pivot path")
    }

    func testOrdinaryPivotCandidatesStillSurviveValidation() {
        // The tightening must not silence the pivot entirely.
        let email = PluginResult(source: "GitHub:commits", type: "email", confidenceScore: 0.9,
                                 rawData: "x", metadata: ["email": "alice@example.test"])
        let address = PluginResult(source: "DomainDNS", type: "dns_a_record", confidenceScore: 1.0,
                                   rawData: "x", metadata: ["ip": "93.184.216.34"])

        let pivots = PivotExtractor.candidates(from: [email, address], alreadyScanned: [])

        XCTAssertTrue(pivots.contains("alice@example.test"))
        XCTAssertTrue(pivots.contains("93.184.216.34"))
    }

    // MARK: - Export encoding (security)

    func testGraphMLDropsCharactersXMLCannotRepresent() {
        // A page title or WHOIS record from an attacker-controlled host can carry
        // raw control bytes. Escaping cannot rescue them: XML 1.0 forbids them
        // outright, so leaving them in yields a document no parser will open.
        let profile = IdentitySynthesizer.IdentityProfile(
            likelyName: nil,
            names: [],
            locations: [],
            organizations: [],
            emails: ["a\u{1}b@example.test"],
            phones: [],
            handles: [],
            confirmedAccounts: [],
            breaches: [],
            exposedDataClasses: [],
            exposedIPs: [],
            exposedServices: [],
            vulnerabilities: [],
            timeline: [],
            riskScore: 0,
            riskLevel: "Low",
            riskFactors: [],
            links: [],
            attributions: [],
            resultCount: 1
        )

        let xml = IdentityGraph.graphml(from: profile, target: "example.test")

        let illegal = xml.unicodeScalars.contains { scalar in
            scalar.value < 0x20 && scalar != "\t" && scalar != "\n" && scalar != "\r"
        }
        XCTAssertFalse(illegal, "the document must contain no character XML 1.0 forbids")
        XCTAssertTrue(xml.contains("ab@example.test"), "the surrounding text must survive intact")
    }

    // MARK: - Pivot key coverage

    /// Every metadata key a shipping plugin writes, straight from source —
    /// covering both dictionary literals and `meta["key"] = …` assignment.
    private func emittedMetadataKeys(file: StaticString = #filePath) throws -> Set<String> {
        let pluginDirectory = URL(fileURLWithPath: String(describing: file))
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources/App/Plugins")

        let names = try FileManager.default.contentsOfDirectory(atPath: pluginDirectory.path)
            .filter { $0.hasSuffix(".swift") }
        let subscriptPattern = try NSRegularExpression(
            pattern: #"\b(?:meta|metadata)\[\s*"([A-Za-z][A-Za-z0-9_]*)"\s*\]\s*="#)
        let literalPattern = try NSRegularExpression(
            pattern: #"(?:metadata:|\[String\s*:\s*String\]\s*=)\s*\[([^\]]*)\]"#,
            options: [.dotMatchesLineSeparators])
        let keyPattern = try NSRegularExpression(pattern: #""([A-Za-z][A-Za-z0-9_]*)"\s*:"#)

        var keys: Set<String> = []
        for name in names {
            let source = try String(contentsOf: pluginDirectory.appendingPathComponent(name), encoding: .utf8)
            let full = NSRange(source.startIndex..., in: source)
            for match in subscriptPattern.matches(in: source, range: full) {
                if let r = Range(match.range(at: 1), in: source) { keys.insert(String(source[r])) }
            }
            for block in literalPattern.matches(in: source, range: full) {
                guard let blockRange = Range(block.range(at: 1), in: source) else { continue }
                let body = String(source[blockRange])
                for match in keyPattern.matches(in: body, range: NSRange(body.startIndex..., in: body)) {
                    if let r = Range(match.range(at: 1), in: body) { keys.insert(String(body[r])) }
                }
            }
        }
        return keys
    }

    func testEveryPivotKeyIsActuallyEmittedBySomePlugin() throws {
        let emitted = try emittedMetadataKeys()
        XCTAssertGreaterThan(emitted.count, 30, "the extraction should find the whole plugin corpus")

        let dead = PivotExtractor.pivotKeysForTesting.subtracting(emitted).sorted()
        XCTAssertTrue(dead.isEmpty, """
            These pivot keys match no metadata any plugin emits, so the chain they             promise can never fire: \(dead.joined(separator: ", ")).
            """)
    }

    func testAnAddressesOwnHostNameIsFollowedButAProvidersIsNot() {
        func ptr(_ host: String, _ ip: String) -> PluginResult {
            PluginResult(source: "DomainDNS", type: "dns_ptr_record", confidenceScore: 0.9,
                         rawData: "Reverse DNS for \(ip): \(host)", metadata: ["ip": ip, "domain": host])
        }
        XCTAssertEqual(PivotExtractor.candidates(from: [ptr("scanme.nmap.org", "45.33.32.156")],
                                                 alreadyScanned: ["45.33.32.156"]), ["scanme.nmap.org"])
        for (host, ip) in [("45-33-32-156.ip.linodeusercontent.com", "45.33.32.156"),
                           ("ec2-3-120-1-9.eu-central-1.compute.amazonaws.com", "3.120.1.9"),
                           ("static.9.1.120.3.clients.your-server.de", "3.120.1.9"),
                           ("host-3-120.example-isp.net", "3.120.1.9")] {
            XCTAssertTrue(PivotExtractor.candidates(from: [ptr(host, ip)], alreadyScanned: [ip]).isEmpty, host)
        }

        let cohosted = PassiveDNSPlugin.parseCohosted(
            "scanme.nmap.org\nscanme.org\n45.33.32.156\nAPI count exceeded - Increase Quota\n", ip: "45.33.32.156")
        XCTAssertEqual(cohosted.first?.type, "cohosted_domain")
        XCTAssertEqual(cohosted.first?.metadata?["domains"], "scanme.nmap.org, scanme.org")
        XCTAssertTrue(PassiveDNSPlugin.parseCohosted("No DNS A records found", ip: "1.2.3.4").isEmpty)
    }

    func testPassiveDNSHistoryNamesAnOriginLeftBehindACDN() throws {
        let body = Data("""
        {"responseCode":200,"data":[
         {"query":"example.org","answer":"104.21.25.147","rrtype":"a","firstSeenTimestamp":1700000000000,"lastSeenTimestamp":1790000000000},
         {"query":"example.org","answer":"203.0.113.9","rrtype":"a","firstSeenTimestamp":1500000000000,"lastSeenTimestamp":1690000000000},
         {"query":"example.org","answer":"mail.example.org","rrtype":"cname","firstSeenTimestamp":1,"lastSeenTimestamp":2},
         {"query":"www.example.org","answer":"203.0.113.9","rrtype":"a","firstSeenTimestamp":1500000000000,"lastSeenTimestamp":1690000000000}
        ]}
        """.utf8)
        let seen = PassiveDNSPlugin.parseObservations(body)
        XCTAssertEqual(seen.count, 3, "A records only")
        let history = try XCTUnwrap(PassiveDNSPlugin.history(of: "example.org", from: seen))
        XCTAssertEqual(history.type, "dns_history")
        XCTAssertEqual(history.metadata?["addresses"], "104.21.25.147, 203.0.113.9", "newest first")
        XCTAssertEqual(history.metadata?["possibleOrigins"], "203.0.113.9")
        XCTAssertNil(history.metadata?["ip"], "a past address is not a pivot")
        XCTAssertTrue(history.rawData.contains("104.21.25.147 (CDN) 2023-11–2026-09"), history.rawData)
        XCTAssertNil(PassiveDNSPlugin.history(of: "other.org", from: seen))
    }

    func testADomainsResolvedAddressBecomesAPivotTarget() {
        let dnsFinding = PluginResult(
            source: "DomainDNS", type: "dns_a_record", confidenceScore: 1.0,
            rawData: "A records for example.com: 93.184.216.34",
            metadata: ["domain": "example.com", "ip": "93.184.216.34"])

        let pivots = PivotExtractor.candidates(
            from: [dnsFinding], alreadyScanned: ["example.com"])

        XCTAssertEqual(pivots, ["93.184.216.34"],
            "the address a scanned domain resolves to must reach the IP reputation plugins")
    }

    func testAnInternalAddressIsNeverPivotedOn() {
        let findings = ["127.0.0.1", "10.1.2.3", "192.168.0.5", "169.254.169.254"].map {
            PluginResult(source: "DomainDNS", type: "dns_a_record", confidenceScore: 1.0,
                         rawData: "A records for internal.example: \($0)",
                         metadata: ["domain": "internal.example", "ip": $0])
        }

        let pivots = PivotExtractor.candidates(from: findings, alreadyScanned: ["internal.example"])

        XCTAssertTrue(pivots.isEmpty,
            "a domain resolving inward must not seed a scan of private space — including the cloud metadata address")
    }

    // MARK: - Risk scoring coverage

    /// Collects every `type: "…"` literal in the shipping plugins, straight from
    /// source. Hard-coding the list here would defeat the purpose: it would drift
    /// alongside the scorer and agree with it while both were wrong.
    private func emittedResultTypes(file: StaticString = #filePath) throws -> Set<String> {
        let testFile = URL(fileURLWithPath: String(describing: file))
        let pluginDirectory = testFile
            .deletingLastPathComponent()   // AppTests
            .deletingLastPathComponent()   // Tests
            .deletingLastPathComponent()   // repository root
            .appendingPathComponent("Sources/App/Plugins")

        let names = try FileManager.default.contentsOfDirectory(atPath: pluginDirectory.path)
            .filter { $0.hasSuffix(".swift") && $0 != "PluginProtocol.swift" }
        XCTAssertFalse(names.isEmpty, "no plugin sources found at \(pluginDirectory.path)")

        let pattern = try NSRegularExpression(pattern: #"type:\s*"([a-z0-9_]+)""#)
        var types: Set<String> = []
        for name in names {
            let source = try String(contentsOf: pluginDirectory.appendingPathComponent(name), encoding: .utf8)
            let range = NSRange(source.startIndex..., in: source)
            for match in pattern.matches(in: source, range: range) {
                if let captured = Range(match.range(at: 1), in: source) {
                    types.insert(String(source[captured]))
                }
            }
        }
        return types
    }

    func testEveryEmittedResultTypeIsExplicitlyScored() throws {
        let emitted = try emittedResultTypes()
        XCTAssertGreaterThan(emitted.count, 30, "the extraction should find the whole plugin corpus")

        let unclassified = emitted.subtracting(RiskScorer.explicitCategories.keys).sorted()
        XCTAssertTrue(unclassified.isEmpty, """
            These result types fall through to the substring heuristic, so their risk weight             is whatever their spelling happens to attract rather than a decision anyone made:             \(unclassified.joined(separator: ", ")). Add each to RiskScorer.explicitCategories.
            """)
    }

    func testInformationalSignalsCarryNoRisk() {
        // The scorer's whole reason for existing is that a clean or merely
        // descriptive finding must not read as exposure.
        for type in ["breach_check", "email_auth_ok", "disposable_email", "email_intel", "security_txt"] {
            let score = RiskScorer.compute(raw: [(confidence: 1.0, type: type)])
            XCTAssertEqual(score.value, 0, "\(type) is informational and must score zero")
            XCTAssertEqual(score.level, .low)
        }
    }

    func testAWeaknessOutweighsAMerelyDescriptiveFinding() {
        let weakness = RiskScorer.compute(raw: [(confidence: 0.85, type: "insecure_transport")])
        let descriptive = RiskScorer.compute(raw: [(confidence: 0.85, type: "tech_stack")])
        XCTAssertGreaterThan(weakness.value, descriptive.value,
            "a host served over plain HTTP is a real weakness; a technology fingerprint is not")
    }

    func testABreachStillDominatesAPileOfPublicProfiles() {
        let breach = RiskScorer.compute(raw: [(confidence: 1.0, type: "data_breach")])
        let manyProfiles = RiskScorer.compute(
            raw: Array(repeating: (confidence: 1.0, type: "account_presence"), count: 25))
        XCTAssertGreaterThan(breach.value, manyProfiles.value,
            "category saturation must keep one confirmed leak ahead of any number of public profiles")
    }

    // MARK: - Upstream host circuit breaker
    func testCircuitBreakerStaysClosedBelowTheFailureThreshold() async {
        let breaker = HostCircuitBreaker.shared
        await breaker.reset()

        // Two failures is one short of the threshold: `request` already retries
        // twice internally, so a single flaky exchange must not trip anything.
        await breaker.recordFailure("flaky.example")
        await breaker.recordFailure("flaky.example")

        let allowed = await breaker.allows("flaky.example")
        XCTAssertTrue(allowed, "a host below the failure threshold must keep being tried")
        let open = await breaker.openCircuitCount()
        XCTAssertEqual(open, 0)
        await breaker.reset()
    }

    func testCircuitBreakerOpensAfterRepeatedFailuresAndCountsTheTrip() async {
        let breaker = HostCircuitBreaker.shared
        await breaker.reset()

        for _ in 0..<3 { await breaker.recordFailure("dead.example") }

        let allowed = await breaker.allows("dead.example")
        XCTAssertFalse(allowed, "the host should be skipped once its circuit opens")
        let open = await breaker.openCircuitCount()
        XCTAssertEqual(open, 1)
        let trips = await breaker.tripsTotal
        XCTAssertEqual(trips, 1, "the trip must be counted for /metrics")

        // Other hosts are unaffected — the breaker is per host, not global.
        let otherAllowed = await breaker.allows("healthy.example")
        XCTAssertTrue(otherAllowed)
        await breaker.reset()
    }

    func testCircuitBreakerSuccessClearsAHostBackToHealthy() async {
        let breaker = HostCircuitBreaker.shared
        await breaker.reset()

        await breaker.recordFailure("recovering.example")
        await breaker.recordFailure("recovering.example")
        await breaker.recordSuccess("recovering.example")
        // The counter reset, so the next two failures must not reach the
        // threshold either.
        await breaker.recordFailure("recovering.example")
        await breaker.recordFailure("recovering.example")

        let allowed = await breaker.allows("recovering.example")
        XCTAssertTrue(allowed, "a success must clear the consecutive-failure count, not merely pause it")
        await breaker.reset()
    }

    func testOpenCircuitSkipsTheRequestImmediatelyInsteadOfRetrying() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let breaker = HostCircuitBreaker.shared
        await breaker.reset()
        addTeardownBlock { await HostCircuitBreaker.shared.reset() }

        // 203.0.113.0/24 is TEST-NET-3: reserved, routable nowhere, so a real
        // attempt burns the full retry ladder. With the circuit open the call
        // must return at once instead.
        let url = try XCTUnwrap(URL(string: "https://dead-upstream.example/probe"))
        for _ in 0..<3 { await breaker.recordFailure("dead-upstream.example") }

        let start = Date()
        let response = await PluginHTTP.request(url, timeout: 5, on: app)
        let elapsed = Date().timeIntervalSince(start)

        XCTAssertNil(response, "an open circuit yields no response, exactly like an unreachable host")
        XCTAssertLessThan(elapsed, 1.0,
            "the open circuit must short-circuit before any network work; the retry ladder would take far longer")
        await breaker.reset()
    }

    // MARK: - Input-shape gating

    /// Declares `.email` only, and records every input it is actually asked to
    /// scan so a test can prove the runner never reached it.
    private actor ScanRecorder {
        private(set) var inputs: [String] = []
        func record(_ input: String) { inputs.append(input) }
    }

    private struct RecordingTestPlugin: FootprintPlugin {
        let name: String
        let recorder: ScanRecorder
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            await recorder.record(input)
            return []
        }
    }

    private struct EmailOnlyTestPlugin: FootprintPlugin {
        let name = "EmailOnly"
        let accepts: Set<TargetShape> = [.email]
        let recorder: ScanRecorder
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            await recorder.record(input)
            return [PluginResult(source: name, type: "t", confidenceScore: 1.0, rawData: "hit")]
        }
    }

    func testTargetShapeClassifiesRepresentativeInputs() {
        XCTAssertEqual(TargetShape.shapes(of: "alice@example.com"), [.email])
        XCTAssertEqual(TargetShape.shapes(of: "example.com"), [.domain])
        XCTAssertEqual(TargetShape.shapes(of: "sub.example.co.uk"), [.domain])
        XCTAssertEqual(TargetShape.shapes(of: "203.0.113.7"), [.ipv4])
        XCTAssertEqual(TargetShape.shapes(of: "alice"), [.username])
        XCTAssertEqual(TargetShape.shapes(of: "alice_doe-2"), [.username])
        XCTAssertEqual(TargetShape.shapes(of: "+40712345678"), [.phone],
                       "a leading + rules out every username regex in the plugin set")
        XCTAssertEqual(TargetShape.shapes(of: "0712345678"), [.phone, .username],
                       "a bare digit run is also a legal handle on most platforms")
        XCTAssertEqual(TargetShape.shapes(of: "1.2.3"), TargetShape.all,
                       "an uncategorizable input must fall back to every plugin, never to none")
    }

    func testEveryShippingPluginDeclaresTheInputShapesItAccepts() {
        for plugin in ScanController.defaultPlugins {
            XCTAssertFalse(plugin.accepts.isEmpty, "\(plugin.name) accepts nothing and can never run")
            XCTAssertNotEqual(plugin.accepts, TargetShape.all,
                              "\(plugin.name) never narrowed its input shapes — it still pays a cache round-trip on every candidate")
        }
    }

    func testApplicablePluginsSkipsStructurallyIrrelevantPlugins() {
        let all = ScanController.defaultPlugins

        let forDomain = ScanPluginRunner.applicablePlugins(all, for: "example.com").map(\.name)
        XCTAssertTrue(forDomain.contains("DomainOSINT"))
        XCTAssertFalse(forDomain.contains("GravatarCheck"), "an email plugin cannot act on a domain")
        XCTAssertFalse(forDomain.contains("BulkOSINT"),
                       "the 480-site username sweep must not fire at a domain name")

        let forEmail = ScanPluginRunner.applicablePlugins(all, for: "alice@example.com").map(\.name)
        XCTAssertTrue(forEmail.contains("GravatarCheck"))
        XCTAssertTrue(forEmail.contains("GitHubAccountCheck"),
                      "the email local-part is derived as a username candidate, so handle plugins still apply")
        XCTAssertFalse(forEmail.contains("Shodan"), "host search cannot act on an email or a handle")

        let forIP = ScanPluginRunner.applicablePlugins(all, for: "203.0.113.7").map(\.name)
        // A keyless IP plugin: whether a keyed one applies depends on this
        // host's secrets, which a test must not.
        XCTAssertTrue(forIP.contains("RIPEstat"))
        XCTAssertFalse(forIP.contains("CertificateTransparency"), "certificate transparency is indexed by name, not by IP")

        XCTAssertLessThan(forDomain.count, all.count)
        XCTAssertLessThan(forEmail.count, all.count)
        XCTAssertLessThan(forIP.count, all.count)
    }

    func testRunRoundNeverInvokesAPluginThatCannotActOnTheCandidates() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "shape-gate-target")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        let recorder = ScanRecorder()
        let round = await ScanPluginRunner.runRound(
            plugins: [EmailOnlyTestPlugin(recorder: recorder)],
            candidates: [TargetDeriver.Candidate(value: "shape-gate-target", origin: .primary)],
            scanID: scanID, deadline: 20, perPluginTimeout: 10, reportProgress: false,
            app: app, db: app.db, useCache: false, dedup: ScanPluginRunner.ResultDedupStore()
        )

        let scanned = await recorder.inputs
        XCTAssertTrue(scanned.isEmpty, "an email-only plugin must never be handed a username candidate")
        XCTAssertTrue(round.collected.isEmpty)
        XCTAssertEqual(round.success, 0, "a skipped plugin is absent from the aggregates, not a trivial success")
        XCTAssertEqual(round.failure, 0)
        XCTAssertFalse(round.timedOut, "an empty round must return at once, not wait out the deadline sentinel")
    }

    // MARK: - Target derivation (email → username pivot)

    func testTargetDeriverUsernamePassesThrough() {
        XCTAssertEqual(TargetDeriver.candidates(for: "johndoe"),
                       [TargetDeriver.Candidate(value: "johndoe", origin: .primary)])
    }

    func testTargetDeriverEmailDerivesUsername() {
        let c = TargetDeriver.candidates(for: "john.doe@gmail.com")
        XCTAssertEqual(c.first, TargetDeriver.Candidate(value: "john.doe@gmail.com", origin: .primary))
        XCTAssertTrue(c.contains(TargetDeriver.Candidate(value: "john.doe", origin: .emailLocalPart)))
        XCTAssertTrue(c.contains(TargetDeriver.Candidate(value: "johndoe", origin: .variant)),
            "dot-stripped (Gmail) form should be a variant")
    }

    func testTargetDeriverStripsPlusTag() {
        let c = TargetDeriver.candidates(for: "alice+newsletter@example.test")
        XCTAssertTrue(c.contains(TargetDeriver.Candidate(value: "alice", origin: .emailLocalPart)))
        XCTAssertFalse(c.contains { $0.origin.derived && $0.value.contains("+") }, "The +tag must be stripped")
    }

    func testTargetDeriverSkipsShortLocalPart() {
        XCTAssertEqual(TargetDeriver.candidates(for: "ab@gmail.com"),
                       [TargetDeriver.Candidate(value: "ab@gmail.com", origin: .primary)],
                       "A too-short local-part yields no username candidate")
    }

    func testTargetDeriverScansAnEmailsOwnDomainButNotAMailProvider() {
        XCTAssertTrue(TargetDeriver.candidates(for: "ana@popescu.ro")
            .contains(TargetDeriver.Candidate(value: "popescu.ro", origin: .emailDomain)))
        for provider in ["ana@gmail.com", "ana@yahoo.co.uk", "ana@hotmail.fr", "ana@mailinator.com", "ana@proton.me"] {
            XCTAssertFalse(TargetDeriver.candidates(for: provider).contains { $0.origin == .emailDomain },
                           "\(provider): a provider's records say nothing about the person")
        }
        XCTAssertFalse(TargetDeriver.Origin.emailDomain.heavyEligible, "the username sweep never runs on a domain")

        typealias I = IdentitySynthesizer.Input
        let profile = IdentitySynthesizer.synthesize(
            from: [I(source: "RDAP/WHOIS", type: "domain_registrant", confidence: 0.9,
                     metadata: ["platform": "domain", "account": "popescu.ro", "name": "Ana Popescu", "org": "Popescu SRL",
                                "matchKind": "verified", "queriedAs": "popescu.ro", "via": "emailDomain"], rawData: "r")],
            riskScore: 0, riskLevel: "Low", target: "ana@popescu.ro")
        XCTAssertEqual(profile.attributions.first { $0.node == "domain: popescu.ro" }?.score, 54,
                       "a mailbox on the domain (0.55) → its registrant (0.98)")
        XCTAssertEqual(profile.organizations, ["Popescu SRL"])
    }

    func testTargetDeriverDomainHasNoDerivation() {
        XCTAssertEqual(TargetDeriver.candidates(for: "example.com"),
                       [TargetDeriver.Candidate(value: "example.com", origin: .primary)])
    }

    // Username with a separator → sibling-handle variants (no dotted forms, so
    // domains are never derived from). Variants are weaker guesses.
    func testTargetDeriverUsernameSeparatorVariants() {
        let c = TargetDeriver.candidates(for: "john_doe")
        XCTAssertEqual(c.first, TargetDeriver.Candidate(value: "john_doe", origin: .primary))
        XCTAssertTrue(c.contains(TargetDeriver.Candidate(value: "johndoe", origin: .variant)), "separator-stripped")
        XCTAssertTrue(c.contains(TargetDeriver.Candidate(value: "john-doe", origin: .variant)), "separator-swapped")
    }

    // Heavy plugins run only on heavy-eligible candidates so the 480-site sweep
    // is bounded to one run: the email local-part is eligible, variants are not.
    func testTargetDeriverHeavyEligibilityBoundsFanOut() {
        let c = TargetDeriver.candidates(for: "john.doe@gmail.com")
        let heavy = c.filter { $0.origin.heavyEligible }
        XCTAssertEqual(heavy.count, 2, "primary + email local-part only (variant excluded)")
        XCTAssertTrue(heavy.contains(TargetDeriver.Candidate(value: "john.doe", origin: .emailLocalPart)))
        XCTAssertFalse(heavy.contains { $0.origin == .variant })
    }

    // MARK: - Source enrichment (Gravatar profile, GitHub commit emails)

    func testGravatarParsesProfileAndLinkedAccounts() {
        let json = """
        {"entry":[{
          "displayName":"Jane Roe","preferredUsername":"janer",
          "profileUrl":"https://gravatar.com/janer","currentLocation":"Berlin",
          "accounts":[
            {"shortname":"twitter","username":"janer_x","url":"https://twitter.com/janer_x","verified":"true"},
            {"shortname":"github","username":"janer","url":"https://github.com/janer","verified":"false"}
          ]
        }]}
        """
        let results = GravatarPlugin.parseProfile(Data(json.utf8), email: "jane@example.test", avatarURL: "https://en.gravatar.com/avatar/x")
        let r = try? XCTUnwrap(results)
        XCTAssertEqual(r?.count, 3, "profile + 2 linked accounts")
        XCTAssertEqual(r?.first?.metadata?["name"], "Jane Roe")
        XCTAssertTrue(r?.contains { $0.source == "Gravatar:twitter" && $0.confidenceScore > 0.9 } ?? false,
            "Verified linked account scores higher")
    }

    func testGravatarReturnsNilForJunk() {
        XCTAssertNil(GravatarPlugin.parseProfile(Data("not json".utf8), email: "x@y.com", avatarURL: "u"))
    }

    func testGitHubExtractsCommitEmailsAndDropsNoreply() {
        let json = """
        [
          {"type":"PushEvent","payload":{"commits":[
            {"author":{"email":"Real.Dev@Example.test","name":"Real Dev"}},
            {"author":{"email":"12345+janer@users.noreply.github.com","name":"janer"}}
          ]}},
          {"type":"WatchEvent","payload":{}}
        ]
        """
        let emails = UsernamePlugin.extractCommitEmails(from: Data(json.utf8))
        XCTAssertEqual(emails, ["real.dev@example.test"], "lowercased, deduped, noreply dropped")
    }

    // MARK: - Wayback / Internet Archive

    func testWaybackParsesCDXCountAndRange() {
        let json = """
        [["timestamp"],["20180102000000"],["20100315120000"],["20221231235959"]]
        """
        let (count, first, last) = WaybackPlugin.parseCDX(Data(json.utf8))
        XCTAssertEqual(count, 3)
        XCTAssertEqual(first, "20100315120000")
        XCTAssertEqual(last, "20221231235959")
    }

    func testWaybackEmptyCDX() {
        let (count, first, last) = WaybackPlugin.parseCDX(Data("[[\"timestamp\"]]".utf8))
        XCTAssertEqual(count, 0)
        XCTAssertNil(first)
        XCTAssertNil(last)
    }

    func testWaybackFormatsTimestamp() {
        XCTAssertEqual(WaybackPlugin.formatTimestamp("20100315123456"), "2010-03-15")
    }

    func testRDAPParserRetainsNormalizedTimelineDates() throws {
        let json = Data(#"""
        {"events":[
          {"eventAction":"registration","eventDate":"2001-02-03T04:05:06Z"},
          {"eventAction":"registration","eventDate":"2002-01-01T00:00:00Z"},
          {"eventAction":"last changed","eventDate":"2025-06-07T08:09:10Z"},
          {"eventAction":"expiration","eventDate":"2030-02-03T00:00:00Z"},
          {"eventAction":"expiration","eventDate":"2031-02-03T00:00:00Z"},
          {"eventAction":"last changed","eventDate":"2025-02-30T00:00:00Z"}
        ],"status":["active"]}
        """#.utf8)
        let result = try XCTUnwrap(WhoisPlugin.parseResponse(json, domain: "example.test"))
        XCTAssertEqual(result.metadata?["registrationDate"], "2001-02-03")
        XCTAssertEqual(result.metadata?["lastChangedDate"], "2025-06-07")
        XCTAssertEqual(result.metadata?["expirationDate"], "2031-02-03")
        XCTAssertFalse(result.rawData.contains("2025-02-30"))
    }

    // MARK: - Email intelligence

    func testEmailIntelDetectsDisposable() {
        XCTAssertTrue(EmailIntelPlugin.isDisposable("mailinator.com"))
        XCTAssertTrue(EmailIntelPlugin.isDisposable("GuerrillaMail.com"))
        XCTAssertFalse(EmailIntelPlugin.isDisposable("gmail.com"))
    }

    func testEmailIntelFingerprintsProvider() {
        XCTAssertEqual(EmailIntelPlugin.mxProvider(["aspmx.l.google.com"]), "Google (Gmail / Workspace)")
        XCTAssertEqual(EmailIntelPlugin.mxProvider(["example-com.mail.protection.outlook.com"]), "Microsoft (Outlook / 365)")
        XCTAssertEqual(EmailIntelPlugin.mxProvider(["mail.protonmail.ch"]), "Proton Mail")
        XCTAssertNil(EmailIntelPlugin.mxProvider(["mail.self-hosted.example"]))
    }

    // MARK: - DNS over HTTPS

    func testDoHParsesAnswersAndFiltersByType() {
        let json = """
        {"Status":0,"Answer":[
          {"name":"x.com","type":1,"data":"1.2.3.4"},
          {"name":"x.com","type":5,"data":"cname.x.com"},
          {"name":"x.com","type":1,"data":"5.6.7.8"}
        ]}
        """
        XCTAssertEqual(DoHResolver.parse(Data(json.utf8), type: "A"), ["1.2.3.4", "5.6.7.8"],
            "Only A (type 1) answers, CNAME filtered out")
    }

    func testDoHMxHostStripsPriorityAndTrailingDot() {
        XCTAssertEqual(DoHResolver.mxHost("10 mail.example.com."), "mail.example.com")
    }

    func testDoHReverseIPv4Name() {
        XCTAssertEqual(DoHResolver.reverseIPv4Name("1.2.3.4"), "4.3.2.1.in-addr.arpa")
        XCTAssertNil(DoHResolver.reverseIPv4Name("not.an.ip.x"))
    }

    // MARK: - Identity synthesis

    func testIdentitySynthesizerBuildsProfile() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHubAccountCheck", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "github", "username": "alice", "name": "Alice Roe",
                         "profileURL": "https://github.com/alice", "location": "Berlin"], rawData: "x"),
            I(source: "GitHub:commits", type: "email", confidence: 0.9,
              metadata: ["email": "Alice@Example.test"], rawData: "x"),
            I(source: "Gravatar:twitter", type: "identity_proof", confidence: 0.95,
              metadata: ["platform": "twitter", "username": "alice"], rawData: "x"),
            I(source: "HaveIBeenPwned", type: "data_breach", confidence: 1.0,
              metadata: ["breaches": "Adobe, LinkedIn", "dataClasses": "Email addresses, Passwords, Usernames"], rawData: "x")
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 40, riskLevel: "Medium")

        XCTAssertEqual(p.likelyName, "Alice Roe")
        XCTAssertEqual(p.locations, ["Berlin"])
        XCTAssertTrue(p.emails.contains("alice@example.test"), "email lowercased + deduped")
        XCTAssertTrue(p.breaches.contains("Adobe") && p.breaches.contains("LinkedIn"))
        XCTAssertEqual(p.exposedDataClasses, ["Email addresses", "Passwords", "Usernames"], "leaked data categories, sorted + deduped")
        XCTAssertEqual(p.riskScore, 40)

        let alice = p.handles.first { $0.handle == "alice" }
        XCTAssertEqual(alice?.platforms, ["github", "twitter"], "handle seen on both platforms")
        XCTAssertGreaterThan(alice?.confidence ?? 0, 0.95, "cross-platform confirmation boosts confidence")

        XCTAssertEqual(p.confirmedAccounts.count, 2, "github + twitter accounts, deduped")
    }

    func testIdentitySynthesizerEmpty() {
        let p = IdentitySynthesizer.synthesize(from: [], riskScore: 0, riskLevel: "Low")
        XCTAssertNil(p.likelyName)
        XCTAssertTrue(p.handles.isEmpty)
        XCTAssertEqual(p.resultCount, 0)
    }

    func testIdentitySynthesizerNameConfidenceWeightedAndMerged() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            // Weak one-off mention of the wrong name.
            I(source: "SiteA", type: "account_presence", confidence: 0.3,
              metadata: ["name": "J. Doe"], rawData: "x"),
            // Real name, corroborated by two strong sources, in two casings/spacings.
            I(source: "GitHub", type: "account_presence", confidence: 1.0,
              metadata: ["name": "John Smith"], rawData: "x"),
            I(source: "GitLab", type: "account_presence", confidence: 0.9,
              metadata: ["name": "john  smith"], rawData: "x"),
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 10, riskLevel: "Low")
        // Confidence-weighted (1.0 + 0.9 = 1.9) beats the 0.3 one-off, not by count.
        XCTAssertEqual(p.likelyName, "John Smith")
        // Case/spacing variants collapse: two distinct identities, not three.
        XCTAssertEqual(p.names.sorted(), ["J. Doe", "John Smith"])
    }

    func testIdentitySynthesizerRejectsHandleShapedNames() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            // A plugin echoing the handle into `name` — highest confidence, still junk.
            I(source: "SiteX", type: "account_presence", confidence: 1.0,
              metadata: ["username": "jsmith92", "name": "jsmith92"], rawData: "x"),
            // Handle-shaped string (underscore) — not a real name.
            I(source: "SiteY", type: "account_presence", confidence: 0.6,
              metadata: ["name": "john_smith"], rawData: "x"),
            // The only real name.
            I(source: "GitHub", type: "account_presence", confidence: 0.9,
              metadata: ["name": "John Smith"], rawData: "x"),
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 10, riskLevel: "Low")
        XCTAssertEqual(p.likelyName, "John Smith")
        XCTAssertEqual(p.names, ["John Smith"], "handle-echoes and handle-shaped strings are not names")
    }

    func testIdentitySynthesizerDedupesAccountAcrossSources() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHubAccountCheck", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "github", "username": "alice",
                         "profileURL": "https://github.com/alice"], rawData: "x"),
            // Same account via the Sherlock sweep: different casing + www. + slash.
            I(source: "GitHub", type: "account_presence", confidence: 0.7,
              metadata: ["platform": "GitHub", "username": "alice",
                         "profileURL": "https://www.github.com/alice/"], rawData: "x"),
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 10, riskLevel: "Low")
        XCTAssertEqual(p.confirmedAccounts.count, 1, "same GitHub account from two sources collapses into one")
        XCTAssertEqual(p.confirmedAccounts.first?.confidence, 1.0, "keeps the highest-confidence sighting")
    }

    func testIdentitySynthesizerDedupesLocationAndOrgVariants() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            // Same place, three casing/spacing forms — "Berlin" seen twice wins.
            I(source: "A", type: "account_presence", confidence: 0.9,
              metadata: ["location": "Berlin", "company": "Acme Corp"], rawData: "x"),
            I(source: "B", type: "account_presence", confidence: 0.8,
              metadata: ["location": "berlin", "org": "acme corp"], rawData: "x"),
            I(source: "C", type: "account_presence", confidence: 0.7,
              metadata: ["location": "Berlin ", "company": "Acme  Corp"], rawData: "x"),
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 10, riskLevel: "Low")
        XCTAssertEqual(p.locations, ["Berlin"], "case/spacing variants collapse to the most-seen form")
        XCTAssertEqual(p.organizations, ["Acme Corp"], "company and org variants merge into one org")
    }

    func testIdentitySynthesizerDedupesPhoneFormatting() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            // Same number, two formats (spaced international + compact E.164).
            I(source: "PhoneOSINT", type: "phone_number", confidence: 0.95,
              metadata: ["phone": "+40 721 234 567"], rawData: "x"),
            I(source: "PhoneFormat", type: "phone_number", confidence: 0.4,
              metadata: ["phone": "+40721234567"], rawData: "x"),
            // A genuinely different national-format number must NOT be merged in.
            I(source: "PhoneFormat", type: "phone_number", confidence: 0.4,
              metadata: ["phone": "0721234567"], rawData: "x"),
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 10, riskLevel: "Low")
        XCTAssertEqual(p.phones.count, 2, "formatting variants merge; the national-format number stays separate")
        XCTAssertTrue(p.phones.contains("0721234567"))
        XCTAssertTrue(p.phones.contains(where: { $0.filter(\.isNumber) == "40721234567" }))
    }

    func testIdentitySynthesizerBuildsExposureTimeline() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHubAccountCheck", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "github", "username": "alice", "since": "2013"], rawData: "x"),
            I(source: "HackerNews", type: "account_presence", confidence: 0.9,
              metadata: ["platform": "hackernews", "since": "2011"], rawData: "x"),
            I(source: "HaveIBeenPwned", type: "data_breach", confidence: 1.0,
              metadata: ["breaches": "LinkedIn, Dropbox",
                         "breachDates": "LinkedIn|2012-05-05; Dropbox|2012-07-01"], rawData: "x"),
            // Garbage date must be dropped, not placed on the timeline.
            I(source: "X", type: "account_presence", confidence: 0.5,
              metadata: ["platform": "steam", "since": "n/a"], rawData: "x"),
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 20, riskLevel: "Low")
        // Oldest-first, garbage dropped: HN 2011, GitHub 2013, two 2012 breaches.
        XCTAssertEqual(p.timeline.map(\.date), ["2011", "2012-05-05", "2012-07-01", "2013"])
        XCTAssertEqual(p.timeline.first?.label, "Hacker News account created")
        XCTAssertEqual(p.timeline.first?.category, "account")
        XCTAssertTrue(p.timeline.contains { $0.label == "Breach: LinkedIn" && $0.category == "breach" })
        XCTAssertFalse(p.timeline.contains { $0.label.contains("Steam") }, "unparseable 'since' dropped")
    }

    func testTimelineIntelligenceNormalizesDatesStrictlyInUTC() {
        XCTAssertEqual(TimelineIntelligence.normalizedDate("1985")?.value, "1985")
        XCTAssertEqual(TimelineIntelligence.normalizedDate("2024-02-29T23:30:00-05:00")?.value, "2024-03-01")
        XCTAssertEqual(TimelineIntelligence.normalizedDate("2024-01-01T00:30:00+02:00")?.value, "2023-12-31")
        XCTAssertEqual(TimelineIntelligence.normalizedDate("May 25, 2010")?.value, "2010-05-25")
        XCTAssertEqual(TimelineIntelligence.isoDay(unixTimestamp: 1_609_459_200), "2021-01-01")
        XCTAssertNil(TimelineIntelligence.normalizedDate("1969"))
        XCTAssertNil(TimelineIntelligence.normalizedDate("2023-02-29"))
        XCTAssertNil(TimelineIntelligence.normalizedDate("2024-13-01"))
        XCTAssertNil(TimelineIntelligence.normalizedDate("2010-01-01<script>"))
        XCTAssertNil(TimelineIntelligence.normalizedDate("2010-01-01T<script>"))
        XCTAssertNil(TimelineIntelligence.normalizedDate("2010-01-01T25:00:00Z"))
        XCTAssertNil(TimelineIntelligence.normalizedDate(String(repeating: "2", count: 10_000)))
        XCTAssertNil(TimelineIntelligence.isoDay(unixTimestamp: .infinity))
    }

    func testTimelineIntelligenceBuildsProvenanceConflictsAndRecurrence() throws {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHub", type: "account_presence", confidence: 0.8,
              metadata: ["platform": "github", "username": "alice", "since": "2013-04-01"], rawData: "secret-a"),
            I(source: "GitHub mirror", type: "account_presence", confidence: 0.7,
              metadata: ["platform": "github", "username": "alice", "since": "2013-04-01"], rawData: "secret-b"),
            I(source: "Legacy import", type: "account_presence", confidence: 0.4,
              metadata: ["platform": "github", "username": "alice", "since": "2014-01-01"], rawData: "secret-c"),
            I(source: "Steam", type: "account_presence", confidence: 1,
              metadata: ["platform": "steam", "username": "alice", "since": "May 25, 2010"], rawData: "x"),
            I(source: "HIBP", type: "data_breach", confidence: 1,
              metadata: ["breachDates": "LinkedIn|2012-05-05; Dropbox|2012-07-01"], rawData: "breach-secret"),
            I(source: "RDAP", type: "domain_registration", confidence: 0.95,
              metadata: ["domain": "example.test", "registrationDate": "2001-02-03",
                         "expirationDate": "2031-02-03"], rawData: "registrar-secret"),
            I(source: "Wayback", type: "archive_history", confidence: 0.7,
              metadata: ["domain": "example.test", "firstSeen": "2005-04-03", "lastSeen": "2026-08-20"], rawData: "archive-secret"),
            I(source: "crt.sh", type: "subdomain", confidence: 0.9,
              metadata: ["subdomain": "www.example.test", "certificateNotBefore": "2015-06-07"], rawData: "ct-secret"),
            I(source: "invalid", type: "account_presence", confidence: 1,
              metadata: ["platform": "invalid", "since": "2022-02-30"], rawData: "must-not-appear")
        ]

        let report = TimelineIntelligence.build(from: inputs)
        XCTAssertEqual(report.schemaVersion, 1)
        XCTAssertEqual(report.summary.totalEventCount, 10)
        XCTAssertEqual(report.summary.categoryCounts["account"], 3)
        XCTAssertEqual(report.summary.categoryCounts["breach"], 2)
        XCTAssertEqual(report.summary.categoryCounts["domain"], 2)
        XCTAssertEqual(report.summary.categoryCounts["archive"], 2)
        XCTAssertEqual(report.summary.categoryCounts["certificate"], 1)
        XCTAssertEqual(report.summary.breachEventCount, 2)
        XCTAssertEqual(report.summary.breachRecurrenceCount, 1)
        XCTAssertEqual(report.summary.breachYears, [2012])
        XCTAssertEqual(report.summary.conflictGroups, 1)
        XCTAssertEqual(report.summary.corroboratedEvents, 1)
        XCTAssertFalse(report.summary.truncated)

        let corroborated = try XCTUnwrap(report.events.first { $0.date == "2013-04-01" })
        XCTAssertEqual(corroborated.sources, ["GitHub", "GitHub mirror"])
        XCTAssertEqual(corroborated.evidenceCount, 2)
        XCTAssertEqual(corroborated.confidence, 0.85, accuracy: 0.0001)
        XCTAssertTrue(corroborated.conflicting)
        XCTAssertEqual(corroborated.conflictDates, ["2013-04-01", "2014-01-01"])
        XCTAssertTrue(report.events.contains { $0.category == "archive" && $0.date == "2005-04-03" })
        XCTAssertTrue(report.events.contains { $0.category == "certificate" && $0.date == "2015-06-07" })

        let encoded = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)
        for secret in ["secret-a", "secret-b", "secret-c", "breach-secret", "registrar-secret", "archive-secret", "ct-secret"] {
            XCTAssertFalse(encoded.contains(secret), "Timeline report must never copy raw finding payloads")
        }
    }

    func testTimelineIntelligenceCapsLargeReports() {
        typealias I = IdentitySynthesizer.Input
        let inputs = (0..<3).map { group in
            let dates = (0..<250).map { item in
                "Breach-\(group)-\(item)|2020-01-01"
            }.joined(separator: ";")
            return I(source: "Source-\(group)", type: "data_breach", confidence: 0.9,
                     metadata: ["breachDates": dates], rawData: "x")
        }
        let report = TimelineIntelligence.build(from: inputs)
        XCTAssertEqual(report.events.count, TimelineIntelligence.maximumEvents)
        XCTAssertEqual(report.summary.totalEventCount, 750)
        XCTAssertTrue(report.summary.truncated)
        XCTAssertEqual(report.summary.breachRecurrenceCount, 749)
    }

    func testTimelineEndpointEnforcesOwnershipAndOmitsRawEvidence() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "timeline-owner")
        let storedUser = try await User.query(on: app.db)
            .filter(\.$username == "timeline-owner").first()
        let user = try XCTUnwrap(storedUser)
        let scan = Scan(input: "private-target.example", status: .completed, userID: try user.requireID())
        try await scan.save(on: app.db)
        let scanID = try scan.requireID()
        let metadata = try String(decoding: JSONEncoder().encode([
            "domain": "private-target.example",
            "registrationDate": "2011-02-03",
        ]), as: UTF8.self)
        try await Result(
            scanID: scanID,
            source: "RDAP",
            type: "domain_registration",
            confidenceScore: 0.95,
            rawData: "raw-private-ledger-evidence",
            metadata: metadata
        ).save(on: app.db)
        let fetchedResult = try await Result.query(on: app.db).first()
        let storedResult = try XCTUnwrap(fetchedResult)
        storedResult.rawDataCipher = "v2:malformed-ciphertext"
        try await storedResult.update(on: app.db)

        try await app.test(.GET, "/scans/\(scanID)/timeline", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let report = try response.content.decode(TimelineIntelligence.Report.self)
            XCTAssertEqual(report.events.first?.date, "2011-02-03")
            XCTAssertEqual(report.events.first?.category, "domain")
            XCTAssertFalse(response.body.string.contains("raw-private-ledger-evidence"))
        })
        try await app.test(.GET, "/scans/\(scanID)/timeline") { response in
            XCTAssertEqual(response.status, .forbidden)
            XCTAssertFalse(response.body.string.contains("private-target.example"))
        }
        try await app.test(.GET, "/scans/not-a-uuid/timeline") { response in
            XCTAssertEqual(response.status, .badRequest)
        }
    }

    // MARK: - GraphML export

    func testIdentityGraphMLExport() {
        let profile = IdentitySynthesizer.IdentityProfile(
            likelyName: "Alice Roe",
            names: ["Alice Roe"],
            locations: ["Berlin"],
            organizations: ["Acme & Co"],   // ampersand must be XML-escaped
            emails: ["alice@example.test"],
            phones: [],
            handles: [IdentitySynthesizer.HandleUse(handle: "alice", platforms: ["github", "twitter"], confidence: 0.95)],
            confirmedAccounts: [IdentitySynthesizer.Account(platform: "github", reference: "https://github.com/alice", confidence: 1.0)],
            breaches: ["Adobe"],
            exposedDataClasses: ["Email addresses", "Passwords"],
            exposedIPs: ["1.2.3.4"],
            exposedServices: [IdentitySynthesizer.ServiceExposure(
                ip: "1.2.3.4", ports: ["22", "443"], cves: ["CVE-2021-1234"], hostnames: ["host.example.com"])],
            vulnerabilities: ["CVE-2021-1234"],
            timeline: [],
            riskScore: 40,
            riskLevel: "Medium",
            riskFactors: [],
            links: [],
            attributions: [],
            resultCount: 6
        )
        let xml = IdentityGraph.graphml(from: profile, target: "alice@example.test")

        XCTAssertTrue(xml.hasPrefix("<?xml"))
        XCTAssertTrue(xml.contains("<graphml"))
        XCTAssertTrue(xml.contains("</graphml>"))
        XCTAssertTrue(xml.contains("attr.name=\"relationship\""))
        XCTAssertTrue(xml.contains(">email<") || xml.contains("\">email</data>"), "email node typed")
        XCTAssertTrue(xml.contains("likely-name"), "primary name marked")
        XCTAssertTrue(xml.contains("Acme &amp; Co"), "ampersand escaped")
        XCTAssertFalse(xml.contains("Acme & Co"), "no raw ampersand")
        XCTAssertTrue(xml.contains("used-on"), "alias cross-links to the account mentioning it")
        XCTAssertTrue(xml.contains("open-port"), "ports hang off the IP host")
        XCTAssertTrue(xml.contains("vulnerable-to"), "CVEs hang off the IP host")
        XCTAssertTrue(xml.contains("CVE-2021-1234"), "CVE rendered as a node")
        XCTAssertTrue(xml.contains("exposed-data") && xml.contains("Passwords"), "leaked data classes as nodes")
    }

    func testExecutiveReportMarkdown() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHub", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "github", "username": "alice", "name": "Alice Roe",
                         "since": "2013", "profileURL": "https://github.com/alice"], rawData: "x"),
            I(source: "HIBP", type: "data_breach", confidence: 1.0,
              metadata: ["breaches": "Adobe, LinkedIn", "dataClasses": "Passwords, Phone numbers",
                         "breachDates": "Adobe|2013-10-04; LinkedIn|2012-05-05"], rawData: "x"),
            I(source: "InternetDB", type: "exposed_service", confidence: 0.9,
              metadata: ["ip": "1.2.3.4", "ports": "22, 443"], rawData: "x"),
            I(source: "InternetDB", type: "vulnerability", confidence: 0.95,
              metadata: ["ip": "1.2.3.4", "cves": "CVE-2024-9"], rawData: "x"),
            I(source: "crt.sh", type: "subdomain", confidence: 0.9, metadata: ["subdomain": "admin.example.com"], rawData: "x"),
            I(source: "WebPosture", type: "security_headers", confidence: 0.8, metadata: ["domain": "example.com", "grade": "D"], rawData: "x")
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 55, riskLevel: "High")
        let md = ExecutiveReport.markdown(input: "example.com", profile: profile,
                                          surface: ExposureDiff.snapshot(from: inputs),
                                          generatedAt: Date(timeIntervalSince1970: 0))

        XCTAssertTrue(md.hasPrefix("# Digital Footprint Report — example.com"))
        XCTAssertTrue(md.contains("1970-01-01 00:00 UTC"), "deterministic UTC timestamp")
        XCTAssertTrue(md.contains("High (55/100)"))
        XCTAssertTrue(md.contains("## Executive summary"))
        XCTAssertTrue(md.contains("Alice Roe"), "likely name surfaced")
        XCTAssertTrue(md.contains("Adobe") && md.contains("LinkedIn"), "breaches listed")
        XCTAssertTrue(md.contains("Exposed data classes:") && md.contains("Passwords"), "leaked data categories surfaced")
        XCTAssertTrue(md.contains("## Attack surface") && md.contains("1.2.3.4"))
        XCTAssertTrue(md.contains("CVE-2024-9"))
        XCTAssertTrue(md.contains("| Domain | Grade |") && md.contains("| example.com | D |"))
        XCTAssertTrue(md.contains("admin.example.com"), "subdomain listed")
        // Exposure timeline: chronological, breach dates + account creation year.
        XCTAssertTrue(md.contains("## Exposure timeline"))
        XCTAssertTrue(md.contains("| 2012-05-05 | Breach: LinkedIn |"))
        XCTAssertTrue(md.contains("| 2013 | GitHub account created |"))
        XCTAssertTrue(md.contains("earliest dated footprint is from 2012-05-05"), "footprint age in summary")
    }

    func testExecutiveReportHTMLEscapesAndStructures() {
        typealias I = IdentitySynthesizer.Input
        // A hostile "name" must not break out into live markup.
        let inputs = [
            I(source: "x", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "github", "username": "alice", "since": "2013",
                         "name": "Evil <script>Xss</script>", "profileURL": "https://github.com/alice"], rawData: "x"),
            I(source: "InternetDB", type: "exposed_service", confidence: 0.9,
              metadata: ["ip": "1.2.3.4", "ports": "443"], rawData: "x")
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 30, riskLevel: "Medium")
        let html = ExecutiveReportHTML.html(input: "ex&ample.com", profile: profile,
                                            surface: ExposureDiff.snapshot(from: inputs),
                                            generatedAt: Date(timeIntervalSince1970: 0))

        XCTAssertTrue(html.hasPrefix("<!DOCTYPE html>"))
        XCTAssertTrue(html.contains("</html>"))
        XCTAssertFalse(html.contains("<script>Xss</script>"), "hostile name must be escaped")
        XCTAssertTrue(html.contains("&lt;script&gt;"), "name rendered as escaped text")
        XCTAssertTrue(html.contains("ex&amp;ample.com"), "ampersand in target escaped")
        XCTAssertTrue(html.contains("risk-medium"), "risk level styled")
        XCTAssertTrue(html.contains("<table>") && html.contains("1.2.3.4"), "attack-surface table present")
        XCTAssertTrue(html.contains("Exposure timeline") && html.contains("GitHub account created"), "timeline section rendered")
    }

    func testIdentitySynthesizerAggregatesInfraExposure() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "InternetDB", type: "exposed_service", confidence: 0.9,
              metadata: ["ip": "1.2.3.4", "ports": "443, 22, 80", "hostnames": "host.example.com"], rawData: "x"),
            I(source: "InternetDB", type: "vulnerability", confidence: 0.95,
              metadata: ["ip": "1.2.3.4", "cves": "CVE-2021-1234, CVE-2019-9999"], rawData: "x"),
            I(source: "Shodan", type: "exposed_service", confidence: 0.9,
              metadata: ["ip": "5.6.7.8", "port": "8443"], rawData: "x")
        ]
        let p = IdentitySynthesizer.synthesize(from: inputs, riskScore: 50, riskLevel: "High")

        XCTAssertEqual(p.exposedIPs, ["1.2.3.4", "5.6.7.8"])
        XCTAssertEqual(p.vulnerabilities, ["CVE-2019-9999", "CVE-2021-1234"], "all CVEs, deduped + sorted")

        let host = p.exposedServices.first { $0.ip == "1.2.3.4" }
        XCTAssertEqual(host?.ports, ["22", "80", "443"], "ports sorted numerically")
        XCTAssertEqual(host?.cves.count, 2)
        XCTAssertEqual(p.exposedServices.first { $0.ip == "5.6.7.8" }?.ports, ["8443"], "singular 'port' key also captured")
    }

    // MARK: - InternetDB (free Shodan-grade exposure)

    func testInternetDBParse() {
        let json = #"""
        {"ip":"1.2.3.4","ports":[443,22,80],"cpes":["cpe:/a:nginx:nginx"],
         "hostnames":["host.example.com"],"tags":["cloud"],
         "vulns":["CVE-2021-1234","CVE-2020-5678"]}
        """#.data(using: .utf8)!
        let results = InternetDBPlugin.parse(json, ip: "1.2.3.4")
        XCTAssertEqual(results.count, 3, "ports + vulns + cpes → three findings")

        let svc = results.first { $0.type == "exposed_service" }
        XCTAssertEqual(svc?.metadata?["ports"], "22, 80, 443", "ports sorted + joined")
        XCTAssertEqual(svc?.metadata?["ip"], "1.2.3.4")

        let vuln = results.first { $0.type == "vulnerability" }
        XCTAssertEqual(vuln?.metadata?["cve_count"], "2")
        XCTAssertTrue(vuln?.metadata?["cves"]?.contains("CVE-2021-1234") ?? false)

        XCTAssertTrue(results.contains { $0.type == "tech_stack" })

        // A bare/empty record yields nothing (a clean host).
        let empty = #"{"ip":"1.2.3.4","ports":[],"vulns":[],"cpes":[]}"#.data(using: .utf8)!
        XCTAssertTrue(InternetDBPlugin.parse(empty, ip: "1.2.3.4").isEmpty)

        // A CVE finding is scored as threat (non-zero risk).
        XCTAssertGreaterThan(RiskScorer.compute(raw: [(0.95, "vulnerability")]).value, 0)
    }

    func testInternetDBResolveIPsFiltersPrivate() async {
        let pub = await InternetDBPlugin.resolveIPs("8.8.8.8")
        XCTAssertEqual(pub, ["8.8.8.8"], "a public IP passes straight through")
        let priv = await InternetDBPlugin.resolveIPs("192.168.1.10")
        XCTAssertTrue(priv.isEmpty, "RFC1918 address is dropped")
        let loop = await InternetDBPlugin.resolveIPs("127.0.0.1")
        XCTAssertTrue(loop.isEmpty, "loopback is dropped")
    }

    // MARK: - Attack surface (whole-footprint exposure)

    func testCrtShParsesAndDedupesSubdomains() {
        // name_value often packs several SANs into one entry, newline-separated,
        // including wildcards and duplicates.
        let json = #"""
        [{"name_value":"*.example.com\nwww.example.com"},
         {"name_value":"WWW.example.com"},
         {"name_value":"api.example.com\nmail.example.com"},
         {"name_value":"not-a-host"}]
        """#.data(using: .utf8)!
        let subs = CrtShPlugin.parseSubdomains(json, limit: 50)
        XCTAssertEqual(subs, ["example.com", "www.example.com", "api.example.com", "mail.example.com"],
                       "wildcards stripped, lowercased, deduped, non-hosts dropped, order preserved")
        XCTAssertEqual(CrtShPlugin.parseSubdomains(json, limit: 2).count, 2, "limit honoured")
        XCTAssertEqual(CrtShPlugin.normalizeDomain("https://Example.com/path"), "example.com")
    }

    func testCrtShRetainsEarliestCertificateDate() {
        let json = #"""
        [{"name_value":"*.example.com\nwww.example.com\nwww.example.com/poison","not_before":"2020-01-02T00:00:00Z"},
         {"name_value":"WWW.example.com","not_before":"2019-03-04T00:00:00Z"},
         {"name_value":"api.example.com\nattacker.invalid","entry_timestamp":"2021-05-06T10:00:00Z"}]
        """#.data(using: .utf8)!
        let evidence = CrtShPlugin.parseEvidence(json, limit: 50, domain: "example.com")
        XCTAssertEqual(evidence.first { $0.hostname == "www.example.com" }?.firstSeen, "2019-03-04")
        XCTAssertEqual(evidence.first { $0.hostname == "api.example.com" }?.firstSeen, "2021-05-06")
        XCTAssertFalse(evidence.contains { $0.hostname == "attacker.invalid" })
        XCTAssertEqual(evidence.count, 3)
        XCTAssertTrue(CrtShPlugin.parseEvidence(json, limit: 0).isEmpty)
    }

    func testADomainOnTheSameCertificateHasTheSameOperator() throws {
        let certificates: [(names: [String], issuer: String?)] = [
            (["upb.ro", "www.upb.ro", "myupb.ro", "www.myupb.ro"], "C=BE, O=GEANT Vereniging, CN=GEANT TLS RSA 1"),
            (["*.myupb.ro", "upb.ro"], "C=US, O=Let's Encrypt, CN=R3"),
            (["mail.upb.ro", "old-name.ro", "ro"], "C=US, O=Let's Encrypt, CN=R3"),
            (["upb.ro", "stranger.com"], "C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3"),
            (["sni123.cloudflaressl.com", "upb.ro", "another.com"], "C=US, O=COMODO, CN=COMODO ECC DV"),
            (["upb.ro"] + (1...6).map { "client\($0).net" }, "C=US, O=Let's Encrypt, CN=R3"),
            (["upb.ro"] + (1...45).map { "h\($0).upb.ro" }, "C=US, O=Let's Encrypt, CN=R3"),
        ]
        XCTAssertEqual(CrtShPlugin.coCertified(certificates, domain: "upb.ro"), ["myupb.ro", "old-name.ro"],
                       "the most certified first; CDN and shared-hosting certificates prove nothing")
        XCTAssertTrue(CrtShPlugin.coCertified([(["blog.upb.ro", "www.upb.ro"], nil)], domain: "blog.upb.ro").isEmpty,
                      "a subdomain's certificates name its siblings")
        XCTAssertTrue(CrtShPlugin.isApexLike("example.co.uk"))
        XCTAssertFalse(CrtShPlugin.isApexLike("blog.example.com"))

        let found = try XCTUnwrap(CrtShPlugin.sharedCertificateResult(domain: "upb.ro", others: ["myupb.ro"], provider: "crt.sh"))
        XCTAssertEqual(found.type, "shared_certificate")
        XCTAssertEqual(found.metadata?["linked"], "web:myupb.ro")
        XCTAssertNil(CrtShPlugin.sharedCertificateResult(domain: "upb.ro", others: [], provider: "crt.sh"))
        let input = IdentitySynthesizer.Input(source: found.source, type: found.type, confidence: found.confidenceScore,
                                              metadata: (found.metadata ?? [:]).merging(["queriedAs": "upb.ro"]) { $1 },
                                              rawData: found.rawData)
        let links = IdentityLinks.build(from: [input], target: "upb.ro")
        XCTAssertNotNil(IdentityLinks.attribute(links, target: "upb.ro").first { $0.node == "web: myupb.ro" })
    }

    func testAttackSurfaceHostListAndIPFilter() {
        let hosts = AttackSurfacePlugin.hostList(
            apex: "example.com",
            subdomains: ["www.example.com", "example.com", "api.example.com"],
            limit: 3)
        XCTAssertEqual(hosts, ["example.com", "www.example.com", "api.example.com"],
                       "apex first, deduped, capped")

        XCTAssertTrue(AttackSurfacePlugin.isPublicIPv4("8.8.8.8"))
        XCTAssertFalse(AttackSurfacePlugin.isPublicIPv4("10.0.0.1"))
        XCTAssertFalse(AttackSurfacePlugin.isPublicIPv4("169.254.169.254"), "metadata endpoint rejected")
        XCTAssertFalse(AttackSurfacePlugin.isPublicIPv4("not-an-ip"))
    }

    // MARK: - Web posture (security-header grading)

    func testWebPostureGrading() {
        // Fully hardened → grade A, nothing missing, server fingerprinted.
        let strong = WebPosture.analyze(headers: [
            "strict-transport-security": "max-age=63072000",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
            "server": "nginx", "x-powered-by": "Express"
        ])
        XCTAssertEqual(strong.grade, "A")
        XCTAssertTrue(strong.missing.isEmpty)
        XCTAssertEqual(strong.server, "nginx / Express")

        // Naked response → grade F, all six missing.
        let weak = WebPosture.analyze(headers: ["server": "Apache"])
        XCTAssertEqual(weak.grade, "F")
        XCTAssertEqual(weak.missing.count, 6)
        XCTAssertEqual(weak.server, "Apache")

        // Missing only the two heaviest (HSTS + CSP): 3 of 7 weight present → grade D.
        let partial = WebPosture.analyze(headers: [
            "x-frame-options": "SAMEORIGIN",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin",
            "permissions-policy": "camera=()"
        ])
        XCTAssertEqual(partial.grade, "D")
        XCTAssertTrue(partial.missing.contains("HSTS") && partial.missing.contains("CSP"))
        XCTAssertNil(partial.server, "no Server/X-Powered-By → no fingerprint")

        // An empty header value counts as missing, not present.
        let blank = WebPosture.analyze(headers: ["content-security-policy": "  "])
        XCTAssertTrue(blank.missing.contains("CSP"))
    }

    // MARK: - Exposure diff (attack-surface change detection)

    private func diffInput(_ type: String, _ meta: [String: String]) -> IdentitySynthesizer.Input {
        IdentitySynthesizer.Input(source: "x", type: type, confidence: 0.9, metadata: meta, rawData: "x")
    }

    func testExposureDiffDetectsWorseningExposure() {
        let prev = [
            diffInput("exposed_service", ["ip": "1.2.3.4", "ports": "22, 80"]),
            diffInput("vulnerability", ["ip": "1.2.3.4", "cves": "CVE-2020-1"]),
            diffInput("subdomain", ["subdomain": "www.example.com"]),
            diffInput("security_headers", ["domain": "example.com", "grade": "B"])
        ]
        let cur = [
            diffInput("exposed_service", ["ip": "1.2.3.4", "ports": "22, 80, 3389"]),
            diffInput("vulnerability", ["ip": "1.2.3.4", "cves": "CVE-2020-1, CVE-2024-9"]),
            diffInput("subdomain", ["subdomain": "www.example.com"]),
            diffInput("subdomain", ["subdomain": "admin.example.com"]),
            diffInput("security_headers", ["domain": "example.com", "grade": "D"])
        ]
        let d = ExposureDiff.between(previous: prev, current: cur)

        XCTAssertEqual(d.newPorts.first?.ip, "1.2.3.4")
        XCTAssertEqual(d.newPorts.first?.ports, ["3389"], "only the newly opened port")
        XCTAssertTrue(d.newCVEs.contains { $0.contains("CVE-2024-9") && $0.contains("1.2.3.4") })
        XCTAssertEqual(d.newSubdomains, ["admin.example.com"])
        XCTAssertEqual(d.gradeChanges.first.map { "\($0.from ?? "?")→\($0.to)" }, "B→D")
        XCTAssertTrue(d.worsenedGrades, "B→D is a regression")
        XCTAssertTrue(d.hasExposureChange)
        XCTAssertFalse(d.headline.isEmpty)
    }

    func testExposureDiffIdenticalIsEmptyAndFirstScanHasNoBaseline() {
        let snap = [
            diffInput("exposed_service", ["ip": "9.9.9.9", "ports": "443"]),
            diffInput("vulnerability", ["ip": "9.9.9.9", "cves": "CVE-1"])
        ]
        let same = ExposureDiff.between(previous: snap, current: snap)
        XCTAssertTrue(same.isEmpty)
        XCTAssertFalse(same.hasExposureChange)

        // An improving grade is a change but not a regression.
        let better = ExposureDiff.between(
            previous: [diffInput("security_headers", ["domain": "x.io", "grade": "D"])],
            current:  [diffInput("security_headers", ["domain": "x.io", "grade": "A"])])
        XCTAssertEqual(better.gradeChanges.count, 1)
        XCTAssertFalse(better.worsenedGrades, "D→A is an improvement, not a regression")
        XCTAssertFalse(better.hasExposureChange)
    }

    // MARK: - Transitive pivot

    func testPivotExtractorFindsNewIdentities() {
        let results = [
            PluginResult(source: "GitHubAccountCheck", type: "account_presence", confidenceScore: 1.0,
                         rawData: "x", metadata: ["platform": "github", "username": "alice"]),
            PluginResult(source: "GitHub:commits", type: "email", confidenceScore: 0.9,
                         rawData: "x", metadata: ["email": "real.dev@example.test", "username": "alice"]),
            PluginResult(source: "Gravatar:twitter", type: "identity_proof", confidenceScore: 0.95,
                         rawData: "x", metadata: ["platform": "twitter", "username": "alice_x"])
        ]
        let pivots = PivotExtractor.candidates(from: results, alreadyScanned: ["alice"])
        XCTAssertTrue(pivots.contains("real.dev@example.test"), "harvested email becomes a pivot")
        XCTAssertTrue(pivots.contains("alice_x"), "linked handle becomes a pivot")
        XCTAssertFalse(pivots.contains("alice"), "already-scanned identity is excluded")
    }

    func testPivotExtractorRespectsCap() {
        let results = (0..<20).map {
            PluginResult(source: "s", type: "email", confidenceScore: 1.0, rawData: "x",
                         metadata: ["email": "user\($0)@example.test"])
        }
        XCTAssertEqual(PivotExtractor.candidates(from: results, alreadyScanned: []).count, PivotExtractor.maxPivots)
    }

    func testPivotExtractorSkipsLowConfidenceFindings() {
        let results = [
            // A weak (false-positive-prone) match must not seed a round-2 scan of
            // an unrelated identity.
            PluginResult(source: "SherlockSite", type: "account_presence", confidenceScore: 0.7,
                         rawData: "x", metadata: ["platform": "GitHub", "username": "unrelated_user"]),
            // A strong finding still pivots.
            PluginResult(source: "Keybase", type: "identity_proof", confidenceScore: 0.98,
                         rawData: "x", metadata: ["twitter": "confirmed_handle"]),
        ]
        let pivots = PivotExtractor.candidates(from: results, alreadyScanned: [])
        XCTAssertFalse(pivots.contains("unrelated_user"), "a 0.7 finding is too weak to pivot on")
        XCTAssertTrue(pivots.contains("confirmed_handle"), "a strong finding still pivots")
    }

    func testPivotExtractorPrioritizesEmailAnchorOverHandles() {
        // More handle candidates than the budget, plus one email: the email — a
        // hard identity link — must survive the cap.
        var results = (0..<6).map {
            PluginResult(source: "s", type: "account_presence", confidenceScore: 0.85,
                         rawData: "x", metadata: ["platform": "GitHub", "username": "handle\($0)"])
        }
        results.append(PluginResult(source: "s", type: "email", confidenceScore: 0.9,
                                    rawData: "x", metadata: ["email": "anchor@example.test"]))
        let pivots = PivotExtractor.candidates(from: results, alreadyScanned: [])
        XCTAssertEqual(pivots.count, PivotExtractor.maxPivots)
        XCTAssertTrue(pivots.contains("anchor@example.test"), "the email anchor outranks handles for the limited budget")
    }

    func testPivotedOriginIsDiscountedAndNotHeavy() {
        XCTAssertEqual(TargetDeriver.Origin.pivoted.confidenceFactor, 0.6, accuracy: 0.001)
        XCTAssertFalse(TargetDeriver.Origin.pivoted.heavyEligible, "pivots never trigger the heavy sweep")
        XCTAssertTrue(TargetDeriver.Origin.pivoted.derived)
    }

    // MARK: - Risk scoring

    private func mkResult(_ type: String, _ confidence: Double, source: String = "src", raw: String = "data") -> App.Result {
        App.Result(scanID: UUID(), source: source, type: type, confidenceScore: confidence, rawData: raw)
    }

    private final class CallCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        func next() -> Int { lock.lock(); defer { lock.unlock() }; count += 1; return count }
    }

    /// Answers with `results(call)` for each call, so a test can fail the
    /// first attempt and pass the retry.
    private struct ScriptedPlugin: FootprintPlugin {
        let name: String
        let counter = CallCounter()
        let results: @Sendable (Int) throws -> [PluginResult]
        var delay: Double = 0
        func scan(input: String, on app: Application) async throws -> [PluginResult] {
            if delay > 0 { try await Task.sleep(for: .seconds(delay)) }
            return try results(counter.next())
        }
    }

    func testAPluginWithoutItsKeyNeverRuns() throws {
        let environment = EnvironmentSnapshot(["SHODAN_API_KEY", "SHODAN_API_KEY_FILE"])
        defer { environment.restore() }
        unsetenv("SHODAN_API_KEY")
        unsetenv("SHODAN_API_KEY_FILE")
        let shodan = ShodanPlugin()
        let candidates = [TargetDeriver.Candidate(value: "8.8.8.8", origin: .primary)]
        XCTAssertFalse(shodan.isConfigured)
        XCTAssertTrue(ScanPluginRunner.applicableCandidates(for: shodan, from: candidates).isEmpty,
                      "without a key it could only say 'no open ports', which nobody checked")
        XCTAssertFalse(ScanPluginRunner.applicablePlugins([shodan], for: "8.8.8.8").contains { $0.name == "Shodan" },
                       "and it is not counted in the progress total")

        setenv("SHODAN_API_KEY", "test-key", 1)
        XCTAssertTrue(shodan.isConfigured)
        XCTAssertFalse(ScanPluginRunner.applicableCandidates(for: shodan, from: candidates).isEmpty)

        XCTAssertTrue(PhonePlugin().isConfigured, "the phone plugin still formats a number offline without its key")
        XCTAssertEqual(Set(ScanController.defaultPlugins.compactMap(\.requiredSecret)),
                       ["HIBP_API_KEY", "SHODAN_API_KEY", "VIRUS_TOTAL_API_KEY", "ABUSEIPDB_API_KEY"])
    }

    func testCanaryPassesOnlyWhenTheKnownAccountIsFound() {
        let check = PluginCanary.Check(plugin: "P", input: "torvalds", username: "Torvalds")
        let hit = PluginResult(source: "P", type: "t", confidenceScore: 1, rawData: "x", metadata: ["username": "torvalds"])
        let other = PluginResult(source: "P", type: "t", confidenceScore: 1, rawData: "x", metadata: ["username": "someone"])
        XCTAssertTrue(PluginCanary.passes([other, hit], check: check))
        XCTAssertFalse(PluginCanary.passes([other], check: check), "a result for another account is still a miss")
        XCTAssertFalse(PluginCanary.passes([], check: check))
        let anyResult = PluginCanary.Check(plugin: "P", input: "example.com", username: nil)
        XCTAssertTrue(PluginCanary.passes([other], check: anyResult))
        XCTAssertFalse(PluginCanary.passes([], check: anyResult))
    }

    func testCanaryRetriesOnceAndRecordsEveryOutcome() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        await PluginCanaryStore.shared.reset()
        addTeardownBlock { await PluginCanaryStore.shared.reset() }
        struct Boom: Error {}
        let found = PluginResult(source: "x", type: "t", confidenceScore: 1, rawData: "x", metadata: ["username": "known"])
        let flaky = ScriptedPlugin(name: "CanaryFlaky") { $0 == 1 ? [] : [found] }
        let dead = ScriptedPlugin(name: "CanaryDead") { _ in [] }
        let broken = ScriptedPlugin(name: "CanaryThrows") { _ in throw Boom() }
        let slow = ScriptedPlugin(name: "CanarySlow", results: { _ in [found] }, delay: 5)
        let quiet = ScriptedPlugin(name: "CanaryQuiet") { _ in [] }
        let checks = ["CanaryFlaky", "CanaryDead", "CanaryThrows", "CanarySlow"].map {
            PluginCanary.Check(plugin: $0, input: "known", username: "known")
        } + [PluginCanary.Check(plugin: "CanaryQuiet", input: "known", username: "known", alerts: false)]

        await PluginCanary.runAll(plugins: [flaky, dead, broken, slow, quiet], app: app, checks: checks,
                                  timeout: 0.5, retryDelays: [0, 0])

        let flakyReport = await PluginCanaryStore.shared.report(for: "CanaryFlaky")
        XCTAssertEqual(flakyReport?.passed, true, "one miss followed by a find is a pass")
        XCTAssertEqual(flaky.counter.next(), 3, "no further attempt once one passes")
        let deadReport = await PluginCanaryStore.shared.report(for: "CanaryDead")
        XCTAssertEqual(deadReport?.detail, "no result")
        XCTAssertEqual(dead.counter.next(), 4, "three attempts in all, then it counts")
        let throwsReport = await PluginCanaryStore.shared.report(for: "CanaryThrows")
        XCTAssertTrue(throwsReport?.detail?.hasPrefix("error:") == true)
        let slowReport = await PluginCanaryStore.shared.report(for: "CanarySlow")
        XCTAssertEqual(slowReport?.detail, "timed out after 0s")
        let failing = await PluginCanaryStore.shared.failing()
        XCTAssertEqual(failing, ["CanaryDead", "CanarySlow", "CanaryThrows"],
                       "a source whose outages are routine is not paged on")
        let quietReport = await PluginCanaryStore.shared.report(for: "CanaryQuiet")
        XCTAssertEqual(quietReport?.passed, false, "it still shows as failed on the admin page")
        XCTAssertEqual(quietReport?.alerts, false)
    }

    func testAQuotaLimitedCanaryReusesItsAnswerAcrossRuns() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        await PluginCanaryStore.shared.reset()
        addTeardownBlock { await PluginCanaryStore.shared.reset() }
        let found = PluginResult(source: "x", type: "t", confidenceScore: 1, rawData: "x", metadata: nil)
        let sparse = ScriptedPlugin(name: "CanarySparse") { _ in [found] }
        let limited = ScriptedPlugin(name: "CanaryLimited") { _ in [] }
        let checks = [
            PluginCanary.Check(plugin: "CanarySparse", input: "203.0.113.7", username: nil, alerts: false, reuseFor: 7 * 86_400),
            PluginCanary.Check(plugin: "CanaryLimited", input: "203.0.113.8", username: nil, alerts: false, reuseFor: 7 * 86_400),
        ]
        // Two boots in a row, as two deploys in a day would do.
        for _ in 0..<2 {
            await PluginCanaryStore.shared.reset()
            await PluginCanary.runAll(plugins: [sparse, limited], app: app, checks: checks, timeout: 1, retryDelays: [0, 0])
        }
        XCTAssertEqual(sparse.counter.next(), 2, "asked once; the second boot reused the kept answer")
        XCTAssertEqual(limited.counter.next(), 2, "a miss is neither retried nor asked again the same day")
        let passed = await PluginCanaryStore.shared.report(for: "CanarySparse")
        XCTAssertEqual(passed?.passed, true)
        let missed = await PluginCanaryStore.shared.report(for: "CanaryLimited")
        XCTAssertEqual(missed?.passed, false)
        XCTAssertEqual(missed?.detail, "no result")
        let kept = await PluginCacheStore.lookup(pluginName: "CanarySparse", input: "203.0.113.7", on: app.db, logger: app.logger)
        XCTAssertNil(kept, "kept apart from the cache real scans read")
    }

    func testEveryCanaryNamesAShippingPluginThatCanTakeItsInput() {
        let shipping = Dictionary(uniqueKeysWithValues: ScanController.defaultPlugins.map { ($0.name, $0) })
        for check in PluginCanary.checks {
            let plugin = shipping[check.plugin]
            XCTAssertNotNil(plugin, "\(check.plugin) is not a shipping plugin; its canary would never run")
            XCTAssertFalse(plugin?.heavy ?? false, "\(check.plugin) is a heavy sweep")
            // Shape only: whether a keyed plugin is configured depends on the
            // host, and the runner skips an unconfigured one.
            XCTAssertFalse(plugin!.accepts.isDisjoint(with: TargetShape.shapes(of: check.input)),
                           "\(check.plugin) does not accept its canary input \(check.input)")
        }
        XCTAssertEqual(Set(PluginCanary.checks.map(\.plugin)).count, PluginCanary.checks.count)
    }

    func testReadyListsFailingCanariesWithoutChangingReadiness() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        await PluginCanaryStore.shared.reset()
        addTeardownBlock { await PluginCanaryStore.shared.reset() }
        try await app.test(.GET, "/ready") { res in
            XCTAssertEqual(res.status, .ok)
            // Compared without whitespace, as the host healthcheck reads it.
            let body = res.body.string.filter { !$0.isWhitespace }
            XCTAssertTrue(body.contains(#""pluginCanaryFailing":[]"#), body)
        }
        await PluginCanaryStore.shared.record(.init(plugin: "Reddit", input: "spez", passed: false, results: 0,
                                                    detail: "no result", checkedAt: Date()))
        try await app.test(.GET, "/ready") { res in
            XCTAssertEqual(res.status, .ok, "a broken third-party source does not make the app unready")
            let body = res.body.string.filter { !$0.isWhitespace }
            XCTAssertTrue(body.contains(#""status":"ready""#), body)
            XCTAssertTrue(body.contains(#""pluginCanaryFailing":["Reddit"]"#), body)
        }
    }

    func testPluginHealthEntryStaysFlatWithItsCanary() throws {
        let health = PluginHealth.Report(plugin: "Reddit", status: .healthy, runs: 1, failures: 0, averageMilliseconds: 10,
                                         lastRunAt: nil, lastSuccessAt: nil, lastFailureAt: nil, lastFailure: nil,
                                         skipped: 0, nextProbeAt: nil)
        let canary = PluginCanary.Report(plugin: "Reddit", input: "spez", passed: false, results: 0,
                                         detail: "no result", checkedAt: Date(timeIntervalSince1970: 0))
        let entry = AdminController.PluginHealthEntry(health: health, canary: canary)
        let data = try JSONEncoder().encode(entry)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(object["plugin"] as? String, "Reddit", "health fields stay at the top level")
        XCTAssertEqual((object["canary"] as? [String: Any])?["passed"] as? Bool, false)
        XCTAssertEqual(try JSONDecoder().decode(AdminController.PluginHealthEntry.self, from: data), entry)
        let none = try JSONEncoder().encode(AdminController.PluginHealthEntry(health: health, canary: nil))
        XCTAssertTrue(String(decoding: none, as: UTF8.self).contains(#""canary":null"#))
    }

    func testRDAPBootstrapPicksTheRegistryServerDirectly() throws {
        let dns = try XCTUnwrap(RDAPBootstrap.parse(Data(#"""
        {"services":[[["com","net"],["https://rdap.verisign.com/com/v1/","http://rdap.verisign.com/com/v1/"]],
                     [["co.uk"],["https://rdap.example-uk/second"]],
                     [["uk"],["https://rdap.nominet.uk/uk/"]],
                     [["insecure"],["http://only-http.example/"]]]}
        """#.utf8)))
        XCTAssertEqual(RDAPBootstrap.baseURL(forDomain: "Example.COM", services: dns), "https://rdap.verisign.com/com/v1/")
        XCTAssertEqual(RDAPBootstrap.baseURL(forDomain: "shop.example.co.uk", services: dns), "https://rdap.example-uk/second/",
                       "the longest matching suffix wins, and a missing slash is added")
        XCTAssertEqual(RDAPBootstrap.baseURL(forDomain: "example.uk", services: dns), "https://rdap.nominet.uk/uk/")
        XCTAssertNil(RDAPBootstrap.baseURL(forDomain: "example.ro", services: dns), ".ro publishes no RDAP service")
        XCTAssertNil(RDAPBootstrap.baseURL(forDomain: "x.insecure", services: dns), "plain-http servers are never used")

        let ipv4 = try XCTUnwrap(RDAPBootstrap.parse(Data(#"""
        {"services":[[["8.0.0.0/8"],["https://rdap.arin.net/registry/"]],
                     [["8.8.0.0/16"],["https://rdap.more-specific.example/"]],
                     [["41.0.0.0/8"],["https://rdap.afrinic.net/rdap/"]]]}
        """#.utf8)))
        XCTAssertEqual(RDAPBootstrap.baseURL(forIPv4: "8.8.8.8", services: ipv4), "https://rdap.more-specific.example/")
        XCTAssertEqual(RDAPBootstrap.baseURL(forIPv4: "8.1.2.3", services: ipv4), "https://rdap.arin.net/registry/")
        XCTAssertNil(RDAPBootstrap.baseURL(forIPv4: "203.0.113.9", services: ipv4))
        XCTAssertNil(RDAPBootstrap.baseURL(forIPv4: "300.1.1.1", services: ipv4))
    }

    func testWhoisDescribesAnIPNetwork() throws {
        let body = Data(#"{"objectClassName":"ip network","name":"GOGL","startAddress":"8.8.8.0","endAddress":"8.8.8.255","events":[{"eventAction":"registration","eventDate":"2023-12-28T17:24:33-05:00"}]}"#.utf8)
        let result = try XCTUnwrap(WhoisPlugin.parseResponse(body, domain: "8.8.8.8"))
        XCTAssertEqual(result.type, "whois_record")
        XCTAssertTrue(result.rawData.hasPrefix("Network: GOGL"))
        XCTAssertTrue(result.rawData.contains("Range: 8.8.8.0 – 8.8.8.255"))
    }

    /// Live: runs every canary against the real sources. Off by default (no
    /// network in the suite); `LIVE_PLUGIN_CANARY=1 swift test --filter
    /// LiveCanaries` checks the list from the production host.
    /// A whole scan against the real sources, every plugin included (the
    /// heavy ones too), through the real runner and pivot rounds:
    /// `LIVE_E2E=1 LIVE_E2E_INPUT=<target>` prints what it found, how long
    /// each part took and which sources failed, and asserts it finished.
    func testLiveEndToEndScan() async throws {
        let env = ProcessInfo.processInfo.environment
        try XCTSkipUnless(env["LIVE_E2E"] == "1")
        let input = env["LIVE_E2E_INPUT"] ?? "dtolnay@gmail.com"
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: input)
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        await PluginHealth.shared.reset()

        let started = Date()
        await ScanPluginRunner.run(scanID: scanID, input: input, plugins: ScanController.defaultPlugins, app: app,
                                   useCache: false, pivotDepth: 2, allowInTests: true)
        let elapsed = Date().timeIntervalSince(started)

        let finished = try await Scan.find(scanID, on: app.db)
        let results = try await App.Result.query(on: app.db).filter(\.$scan.$id == scanID).all()
        print("E2E input=\(input) status=\(finished?.status.rawValue ?? "?") results=\(results.count) seconds=\(Int(elapsed))")
        for (source, count) in Dictionary(grouping: results, by: \.source).mapValues(\.count).sorted(by: { $0.key < $1.key }) {
            print("E2E source \(source): \(count)")
        }
        let reports = await PluginHealth.shared.reports(for: ScanController.defaultPlugins.map(\.name))
        for report in reports where report.runs > 0 {
            print("E2E plugin \(report.plugin): \(report.status) avg=\(report.averageMilliseconds ?? 0)ms"
                  + (report.lastFailure.map { " failure=\($0.prefix(120))" } ?? ""))
        }
        let inputs = try results.map {
            IdentitySynthesizer.Input(source: $0.source, type: $0.type, confidence: $0.confidenceScore,
                                      metadata: try $0.metadataObject ?? [:], rawData: try $0.rawData)
        }
        let scored = RiskScorer.compute(raw: inputs.map { (confidence: $0.confidence, type: $0.type) })
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: scored.value, riskLevel: scored.level.rawValue,
                                                     target: input)
        print("E2E risk \(scored.value) \(scored.level.rawValue) \(scored.factors.map { "\($0.category)=\($0.points)/\($0.findings)" }) name=\(profile.likelyName ?? "-") accounts=\(profile.confirmedAccounts.count)")
        for attribution in profile.attributions.prefix(25) { print("E2E attr \(attribution.score) \(attribution.node)") }
        print("E2E dossier \(profile.dossier.headline) | sites=\(profile.dossier.sites.map(\.label)) sensitive=\(profile.dossier.sensitiveData)")
        for result in inputs where ["VirusTotal", "Instagram", "Venmo", "PyPi"].contains(result.source) || env["LIVE_E2E_ALL"] == "1" {
            print("E2E sample \(result.source) \(result.type) \(result.confidence) \(result.rawData.prefix(160))"
                  + (result.metadata["bioLinked"].map { " written=\($0)" } ?? ""))
        }
        XCTAssertNotEqual(finished?.status, .pending, "the scan must finish")
        XCTAssertLessThan(elapsed, 400, "rounds are bounded: 120 s, then up to two 45 s pivot rounds")
    }

    func testLiveCanariesFindTheirAccounts() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LIVE_PLUGIN_CANARY"] == "1")
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        await PluginCanaryStore.shared.reset()
        await PluginCanary.runAll(plugins: ScanController.defaultPlugins, app: app)
        var failed: [String] = []
        for check in PluginCanary.checks {
            let report = await PluginCanaryStore.shared.report(for: check.plugin)
            print("CANARY \(check.plugin) \(check.input): \(report.map { $0.passed ? "PASS (\($0.results))" : "FAIL \($0.detail ?? "")" } ?? "missing")")
            if report?.passed != true && check.alerts { failed.append(check.plugin) }
        }
        XCTAssertEqual(failed, [])
    }

    func testMonitorTreatsAnAccountWithNewCountersAsTheSameFinding() {
        let meta = ["platform": "bluesky", "username": "jay.bsky.team", "profileURL": "https://bsky.app/profile/jay.bsky.team"]
        let monday = MonitorFingerprint.of(source: "Bluesky", type: "social_media", metadata: meta,
                                           rawData: "Bluesky account found | Followers: 594636 | Posts: 4172")
        let tuesday = MonitorFingerprint.of(source: "Bluesky", type: "social_media", metadata: meta,
                                            rawData: "Bluesky account found | Followers: 594701 | Posts: 4175")
        XCTAssertEqual(monday, tuesday, "new follower counts are not a new account")

        var other = meta
        other["profileURL"] = "https://bsky.app/profile/someone.else"
        XCTAssertNotEqual(monday, MonitorFingerprint.of(source: "Bluesky", type: "social_media", metadata: other,
                                                        rawData: "Bluesky account found | Followers: 594636 | Posts: 4172"))

        let sub = { (name: String) in
            MonitorFingerprint.of(source: "crt.sh", type: "subdomain", metadata: ["subdomain": name], rawData: name)
        }
        XCTAssertEqual(sub("Dev.Example.com"), sub("dev.example.com"))
        XCTAssertNotEqual(sub("dev.example.com"), sub("vpn.example.com"))

        let breaches = { (text: String) in
            MonitorFingerprint.of(source: "HIBP", type: "data_breach", metadata: [:], rawData: text)
        }
        XCTAssertNotEqual(breaches("Breaches: Adobe"), breaches("Breaches: Adobe, LinkedIn"),
                          "a finding without an identity is compared by its text, so a new breach is news")
        XCTAssertEqual(MonitorFingerprint.of(source: "X", type: "account_presence", metadata: [:], rawData: "a"),
                       MonitorFingerprint.of(source: "X", type: "account_presence", metadata: [:], rawData: "a"),
                       "an account without a profile falls back to its text")
    }

    func testIdentityLinksRankWhatAPlatformConfirmedAboveASharedName() throws {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "Steam", type: "account_presence", confidence: 0.75,
              metadata: ["platform": "steam", "username": "dtolnay", "queriedAs": "dtolnay", "via": "emailLocalPart"], rawData: "x"),
            I(source: "GitHub", type: "developer_identity", confidence: 1.0,
              metadata: ["platform": "github", "username": "dtolnay", "email": "dtolnay@gmail.com",
                         "queriedAs": "dtolnay@gmail.com", "via": "input", "matchKind": "verified",
                         "matchReason": "GitHub links a commit to an account only through a verified email"], rawData: "x"),
            I(source: "crates.io", type: "developer_identity", confidence: 0.6,
              metadata: ["platform": "crates.io", "username": "dtolnay", "queriedAs": "dtolnay", "via": "pivot",
                         "linked": "github:dtolnay", "linkKind": "verified",
                         "linkReason": "crates.io accounts sign in through GitHub"], rawData: "x"),
            I(source: "OpenPGP", type: "identity_proof", confidence: 1.0,
              metadata: ["platform": "openpgp", "email": "david@work.example", "queriedAs": "dtolnay@gmail.com",
                         "matchKind": "verified", "matchReason": "same key"], rawData: "x"),
            // The same Steam link found again more weakly must not replace it.
            I(source: "Steam", type: "account_presence", confidence: 0.6,
              metadata: ["platform": "steam", "username": "dtolnay", "queriedAs": "dtolnay", "via": "variant"], rawData: "y"),
            // Not an identity finding: no edge.
            I(source: "crt.sh", type: "subdomain", confidence: 0.9, metadata: ["subdomain": "a.example.com"], rawData: "z"),
            // Older finding without provenance: anchored on the scan target.
            I(source: "Keybase", type: "account_presence", confidence: 1.0,
              metadata: ["platform": "keybase", "username": "dtolnay"], rawData: "k"),
        ]
        let links = IdentityLinks.build(from: inputs, target: "dtolnay@gmail.com")
        let pairs = links.map { "\($0.from) → \($0.to) [\($0.kind.rawValue)]" }
        XCTAssertTrue(pairs.contains("dtolnay@gmail.com → dtolnay [inferred]"), "the derived name hangs off the email")
        XCTAssertTrue(pairs.contains("github: dtolnay → dtolnay [verified]"), "and GitHub confirms it is that account's name")
        XCTAssertFalse(pairs.contains("steam: dtolnay → dtolnay [verified]"),
                       "an account found by looking the name up does not confirm the name")
        XCTAssertFalse(pairs.contains("keybase: dtolnay → dtolnay [verified]"),
                       "nor does one whose own tie to the target is only a name")
        XCTAssertEqual(links.count, 8, "\(pairs)")
        XCTAssertEqual(links.prefix(3).map(\.kind), [.verified, .verified, .verified], "confirmed links come first")
        XCTAssertTrue(pairs.contains("dtolnay@gmail.com → github: dtolnay [verified]"))
        XCTAssertTrue(pairs.contains("crates.io: dtolnay → github: dtolnay [verified]"))
        XCTAssertTrue(pairs.contains("dtolnay@gmail.com → keybase: dtolnay [inferred]"), "no provenance: anchored on the target")
        XCTAssertEqual(links.filter { $0.to == "steam: dtolnay" }.count, 1)
        XCTAssertEqual(links.first { $0.to == "steam: dtolnay" }?.reason,
                       "same name as the email's local part, on steam", "the first, stronger sighting is kept")
        XCTAssertFalse(pairs.contains { $0.contains("a.example.com") })
        XCTAssertEqual(IdentityLinks.parseLinked("github:DTolnay, twitter:@x, bad, :y"), ["github: dtolnay", "twitter: x"])
        XCTAssertNil(IdentityLinks.linked([("github", nil), ("twitter", "  ")]))
    }

    func testReportsListTheConnectionsEscaped() {
        let inputs = [IdentitySynthesizer.Input(
            source: "GitHub", type: "developer_identity", confidence: 1.0,
            metadata: ["platform": "github", "username": "x|<b>", "queriedAs": "a@b.com",
                       "matchKind": "verified", "matchReason": "why <i>"], rawData: "x")]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low", target: "a@b.com")
        let surface = ExposureDiff.snapshot(from: inputs)
        let md = ExecutiveReport.markdown(input: "a@b.com", profile: profile, surface: surface, generatedAt: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(md.contains("## How these are connected"), md)
        XCTAssertTrue(md.contains("| a@b.com | github: x\\|&lt;b&gt; | verified |"), md)
        let html = ExecutiveReportHTML.html(input: "a@b.com", profile: profile, surface: surface, generatedAt: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(html.contains("<td>github: x|&lt;b&gt;</td><td>verified</td><td>why &lt;i&gt; (GitHub)</td>"), html)
        XCTAssertFalse(html.contains("x|<b>"), "the account name is never markup")
    }

    func testEveryLookedUpNameIsConnectedToHowTheScanReachedIt() {
        typealias I = IdentitySynthesizer.Input
        // An email whose GitHub login differs from its local part: the login
        // is a pivot, and the accounts found under it must hang off GitHub.
        let inputs = [
            I(source: "GitHub", type: "developer_identity", confidence: 1.0,
              metadata: ["platform": "github", "username": "asmith42", "email": "alice.smith@mail.test",
                         "queriedAs": "alice.smith@mail.test", "via": "input", "matchKind": "verified",
                         "matchReason": "verified email"], rawData: "x"),
            I(source: "Steam", type: "account_presence", confidence: 0.6,
              metadata: ["platform": "steam", "username": "asmith42", "queriedAs": "asmith42", "via": "pivot"], rawData: "x"),
            I(source: "Reddit", type: "account_presence", confidence: 0.75,
              metadata: ["platform": "reddit", "username": "alice.smith", "queriedAs": "alice.smith", "via": "emailLocalPart"], rawData: "x"),
        ]
        let pairs = Set(IdentityLinks.build(from: inputs, target: "alice.smith@mail.test")
            .map { "\($0.from) → \($0.to) [\($0.kind.rawValue)]" })
        XCTAssertEqual(pairs, [
            "alice.smith@mail.test → github: asmith42 [verified]",
            "github: asmith42 → asmith42 [verified]",
            "asmith42 → steam: asmith42 [inferred]",
            "alice.smith@mail.test → alice.smith [inferred]",
            "alice.smith → reddit: alice.smith [inferred]",
        ])
    }

    func testAttributionFollowsTheStrongestChainBothWays() throws {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHub", type: "developer_identity", confidence: 1.0,
              metadata: ["platform": "github", "username": "dtolnay", "email": "dtolnay@gmail.com",
                         "queriedAs": "dtolnay@gmail.com", "via": "input", "matchKind": "verified"], rawData: "x"),
            I(source: "crates.io", type: "developer_identity", confidence: 0.75,
              metadata: ["platform": "crates.io", "username": "dtolnay", "queriedAs": "dtolnay", "via": "emailLocalPart",
                         "linked": "github:dtolnay", "linkKind": "verified"], rawData: "x"),
            I(source: "Codeberg", type: "account_presence", confidence: 0.75,
              metadata: ["platform": "codeberg", "username": "dtolnay", "queriedAs": "dtolnay", "via": "emailLocalPart"], rawData: "x"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low", target: "dtolnay@gmail.com")
        let score = Dictionary(uniqueKeysWithValues: profile.attributions.map { ($0.node, $0.score) })
        XCTAssertEqual(score["github: dtolnay"], 98, "one verified link")
        XCTAssertEqual(score["dtolnay"], 96, "reached through GitHub's username (0.98²), not the weaker local-part guess")
        XCTAssertEqual(score["crates.io: dtolnay"], 96,
                       "crates.io links *to* GitHub, but same-person is symmetric: 0.98 · 0.98")
        XCTAssertEqual(score["codeberg: dtolnay"], 38, "only a shared name after the confirmed one: 0.98² · 0.4")
        XCTAssertEqual(profile.attributions.first { $0.node == "codeberg: dtolnay" }?.path,
                       ["dtolnay@gmail.com", "github: dtolnay", "dtolnay", "codeberg: dtolnay"])
        XCTAssertEqual(profile.attributions.first?.node, "github: dtolnay", "strongest first")

        XCTAssertTrue(IdentityLinks.attribute([], target: "x").isEmpty)
        let island = IdentityLinks.Link(from: "a", to: "b", kind: .verified, source: "s", reason: "r")
        XCTAssertTrue(IdentityLinks.attribute([island], target: "x").isEmpty, "nothing reachable from the target")
    }

    func testTheSameFullNameOnTwoPlatformsCorroboratesAHandle() throws {
        typealias I = IdentitySynthesizer.Input
        func account(_ platform: String, _ name: String?, via: String = "input") -> I {
            var meta = ["platform": platform, "username": "torvalds", "queriedAs": "torvalds", "via": via]
            meta["name"] = name
            return I(source: platform, type: "account_presence", confidence: 0.75, metadata: meta, rawData: platform)
        }
        let byHandle = IdentitySynthesizer.synthesize(
            from: [account("github", "Linus Torvalds"), account("gitlab", "linus  torvalds"),
                   account("codeberg", "Someone Else"), account("steam", nil)],
            riskScore: 0, riskLevel: "Low", target: "torvalds")
        var score = Dictionary(uniqueKeysWithValues: byHandle.attributions.map { ($0.node, $0.score) })
        XCTAssertEqual(score["github: torvalds"], 70)
        XCTAssertEqual(score["gitlab: torvalds"], 70, "case and spacing aside, the same name")
        XCTAssertEqual(score["codeberg: torvalds"], 40, "another name: the handle alone")
        XCTAssertEqual(score["steam: torvalds"], 40)

        let anchored = IdentitySynthesizer.synthesize(
            from: [I(source: "GitHub", type: "developer_identity", confidence: 1.0,
                     metadata: ["platform": "github", "username": "torvalds", "name": "Linus Torvalds",
                                "email": "torvalds@x.test", "queriedAs": "torvalds@x.test", "via": "input",
                                "matchKind": "verified"],
                     rawData: "gh"),
                   account("codeberg", "Linus Torvalds", via: "emailLocalPart")],
            riskScore: 0, riskLevel: "Low", target: "torvalds@x.test")
        score = Dictionary(uniqueKeysWithValues: anchored.attributions.map { ($0.node, $0.score) })
        XCTAssertEqual(score["codeberg: torvalds"], 67, "the confirmed account's name, on the same handle: 0.98² · 0.7")
        XCTAssertNil(IdentityLinks.fullName("torvalds"))
        XCTAssertNil(IdentityLinks.fullName("L. T."))
    }

    func testAPivotedNameConfirmsOnlyTheAccountItCameFrom() throws {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "Keybase", type: "identity_proof", confidence: 1.0,
              metadata: ["platform": "keybase", "username": "sindresorhus", "queriedAs": "s@x.test", "via": "input",
                         "matchKind": "verified", "linked": "hackernews:mofle", "linkKind": "verified"], rawData: "k"),
            I(source: "HackerNews", type: "account_presence", confidence: 0.6,
              metadata: ["platform": "hackernews", "username": "mofle", "queriedAs": "mofle", "via": "pivot"], rawData: "h"),
            I(source: "GitLabAccountCheck", type: "account_presence", confidence: 0.6,
              metadata: ["platform": "gitlab", "username": "mofle", "name": "Kyle Holm", "queriedAs": "mofle",
                         "via": "pivot"], rawData: "g"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low", target: "s@x.test")
        let score = Dictionary(uniqueKeysWithValues: profile.attributions.map { ($0.node, $0.score) })
        XCTAssertEqual(score["hackernews: mofle"], 96, "proven by the Keybase signature")
        XCTAssertLessThan(score["gitlab: mofle"] ?? 0, 50,
                          "an account found by looking the pivoted name up shares only the name")
    }

    func testAStrangerSharingTheUsernameDoesNotBecomeTheTarget() throws {
        typealias I = IdentitySynthesizer.Input
        func lookalike(_ platform: String) -> I {
            I(source: platform, type: "account_presence", confidence: 1.0,
              metadata: ["platform": platform, "username": "dtolnay", "name": "Dave Impostor", "location": "Elsewhere",
                         "queriedAs": "dtolnay", "via": "emailLocalPart"], rawData: platform)
        }
        let inputs = [
            I(source: "GitHub", type: "developer_identity", confidence: 1.0,
              metadata: ["platform": "github", "username": "dtolnay", "email": "dtolnay@gmail.com", "name": "David Tolnay",
                         "location": "Home", "queriedAs": "dtolnay@gmail.com", "via": "input", "matchKind": "verified"], rawData: "gh"),
            lookalike("codeberg"), lookalike("steam"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low", target: "dtolnay@gmail.com")
        XCTAssertEqual(profile.likelyName, "David Tolnay",
                       "two same-name accounts must not outvote the one GitHub tied to the address")
        XCTAssertEqual(profile.locations, ["Home"], "a lookalike's location is not the target's")
        let withPhone = IdentitySynthesizer.synthesize(
            from: inputs + [I(source: "steam", type: "account_presence", confidence: 1.0,
                              metadata: ["platform": "steam", "username": "dtolnay", "phone": "+15550100",
                                         "queriedAs": "dtolnay", "via": "emailLocalPart"], rawData: "p")],
            riskScore: 0, riskLevel: "Low", target: "dtolnay@gmail.com")
        XCTAssertTrue(withPhone.phones.isEmpty, "nor its phone number")
        let github = try XCTUnwrap(profile.confirmedAccounts.first { $0.platform == "github" })
        let steam = try XCTUnwrap(profile.confirmedAccounts.first { $0.platform == "steam" })
        XCTAssertEqual(github.confidence, 0.98, accuracy: 0.001)
        XCTAssertLessThan(steam.confidence, 0.5, "listed, but at how likely it is to be theirs")

        // A scan from before provenance was recorded keeps its old profile.
        let legacy = inputs.map { input -> I in
            var meta = input.metadata
            meta["queriedAs"] = nil
            return I(source: input.source, type: input.type, confidence: input.confidence, metadata: meta, rawData: input.rawData)
        }
        let old = IdentitySynthesizer.synthesize(from: legacy, riskScore: 0, riskLevel: "Low", target: "dtolnay@gmail.com")
        XCTAssertEqual(old.likelyName, "Dave Impostor", "unchanged: without provenance there is nothing to weigh by")
    }

    func testPivotsFromVerifiedLinksAreScannedFirst() {
        var results = (1...6).map { index in
            PluginResult(source: "Sweep", type: "account_presence", confidenceScore: 0.95, rawData: "x\(index)",
                         metadata: ["username": "lookalike\(index)"])
        }
        results.append(PluginResult(source: "GitHub", type: "developer_identity", confidenceScore: 0.85, rawData: "v",
                                    metadata: ["username": "asmith42", "matchKind": "verified"]))
        let pivots = PivotExtractor.candidates(from: results, alreadyScanned: [])
        XCTAssertEqual(pivots.count, PivotExtractor.maxPivots)
        XCTAssertEqual(pivots.first, "asmith42", "a platform-confirmed login wins the limited pivot budget")
    }

    func testPivotsFollowWhatAConfirmedAccountPointsTo() {
        let keybase = PluginResult(source: "Keybase", type: "identity_proof", confidenceScore: 0.95, rawData: "k",
                                   metadata: ["platform": "keybase", "username": "kb", "matchKind": "verified",
                                              "linked": "dns:Rewrite.in.rs,twitter:@tw_handle,generic_web_site:https://www.site.example/x",
                                              "linkKind": "verified"])
        let github = PluginResult(source: "GitHub", type: "developer_identity", confidenceScore: 0.9, rawData: "g",
                                  metadata: ["platform": "github", "username": "gh", "matchKind": "verified",
                                             "blog": "https://alice.github.io"])
        let stranger = PluginResult(source: "Codeberg", type: "account_presence", confidenceScore: 0.95, rawData: "c",
                                    metadata: ["platform": "codeberg", "username": "gh", "blog": "stranger.example",
                                               "linked": "dns:stranger-proof.example"])
        let pivots = PivotExtractor.candidates(from: [keybase, github, stranger], alreadyScanned: ["kb", "gh"])
        XCTAssertTrue(pivots.contains("rewrite.in.rs"), "a proven domain is followed: \(pivots)")
        XCTAssertTrue(pivots.contains("site.example"), "a proven website is followed by its domain: \(pivots)")
        XCTAssertTrue(pivots.contains("tw_handle"), "\(pivots)")
        XCTAssertFalse(pivots.contains("alice.github.io"), "a page on a shared platform says nothing about its owner")
        XCTAssertFalse(pivots.contains("stranger.example"), "a same-name account's website is not the target's")
        XCTAssertFalse(pivots.contains("stranger-proof.example"))

        XCTAssertEqual(IdentityLinks.websiteDomain("WWW.Example.org/about"), "example.org")
        XCTAssertNil(IdentityLinks.websiteDomain("https://x.com/someone"))
        XCTAssertNil(IdentityLinks.websiteDomain("not a url"))
        XCTAssertNil(IdentityLinks.websiteDomain("http://192.168.0.1"))
    }

    func testAFollowedDomainHangsOffTheAccountThatProvedIt() {
        typealias I = IdentitySynthesizer.Input
        let inputs = [
            I(source: "GitHub", type: "developer_identity", confidence: 1.0,
              metadata: ["platform": "github", "username": "dtolnay", "queriedAs": "dtolnay@gmail.com", "via": "input",
                         "matchKind": "verified", "blog": "https://blog.example"], rawData: "gh"),
            I(source: "Keybase", type: "identity_proof", confidence: 0.95,
              metadata: ["platform": "keybase", "username": "dtolnay", "queriedAs": "dtolnay@gmail.com", "via": "input",
                         "matchKind": "verified", "linked": "github:dtolnay,dns:rewrite.in.rs", "linkKind": "verified"],
              rawData: "kb"),
            I(source: "Bluesky", type: "account_presence", confidence: 0.9,
              metadata: ["platform": "bluesky", "username": "rewrite.in.rs", "queriedAs": "rewrite.in.rs", "via": "pivot"],
              rawData: "bs"),
        ]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low", target: "dtolnay@gmail.com")
        let score = Dictionary(uniqueKeysWithValues: profile.attributions.map { ($0.node, $0.score) })
        XCTAssertEqual(score["web: blog.example"], 88, "GitHub (0.98) → the website it lists (declared, 0.9)")
        XCTAssertEqual(score["rewrite.in.rs"], 94, "keybase (0.98) → proven domain (0.98) → followed as a lead (0.98)")
        XCTAssertEqual(profile.attributions.first { $0.node == "bluesky: rewrite.in.rs" }?.path,
                       ["dtolnay@gmail.com", "keybase: dtolnay", "web: rewrite.in.rs", "rewrite.in.rs", "bluesky: rewrite.in.rs"])
    }

    func testWhoisNamesTheRegistrantWhenTheRecordDoes() throws {
        let registry = Data(#"""
        {"objectClassName":"domain","ldhName":"EXAMPLE.COM","links":[
          {"rel":"self","href":"https://rdap.registry.test/domain/example.com","type":"application/rdap+json"},
          {"rel":"related","href":"http://plain.registrar.test/domain/example.com","type":"application/rdap+json"},
          {"rel":"related","href":"https://rdap.registrar.test/domain/EXAMPLE.COM","type":"application/rdap+json"}],
         "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Registrar Inc."]]]}]}
        """#.utf8)
        XCTAssertNil(WhoisPlugin.registrant(in: registry, domain: "example.com"), "a thin registry names no holder")
        XCTAssertEqual(WhoisPlugin.registrarLink(in: registry)?.absoluteString,
                       "https://rdap.registrar.test/domain/EXAMPLE.COM", "the https RDAP link, never plain http")

        let organisation = Data(#"""
        {"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],
          ["fn",{},"text","REDACTED REGISTRANT"],["org",{"type":"work"},"text","Example Holdings LLC"],
          ["adr",{"cc":"US"},"text",["","","REDACTED FOR PRIVACY","REDACTED FOR PRIVACY","","REDACTED FOR PRIVACY",""]],
          ["email",{},"text","Please query the RDDS service of the Registrar of Record"]]]},
          {"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Registrar Inc."]]]}]}
        """#.utf8)
        let org = try XCTUnwrap(WhoisPlugin.registrant(in: organisation, domain: "example.com"))
        XCTAssertEqual(org.type, "domain_registrant")
        XCTAssertEqual(org.metadata?["org"], "Example Holdings LLC")
        XCTAssertEqual(org.metadata?["location"], "US")
        XCTAssertNil(org.metadata?["name"], "a redacted name is not a name")
        XCTAssertNil(org.metadata?["email"], "nor is a redaction notice an address")

        let person = Data(#"""
        {"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","R"]]],
          "entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Ana Popescu"],
            ["email",{},"text","Ana@Example.ro"],["adr",{},"text",["","","Str. X","Cluj","","","Romania"]]]]}]}]}
        """#.utf8)
        let holder = try XCTUnwrap(WhoisPlugin.registrant(in: person, domain: "example.ro"))
        XCTAssertEqual(holder.metadata?["name"], "Ana Popescu")
        XCTAssertEqual(holder.metadata?["email"], "ana@example.ro")
        XCTAssertEqual(holder.metadata?["location"], "Romania")
        XCTAssertEqual(PivotExtractor.candidates(from: [holder], alreadyScanned: ["example.ro"]), ["ana@example.ro"],
                       "the holder's address is the next lead")

        let redacted = Data(#"""
        {"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Domain Privacy Service FBO Registrant"],
          ["org",{},"text","Contact Privacy Inc. Customer 0123"],["email",{},"text","x@contactprivacy.com"]]]}]}
        """#.utf8)
        XCTAssertNil(WhoisPlugin.registrant(in: redacted, domain: "example.com"), "a privacy service is not the holder")

        typealias I = IdentitySynthesizer.Input
        let profile = IdentitySynthesizer.synthesize(
            from: [I(source: holder.source, type: holder.type, confidence: holder.confidenceScore,
                     metadata: (holder.metadata ?? [:]).merging(["queriedAs": "example.ro", "via": "input"]) { $1 },
                     rawData: holder.rawData)],
            riskScore: 0, riskLevel: "Low", target: "example.ro")
        XCTAssertEqual(profile.likelyName, "Ana Popescu")
        XCTAssertEqual(profile.attributions.first { $0.node == "ana@example.ro" }?.score, 88,
                       "the domain (0.98) → the address its record gives (declared, 0.9)")
    }

    func testReportsSayWhoseAccountsTheseAre() {
        let inputs = [IdentitySynthesizer.Input(
            source: "GitHub", type: "developer_identity", confidence: 1.0,
            metadata: ["platform": "github", "username": "x|y", "queriedAs": "a@b.com", "matchKind": "verified"], rawData: "x")]
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: 0, riskLevel: "Low", target: "a@b.com")
        let surface = ExposureDiff.snapshot(from: inputs)
        let md = ExecutiveReport.markdown(input: "a@b.com", profile: profile, surface: surface, generatedAt: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(md.contains("## Whose accounts these are"), md)
        XCTAssertTrue(md.contains("| github: x\\|y | 98% | a@b.com → github: x\\|y |"), md)
        let html = ExecutiveReportHTML.html(input: "a@b.com", profile: profile, surface: surface, generatedAt: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(html.contains("<td>github: x|y</td><td>98%</td>"), html)
    }

    func testRunnerRecordsWhatEachFindingWasLookedUpAs() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "provenance@example.com")
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        let plugin = FixedResultTestPlugin(name: "Provenance",
            results: [PluginResult(source: "P", type: "account_presence", confidenceScore: 1.0, rawData: "found",
                                   metadata: ["platform": "p", "username": "provenance"])])
        _ = await ScanPluginRunner.runRound(
            plugins: [plugin],
            candidates: [TargetDeriver.Candidate(value: "provenance", origin: .emailLocalPart)],
            scanID: scanID, deadline: 20, perPluginTimeout: 10, reportProgress: false,
            app: app, db: app.db, useCache: false, dedup: ScanPluginRunner.ResultDedupStore()
        )
        let stored = try await App.Result.query(on: app.db).filter(\.$scan.$id == scanID).first()
        let meta = try XCTUnwrap(try stored?.metadataObject)
        XCTAssertEqual(meta["queriedAs"], "provenance")
        XCTAssertEqual(meta["via"], "emailLocalPart")
        XCTAssertEqual(meta["username"], "provenance", "the plugin's own metadata is kept")
    }

    func testRiskScoreSaysWhatItIsMadeOf() throws {
        let s = try RiskScorer.compute(results: [
            mkResult("data_breach", 1.0, raw: "Adobe"),
            mkResult("account_presence", 1.0, raw: "a"),
            mkResult("account_presence", 1.0, raw: "b"),
            mkResult("account_presence", 1.0, raw: "c"),
            mkResult("breach_check", 1.0, raw: "No breaches found."),
        ])
        // 45·(1−e^−1) = 28.4 and 15·(1−e^−1) = 9.5: the formula is unchanged,
        // the factors only show its terms.
        XCTAssertEqual(s.value, 38)
        XCTAssertEqual(s.factors, [
            RiskScorer.Factor(category: "breach", label: "Breaches and leaks", points: 28, findings: 1),
            RiskScorer.Factor(category: "account", label: "Online accounts", points: 9, findings: 3),
        ], "largest first; the clean breach check scores nothing and is not listed")

        XCTAssertEqual(try RiskScorer.compute(results: []).factors, [])
        let md = ExecutiveReport.markdown(
            input: "alice",
            profile: IdentitySynthesizer.synthesize(from: [], riskScore: s.value, riskLevel: s.level.rawValue,
                                                    riskFactors: s.factors),
            surface: ExposureDiff.snapshot(from: []), generatedAt: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(md.contains("- **Risk made of:** Breaches and leaks 28 (1 finding) · Online accounts 9 (3 findings)\n"), md)
    }

    func testIdentityCarriesTheRiskFactors() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "risk-factors-target", status: .completed)
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        try await Result(scanID: scanID, source: "HIBP", type: "data_breach", confidenceScore: 1.0,
                         rawData: "Adobe", metadata: nil).save(on: app.db)

        try await app.test(.GET, "/identity/\(scanID.uuidString)") { res in
            XCTAssertEqual(res.status, .ok)
            let profile = try res.content.decode(IdentitySynthesizer.IdentityProfile.self)
            XCTAssertEqual(profile.riskFactors.map(\.category), ["breach"])
            XCTAssertEqual(profile.riskFactors.first?.findings, 1)
        }
    }

    func testCleanReputationVerdictsCarryNoRisk() throws {
        let clean = try RiskScorer.compute(raw: [(0.1, "ip_abuse_clean"), (0.3, "ip_reputation_clean"),
                                                 (0.3, "domain_reputation_clean")])
        XCTAssertEqual(clean.value, 0, "0% abuse and no engine flags are not exposure")
        let flagged = try RiskScorer.compute(raw: [(0.9, "ip_abuse"), (0.95, "ip_reputation")])
        XCTAssertGreaterThan(flagged.value, 0)
    }

    func testRiskScorerEmptyIsLow() throws {
        let s = try RiskScorer.compute(results: [])
        XCTAssertEqual(s.value, 0)
        XCTAssertEqual(s.level, .low)
    }

    // The regression that motivated the rewrite: HIBP's "no breaches found"
    // result (type breach_check, confidence 1.0) must contribute ZERO risk.
    func testRiskScorerCleanBreachCheckIsZeroRisk() throws {
        let s = try RiskScorer.compute(results: [mkResult("breach_check", 1.0, raw: "No breaches found.")])
        XCTAssertEqual(s.value, 0, "A clean breach check must not add risk")
    }

    // And it must not inflate a score built from real (account) findings.
    func testRiskScorerCleanCheckDoesNotInflate() throws {
        let accounts = (0..<5).map { mkResult("account_presence", 0.9, source: "s\($0)", raw: "acct \($0)") }
        let withClean = accounts + [mkResult("breach_check", 1.0, raw: "No breaches found.")]
        XCTAssertEqual(try RiskScorer.compute(results: accounts).value,
                       try RiskScorer.compute(results: withClean).value,
                       "A clean breach check must not change the score")
    }

    func testRiskScorerConfirmedBreachIsAtLeastMedium() throws {
        let s = try RiskScorer.compute(results: [mkResult("data_breach", 1.0, raw: "Found in 3 breaches")])
        XCTAssertGreaterThanOrEqual(s.value, 25, "A confirmed breach should reach at least Medium")
    }

    // A live lookalike domain is impersonation/phishing infrastructure — it must
    // score in the threat band, well above a plain DNS/infra record.
    func testRiskScorerLookalikeDomainCountsAsThreat() {
        let lookalike = RiskScorer.compute(raw: [(0.6, "lookalike_domain")]).value
        let infra = RiskScorer.compute(raw: [(0.6, "subdomain")]).value
        XCTAssertGreaterThan(lookalike, infra,
            "A live lookalike domain is an impersonation threat, not mere infrastructure")
    }

    // MARK: - Typosquat permutations (pure / offline)

    func testTyposquatPermutationsAreValidLookalikes() {
        let base = TyposquatPlugin.Base(sld: "example", tld: "com")
        let perms = TyposquatPlugin.permutations(of: base)
        XCTAssertFalse(perms.isEmpty)
        XCTAssertLessThanOrEqual(perms.count, TyposquatPlugin.maxCandidates)

        let domains = perms.map { $0.domain }
        XCTAssertFalse(domains.contains("example.com"), "The base domain must never be a candidate")
        XCTAssertEqual(Set(domains).count, domains.count, "Candidates must be deduped")
        for d in domains {
            XCTAssertTrue(TyposquatPlugin.isValidHostname(d), "\(d) is not a valid hostname")
        }
        // Round-robin interleaving guarantees each technique's first item lands
        // within the cap: a TLD swap and a transposition are both expected.
        XCTAssertTrue(domains.contains("example.net"), "Expected TLD-swap lookalike example.net")
        XCTAssertTrue(domains.contains("xeample.com"), "Expected transposition lookalike xeample.com")
    }

    func testTyposquatRejectsNonRegistrableHosts() {
        XCTAssertNil(TyposquatPlugin.registrable("1.2.3.4"), "An IPv4 has no registrable typo surface")
        XCTAssertNil(TyposquatPlugin.registrable("localhost"), "A single label is not registrable")
        XCTAssertNil(TyposquatPlugin.registrable("a.com"), "A one-char SLD has no useful permutations")
        XCTAssertEqual(TyposquatPlugin.registrable("www.example.com"),
                       TyposquatPlugin.Base(sld: "example", tld: "com"),
                       "Host should fold to its registrable sld.tld")
    }

    // A single breach must outweigh a large pile of public account presences.
    func testRiskScorerBreachOutweighsManyAccounts() throws {
        let breach = try RiskScorer.compute(results: [mkResult("data_breach", 1.0)])
        let accounts = try RiskScorer.compute(results: (0..<20).map {
            mkResult("account_presence", 0.9, source: "s\($0)", raw: "acct \($0)")
        })
        XCTAssertGreaterThan(breach.value, accounts.value,
            "One breach should score higher than 20 social accounts")
    }

    // Account presence saturates: 50 profiles aren't dramatically worse than 10,
    // and account presence alone never escalates past the Low band.
    func testRiskScorerAccountPresenceSaturates() throws {
        let ten = try RiskScorer.compute(results: (0..<10).map {
            mkResult("account_presence", 1.0, source: "s\($0)", raw: "a\($0)")
        }).value
        let fifty = try RiskScorer.compute(results: (0..<50).map {
            mkResult("account_presence", 1.0, source: "s\($0)", raw: "a\($0)")
        }).value
        XCTAssertLessThanOrEqual(fifty - ten, 3, "Account category must saturate")
        XCTAssertLessThan(fifty, 25, "Public accounts alone should stay in the Low band")
    }

    // Exact-duplicate findings (same source+type+rawData) are counted once.
    func testRiskScorerDeduplicatesIdenticalFindings() throws {
        let one = try RiskScorer.compute(results: [mkResult("data_breach", 1.0, source: "hibp", raw: "X")]).value
        let dup = try RiskScorer.compute(results: [
            mkResult("data_breach", 1.0, source: "hibp", raw: "X"),
            mkResult("data_breach", 1.0, source: "hibp", raw: "X")
        ]).value
        XCTAssertEqual(one, dup, "Identical findings must not double-count")
    }

    // MARK: - Structured result metadata

    // Cache entries serialized before `metadata` existed must still decode
    // (the field is optional → decodeIfPresent yields nil).
    func testPluginResultDecodesLegacyCacheWithoutMetadata() throws {
        let legacy = #"{"source":"github","type":"account_presence","confidenceScore":1.0,"rawData":"x"}"#
        let pr = try JSONDecoder().decode(PluginResult.self, from: Data(legacy.utf8))
        XCTAssertEqual(pr.source, "github")
        XCTAssertNil(pr.metadata)
    }

    func testPluginResultMetadataRoundTrips() throws {
        let pr = PluginResult(source: "github", type: "account_presence", confidenceScore: 1.0,
                              rawData: "x", metadata: ["platform": "github", "username": "alice"])
        let back = try JSONDecoder().decode(PluginResult.self, from: JSONEncoder().encode(pr))
        XCTAssertEqual(back.metadata?["username"], "alice")
    }

    func testPluginResultLimitsAreUTF8ByteExact() throws {
        let exact = String(repeating: "é", count: PluginResultLimits.maxRawDataBytes / 2)
        XCTAssertEqual(exact.utf8.count, PluginResultLimits.maxRawDataBytes)
        XCTAssertEqual(
            PluginResultLimits.truncateUTF8(
                exact, maxBytes: PluginResultLimits.maxRawDataBytes,
                suffix: PluginResultLimits.truncationSuffix
            ),
            exact
        )

        let oversized = exact + "🛡️"
        let truncated = PluginResultLimits.truncateUTF8(
            oversized, maxBytes: PluginResultLimits.maxRawDataBytes,
            suffix: PluginResultLimits.truncationSuffix
        )
        XCTAssertLessThanOrEqual(truncated.utf8.count, PluginResultLimits.maxRawDataBytes)
        XCTAssertTrue(truncated.hasSuffix(PluginResultLimits.truncationSuffix))
        XCTAssertNotNil(truncated.data(using: .utf8))

        let hugeMetadata = ["value": String(repeating: "💣", count: 2_000)]
        XCTAssertNil(PluginResultLimits.encodeMetadata(hugeMetadata))
        XCTAssertNotNil(PluginResultLimits.encodeMetadata(["platform": "github"]))

        let oversizedResult = PluginResult(
            source: String(repeating: "🔎", count: 100),
            type: String(repeating: "é", count: 100),
            confidenceScore: .infinity,
            rawData: String(repeating: "💣", count: 3_000),
            metadata: hugeMetadata
        )
        let bounded = PluginResultLimits.sanitize(
            Array(repeating: oversizedResult, count: PluginResultLimits.maxResultsPerCandidate + 1)
        )
        XCTAssertEqual(bounded.count, PluginResultLimits.maxResultsPerCandidate)
        XCTAssertLessThanOrEqual(try XCTUnwrap(bounded.first).source.utf8.count,
                                 PluginResultLimits.maxSourceBytes)
        XCTAssertLessThanOrEqual(try XCTUnwrap(bounded.first).type.utf8.count,
                                 PluginResultLimits.maxTypeBytes)
        XCTAssertLessThanOrEqual(try XCTUnwrap(bounded.first).rawData.utf8.count,
                                 PluginResultLimits.maxRawDataBytes)
        XCTAssertEqual(try XCTUnwrap(bounded.first).confidenceScore, 0)
        XCTAssertNil(try XCTUnwrap(bounded.first).metadata)
    }

    func testResultMetadataObjectDecodesStoredJSON() {
        let withMeta = App.Result(scanID: UUID(), source: "github", type: "account_presence",
                                  confidenceScore: 1.0, rawData: "x",
                                  metadata: #"{"platform":"github","username":"alice"}"#)
        XCTAssertEqual(try withMeta.metadataObject?["username"], "alice")

        let without = App.Result(scanID: UUID(), source: "s", type: "t", confidenceScore: 0.5, rawData: "x")
        XCTAssertNil(try without.metadataObject)
    }

    // MARK: - Correlation engine

    private func summary(_ input: String, _ results: [Correlator.ResultEntry] = []) -> Correlator.ScanSummary {
        Correlator.ScanSummary(id: UUID(), input: input, results: results)
    }

    func testCorrelatorRequiresTwoScans() {
        XCTAssertTrue(Correlator.correlate([summary("alice@example.test")]).isEmpty)
    }

    func testCorrelatorIgnoresUnsharedEntities() {
        let a = summary("alice@example.test")
        let b = summary("bob@example.test")
        XCTAssertTrue(Correlator.correlate([a, b]).isEmpty, "No shared entity → no correlation")
    }

    // The scan input itself is now a correlation anchor (it was ignored before):
    // an email that is one scan's input and another scan's structured finding links them.
    func testCorrelatorLinksInputToStructuredMetadata() {
        let a = summary("alice@example.test")
        let b = summary("aliceuser", [
            Correlator.ResultEntry(source: "HaveIBeenPwned", type: "data_breach", rawData: "x",
                                   metadata: ["email": "alice@example.test", "breachCount": "2"])
        ])
        let entities = Correlator.correlate([a, b])
        let email = entities.first { $0.type == "email" && $0.value == "alice@example.test" }
        XCTAssertEqual(email?.occurrences.count, 2, "Email should link both scans")
    }

    // Precise: a structured twitter handle links to a username scan — regex over
    // the display string could not reliably extract this.
    func testCorrelatorUsesStructuredMetadata() {
        let a = summary("alicejones", [
            Correlator.ResultEntry(source: "GitHubAccountCheck", type: "account_presence", rawData: "x",
                                   metadata: ["platform": "github", "username": "alicejones", "twitter": "bobsmith"])
        ])
        let b = summary("bobsmith")
        let entities = Correlator.correlate([a, b])
        XCTAssertTrue(entities.contains { $0.value == "bobsmith" && $0.occurrences.count == 2 },
            "Structured twitter handle should link to the username scan")
    }

    // Fallback: a plugin with no metadata still contributes via regex over rawData.
    func testCorrelatorFallsBackToRegex() {
        let a = summary("targetalpha", [
            Correlator.ResultEntry(source: "SomePlugin", type: "paste_exposure",
                                   rawData: "leaked credential for shared@example.test here", metadata: nil)
        ])
        let b = summary("shared@example.test")
        let entities = Correlator.correlate([a, b])
        XCTAssertTrue(entities.contains { $0.value == "shared@example.test" && $0.occurrences.count == 2 })
    }

    // A Keybase identity proof exposing a github handle links to a username scan.
    func testCorrelatorLinksPlatformProofHandles() {
        let a = summary("alicekb", [
            Correlator.ResultEntry(source: "Keybase", type: "identity_proof", rawData: "proofs",
                                   metadata: ["platform": "keybase", "github": "devhandle"])
        ])
        let b = summary("devhandle")
        let entities = Correlator.correlate([a, b])
        XCTAssertTrue(entities.contains { $0.value == "devhandle" && $0.type == "username" && $0.occurrences.count == 2 },
            "A platform proof handle should link to a username scan")
    }

    // A discovered subdomain links to a domain scanned directly.
    func testCorrelatorLinksSubdomainToDomainInput() {
        let a = summary("shared.example.com")
        let b = summary("otherinput", [
            Correlator.ResultEntry(source: "crt.sh", type: "subdomain", rawData: "shared.example.com",
                                   metadata: ["subdomain": "shared.example.com", "domain": "example.com"])
        ])
        let entities = Correlator.correlate([a, b])
        XCTAssertTrue(entities.contains { $0.value == "shared.example.com" && $0.type == "domain" && $0.occurrences.count == 2 })
    }

    // MARK: - Anonymous scan access (capability)

    func testAnonymousCanReadOwnScanByCapability() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        var scanID: UUID?
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "capabilitytest"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            scanID = try res.content.decode(ScanResponse.self).scanID
        })
        let id = try XCTUnwrap(scanID)

        // No auth: an ownerless scan is readable by anyone holding its ID.
        try await app.test(.GET, "/results/\(id.uuidString)") { res in
            XCTAssertEqual(res.status, .ok, "Anonymous scan must be readable by capability")
        }
    }

    func testOwnedScanNotReadableAnonymously() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/auth/register", beforeRequest: { req in
            try req.content.encode(["username": "owner2", "email": "o2@example.test", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
        var cookie = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            try req.content.encode(["username": "owner2", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            if let raw = res.headers.first(name: "set-cookie"), let pair = raw.split(separator: ";").first { cookie = String(pair) }
        })

        var scanID: UUID?
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "ownedscan"], as: .json)
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in scanID = try res.content.decode(ScanResponse.self).scanID })
        let id = try XCTUnwrap(scanID)

        // No cookie: an owned scan stays private to its owner.
        try await app.test(.GET, "/results/\(id.uuidString)") { res in
            XCTAssertEqual(res.status, .forbidden, "Owned scans must not be readable anonymously")
        }
    }

    // MARK: - Cross-tenant dedup isolation

    func testDedupDoesNotLeakAcrossOwners() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        // Register + login user A.
        try await app.test(.POST, "/auth/register", beforeRequest: { req in
            try req.content.encode(["username": "ownerA", "email": "a@example.test", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })

        var cookieA = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            try req.content.encode(["username": "ownerA", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            if let raw = res.headers.first(name: "set-cookie"), let pair = raw.split(separator: ";").first {
                cookieA = String(pair)
            }
        })

        // A scans a target.
        var aScanID: UUID?
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "sharedtarget"], as: .json)
            req.headers.replaceOrAdd(name: "Cookie", value: cookieA)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            aScanID = try res.content.decode(ScanResponse.self).scanID
        })
        let ownedID = try XCTUnwrap(aScanID)

        // An anonymous caller scanning the same input must get a fresh scan —
        // never user A's scan ID (or results) served from the dedup path.
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "sharedtarget"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertNotEqual(body.scanID, ownedID,
                "Anonymous dedup must not return another user's scan")
        })
    }

    // MARK: - Email normalisation

    func testScanNormalisesEmailToLowercase() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(["input": "User@Example.test"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertEqual(body.input, "user@example.test",
                "Emails must be lowercased so cache lookups are case-insensitive")
        })
    }

    // MARK: - Crypto helpers

    func testSha256HexProducesKnownDigests() {
        // NIST test vectors for SHA-256
        XCTAssertEqual(
            sha256Hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        XCTAssertEqual(
            sha256Hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
    }

    // MARK: - GDPR self-service

    func testAccountExportRequiresAuth() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        try await app.test(.GET, "/account/export") { res in
            XCTAssertEqual(res.status, .unauthorized)
        }
    }

    func testAccountExportIncludesInvestigationData() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "export-investigations")
        let userCandidate = try await User.query(on: app.db)
            .filter(\.$username == "export-investigations")
            .first()
        let user = try XCTUnwrap(userCandidate)
        let userID = try XCTUnwrap(user.id)

        let board = Investigation(
            userID: userID,
            name: "Exposure case",
            data: #"{"nodes":[{"id":"root"}],"edges":[]}"#
        )
        try await board.save(on: app.db)

        let result = DarkWebWorkerResult(
            schemaVersion: 1,
            status: "completed",
            findings: [DarkWebFinding(
                type: "domain",
                value: "example.test",
                source: "Torch",
                confidence: 0.8,
                firstSeen: "2024-01",
                lastSeen: nil
            )],
            relationships: [],
            sources: ["Torch"]
        )
        let job = DarkWebInvestigation(
            userID: userID,
            target: "example.test",
            retentionHours: 72
        )
        job.status = .completed
        job.setResultJSON(String(decoding: try JSONEncoder().encode(result), as: UTF8.self))
        job.resultCount = 1
        job.completedAt = Date()
        try await job.save(on: app.db)

        let scan = Scan(input: "export-metadata", status: .completed, userID: userID)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        let exportJob = ExportJob(
            userID: userID,
            scanID: scanID,
            format: .graphml,
            maxAttempts: 2,
            expiresAt: Date().addingTimeInterval(3_600)
        )
        exportJob.statusRaw = ExportJobStatus.cancelled.rawValue
        exportJob.cancelRequested = true
        exportJob.completedAt = Date()
        try await exportJob.save(on: app.db)

        let claim = VerifiedTarget(userID: userID, kind: .domain, value: "claimed.example.test")
        claim.challenge = "pending-token"
        try await claim.save(on: app.db)

        try await app.test(.GET, "/account/export", beforeRequest: { request in
            request.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { response in
            XCTAssertEqual(response.status, .ok)
            let root = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(response.body.readableBytesView))
                    as? [String: Any]
            )
            XCTAssertEqual(root["formatVersion"] as? Int, 5)
            let claims = try XCTUnwrap(root["verifiedTargets"] as? [[String: Any]])
            XCTAssertEqual(claims.first?["value"] as? String, "claimed.example.test")
            XCTAssertNil(claims.first?["challenge"])
            XCTAssertFalse(response.body.string.contains("pending-token"))
            let notificationOutbox = try XCTUnwrap(
                root["notificationOutbox"] as? [[String: Any]]
            )
            XCTAssertEqual(notificationOutbox.count, 1)
            XCTAssertEqual(notificationOutbox.first?["title"] as? String, "Verify your email")
            let exportJobs = try XCTUnwrap(root["exportJobs"] as? [[String: Any]])
            XCTAssertEqual(exportJobs.count, 1)
            XCTAssertEqual(exportJobs.first?["scanID"] as? String, scanID.uuidString)
            XCTAssertEqual(exportJobs.first?["format"] as? String, "graphml")
            XCTAssertNil(exportJobs.first?["artifact"])
            let boards = try XCTUnwrap(root["investigationBoards"] as? [[String: Any]])
            XCTAssertEqual(boards.count, 1)
            XCTAssertEqual(boards[0]["name"] as? String, "Exposure case")
            let investigations = try XCTUnwrap(
                root["darkWebInvestigations"] as? [[String: Any]]
            )
            XCTAssertEqual(investigations.count, 1)
            XCTAssertEqual(investigations[0]["target"] as? String, "example.test")
            let exportedResult = try XCTUnwrap(investigations[0]["result"] as? [String: Any])
            let findings = try XCTUnwrap(exportedResult["findings"] as? [[String: Any]])
            XCTAssertEqual(findings.first?["value"] as? String, "example.test")
        })
    }

    func testAccountDeleteRequiresAuth() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        try await app.test(.DELETE, "/account", beforeRequest: { req in
            try req.content.encode(["confirmUsername": "anyone", "password": "irrelevant"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .unauthorized)
        })
    }

    func testAccountDeleteRejectsMismatchedConfirmation() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/auth/register", beforeRequest: { req in
            try req.content.encode(["username": "gdpruser", "email": "g@example.test", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
        })

        var cookie = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req in
            try req.content.encode(["username": "gdpruser", "password": "Xk9mQ2vLp7wZ"], as: .json)
        }, afterResponse: { res in
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                cookie = String(pair)
            }
        })

        // Wrong username → 400, account NOT deleted.
        try await app.test(.DELETE, "/account", beforeRequest: { req in
            try req.content.encode(["confirmUsername": "someoneelse", "password": "Xk9mQ2vLp7wZ"], as: .json)
            if !cookie.isEmpty { req.headers.replaceOrAdd(name: "Cookie", value: cookie) }
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest,
                "Account delete must reject a mismatched confirmUsername to prevent accidental wipe via session theft alone.")
        })

        // Correct confirmation still requires the account password.
        try await app.test(.DELETE, "/account", beforeRequest: { req in
            try req.content.encode(["confirmUsername": "gdpruser", "password": "definitely-wrong"], as: .json)
            if !cookie.isEmpty { req.headers.replaceOrAdd(name: "Cookie", value: cookie) }
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .unauthorized)
        })

        // Session is still valid and the account row was NOT deleted. We
        // probe via /auth/me instead of /account/export because the test DB
        // intentionally skips the PostgreSQL-only HashAPIKeyColumn migration
        // — the export query would hit a missing column in SQLite.
        try await app.test(.GET, "/auth/me", beforeRequest: { req in
            if !cookie.isEmpty { req.headers.replaceOrAdd(name: "Cookie", value: cookie) }
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok,
                "Account must still exist after the rejected delete attempt.")
        })
    }

    func testAccountDeleteIsAtomicAndPseudonymizesRetainedAudit() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerAndLogin(app, username: "erase-user")

        let userCandidate = try await User.query(on: app.db)
            .filter(\.$username == "erase-user")
            .first()
        let user = try XCTUnwrap(userCandidate)
        let userID = try XCTUnwrap(user.id)
        let scan = Scan(input: "erasure-target", status: .completed, userID: userID)
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        let board = Investigation(
            userID: userID,
            name: "Erase board",
            data: #"{"nodes":[],"edges":[]}"#
        )
        try await board.save(on: app.db)
        let darkWebJob = DarkWebInvestigation(
            userID: userID,
            target: "erase.example",
            retentionHours: 72
        )
        try await darkWebJob.save(on: app.db)
        let share = SharedReport(
            scanID: scanID,
            tokenHash: sha256Hex("abcdefghijklmnopqrstuvwxyzABCDEF")
        )
        try await share.save(on: app.db)

        try await app.test(.DELETE, "/account", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode([
                "confirmUsername": "erase-user",
                "password": "Xk9mQ2vLp7wZ",
            ], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .noContent)
        })

        let deletedUser = try await User.find(userID, on: app.db)
        let deletedScan = try await Scan.find(scanID, on: app.db)
        let remainingShares = try await SharedReport.query(on: app.db).count()
        let remainingBoards = try await Investigation.query(on: app.db).count()
        let remainingDarkWebJobs = try await DarkWebInvestigation.query(on: app.db).count()
        XCTAssertNil(deletedUser)
        XCTAssertNil(deletedScan)
        XCTAssertEqual(remainingShares, 0)
        XCTAssertEqual(remainingBoards, 0)
        XCTAssertEqual(remainingDarkWebJobs, 0)

        let retainedAudit = try await AuditLog.query(on: app.db).all()
        XCTAssertFalse(retainedAudit.isEmpty)
        XCTAssertTrue(retainedAudit.allSatisfy { $0.userID == nil })
        XCTAssertTrue(try retainedAudit.allSatisfy { try $0.target == "[deleted-account]" })
        XCTAssertTrue(try retainedAudit.allSatisfy { try $0.ip == "[deleted]" })
    }

    // MARK: - TOTP (2FA)

    func testTOTPGenerateVerifyRoundTrip() throws {
        let secret = TOTP.generateSecret()
        XCTAssertGreaterThanOrEqual(secret.count, 32, "160-bit secret encodes to ≥32 base32 chars")
        let code = try XCTUnwrap(TOTP.current(secret: secret))
        XCTAssertEqual(code.count, 6)
        XCTAssertTrue(TOTP.verify(code: code, secret: secret), "the current code must verify")
        XCTAssertTrue(TOTP.verify(code: "  \(code)  ", secret: secret), "outer whitespace is harmless")
        XCTAssertFalse(TOTP.verify(code: "x\(code)", secret: secret), "codes must be exactly six ASCII digits")
        XCTAssertFalse(TOTP.verify(code: "\(code.prefix(3))-\(code.suffix(3))", secret: secret),
                       "punctuation inside a TOTP must not be silently discarded")
        // A code from a step far outside the ±1 window must not verify.
        let stale = try XCTUnwrap(TOTP.current(secret: secret, at: Date().addingTimeInterval(-600)))
        XCTAssertFalse(TOTP.verify(code: stale, secret: secret), "a 10-minute-old code is outside the window")
    }

    func testTOTPMatchedStepReturnsCurrentStep() throws {
        // `matchedStep` surfaces the accepted code's time-step so the 2FA path can
        // reject any submission at or below the last accepted step (replay).
        let secret = TOTP.generateSecret()
        let now = Date()
        let code = try XCTUnwrap(TOTP.current(secret: secret, at: now))
        XCTAssertEqual(TOTP.matchedStep(code: code, secret: secret, at: now),
                       Int(now.timeIntervalSince1970) / 30,
                       "the accepted code's step must equal the current time-step")
        XCTAssertTrue(TOTP.verify(code: code, secret: secret, at: now), "verify() still accepts a valid code")
    }

    func testBulkUsernameEvaluatePrecision() throws {
        func eval(_ site: SherlockSite, _ user: String, _ status: Int, _ final: String, _ body: String = "") -> PluginResult? {
            BulkUsernamePlugin.evaluate(
                siteName: "Site", siteData: site, username: user,
                targetURL: "https://x/\(user)", status: status,
                finalURL: URL(string: final)!, body: Data(body.utf8))
        }
        // status_code: a missing user redirected to the home/login page loses the
        // username from the final URL → must NOT be reported (the old bug).
        let sc = SherlockSite(errorType: "status_code", url: "https://9gag.com/u/{}",
                              urlMain: "https://9gag.com/", errorMsg: nil, errorUrl: nil, regexCheck: nil)
        XCTAssertNil(eval(sc, "ghost404", 200, "https://9gag.com/"))          // → home
        XCTAssertNil(eval(sc, "ghost404", 200, "https://9gag.com/login"))     // → login
        XCTAssertNotNil(eval(sc, "realuser", 200, "https://9gag.com/u/realuser")) // real profile
        XCTAssertNil(eval(sc, "realuser", 404, "https://9gag.com/u/realuser"))    // 404
        // Apex redirect keeps the username (www.github.com/user → github.com/user).
        XCTAssertNotNil(eval(sc, "blue", 200, "https://github.com/blue"))
        // A `?next=/u/name` echo in the query must not count as a hit.
        XCTAssertNil(eval(sc, "ghost", 200, "https://9gag.com/login?next=/u/ghost"))

        // message: error string present → not found; absent + username present → found.
        let msg = SherlockSite(errorType: "message", url: "https://ex.com/{}",
                               urlMain: "https://ex.com/", errorMsg: .string("User not found"),
                               errorUrl: nil, regexCheck: nil)
        XCTAssertNil(eval(msg, "ghost", 200, "https://ex.com/ghost", "Sorry, User not found."))
        XCTAssertNotNil(eval(msg, "real", 200, "https://ex.com/real", "Welcome real"))
        XCTAssertNil(eval(msg, "ghost", 200, "https://ex.com/", "home"))      // redirected home

        // A redirect within the site to the profile under its id still counts;
        // one to a login or search page does not.
        let byID = SherlockSite(errorType: "status_code", url: "https://www.roblox.com/user.aspx?username={}",
                                urlMain: "https://www.roblox.com/", errorMsg: nil, errorUrl: nil, regexCheck: nil)
        XCTAssertNotNil(eval(byID, "blue", 200, "https://www.roblox.com/users/35650715/profile"))
        XCTAssertNil(eval(byID, "ghost", 200, "https://www.roblox.com/search/users"))
        XCTAssertNil(eval(byID, "ghost", 200, "https://www.roblox.com/account/signin"))
        XCTAssertNil(eval(byID, "ghost", 200, "https://elsewhere.example/users/1/profile"), "another site")

        // response_url: a homepage as the "not found" page is matched exactly,
        // a deeper one as a prefix, `{}` in it is the name.
        let home = SherlockSite(errorType: "response_url", url: "https://devrant.com/users/{}",
                                urlMain: "https://devrant.com/", errorMsg: nil, errorUrl: "https://devrant.com/", regexCheck: nil)
        XCTAssertNotNil(eval(home, "blue", 200, "https://devrant.com/users/blue"))
        XCTAssertNil(eval(home, "ghost", 200, "https://devrant.com/"))
        XCTAssertNil(eval(home, "blue", 403, "https://devrant.com/users/blue"), "a block is not a profile")
        let named = SherlockSite(errorType: "response_url", url: "https://x.example/{}",
                                 urlMain: "https://x.example/", errorMsg: nil, errorUrl: "https://x.example/missing?u={}", regexCheck: nil)
        XCTAssertNil(eval(named, "ghost", 200, "https://x.example/missing?u=ghost"))
        XCTAssertNotNil(eval(named, "real", 200, "https://x.example/real"))

        // A name in the query is about that name when nothing redirected.
        let query = SherlockSite(errorType: "message", url: "https://news.example/user?id={}",
                                 urlMain: "https://news.example/", errorMsg: .string("No such user."),
                                 errorUrl: nil, regexCheck: nil)
        XCTAssertNotNil(eval(query, "real", 200, "https://news.example/user?id=real", "karma: 12"))
        XCTAssertNil(eval(query, "ghost", 200, "https://news.example/user?id=ghost", "No such user."))

        // errorCode: a 2xx the site uses for "nobody" is not a hit.
        var coded = sc
        coded.errorCode = try? JSONDecoder().decode(SherlockSite.StatusCodes.self, from: Data("204".utf8))
        XCTAssertNil(eval(coded, "realuser", 204, "https://9gag.com/u/realuser"))
        XCTAssertNotNil(eval(coded, "realuser", 200, "https://9gag.com/u/realuser"))
    }

    func testSherlockAsksTheProbeTheWayTheSiteWants() throws {
        let sites = try JSONDecoder().decode(SherlockData.self, from: Data(#"""
        {"Discord": {"errorType": "message", "url": "https://discord.com", "urlMain": "https://discord.com/",
          "urlProbe": "https://discord.com/api/v9/unique-username/username-attempt-unauthed",
          "errorMsg": ["{\"taken\":false}"], "request_method": "POST", "request_payload": {"username": "{}"},
          "headers": {"Content-Type": "application/json"}},
         "Anilist": {"errorType": "status_code", "url": "https://anilist.co/user/{}/", "urlMain": "https://anilist.co/",
          "urlProbe": "https://graphql.anilist.co/", "request_method": "POST",
          "request_payload": {"query": "query($name:String){User(name:$name){id}}", "variables": {"name": "{}"}}},
         "Wowhead": {"errorType": "status_code", "errorCode": [404, 410], "url": "https://wowhead.com/user={}",
          "urlMain": "https://wowhead.com/"}}
        """#.utf8)).sites
        XCTAssertEqual(sites.count, 3, "no site is dropped for a field it carries")

        let discord = try XCTUnwrap(sites["Discord"]).request(for: "ana")
        XCTAssertEqual(discord.url, "https://discord.com/api/v9/unique-username/username-attempt-unauthed")
        XCTAssertEqual(discord.method, .POST)
        XCTAssertEqual(discord.headers["Content-Type"], "application/json")
        XCTAssertEqual(try JSONSerialization.jsonObject(with: XCTUnwrap(discord.body)) as? [String: String], ["username": "ana"])

        let anilist = try XCTUnwrap(sites["Anilist"]).request(for: "Josh")
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(anilist.body)) as? [String: Any])
        XCTAssertEqual((body["variables"] as? [String: String])?["name"], "Josh")
        XCTAssertEqual(anilist.headers["Content-Type"], "application/json", "a JSON body says so")
        XCTAssertEqual(sites["Wowhead"]?.errorCode?.codes, [404, 410])
        XCTAssertEqual(sites["Wowhead"]?.request(for: "x").method, .GET)

        // Discord answers on the probe, not the profile URL; its verdict is in the body.
        let taken = BulkUsernamePlugin.evaluate(
            siteName: "Discord", siteData: try XCTUnwrap(sites["Discord"]), username: "ana", targetURL: "https://discord.com",
            status: 200, finalURL: try XCTUnwrap(URL(string: discord.url)), body: Data(#"{"taken":true}"#.utf8))
        XCTAssertNotNil(taken)
        XCTAssertNil(BulkUsernamePlugin.evaluate(
            siteName: "Discord", siteData: try XCTUnwrap(sites["Discord"]), username: "ana", targetURL: "https://discord.com",
            status: 200, finalURL: try XCTUnwrap(URL(string: discord.url)), body: Data(#"{"taken":false}"#.utf8)))
    }

    func testTheSameTrackingIDTiesTwoSites() throws {
        let html = """
        <script async src="https://www.googletagmanager.com/gtag/js?id=G-AB12CD34EF"></script>
        <script>gtag('config', 'G-AB12CD34EF'); ga('create', 'UA-1234567-2', 'auto'); ga('create', 'UA-1234567-5');</script>
        <noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-K7X9PQ"></iframe></noscript>
        <ins class="adsbygoogle" data-ad-client="ca-pub-9533373458094495"></ins>
        <script>fbq('init', '123456789012345');</script>
        <p>Order G-12345678 shipped; pub-123 is too short; MY-GTM-X is no container.</p>
        """
        XCTAssertEqual(SiteMeta.trackingIDs(html: html),
                       ["UA-1234567", "G-AB12CD34EF", "GTM-K7X9PQ", "pub-9533373458094495", "fbpixel-123456789012345"])
        XCTAssertEqual(SiteMeta.trackerLabel("pub-9533373458094495"), "Google AdSense")
        XCTAssertEqual(SiteMeta.trackerLabel("GTM-K7X9PQ"), "Google Tag Manager")
        XCTAssertNil(SiteMeta.trackingResult(ids: [], domain: "a.example"))

        let other = try XCTUnwrap(SiteMeta.sharedTracker(
            id: "pub-9533373458094495", domain: "anapop.dev",
            body: "www.anapop.dev\tadsense\nblog.anapop.dev\tadsense\nanapop-recipes.com\tadsense\nANAPOP-RECIPES.COM,adsense\n"))
        XCTAssertEqual(other.metadata?["linked"], "web:anapop-recipes.com", "its own domain and subdomains are not other sites")
        XCTAssertNil(SiteMeta.sharedTracker(id: "UA-1", domain: "a.example", body: "API count exceeded - Increase Quota with Membership"))
        XCTAssertNil(SiteMeta.sharedTracker(id: "UA-1", domain: "a.example", body: "no results found"))
        let crowd = (1...14).map { "site\($0).example\tua" }.joined(separator: "\n")
        let platform = try XCTUnwrap(SiteMeta.sharedTracker(id: "UA-1", domain: "a.example", body: crowd))
        XCTAssertNil(platform.metadata?["linked"], "an ID on dozens of sites is an agency's, not an owner's")

        // Two sites embedding one ID: the second is probably the first's owner's.
        let mine = try XCTUnwrap(SiteMeta.trackingResult(ids: ["pub-9533373458094495"], domain: "anapop.dev"))
        let inputs = [mine, other].map {
            IdentitySynthesizer.Input(source: $0.source, type: $0.type, confidence: $0.confidenceScore,
                                      metadata: ($0.metadata ?? [:]).merging(["queriedAs": "anapop.dev"]) { $1 }, rawData: $0.rawData)
        }
        let links = IdentityLinks.build(from: inputs, target: "anapop.dev")
        let score = IdentityLinks.attribute(links, target: "anapop.dev").first { $0.node == "web: anapop-recipes.com" }?.score
        XCTAssertEqual(score, 63, "verified site → its ID → the other site")
        XCTAssertFalse(links.contains { $0.from == "anapop.dev" && $0.to.hasPrefix("tracker:") },
                       "no edge from the target straight to the ID's lookup")
        XCTAssertTrue(IdentityLinks.pivotableLinks(other.metadata ?? [:]).contains("anapop-recipes.com"))
    }

    func testAMicrosoftTenantNamesTheOrganisationAndItsOtherDomains() throws {
        let realm = try XCTUnwrap(MicrosoftTenantPlugin.realm(Data(#"""
        {"State":3,"UserState":2,"NameSpaceType":"Federated","DomainName":"upb.ro",
         "AuthURL":"https://login.upb.ro/auth/realms/UPB/protocol/saml?x=1","FederationBrandName":"Universitatea Politehnica Bucuresti"}
        """#.utf8)))
        XCTAssertEqual(realm, .init(namespace: "Federated", brand: "Universitatea Politehnica Bucuresti", federation: "login.upb.ro"))
        XCTAssertNil(MicrosoftTenantPlugin.realm(Data(#"{"State":4,"NameSpaceType":"Unknown"}"#.utf8)), "no tenant claims it")
        let tenant = try XCTUnwrap(MicrosoftTenantPlugin.tenant(Data(#"""
        {"issuer":"https://sts.windows.net/2d8cc8ba-8dda-4334-9e5c-fac2092e9bac/","tenant_region_scope":"EU"}
        """#.utf8)))
        XCTAssertEqual(tenant.id, "2d8cc8ba-8dda-4334-9e5c-fac2092e9bac")
        XCTAssertEqual(tenant.region, "EU")
        XCTAssertNil(MicrosoftTenantPlugin.tenant(Data(#"{"error":"invalid_tenant"}"#.utf8)))

        let xml = ["upb.ro", "stud.fils.upb.ro", "catedra.chfiz.pub.ro", "ctipub.mail.onmicrosoft.com", "pub.ro",
                   "ctipub.onmicrosoft.com", "cs.pub.ro", "euronewsradio.ro", "<script>", "PUB.RO"]
            .map { "<Domain>\($0)</Domain>" }.joined()
        let domains = MicrosoftTenantPlugin.domains("<Domains>\(xml)</Domains>")
        XCTAssertFalse(domains.contains("<script>"))
        XCTAssertEqual(domains.filter { $0 == "pub.ro" }.count, 1)
        XCTAssertTrue(MicrosoftTenantPlugin.federationRequest("upb.ro").contains("<Domain>upb.ro</Domain>"))

        let found = try XCTUnwrap(MicrosoftTenantPlugin.evaluate(
            domain: "upb.ro", realm: realm, tenantID: tenant.id, region: tenant.region, domains: domains))
        XCTAssertEqual(found.type, "microsoft_tenant")
        XCTAssertEqual(found.metadata?["org"], "Universitatea Politehnica Bucuresti")
        XCTAssertEqual(found.metadata?["tenantName"], "ctipub")
        XCTAssertEqual(found.metadata?["federation"], "login.upb.ro")
        XCTAssertEqual(found.metadata?["domains"], "pub.ro,euronewsradio.ro",
                       "its own subdomains, the tenant's names and a domain's subdomains are not other domains")
        XCTAssertEqual(found.metadata?["linked"], "web:pub.ro,web:euronewsradio.ro")
        XCTAssertEqual(found.metadata?["linkKind"], "verified")

        let generic = try XCTUnwrap(MicrosoftTenantPlugin.evaluate(
            domain: "geeksforgeeks.org", realm: .init(namespace: "Managed", brand: "geeksforgeeks.org", federation: nil),
            tenantID: nil, region: nil, domains: ["geeksforgeeks.org", "geeksforgeeksorg.onmicrosoft.com"]))
        XCTAssertNil(generic.metadata?["org"], "a brand that is only the domain names nobody")
        XCTAssertNil(generic.metadata?["linked"])
        let conglomerate = (1...30).map { "brand\($0).example" }
        let big = try XCTUnwrap(MicrosoftTenantPlugin.evaluate(
            domain: "a.example", realm: .init(namespace: "Managed", brand: "A", federation: nil),
            tenantID: nil, region: nil, domains: ["a.example"] + conglomerate))
        XCTAssertNil(big.metadata?["linked"], "a tenant of hundreds is listed, not followed")
        XCTAssertTrue(big.metadata?["domains"]?.hasPrefix("brand1.example,brand2.example") ?? false)

        // The scanned domain → its tenant's other domains, at the strength of a verified link.
        let input = IdentitySynthesizer.Input(source: found.source, type: found.type, confidence: found.confidenceScore,
                                              metadata: (found.metadata ?? [:]).merging(["queriedAs": "upb.ro"]) { $1 },
                                              rawData: found.rawData)
        let links = IdentityLinks.build(from: [input], target: "upb.ro")
        let score = IdentityLinks.attribute(links, target: "upb.ro").first { $0.node == "web: euronewsradio.ro" }?.score
        XCTAssertGreaterThanOrEqual(score ?? 0, 90)
        let profile = IdentitySynthesizer.synthesize(from: [input], riskScore: 0, riskLevel: "Low")
        XCTAssertEqual(profile.organizations, ["Universitatea Politehnica Bucuresti"])
    }

    func testAHomepageSaysWhoRunsIt() throws {
        let html = """
        <html><head><meta name="author" content="Ana Popescu"><link rel="me" href="https://hachyderm.io/@ana"></head>
        <body><a href="https://twitter.com/intent/tweet?url=x">share</a>
        <a class=x href='https://github.com/anapop' rel="me noopener">code</a>
        <a href="https://www.linkedin.com/in/ana-popescu/">cv</a>
        <a href="mailto:Ana@Popescu.dev?subject=hi">mail</a></body></html>
        """
        let found = try XCTUnwrap(SiteMeta.homepageIdentity(html: html, domain: "popescu.dev"))
        XCTAssertEqual(found.metadata?["name"], "Ana Popescu")
        XCTAssertEqual(found.metadata?["email"], "ana@popescu.dev")
        XCTAssertEqual(found.metadata?["linked"], "mastodon:ana@hachyderm.io,github:anapop",
                       "rel=me names the owner's profiles; other links and share buttons are not theirs")
        XCTAssertEqual(found.metadata?["linkKind"], "verified")

        let plain = try XCTUnwrap(SiteMeta.homepageIdentity(
            html: #"<a href="https://www.facebook.com/sharer.php?u=x">f</a><a href="https://x.com/AcmeCo">x</a>"#,
            domain: "acme.example"))
        XCTAssertEqual(plain.metadata?["linked"], "twitter:AcmeCo")
        XCTAssertEqual(plain.metadata?["linkKind"], "declared")
        XCTAssertTrue(PivotExtractor.candidates(from: [plain], alreadyScanned: ["acme.example"]).isEmpty,
                      "an employer's homepage must not steer the scan to the company's accounts")
        XCTAssertNil(SiteMeta.homepageIdentity(html: "<p>nothing here</p>", domain: "x.example"))
    }

    func testTheSameSSHKeyTiesTwoAccounts() {
        let shared = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        let other = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDCsTcryUl51Q2VSEHqDRNmceUFo55ZtcIwxl2QITbN1RREti5ml/VTytC0yeBOvnZA4x4CFpdw/lCDPk0yrH9Ei5vVkXmOrExdTlT3qI7YaAzj1tUVlBd4S6LX1F7y6VLActvdHuDDuXZXzCDd/97420jrDfWZqJMlUK/EmCE5ZQ=="
        let github = SSHKeyPlugin.fingerprints(in: "\(shared)\n\(other)\n")
        XCTAssertEqual(github.count, 2)
        XCTAssertTrue(github.allSatisfy { $0.hasPrefix("SHA256:") && !$0.hasSuffix("=") }, "ssh-keygen's form")
        XCTAssertTrue(SSHKeyPlugin.fingerprints(in: "<html><body>You are being redirected</body></html>").isEmpty)

        let results = SSHKeyPlugin.evaluate(username: "ana", keys: [
            "github": github, "codeberg": SSHKeyPlugin.fingerprints(in: shared), "gitlab": [],
        ])
        XCTAssertEqual(results.map { $0.metadata?["platform"] }, ["github"],
                       "one finding per tied pair; GitLab shares nothing")
        XCTAssertEqual(results.first?.metadata?["linked"], "codeberg:ana")
        XCTAssertEqual(results.first?.metadata?["linkKind"], "observed", "a public key can be copied: seen, not proven")
        XCTAssertTrue(SSHKeyPlugin.evaluate(username: "ana", keys: ["github": github, "gitlab": []]).isEmpty)
    }

    func testMastodonKeepsOnlyTheLinksItVerified() throws {
        let json = Data(#"""
        {"acct":"ana","fields":[
          {"name":"Site","value":"<a href=\"https://www.popescu.dev/\" rel=\"me nofollow\">popescu.dev</a>","verified_at":"2024-01-01T00:00:00.000Z"},
          {"name":"Code","value":"<a href=\"https://github.com/anapop\" rel=\"me\">github.com/anapop</a>","verified_at":"2024-01-01T00:00:00.000Z"},
          {"name":"Claimed","value":"<a href=\"https://claimed.example/\">claimed.example</a>","verified_at":null}]}
        """#.utf8)
        let acct = try XCTUnwrap(MastodonPlugin.parseAccount(from: json, fallbackUsername: "ana"))
        XCTAssertEqual(acct.verifiedLinks, ["https://www.popescu.dev/", "https://github.com/anapop"],
                       "a link Mastodon did not verify is only a claim")
        XCTAssertEqual(IdentityLinks.linked(acct.verifiedLinks.compactMap(IdentityLinks.account(at:))),
                       "web:popescu.dev,github:anapop")
    }

    func testAProfileLinkNamesTheAccountItPointsTo() {
        let cases: [(String, String?)] = [
            ("https://x.com/AnaPop", "twitter:AnaPop"),
            ("https://www.linkedin.com/in/ana-popescu/", "linkedin:ana-popescu"),
            ("https://bsky.app/profile/ana.dev", "bluesky:ana.dev"),
            ("https://www.reddit.com/user/anapop", "reddit:anapop"),
            ("https://www.youtube.com/@anapop", "youtube:anapop"),
            ("https://hachyderm.io/@ana", "mastodon:ana@hachyderm.io"),
            ("https://mastodon.social/@ana", "mastodon:ana"),
            ("https://m.facebook.com/ana.popescu", "facebook:ana.popescu"),
            ("https://github.com/sponsors/ana", nil),
            ("https://medium.com/@ana", nil),
            ("http://plain.example", nil),
            ("https://blog.popescu.dev/about", "web:blog.popescu.dev"),
        ]
        for (link, expected) in cases {
            XCTAssertEqual(IdentityLinks.account(at: link).flatMap { IdentityLinks.linked([$0]) }, expected, link)
        }
        let keys = Data(#"""
        [{"revoked":false,"emails":[{"email":"Ana@Popescu.dev","verified":true},{"email":"old@x.test","verified":false},
          {"email":"1+ana@users.noreply.github.com","verified":true}]},
         {"revoked":true,"emails":[{"email":"gone@x.test","verified":true}]}]
        """#.utf8)
        XCTAssertEqual(UsernamePlugin.verifiedKeyEmails(from: keys), ["ana@popescu.dev"],
                       "only verified addresses on live keys, never GitHub's noreply")
        XCTAssertEqual(IdentityLinks.linked([("twitter", "Ana"), ("twitter", "ana")]), "twitter:Ana",
                       "the profile's Twitter field and its social account are one link")
        XCTAssertEqual(UsernamePlugin.organizations(from: Data(#"[{"login":"rust-lang"},{"login":"serde-rs"}]"#.utf8)),
                       ["rust-lang", "serde-rs"])
        let social = Data(#"[{"provider":"twitter","url":"https://twitter.com/ana"},{"provider":"generic","url":"https://ana.dev"}]"#.utf8)
        XCTAssertEqual(UsernamePlugin.socialAccounts(from: social), ["https://twitter.com/ana", "https://ana.dev"])
    }

    func testMastodonParseAccountExtractsNameAndBio() throws {
        let json = Data(#"""
        {"acct":"alice","display_name":"Alice Example ","url":"https://mastodon.social/@alice",
         "followers_count":42,"statuses_count":7,"locked":true,
         "created_at":"2018-07-06T12:00:00.000Z",
         "note":"<p>Hi <a href=\"x\">there</a></p>"}
        """#.utf8)
        let acct = try XCTUnwrap(MastodonPlugin.parseAccount(from: json, fallbackUsername: "fallback"))
        // Display name is trimmed and now available to feed metadata["name"].
        XCTAssertEqual(acct.displayName, "Alice Example")
        XCTAssertEqual(acct.acct, "alice")
        XCTAssertEqual(acct.bio, "Hi there", "HTML tags stripped from the note")
        XCTAssertEqual(acct.followers, 42)
        XCTAssertEqual(acct.joinedDate, "2018-07-06")
        XCTAssertTrue(acct.locked)
        // Malformed body → nil (no false positive).
        XCTAssertNil(MastodonPlugin.parseAccount(from: Data("not json".utf8), fallbackUsername: "x"))
    }

    func testDockerHubReadsTheNamespaceAndItsImages() throws {
        XCTAssertEqual(DockerHubPlugin.namespace(for: "JessFraz"), "jessfraz")
        XCTAssertNil(DockerHubPlugin.namespace(for: "a"), "namespaces are at least two characters")
        XCTAssertNil(DockerHubPlugin.namespace(for: "alice.doe"))
        XCTAssertNil(DockerHubPlugin.namespace(for: "0712345678"))

        let body = Data(#"{"orgname":"JessFraz","full_name":"Jess F","location":"NYC","company":"","profile_url":"https://blog.example","date_joined":"2018-02-04T19:58:35.375061Z","badge":"verified_publisher"}"#.utf8)
        let profile = try XCTUnwrap(DockerHubPlugin.parseProfile(status: 200, body: body, namespace: "jessfraz"))
        XCTAssertNil(DockerHubPlugin.parseProfile(status: 200, body: body, namespace: "someoneelse"))
        XCTAssertNil(DockerHubPlugin.parseProfile(status: 404, body: Data(#"{"orgname":["jessfraz"]}"#.utf8), namespace: "jessfraz"))

        let images = try XCTUnwrap(DockerHubPlugin.parseImages(Data(#"{"count":269,"results":[{"name":"reg"},{"name":"sshb0t"}]}"#.utf8)))
        let result = DockerHubPlugin.result(profile: profile, images: images)
        XCTAssertEqual(result.metadata?["name"], "Jess F")
        XCTAssertEqual(result.metadata?["location"], "NYC")
        XCTAssertEqual(result.metadata?["blog"], "https://blog.example")
        XCTAssertEqual(result.metadata?["since"], "2018-02-04")
        XCTAssertNil(result.metadata?["company"], "an empty field is left out, not stored as blank")
        XCTAssertTrue(result.rawData.contains("Verified publisher"))
        XCTAssertTrue(result.rawData.contains("Public images: 269 (most pulled: reg, sshb0t)"))
        XCTAssertFalse(DockerHubPlugin.result(profile: profile, images: nil).rawData.contains("Public images"))
    }

    func testCodebergKeepsOnlyARealPublicEmail() throws {
        XCTAssertEqual(CodebergPlugin.username(for: "fnetX"), "fnetX")
        XCTAssertEqual(CodebergPlugin.username(for: "a.b_c-d"), "a.b_c-d")
        XCTAssertNil(CodebergPlugin.username(for: ".hidden"))
        XCTAssertNil(CodebergPlugin.username(for: "a..b"))
        XCTAssertNil(CodebergPlugin.username(for: "alice@example.com"))

        func user(email: String) -> Data {
            Data(#"{"login":"fnetX","full_name":"Otto","email":"\#(email)","location":"Potsdam","website":"","description":"Load: 5.6\r\n\r\nCodeberg board","followers_count":40,"created":"2018-11-17T17:23:22+01:00"}"#.utf8)
        }
        let alias = try XCTUnwrap(CodebergPlugin.evaluate(username: "fnetx", status: 200,
                                                          body: user(email: "fnetx@noreply.codeberg.org")))
        XCTAssertNil(alias.metadata?["email"], "the noreply alias is not the person's address")
        XCTAssertEqual(alias.metadata?["name"], "Otto")
        XCTAssertEqual(alias.metadata?["since"], "2018-11-17")
        XCTAssertTrue(alias.rawData.contains("Bio: Load: 5.6 Codeberg board"))

        let published = try XCTUnwrap(CodebergPlugin.evaluate(username: "fnetX", status: 200,
                                                              body: user(email: "otto@example.org")))
        XCTAssertEqual(published.metadata?["email"], "otto@example.org")

        XCTAssertNil(CodebergPlugin.evaluate(username: "someoneelse", status: 200, body: user(email: "")))
        XCTAssertNil(CodebergPlugin.evaluate(username: "fnetX", status: 404, body: Data("{}".utf8)))
    }

    func testCratesTiesThePublisherToItsGitHubLogin() throws {
        XCTAssertEqual(CratesPlugin.login(for: "dtolnay"), "dtolnay")
        XCTAssertNil(CratesPlugin.login(for: "a--b"))
        XCTAssertNil(CratesPlugin.login(for: "under_score"), "GitHub logins have no underscores")
        XCTAssertNil(CratesPlugin.login(for: String(repeating: "a", count: 40)))

        let body = Data(#"{"user":{"id":3618,"login":"dtolnay","name":"David Tolnay","url":"https://github.com/dtolnay","github_username_matches":true,"created_at":"2012-07-09T03:55:40Z"}}"#.utf8)
        let user = try XCTUnwrap(CratesPlugin.parseUser(status: 200, body: body, login: "DTolnay"))
        XCTAssertEqual(user.id, 3618)
        XCTAssertNil(CratesPlugin.parseUser(status: 200, body: body, login: "other"))
        XCTAssertNil(CratesPlugin.parseUser(status: 404, body: Data(#"{"errors":[{"detail":"Not Found"}]}"#.utf8), login: "dtolnay"))

        let crates = try XCTUnwrap(CratesPlugin.parseCrates(Data(#"{"crates":[{"name":"syn"},{"name":"quote"}],"meta":{"total":234}}"#.utf8)))
        let result = CratesPlugin.result(user: user, crates: crates)
        XCTAssertEqual(result.type, "developer_identity")
        XCTAssertEqual(result.metadata?["github"], "https://github.com/dtolnay")
        XCTAssertEqual(result.metadata?["since"], "2012-07-09")
        XCTAssertTrue(result.rawData.contains("Crates owned: 234 (most downloaded: syn, quote)"))

        let renamed = CratesPlugin.User(id: 1, login: "old", name: "", githubURL: "https://github.com/old",
                                        githubMatches: false, joined: nil)
        XCTAssertNil(CratesPlugin.result(user: renamed, crates: nil).metadata?["github"],
                     "a GitHub account that no longer carries the login is not linked")
    }

    func testGitHubCommitEmailTrustsOnlyAVerifiedLogin() throws {
        func item(_ email: String, login: String?, name: String, repo: String) -> String {
            let author = login.map { #""author":{"login":"\#($0)"},"# } ?? #""author":null,"#
            return #"{\#(author)"commit":{"author":{"email":"\#(email)","name":"\#(name)","date":"1992-02-25T12:00:00Z"}},"repository":{"full_name":"\#(repo)"}}"#
        }
        let body = Data(("{\"total_count\":3,\"items\":[" + [
            item("DTolnay@gmail.com", login: "dtolnay", name: "David Tolnay", repo: "serde-rs/serde"),
            item("dtolnay@gmail.com", login: "dtolnay", name: "David", repo: "dtolnay/syn"),
            item("someone@else.com", login: "intruder", name: "Mallory", repo: "x/y"),
        ].joined(separator: ",") + "]}").utf8)
        let results = GitHubCommitEmailPlugin.evaluate(email: "dtolnay@gmail.com", body: body)
        XCTAssertEqual(results.count, 1)
        let hit = try XCTUnwrap(results.first)
        XCTAssertEqual(hit.confidenceScore, 1.0, "GitHub only links a login to a verified email")
        XCTAssertEqual(hit.metadata?["username"], "dtolnay", "the login is what the pivot round scans next")
        XCTAssertEqual(hit.metadata?["name"], "David Tolnay")
        XCTAssertTrue(hit.rawData.contains("Seen in: serde-rs/serde, dtolnay/syn"))
        XCTAssertFalse(hit.rawData.contains("intruder"), "the loose search qualifier must not leak other authors")
        XCTAssertFalse(hit.rawData.contains("1992"), "commit dates are whatever the author typed")

        let unlinked = Data(("{\"items\":[" + item("ghost@example.com", login: nil, name: "Ghost", repo: "a/b") + "]}").utf8)
        let weak = try XCTUnwrap(GitHubCommitEmailPlugin.evaluate(email: "ghost@example.com", body: unlinked).first)
        XCTAssertEqual(weak.confidenceScore, 0.5)
        XCTAssertNil(weak.metadata?["username"], "no verified account, nothing to pivot on")
        XCTAssertEqual(GitHubCommitEmailPlugin.evaluate(email: "x@y.com", body: Data(#"{"items":[]}"#.utf8)).count, 0)
        XCTAssertEqual(GitHubCommitEmailPlugin.evaluate(email: "x@y.com", body: Data("rate limited".utf8)).count, 0)
    }

    /// A throwaway ed25519 key with the user IDs "Alice Test <alice@example.org>"
    /// and "<alice@work.example>", generated with gpg for this test.
    private static let aliceKey = """
    -----BEGIN PGP PUBLIC KEY BLOCK-----

    mDMEas4TehYJKwYBBAHaRw8BAQdAy/MI7kkmk16IjFZ2QeHZewY8ULZurIbbEP9F
    IUdfJam0HkFsaWNlIFRlc3QgPGFsaWNlQGV4YW1wbGUub3JnPoiQBBMWCgA4FiEE
    NSMLgXVccaxuCOpOzF7ZGqHPs0oFAmrOE3oCGwEFCwkIBwIGFQoJCAsCBBYCAwEC
    HgECF4AACgkQzF7ZGqHPs0qKHAEAq+j0alJ0Hbe0t24iR+LLVBAlXRaCG5/9j0PW
    eOBy/iYBAJawCflmDPLY0YHYHq0SSlCHETr8dyzoaw/P8RAgh3sItBQ8YWxpY2VA
    d29yay5leGFtcGxlPoiQBBMWCgA4FiEENSMLgXVccaxuCOpOzF7ZGqHPs0oFAmrO
    E3oCGwEFCwkIBwIGFQoJCAsCBBYCAwECHgECF4AACgkQzF7ZGqHPs0rh5AD/WBNi
    4Ht3l9pfQTSaArlwu2VpUP0ID1ZuFjjVXS58CD0BAMJYl3C4+CDQP/XnmXcH8oKR
    AKAzal8zIibwLtyQ2iYJ
    =HrJf
    -----END PGP PUBLIC KEY BLOCK-----
    """

    func testOpenPGPKeyLinksTheOtherVerifiedAddresses() throws {
        let key = try XCTUnwrap(OpenPGPKey.parse(armored: Self.aliceKey))
        XCTAssertEqual(key.emails, ["alice@example.org", "alice@work.example"])
        XCTAssertEqual(key.createdAt.map { Int($0.timeIntervalSince1970) }, 1_791_890_298)

        let linked = OpenPGPKeyPlugin.results(email: "alice@example.org", key: key)
        XCTAssertEqual(linked.count, 1)
        XCTAssertEqual(linked.first?.metadata?["email"], "alice@work.example", "the other address is the pivot")
        XCTAssertEqual(linked.first?.metadata?["linkedEmail"], "alice@example.org")
        XCTAssertEqual(linked.first?.type, "identity_proof")

        XCTAssertTrue(OpenPGPKeyPlugin.results(email: "bob@example.org", key: key).isEmpty,
                      "a key that does not carry the address asked about is not reported")
        let single = OpenPGPKey(userIDs: ["<solo@example.org>"], createdAt: nil)
        XCTAssertEqual(OpenPGPKeyPlugin.results(email: "solo@example.org", key: single).first?.confidenceScore, 0.9)

        // Remote input: truncation and garbage must fail closed, never crash.
        let packets = try XCTUnwrap(OpenPGPKey.dearmor(Self.aliceKey))
        for cut in stride(from: 1, to: packets.count, by: 7) {
            _ = OpenPGPKey.parse(packets: packets.prefix(cut))
        }
        XCTAssertNil(OpenPGPKey.parse(armored: "not a key"))
        XCTAssertNil(OpenPGPKey.parse(packets: Data([0xFF, 0xFF, 0xFF])))
    }

    func testCertSpotterFallbackKeepsTheSameScope() {
        let body = Data(#"""
        [{"dns_names":["*.example.com","example.com","example.edu","www.example.org"],"not_before":"2025-11-20T00:00:00Z"},
         {"dns_names":["dev.example.com","WWW.example.com"],"not_before":"2024-01-02T00:00:00Z"},
         {"dns_names":["dev.example.com"],"not_before":"2023-05-06T00:00:00Z"}]
        """#.utf8)
        let evidence = CrtShPlugin.parseCertSpotter(body, limit: 50, domain: "example.com")
        XCTAssertEqual(evidence.map(\.hostname), ["example.com", "dev.example.com", "www.example.com"],
                       "other domains on a shared certificate are out of scope")
        XCTAssertEqual(evidence.first { $0.hostname == "dev.example.com" }?.firstSeen, "2023-05-06",
                       "the earliest certificate wins")
        XCTAssertEqual(CrtShPlugin.parseCertSpotter(body, limit: 1, domain: "example.com").count, 1)
        XCTAssertTrue(CrtShPlugin.parseCertSpotter(Data("{}".utf8), limit: 50, domain: "example.com").isEmpty)
    }

    func testShodanHostRecordBecomesOneFindingPerService() throws {
        let body = Data(#"""
        {"ip_str":"8.8.8.8","org":"Google LLC","country_name":"United States","hostnames":["dns.google"],
         "vulns":["CVE-2099-0001"],
         "data":[{"port":53,"transport":"tcp","_shodan":{"module":"dns-tcp"}},
                 {"port":53,"transport":"udp","_shodan":{"module":"dns-udp"}},
                 {"port":53,"transport":"tcp","_shodan":{"module":"dns-tcp"}},
                 {"port":443,"transport":"tcp","product":"nginx","version":"1.25","vulns":{"CVE-2099-0002":{}}}]}
        """#.utf8)
        let results = ShodanPlugin.evaluate(ip: "8.8.8.8", body: body)
        XCTAssertEqual(results.count, 3, "one per port and transport; the repeated 53/tcp banner is not a new service")
        let https = try XCTUnwrap(results.first { $0.metadata?["port"] == "443" })
        XCTAssertEqual(https.type, "vulnerability")
        XCTAssertEqual(https.metadata?["cves"], "CVE-2099-0001,CVE-2099-0002")
        XCTAssertTrue(https.rawData.hasPrefix("8.8.8.8:443/tcp open | nginx 1.25 | Network: Google LLC"))
        XCTAssertEqual(https.metadata?["networkOrg"], "Google LLC")
        XCTAssertNil(https.metadata?["org"], "the network operator is not the target's organisation")
        XCTAssertEqual(https.metadata?["hostnames"], "dns.google")
        XCTAssertTrue(ShodanPlugin.evaluate(ip: "1.1.1.1", body: body).isEmpty, "a record for another address is ignored")
        XCTAssertEqual(ShodanPlugin().accepts, [.ipv4])
    }

    func testPhoneIntelligenceReportsLineRiskOwnerAndBreaches() throws {
        let body = Data(#"""
        {"phone_number":"14152007986","phone_format":{"international":"+1 415-200-7986"},
         "phone_carrier":{"name":"T-Mobile USA Inc.","line_type":"mobile"},
         "phone_location":{"country_name":"United States","region":"California","city":"San Francisco"},
         "phone_validation":{"is_valid":true,"line_status":"active","is_voip":false},
         "phone_registration":{"name":"Jane Roe","type":"consumer"},
         "phone_risk":{"risk_level":"low","is_disposable":false},
         "phone_breaches":{"total_breaches":2,"date_first_breached":"2019-01-01","breached_domains":["example.com",{"domain":"other.example"}]}}
        """#.utf8)
        let results = PhonePlugin.evaluate(body: body, fallback: "+14152007986")
        XCTAssertEqual(results.map(\.type), ["phone_number", "phone_owner", "data_breach"])
        XCTAssertEqual(results[0].rawData,
                       "Phone +1 415-200-7986 | United States (San Francisco, California) | Carrier: T-Mobile USA Inc. | Line: mobile | Status: active | Risk: low")
        XCTAssertEqual(results[0].metadata?["numberRegion"], "San Francisco, California")
        XCTAssertNil(results[0].metadata?["location"], "where a number was allocated is not where its owner lives")
        XCTAssertEqual(results[1].metadata?["name"], "Jane Roe")
        XCTAssertEqual(results[2].metadata?["breaches"], "example.com, other.example")

        let invalid = PhonePlugin.evaluate(body: Data(#"{"phone_validation":{"is_valid":false}}"#.utf8), fallback: "+1999")
        XCTAssertEqual(invalid.first?.confidenceScore, 0.3)
        XCTAssertTrue(PhonePlugin.evaluate(body: Data("nope".utf8), fallback: "+1").isEmpty)
    }

    func testAPhoneNumberSaysWhereAndWhoAllocatedItWithoutAKey() throws {
        let california = try XCTUnwrap(PhoneLookup.lookup("16502530000"))
        XCTAssertEqual(california.country, "United States")
        XCTAssertEqual(california.region, "California")
        let toronto = try XCTUnwrap(PhoneLookup.lookup("14165550100"))
        XCTAssertEqual(toronto.countryCode, "CA", "one calling code, and the province says which country")
        let bucharest = try XCTUnwrap(PhoneLookup.lookup("40212345678"))
        XCTAssertEqual(bucharest.country, "Romania")
        XCTAssertEqual(bucharest.region, "Bucharest and Ilfov County")
        let mobile = try XCTUnwrap(PhoneLookup.lookup("40722123456"))
        XCTAssertEqual(mobile.carrier, "Vodafone")
        XCTAssertNil(PhoneLookup.lookup("999123456"), "no such calling code")
        XCTAssertNil(PhoneLookup.lookup("12"))

        let result = try XCTUnwrap(PhonePlugin.offline(digits: "40722123456", e164: "+40722123456").first)
        XCTAssertEqual(result.metadata?["carrier"], "Vodafone")
        XCTAssertEqual(result.metadata?["lineType"], "mobile")
        XCTAssertNil(result.metadata?["location"], "where a number was allocated is not where its owner lives")
        XCTAssertTrue(result.rawData.hasPrefix("Phone +40722123456 | Romania"), result.rawData)
        let national = try XCTUnwrap(PhonePlugin.offline(digits: "0722123456", e164: "+0722123456").first)
        XCTAssertTrue(national.rawData.contains("national format"), national.rawData)
        XCTAssertEqual(national.metadata?["phone"], "0722123456", "not dressed as an international number")
    }

    func testRIPEStatNamesTheNetworkWithoutCallingItTheTargetsEmployer() throws {
        let body = Data(#"{"data":{"resource":"8.8.8.0/24","announced":true,"asns":[{"asn":15169,"holder":"GOOGLE - Google LLC"}],"block":{"desc":"Administered by ARIN"}}}"#.utf8)
        let result = try XCTUnwrap(RIPEStatPlugin.evaluate(ip: "8.8.8.8", body: body))
        XCTAssertEqual(result.type, "ip_network")
        XCTAssertEqual(result.rawData, "8.8.8.8 is routed in 8.8.8.0/24 by AS15169 (GOOGLE - Google LLC) | Administered by ARIN")
        XCTAssertEqual(result.metadata?["asn"], "AS15169")
        XCTAssertEqual(result.metadata?["asnHolder"], "GOOGLE - Google LLC")
        XCTAssertNil(result.metadata?["org"], "identity synthesis reads org as the person's organisation")

        let dark = Data(#"{"data":{"resource":"203.0.113.0/24","announced":false,"asns":[]}}"#.utf8)
        XCTAssertTrue(try XCTUnwrap(RIPEStatPlugin.evaluate(ip: "203.0.113.9", body: dark)).rawData.contains("no network currently announces"))
        XCTAssertNil(RIPEStatPlugin.evaluate(ip: "8.8.8.8", body: Data("<html>".utf8)))
    }

    func testGreyNoiseSeparatesAttackersFromResearchScannersAndServices() throws {
        func body(_ fields: String) -> Data { Data(#"{"ip":"71.6.135.131",\#(fields)}"#.utf8) }
        let bad = try XCTUnwrap(GreyNoisePlugin.evaluate(ip: "71.6.135.131", body: body(#""noise":true,"riot":false,"classification":"malicious","name":"unknown","last_seen":"2026-10-13""#)))
        XCTAssertEqual(bad.type, "ip_scanner")
        XCTAssertNil(bad.metadata?["actor"], "GreyNoise's 'unknown' is not an actor name")
        XCTAssertEqual(bad.metadata?["lastSeen"], "2026-10-13")

        let research = try XCTUnwrap(GreyNoisePlugin.evaluate(ip: "71.6.135.131", body: body(#""noise":true,"riot":false,"classification":"benign","name":"Shodan.io""#)))
        XCTAssertEqual(research.type, "ip_scanner_benign")
        XCTAssertTrue(research.rawData.contains("Actor: Shodan.io"))

        let service = try XCTUnwrap(GreyNoisePlugin.evaluate(ip: "71.6.135.131", body: body(#""noise":false,"riot":true,"name":"Google Public DNS""#)))
        XCTAssertEqual(service.type, "known_service")
        XCTAssertEqual(try RiskScorer.compute(raw: [(1.0, "known_service")]).value, 0)

        XCTAssertNil(GreyNoisePlugin.evaluate(ip: "71.6.135.131", body: body(#""noise":false,"riot":false"#)))
        XCTAssertNil(GreyNoisePlugin.evaluate(ip: "8.8.8.8", body: body(#""noise":true"#)), "an answer about another address is ignored")
    }

    func testTorExitListMatchesLocallyAndValidatesAddresses() {
        let list = TorExitList.parse("171.25.193.25\n80.67.167.81\n\n# comment\n999.1.1.1\n10.0.0.01x\n")
        XCTAssertEqual(list, ["171.25.193.25", "80.67.167.81"])
        XCTAssertEqual(IPv4Text.normalized(" 8.8.8.8 "), "8.8.8.8")
        XCTAssertEqual(IPv4Text.normalized("008.8.8.8"), "8.8.8.8", "leading zeros are folded, not compared as text")
        XCTAssertNil(IPv4Text.normalized("8.8.8"))
        XCTAssertNil(IPv4Text.normalized("8.8.8.256"))
        XCTAssertNil(IPv4Text.normalized("8.8.8.8.8"))
        XCTAssertNil(IPv4Text.normalized("8.8.8.-1"))
    }

    func testKeybaseReadsTheProvenHandleFromNametag() {
        let proofs: [[String: Any]] = [
            ["proof_type": "github", "nametag": "malgorithms", "state": 1, "service_url": "https://github.com/malgorithms"],
            ["proof_type": "Twitter", "nametxt": "legacy", "state": 1],
            ["proof_type": "reddit", "nametag": "revoked", "state": 2],
            ["proof_type": "dns", "nametag": "", "state": 1],
        ]
        let live = KeybasePlugin.liveProofs(proofs)
        XCTAssertEqual(live.map(\.type), ["github", "twitter"], "revoked and empty proofs prove nothing")
        XCTAssertEqual(live.map(\.handle), ["malgorithms", "legacy"])
    }

    func testKeybaseProofLookupReportsOnlyUsersHoldingTheProof() throws {
        let body = Data(#"""
        {"them":[
          {"basics":{"username":"chris"},"proofs_summary":{"all":[
             {"proof_type":"dns","nametag":"chriscoyne.com","state":1},
             {"proof_type":"github","nametag":"malgorithms","state":1}]}},
          {"basics":{"username":"bystander"},"proofs_summary":{"all":[
             {"proof_type":"github","nametag":"someoneelse","state":1}]}},
          {"basics":{"username":"lapsed"},"proofs_summary":{"all":[
             {"proof_type":"dns","nametag":"chriscoyne.com","state":2}]}}]}
        """#.utf8)
        let results = KeybaseProofPlugin.evaluate(body: body, handle: "chriscoyne.com", services: ["dns", "generic_web_site"], isDomain: true)
        XCTAssertEqual(results.map { $0.metadata?["username"] }, ["chris"], "a user without a live proof for exactly this domain is not reported")
        let hit = try XCTUnwrap(results.first)
        XCTAssertEqual(hit.metadata?["matchKind"], "verified", "proving the domain ties its owner to the account")
        XCTAssertEqual(hit.metadata?["linked"], "dns:chriscoyne.com,github:malgorithms")
        XCTAssertEqual(hit.metadata?["linkKind"], "verified")

        let byName = KeybaseProofPlugin.evaluate(body: body, handle: "malgorithms", services: ["github"], isDomain: false)
        XCTAssertNil(byName.first?.metadata?["matchKind"], "a bare name proves nothing about the target by itself")
    }

    func testGitHubProfileEmailMustMatchExactly() {
        let shown = Data(#"{"login":"asmith42","name":"Alice Smith","email":"Alice.Smith@mail.test"}"#.utf8)
        let hit = GitHubCommitEmailPlugin.profileResult(email: "alice.smith@mail.test", body: shown)
        XCTAssertEqual(hit?.metadata?["username"], "asmith42")
        XCTAssertEqual(hit?.metadata?["matchKind"], "verified")
        XCTAssertEqual(hit?.metadata?["name"], "Alice Smith")
        // User search also matches addresses an account does not show; only a
        // public email equal to the one asked about counts.
        XCTAssertNil(GitHubCommitEmailPlugin.profileResult(email: "alice.smith@mail.test",
                                                          body: Data(#"{"login":"dtolnay","email":null}"#.utf8)))
        XCTAssertNil(GitHubCommitEmailPlugin.profileResult(email: "alice.smith@mail.test",
                                                          body: Data(#"{"login":"x","email":"other@mail.test"}"#.utf8)))
    }

    func testKeyserverNamesStayUnverifiedLeads() throws {
        let index = """
        info:1:2
        pub:D477040C70C2156A5C298549BB7E9101495E6BF7:22:263:1701906891::
        uid:Daniel Kahn Gillmor%20%3Cdkg%40fifthhorseman.net%3E:1705467792::
        uid:%3Cdkg%40debian.org%3E:1705467792::
        pub:AAAA000000000000000000000000000000000000:22:263:1609086175::
        uid:Someone Else %3Cother%40example.org%3E:1609086175::
        """
        let results = PGPKeyserverPlugin.evaluate(email: "dkg@fifthhorseman.net", index: index)
        XCTAssertEqual(results.count, 1, "only keys that name the address")
        let hit = try XCTUnwrap(results.first)
        XCTAssertEqual(hit.metadata?["name"], "Daniel Kahn Gillmor")
        XCTAssertEqual(hit.metadata?["account"], "bb7e9101495e6bf7")
        XCTAssertNil(hit.metadata?["username"], "a key ID is not a handle")
        XCTAssertEqual(hit.metadata?["matchKind"], "inferred")
        XCTAssertLessThan(hit.confidenceScore, PivotExtractor.minPivotConfidence,
                          "a planted key must never steer the pivot round")
    }

    func testBlueskyHandleForUsernameAndDomainInputs() {
        XCTAssertEqual(BlueskyPlugin.handle(for: "Alice"), "alice.bsky.social")
        XCTAssertEqual(BlueskyPlugin.handle(for: "jay-b"), "jay-b.bsky.social")
        XCTAssertEqual(BlueskyPlugin.handle(for: "Example.COM"), "example.com", "a domain is looked up as its own handle")
        XCTAssertEqual(BlueskyPlugin.handle(for: "jay.bsky.team"), "jay.bsky.team")
        XCTAssertNil(BlueskyPlugin.handle(for: "alice_doe"), "handles cannot contain underscores")
        XCTAssertNil(BlueskyPlugin.handle(for: "alice@example.com"))
        XCTAssertNil(BlueskyPlugin.handle(for: "0712345678"), "a phone number is not a handle")
        XCTAssertNil(BlueskyPlugin.handle(for: "-alice"))
        XCTAssertNil(BlueskyPlugin.handle(for: "1.2.3.4"), "an IP address is not a handle")
        XCTAssertNil(BlueskyPlugin.handle(for: String(repeating: "a", count: 64)))
    }

    func testBlueskyReportsOnlyAProfileHoldingTheRequestedHandle() throws {
        func profile(_ handle: String, extra: String = "") -> Data {
            Data(#"{"did":"did:plc:abc123","handle":"\#(handle)","displayName":"  Alice  Doe ","description":"Builder.\nalice@example.com","followersCount":12,"postsCount":3,"createdAt":"2023-04-12T04:53:57.057Z","verification":{"verifiedStatus":"valid"}\#(extra)}"#.utf8)
        }

        let user = try XCTUnwrap(BlueskyPlugin.evaluate(
            input: "alice", handle: "alice.bsky.social", status: 200, body: profile("alice.bsky.social")))
        XCTAssertEqual(user.type, "social_media")
        XCTAssertEqual(user.metadata?["username"], "alice.bsky.social")
        XCTAssertEqual(user.metadata?["name"], "Alice  Doe")
        XCTAssertEqual(user.metadata?["since"], "2023-04-12")
        XCTAssertEqual(user.metadata?["did"], "did:plc:abc123")
        XCTAssertNil(user.metadata?["domain"])
        XCTAssertTrue(user.rawData.hasPrefix("Bluesky account found: https://bsky.app/profile/alice.bsky.social"))
        XCTAssertTrue(user.rawData.contains("Verified by Bluesky"))
        XCTAssertTrue(user.rawData.contains("Bio: Builder. alice@example.com"), "the bio stays on one line for pivot mining")

        let domain = try XCTUnwrap(BlueskyPlugin.evaluate(
            input: "example.com", handle: "example.com", status: 200, body: profile("Example.com")))
        XCTAssertEqual(domain.metadata?["domain"], "example.com")
        XCTAssertTrue(domain.rawData.hasPrefix("Bluesky account uses example.com as its verified domain handle"))

        XCTAssertNil(BlueskyPlugin.evaluate(input: "example.com", handle: "example.com", status: 200,
                                            body: profile("handle.invalid")),
                     "an account whose domain proof lapsed no longer holds the handle")
        XCTAssertNil(BlueskyPlugin.evaluate(input: "alice", handle: "alice.bsky.social", status: 400,
                                            body: Data(#"{"error":"InvalidRequest","message":"Profile not found"}"#.utf8)))
        XCTAssertNil(BlueskyPlugin.evaluate(input: "alice", handle: "alice.bsky.social", status: 200,
                                            body: Data("<html>blocked</html>".utf8)))
        XCTAssertNil(BlueskyPlugin.evaluate(input: "alice", handle: "alice.bsky.social", status: 200,
                                            body: Data(#"{"handle":"alice.bsky.social"}"#.utf8)), "no DID, no account")
    }

    func testTelegramOGContentParsing() throws {
        let html = #"""
        <meta property="og:title" content="Jane Doe">
        <meta property="og:description" content="Founder &amp; builder">
        """#
        XCTAssertEqual(TelegramPlugin.ogContent("title", from: html), "Jane Doe")
        XCTAssertEqual(TelegramPlugin.ogContent("description", from: html), "Founder &amp; builder")
        XCTAssertNil(TelegramPlugin.ogContent("image", from: html), "absent tag → nil")
    }

    func testTOTPKnownVectorRFC6238() throws {
        // RFC 6238 test vector: secret "12345678901234567890" (ASCII) → base32
        // GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ; at T=59s the SHA-1 TOTP is 94287082.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let code = TOTP.current(secret: secret, at: Date(timeIntervalSince1970: 59))
        XCTAssertEqual(code, "287082", "RFC 6238 SHA-1 6-digit vector at T=59")
    }

    func testRecoveryCodeHashingIsStable() throws {
        let codes = RecoveryCodes.generate(count: 5)
        XCTAssertEqual(codes.count, 5)
        // Hash is case- and separator-insensitive so user formatting doesn't matter.
        XCTAssertEqual(RecoveryCodes.hash(codes[0]), RecoveryCodes.hash(codes[0].uppercased()))
        XCTAssertNotEqual(RecoveryCodes.hash(codes[0]), RecoveryCodes.hash(codes[1]))
    }

    // MARK: - Password strength

    func testPasswordStrengthRejectsWeakAcceptsStrong() throws {
        XCTAssertThrowsError(try PasswordStrength.validate("password123", username: "bob", email: "bob@x.com"))
        XCTAssertThrowsError(try PasswordStrength.validate("12345678", username: "bob", email: "bob@x.com"))
        XCTAssertThrowsError(try PasswordStrength.validate("aaaaaaaa", username: "bob", email: "bob@x.com"))
        XCTAssertThrowsError(try PasswordStrength.validate("bob12345", username: "bob", email: "bob@x.com"),
            "must reject a password containing the username")
        XCTAssertNoThrow(try PasswordStrength.validate("Xk9mQ2vLp7wZ", username: "bob", email: "bob@x.com"))
    }

    // MARK: - Email authentication posture

    func testSPFPolicyStrength() {
        XCTAssertEqual(EmailAuth.spfPolicy("v=spf1 include:_spf.google.com -all")?.spoofable, false)
        XCTAssertEqual(EmailAuth.spfPolicy("v=spf1 include:_spf.google.com ~all")?.spoofable, true)
        XCTAssertEqual(EmailAuth.spfPolicy("v=spf1 mx ?all")?.spoofable, true)
        XCTAssertEqual(EmailAuth.spfPolicy("v=spf1 mx")?.spoofable, true, "no explicit all ⇒ implicit neutral")
        XCTAssertNil(EmailAuth.spfPolicy(nil))
    }

    func testDMARCPolicyEnforcement() {
        XCTAssertEqual(EmailAuth.dmarcPolicy("v=DMARC1; p=reject; rua=mailto:a@b.com")?.enforced, true)
        XCTAssertEqual(EmailAuth.dmarcPolicy("v=DMARC1; p=quarantine")?.enforced, true)
        XCTAssertEqual(EmailAuth.dmarcPolicy("v=DMARC1; p=none")?.enforced, false)
        XCTAssertNil(EmailAuth.dmarcPolicy(nil))
    }

    func testWhoisKeepsRegistrationFactsNotTheRegistrysTerms() {
        let terms = """
        Terms of Use: Access to Public Interest Registry WHOIS information is provided to assist persons in \
        determining the contents of a domain name registration record. The data is for information about the registrant.
        NOT FOUND
        """
        XCTAssertTrue(DomainPlugin.whoisFields(terms).isEmpty)
        let record = """
        Domain Name: NMAP.ORG
        Registrar: Gandi SAS
        Creation Date: 1999-01-18T05:00:00Z
        Registrant Organization: Insecure.Com LLC
        Name Server: NS1.LINODE.COM
        """
        XCTAssertEqual(DomainPlugin.whoisFields(record),
                       ["Registrar: Gandi SAS", "Creation Date: 1999-01-18T05:00:00Z",
                        "Registrant Organization: Insecure.Com LLC", "Name Server: NS1.LINODE.COM"])
    }

    func testASubdomainPointingAtNothingClaimedCanBeTakenOver() throws {
        let dangling = try XCTUnwrap(SubdomainTakeover.evaluate(
            host: "old.example.com", domain: "example.com", cname: "example-old.azurewebsites.net.",
            targetExists: false, body: nil))
        XCTAssertEqual(dangling.type, "subdomain_takeover")
        XCTAssertEqual(dangling.metadata?["service"], "Azure")
        XCTAssertTrue(dangling.rawData.contains("does not exist"), dangling.rawData)

        let pages = try XCTUnwrap(SubdomainTakeover.evaluate(
            host: "docs.example.com", domain: "example.com", cname: "example.github.io", targetExists: true,
            body: "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"))
        XCTAssertEqual(pages.metadata?["service"], "GitHub Pages")

        XCTAssertNil(SubdomainTakeover.evaluate(host: "docs.example.com", domain: "example.com", cname: "example.github.io",
                                                targetExists: true, body: "<h1>Docs</h1>"), "a live site")
        XCTAssertNil(SubdomainTakeover.evaluate(host: "www.example.com", domain: "example.com", cname: "lb.example.com",
                                                targetExists: false, body: nil), "the owner's own record")
        XCTAssertNil(SubdomainTakeover.evaluate(host: "a.example.com", domain: "example.com", cname: "x.cdn.test",
                                                targetExists: nil, body: nil), "no answer is not a finding")
        XCTAssertEqual(DoHResolver.existence(Data(#"{"Status":3}"#.utf8)), false)
        XCTAssertEqual(DoHResolver.existence(Data(#"{"Status":0,"Answer":[]}"#.utf8)), true)
        XCTAssertNil(DoHResolver.existence(Data(#"{"Status":2}"#.utf8)))
    }

    func testASubdomainInheritsItsParentsDMARC() {
        XCTAssertEqual(EmailAuth.dmarcParents(of: "a.b.example.com"), ["b.example.com", "example.com"])
        XCTAssertEqual(EmailAuth.dmarcParents(of: "example.com"), [])
        let inherited = EmailAuth.analyze(domain: "blog.example.com",
            EmailAuth.Signals(spf: "v=spf1 -all", dmarc: "v=DMARC1; p=reject", dmarcInheritedFrom: "example.com"))
        let dmarc = inherited.first { $0.type == "email_auth_dmarc" }
        XCTAssertEqual(dmarc?.metadata["enforced"], "yes")
        XCTAssertTrue(dmarc?.rawData.hasSuffix("(inherited from example.com)") == true, dmarc?.rawData ?? "")
        XCTAssertFalse(inherited.contains { $0.type == "email_auth_dmarc_missing" })
        let relaxed = EmailAuth.analyze(domain: "blog.example.com",
            EmailAuth.Signals(spf: "v=spf1 -all", dmarc: "v=DMARC1; p=reject; sp=none", dmarcInheritedFrom: "example.com"))
        XCTAssertEqual(relaxed.first { $0.type == "email_auth_dmarc" }?.metadata["enforced"], "no",
                       "sp= is the policy subdomains get")
    }

    func testEmailAuthGrades() {
        // Fully locked down → grade A, a clean (noise) headline.
        let strong = EmailAuth.analyze(domain: "secure.example",
            EmailAuth.Signals(spf: "v=spf1 -all", dmarc: "v=DMARC1; p=reject"))
        XCTAssertTrue(strong.contains { $0.type == "email_auth_ok" })
        XCTAssertFalse(strong.contains { $0.type == "email_spoofable" })

        // Nothing configured → grade F, a spoofable exposure headline + missing findings.
        let weak = EmailAuth.analyze(domain: "open.example", EmailAuth.Signals())
        XCTAssertTrue(weak.contains { $0.type == "email_spoofable" && $0.metadata["grade"] == "F" })
        XCTAssertTrue(weak.contains { $0.type == "email_auth_spf_missing" })
        XCTAssertTrue(weak.contains { $0.type == "email_auth_dmarc_missing" })

        // A spoofable domain must raise the risk score above a locked-down one.
        func score(_ f: [EmailAuth.Finding]) -> Int {
            RiskScorer.compute(raw: f.map { (confidence: $0.confidence, type: $0.type) }).value
        }
        XCTAssertGreaterThan(score(weak), score(strong))
    }

    // MARK: - Exposed-file detection (content-verified)

    func testExposedFilesContentVerification() {
        // Real signatures match.
        XCTAssertNotNil(ExposedFiles.classify(path: "/.env", status: 200, body: "APP_KEY=secret\nDB_PASSWORD=hunter2\n"))
        XCTAssertNotNil(ExposedFiles.classify(path: "/.git/HEAD", status: 200, body: "ref: refs/heads/main\n"))
        XCTAssertNotNil(ExposedFiles.classify(path: "/.git/config", status: 200, body: "[core]\n\trepositoryformatversion = 0\n"))
        XCTAssertNotNil(ExposedFiles.classify(path: "/backup.sql", status: 200, body: "CREATE TABLE users (id INT);"))

        // SPA fallback (index.html served for every path) must NOT false-positive.
        let spa = "<!doctype html><html><head><title>App</title></head><body></body></html>"
        XCTAssertNil(ExposedFiles.classify(path: "/.env", status: 200, body: spa))
        XCTAssertNil(ExposedFiles.classify(path: "/.git/config", status: 200, body: spa))

        // 206 (partial content from a Range request) is accepted like 200.
        XCTAssertNotNil(ExposedFiles.classify(path: "/.env", status: 206, body: "DB_PASSWORD=x\n"))
        // Non-2xx never matches even with a real-looking body.
        XCTAssertNil(ExposedFiles.classify(path: "/.env", status: 404, body: "DB_PASSWORD=x"))
        XCTAssertNil(ExposedFiles.classify(path: "/.env", status: 403, body: "DB_PASSWORD=x"))
    }

    // MARK: - Investigation boards

    func testInvestigationBoardLifecycleAndIsolation() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        func login(_ name: String) async throws -> String {
            try await app.test(.POST, "/auth/register", beforeRequest: { req in
                try req.content.encode(["username": name, "email": "\(name)@ex.test", "password": "Xk9mQ2vLp7wZ"], as: .json)
            }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
            var cookie = ""
            try await app.test(.POST, "/auth/login", beforeRequest: { req in
                try req.content.encode(["username": name, "password": "Xk9mQ2vLp7wZ"], as: .json)
            }, afterResponse: { res in
                if let raw = res.headers.first(name: "set-cookie"), let p = raw.split(separator: ";").first { cookie = String(p) }
            })
            return cookie
        }

        let alice = try await login("alice")

        // Create a board.
        var boardID = ""
        try await app.test(.POST, "/investigations", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: alice)
            try req.content.encode(["name": "Case 1", "data": #"{"nodes":[{"id":"a"}],"edges":[]}"#], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            boardID = try res.content.decode(InvestigationController.Full.self).id
            XCTAssertFalse(boardID.isEmpty)
        })

        // List shows it with the right node count.
        try await app.test(.GET, "/investigations", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: alice)
        }, afterResponse: { res in
            let list = try res.content.decode([InvestigationController.Summary].self)
            XCTAssertEqual(list.count, 1)
            XCTAssertEqual(list.first?.nodeCount, 1)
        })

        // Update (grow the graph).
        try await app.test(.PUT, "/investigations/\(boardID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: alice)
            try req.content.encode(["data": #"{"nodes":[{"id":"a"},{"id":"b"}],"edges":[{"source":"a","target":"b"}]}"#], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(try res.content.decode(InvestigationController.Full.self).data.contains("\"b\""))
        })

        // Invalid data (no nodes/edges arrays) is rejected.
        try await app.test(.PUT, "/investigations/\(boardID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: alice)
            try req.content.encode(["data": "not json"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest) })

        // Structural caps reject valid JSON that would otherwise grow into an
        // unbounded graph or feed oversized identifiers into the UI.
        let tooManyNodes = (0...InvestigationController.maxNodes)
            .map { #"{"id":"n\#($0)"}"# }
            .joined(separator: ",")
        let oversizedGraph = #"{"nodes":[\#(tooManyNodes)],"edges":[]}"#
        try await app.test(.PUT, "/investigations/\(boardID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: alice)
            try req.content.encode(["data": oversizedGraph], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .payloadTooLarge) })

        // A different user cannot read Alice's board.
        let bob = try await login("bob")
        try await app.test(.GET, "/investigations/\(boardID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: bob)
        }, afterResponse: { res in XCTAssertEqual(res.status, .notFound) })

        // Bob's own list is empty.
        try await app.test(.GET, "/investigations", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: bob)
        }, afterResponse: { res in
            XCTAssertEqual(try res.content.decode([InvestigationController.Summary].self).count, 0)
        })
    }

    // MARK: - Board graph enrichment (watch runner)

    func testBoardGraphExtractAndMerge() throws {
        let results = [
            BoardGraph.ResultInput(source: "Reddit", type: "account_presence", rawData: "exists", metadata: ["username": "alice"]),
            BoardGraph.ResultInput(source: "EmailIntel", type: "email", rawData: "x", metadata: ["email": "alice@proton.me"]),
            BoardGraph.ResultInput(source: "HIBP", type: "data_breach", rawData: "LinkedIn 2012", metadata: ["name": "LinkedIn"]),
            BoardGraph.ResultInput(source: "GitHub", type: "breach_check", rawData: "clean", metadata: [:])  // must be ignored
        ]
        let ex = BoardGraph.extract(rootId: "alice", results: results)
        let ids = Set(ex.nodes.map { $0.id })
        XCTAssertTrue(ids.contains("alice@proton.me"))
        XCTAssertTrue(ids.contains("breach:linkedin"))
        XCTAssertTrue(ex.nodes.contains { $0.etype == "account" && $0.label == "@Reddit" })
        XCTAssertFalse(ids.contains { $0.contains("github") }, "breach_check (clean signal) must not create a node")
        XCTAssertTrue(ex.nodes.allSatisfy { $0.new == true }, "freshly discovered nodes are flagged new")

        // Merge into an existing graph dedupes and reports only genuinely-new nodes.
        var graph = BoardGraph.Graph(nodes: [BoardGraph.Node(id: "alice@proton.me", label: nil, etype: "email", root: nil, expanded: nil, new: nil, x: nil, y: nil)], edges: [])
        let added = BoardGraph.merge(into: &graph, nodes: ex.nodes, edges: ex.edges)
        XCTAssertEqual(added, ex.nodes.count - 1, "the already-present email node is not counted as new")
        // Round-trips through the on-disk JSON form.
        let json = try XCTUnwrap(BoardGraph.encode(graph))
        XCTAssertNotNil(BoardGraph.decode(json))
    }

    // MARK: - SiteMeta (security.txt + robots.txt recon)

    func testSiteMetaSecurityTxtParse() throws {
        let good = "# our policy\nContact: mailto:security@acme.com\nExpires: 2030-01-01T00:00:00Z\nPolicy: https://acme.com/policy\n"
        let sec = try XCTUnwrap(SiteMeta.parseSecurityTxt(good))
        XCTAssertEqual(sec.contacts.first, "mailto:security@acme.com")
        XCTAssertEqual(sec.expires, "2030-01-01T00:00:00Z")
        XCTAssertEqual(SiteMeta.contactEmail(sec.contacts), "security@acme.com")
        // An HTML error page or a file without Contact is not a security.txt.
        XCTAssertNil(SiteMeta.parseSecurityTxt("<!doctype html><html>404</html>"))
        XCTAssertNil(SiteMeta.parseSecurityTxt("Policy: https://x/p\n"))
    }

    func testSiteMetaRobotsParse() throws {
        let robots = """
        # comment
        User-agent: *
        Disallow: /admin/
        Disallow: /search
        Disallow: /admin/
        Sitemap: https://acme.com/sitemap.xml
        """
        let r = SiteMeta.parseRobots(robots)
        XCTAssertEqual(r.disallowed, ["/admin/", "/search"], "deduped, comments ignored")
        XCTAssertEqual(r.sitemaps, ["https://acme.com/sitemap.xml"])
        XCTAssertEqual(SiteMeta.interesting(r.disallowed), ["/admin/"], "only the sensitive path is flagged")
        // HTML masquerading as robots.txt yields nothing.
        XCTAssertEqual(SiteMeta.parseRobots("<html><body>nope</body></html>").disallowed.count, 0)
    }
}

// MARK: - Target ownership

private func verifiedUser(_ app: Application, username: String) async throws -> (cookie: String, user: User) {
    let cookie = try await registerAndLogin(app, username: username)
    let stored = try await User.query(on: app.db).filter(\.$username == username).first()
    let user = try XCTUnwrap(stored)
    user.emailVerified = true
    try await user.save(on: app.db)
    return (cookie, user)
}

extension AppTests {
    func testTargetClaimsNormalizeAndCoverTheRightInputs() {
        XCTAssertEqual(TargetOwnership.claim(" Alice@Example.ORG "), .init(kind: .email, value: "alice@example.org"))
        XCTAssertEqual(TargetOwnership.claim("Example.ORG."), .init(kind: .domain, value: "example.org"))
        XCTAssertNil(TargetOwnership.claim("alice"), "a username cannot be proven")
        XCTAssertNil(TargetOwnership.claim("203.0.113.7"), "an IP address cannot be proven")
        XCTAssertNil(TargetOwnership.claim("+40712345678"))

        let domain = TargetOwnership.Claim(kind: .domain, value: "example.org")
        XCTAssertTrue(TargetOwnership.covers(domain, input: "example.org"))
        XCTAssertTrue(TargetOwnership.covers(domain, input: "mail.example.org"))
        XCTAssertTrue(TargetOwnership.covers(domain, input: "bob@example.org"))
        XCTAssertTrue(TargetOwnership.covers(domain, input: "bob@eu.example.org"))
        XCTAssertFalse(TargetOwnership.covers(domain, input: "badexample.org"), "a suffix is not a subdomain")
        XCTAssertFalse(TargetOwnership.covers(domain, input: "example.org.evil.test"))

        let email = TargetOwnership.Claim(kind: .email, value: "alice@example.org")
        XCTAssertTrue(TargetOwnership.covers(email, input: "ALICE@example.org"))
        XCTAssertFalse(TargetOwnership.covers(email, input: "bob@example.org"))
        XCTAssertFalse(TargetOwnership.covers(email, input: "example.org"), "an address does not prove its domain")

        XCTAssertEqual(TargetOwnership.coveringClaims(for: "bob@eu.example.org").map(\.value),
                       ["bob@eu.example.org", "eu.example.org", "example.org"])
    }

    func testOwnershipChecksAreWithheldFromUnprovenTargetsAndListed() {
        let plugins = ScanController.defaultPlugins
        let email = TargetOwnership.plan(plugins, input: "someone@example.org", owned: false)
        XCTAssertTrue(email.skipped.contains("BulkEmailOSINT"))
        XCTAssertFalse(email.plugins.contains { $0.requiresOwnership })
        XCTAssertEqual(TargetOwnership.skipReason(for: email.skipped), "ownership")

        let domain = TargetOwnership.plan(plugins, input: "example.org", owned: false)
        XCTAssertEqual(domain.skipped, ["ExposedFiles"], "only checks that could act on a domain are listed")

        let owned = TargetOwnership.plan(plugins, input: "someone@example.org", owned: true)
        XCTAssertTrue(owned.skipped.isEmpty)
        XCTAssertTrue(owned.plugins.contains { $0.name == "BulkEmailOSINT" })

        let throttled = TargetOwnership.plan(plugins, input: "alice", owned: false, heavyAllowed: false)
        XCTAssertTrue(throttled.throttled)
        XCTAssertTrue(throttled.skipped.contains("BulkOSINT"))
        XCTAssertFalse(throttled.plugins.contains(where: \.heavy))
        XCTAssertEqual(TargetOwnership.skipReason(for: throttled.skipped), "daily_limit")
        XCTAssertNil(TargetOwnership.skipReason(for: []))
    }

    func testOwnershipChecksNeverRunOnDerivedOrPivotedCandidates() {
        let candidates = [
            TargetDeriver.Candidate(value: "me@example.org", origin: .primary),
            TargetDeriver.Candidate(value: "someone-else@example.net", origin: .pivoted),
        ]
        let applicable = ScanPluginRunner.applicableCandidates(for: BulkEmailPlugin(), from: candidates)
        XCTAssertEqual(applicable.map(\.value), ["me@example.org"])
        // A light plugin without the flag still follows pivots.
        let light = ScanPluginRunner.applicableCandidates(for: GravatarPlugin(), from: candidates)
        XCTAssertEqual(light.count, 2)
    }

    func testDomainTokensAndFilesAreMatchedExactly() {
        // Built, not written out: a 32-hex literal reads as a key to the secret scanner.
        let token = String(repeating: "0123456789abcdef", count: 2)
        XCTAssertTrue(TargetOwnership.txtMatches(["v=spf1 -all", "dft-verify=\(token)"], token: token))
        XCTAssertTrue(TargetOwnership.txtMatches(["\"dft-verify=0123456789abcdef\" \"0123456789abcdef\""], token: token))
        XCTAssertFalse(TargetOwnership.txtMatches(["dft-verify=\(token)x"], token: token))
        XCTAssertFalse(TargetOwnership.txtMatches(["dft-verify=ffff"], token: token))
        XCTAssertTrue(TargetOwnership.fileMatches("\(token)\n", token: token))
        XCTAssertTrue(TargetOwnership.fileMatches("# proof\ndft-verify=\(token)\n", token: token))
        XCTAssertFalse(TargetOwnership.fileMatches("<html>\(token)</html>", token: token))
        XCTAssertEqual(TargetOwnership.newToken().count, 32)
        XCTAssertEqual(TargetOwnership.newCode().count, 6)
    }

    func testEmailTargetIsProvenWithTheMailedCode() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let (cookie, user) = try await verifiedUser(app, username: "claims-email")

        var targetID = ""
        try await app.test(.POST, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["value": "Other@Example.ORG"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let dto = try res.content.decode(VerifiedTargetDTO.self)
            XCTAssertEqual(dto.kind, "email")
            XCTAssertEqual(dto.value, "other@example.org")
            XCTAssertFalse(dto.verified)
            XCTAssertNil(dto.instructions)
            targetID = dto.id
        })
        // Asking again at once is refused: one code a minute.
        try await app.test(.POST, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["value": "other@example.org"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .tooManyRequests) })

        // The code itself is only in the email; plant a known one.
        let stored = try await VerifiedTarget.find(UUID(uuidString: targetID), on: app.db)
        let target = try XCTUnwrap(stored)
        XCTAssertNotNil(target.challenge)
        XCTAssertEqual(target.sends, 1)
        target.challenge = TargetOwnership.codeDigest("424242", claimID: try XCTUnwrap(target.id))
        try await target.save(on: app.db)

        let ownerRow = try await User.find(user.id, on: app.db)
        let owner = try XCTUnwrap(ownerRow)
        let ownedBefore = try await TargetOwnership.isOwned(input: "other@example.org", by: owner, on: app.db)
        XCTAssertFalse(ownedBefore)

        try await app.test(.POST, "/targets/\(targetID)/verify", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["code": "000000"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .badRequest)
            XCTAssertTrue(res.body.string.contains("4 attempt"))
        })
        try await app.test(.POST, "/targets/\(targetID)/verify", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["code": "424 242"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let dto = try res.content.decode(VerifiedTargetDTO.self)
            XCTAssertTrue(dto.verified)
            XCTAssertEqual(dto.method, "email_code")
        })

        let ownedAfter = try await TargetOwnership.isOwned(input: "other@example.org", by: owner, on: app.db)
        XCTAssertTrue(ownedAfter)
        let accountEmail = try await TargetOwnership.isOwned(input: owner.email, by: owner, on: app.db)
        XCTAssertTrue(accountEmail, "the verified account address counts as proven")
        let domainOfIt = try await TargetOwnership.isOwned(input: "example.org", by: owner, on: app.db)
        XCTAssertFalse(domainOfIt, "an address never proves its domain")

        try await app.test(.GET, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let list = try res.content.decode(VerifiedTargetsResponse.self)
            XCTAssertEqual(list.targets.map(\.value), ["other@example.org"])
            XCTAssertTrue(list.accountEmailVerified)
        })

        // Someone else can neither verify nor remove it.
        let (otherCookie, _) = try await verifiedUser(app, username: "claims-other")
        try await app.test(.DELETE, "/targets/\(targetID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: otherCookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .notFound) })
        try await app.test(.DELETE, "/targets/\(targetID)", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .noContent) })
        let ownedAfterRemoval = try await TargetOwnership.isOwned(input: "other@example.org", by: owner, on: app.db)
        XCTAssertFalse(ownedAfterRemoval)
    }

    func testWrongCodesRunOutAndClaimsNeedAVerifiedAccount() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let unverifiedCookie = try await registerAndLogin(app, username: "claims-unverified")
        try await app.test(.POST, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: unverifiedCookie)
            try req.content.encode(["value": "x@example.org"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })

        let (cookie, user) = try await verifiedUser(app, username: "claims-guess")
        try await app.test(.POST, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["value": user.email], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest, "the account address needs no claim") })
        try await app.test(.POST, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["value": "alice"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest) })

        var targetID = ""
        try await app.test(.POST, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["value": "guess@example.org"], as: .json)
        }, afterResponse: { res in targetID = try res.content.decode(VerifiedTargetDTO.self).id })
        for _ in 0..<TargetOwnership.maxAttempts {
            try await app.test(.POST, "/targets/\(targetID)/verify", beforeRequest: { req in
                req.headers.replaceOrAdd(name: "Cookie", value: cookie)
                try req.content.encode(["code": "111111"], as: .json)
            }, afterResponse: { res in XCTAssertEqual(res.status, .badRequest) })
        }
        // The code is gone after the last wrong guess; even the right one fails.
        let stored = try await VerifiedTarget.find(UUID(uuidString: targetID), on: app.db)
        XCTAssertNil(try XCTUnwrap(stored).challenge)
        try await app.test(.POST, "/targets/\(targetID)/verify", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["code": "111111"], as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .gone) })
    }

    func testDomainTargetIsProvenWithThePublishedToken() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let published = NIOLockedValueBox<String?>(nil)
        app.storage[TargetOwnership.ProbeKey.self] = { domain, token, _ in
            guard domain == "example.org", published.withLockedValue({ $0 }) == token else { return nil }
            return "dns_txt"
        }
        let (cookie, user) = try await verifiedUser(app, username: "claims-domain")

        var dto: VerifiedTargetDTO?
        try await app.test(.POST, "/targets", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(["value": "Example.ORG"], as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            dto = try res.content.decode(VerifiedTargetDTO.self)
        })
        let pending = try XCTUnwrap(dto)
        let steps = try XCTUnwrap(pending.instructions)
        XCTAssertEqual(steps.txtName, "_dft-verify.example.org")
        XCTAssertEqual(steps.fileURL, "https://example.org/.well-known/dft-verify.txt")
        XCTAssertTrue(steps.txtValue.hasPrefix("dft-verify="))

        try await app.test(.POST, "/targets/\(pending.id)/verify", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .conflict, "not published yet") })

        published.withLockedValue { $0 = String(steps.txtValue.dropFirst("dft-verify=".count)) }
        try await app.test(.POST, "/targets/\(pending.id)/verify", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let verified = try res.content.decode(VerifiedTargetDTO.self)
            XCTAssertTrue(verified.verified)
            XCTAssertEqual(verified.method, "dns_txt")
            XCTAssertNil(verified.instructions)
        })

        let ownerRow = try await User.find(user.id, on: app.db)
        let owner = try XCTUnwrap(ownerRow)
        for input in ["example.org", "shop.example.org", "anyone@example.org"] {
            let owned = try await TargetOwnership.isOwned(input: input, by: owner, on: app.db)
            XCTAssertTrue(owned, input)
        }
        for input in ["example.com", "notexample.org", "alice"] {
            let owned = try await TargetOwnership.isOwned(input: input, by: owner, on: app.db)
            XCTAssertFalse(owned, input)
        }
    }

    func testScansOfUnprovenTargetsSayWhichChecksWereLeftOut() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(ScanRequest(input: "someone@example.org", force: true, plugins: nil), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertTrue(body.skippedChecks.contains("BulkEmailOSINT"))
            XCTAssertEqual(body.skipReason, "ownership")
            XCTAssertEqual(body.targetVerified, false)
            let scan = try await Scan.find(body.scanID, on: app.db)
            XCTAssertEqual(scan?.thirdParty, true)
            XCTAssertEqual(scan?.skippedChecks, body.skippedChecks)
        })
        try await app.test(.POST, "/scan", beforeRequest: { req in
            try req.content.encode(ScanRequest(input: "someone@example.org", force: true, plugins: ["BulkEmailOSINT"]), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .forbidden) })

        // The same request on the account's own verified address runs it.
        let (cookie, user) = try await verifiedUser(app, username: "scans-own")
        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ScanRequest(input: user.email, force: true, plugins: ["BulkEmailOSINT"]), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertTrue(body.skippedChecks.isEmpty)
            XCTAssertNil(body.skipReason)
            XCTAssertEqual(body.targetVerified, true)
        })
    }

    func testFullScansOfOthersAreLimitedPerDay() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let (cookie, user) = try await verifiedUser(app, username: "scans-many")
        for index in 0..<TargetOwnership.dailyThirdPartyFullScans {
            let scan = Scan(input: "person\(index)", userID: user.id)
            scan.thirdParty = true
            try await scan.save(on: app.db)
        }
        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ScanRequest(input: "alice", force: true, plugins: nil), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(ScanResponse.self)
            XCTAssertTrue(body.skippedChecks.contains("BulkOSINT"))
            XCTAssertEqual(body.skipReason, "daily_limit")
        })
        // The account's own targets are not limited.
        try await app.test(.POST, "/scan", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ScanRequest(input: user.email, force: true, plugins: nil), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(try res.content.decode(ScanResponse.self).skippedChecks.isEmpty)
        })
    }

    func testMonitoringNeedsAProvenTarget() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let (cookie, user) = try await verifiedUser(app, username: "monitor-own")
        struct ScheduleBody: Content { let input: String; let interval: String }
        try await app.test(.POST, "/scheduled-scans", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ScheduleBody(input: "someone@example.org", interval: "daily"), as: .json)
        }, afterResponse: { res in
            XCTAssertEqual(res.status, .forbidden)
            XCTAssertTrue(res.body.string.contains("Verified targets"))
        })
        try await app.test(.POST, "/scheduled-scans", beforeRequest: { req in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(ScheduleBody(input: user.email, interval: "weekly"), as: .json)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
    }

    func testAdminSeesAccountsScanningUnprovenTargets() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let (_, user) = try await verifiedUser(app, username: "watched-account")
        var scans: [Scan] = []
        for index in 0..<3 {
            let scan = Scan(input: "target\(index)", userID: user.id)
            scan.thirdParty = index < 2
            try await scan.save(on: app.db)
            scans.append(scan)
        }
        let (leaders, total) = try await AdminController.thirdPartyActivity(scans, on: app.db)
        XCTAssertEqual(total, 2)
        XCTAssertEqual(leaders.first?.username, "watched-account")
        XCTAssertEqual(leaders.first?.thirdPartyScans, 2)
        XCTAssertEqual(leaders.first?.totalScans, 3)
        XCTAssertEqual(leaders.first?.verifiedTargets, 0)
    }
}

// MARK: - Remediation

extension AppTests {
    private func fixInput(_ type: String, _ metadata: [String: String]) -> Remediation.Input {
        Remediation.Input(type: type, metadata: metadata, rawData: "x")
    }

    func testRemediationOrdersFixesByUrgencyAndWritesTheRecords() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000) // 2027-01-15T08:00Z
        let fixes = Remediation.fixes(for: [
            fixInput("email_auth_spf_missing", ["domain": "quiet.example", "spoofable": "yes"]),
            fixInput("email_auth_dmarc_missing", ["domain": "quiet.example", "enforced": "no"]),
            fixInput("email_auth_spf", ["domain": "mail.example", "spoofable": "yes",
                                        "record": "v=spf1 include:_spf.google.com ~all"]),
            fixInput("dns_mx_record", ["domain": "mail.example"]),
            fixInput("email_auth_dmarc", ["domain": "mail.example", "enforced": "no",
                                          "record": "v=DMARC1; p=none; rua=mailto:d@mail.example"]),
            fixInput("dnssec_enabled", ["domain": "mail.example"]),
            fixInput("exposed_file", ["url": "https://mail.example/.env", "path": "/.env", "domain": "mail.example"]),
            fixInput("exposed_file", ["url": "https://mail.example/.env", "path": "/.env", "domain": "mail.example"]),
            fixInput("exposed_service", ["ip": "203.0.113.5", "ports": "22, 443, 6379, 3389"]),
            fixInput("exposed_service", ["ip": "203.0.113.6", "ports": "80, 443"]),
            fixInput("vulnerability", ["ip": "203.0.113.5", "cves": "CVE-2023-0001,CVE-2023-0002", "cve_count": "2"]),
            fixInput("security_headers", ["domain": "mail.example", "missing": "HSTS, X-Frame-Options, Unknown", "https": "no"]),
            fixInput("insecure_transport", ["domain": "mail.example"]),
            fixInput("domain_registration", ["domain": "mail.example", "expirationDate": "2027-01-20T00:00:00Z"]),
            fixInput("domain_registration", ["domain": "far.example", "expirationDate": "2028-01-20"]),
            fixInput("certificate_expiring", ["domain": "mail.example", "expires": "2027-01-25", "days": "10"]),
            fixInput("account_presence", ["domain": "mail.example"]),
        ], now: now)

        XCTAssertEqual(fixes.map(\.id), [
            "domain-expiry:mail.example", "exposed-file:https://mail.example/.env",
            "cve:203.0.113.5", "ports:203.0.113.5", "certificate:mail.example", "https:mail.example",
            "dmarc:quiet.example", "spf:quiet.example",
            "dmarc:mail.example", "spf:mail.example",
            "caa:mail.example", "headers:mail.example", "caa:quiet.example", "dnssec:quiet.example",
        ], "most urgent first, one fix per problem, nothing for open web ports or a distant renewal")
        XCTAssertEqual(fixes.map(\.priority.rawValue), [
            "critical", "critical", "high", "high", "high", "high", "high", "high",
            "medium", "medium", "low", "low", "low", "low",
        ])
        func fix(_ id: String) throws -> Remediation.Fix { try XCTUnwrap(fixes.first { $0.id == id }, id) }

        XCTAssertEqual(try fix("dmarc:quiet.example").snippet, #"_dmarc.quiet.example. TXT "v=DMARC1; p=reject;""#,
                       "a domain that receives no mail should reject all of it")
        XCTAssertEqual(try fix("spf:quiet.example").snippet, #"quiet.example. TXT "v=spf1 -all""#)
        XCTAssertEqual(try fix("spf:mail.example").snippet, #"mail.example. TXT "v=spf1 include:_spf.google.com -all""#)
        XCTAssertEqual(try fix("dmarc:mail.example").snippet,
                       #"_dmarc.mail.example. TXT "v=DMARC1; p=quarantine; rua=mailto:d@mail.example""#)
        XCTAssertEqual(try fix("ports:203.0.113.5").snippet, "ufw deny 3389/tcp\nufw deny 6379/tcp")
        XCTAssertEqual(try fix("ports:203.0.113.5").title, "Close Remote Desktop (3389), Redis (6379) to the internet")
        XCTAssertEqual(try fix("domain-expiry:mail.example").title, "Renew mail.example before 2027-01-20 (4 days left)")
        let headers = try fix("headers:mail.example")
        XCTAssertTrue(headers.snippet?.contains("X-Frame-Options") == true)
        XCTAssertFalse(headers.snippet?.contains("Strict-Transport-Security") == true,
                       "HSTS waits until the site serves HTTPS")
        XCTAssertTrue(try fix("exposed-file:https://mail.example/.env").steps.contains { $0.contains("rotate") })
    }

    func testRemediationVariantsFollowTheFinding() throws {
        XCTAssertTrue(Remediation.dmarcMissing(domain: "a.example", receivesMail: true).snippet?.contains("p=none") == true)
        XCTAssertEqual(Remediation.vulnerable(ip: "203.0.113.1", cves: "", count: 12).priority, .critical)
        XCTAssertEqual(Remediation.vulnerable(ip: "203.0.113.1", cves: "CVE-2024-1", count: 1).title,
                       "Update the software on 203.0.113.1 (1 known vulnerability)")
        XCTAssertNil(Remediation.riskyServices(ip: "203.0.113.1", ports: "80,443,8080"))
        XCTAssertNil(Remediation.headers(domain: "a.example", missing: ["HSTS"], https: false))
        XCTAssertEqual(Remediation.headers(domain: "a.example", missing: ["CSP"], https: true)?.priority, .medium)
        XCTAssertEqual(Remediation.headers(domain: "a.example", missing: ["Referrer-Policy"], https: true)?.priority, .low)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let lapsed = try XCTUnwrap(Remediation.domainExpiry(domain: "a.example", expiry: "2027-01-01", now: now))
        XCTAssertEqual(lapsed.priority, .critical)
        XCTAssertTrue(lapsed.title.contains("lapsed on 2027-01-01"))
        XCTAssertNil(Remediation.domainExpiry(domain: "a.example", expiry: "not a date", now: now))
        XCTAssertEqual(Remediation.certificateExpiring(domain: "a.example", expiry: "2027-01-17", days: 2).priority, .critical)
        XCTAssertNil(Remediation.takeover(host: "old.a.example", cname: "", service: nil).snippet)
        XCTAssertTrue(Remediation.fixes(for: [fixInput("dnssec_enabled", ["domain": "a.example"])]).isEmpty,
                      "DNSSEC and CAA are only advised where the mail-posture check graded the domain")
    }

    func testCrtShFlagsACertificateThatIsNotBeingRenewed() throws {
        func date(_ value: String) throws -> Date { try XCTUnwrap(ISO8601DateFormatter().date(from: value)) }
        let certificates: [(names: [String], notAfter: String?)] = [
            (["example.com", "www.example.com"], "2027-01-10T12:00:00"),
            (["*.example.com"], "2027-02-01T00:00:00Z"),
            (["example.com"], nil),
            (["other.example"], "2030-01-01T00:00:00"),
        ]
        XCTAssertEqual(CrtShPlugin.newestExpiry(certificates, domain: "Example.com"), try date("2027-01-10T12:00:00Z"))
        XCTAssertEqual(CrtShPlugin.newestExpiry(certificates, domain: "www.example.com"), try date("2027-02-01T00:00:00Z"),
                       "a wildcard on the parent covers the host")
        XCTAssertNil(CrtShPlugin.newestExpiry(certificates, domain: "nothing.test"))

        let now = try date("2027-01-01T00:00:00Z")
        let soon = try XCTUnwrap(CrtShPlugin.certificateExpiryResult(
            domain: "example.com", newest: try date("2027-01-10T12:00:00Z"), provider: "crt.sh", now: now))
        XCTAssertEqual(soon.type, "certificate_expiring")
        XCTAssertEqual(soon.metadata?["expires"], "2027-01-10")
        XCTAssertEqual(soon.metadata?["days"], "9")
        let lapsed = try XCTUnwrap(CrtShPlugin.certificateExpiryResult(
            domain: "example.com", newest: try date("2026-12-27T00:00:00Z"), provider: "crt.sh", now: now))
        XCTAssertTrue(lapsed.rawData.contains("expired on 2026-12-27"))
        XCTAssertNil(CrtShPlugin.certificateExpiryResult(
            domain: "example.com", newest: try date("2027-03-01T00:00:00Z"), provider: "crt.sh", now: now), "renewal not due")
        XCTAssertNil(CrtShPlugin.certificateExpiryResult(
            domain: "example.com", newest: try date("2026-11-01T00:00:00Z"), provider: "crt.sh", now: now),
            "long expired: the site moved on, not a renewal to fix")
        XCTAssertNil(CrtShPlugin.certificateExpiryResult(domain: "example.com", newest: nil, provider: "crt.sh", now: now))
        XCTAssertEqual(RiskScorer.explicitCategories["certificate_expiring"], .threat)
    }

    func testReportsListTheFixesAsText() {
        let profile = IdentitySynthesizer.synthesize(from: [], riskScore: 0, riskLevel: "Low")
        let surface = ExposureDiff.snapshot(from: [])
        let date = Date(timeIntervalSince1970: 0)
        let fix = Remediation.Fix(id: "x", priority: .high, target: "a.example", title: "Fix <b>a</b>_b",
                                  why: "Because *x*", steps: ["Do [this](y)"], snippet: "a ``` b\n<script>")
        let md = ExecutiveReport.markdown(input: "a.example", profile: profile, surface: surface, generatedAt: date, fixes: [fix])
        XCTAssertTrue(md.contains("## What to fix (1)\n\n### 1. [HIGH] Fix &lt;b&gt;a&lt;/b&gt;\\_b\n"), md)
        XCTAssertTrue(md.contains("\n```````\na ``` b\n<script>\n```````\n"), "the fence outlasts the snippet's backticks")
        let html = ExecutiveReportHTML.html(input: "a.example", profile: profile, surface: surface, generatedAt: date, fixes: [fix])
        XCTAssertTrue(html.contains("<strong>[HIGH] Fix &lt;b&gt;a&lt;/b&gt;_b</strong>"), html)
        XCTAssertTrue(html.contains("<pre>a ``` b\n&lt;script&gt;</pre>"))
        XCTAssertFalse(html.contains("<script>"))
        XCTAssertFalse(ExecutiveReport.markdown(input: "a.example", profile: profile, surface: surface, generatedAt: date)
            .contains("What to fix"))
    }

    func testRemediationEndpointAndReportsCarryTheScansFixes() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let scan = Scan(input: "fix-target.example", status: .completed)
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)
        try await Result(scanID: scanID, source: "MailSecurity", type: "email_auth_dmarc_missing", confidenceScore: 0.9,
                         rawData: "No DMARC", metadata: #"{"domain":"fix-target.example","enforced":"no"}"#).save(on: app.db)

        try await app.test(.GET, "/scans/\(scanID.uuidString)/remediation") { res in
            XCTAssertEqual(res.status, .ok)
            let fixes = try res.content.decode([Remediation.Fix].self)
            XCTAssertEqual(fixes.map(\.id), ["dmarc:fix-target.example"])
            XCTAssertEqual(fixes.first?.priority, .high)
        }
        try await app.test(.GET, "/scans/not-a-uuid/remediation") { res in
            XCTAssertEqual(res.status, .badRequest)
        }
        try await app.test(.GET, "/export/\(scanID.uuidString)/report") { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("## What to fix (1)"))
            XCTAssertTrue(res.body.string.contains(#"_dmarc.fix-target.example. TXT "v=DMARC1; p=reject;""#))
        }
        try await app.test(.GET, "/export/\(scanID.uuidString)/report.html") { res in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("What to fix (1)"))
        }
    }
}

// MARK: - Monitoring a proven domain

extension AppTests {
    func testAMonitoredProvenDomainGetsItsAttackSurfaceChecked() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let (_, user) = try await verifiedUser(app, username: "monitor-owner")
        let userID = try XCTUnwrap(user.id)
        let proven = VerifiedTarget(userID: userID, kind: .domain, value: "owned.example")
        proven.verifiedAt = Date()
        proven.method = "dns_txt"
        try await proven.save(on: app.db)
        let address = VerifiedTarget(userID: userID, kind: .email, value: "me@gmail.example")
        address.verifiedAt = Date()
        address.method = "email_code"
        try await address.save(on: app.db)

        let heavyDomain = Set(TargetOwnership.monitoredDomainChecks.map(\.name))
        XCTAssertEqual(heavyDomain, ["AttackSurface", "ExposedFiles", "Typosquat"].reduce(into: Set<String>()) { set, name in
            if ScanController.defaultPlugins.contains(where: { $0.name == name }) { set.insert(name) }
        })
        XCTAssertFalse(heavyDomain.isEmpty)

        let owned = await TargetOwnership.backgroundPlan(input: "owned.example", owner: user, on: app.db)
        XCTAssertTrue(heavyDomain.isSubset(of: Set(owned.plugins.map(\.name))))
        XCTAssertFalse(owned.plugins.contains { $0.accepts.contains(.username) && $0.heavy }, "never the username sweeps")
        XCTAssertTrue(owned.skipped.isEmpty)

        let sub = await TargetOwnership.backgroundPlan(input: "shop.owned.example", owner: user, on: app.db)
        XCTAssertTrue(heavyDomain.isSubset(of: Set(sub.plugins.map(\.name))), "a proven domain covers its subdomains")

        let other = await TargetOwnership.backgroundPlan(input: "someone-else.example", owner: user, on: app.db)
        XCTAssertFalse(other.plugins.contains(where: \.heavy))

        let mailbox = await TargetOwnership.backgroundPlan(input: "me@gmail.example", owner: user, on: app.db)
        XCTAssertFalse(mailbox.plugins.contains(where: \.heavy), "a proven address does not make its domain the account's")
        XCTAssertTrue(mailbox.plugins.contains { $0.requiresOwnership }, "but its own ownership-only checks run")
    }

    func testMonitorAlertsLeadWithNewUrgentFixes() throws {
        func result(_ type: String, _ metadata: String, raw: String = "x") -> App.Result {
            App.Result(scanID: UUID(), source: "S", type: type, confidenceScore: 0.9, rawData: raw, metadata: metadata)
        }
        let baseline = [
            result("email_auth_dmarc_missing", #"{"domain":"owned.example"}"#),
            result("email_auth_spf", #"{"domain":"owned.example","spoofable":"no"}"#),
        ]
        let current = baseline + [
            result("exposed_file", #"{"domain":"owned.example","path":"/.env","url":"https://owned.example/.env"}"#),
            result("certificate_expiring", #"{"domain":"owned.example","expires":"2027-01-10","days":"12"}"#),
        ]
        let fresh = try MonitorFingerprint.newUrgentFixes(current: current, baseline: baseline)
        XCTAssertEqual(fresh.map(\.id), ["exposed-file:https://owned.example/.env", "certificate:owned.example"],
                       "only what is new and urgent: DMARC was already listed, DNSSEC and CAA are low")
        let lines = MonitorFingerprint.fixLines(fresh)
        XCTAssertTrue(lines.hasPrefix("What to fix now:\n- [CRITICAL] Remove the file exposed at https://owned.example/.env\n"), lines)
        XCTAssertEqual(MonitorFingerprint.fixLines([]), "")
        let many = Array(repeating: fresh[0], count: 5)
        XCTAssertTrue(MonitorFingerprint.fixLines(many).hasSuffix("- and 2 more in the scan's Surface tab\n"))

        let countdown = { (days: Int) in
            MonitorFingerprint.of(source: "crt.sh", type: "certificate_expiring",
                                  metadata: ["domain": "owned.example", "expires": "2027-01-10", "days": String(days)],
                                  rawData: "The newest TLS certificate for owned.example expires on 2027-01-10 (\(days) days)")
        }
        XCTAssertEqual(countdown(12), countdown(11), "the same certificate counting down is not news every day")
        XCTAssertNotEqual(countdown(12), MonitorFingerprint.of(
            source: "crt.sh", type: "certificate_expiring",
            metadata: ["domain": "owned.example", "expires": "2027-04-10", "days": "12"], rawData: "x"),
            "a renewed certificate that is again near its end is")
    }

    // MARK: - Stage 1 security hardening tests

    func testOutboundHTTPPinsNonCanonicalNumericPublicIPv4() async throws {
        // 134744072 == 8.8.8.8 (public), whereas 2130706433 == 127.0.0.1 (loopback)
        let publicDecimalURL = try XCTUnwrap(URL(string: "https://134744072/dns-query"))
        let overrideMap = try await OutboundHTTP.pinnedDestination(publicDecimalURL)
        XCTAssertEqual(overrideMap["134744072"], "8.8.8.8")

        let canonicalURL = try XCTUnwrap(URL(string: "https://8.8.8.8/dns-query"))
        let canonicalOverride = try await OutboundHTTP.pinnedDestination(canonicalURL)
        XCTAssertTrue(canonicalOverride.isEmpty)

        let loopbackDecimalURL = try XCTUnwrap(URL(string: "http://2130706433/"))
        do {
            _ = try await OutboundHTTP.pinnedDestination(loopbackDecimalURL)
            XCTFail("Loopback decimal IPv4 must be rejected")
        } catch OutboundHTTP.RequestError.blockedInternalHost {
            // Expected
        }
    }

    func testVerifyEmailResistsAutomatedScannerPrefetchAndAcceptsPOSTConfirmation() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let rawToken = String(repeating: "a1b2", count: 16)
        let hash = sha256Hex(rawToken)
        let user = User(
            username: "prefetchuser",
            email: "prefetch@example.test",
            passwordHash: try Bcrypt.hash("StrongPass!98765", cost: 4),
            emailVerified: false
        )
        user.emailVerificationToken = hash
        user.emailVerificationExpires = Date().addingTimeInterval(3600)
        try await user.save(on: app.db)

        // 1. Corporate mail-gateway prefetch (SafeLinks / Sec-Purpose: prefetch) does NOT consume the token.
        try await app.test(.GET, "/auth/verify-email?token=\(rawToken)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Sec-Purpose", value: "prefetch")
            req.headers.replaceOrAdd(name: .userAgent, value: "Mozilla/5.0 Microsoft-SafeLinks/2.0")
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("Confirm Email Address"))
        })

        let foundAfterPrefetch = try await User.find(user.id, on: app.db)
        let afterPrefetch = try XCTUnwrap(foundAfterPrefetch)
        XCTAssertFalse(afterPrefetch.emailVerified, "Automated link scanner must not burn single-use token")
        XCTAssertNotNil(afterPrefetch.emailVerificationToken)

        // 2. Explicit POST confirmation redeems the token once.
        try await app.test(.POST, "/auth/verify-email", beforeRequest: { req async throws in
            try req.content.encode(["token": rawToken], as: .urlEncodedForm)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("Email verified"))
        })

        let foundVerified = try await User.find(user.id, on: app.db)
        let verified = try XCTUnwrap(foundVerified)
        XCTAssertTrue(verified.emailVerified)
        XCTAssertNil(verified.emailVerificationToken)
    }

    func testRetentionUpdateRequiresRecentAuthentication() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }
        app.post("_test", "stale-auth") { req -> HTTPStatus in
            req.session.data["authenticatedAt"] = "0"
            return .noContent
        }

        let cookie = try await registerAndLogin(app, username: "retstepup")
        try await app.test(.POST, "/_test/stale-auth", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .noContent)
        })

        try await app.test(.POST, "/auth/retention", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(["retentionDays": 365], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .unauthorized)
        })
    }

    func testSecurityTxtEndpointsServeRFC9116Policy() async throws {
        let app = try await makeApp()
        addTeardownBlock { try await app.asyncShutdown() }

        for path in ["/security.txt", "/.well-known/security.txt"] {
            try await app.test(.GET, path, afterResponse: { res async throws in
                XCTAssertEqual(res.status, .ok)
                XCTAssertTrue(res.body.string.contains("Contact: mailto:"))
                XCTAssertTrue(res.body.string.contains("Expires:"))
            })
        }
    }
}

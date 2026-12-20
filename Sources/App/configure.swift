import Vapor
import Fluent
import FluentPostgresDriver
#if canImport(Glibc)
import Glibc
#endif

public func configure(_ app: Application) async throws {
    signal(SIGPIPE, SIG_IGN)
    app.http.server.configuration.requestDecompression = .disabled
    app.routes.defaultMaxBodySize = "16kb"

    try configureSecurityAndSubsystems(on: app)
    try configureMiddleware(on: app)
    configureHTTPClient(on: app)
    try configureDatabase(on: app)

    registerMigrationsAndCommands(on: app)
    try await runMigrationsAndVerifyCrypto(on: app)
    try await seedAdminIfConfigured(on: app)

    app.geoIP = GeoIP.open(app: app)
    try routes(app)
    registerLifecycles(on: app)
}

private func configureSecurityAndSubsystems(on app: Application) throws {
    try TokenEncryption.validateConfiguration(required: app.environment.isRealDeployment)
    app.auditIntegrityConfiguration = try AuditIntegrityConfiguration.fromEnvironment(
        required: app.environment.isRealDeployment
    )
    if app.auditIntegrityConfiguration == nil {
        app.logger.warning("AUDIT_SIGNING_KEY is unset; signed audit integrity is disabled outside production.")
    }
    app.darkWebConfiguration = try DarkWebConfiguration.fromEnvironment()
    app.notificationDeliveryConfiguration = try NotificationDeliveryConfiguration.fromEnvironment()
    app.exportJobConfiguration = try ExportJobConfiguration.fromEnvironment()
    try CSRFMiddleware.validateConfiguration()
}

private func configureMiddleware(on app: Application) throws {
    let allowedOrigin: CORSMiddleware.AllowOriginSetting
    if app.environment.isRealDeployment {
        let origin = Environment.get("ALLOWED_ORIGIN") ?? "https://swift.micutu.com"
        allowedOrigin = .custom(origin)
    } else {
        allowedOrigin = .all
    }
    let corsConfig = CORSMiddleware.Configuration(
        allowedOrigin: allowedOrigin,
        allowedMethods: [.GET, .POST, .PUT, .PATCH, .DELETE, .OPTIONS],
        allowedHeaders: [.accept, .authorization, .contentType, .origin, .xRequestedWith]
    )
    app.middleware.use(CORSMiddleware(configuration: corsConfig), at: .beginning)
    app.middleware.use(NoCacheMiddleware(), at: .beginning)
    app.middleware.use(SensitiveFieldFailureMiddleware())

    app.sessions.use(.fluent)
    app.sessions.configuration.cookieName = "__Host-swift-session"
    app.sessions.configuration.cookieFactory = { sessionID in
        var cookie = HTTPCookies.Value(string: sessionID.string)
        cookie.isSecure = true
        cookie.isHTTPOnly = true
        cookie.sameSite = .strict
        cookie.path = "/"
        cookie.expires = Date().addingTimeInterval(SessionSecurity.absoluteTTL)
        cookie.maxAge = Int(SessionSecurity.absoluteTTL)
        return cookie
    }
    app.middleware.use(app.sessions.middleware)
    app.middleware.use(SessionSecurityMiddleware())
    app.middleware.use(APIKeyMiddleware())
    app.middleware.use(APIKeyScopeMiddleware())
    app.middleware.use(CSRFMiddleware())
}

private func configureHTTPClient(on app: Application) {
    var clientConfig = app.http.client.configuration
    clientConfig.timeout = .init(connect: .seconds(5), read: .seconds(15))
    clientConfig.redirectConfiguration = .disallow
    app.http.client.configuration = clientConfig
}

private func configureDatabase(on app: Application) throws {
    let databaseHostname = Environment.get("DATABASE_HOST") ?? "localhost"
    let databaseUser     = Environment.get("DATABASE_USERNAME") ?? "footprint_user"
    let databaseName     = Environment.get("DATABASE_NAME") ?? "footprint_db"
    let databasePassword: String
    if let pw = try RuntimeSecret.value("DATABASE_PASSWORD") {
        databasePassword = pw
    } else if app.environment.isRealDeployment {
        fatalError("DATABASE_PASSWORD environment variable must be set in a deployment.")
    } else {
        app.logger.warning("DATABASE_PASSWORD not set — using insecure default (development only)")
        databasePassword = "footprint_pass"
    }

    app.databases.use(.postgres(
        hostname: databaseHostname,
        username: databaseUser,
        password: databasePassword,
        database: databaseName
    ), as: .psql)
}

private func runMigrationsAndVerifyCrypto(on app: Application) async throws {
    if try MigrationPolicy.shouldAutoMigrate(
        environment: app.environment,
        productionSetting: Environment.get("AUTO_MIGRATE")
    ) {
        try await app.autoMigrate()
    } else {
        app.logger.notice("Automatic production migrations disabled; expecting the deployment migration gate.")
    }
    try await EncryptionKeyVerifier.verifyOrInitialize(on: app.db)
    if let auditConfiguration = app.auditIntegrityConfiguration,
       try await AuditIntegrityLedger.ensureActiveKeyAnchored(
           on: app.db,
           configuration: auditConfiguration
       ) {
        app.logger.notice("Active audit signing key anchored to the immutable ledger.")
    }
}

private func seedAdminIfConfigured(on app: Application) async throws {
    let adminUsername = Environment.get("ADMIN_USERNAME") ?? "admin"
    let adminEmail = Environment.get("ADMIN_EMAIL") ?? "admin@localhost"
    guard let adminPassword = try RuntimeSecret.value("ADMIN_PASSWORD") else {
        app.logger.warning("ADMIN_PASSWORD not set — admin account will not be seeded.")
        return
    }
    // swiftlint:disable:next first_where
    let existing = try await User.query(on: app.db).filter(\.$username == adminUsername).first()
    if existing == nil {
        let normalizedAdminEmail = try CredentialPolicy.validateNewCredential(
            username: adminUsername,
            email: adminEmail,
            password: adminPassword,
            minimumPasswordCharacters: 12
        )
        let hash = try await app.password.async.hash(adminPassword)
        let admin = User(
            username: adminUsername,
            email: normalizedAdminEmail,
            passwordHash: hash,
            isAdmin: true,
            emailVerified: true
        )
        try await admin.save(on: app.db)
        app.logger.notice("Configured administrator account created.")
    } else if existing?.isAdmin != true {
        throw Abort(
            .internalServerError,
            reason: "ADMIN_USERNAME belongs to a non-admin account; refusing ambiguous bootstrap."
        )
    }
}

private func registerLifecycles(on app: Application) {
    if LifecyclePolicy.shouldStartWorkers(arguments: app.environment.arguments) {
        app.lifecycle.use(AuditIntegrityMonitor())
        app.lifecycle.use(ScanCleanupLifecycle())
        app.lifecycle.use(InterruptedScanSweep())
        app.lifecycle.use(ScheduledScanRunner())
        app.lifecycle.use(InvestigationWatchRunner())
        app.lifecycle.use(PluginCanaryRunner())
        app.lifecycle.use(SherlockAuditRunner())
        app.lifecycle.use(app.notificationDeliveryWorker)
        app.lifecycle.use(app.exportJobWorker)
        app.lifecycle.use(app.darkWebRunner)
    }
}

private func registerMigrationsAndCommands(on app: Application) {
    AppMigrations.register(on: app.migrations)

    // Maintenance command registration is available in every environment, but
    // still requires explicit write-version and active-key-ID confirmation.
    app.asyncCommands.use(CryptoRewrapCommand(), as: "crypto-rewrap")
}

enum LifecyclePolicy {
    /// Vapor boots lifecycle handlers before dispatching commands. Migration and
    /// crypto maintenance must never race normal schedulers or leased workers.
    static func shouldStartWorkers(arguments: [String]) -> Bool {
        let commands = Set(arguments.dropFirst())
        return commands.isDisjoint(with: ["migrate", "crypto-rewrap"])
    }
}

enum MigrationPolicy {
    static func shouldAutoMigrate(
        environment: Environment,
        productionSetting: String?
    ) throws -> Bool {
        guard environment.isRealDeployment else { return true }
        guard let raw = productionSetting?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return false
        }

        switch raw.lowercased() {
        case "true", "1", "yes":
            return true
        case "false", "0", "no":
            return false
        default:
            throw Abort(
                .internalServerError,
                reason: "AUTO_MIGRATE must be an explicit boolean in production."
            )
        }
    }
}

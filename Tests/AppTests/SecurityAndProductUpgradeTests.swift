import XCTest
import XCTVapor
import Fluent
import FluentSQLiteDriver
@testable import App

final class SecurityAndProductUpgradeTests: XCTestCase {
    private func makeTestApp() async throws -> Application {
        let app = try await Application.make(.testing)
        var httpClientConfiguration = app.http.client.configuration
        httpClientConfiguration.redirectConfiguration = .disallow
        app.http.client.configuration = httpClientConfiguration

        app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)
        app.middleware.use(NoCacheMiddleware(), at: .beginning)
        app.middleware.use(SensitiveFieldFailureMiddleware())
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
        return app
    }

    private func registerSession(
        _ app: Application,
        username: String,
        password: String = "Xk9mQ2vLp7wZ"
    ) async throws -> String {
        var cookie = ""
        try await app.test(.POST, "/auth/register", beforeRequest: { req async throws in
            try req.content.encode([
                "username": username,
                "email": "\(username)@example.test",
                "password": password
            ], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                cookie = String(pair)
            }
        })
        return cookie
    }

    private func loginSession(
        _ app: Application,
        username: String,
        password: String
    ) async throws -> String {
        var cookie = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req async throws in
            try req.content.encode(["username": username, "password": password], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                cookie = String(pair)
            }
        })
        return cookie
    }

    func testPasswordChangeRotatesSessionAndRevokesOtherDevices() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let oldPassword = "OldStrong!Pass91"
        let newPassword = "NewStrong!Pass92"
        let deviceACookie = try await registerSession(app, username: "pwrotate", password: oldPassword)
        let deviceBCookie = try await loginSession(app, username: "pwrotate", password: oldPassword)

        // Reuse of the exact same password must be rejected.
        try await app.test(.POST, "/auth/password", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: deviceACookie)
            try req.content.encode([
                "currentPassword": oldPassword,
                "newPassword": oldPassword
            ], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .badRequest)
        })

        var rotatedCookie = ""
        try await app.test(.POST, "/auth/password", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: deviceACookie)
            try req.content.encode([
                "currentPassword": oldPassword,
                "newPassword": newPassword
            ], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                rotatedCookie = String(pair)
            }
        })

        XCTAssertFalse(rotatedCookie.isEmpty)
        XCTAssertNotEqual(rotatedCookie, deviceACookie)

        // Old cookie on Device A and concurrent session on Device B must both be invalid.
        for revokedCookie in [deviceACookie, deviceBCookie] {
            try await app.test(.GET, "/auth/me", beforeRequest: { req async throws in
                req.headers.replaceOrAdd(name: .cookie, value: revokedCookie)
            }, afterResponse: { res async throws in
                XCTAssertEqual(res.status, .unauthorized)
            })
        }

        // Rotated cookie works, and new password authenticates cleanly.
        try await app.test(.GET, "/auth/me", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: rotatedCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
        })
        _ = try await loginSession(app, username: "pwrotate", password: newPassword)
    }

    func testSessionInventoryListsWithoutCookieLeakAndSupportsSelectiveAndBulkRevoke() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let pw = "SessInv!Pass2026"
        let cookie1 = try await registerSession(app, username: "sessuser", password: pw)
        let cookie2 = try await loginSession(app, username: "sessuser", password: pw)
        let cookie3 = try await loginSession(app, username: "sessuser", password: pw)

        var sessions: [SessionSecurity.ActiveSessionSummary] = []
        try await app.test(.GET, "/auth/sessions", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie1)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            sessions = try res.content.decode([SessionSecurity.ActiveSessionSummary].self)
            XCTAssertEqual(sessions.count, 3)
            XCTAssertEqual(sessions.filter(\.isCurrent).count, 1)
            // Raw cookie values must never appear in the JSON payload.
            for raw in [cookie1, cookie2, cookie3] {
                let tokenOnly = String(raw.split(separator: "=").last ?? "")
                XCTAssertFalse(res.body.string.contains(tokenOnly))
            }
        })

        let currentRow = try XCTUnwrap(sessions.first(where: \.isCurrent))
        let otherRow = try XCTUnwrap(sessions.first(where: { !$0.isCurrent }))

        // Cross-tenant isolation: an attacker cannot see or revoke another user's session ID.
        let attackerCookie = try await registerSession(app, username: "sessattacker", password: pw)
        try await app.test(.GET, "/auth/sessions", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: attackerCookie)
        }, afterResponse: { res async throws in
            let attackerSessions = try res.content.decode([SessionSecurity.ActiveSessionSummary].self)
            XCTAssertFalse(attackerSessions.contains { $0.id == otherRow.id || $0.id == currentRow.id })
        })
        try await app.test(.DELETE, "/auth/sessions/\(otherRow.id.uuidString)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: attackerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .notFound)
        })

        // Revoking the current session via DELETE /auth/sessions/:id is refused in favor of /auth/logout.
        try await app.test(.DELETE, "/auth/sessions/\(currentRow.id.uuidString)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie1)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .badRequest)
        })

        // Selective revocation of one other session succeeds.
        try await app.test(.DELETE, "/auth/sessions/\(otherRow.id.uuidString)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie1)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .noContent)
        })

        // Bulk revoke-others cleans up the remaining external session.
        try await app.test(.POST, "/auth/sessions/revoke-others", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie1)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(AuthController.RevokeSessionsResponse.self)
            XCTAssertEqual(body.revokedCount, 1)
        })

        for revoked in [cookie2, cookie3] {
            try await app.test(.GET, "/auth/me", beforeRequest: { req async throws in
                req.headers.replaceOrAdd(name: .cookie, value: revoked)
            }, afterResponse: { res async throws in
                XCTAssertEqual(res.status, .unauthorized)
            })
        }
    }

    func testTwoFactorRecoveryCodesCountAndRegeneration() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let pw = "TwoFactor!Regen99"
        let cookie = try await registerSession(app, username: "totpregen", password: pw)

        var secret = ""
        try await app.test(.POST, "/auth/2fa/setup", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            secret = try res.content.decode(TwoFactorController.SetupResponse.self).secret
        })

        let now = Date()
        let enableCode = try XCTUnwrap(TOTP.current(secret: secret, at: now.addingTimeInterval(-30)))
        var initialCodes: [String] = []
        try await app.test(.POST, "/auth/2fa/enable", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(["code": enableCode], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            initialCodes = try res.content.decode(TwoFactorController.EnableResponse.self).recoveryCodes
            XCTAssertEqual(initialCodes.count, 10)
        })

        try await app.test(.GET, "/auth/me", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let me = try res.content.decode(User.Public.self)
            XCTAssertEqual(me.recoveryCodesRemaining, 10)
        })

        // Regenerate with current step (strictly newer than the -30s step above).
        let regenCode = try XCTUnwrap(TOTP.current(secret: secret, at: now))
        var rotatedCodes: [String] = []
        try await app.test(.POST, "/auth/2fa/recovery-codes", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            try req.content.encode(["password": pw, "code": regenCode], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            rotatedCodes = try res.content.decode(TwoFactorController.EnableResponse.self).recoveryCodes
            XCTAssertEqual(rotatedCodes.count, 10)
        })
        XCTAssertTrue(Set(initialCodes).isDisjoint(with: Set(rotatedCodes)))
    }

    func testScanPreflightClassifiesTargetAndBlocksInternalAddresses() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        try await app.test(.POST, "/scan/preflight", beforeRequest: { req async throws in
            try req.content.encode(["input": "example.com"], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let preflight = try res.content.decode(ScanPreflightResponse.self)
            XCTAssertEqual(preflight.normalizedTarget, "example.com")
            XCTAssertEqual(preflight.targetKind, "domain")
            XCTAssertTrue(preflight.eligiblePlugins.contains("DomainOSINT"))
            XCTAssertTrue(preflight.eligiblePlugins.contains("URLScan"))
            XCTAssertFalse(preflight.heavyIncluded, "Anonymous preflight must exclude heavy plugins")
            XCTAssertTrue(preflight.withheldPlugins.contains("ExposedFiles"))
            XCTAssertEqual(preflight.skipReason, "unverified_account")
        })

        try await app.test(.POST, "/scan/preflight", beforeRequest: { req async throws in
            try req.content.encode(["input": "127.0.0.1"], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .badRequest)
        })
    }

    func testNewPassiveOSINTPluginEvaluators() throws {
        let urlscanBody = Data(#"""
        {
          "results": [
            {
              "task": { "time": "2026-04-12T09:30:00.000Z" },
              "page": {
                "domain": "sub.example.com",
                "ip": "93.184.216.34",
                "asn": "AS15133",
                "tlsIssuer": "DigiCert Global G2 TLS RSA SHA256 2020 CA1"
              }
            }
          ]
        }
        """#.utf8)
        let urlscanResults = URLScanPlugin.evaluate(domain: "example.com", body: urlscanBody)
        XCTAssertEqual(urlscanResults.count, 1)
        XCTAssertEqual(urlscanResults[0].metadata?["ip"], "93.184.216.34")
        XCTAssertEqual(urlscanResults[0].metadata?["asn"], "AS15133")
        XCTAssertEqual(urlscanResults[0].metadata?["since"], "2026-04-12")

        let rubygemsBody = Data(#"""
        [
          { "name": "rails", "downloads": 512000000, "homepage_uri": "https://rubyonrails.org" },
          { "name": "activesupport", "downloads": 610000000, "homepage_uri": "https://rubyonrails.org" }
        ]
        """#.utf8)
        let gemResult = try XCTUnwrap(RubyGemsPlugin.evaluate(username: "dhh", status: 200, body: rubygemsBody))
        XCTAssertEqual(gemResult.confidenceScore, 1.0)
        XCTAssertEqual(gemResult.metadata?["platform"], "rubygems")
        XCTAssertTrue(gemResult.rawData.contains("activesupport"))

        let stackBody = Data(#"""
        {
          "items": [
            {
              "display_name": "VonC",
              "reputation": 1320000,
              "location": "France",
              "creation_date": 1221432000,
              "website_url": "https://github.com/VonC",
              "link": "https://stackoverflow.com/users/6309/vonc",
              "profile_image": "https://i.sstatic.net/avatar.png"
            }
          ]
        }
        """#.utf8)
        let stackResult = try XCTUnwrap(StackExchangePlugin.evaluate(username: "vonc", body: stackBody))
        XCTAssertEqual(stackResult.confidenceScore, 0.9)
        XCTAssertEqual(stackResult.metadata?["location"], "France")
        XCTAssertEqual(stackResult.metadata?["since"], "2008-09-14")
    }
}

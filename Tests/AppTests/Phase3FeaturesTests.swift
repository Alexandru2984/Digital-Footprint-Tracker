import Crypto
import Fluent
import FluentSQLiteDriver
import Foundation
import XCTest
import XCTVapor
@testable import App

final class Phase3FeaturesTests: XCTestCase {
    private static let testOrigin = "https://swift.micutu.com"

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
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode([
                "username": username,
                "email": "\(username)@example.test",
                "password": password,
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

    private func metaJSON(_ dict: [String: String]) throws -> String {
        let data = try JSONEncoder().encode(dict)
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: - 1. HMAC-SHA256 Signed Webhooks & Grace Rotation

    func testWebhookSigningRotationAndVerification() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerSession(app, username: "whsigner")

        // Generate first signing secret.
        var firstSecret = ""
        try await app.test(.POST, "/auth/webhook/secret/rotate", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(AuthController.WebhookSecretResponse.self)
            XCTAssertTrue(body.secret.hasPrefix("whsec_"))
            XCTAssertNil(body.graceUntil)
            firstSecret = body.secret
        })

        // Public profile indicates configured=true and never leaks the secret.
        try await app.test(.GET, "/auth/me", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertFalse(res.body.string.contains(firstSecret))
            let profile = try res.content.decode(User.Public.self)
            XCTAssertTrue(profile.webhookSigningConfigured)
        })

        // Rotate again — previous secret remains valid for 24h grace window.
        var secondSecret = ""
        var graceUntil: Double?
        try await app.test(.POST, "/auth/webhook/secret/rotate", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let body = try res.content.decode(AuthController.WebhookSecretResponse.self)
            XCTAssertTrue(body.secret.hasPrefix("whsec_"))
            XCTAssertNotEqual(body.secret, firstSecret)
            XCTAssertNotNil(body.graceUntil)
            secondSecret = body.secret
            graceUntil = body.graceUntil
        })

        // Verify cryptographic headers for primary + grace key, tamper rejection, and replay window.
        let now = Date()
        let payload = Data(#"{"event":"scan.completed","riskScore":42}"#.utf8)
        let headers = NotificationDispatcher.signatureHeaders(
            body: payload,
            primarySecret: secondSecret,
            previousSecret: firstSecret,
            previousExpiresAt: graceUntil.map { Date(timeIntervalSince1970: $0) },
            now: now
        )
        let ts = try XCTUnwrap(headers["X-DFT-Timestamp"])
        let sigPrimary = try XCTUnwrap(headers["X-DFT-Signature-256"])
        let sigPrevious = try XCTUnwrap(headers["X-DFT-Signature-Previous-256"])

        XCTAssertTrue(NotificationDispatcher.verifySignature(
            body: payload, timestampHeader: ts, signatureHeader: sigPrimary, secret: secondSecret, now: now
        ))
        XCTAssertTrue(NotificationDispatcher.verifySignature(
            body: payload, timestampHeader: ts, signatureHeader: sigPrevious, secret: firstSecret, now: now
        ))
        XCTAssertFalse(NotificationDispatcher.verifySignature(
            body: Data(#"{"event":"scan.completed","riskScore":99}"#.utf8),
            timestampHeader: ts, signatureHeader: sigPrimary, secret: secondSecret, now: now
        ))
        XCTAssertFalse(NotificationDispatcher.verifySignature(
            body: payload, timestampHeader: ts, signatureHeader: sigPrimary,
            secret: secondSecret, now: now.addingTimeInterval(600)
        ))

        // Revoke signing secret.
        try await app.test(.DELETE, "/auth/webhook/secret", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .noContent)
        })
        try await app.test(.GET, "/auth/me", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
        }, afterResponse: { res async throws in
            let profile = try res.content.decode(User.Public.self)
            XCTAssertFalse(profile.webhookSigningConfigured)
            XCTAssertNil(profile.webhookSigningGraceUntil)
        })
    }

    // MARK: - 2. Scheduled Scan Alert Policies

    func testScheduledScanAlertPolicyCRUDAndEvaluation() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let cookie = try await registerSession(app, username: "policyowner")

        let fetchedUser = try await User.query(on: app.db)
            .filter(\.$username == "policyowner")
            .first()
        let user = try XCTUnwrap(fetchedUser)
        user.emailVerified = true
        try await user.save(on: app.db)

        // Create schedule with selective policy.
        struct CreateReq: Content {
            let input: String
            let interval: String
            let alertPolicy: ScheduledScanController.PolicyPatch
        }
        var scheduleID = ""
        try await app.test(.POST, "/scheduled-scans", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(CreateReq(
                input: user.email,
                interval: "daily",
                alertPolicy: .init(
                    minRiskScore: 70,
                    clearMinRiskScore: nil,
                    alertOnNewPort: true,
                    alertOnNewCVE: true,
                    alertOnNewBreach: false,
                    alertOnAnyNew: false
                )
            ), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let dto = try res.content.decode(ScheduledScanDTO.self)
            scheduleID = dto.id
            XCTAssertEqual(dto.alertPolicy.minRiskScore, 70)
            XCTAssertFalse(dto.alertPolicy.alertOnAnyNew)
            XCTAssertTrue(dto.alertPolicy.alertOnNewPort)
            XCTAssertFalse(dto.alertPolicy.alertOnNewBreach)
        })

        // Update policy via PATCH /scheduled-scans/:id.
        struct UpdateReq: Content {
            let interval: String?
            let alertPolicy: ScheduledScanController.PolicyPatch?
        }
        try await app.test(.PATCH, "/scheduled-scans/\(scheduleID)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(UpdateReq(
                interval: "weekly",
                alertPolicy: .init(
                    minRiskScore: 55,
                    clearMinRiskScore: nil,
                    alertOnNewPort: nil,
                    alertOnNewCVE: nil,
                    alertOnNewBreach: true,
                    alertOnAnyNew: false
                )
            ), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let dto = try res.content.decode(ScheduledScanDTO.self)
            XCTAssertEqual(dto.interval, "weekly")
            XCTAssertEqual(dto.alertPolicy.minRiskScore, 55)
            XCTAssertTrue(dto.alertPolicy.alertOnNewBreach)
        })

        // Reject out-of-range minRiskScore.
        try await app.test(.PATCH, "/scheduled-scans/\(scheduleID)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: cookie)
            try req.content.encode(UpdateReq(
                interval: nil,
                alertPolicy: .init(
                    minRiskScore: 150,
                    clearMinRiskScore: nil,
                    alertOnNewPort: nil,
                    alertOnNewCVE: nil,
                    alertOnNewBreach: nil,
                    alertOnAnyNew: nil
                )
            ), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .badRequest)
        })

        // Pure policy evaluation checks.
        let strict = ScheduledScan.AlertPolicy(
            minRiskScore: 70,
            alertOnNewPort: true,
            alertOnNewCVE: true,
            alertOnNewBreach: true,
            alertOnAnyNew: false
        )
        XCTAssertFalse(strict.shouldAlert(
            riskScore: 30, newResultsCount: 2, newPortsCount: 0, newCVEsCount: 0, newBreachesCount: 0, newUrgentFixesCount: 0
        ))
        XCTAssertTrue(strict.shouldAlert(
            riskScore: 72, newResultsCount: 1, newPortsCount: 0, newCVEsCount: 0, newBreachesCount: 0, newUrgentFixesCount: 0
        ))
        XCTAssertTrue(strict.shouldAlert(
            riskScore: 20, newResultsCount: 1, newPortsCount: 1, newCVEsCount: 0, newBreachesCount: 0, newUrgentFixesCount: 0
        ))
        XCTAssertTrue(strict.shouldAlert(
            riskScore: 20, newResultsCount: 1, newPortsCount: 0, newCVEsCount: 0, newBreachesCount: 1, newUrgentFixesCount: 0
        ))
    }

    // MARK: - 3. Finding Triage, Risk Acceptance & SARIF 2.1.0 Export

    func testFindingDecisionTriageSARIFSuppressionsAndAsyncJob() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let ownerCookie = try await registerSession(app, username: "triageowner")
        let otherCookie = try await registerSession(app, username: "otheruser")

        let fetchedOwner = try await User.query(on: app.db).filter(\.$username == "triageowner").first()
        let owner = try XCTUnwrap(fetchedOwner)
        let ownerID = try owner.requireID()

        let scan = Scan(input: "triage.example")
        scan.$user.id = ownerID
        scan.status = .completed
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try scan.requireID()

        try await App.Result(
            scanID: scanID,
            source: "MailSecurity",
            type: "email_auth_dmarc_missing",
            confidenceScore: 0.9,
            rawData: "triage.example has NO DMARC record",
            metadata: try metaJSON(["domain": "triage.example", "enforced": "no"])
        ).save(on: app.db)
        try await App.Result(
            scanID: scanID,
            source: "XposedOrNot",
            type: "data_breach",
            confidenceScore: 0.95,
            rawData: "Address appeared in SampleLeak 2026",
            metadata: try metaJSON(["breachCount": "1", "dataClasses": "Passwords"])
        ).save(on: app.db)

        // Upsert accepted_risk decision with encrypted note & 90-day snooze.
        var decisionID = ""
        try await app.test(.PUT, "/scans/\(scanID.uuidString)/decisions", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: ownerCookie)
            try req.content.encode(FindingDecisionController.UpsertBody(
                fingerprint: "dmarc:triage.example",
                status: "accepted_risk",
                note: "Parked marketing domain — no outbound mail",
                expiresInDays: 90
            ), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let dto = try res.content.decode(FindingDecisionDTO.self)
            decisionID = dto.id
            XCTAssertEqual(dto.status, "accepted_risk")
            XCTAssertEqual(dto.note, "Parked marketing domain — no outbound mail")
            XCTAssertTrue(dto.active)
            XCTAssertNotNil(dto.expiresAt)
        })

        // Cross-account isolation: other user gets 404.
        try await app.test(.GET, "/scans/\(scanID.uuidString)/decisions", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Cookie", value: otherCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .notFound)
        })
        try await app.test(.DELETE, "/findings/decisions/\(decisionID)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: otherCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .notFound)
        })

        // Remediation attaches owner's active decision, and suppression set matches.
        try await app.test(.GET, "/scans/\(scanID.uuidString)/remediation", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Cookie", value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let fixes = try res.content.decode([Remediation.Fix].self)
            let dmarcFix = try XCTUnwrap(fixes.first { $0.id == "dmarc:triage.example" })
            XCTAssertEqual(dmarcFix.decision?.status, "accepted_risk")
            XCTAssertEqual(dmarcFix.decision?.note, "Parked marketing domain — no outbound mail")
        })
        let suppressed = try await FindingDecisionController.suppressedFingerprints(
            for: ownerID, target: "triage.example", on: app.db
        )
        XCTAssertTrue(suppressed.contains("dmarc:triage.example"))

        // Sync SARIF 2.1.0 export emits schema 2.1.0, breach rule, and external suppression.
        try await app.test(.GET, "/export/\(scanID.uuidString)/sarif", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Cookie", value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.headers.contentType?.serialize().contains("application/sarif+json") == true)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(res.body.string.utf8)) as? [String: Any])
            XCTAssertEqual(json["version"] as? String, "2.1.0")
            let runs = try XCTUnwrap(json["runs"] as? [[String: Any]])
            let results = try XCTUnwrap(runs.first?["results"] as? [[String: Any]])
            XCTAssertTrue(results.contains { ($0["ruleId"] as? String) == "dft/data-breach" })
            let dmarcResult = try XCTUnwrap(results.first { ($0["ruleId"] as? String) == "dft/dmarc" })
            let suppressions = try XCTUnwrap(dmarcResult["suppressions"] as? [[String: Any]])
            XCTAssertEqual(suppressions.first?["kind"] as? String, "external")
            XCTAssertEqual(suppressions.first?["justification"] as? String, "Parked marketing domain — no outbound mail")
        })

        // Async ExportArtifactBuilder builds a valid .sarif artifact.
        let built = try await ExportArtifactBuilder.build(
            jobID: UUID(),
            scanID: scanID,
            format: .sarif,
            app: app,
            configuration: try ExportJobConfiguration.fromEnvironment(),
            progress: { _, _ in }
        )
        XCTAssertEqual(built.manifest.format, .sarif)
        XCTAssertTrue(built.manifest.filename.hasSuffix(".sarif.json"))
        let asyncSarif = try XCTUnwrap(JSONSerialization.jsonObject(with: built.data) as? [String: Any])
        XCTAssertEqual(asyncSarif["version"] as? String, "2.1.0")

        // Delete decision clears suppression.
        try await app.test(.DELETE, "/findings/decisions/\(decisionID)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .noContent)
        })
        let afterDelete = try await FindingDecisionController.suppressedFingerprints(
            for: ownerID, target: "triage.example", on: app.db
        )
        XCTAssertTrue(afterDelete.isEmpty)
    }

    // MARK: - 4. Passive OSINT Plugins (Cloud/Edge Stack, BIMI/DANE, BGP/RPKI)

    func testPhase3PassiveOSINTPluginsAndRemediation() throws {
        // Cloud & Edge Stack
        let stack = CloudInfraAnalyzer.detect(
            ns: ["ada.ns.cloudflare.com.", "ns-123.awsdns-01.com."],
            cnames: ["d111111abcdef8.cloudfront.net.", "cname.vercel-dns.com."],
            txt: ["okta-verification=abc123", "resend-domain-verification=xyz"]
        )
        let providers = Set(stack.map(\.provider))
        XCTAssertTrue(providers.contains("Cloudflare"))
        XCTAssertTrue(providers.contains("AWS Route 53"))
        XCTAssertTrue(providers.contains("AWS CloudFront"))
        XCTAssertTrue(providers.contains("Vercel"))
        XCTAssertTrue(providers.contains("Okta"))
        XCTAssertTrue(providers.contains("Resend"))

        // BIMI & DANE TLSA
        let bimiDane = BIMIDaneAnalyzer.parse(
            bimiRecords: ["v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"],
            mxTLSAMap: ["mail.example.com": ["3 1 1 deadbeef"]]
        )
        XCTAssertEqual(bimiDane.bimiLogoURL, "https://example.com/logo.svg")
        XCTAssertEqual(bimiDane.bimiAuthorityURL, "https://example.com/vmc.pem")
        XCTAssertEqual(bimiDane.daneHosts, ["mail.example.com"])
        let bimiResults = BIMIDaneAnalyzer.results(domain: "example.com", source: "BIMI & DANE TLSA", parsed: bimiDane)
        XCTAssertEqual(Set(bimiResults.map(\.type)), ["email_auth_bimi", "email_auth_dane"])

        // BGP & RPKI Validation
        let netInfo = Data(#"{"data":{"prefix":"198.51.100.0/24","asns":["64512"]}}"#.utf8)
        let parsedNet = try XCTUnwrap(BGPRPKIPlugin.parseNetworkInfo(netInfo))
        XCTAssertEqual(parsedNet.prefix, "198.51.100.0/24")
        XCTAssertEqual(parsedNet.asn, "64512")

        let invalidBody = Data(#"{"data":{"status":"invalid_asn","validating_roas":[{"max_length":24}]}}"#.utf8)
        let invalidResult = try XCTUnwrap(
            BGPRPKIPlugin.evaluate(ip: "198.51.100.7", prefix: "198.51.100.0/24", asn: "64512", rpkiBody: invalidBody)
        )
        XCTAssertEqual(invalidResult.type, "rpki_invalid")
        XCTAssertEqual(RiskScorer.category(for: invalidResult.type), .threat)

        let fixes = Remediation.fixes(for: [
            Remediation.Input(
                type: invalidResult.type,
                metadata: invalidResult.metadata ?? [:],
                rawData: invalidResult.rawData
            )
        ])
        XCTAssertEqual(fixes.first?.id, "rpki:198.51.100.0/24")
        XCTAssertEqual(fixes.first?.priority, .high)

        let validBody = Data(#"{"data":{"status":"valid","validating_roas":[{"max_length":24}]}}"#.utf8)
        let validResult = try XCTUnwrap(
            BGPRPKIPlugin.evaluate(ip: "198.51.100.7", prefix: "198.51.100.0/24", asn: "64512", rpkiBody: validBody)
        )
        XCTAssertEqual(validResult.type, "rpki_valid")
        XCTAssertEqual(RiskScorer.category(for: validResult.type), .noise)
    }

    // MARK: - 5. Executive Share Snapshots, Burn-After-Reading & Board Sharing

    func testExecutiveShareBurnAfterReadingAndBoardSharing() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }
        let ownerCookie = try await registerSession(app, username: "shareowner")
        let otherCookie = try await registerSession(app, username: "sharestranger")

        let fetchedOwner = try await User.query(on: app.db).filter(\.$username == "shareowner").first()
        let ownerID = try XCTUnwrap(fetchedOwner).requireID()

        let scan = Scan(input: "exec-share.example")
        scan.$user.id = ownerID
        scan.status = .completed
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try scan.requireID()

        try await App.Result(
            scanID: scanID,
            source: "MailSecurity",
            type: "email_auth_dmarc_missing",
            confidenceScore: 0.9,
            rawData: "exec-share.example has NO DMARC record",
            metadata: try metaJSON(["domain": "exec-share.example", "enforced": "no"])
        ).save(on: app.db)

        // Create burn-after-reading share (maxViews: 1).
        var scanToken = ""
        try await app.test(.POST, "/scans/\(scanID.uuidString)/share", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: ownerCookie)
            try req.content.encode(ShareController.CreateShareRequest(
                expiresIn: 3600, password: nil, maxViews: 1
            ), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let created = try res.content.decode(ShareController.ShareResponse.self)
            XCTAssertEqual(created.maxViews, 1)
            scanToken = created.token
        })

        // 1st view succeeds with Executive Snapshot (dossier + fixes + riskFactors) and remainingViews == 0.
        try await app.test(.POST, "/share", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(ShareController.ShareAccessRequest(token: scanToken, password: nil), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let report = try res.content.decode(ShareController.SharedReportResponse.self)
            XCTAssertEqual(report.viewCount, 1)
            XCTAssertEqual(report.maxViews, 1)
            XCTAssertEqual(report.remainingViews, 0)
            XCTAssertFalse(report.fixes.isEmpty)
            XCTAssertEqual(report.fixes.first?.id, "dmarc:exec-share.example")
        })

        // 2nd view is burned -> 410 Gone.
        try await app.test(.POST, "/share", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(ShareController.ShareAccessRequest(token: scanToken, password: nil), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .gone)
        })

        // Create an Investigation Board and share it with password + maxViews: 2.
        let board = Investigation(
            userID: ownerID,
            name: "Incident 42 Graph",
            data: #"{"nodes":[{"id":"domain:exec-share.example","label":"exec-share.example","etype":"domain"}],"edges":[]}"#
        )
        try await board.save(on: app.db)
        let boardID = try board.requireID()

        var boardShareID = ""
        var boardToken = ""
        try await app.test(.POST, "/investigations/\(boardID.uuidString)/share", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: ownerCookie)
            try req.content.encode(ShareController.CreateShareRequest(
                expiresIn: 3600, password: "BoardSecret#2026", maxViews: 2
            ), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let created = try res.content.decode(ShareController.ShareResponse.self)
            XCTAssertTrue(created.url.contains("/share#board:"))
            XCTAssertEqual(created.maxViews, 2)
            boardShareID = created.id
            boardToken = created.token
        })

        // Missing password -> 401.
        try await app.test(.POST, "/share/board", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(ShareController.ShareAccessRequest(token: boardToken, password: nil), as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .unauthorized)
        })

        // Valid password view 1 & view 2 succeed; view 3 returns 410 Gone.
        for expectedView in 1...2 {
            try await app.test(.POST, "/share/board", beforeRequest: { req async throws in
                req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
                try req.content.encode(
                    ShareController.ShareAccessRequest(token: boardToken, password: "BoardSecret#2026"),
                    as: .json
                )
            }, afterResponse: { res async throws in
                XCTAssertEqual(res.status, .ok)
                let body = try res.content.decode(ShareController.SharedBoardResponse.self)
                XCTAssertEqual(body.name, "Incident 42 Graph")
                XCTAssertEqual(body.viewCount, expectedView)
                XCTAssertEqual(body.remainingViews, 2 - expectedView)
            })
        }
        try await app.test(.POST, "/share/board", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(
                ShareController.ShareAccessRequest(token: boardToken, password: "BoardSecret#2026"),
                as: .json
            )
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .gone)
        })

        // Stranger cannot revoke owner's board share -> 404; owner succeeds -> 204.
        try await app.test(.DELETE, "/investigation-shares/\(boardShareID)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: otherCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .notFound)
        })
        try await app.test(.DELETE, "/investigation-shares/\(boardShareID)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            req.headers.replaceOrAdd(name: "Cookie", value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .noContent)
        })
    }
}

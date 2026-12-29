import Fluent
import FluentSQLiteDriver
import Foundation
import NIOConcurrencyHelpers
import SQLKit
import XCTest
import XCTVapor
@testable import App

/// Regression tests for the December 2026 audit: request limits, stream slots,
/// retention, session lookup, schedules, preflight disclosure and badge grades.
final class SecurityHardeningTests: XCTestCase {
    private func makeTestApp() async throws -> Application {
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

    private func register(_ app: Application, _ username: String) async throws -> (cookie: String, userID: UUID) {
        var cookie = ""
        try await app.test(.POST, "/auth/register", beforeRequest: { req async throws in
            try req.content.encode([
                "username": username, "email": "\(username)@example.test", "password": "Xk9mQ2vLp7wZ",
            ], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            cookie = res.headers.first(name: "set-cookie")?.split(separator: ";").first.map(String.init) ?? ""
        })
        let user = try await User.query(on: app.db).filter(\.$username == username).first()
        return (cookie, try XCTUnwrap(user?.id))
    }

    // MARK: - Request limits

    func testRateLimitKeyCoversAWholeIPv6Subscriber() {
        XCTAssertEqual(ClientIPResolver.rateLimitKey("198.51.100.7"), "198.51.100.7")
        XCTAssertEqual(ClientIPResolver.rateLimitKey("::ffff:198.51.100.7"), "198.51.100.7")
        XCTAssertEqual(ClientIPResolver.rateLimitKey("2001:db8:1:2::1"),
                       ClientIPResolver.rateLimitKey("2001:db8:1:2:ffff:abcd:0:9"))
        XCTAssertNotEqual(ClientIPResolver.rateLimitKey("2001:db8:1:2::1"),
                          ClientIPResolver.rateLimitKey("2001:db8:1:3::1"))
        XCTAssertEqual(ClientIPResolver.rateLimitKey("2001:db8::1"),
                       ClientIPResolver.rateLimitKey("2001:db8:0:0:5::1"))
        XCTAssertEqual(ClientIPResolver.rateLimitKey("unknown"), "unknown")
    }

    func testLimitersCountAnIPv6NetworkOnceAndSayWhenToRetry() async throws {
        let app = try await makeTestApp()
        app.grouped(ScanRateLimiter(anonMax: 2, authedMax: 2, windowSeconds: 60))
            .get("_test", "scan") { _ in HTTPStatus.ok }
        app.grouped(AuthRateLimiter(maxAttempts: 2, windowSeconds: 60))
            .get("_test", "auth") { _ in HTTPStatus.ok }

        for path in ["/_test/scan", "/_test/auth"] {
            var statuses: [HTTPStatus] = []
            for host in ["1", "2", "3"] {
                try await app.test(.GET, path, beforeRequest: { req in
                    req.headers.replaceOrAdd(name: "X-Real-IP", value: "2001:db8:1:1::\(host)")
                }, afterResponse: { res in
                    statuses.append(res.status)
                    if res.status == .tooManyRequests {
                        let wait = res.headers.first(name: "Retry-After").flatMap(Int.init) ?? 0
                        XCTAssertTrue((1...60).contains(wait))
                    }
                })
            }
            XCTAssertEqual(statuses, [.ok, .ok, .tooManyRequests], path)
        }
    }

    func testAnonymousFloodCannotLockSignedInUsersOut() async throws {
        let app = try await makeTestApp()
        let account = try await register(app, "flood-victim")
        app.grouped(ScanRateLimiter(anonMax: 5, authedMax: 5, windowSeconds: 60, maxTrackedKeys: 1))
            .get("_test", "flood") { _ in HTTPStatus.ok }
        for (address, expected) in [("198.51.100.1", HTTPStatus.ok), ("198.51.100.2", .tooManyRequests)] {
            try await app.test(.GET, "/_test/flood", beforeRequest: { req in
                req.headers.replaceOrAdd(name: "X-Real-IP", value: address)
            }, afterResponse: { res in XCTAssertEqual(res.status, expected) })
        }
        try await app.test(.GET, "/_test/flood", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: account.cookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
    }

    func testAccountOnlyRoutesAskSignedOutVisitorsToSignIn() async throws {
        let app = try await makeTestApp()
        for path in ["/targets", "/correlations"] {
            try await app.test(.GET, path, afterResponse: { res in
                XCTAssertEqual(res.status, .unauthorized, path)
                XCTAssertNil(res.headers.first(name: "Retry-After"), path)
            })
        }
    }

    // MARK: - Result streams

    func testStreamSlotsBoundEachClientAndTheTotal() throws {
        let slots = StreamSlots(total: 3, perClient: 2)
        let first = try XCTUnwrap(slots.acquire(for: "a"))
        let second = try XCTUnwrap(slots.acquire(for: "a"))
        XCTAssertNil(slots.acquire(for: "a"), "one client cannot take more than its share")
        let third = try XCTUnwrap(slots.acquire(for: "b"))
        XCTAssertNil(slots.acquire(for: "c"), "the total still holds")

        first.end()
        first.end()
        XCTAssertEqual(slots.activeCount, 2, "ending twice gives back one slot")
        var dropped = slots.acquire(for: "c")
        XCTAssertNotNil(dropped)
        dropped = nil
        XCTAssertEqual(slots.activeCount, 2, "a lease nobody ends is returned when it goes away")
        withExtendedLifetime((second, third)) {}
    }

    func testHeadRequestsDoNotUseUpTheResultStreams() async throws {
        let app = try await makeTestApp()
        let scan = Scan(input: "head-stream", status: .completed)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try scan.requireID()

        // Over a real socket: the in-memory tester would run the body even for HEAD.
        let server = try app.testable(method: .running(hostname: "127.0.0.1", port: 0))
        for _ in 0..<10 {
            try await server.test(.HEAD, "/stream/\(scanID)", afterResponse: { res async in
                XCTAssertEqual(res.status, .ok)
            })
        }
        try await server.test(.GET, "/stream/\(scanID)", afterResponse: { res async in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("event: done"))
        })
    }

    // MARK: - Sessions, retention and schedules

    func testSessionsAreFoundByAccount() async throws {
        let app = try await makeTestApp()
        let mine = try await register(app, "session-owner")
        let other = try await register(app, "session-other")
        for (name, expected) in [("session-owner", mine.userID), ("session-other", other.userID)] {
            let sessions = try await SessionSecurity.activeSessions(
                for: expected, currentSessionKey: nil, on: app.db)
            XCTAssertEqual(sessions.count, 1, name)
        }
        let revoked = try await SessionSecurity.revokeOtherSessions(
            for: mine.userID, keeping: nil, on: app.db)
        XCTAssertEqual(revoked, 1)
        let left = try await SessionSecurity.activeSessions(
            for: other.userID, currentSessionKey: nil, on: app.db)
        XCTAssertEqual(left.count, 1, "someone else's session is untouched")
    }

    func testRetentionRunsSoonAfterBoot() async throws {
        let app = try await makeTestApp()
        let old = Scan(input: "expired-anonymous", status: .completed)
        try await old.save(on: app.db)
        old.createdAt = Date().addingTimeInterval(-31 * 86_400)
        try await old.save(on: app.db)
        let recent = Scan(input: "recent-anonymous", status: .completed)
        try await recent.save(on: app.db)

        try ScanCleanupLifecycle(initialDelay: .milliseconds(1), interval: .seconds(3600)).didBoot(app)
        var remaining = 2
        for _ in 0..<100 where remaining == 2 {
            try await Task.sleep(for: .milliseconds(20))
            remaining = try await Scan.query(on: app.db).count()
        }
        let left = try await Scan.query(on: app.db).all().map(\.id)
        XCTAssertEqual(left, [recent.id])
    }

    func testChangingAnIntervalMovesTheNextRun() async throws {
        let app = try await makeTestApp()
        let account = try await register(app, "interval-owner")
        let lastRun = Date().addingTimeInterval(-3600)
        let schedule = ScheduledScan(userID: account.userID, input: "interval-owner@example.test",
                                     interval: .weekly, nextRunAt: lastRun.addingTimeInterval(7 * 86_400))
        schedule.lastRunAt = lastRun
        try await schedule.save(on: app.db)

        for (interval, days) in [("daily", 1.0), ("weekly", 7.0)] {
            try await app.test(.PATCH, "/scheduled-scans/\(schedule.requireID())", beforeRequest: { req async throws in
                req.headers.replaceOrAdd(name: .cookie, value: account.cookie)
                try req.content.encode(["interval": interval], as: .json)
            }, afterResponse: { res async throws in
                XCTAssertEqual(res.status, .ok)
                let next = try res.content.decode(ScheduledScanDTO.self).nextRunAt
                XCTAssertEqual(next, lastRun.timeIntervalSince1970 + days * 86_400, accuracy: 2, interval)
            })
        }
    }

    // MARK: - Preflight

    func testPreflightNamesOnlyTheCallersOwnScans() async throws {
        let app = try await makeTestApp()
        let account = try await register(app, "preflight-owner")
        let anonymous = Scan(input: "someone.else", status: .completed)
        try await anonymous.save(on: app.db)
        let owned = Scan(input: "my.own.scan", status: .completed, userID: account.userID)
        try await owned.save(on: app.db)

        func preflight(_ input: String, cookie: String?) async throws -> ScanPreflightResponse {
            var decoded: ScanPreflightResponse?
            try await app.test(.POST, "/scan/preflight", beforeRequest: { req async throws in
                if let cookie { req.headers.replaceOrAdd(name: .cookie, value: cookie) }
                try req.content.encode(["input": input], as: .json)
            }, afterResponse: { res async throws in
                XCTAssertEqual(res.status, .ok)
                decoded = try res.content.decode(ScanPreflightResponse.self)
            })
            return try XCTUnwrap(decoded)
        }

        let signedOut = try await preflight("someone.else", cookie: nil)
        XCTAssertFalse(signedOut.cachedScanAvailable, "another visitor's scan must not show")
        XCTAssertNil(signedOut.cachedScanID)
        XCTAssertNil(signedOut.cachedAt)
        let signedIn = try await preflight("my.own.scan", cookie: account.cookie)
        XCTAssertEqual(signedIn.cachedScanID, owned.id)
    }

    // MARK: - Posture badge

    private func answers(
        _ records: [String: [String]], failing: Set<String> = [], status: Int = 0
    ) -> DomainPostureBadge.Lookup {
        { name, type in
            let key = "\(type) \(name)"
            guard !failing.contains(key) else { return nil }
            return .init(status: status, records: records[key] ?? [])
        }
    }

    func testAnUnreachableResolverIsNotAFailingGrade() async throws {
        let app = try await makeTestApp()
        let domain = "outage.example.com"
        let published = ["TXT \(domain)": ["v=spf1 -all"], "TXT _dmarc.\(domain)": ["v=DMARC1; p=reject"]]

        let outage = await DomainPostureBadge.fetchSignals(
            for: domain, on: app, lookup: answers(published, failing: ["CAA \(domain)"]))
        XCTAssertEqual(outage, .unavailable)

        // Nothing was cached, so the next request gets the real answer.
        let recovered = await DomainPostureBadge.fetchSignals(
            for: domain, on: app, lookup: answers(published))
        guard case .assessed(let signals) = recovered else { return XCTFail("\(recovered)") }
        XCTAssertEqual(signals.spf, "v=spf1 -all")
        XCTAssertEqual(signals.dmarc, "v=DMARC1; p=reject")

        // That answer is cached: a later outage no longer matters.
        let cached = await DomainPostureBadge.fetchSignals(
            for: domain, on: app, lookup: { _, _ in nil })
        XCTAssertEqual(cached, recovered)
    }

    func testAMissingDomainGetsNoGrade() async throws {
        let app = try await makeTestApp()
        let missing = await DomainPostureBadge.fetchSignals(
            for: "missing.example.com", on: app, lookup: answers([:], status: 3))
        XCTAssertEqual(missing, .noSuchDomain)
        let broken = await DomainPostureBadge.fetchSignals(
            for: "broken.example.com", on: app, lookup: answers([:], status: 2))
        XCTAssertEqual(broken, .unavailable)
        XCTAssertTrue(DomainPostureBadge.renderUngradedSVG("no such domain").contains("no such domain"))
    }
}

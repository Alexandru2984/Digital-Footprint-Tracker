import Fluent
import FluentSQLiteDriver
import Foundation
import XCTest
import XCTVapor
@testable import App

final class Phase4GrowthTests: XCTestCase {
    private func makeTestApp() async throws -> Application {
        let app = try await Application.make(.testing)
        app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)
        app.middleware.use(NoCacheMiddleware(), at: .beginning)
        app.middleware.use(SensitiveFieldFailureMiddleware())
        app.sessions.use(.fluent)
        app.middleware.use(app.sessions.middleware)
        app.middleware.use(SessionSecurityMiddleware())
        app.middleware.use(APIKeyMiddleware())
        app.middleware.use(APIKeyScopeMiddleware())
        app.middleware.use(CSRFMiddleware())
        AppMigrations.register(on: app.migrations)
        try await app.autoMigrate()
        try routes(app)
        return app
    }

    func testDomainPostureBadgeNormalizationAndScoring() {
        XCTAssertEqual(DomainPostureBadge.normalizeDomain("Example.COM.svg"), "example.com")
        XCTAssertEqual(DomainPostureBadge.normalizeDomain("sub.example.org."), "sub.example.org")
        XCTAssertNil(DomainPostureBadge.normalizeDomain("127.0.0.1"))
        XCTAssertNil(DomainPostureBadge.normalizeDomain("localhost"))
        XCTAssertNil(DomainPostureBadge.normalizeDomain("printer.local"))
        XCTAssertNil(DomainPostureBadge.normalizeDomain("secret.internal.svg"))
        XCTAssertNil(DomainPostureBadge.normalizeDomain("../etc/passwd"))
        XCTAssertNil(DomainPostureBadge.normalizeDomain("-bad.example.com"))
        XCTAssertNil(DomainPostureBadge.normalizeDomain("singlelabel"))

        let maxPosture = DomainPostureBadge.evaluate(.init(
            spf: "v=spf1 include:_spf.example.com -all",
            dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
            dnssec: true,
            hasCAA: true,
            hasMTASTS: true,
            hasBIMI: true,
            hasDANE: true
        ))
        XCTAssertEqual(maxPosture.score, 100)
        XCTAssertEqual(maxPosture.grade, .aPlus)
        XCTAssertEqual(maxPosture.checksPassed, 7)

        let baseline = DomainPostureBadge.evaluate(.init(
            spf: "v=spf1 ~all",
            dmarc: "v=DMARC1; p=quarantine",
            dnssec: true,
            hasCAA: true,
            hasMTASTS: true,
            hasBIMI: false,
            hasDANE: false
        ))
        XCTAssertEqual(baseline.score, 65)
        XCTAssertEqual(baseline.grade, .gradeB)

        let empty = DomainPostureBadge.evaluate(.init())
        XCTAssertEqual(empty.score, 0)
        XCTAssertEqual(empty.grade, .gradeF)

        let svg = DomainPostureBadge.renderSVG(maxPosture)
        XCTAssertTrue(svg.contains("<svg "))
        XCTAssertTrue(svg.contains("A+"))
        XCTAssertTrue(svg.contains("100/100"))
        XCTAssertFalse(svg.contains("<script"))

        // Subdomains inherit DMARC (with sp= override), DNSSEC, and CAA from
        // their parent zone per RFC 7489 / 4035 / 8659, but never SPF.
        let inherited = DomainPostureBadge.mergeParentFallback(
            direct: .init(),
            parent: .init(
                spf: "v=spf1 -all",
                dmarc: "v=DMARC1; p=none; sp=reject",
                dnssec: true,
                hasCAA: true,
                hasMTASTS: true,
                hasBIMI: true,
                hasDANE: true
            )
        )
        XCTAssertNil(inherited.spf)
        XCTAssertFalse(inherited.hasMTASTS)
        XCTAssertFalse(inherited.hasBIMI)
        XCTAssertFalse(inherited.hasDANE)
        XCTAssertTrue(inherited.dnssec)
        XCTAssertTrue(inherited.hasCAA)
        let inheritedScore = DomainPostureBadge.evaluate(inherited)
        XCTAssertEqual(inheritedScore.score, 50)
        XCTAssertEqual(inheritedScore.grade, .gradeC)
    }

    func testBadgeEndpointServesCachedSVGWithHardenedHeadersAndRejectsInvalidDomains() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let cachedSignals = DomainPostureBadge.Signals(
            spf: "v=spf1 -all",
            dmarc: "v=DMARC1; p=reject",
            dnssec: true,
            hasCAA: true,
            hasMTASTS: true,
            hasBIMI: true,
            hasDANE: false
        )
        let cachedEntry = try XCTUnwrap(DomainPostureBadge.encodeCachedSignals(cachedSignals))
        await PluginCacheStore.store(
            pluginName: DomainPostureBadge.cachePluginName,
            input: "badge-demo.example.com",
            results: [cachedEntry],
            ttl: 3600,
            on: app.db,
            logger: app.logger
        )

        try await app.test(.GET, "/badge/badge-demo.example.com.svg", afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertEqual(res.headers.first(name: .contentType), "image/svg+xml; charset=utf-8")
            XCTAssertEqual(res.headers.first(name: "X-Content-Type-Options"), "nosniff")
            XCTAssertEqual(res.headers.first(name: "X-Robots-Tag"), "noindex, nofollow")
            XCTAssertTrue(res.headers.first(name: .contentSecurityPolicy)?.contains("default-src 'none'") == true)
            XCTAssertTrue(res.headers.first(name: .cacheControl)?.contains("public, max-age=3600") == true)
            XCTAssertTrue(res.body.string.contains("A+"))
            XCTAssertTrue(res.body.string.contains("90/100"))
            XCTAssertFalse(res.body.string.contains("badge-demo.example.com"))
        })

        for invalid in ["localhost", "192.168.1.1", "router.local.svg", "bad_domain!.com"] {
            try await app.test(.GET, "/badge/\(invalid)", afterResponse: { res async throws in
                XCTAssertEqual(res.status, .badRequest, "Expected 400 for \(invalid)")
            })
        }
    }
}

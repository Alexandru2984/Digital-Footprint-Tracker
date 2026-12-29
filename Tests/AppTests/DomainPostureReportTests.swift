import XCTest
import XCTVapor
@testable import App

final class DomainPostureReportTests: XCTestCase {
    private typealias Signals = DomainPostureBadge.Signals

    private func check(_ id: String, _ signals: Signals, domain: String = "example.com") throws -> DomainPostureReport.Check {
        try XCTUnwrap(DomainPostureReport(domain: domain, signals: signals).checks.first { $0.id == id })
    }

    func testEveryWeakRecordComesWithItsStrongerVersion() throws {
        let soft = try check("spf", .init(spf: "v=spf1 include:_spf.google.com ~all"))
        XCTAssertEqual(soft.verdict, "soft_fail")
        XCTAssertEqual(soft.fix?.value, "v=spf1 include:_spf.google.com -all")
        XCTAssertEqual(try check("spf", .init(spf: "v=spf1 +all")).status, .fail)
        XCTAssertNil(try check("spf", .init(spf: "v=spf1 -all")).fix)

        let missing = try check("spf", .init(mailHosts: ["aspmx.l.google.com"]))
        XCTAssertEqual(missing.fix?.value, "v=spf1 include:_spf.google.com -all", "the sender is known from the MX")
        XCTAssertEqual(try check("spf", .init(mailHosts: ["mail.example.com"])).fix?.value, "v=spf1 mx -all")
        XCTAssertEqual(try check("spf", .init(mailHosts: ["notgoogle.com"])).fix?.value, "v=spf1 mx -all")

        let monitoring = try check("dmarc", .init(dmarc: "v=DMARC1; p=none; rua=mailto:a@example.com; sp=none"))
        XCTAssertEqual(monitoring.status, .warn)
        XCTAssertEqual(monitoring.fix?.value, "v=DMARC1; p=quarantine; rua=mailto:a@example.com; sp=none")
        XCTAssertEqual(try check("dmarc", .init(dmarc: "v=DMARC1; p=quarantine")).fix?.value, "v=DMARC1; p=reject")
        XCTAssertNil(try check("dmarc", .init(dmarc: "v=DMARC1; p=reject")).fix)
        XCTAssertEqual(
            try check("dmarc", .init(dmarc: "v=DMARC1; p=none", dmarcInheritedFrom: "example.com"),
                      domain: "a.example.com").fix?.name,
            "_dmarc.example.com", "an inherited policy is changed where it is published")

        let sts = try check("mta_sts", .init(mailHosts: ["mx1.example.com", "mx2.example.com"]))
        XCTAssertEqual(sts.fix?.name, "_mta-sts.example.com")
        XCTAssertTrue(sts.fix?.file?.contains("mode: testing\nmx: mx1.example.com\nmx: mx2.example.com") == true)
    }

    func testADomainWithoutMailIsNotMarkedDownForMailControls() throws {
        let parked = Signals(spf: "v=spf1 -all", dmarc: "v=DMARC1; p=reject", dnssec: true, hasCAA: true, mailHosts: [])
        let report = DomainPostureReport(domain: "example.com", signals: parked)
        XCTAssertEqual(report.score, 100)
        XCTAssertEqual(report.receivesMail, false)
        XCTAssertEqual(report.checks.filter { $0.status == .notApplicable }.map(\.id), ["mta_sts", "dane", "bimi", "tls_rpt"])
        let bare = try check("dmarc", .init(mailHosts: []))
        XCTAssertEqual(bare.fix?.value, "v=DMARC1; p=reject;")
        XCTAssertEqual(DomainPostureBadge.mailHosts(from: ["0 ."]), [], "a null MX takes no mail")
        XCTAssertEqual(DomainPostureBadge.mailHosts(from: ["20 b.example.com.", "10 A.example.com."]),
                       ["a.example.com", "b.example.com"])
    }

    func testSPFIsReadFromItsAllTerm() {
        XCTAssertEqual(EmailAuth.spfAll("v=spf1 include:mail-all.example.com ~all"), .softFail)
        XCTAssertEqual(EmailAuth.spfAll("v=spf1 all"), .passAll)
        XCTAssertEqual(EmailAuth.spfAll("v=spf1 a mx"), .none)
        XCTAssertEqual(EmailAuth.spfRedirect("v=spf1 redirect=_spf.example.com"), "_spf.example.com")
        XCTAssertNil(EmailAuth.spfRedirect("v=spf1 redirect=_spf.example.com -all"), "`all` wins over a redirect")
        XCTAssertNil(EmailAuth.spfRedirect("v=spf1 redirect=http://169.254.169.254/"))
    }

    func testARedirectedSPFIsGradedByTheRecordItLeadsTo() async throws {
        let app = try await bootTestApp()
        let records = [
            "TXT redirect.example.com": ["v=spf1 redirect=_spf.example.com"],
            "TXT _spf.example.com": ["v=spf1 ip4:192.0.2.0/24 -all"],
            "MX redirect.example.com": ["10 mx.example.com."],
        ]
        let outcome = await DomainPostureBadge.fetchSignals(for: "redirect.example.com", on: app) { name, type in
            .init(status: 0, records: records["\(type) \(name)"] ?? [])
        }
        guard case .assessed(let signals) = outcome else { return XCTFail("\(outcome)") }
        let spf = try check("spf", signals)
        XCTAssertEqual(spf.verdict, "hard_fail")
        XCTAssertEqual(spf.record, "v=spf1 redirect=_spf.example.com")
        XCTAssertEqual(signals.mailHosts, ["mx.example.com"])
    }

    func testOneAssessmentPerDomainAndABoundOnAllOfThem() async throws {
        let flights = PostureFlights(limit: 1)
        let gate = AsyncStream<Void>.makeStream()
        let first = Task {
            await flights.outcome(for: "a.example") {
                for await _ in gate.stream { break }
                return .noSuchDomain
            }
        }
        try await Task.sleep(for: .milliseconds(50))
        let joined = Task { await flights.outcome(for: "a.example") { .unavailable } }
        let refused = await flights.outcome(for: "b.example") { .noSuchDomain }
        XCTAssertEqual(refused, .unavailable, "past the limit a caller is turned away, not queued")
        try await Task.sleep(for: .milliseconds(50))
        gate.continuation.yield()
        let (one, two) = await (first.value, joined.value)
        XCTAssertEqual(one, .noSuchDomain)
        XCTAssertEqual(two, .noSuchDomain, "a second caller shares the running assessment")
        let later = await flights.outcome(for: "b.example") { .noSuchDomain }
        XCTAssertEqual(later, .noSuchDomain, "a finished assessment frees its place")
    }

    func testThePostureEndpointExplainsTheBadge() async throws {
        let app = try await bootTestApp()
        let signals = Signals(spf: "v=spf1 -all", dmarc: "v=DMARC1; p=none", mailHosts: ["mx.example.com"])
        await PluginCacheStore.store(
            pluginName: DomainPostureBadge.cachePluginName, input: "report.example.com",
            results: [try XCTUnwrap(DomainPostureBadge.encodeCachedSignals(signals))],
            ttl: 3600, on: app.db, logger: app.logger)

        try await app.test(.GET, "/posture/Report.Example.com", afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let report = try res.content.decode(DomainPostureReport.self)
            XCTAssertEqual(report.domain, "report.example.com")
            XCTAssertEqual(report.score, DomainPostureBadge.evaluate(signals).score)
            XCTAssertEqual(report.checks.count, 8)
        })
        for invalid in ["localhost", "10.0.0.1", "a_b.example.com"] {
            try await app.test(.GET, "/posture/\(invalid)", afterResponse: { res in
                XCTAssertEqual(res.status, .badRequest, invalid)
            })
        }
    }

    func testPasswordRangePassesOnOnlyAPrefix() async throws {
        let app = try await Application.make(.testing)
        addTeardownBlock { try await app.asyncShutdown() }
        try app.register(collection: ToolsController { prefix, _ in
            prefix == "FFFFF" ? nil : Data("\(prefix):1".utf8)
        })
        for (prefix, status, body) in [
            ("5baa6", HTTPStatus.ok, "5BAA6:1"), ("FFFFF", .serviceUnavailable, nil),
            ("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", .badRequest, nil), ("../..", .badRequest, nil),
        ] as [(String, HTTPStatus, String?)] {
            try await app.test(.POST, "/tools/password-range", beforeRequest: { req async throws in
                try req.content.encode(["prefix": prefix], as: .json)
            }, afterResponse: { res async in
                XCTAssertEqual(res.status, status, prefix)
                if let body { XCTAssertEqual(res.body.string, body) }
            })
        }
    }

    /// Against the real resolver and password list: `LIVE_TOOLS=1 swift test --filter testLiveTools`.
    func testLiveToolsAnswer() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LIVE_TOOLS"] == "1")
        let app = try await bootTestApp()
        try await app.test(.GET, "/posture/cloudflare.com", afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let report = try res.content.decode(DomainPostureReport.self)
            XCTAssertEqual(report.checks.first { $0.id == "dnssec" }?.status, .pass)
            XCTAssertEqual(report.checks.first { $0.id == "dmarc" }?.status, .pass)
            XCTAssertFalse(report.mailHosts.isEmpty)
        })
        try await app.test(.GET, "/posture/no-such-name-7f3a9c.com", afterResponse: { res async in
            XCTAssertEqual(res.status, .notFound)
        })
        // SHA-1 of "password" is 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8.
        try await app.test(.POST, "/tools/password-range", beforeRequest: { req async throws in
            try req.content.encode(["prefix": "5BAA6"], as: .json)
        }, afterResponse: { res async in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("1E4C9B93F3F0682250B6CF8331B7EE68FD8:"))
        })
    }
}

import Foundation
import Vapor

/// Passive DNS-over-HTTPS security posture grader and SVG badge renderer.
///
/// Deliberately reads only public DNS records via `DoHResolver` (cached 24 h
/// in `PluginCacheStore`) and NEVER touches the `scans` table, so querying
/// `/api/badge/<domain>.svg` cannot reveal whether any user scanned a domain
/// or disclose private scan state. `DomainPostureReport` explains the grade.
enum DomainPostureBadge {
    static let cachePluginName = "domain_posture_badge_v3"
    static let cacheTTL: TimeInterval = 24 * 3600

    private static let disallowedTLDs: Set<String> = [
        "arpa", "corp", "home", "internal", "invalid", "lan",
        "local", "localhost", "onion", "private"
    ]

    struct Signals: Codable, Equatable, Sendable {
        var spf: String?
        var dmarc: String?
        var dnssec: Bool
        var hasCAA: Bool
        var hasMTASTS: Bool
        var hasBIMI: Bool
        var hasDANE: Bool
        /// Mail hosts, best first. Empty when the domain takes no mail, nil when
        /// that is not known.
        var mailHosts: [String]?
        var tlsReporting: Bool?
        /// The parent whose DMARC record applies, when the name has none itself.
        var dmarcInheritedFrom: String?
        /// The record an SPF `redirect=` leads to, which holds the policy.
        var spfRedirected: String?

        /// The record that decides the SPF policy.
        var effectiveSPF: String? { spfRedirected ?? spf }

        init(
            spf: String? = nil,
            dmarc: String? = nil,
            dnssec: Bool = false,
            hasCAA: Bool = false,
            hasMTASTS: Bool = false,
            hasBIMI: Bool = false,
            hasDANE: Bool = false,
            mailHosts: [String]? = nil,
            tlsReporting: Bool? = nil,
            dmarcInheritedFrom: String? = nil,
            spfRedirected: String? = nil
        ) {
            self.spf = spf
            self.dmarc = dmarc
            self.dnssec = dnssec
            self.hasCAA = hasCAA
            self.hasMTASTS = hasMTASTS
            self.hasBIMI = hasBIMI
            self.hasDANE = hasDANE
            self.mailHosts = mailHosts
            self.tlsReporting = tlsReporting
            self.dmarcInheritedFrom = dmarcInheritedFrom
            self.spfRedirected = spfRedirected
        }
    }

    enum Grade: String, Codable, Equatable, Sendable {
        case aPlus = "A+"
        case gradeA = "A"
        case gradeB = "B"
        case gradeC = "C"
        case gradeD = "D"
        case gradeF = "F"

        /// Accessible dark-enough background fills for `#ffffff` badge text.
        var colorHex: String {
            switch self {
            case .aPlus, .gradeA: return "#047857"
            case .gradeB: return "#0369a1"
            case .gradeC: return "#b45309"
            case .gradeD: return "#c2410c"
            case .gradeF: return "#b91c1c"
            }
        }
    }

    struct Assessment: Equatable, Sendable {
        let score: Int
        let grade: Grade
        let checksPassed: Int
        let checksTotal: Int
    }

    /// Normalizes a path parameter (`example.com` or `example.com.svg`) into a
    /// strict lowercase public DNS hostname. Rejects IPs, private/reserved
    /// TLDs, path segments, and malformed labels.
    /// Names of DNS records (`_spf.example.com`) may contain underscores.
    static func normalizeDomain(_ raw: String, allowingUnderscores: Bool = false) -> String? {
        var candidate = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if candidate.hasSuffix(".svg") {
            candidate = String(candidate.dropLast(4))
        }
        while candidate.hasSuffix(".") {
            candidate.removeLast()
        }
        guard !candidate.isEmpty, candidate.utf8.count <= 253 else { return nil }
        guard !candidate.contains("/") && !candidate.contains("\\") && !candidate.contains("..") else {
            return nil
        }

        let labels = candidate.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return nil }
        guard let tld = labels.last.map(String.init),
              tld.count >= 2,
              !disallowedTLDs.contains(tld),
              !tld.allSatisfy(\.isNumber) else {
            return nil
        }

        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return nil }
            guard let first = label.first, let last = label.last,
                  first != "-", last != "-" else {
                return nil
            }
            for scalar in label.unicodeScalars {
                let valid = (scalar.value >= 97 && scalar.value <= 122) // a-z
                    || (scalar.value >= 48 && scalar.value <= 57)       // 0-9
                    || scalar.value == 45                               // -
                    || (allowingUnderscores && scalar.value == 95)      // _
                if !valid { return nil }
            }
        }
        return candidate
    }

    /// The 0-100 score and letter grade: the points of every check that applies
    /// to the domain, as a share of what it could have earned.
    static func evaluate(_ signals: Signals) -> Assessment {
        let checks = DomainPostureReport.checks(for: signals).filter { $0.maxPoints > 0 }
        let earned = checks.reduce(0) { $0 + $1.points }
        let possible = max(1, checks.reduce(0) { $0 + $1.maxPoints })
        let score = Int((Double(earned) / Double(possible) * 100).rounded())
        let grade: Grade
        switch score {
        case 90...: grade = .aPlus
        case 80..<90: grade = .gradeA
        case 65..<80: grade = .gradeB
        case 50..<65: grade = .gradeC
        case 30..<50: grade = .gradeD
        default: grade = .gradeF
        }
        return Assessment(
            score: score,
            grade: grade,
            checksPassed: checks.count { $0.status == .pass },
            checksTotal: checks.count
        )
    }

    /// Applies RFC-defined DNS hierarchy inheritance from a parent zone onto
    /// a subdomain's direct signals:
    /// - DMARC (RFC 7489 §6.6.3): falls back to parent using `sp=` if present.
    /// - DNSSEC (RFC 4035): non-delegated subdomains inherit parent zone DS.
    /// - CAA (RFC 8659 §3): CAs climb the DNS tree to the nearest CAA set.
    /// SPF, MTA-STS, BIMI, and DANE are intentionally NOT inherited.
    static func mergeParentFallback(direct: Signals, parent: Signals) -> Signals {
        var merged = direct
        if merged.dmarc == nil, let parentDMARC = parent.dmarc {
            merged.dmarc = EmailAuth.subdomainView(parentDMARC)
        }
        if !merged.dnssec && parent.dnssec {
            merged.dnssec = true
        }
        if !merged.hasCAA && parent.hasCAA {
            merged.hasCAA = true
        }
        return merged
    }

    enum Outcome: Equatable, Sendable {
        case assessed(Signals)
        case noSuchDomain
        /// The resolver did not answer. Not a grade: reporting missing answers
        /// as missing records would publish an "F" for a well-run domain, and
        /// caching it would keep that up for a day.
        case unavailable
    }

    typealias Lookup = @Sendable (_ name: String, _ type: String) async -> DoHResolver.Answer?

    /// The posture of `domain`: cached for 24 hours, otherwise asked over DoH.
    static func fetchSignals(
        for domain: String,
        on app: Application,
        lookup: Lookup? = nil
    ) async -> Outcome {
        if let cached = await PluginCacheStore.lookup(
            pluginName: cachePluginName,
            input: domain,
            on: app.db,
            logger: app.logger
        ), let decoded = decodeCachedSignals(from: cached) {
            return .assessed(decoded)
        }

        let ask: Lookup = lookup ?? { name, type in await DoHResolver.lookup(name, type: type, on: app) }
        let outcome = await PostureFlights.shared.outcome(for: domain) { await assess(domain, ask: ask) }
        if case .assessed(let signals) = outcome, let encoded = encodeCachedSignals(signals) {
            await PluginCacheStore.store(
                pluginName: cachePluginName,
                input: domain,
                results: [encoded],
                ttl: cacheTTL,
                on: app.db,
                logger: app.logger
            )
        }
        return outcome
    }

    private static func assess(_ domain: String, ask: Lookup) async -> Outcome {
        async let rootTXT = ask(domain, "TXT")
        async let dmarcTXT = ask("_dmarc.\(domain)", "TXT")
        async let dsRecords = ask(domain, "DS")
        async let caaRecords = ask(domain, "CAA")
        async let mtaStsTXT = ask("_mta-sts.\(domain)", "TXT")
        async let bimiTXT = ask("default._bimi.\(domain)", "TXT")
        async let mxRecords = ask(domain, "MX")
        async let tlsRptTXT = ask("_smtp._tls.\(domain)", "TXT")

        guard let root = await rootTXT, let dmarc = await dmarcTXT, let ds = await dsRecords,
              let caa = await caaRecords, let mtaSts = await mtaStsTXT, let bimi = await bimiTXT,
              let mx = await mxRecords, let tlsRpt = await tlsRptTXT else { return .unavailable }
        if root.status == DoHResolver.Answer.nxDomain { return .noSuchDomain }
        guard root.status == DoHResolver.Answer.noError else { return .unavailable }

        let mailHosts = mailHosts(from: mx.records)
        var hasDANE = false
        if let primaryMX = mailHosts.first {
            guard let tlsa = await ask("_25._tcp.\(primaryMX)", "TLSA") else { return .unavailable }
            hasDANE = !tlsa.records.isEmpty
        }

        let spf = root.records.first { $0.lowercased().hasPrefix("v=spf1") }
        var spfRedirected: String?
        if let target = EmailAuth.spfRedirect(spf) {
            guard let answer = await ask(target, "TXT") else { return .unavailable }
            spfRedirected = answer.records.first { $0.lowercased().hasPrefix("v=spf1") }
        }

        var signals = Signals(
            spf: spf,
            dmarc: dmarc.records.first { $0.lowercased().hasPrefix("v=dmarc1") },
            dnssec: !ds.records.isEmpty,
            hasCAA: !caa.records.isEmpty,
            hasMTASTS: mtaSts.records.contains { $0.lowercased().contains("v=stsv1") },
            hasBIMI: bimi.records.contains { $0.lowercased().contains("v=bimi1") },
            hasDANE: hasDANE,
            mailHosts: mailHosts,
            tlsReporting: tlsRpt.records.contains { $0.lowercased().hasPrefix("v=tlsrptv1") },
            spfRedirected: spfRedirected
        )

        // Walk parent domains per RFC 7489 (DMARC), RFC 8659 (CAA), and
        // RFC 4035 (zone-apex DS) when a subdomain omits its own records.
        for parent in EmailAuth.dmarcParents(of: domain) {
            if signals.dmarc != nil && signals.dnssec && signals.hasCAA { break }
            let direct = signals
            async let parentDMARC = direct.dmarc == nil ? ask("_dmarc.\(parent)", "TXT") : nothing
            async let parentDS = direct.dnssec ? nothing : ask(parent, "DS")
            async let parentCAA = direct.hasCAA ? nothing : ask(parent, "CAA")
            guard let pDMARC = await parentDMARC, let pDS = await parentDS,
                  let pCAA = await parentCAA else { return .unavailable }
            if direct.dmarc == nil, pDMARC.records.contains(where: { $0.lowercased().hasPrefix("v=dmarc1") }) {
                signals.dmarcInheritedFrom = parent
            }
            signals = mergeParentFallback(direct: signals, parent: Signals(
                dmarc: pDMARC.records.first { $0.lowercased().hasPrefix("v=dmarc1") },
                dnssec: !pDS.records.isEmpty,
                hasCAA: !pCAA.records.isEmpty
            ))
        }
        return .assessed(signals)
    }

    /// MX hosts by preference. A "null MX" (`0 .`, RFC 7505) says the domain
    /// takes no mail, the same as having none.
    static func mailHosts(from records: [String]) -> [String] {
        records
            .map { record -> (preference: Int, host: String) in
                let parts = record.split(separator: " ")
                return (Int(parts.first ?? "") ?? 0, DoHResolver.mxHost(record).lowercased())
            }
            .filter { !$0.host.isEmpty && $0.host != "." }
            .sorted { $0.preference < $1.preference }
            .map(\.host)
    }

    private static let nothing: DoHResolver.Answer? = .init(status: DoHResolver.Answer.noError, records: [])

    static func encodeCachedSignals(_ signals: Signals) -> PluginResult? {
        guard let data = try? JSONEncoder().encode(signals),
              let json = String(bytes: data, encoding: .utf8) else {
            return nil
        }
        return PluginResult(
            source: cachePluginName,
            type: "domain_posture_badge",
            confidenceScore: 1.0,
            rawData: json,
            metadata: nil
        )
    }

    static func decodeCachedSignals(from results: [PluginResult]) -> Signals? {
        guard let first = results.first,
              let data = first.rawData.data(using: .utf8) else {
            return nil
        }
        return try? JSONDecoder().decode(Signals.self, from: data)
    }

    static func renderSVG(_ assessment: Assessment) -> String {
        renderSVG(
            value: "\(assessment.grade.rawValue) \u{00B7} \(assessment.score)/100",
            title: "Security Posture: \(assessment.grade.rawValue) (\(assessment.score)/100)",
            color: assessment.grade.colorHex
        )
    }

    /// The badge for a domain without a grade, in neutral grey.
    static func renderUngradedSVG(_ value: StaticString) -> String {
        renderSVG(value: "\(value)", title: "Security Posture: \(value)", color: "#475569")
    }

    /// Renders a static-template flat SVG badge. The text comes from enums,
    /// integers and literals in this file, never from the request.
    private static func renderSVG(value: String, title titleText: String, color: String) -> String {
        let label = "security posture"
        let leftWidth = 104
        let rightWidth = 82
        let totalWidth = leftWidth + rightWidth
        let leftMid = leftWidth * 5
        let rightMid = (leftWidth * 10) + (rightWidth * 5)

        return """
        <svg xmlns="http://www.w3.org/2000/svg" width="\(totalWidth)" height="20" role="img" aria-label="\(titleText)">
          <title>\(titleText)</title>
          <linearGradient id="s" x2="0" y2="100%">
            <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
            <stop offset="1" stop-opacity=".1"/>
          </linearGradient>
          <clipPath id="r">
            <rect width="\(totalWidth)" height="20" rx="3" fill="#fff"/>
          </clipPath>
          <g clip-path="url(#r)">
            <rect width="\(leftWidth)" height="20" fill="#1e293b"/>
            <rect x="\(leftWidth)" width="\(rightWidth)" height="20" fill="\(color)"/>
            <rect width="\(totalWidth)" height="20" fill="url(#s)"/>
          </g>
          <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif"
             text-rendering="geometricPrecision" font-size="110">
            <text aria-hidden="true" x="\(leftMid)" y="150" fill="#010101"
                  fill-opacity=".3" transform="scale(.1)" textLength="940">\(label)</text>
            <text x="\(leftMid)" y="140" transform="scale(.1)" fill="#fff" textLength="940">\(label)</text>
            <text aria-hidden="true" x="\(rightMid)" y="150" fill="#010101"
                  fill-opacity=".3" transform="scale(.1)" textLength="700">\(value)</text>
            <text x="\(rightMid)" y="140" transform="scale(.1)" fill="#fff" textLength="700">\(value)</text>
          </g>
        </svg>
        """
    }
}

/// Runs one assessment per domain at a time and only a few in all. Anyone may
/// ask about any domain, and each answer costs a dozen DNS lookups that scans
/// share: past the limit the caller is told to come back instead of queueing.
actor PostureFlights {
    static let shared = PostureFlights(limit: 12)

    private let limit: Int
    private var running: [String: Task<DomainPostureBadge.Outcome, Never>] = [:]

    init(limit: Int) { self.limit = limit }

    func outcome(
        for domain: String,
        _ assess: @escaping @Sendable () async -> DomainPostureBadge.Outcome
    ) async -> DomainPostureBadge.Outcome {
        if let task = running[domain] { return await task.value }
        guard running.count < limit else { return .unavailable }
        let task = Task { await assess() }
        running[domain] = task
        let outcome = await task.value
        running[domain] = nil
        return outcome
    }
}

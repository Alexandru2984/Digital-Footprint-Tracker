import Foundation
import Vapor

/// Passive DNS-over-HTTPS security posture grader and SVG badge renderer.
///
/// Deliberately reads only public DNS records via `DoHResolver` (cached 24 h
/// in `PluginCacheStore`) and NEVER touches the `scans` table, so querying
/// `/api/badge/<domain>.svg` cannot reveal whether any user scanned a domain
/// or disclose private scan state.
enum DomainPostureBadge {
    static let cachePluginName = "domain_posture_badge"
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

        init(
            spf: String? = nil,
            dmarc: String? = nil,
            dnssec: Bool = false,
            hasCAA: Bool = false,
            hasMTASTS: Bool = false,
            hasBIMI: Bool = false,
            hasDANE: Bool = false
        ) {
            self.spf = spf
            self.dmarc = dmarc
            self.dnssec = dnssec
            self.hasCAA = hasCAA
            self.hasMTASTS = hasMTASTS
            self.hasBIMI = hasBIMI
            self.hasDANE = hasDANE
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
    static func normalizeDomain(_ raw: String) -> String? {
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
                if !valid { return nil }
            }
        }
        return candidate
    }

    /// Computes a deterministic 0-100 posture score and letter grade from DNS
    /// authentication and transport security controls.
    static func evaluate(_ signals: Signals) -> Assessment {
        var score = 0
        var passed = 0

        if let spf = EmailAuth.spfPolicy(signals.spf) {
            if !spf.spoofable {
                score += 20
                passed += 1
            } else if signals.spf?.lowercased().contains("~all") == true {
                score += 12
                passed += 1
            } else {
                score += 5
            }
        }

        if let dmarc = EmailAuth.dmarcPolicy(signals.dmarc) {
            if dmarc.policy.hasPrefix("reject") {
                score += 25
                passed += 1
            } else if dmarc.policy.hasPrefix("quarantine") {
                score += 18
                passed += 1
            } else {
                score += 8
            }
        }

        if signals.dnssec {
            score += 15
            passed += 1
        }
        if signals.hasCAA {
            score += 10
            passed += 1
        }
        if signals.hasMTASTS {
            score += 10
            passed += 1
        }
        if signals.hasBIMI {
            score += 10
            passed += 1
        }
        if signals.hasDANE {
            score += 10
            passed += 1
        }

        let boundedScore = max(0, min(100, score))
        let grade: Grade
        switch boundedScore {
        case 90...100: grade = .aPlus
        case 80..<90: grade = .gradeA
        case 65..<80: grade = .gradeB
        case 50..<65: grade = .gradeC
        case 30..<50: grade = .gradeD
        default: grade = .gradeF
        }

        return Assessment(
            score: boundedScore,
            grade: grade,
            checksPassed: passed,
            checksTotal: 7
        )
    }

    /// Fetches cached DNS posture signals for `domain`, falling back to
    /// concurrent DoH queries and storing the result for 24 hours.
    static func fetchSignals(for domain: String, on app: Application) async -> Signals {
        if let cached = await PluginCacheStore.lookup(
            pluginName: cachePluginName,
            input: domain,
            on: app.db,
            logger: app.logger
        ), let decoded = decodeCachedSignals(from: cached) {
            return decoded
        }

        async let rootTXTs = DoHResolver.resolve(domain, type: "TXT", on: app)
        async let dmarcTXTs = DoHResolver.resolve("_dmarc.\(domain)", type: "TXT", on: app)
        async let dsRecords = DoHResolver.resolve(domain, type: "DS", on: app)
        async let caaRecords = DoHResolver.resolve(domain, type: "CAA", on: app)
        async let mtaStsTXTs = DoHResolver.resolve("_mta-sts.\(domain)", type: "TXT", on: app)
        async let bimiTXTs = DoHResolver.resolve("default._bimi.\(domain)", type: "TXT", on: app)
        async let mxRecords = DoHResolver.resolve(domain, type: "MX", on: app)

        let (txt, dmarcList, ds, caa, mtaSts, bimi, mx) = await (
            rootTXTs, dmarcTXTs, dsRecords, caaRecords, mtaStsTXTs, bimiTXTs, mxRecords
        )

        var hasDANE = false
        if let primaryMX = mx.first.map(DoHResolver.mxHost), !primaryMX.isEmpty {
            let tlsa = await DoHResolver.resolve("_25._tcp.\(primaryMX)", type: "TLSA", on: app)
            hasDANE = !tlsa.isEmpty
        }

        let spf = txt.first { $0.lowercased().hasPrefix("v=spf1") }
        let dmarc = dmarcList.first { $0.lowercased().hasPrefix("v=dmarc1") }
        let signals = Signals(
            spf: spf,
            dmarc: dmarc,
            dnssec: !ds.isEmpty,
            hasCAA: !caa.isEmpty,
            hasMTASTS: mtaSts.contains { $0.lowercased().contains("v=stsv1") },
            hasBIMI: bimi.contains { $0.lowercased().contains("v=bimi1") },
            hasDANE: hasDANE
        )

        if let encoded = encodeCachedSignals(signals) {
            await PluginCacheStore.store(
                pluginName: cachePluginName,
                input: domain,
                results: [encoded],
                ttl: cacheTTL,
                on: app.db,
                logger: app.logger
            )
        }
        return signals
    }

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

    /// Renders a static-template flat SVG badge. All rendered values are
    /// derived strictly from `Assessment` enums and integers (never user text).
    static func renderSVG(_ assessment: Assessment) -> String {
        let label = "security posture"
        let value = "\(assessment.grade.rawValue) \u{00B7} \(assessment.score)/100"
        let color = assessment.grade.colorHex
        let leftWidth = 104
        let rightWidth = 82
        let totalWidth = leftWidth + rightWidth
        let leftMid = leftWidth * 5
        let rightMid = (leftWidth * 10) + (rightWidth * 5)
        let titleText = "Security Posture: \(assessment.grade.rawValue) (\(assessment.score)/100)"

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

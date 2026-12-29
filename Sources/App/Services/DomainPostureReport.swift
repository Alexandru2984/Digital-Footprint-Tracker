import Foundation
import Vapor

/// The reasons behind a posture grade: one entry per control, with what is
/// published, what it is worth and the record that would improve it.
///
/// Verdicts are codes, not sentences: the pages that show them are in two
/// languages.
struct DomainPostureReport: Content, Equatable {
    enum Status: String, Codable, Sendable {
        case pass, warn, fail
        /// Does not apply to this domain, and is left out of the score.
        case notApplicable = "not_applicable"
    }

    struct Fix: Content, Equatable {
        let name: String
        let type: String
        let value: String
        /// A policy file to host next to the record, for MTA-STS.
        var file: String?
    }

    struct Check: Content, Equatable {
        let id: String
        let status: Status
        let verdict: String
        let points: Int
        let maxPoints: Int
        var record: String?
        var inheritedFrom: String?
        var fix: Fix?
    }

    let domain: String
    let score: Int
    let grade: String
    let checksPassed: Int
    let checksTotal: Int
    let receivesMail: Bool?
    let mailHosts: [String]
    let checks: [Check]

    init(domain: String, signals: DomainPostureBadge.Signals) {
        let assessment = DomainPostureBadge.evaluate(signals)
        self.domain = domain
        score = assessment.score
        grade = assessment.grade.rawValue
        checksPassed = assessment.checksPassed
        checksTotal = assessment.checksTotal
        receivesMail = signals.mailHosts.map { !$0.isEmpty }
        mailHosts = Array((signals.mailHosts ?? []).prefix(10))
        checks = Self.checks(for: signals, domain: domain)
    }

    /// Without a domain only the verdicts and points are filled in.
    static func checks(for signals: DomainPostureBadge.Signals, domain: String? = nil) -> [Check] {
        let takesNoMail = signals.mailHosts?.isEmpty == true
        return [
            spf(signals, domain, takesNoMail: takesNoMail),
            dmarc(signals, domain, takesNoMail: takesNoMail),
            Check(id: "dnssec", status: signals.dnssec ? .pass : .fail,
                  verdict: signals.dnssec ? "signed" : "unsigned",
                  points: signals.dnssec ? 15 : 0, maxPoints: 15),
            presence("caa", signals.hasCAA, fix: domain.map {
                Fix(name: $0, type: "CAA", value: "0 issue \"letsencrypt.org\"")
            }),
            mailOnly("mta_sts", signals.hasMTASTS, takesNoMail: takesNoMail, fix: domain.map {
                mtaSTSFix($0, mailHosts: signals.mailHosts ?? [])
            }),
            mailOnly("dane", signals.hasDANE, takesNoMail: takesNoMail, fix: nil),
            mailOnly("bimi", signals.hasBIMI, takesNoMail: takesNoMail, fix: domain.map {
                Fix(name: "default._bimi.\($0)", type: "TXT", value: "v=BIMI1; l=https://\($0)/logo.svg;")
            }),
            tlsReporting(signals, domain, takesNoMail: takesNoMail),
        ]
    }

    // MARK: - Checks

    private static func spf(
        _ signals: DomainPostureBadge.Signals, _ domain: String?, takesNoMail: Bool
    ) -> Check {
        func check(_ status: Status, _ verdict: String, _ points: Int, _ value: String?) -> Check {
            Check(id: "spf", status: status, verdict: verdict, points: points, maxPoints: 20,
                  record: signals.spf.map(shown),
                  fix: domain.flatMap { name in value.map { Fix(name: name, type: "TXT", value: $0) } })
        }
        guard let record = signals.effectiveSPF else {
            let sender = MailProvider.spfInclude(for: signals.mailHosts ?? [])
            return check(.fail, "missing", 0, takesNoMail ? "v=spf1 -all" : "v=spf1 \(sender) -all")
        }
        // The policy behind a redirect is another domain's to change.
        let own = signals.spfRedirected == nil
        switch EmailAuth.spfAll(record) {
        case .hardFail: return check(.pass, "hard_fail", 20, nil)
        case .softFail: return check(.pass, "soft_fail", 12, own ? hardened(record) : nil)
        case .neutral: return check(.fail, "neutral", 5, own ? hardened(record) : nil)
        case .passAll: return check(.fail, "pass_all", 0, own ? hardened(record) : nil)
        case .none: return check(.fail, "no_all", 5, own ? hardened(record) : nil)
        }
    }

    private static func dmarc(
        _ signals: DomainPostureBadge.Signals, _ domain: String?, takesNoMail: Bool
    ) -> Check {
        func check(_ status: Status, _ verdict: String, _ points: Int, _ value: String?) -> Check {
            Check(id: "dmarc", status: status, verdict: verdict, points: points, maxPoints: 25,
                  record: signals.dmarc.map(shown), inheritedFrom: signals.dmarcInheritedFrom,
                  fix: domain.flatMap { name in
                      value.map { Fix(name: "_dmarc.\(signals.dmarcInheritedFrom ?? name)", type: "TXT", value: $0) }
                  })
        }
        guard let record = signals.dmarc, let policy = EmailAuth.dmarcPolicy(record) else {
            // Rejecting at once is safe only where nothing legitimate is sent.
            let value = takesNoMail
                ? "v=DMARC1; p=reject;"
                : "v=DMARC1; p=none; rua=mailto:dmarc@\(domain ?? "")"
            return check(.fail, "missing", 0, value)
        }
        if policy.policy.hasPrefix("reject") { return check(.pass, "reject", 25, nil) }
        if policy.policy.hasPrefix("quarantine") {
            return check(.pass, "quarantine", 18, tightened(record, from: "quarantine", to: "reject"))
        }
        if policy.policy.hasPrefix("none") {
            return check(.warn, "none", 8, tightened(record, from: "none", to: "quarantine"))
        }
        return check(.warn, "no_policy", 8, nil)
    }

    private static func presence(_ id: String, _ present: Bool, fix: Fix?) -> Check {
        Check(id: id, status: present ? .pass : .fail, verdict: present ? "published" : "missing",
              points: present ? 10 : 0, maxPoints: 10, fix: present ? nil : fix)
    }

    private static func mailOnly(_ id: String, _ present: Bool, takesNoMail: Bool, fix: Fix?) -> Check {
        guard takesNoMail, !present else { return presence(id, present, fix: fix) }
        return Check(id: id, status: .notApplicable, verdict: "no_mail", points: 0, maxPoints: 0)
    }

    /// Worth knowing, but not part of the grade.
    private static func tlsReporting(
        _ signals: DomainPostureBadge.Signals, _ domain: String?, takesNoMail: Bool
    ) -> Check {
        if takesNoMail {
            return Check(id: "tls_rpt", status: .notApplicable, verdict: "no_mail", points: 0, maxPoints: 0)
        }
        let present = signals.tlsReporting == true
        return Check(id: "tls_rpt", status: present ? .pass : .warn,
                     verdict: present ? "published" : "missing", points: 0, maxPoints: 0,
                     fix: present ? nil : domain.map {
                         Fix(name: "_smtp._tls.\($0)", type: "TXT", value: "v=TLSRPTv1; rua=mailto:tls-reports@\($0)")
                     })
    }

    // MARK: - Records

    /// The same SPF record, ending in `-all`.
    static func hardened(_ record: String) -> String {
        let kept = record.split(separator: " ").filter {
            !["~all", "?all", "+all", "all"].contains($0.lowercased())
        }
        return shown((kept + ["-all"]).joined(separator: " "))
    }

    private static func tightened(_ record: String, from old: String, to new: String) -> String {
        shown(record.replacingOccurrences(
            of: #"(^|;)(\s*)p(\s*)=(\s*)\#(old)"#, with: "$1$2p=\(new)",
            options: [.regularExpression, .caseInsensitive]
        ))
    }

    private static func mtaSTSFix(_ domain: String, mailHosts: [String]) -> Fix {
        let hosts = mailHosts.isEmpty ? ["mail.\(domain)"] : Array(mailHosts.prefix(10))
        // Testing mode first: a wrong host in an enforced policy stops mail.
        let policy = ["version: STSv1", "mode: testing"] + hosts.map { "mx: \($0)" } + ["max_age: 86400"]
        return Fix(
            name: "_mta-sts.\(domain)", type: "TXT", value: "v=STSv1; id=1;",
            file: "https://mta-sts.\(domain)/.well-known/mta-sts.txt\n\n" + policy.joined(separator: "\n")
        )
    }

    private static func shown(_ record: String) -> String { String(record.prefix(1_000)) }
}

/// The SPF term a hosted mail service asks its customers to publish, known from
/// where the domain's mail goes.
enum MailProvider {
    private static let includes: [(suffix: String, term: String)] = [
        ("google.com", "include:_spf.google.com"),
        ("googlemail.com", "include:_spf.google.com"),
        ("outlook.com", "include:spf.protection.outlook.com"),
        ("zoho.com", "include:zohomail.com"),
        ("zoho.eu", "include:zohomail.eu"),
        ("protonmail.ch", "include:_spf.protonmail.ch"),
        ("messagingengine.com", "include:spf.messagingengine.com"),
        ("icloud.com", "include:icloud.com"),
        ("yandex.net", "include:_spf.yandex.net"),
        ("mailgun.org", "include:mailgun.org"),
    ]

    static func spfInclude(for mailHosts: [String]) -> String {
        for host in mailHosts {
            for known in includes where host == known.suffix || host.hasSuffix(".\(known.suffix)") {
                return known.term
            }
        }
        // The mail servers themselves, when they are not a service we know.
        return mailHosts.isEmpty ? "include:<your mail provider>" : "mx"
    }
}

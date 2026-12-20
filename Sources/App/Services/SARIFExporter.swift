import Crypto
import Foundation

/// Pure Swift OASIS SARIF 2.1.0 serializer for GitHub Code Scanning, GitLab SAST,
/// Azure DevOps, and CI/CD EASM gates.
///
/// Maps prioritized remediation fixes (and confirmed data breaches not already
/// represented as fixes) into deterministic SARIF rules and results with stable
/// `partialFingerprints` and native `suppressions` for active triage decisions.
enum SARIFExporter {
    static let contentType = "application/sarif+json; charset=utf-8"
    static let schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
    static let toolName = "Digital Footprint Tracker"
    static let toolURI = "https://swift.micutu.com"
    static let toolVersion = "3.0.0"

    struct FindingInput: Sendable {
        let source: String
        let type: String
        let rawData: String
        let metadata: [String: String]
    }

    static func reportData(
        scanID: UUID?,
        target: String,
        riskScore: Int,
        riskLevel: String,
        fixes: [Remediation.Fix],
        findings: [FindingInput],
        generatedAt: Date = Date()
    ) throws -> Data {
        let doc = buildDocument(
            scanID: scanID,
            target: target,
            riskScore: riskScore,
            riskLevel: riskLevel,
            fixes: fixes,
            findings: findings,
            generatedAt: generatedAt
        )
        return try JSONSerialization.data(
            withJSONObject: doc,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
    }

    static func buildDocument(
        scanID: UUID?,
        target: String,
        riskScore: Int,
        riskLevel: String,
        fixes: [Remediation.Fix],
        findings: [FindingInput],
        generatedAt: Date = Date()
    ) -> [String: Any] {
        var rulesByID: [String: [String: Any]] = [:]
        var results: [[String: Any]] = []

        for fix in fixes {
            let ruleID = ruleIdentifier(forFixID: fix.id)
            if rulesByID[ruleID] == nil {
                rulesByID[ruleID] = makeRule(
                    id: ruleID,
                    name: ruleName(for: ruleID),
                    shortDescription: fix.title,
                    fullDescription: fix.why,
                    steps: fix.steps,
                    priority: fix.priority
                )
            }
            let level = sarifLevel(for: fix.priority)
            let locationURI = artifactURI(for: fix.target.isEmpty ? target : fix.target)
            let fingerprint = sha256Hex("\(target.lowercased())|\(fix.id)")

            var messageText = "\(fix.title): \(fix.why)"
            if !fix.steps.isEmpty {
                messageText += " Recommended action: \(fix.steps[0])"
            }

            var item: [String: Any] = [
                "ruleId": ruleID,
                "level": level,
                "message": ["text": messageText],
                "locations": [[
                    "physicalLocation": [
                        "artifactLocation": ["uri": locationURI],
                        "region": ["startLine": 1]
                    ]
                ]],
                "partialFingerprints": [
                    "primaryLocationLineHash": fingerprint
                ],
                "properties": [
                    "fixId": fix.id,
                    "priority": fix.priority.rawValue,
                    "target": fix.target
                ]
            ]

            if let decision = fix.decision,
               decision.active,
               decision.status == FindingDecision.Status.acceptedRisk.rawValue
                || decision.status == FindingDecision.Status.mitigated.rawValue {
                var suppression: [String: Any] = [
                    "kind": "external",
                    "status": "accepted"
                ]
                let justification = (decision.note?.isEmpty == false)
                    ? decision.note!
                    : "Marked \(decision.status) in Digital Footprint Tracker"
                suppression["justification"] = justification
                item["suppressions"] = [suppression]
            }

            results.append(item)
        }

        // Confirmed credential/data breaches do not always map to a DNS/host fix,
        // so emit dedicated SARIF findings for them as well.
        let breachRuleID = "dft/data-breach"
        for finding in findings where finding.type == "data_breach" {
            if rulesByID[breachRuleID] == nil {
                rulesByID[breachRuleID] = makeRule(
                    id: breachRuleID,
                    name: "DataBreachExposure",
                    shortDescription: "Target identifier observed in public data breach",
                    fullDescription: "An email address or identifier associated with the scanned target appeared in a known breach corpus.",
                    steps: [
                        "Rotate credentials on affected services immediately.",
                        "Enable FIDO2/WebAuthn passkeys or TOTP two-factor authentication.",
                        "Monitor for credential-stuffing attempts."
                    ],
                    priority: .high
                )
            }
            let fp = sha256Hex("\(target.lowercased())|breach|\(finding.source)|\(finding.rawData.prefix(200))")
            results.append([
                "ruleId": breachRuleID,
                "level": "error",
                "message": ["text": "[\(finding.source)] \(finding.rawData)"],
                "locations": [[
                    "physicalLocation": [
                        "artifactLocation": ["uri": artifactURI(for: target)],
                        "region": ["startLine": 1]
                    ]
                ]],
                "partialFingerprints": [
                    "primaryLocationLineHash": fp
                ],
                "properties": [
                    "source": finding.source,
                    "findingType": finding.type
                ]
            ])
        }

        let sortedRules = rulesByID.keys.sorted().compactMap { rulesByID[$0] }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime]
        let timestamp = iso.string(from: generatedAt)

        var runProps: [String: Any] = [
            "target": target,
            "riskScore": riskScore,
            "riskLevel": riskLevel
        ]
        if let scanID { runProps["scanID"] = scanID.uuidString }

        return [
            "$schema": schemaURI,
            "version": "2.1.0",
            "runs": [[
                "tool": [
                    "driver": [
                        "name": toolName,
                        "informationUri": toolURI,
                        "version": toolVersion,
                        "rules": sortedRules
                    ]
                ],
                "invocations": [[
                    "executionSuccessful": true,
                    "endTimeUtc": timestamp
                ]],
                "results": results,
                "properties": runProps
            ]]
        ]
    }

    static func ruleIdentifier(forFixID fixID: String) -> String {
        let prefix = fixID.split(separator: ":", maxSplits: 1).first.map(String.init) ?? "exposure"
        let cleaned = prefix.lowercased().map { ch -> Character in
            (ch.isLetter || ch.isNumber || ch == "-") ? ch : "-"
        }
        let slug = String(cleaned).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return "dft/\(slug.isEmpty ? "exposure" : slug)"
    }

    private static func ruleName(for ruleID: String) -> String {
        let slug = ruleID.replacingOccurrences(of: "dft/", with: "")
        return slug.split(separator: "-").map { $0.capitalized }.joined()
    }

    private static func sarifLevel(for priority: Remediation.Priority) -> String {
        switch priority {
        case .critical, .high: return "error"
        case .medium: return "warning"
        case .low: return "note"
        }
    }

    private static func securitySeverity(for priority: Remediation.Priority) -> String {
        switch priority {
        case .critical: return "9.0"
        case .high: return "7.5"
        case .medium: return "5.0"
        case .low: return "2.5"
        }
    }

    private static func makeRule(
        id: String,
        name: String,
        shortDescription: String,
        fullDescription: String,
        steps: [String],
        priority: Remediation.Priority
    ) -> [String: Any] {
        let helpMarkdown = steps.isEmpty
            ? fullDescription
            : fullDescription + "\n\n" + steps.enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n")
        return [
            "id": id,
            "name": name,
            "shortDescription": ["text": shortDescription],
            "fullDescription": ["text": fullDescription],
            "help": [
                "text": fullDescription,
                "markdown": helpMarkdown
            ],
            "defaultConfiguration": [
                "level": sarifLevel(for: priority)
            ],
            "properties": [
                "tags": ["security", "external-attack-surface", "osint"],
                "precision": "high",
                "security-severity": securitySeverity(for: priority)
            ]
        ]
    }

    private static func artifactURI(for target: String) -> String {
        let safe = target
            .lowercased()
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .replacingOccurrences(of: "@", with: "_at_")
            .map { ch -> Character in
                (ch.isLetter || ch.isNumber || ch == "." || ch == "-" || ch == "_") ? ch : "_"
            }
        let stem = String(safe).trimmingCharacters(in: CharacterSet(charactersIn: "._"))
        return "attack-surface/\(stem.isEmpty ? "target" : stem)"
    }

    private static func sha256Hex(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }
}

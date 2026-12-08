import Crypto
import Foundation

/// Pure-Swift OASIS STIX 2.1 Threat-Intelligence Bundle exporter.
///
/// Produces standards-compliant STIX 2.1 JSON bundles (`type: "bundle"`) with
/// deterministic RFC 4122 UUIDv5 identifiers under the OASIS STIX 2.1 SCO
/// namespace (`00abedb4-aa42-466c-9c01-fed23315a9b7`), ready for direct import
/// into OpenCTI, MISP, ThreatConnect, Elastic Security, and Microsoft Sentinel.
enum STIXExporter {
    static let contentType = "application/stix+json; charset=utf-8"

    // Official OASIS STIX 2.1 deterministic namespace UUID: 00abedb4-aa42-466c-9c01-fed23315a9b7.
    private static let stixNamespaceBytes: [UInt8] = [
        0x00, 0xab, 0xed, 0xb4,
        0xaa, 0x42,
        0x46, 0x6c,
        0x9c, 0x01,
        0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7,
    ]

    // MARK: - Scan STIX 2.1 Bundle

    static func bundleData(
        scanID: UUID?,
        target: String,
        profile: IdentitySynthesizer.IdentityProfile,
        fixes: [Remediation.Fix] = [],
        generatedAt: Date = Date()
    ) throws -> Data {
        let timestamp = Self.isoTimestamp(generatedAt)
        var builder = BundleBuilder(timestamp: timestamp)

        let producerID = builder.addProducerIdentity()
        let rootID = builder.addObservableOrEntity(forRawIdentifier: target, createdByRef: producerID)

        if let likelyName = profile.likelyName, !likelyName.isEmpty {
            let personID = builder.addIdentity(
                name: likelyName,
                identityClass: "individual",
                createdByRef: producerID
            )
            builder.addRelationship(
                sourceRef: personID,
                targetRef: rootID,
                type: "related-to",
                description: "Synthesized primary identity for scan target",
                confidence: 85,
                createdByRef: producerID
            )
        }

        Self.appendProfileEntities(
            profile: profile,
            rootID: rootID,
            producerID: producerID,
            into: &builder
        )
        Self.appendAttackSurfaceAndNotes(
            profile: profile,
            fixes: fixes,
            rootID: rootID,
            producerID: producerID,
            into: &builder
        )
        Self.appendAttributionLinks(
            links: profile.links,
            producerID: producerID,
            into: &builder
        )

        let seed = scanID?.uuidString.lowercased() ?? target.lowercased()
        builder.finalizeWithReport(
            seed: "scan:\(seed)",
            name: "OSINT Footprint Report: \(Self.cleanText(target))",
            description: "Synthesized OSINT footprint and attack-surface intelligence for "
                + "\(Self.cleanText(target)) — Risk: \(profile.riskLevel) (\(profile.riskScore)/100).",
            labels: ["osint", "digital-footprint", "risk-\(profile.riskLevel.lowercased())"],
            confidence: min(100, max(0, profile.riskScore)),
            createdByRef: producerID
        )
        return try builder.encodeBundle(seed: "bundle:scan:\(seed)")
    }

    // MARK: - Saved Investigation Board STIX 2.1 Bundle

    static func bundleDataForBoard(
        boardID: UUID?,
        name: String,
        boardJSON: String,
        generatedAt: Date = Date()
    ) throws -> Data {
        let timestamp = Self.isoTimestamp(generatedAt)
        var builder = BundleBuilder(timestamp: timestamp)
        let producerID = builder.addProducerIdentity()

        var stixIDByBoardNode: [String: String] = [:]
        if let rawData = boardJSON.data(using: .utf8),
           let parsed = try? JSONSerialization.jsonObject(with: rawData) as? [String: Any] {
            let nodes = (parsed["nodes"] as? [[String: Any]]) ?? []
            for node in nodes.prefix(InvestigationController.maxNodes) {
                guard let nodeKey = node["id"] as? String, !nodeKey.isEmpty else { continue }
                let label = (node["label"] as? String) ?? nodeKey
                let etype = ((node["etype"] as? String) ?? "unknown").lowercased()
                let stixID = builder.addBoardNode(
                    label: label,
                    etype: etype,
                    createdByRef: producerID
                )
                stixIDByBoardNode[nodeKey] = stixID
                if let noteText = node["note"] as? String,
                   !noteText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    builder.addNote(
                        seed: "board-note:\(nodeKey):\(noteText)",
                        abstract: "Analyst note on \(Self.cleanText(label))",
                        content: Self.cleanText(noteText),
                        objectRefs: [stixID],
                        createdByRef: producerID
                    )
                }
            }

            let edges = (parsed["edges"] as? [[String: Any]]) ?? []
            for edge in edges.prefix(InvestigationController.maxEdges) {
                guard let src = edge["source"] as? String,
                      let dst = edge["target"] as? String,
                      let srcRef = stixIDByBoardNode[src],
                      let dstRef = stixIDByBoardNode[dst],
                      srcRef != dstRef else { continue }
                let relLabel = (edge["rel"] as? String) ?? "linked"
                builder.addRelationship(
                    sourceRef: srcRef,
                    targetRef: dstRef,
                    type: "related-to",
                    description: "Investigation relationship: \(Self.cleanText(relLabel))",
                    confidence: 80,
                    createdByRef: producerID
                )
            }
        }

        let seed = boardID?.uuidString.lowercased() ?? name.lowercased()
        builder.finalizeWithReport(
            seed: "board:\(seed)",
            name: "OSINT Investigation Case: \(Self.cleanText(name))",
            description: "Saved OSINT relationship investigation graph exported from Digital Footprint Tracker.",
            labels: ["osint", "investigation-board"],
            confidence: 80,
            createdByRef: producerID
        )
        return try builder.encodeBundle(seed: "bundle:board:\(seed)")
    }

    // MARK: - Profile & Surface Mappers

    private static func appendProfileEntities(
        profile: IdentitySynthesizer.IdentityProfile,
        rootID: String,
        producerID: String,
        into builder: inout BundleBuilder
    ) {
        for email in profile.emails {
            let id = builder.addEmail(email)
            if id != rootID {
                builder.addRelationship(
                    sourceRef: rootID, targetRef: id, type: "related-to",
                    description: "Associated email address", confidence: 90, createdByRef: producerID
                )
            }
        }
        for org in profile.organizations {
            let id = builder.addIdentity(name: org, identityClass: "organization", createdByRef: producerID)
            builder.addRelationship(
                sourceRef: rootID, targetRef: id, type: "related-to",
                description: "Organization affiliation", confidence: 75, createdByRef: producerID
            )
        }
        for place in profile.locations {
            let id = builder.addLocation(place, createdByRef: producerID)
            builder.addRelationship(
                sourceRef: rootID, targetRef: id, type: "located-at",
                description: "Observed location", confidence: 70, createdByRef: producerID
            )
        }
        for handle in profile.handles {
            let id = builder.addUserAccount(login: handle.handle, accountType: nil)
            if id != rootID {
                builder.addRelationship(
                    sourceRef: rootID, targetRef: id, type: "related-to",
                    description: "Observed handle across \(handle.platforms.joined(separator: ", "))",
                    confidence: Self.clampConfidence(handle.confidence), createdByRef: producerID
                )
            }
        }
        for account in profile.confirmedAccounts {
            let acctID = builder.addUserAccount(
                login: "\(account.platform):\(account.reference)",
                accountType: account.platform.lowercased()
            )
            builder.addRelationship(
                sourceRef: rootID, targetRef: acctID, type: "related-to",
                description: "Confirmed account on \(account.platform)",
                confidence: Self.clampConfidence(account.confidence), createdByRef: producerID
            )
            if account.reference.lowercased().hasPrefix("http://")
                || account.reference.lowercased().hasPrefix("https://") {
                let urlID = builder.addURL(account.reference)
                builder.addRelationship(
                    sourceRef: acctID, targetRef: urlID, type: "related-to",
                    description: "Profile URL", confidence: 95, createdByRef: producerID
                )
            }
        }
    }

    private static func appendAttackSurfaceAndNotes(
        profile: IdentitySynthesizer.IdentityProfile,
        fixes: [Remediation.Fix],
        rootID: String,
        producerID: String,
        into builder: inout BundleBuilder
    ) {
        var ipRefs: [String: String] = [:]
        for ip in profile.exposedIPs {
            let ipID = builder.addIPAddress(ip)
            ipRefs[ip] = ipID
            if ipID != rootID {
                builder.addRelationship(
                    sourceRef: rootID, targetRef: ipID, type: "resolves-to",
                    description: "Exposed network host", confidence: 90, createdByRef: producerID
                )
            }
        }
        for svc in profile.exposedServices {
            let ipID = ipRefs[svc.ip] ?? builder.addIPAddress(svc.ip)
            ipRefs[svc.ip] = ipID
            if ipID != rootID {
                builder.addRelationship(
                    sourceRef: rootID, targetRef: ipID, type: "resolves-to",
                    description: "Exposed service host", confidence: 90, createdByRef: producerID
                )
            }
            for hostname in svc.hostnames.prefix(15) {
                let domID = builder.addDomain(hostname)
                builder.addRelationship(
                    sourceRef: domID, targetRef: ipID, type: "resolves-to",
                    description: "Observed hostname resolution", confidence: 85, createdByRef: producerID
                )
            }
            if !svc.ports.isEmpty {
                builder.addNote(
                    seed: "ports:\(svc.ip):\(svc.ports.joined(separator: ","))",
                    abstract: "Open ports on \(svc.ip)",
                    content: "Exposed ports observed on \(svc.ip): \(svc.ports.prefix(30).joined(separator: ", ")).",
                    objectRefs: [ipID],
                    createdByRef: producerID
                )
            }
            for cve in svc.cves.prefix(25) {
                let vulnID = builder.addVulnerability(cve, createdByRef: producerID)
                builder.addRelationship(
                    sourceRef: ipID, targetRef: vulnID, type: "related-to",
                    description: "Host service associated with \(cve)", confidence: 85, createdByRef: producerID
                )
            }
        }
        for cve in profile.vulnerabilities.prefix(30) {
            let vulnID = builder.addVulnerability(cve, createdByRef: producerID)
            builder.addRelationship(
                sourceRef: rootID, targetRef: vulnID, type: "related-to",
                description: "Target vulnerability exposure", confidence: 80, createdByRef: producerID
            )
        }
        for breach in profile.breaches.prefix(40) {
            builder.addNote(
                seed: "breach:\(breach)",
                abstract: "Data breach exposure: \(Self.cleanText(breach))",
                content: "Target identifier appeared in breach corpus '\(Self.cleanText(breach))'."
                    + (profile.exposedDataClasses.isEmpty
                        ? ""
                        : " Exposed data classes: \(profile.exposedDataClasses.joined(separator: ", "))."),
                objectRefs: [rootID],
                createdByRef: producerID
            )
        }
        for fix in fixes.prefix(25) {
            builder.addNote(
                seed: "fix:\(fix.id)",
                abstract: "[\(fix.priority.rawValue.uppercased())] \(Self.cleanText(fix.title))",
                content: "\(Self.cleanText(fix.why))\nTarget: \(Self.cleanText(fix.target))",
                objectRefs: [rootID],
                createdByRef: producerID
            )
        }
    }

    private static func appendAttributionLinks(
        links: [IdentityLinks.Link],
        producerID: String,
        into builder: inout BundleBuilder
    ) {
        for link in links.prefix(60) {
            let srcRef = builder.addObservableOrEntity(forRawIdentifier: link.from, createdByRef: producerID)
            let dstRef = builder.addObservableOrEntity(forRawIdentifier: link.to, createdByRef: producerID)
            guard srcRef != dstRef else { continue }
            builder.addRelationship(
                sourceRef: srcRef,
                targetRef: dstRef,
                type: "related-to",
                description: "\(link.kind.rawValue) (\(Self.cleanText(link.source))): \(Self.cleanText(link.reason))",
                confidence: Self.clampConfidence(link.strength),
                createdByRef: producerID
            )
        }
    }

    // MARK: - UUIDv5 & Formatting Helpers

    static func deterministicID(type: String, key: String) -> String {
        "\(type)--\(Self.uuidV5(name: "\(type):\(key)"))"
    }

    private static func uuidV5(name: String) -> String {
        var input = Data(Self.stixNamespaceBytes)
        input.append(Data(name.utf8))
        var digest = Array(Insecure.SHA1.hash(data: input).prefix(16))
        digest[6] = (digest[6] & 0x0f) | 0x50 // Version 5 (SHA-1 name-based)
        digest[8] = (digest[8] & 0x3f) | 0x80 // RFC 4122 variant
        return String(
            format: "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            digest[0], digest[1], digest[2], digest[3],
            digest[4], digest[5],
            digest[6], digest[7],
            digest[8], digest[9],
            digest[10], digest[11], digest[12], digest[13], digest[14], digest[15]
        )
    }

    private static func isoTimestamp(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: date)
    }

    private static func clampConfidence(_ unitScore: Double) -> Int {
        min(100, max(0, Int((unitScore * 100).rounded())))
    }

    fileprivate static func cleanText(_ raw: String) -> String {
        let filtered = raw.unicodeScalars.filter { scalar in
            scalar == "\t" || scalar == "\n" || scalar.value >= 0x20
        }
        return String(String.UnicodeScalarView(filtered)).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

// MARK: - Internal Bundle Accumulator

private struct BundleBuilder {
    let timestamp: String
    private var objectsByID: [String: [String: Any]] = [:]
    private var orderedIDs: [String] = []

    init(timestamp: String) {
        self.timestamp = timestamp
    }

    mutating func upsert(_ object: [String: Any], id: String) -> String {
        if objectsByID[id] == nil {
            orderedIDs.append(id)
            objectsByID[id] = object
        }
        return id
    }

    mutating func addProducerIdentity() -> String {
        let id = STIXExporter.deterministicID(type: "identity", key: "system:digital-footprint-tracker")
        return upsert([
            "type": "identity",
            "spec_version": "2.1",
            "id": id,
            "created": timestamp,
            "modified": timestamp,
            "name": "Digital Footprint Tracker",
            "identity_class": "system",
        ], id: id)
    }

    mutating func addIdentity(name: String, identityClass: String, createdByRef: String) -> String {
        let cleaned = STIXExporter.cleanText(name)
        let id = STIXExporter.deterministicID(type: "identity", key: "\(identityClass):\(cleaned.lowercased())")
        return upsert([
            "type": "identity",
            "spec_version": "2.1",
            "id": id,
            "created_by_ref": createdByRef,
            "created": timestamp,
            "modified": timestamp,
            "name": cleaned.isEmpty ? "Unknown" : cleaned,
            "identity_class": identityClass,
        ], id: id)
    }

    mutating func addLocation(_ place: String, createdByRef: String) -> String {
        let cleaned = STIXExporter.cleanText(place)
        let id = STIXExporter.deterministicID(type: "location", key: cleaned.lowercased())
        return upsert([
            "type": "location",
            "spec_version": "2.1",
            "id": id,
            "created_by_ref": createdByRef,
            "created": timestamp,
            "modified": timestamp,
            "name": cleaned.isEmpty ? "Unknown" : cleaned,
        ], id: id)
    }

    mutating func addEmail(_ email: String) -> String {
        let normalized = STIXExporter.cleanText(email).lowercased()
        let id = STIXExporter.deterministicID(type: "email-addr", key: normalized)
        return upsert([
            "type": "email-addr",
            "spec_version": "2.1",
            "id": id,
            "value": normalized,
        ], id: id)
    }

    mutating func addDomain(_ domain: String) -> String {
        let normalized = STIXExporter.cleanText(domain).lowercased()
        let id = STIXExporter.deterministicID(type: "domain-name", key: normalized)
        return upsert([
            "type": "domain-name",
            "spec_version": "2.1",
            "id": id,
            "value": normalized,
        ], id: id)
    }

    mutating func addIPAddress(_ ip: String) -> String {
        let normalized = STIXExporter.cleanText(ip).lowercased()
        let stixType = normalized.contains(":") ? "ipv6-addr" : "ipv4-addr"
        let id = STIXExporter.deterministicID(type: stixType, key: normalized)
        return upsert([
            "type": stixType,
            "spec_version": "2.1",
            "id": id,
            "value": normalized,
        ], id: id)
    }

    mutating func addURL(_ urlString: String) -> String {
        let cleaned = STIXExporter.cleanText(urlString)
        let id = STIXExporter.deterministicID(type: "url", key: cleaned)
        return upsert([
            "type": "url",
            "spec_version": "2.1",
            "id": id,
            "value": cleaned,
        ], id: id)
    }

    mutating func addUserAccount(login: String, accountType: String?) -> String {
        let cleaned = STIXExporter.cleanText(login)
        let key = "\(accountType ?? "generic"):\(cleaned.lowercased())"
        let id = STIXExporter.deterministicID(type: "user-account", key: key)
        var obj: [String: Any] = [
            "type": "user-account",
            "spec_version": "2.1",
            "id": id,
            "account_login": cleaned,
        ]
        if let accountType, !accountType.isEmpty {
            obj["account_type"] = STIXExporter.cleanText(accountType)
        }
        return upsert(obj, id: id)
    }

    mutating func addAutonomousSystem(_ rawASN: String) -> String {
        let digits = rawASN.filter(\.isNumber)
        let number = Int(digits) ?? 0
        let id = STIXExporter.deterministicID(type: "autonomous-system", key: String(number))
        return upsert([
            "type": "autonomous-system",
            "spec_version": "2.1",
            "id": id,
            "number": number,
            "name": STIXExporter.cleanText(rawASN),
        ], id: id)
    }

    mutating func addVulnerability(_ rawCVE: String, createdByRef: String) -> String {
        let cleaned = STIXExporter.cleanText(rawCVE).uppercased()
        let id = STIXExporter.deterministicID(type: "vulnerability", key: cleaned)
        var obj: [String: Any] = [
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": id,
            "created_by_ref": createdByRef,
            "created": timestamp,
            "modified": timestamp,
            "name": cleaned,
        ]
        if cleaned.hasPrefix("CVE-") {
            obj["external_references"] = [
                ["source_name": "cve", "external_id": cleaned],
            ]
        }
        return upsert(obj, id: id)
    }

    mutating func addNote(
        seed: String,
        abstract: String,
        content: String,
        objectRefs: [String],
        createdByRef: String
    ) {
        guard !objectRefs.isEmpty else { return }
        let id = STIXExporter.deterministicID(type: "note", key: seed)
        _ = upsert([
            "type": "note",
            "spec_version": "2.1",
            "id": id,
            "created_by_ref": createdByRef,
            "created": timestamp,
            "modified": timestamp,
            "abstract": STIXExporter.cleanText(abstract),
            "content": content.isEmpty ? STIXExporter.cleanText(abstract) : content,
            "object_refs": objectRefs,
        ], id: id)
    }

    mutating func addRelationship(
        sourceRef: String,
        targetRef: String,
        type: String,
        description: String,
        confidence: Int,
        createdByRef: String
    ) {
        guard sourceRef != targetRef else { return }
        let id = STIXExporter.deterministicID(
            type: "relationship",
            key: "\(sourceRef)|\(type)|\(targetRef)"
        )
        _ = upsert([
            "type": "relationship",
            "spec_version": "2.1",
            "id": id,
            "created_by_ref": createdByRef,
            "created": timestamp,
            "modified": timestamp,
            "relationship_type": type,
            "source_ref": sourceRef,
            "target_ref": targetRef,
            "description": description,
            "confidence": min(100, max(0, confidence)),
        ], id: id)
    }

    mutating func addObservableOrEntity(forRawIdentifier raw: String, createdByRef: String) -> String {
        let trimmed = STIXExporter.cleanText(raw)
        let lower = trimmed.lowercased()
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            return addURL(trimmed)
        }
        if lower.hasPrefix("web:"), trimmed.count > 4 {
            return addDomain(String(trimmed.dropFirst(4)))
        }
        if let colonIndex = trimmed.firstIndex(of: ":"), !lower.contains("://") {
            let prefix = String(trimmed[..<colonIndex]).trimmingCharacters(in: .whitespaces).lowercased()
            let rest = String(trimmed[trimmed.index(after: colonIndex)...]).trimmingCharacters(in: .whitespaces)
            if !prefix.isEmpty, !rest.isEmpty, !prefix.allSatisfy(\.isHexDigit) {
                return addUserAccount(login: rest, accountType: prefix)
            }
        }
        let shapes = TargetShape.shapes(of: trimmed)
        if shapes == [.email] { return addEmail(trimmed) }
        if shapes == [.ipv4] { return addIPAddress(trimmed) }
        if shapes == [.domain] { return addDomain(trimmed) }
        if trimmed.uppercased().hasPrefix("CVE-") {
            return addVulnerability(trimmed, createdByRef: createdByRef)
        }
        return addUserAccount(login: trimmed.isEmpty ? "target" : trimmed, accountType: nil)
    }

    mutating func addBoardNode(label: String, etype: String, createdByRef: String) -> String {
        switch etype {
        case "email":
            return addEmail(label)
        case "domain":
            return addDomain(label)
        case "ip":
            return addIPAddress(label)
        case "url":
            return addURL(label)
        case "asn":
            return addAutonomousSystem(label)
        case "person":
            return addIdentity(name: label, identityClass: "individual", createdByRef: createdByRef)
        case "org", "organization":
            return addIdentity(name: label, identityClass: "organization", createdByRef: createdByRef)
        case "location":
            return addLocation(label, createdByRef: createdByRef)
        case "vuln", "cve", "vulnerability":
            return addVulnerability(label, createdByRef: createdByRef)
        case "username", "social", "account":
            return addUserAccount(login: label, accountType: etype)
        default:
            return addObservableOrEntity(forRawIdentifier: label, createdByRef: createdByRef)
        }
    }

    mutating func finalizeWithReport(
        seed: String,
        name: String,
        description: String,
        labels: [String],
        confidence: Int,
        createdByRef: String
    ) {
        let refs = orderedIDs
        guard !refs.isEmpty else { return }
        let reportID = STIXExporter.deterministicID(type: "report", key: seed)
        _ = upsert([
            "type": "report",
            "spec_version": "2.1",
            "id": reportID,
            "created_by_ref": createdByRef,
            "created": timestamp,
            "modified": timestamp,
            "name": name,
            "description": description,
            "published": timestamp,
            "report_types": ["observed-data", "vulnerability"],
            "labels": labels,
            "confidence": min(100, max(0, confidence)),
            "object_refs": refs,
        ], id: reportID)
    }

    func encodeBundle(seed: String) throws -> Data {
        let objects = orderedIDs.compactMap { objectsByID[$0] }
        let bundle: [String: Any] = [
            "type": "bundle",
            "id": STIXExporter.deterministicID(type: "bundle", key: seed),
            "objects": objects,
        ]
        return try JSONSerialization.data(
            withJSONObject: bundle,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
    }
}

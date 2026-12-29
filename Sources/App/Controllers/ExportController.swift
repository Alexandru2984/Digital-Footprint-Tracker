import Vapor
import Fluent

struct ExportController: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        // Capability-reachable: anyone holding the scan ID may call these, and
        // each one serialises every result in the scan. Bounded like the other
        // anonymous read surfaces rather than left open.
        let limited = routes.grouped(ScanRateLimiter(anonMax: 10, authedMax: 60, windowSeconds: 60))
        limited.get("export", ":id", use: exportJSON)
        limited.get("export", ":id", "graph", use: exportGraphML)
        limited.get("export", ":id", "stix", use: exportSTIX)
        limited.get("export", ":id", "sarif", use: exportSARIF)
        limited.get("export", ":id", "report", use: exportReport)
        limited.get("export", ":id", "report.html", use: exportReportHTML)
    }

    @Sendable
    func exportJSON(req: Request) async throws -> Response {
        let scan = try await Scan.readableWithResults(req)
        let input = try scan.input
        await AuditLogger.log(req: req, action: "export_json", target: input)

        let risk = try RiskScorer.compute(results: scan.results)
        let payload: [String: Any] = [
            "scanID": scan.id?.uuidString ?? "",
            "input": input,
            "status": scan.status.rawValue,
            "riskScore": risk.value,
            "riskLevel": risk.level.rawValue,
            "riskFactors": risk.factors.map {
                ["category": $0.category, "label": $0.label, "points": $0.points, "findings": $0.findings] as [String: Any]
            },
            "scannedAt": scan.createdAt.map { $0.timeIntervalSince1970 } as Any,
            "completedAt": scan.completedAt.map { $0.timeIntervalSince1970 } as Any,
            "unavailableSources": scan.unavailableSources,
            "results": try scan.results.map { r -> [String: Any] in
                var row: [String: Any] = [
                    "id": r.id?.uuidString ?? "",
                    "source": r.source,
                    "type": r.type,
                    "confidenceScore": r.confidenceScore,
                    "rawData": try r.rawData
                ]
                if let meta = try r.metadataObject { row["metadata"] = meta }
                return row
            }
        ]

        let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys])
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "application/json; charset=utf-8")
        headers.add(name: .contentDisposition, value: "attachment; filename=\"export-\(Self.safeName(input)).json\"")
        return Response(status: .ok, headers: headers, body: .init(data: jsonData))
    }

    /// GET /export/:id/graph — the synthesized identity as a GraphML relationship
    /// graph (Gephi / yEd / Cytoscape / Maltego). Same capability rules as the rest.
    @Sendable
    func exportGraphML(req: Request) async throws -> Response {
        let scan = try await Scan.readableWithResults(req)
        let input = try scan.input
        await AuditLogger.log(req: req, action: "export_graphml", target: input)

        let xml = IdentityGraph.graphml(from: try scan.synthesizedIdentity(), target: input)
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "application/graphml+xml; charset=utf-8")
        headers.add(name: .contentDisposition, value: "attachment; filename=\"graph-\(Self.safeName(input)).graphml\"")
        return Response(status: .ok, headers: headers, body: .init(string: xml))
    }

    /// GET /export/:id/stix — OASIS STIX 2.1 threat-intelligence bundle ready for
    /// OpenCTI, MISP, ThreatConnect, Elastic Security, and Microsoft Sentinel.
    @Sendable
    func exportSTIX(req: Request) async throws -> Response {
        let scan = try await Scan.readableWithResults(req)
        let input = try scan.input
        await AuditLogger.log(req: req, action: "export_stix", target: input)

        let (profile, _) = try Self.reportModel(for: scan)
        let fixes = try Remediation.fixes(for: scan.results)
        let data = try STIXExporter.bundleData(
            scanID: scan.id,
            target: input,
            profile: profile,
            fixes: fixes,
            generatedAt: Date()
        )
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: STIXExporter.contentType)
        headers.add(name: .contentDisposition, value: "attachment; filename=\"stix-\(Self.safeName(input)).stix.json\"")
        return Response(status: .ok, headers: headers, body: .init(data: data))
    }

    /// GET /export/:id/sarif — OASIS SARIF 2.1.0 report ready for GitHub Code
    /// Scanning, GitLab SAST, and CI/CD attack-surface gates.
    @Sendable
    func exportSARIF(req: Request) async throws -> Response {
        let scan = try await Scan.readableWithResults(req)
        let input = try scan.input
        await AuditLogger.log(req: req, action: "export_sarif", target: input)

        let risk = try RiskScorer.compute(results: scan.results)
        var fixes = try Remediation.fixes(for: scan.results)
        if let user = try await req.currentUser(),
           let userID = user.id,
           scan.$user.id == userID {
            let now = Date()
            let decisions = try await FindingDecisionController.decisions(
                for: userID, target: input, on: req.db
            )
            let byFingerprint = Dictionary(
                decisions.filter { $0.isActive(at: now) }.map { ($0.fingerprint, $0) },
                uniquingKeysWith: { first, _ in first }
            )
            fixes = try fixes.map { fix in
                var enriched = fix
                if let match = byFingerprint[fix.id] {
                    enriched.decision = try FindingDecisionDTO(match, now: now)
                }
                return enriched
            }
        }
        let sarifFindings = try scan.results.map {
            SARIFExporter.FindingInput(
                source: $0.source,
                type: $0.type,
                rawData: try $0.rawData,
                metadata: try $0.metadataObject ?? [:]
            )
        }
        let data = try SARIFExporter.reportData(
            scanID: scan.id,
            target: input,
            riskScore: risk.value,
            riskLevel: risk.level.rawValue,
            fixes: fixes,
            findings: sarifFindings,
            generatedAt: Date()
        )
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: SARIFExporter.contentType)
        headers.add(name: .contentDisposition, value: "attachment; filename=\"sarif-\(Self.safeName(input)).sarif.json\"")
        return Response(status: .ok, headers: headers, body: .init(data: data))
    }

    /// GET /export/:id/report — a shareable Markdown executive report: identity,
    /// attack surface (hosts → ports/CVEs, posture, subdomains), breaches and risk.
    /// Same capability rules as the rest; pure Swift, no Python/subprocess dependency.
    @Sendable
    func exportReport(req: Request) async throws -> Response {
        let scan = try await Scan.readableWithResults(req)
        let input = try scan.input
        await AuditLogger.log(req: req, action: "export_report", target: input)

        let (profile, surface) = try Self.reportModel(for: scan)
        let md = ExecutiveReport.markdown(input: input, profile: profile, surface: surface, generatedAt: Date(),
                                          unavailableSources: scan.unavailableSources,
                                          fixes: try Remediation.fixes(for: scan.results))
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "text/markdown; charset=utf-8")
        headers.add(name: .contentDisposition, value: "attachment; filename=\"report-\(Self.safeName(input)).md\"")
        return Response(status: .ok, headers: headers, body: .init(string: md))
    }

    /// GET /export/:id/report.html — the same executive report as a self-contained,
    /// print-ready HTML document (browser "Save as PDF"). Inline so it opens in a tab.
    @Sendable
    func exportReportHTML(req: Request) async throws -> Response {
        let scan = try await Scan.readableWithResults(req)
        let input = try scan.input
        await AuditLogger.log(req: req, action: "export_report_html", target: input)

        let (profile, surface) = try Self.reportModel(for: scan)
        let html = ExecutiveReportHTML.html(input: input, profile: profile, surface: surface, generatedAt: Date(),
                                            unavailableSources: scan.unavailableSources,
                                            fixes: try Remediation.fixes(for: scan.results))
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "text/html; charset=utf-8")
        // This document needs only its embedded CSS. A report contains data from
        // untrusted remote sources, so give it a defense-in-depth sandbox that
        // prevents scripts, network beacons, navigation bases, and form posts.
        headers.replaceOrAdd(
            name: .contentSecurityPolicy,
            value: "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        headers.replaceOrAdd(name: "X-Robots-Tag", value: "noindex, nofollow, noarchive")
        return Response(status: .ok, headers: headers, body: .init(string: html))
    }

    /// Builds the synthesized identity and attack-surface snapshot for a scan's
    /// results — shared by the Markdown and HTML report renderers.
    private static func reportModel(for scan: Scan) throws -> (IdentitySynthesizer.IdentityProfile, ExposureDiff.Snapshot) {
        let risk = try RiskScorer.compute(results: scan.results)
        let inputs = try scan.results.map {
            IdentitySynthesizer.Input(source: $0.source, type: $0.type, confidence: $0.confidenceScore,
                                      metadata: try $0.metadataObject ?? [:], rawData: try $0.rawData)
        }
        let profile = IdentitySynthesizer.synthesize(from: inputs, riskScore: risk.value, riskLevel: risk.level.rawValue,
                                                     riskFactors: risk.factors, target: try scan.input)
        return (profile, ExposureDiff.snapshot(from: inputs))
    }

    /// Filesystem-safe filename fragment derived from the scan input.
    private static func safeName(_ input: String) -> String {
        input
            .replacingOccurrences(of: "@", with: "_at_")
            .filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }
    }
}

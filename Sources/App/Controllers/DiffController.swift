import Fluent
import Vapor

struct DiffResultItem: Content {
    let source: String
    let type: String
    let rawData: String
    let risk: String
}

struct AttackSurfaceSummary: Content, Sendable {
    let openPortCount: Int
    let cveCount: Int
    let subdomainCount: Int
    let hosts: [ExposureDiff.HostPorts]
    let cves: [String]
    let subdomains: [String]
    let grades: [String: String]
}

struct ScanDiffInfo: Content {
    let scanID: UUID
    let input: String
    let status: String
    let scannedAt: Double?
    let resultCount: Int
    let riskScore: Int
    let riskLevel: String
}

struct DiffResponse: Content {
    let scanA: ScanDiffInfo
    let scanB: ScanDiffInfo
    let new: [DiffResultItem]
    let removed: [DiffResultItem]
    let unchanged: [DiffResultItem]
    let surfaceA: AttackSurfaceSummary
    let surfaceB: AttackSurfaceSummary
    let exposureDelta: ExposureDiff.Delta
}

struct ExposureDiffResponse: Content {
    let current: ScanDiffInfo
    let previous: ScanDiffInfo?
    let delta: ExposureDiff.Delta
}

struct ScanHistoryPoint: Content, Equatable, Sendable {
    let scanID: UUID
    let scannedAt: Double?
    let riskScore: Int
    let riskLevel: String
    let resultCount: Int
    let openPortCount: Int
    let cveCount: Int
    let subdomainCount: Int
}

struct ScanHistoryResponse: Content, Equatable, Sendable {
    let target: String
    let currentScanID: UUID
    let points: [ScanHistoryPoint]
}

struct DiffController: RouteCollection {
    private static let maxHistoryPoints = 20

    func boot(routes: RoutesBuilder) throws {
        let noCache = routes.grouped(NoCacheMiddleware())
            .grouped(ScanRateLimiter(anonMax: 20, authedMax: 120, windowSeconds: 60))
        noCache.get("scans", ":scanID", "diff", ":otherId", use: diff)
        noCache.get("scans", ":scanID", "exposure-diff", use: exposureDiff)
        noCache.get("scans", ":scanID", "history", use: history)
    }

    /// GET /scans/:scanID/history — chronological risk & attack-surface trend across
    /// up to 20 owned scans of the same target (oldest first). Owner-only.
    @Sendable
    func history(req: Request) async throws -> ScanHistoryResponse {
        guard let user = try await req.currentUser(), let userID = user.id else {
            throw Abort(.unauthorized, reason: "Authentication required.")
        }
        guard let idStr = req.parameters.get("scanID"), let id = UUID(uuidString: idStr) else {
            throw Abort(.badRequest, reason: "Invalid scan ID.")
        }
        guard let anchor = try await Scan.query(on: req.db)
            .filter(\.$id == id)
            .filter(\.$user.$id == userID)
            .with(\.$results)
            .first() else {
            throw Abort(.notFound, reason: "Scan not found or not owned by you.")
        }
        let target = try anchor.input
        let recent = try await Scan.query(on: req.db)
            .filterInput(target)
            .filter(\.$user.$id == userID)
            .filter(\.$statusRaw == "completed")
            .sort(\.$createdAt, .descending)
            .limit(Self.maxHistoryPoints)
            .with(\.$results)
            .all()

        var rows = recent
        if !rows.contains(where: { $0.id == id }), anchor.status == .completed {
            rows.append(anchor)
        }
        let chronological = rows.sorted { lhs, rhs in
            (lhs.createdAt ?? .distantPast) < (rhs.createdAt ?? .distantPast)
        }

        let points: [ScanHistoryPoint] = try chronological.compactMap { scan in
            guard let scanID = scan.id else { return nil }
            let risk = try RiskScorer.compute(results: scan.results)
            let surface = Self.surfaceSummary(from: try Self.inputs(from: scan.results))
            return ScanHistoryPoint(
                scanID: scanID,
                scannedAt: scan.createdAt.map(\.timeIntervalSince1970),
                riskScore: risk.value,
                riskLevel: risk.level.rawValue,
                resultCount: scan.results.count,
                openPortCount: surface.openPortCount,
                cveCount: surface.cveCount,
                subdomainCount: surface.subdomainCount
            )
        }
        return ScanHistoryResponse(target: target, currentScanID: id, points: points)
    }

    /// GET /scans/:scanID/exposure-diff — the attack-surface delta (new/closed ports,
    /// new/resolved CVEs, new/removed subdomains, posture grade shifts) versus the
    /// previous completed scan of the same target. Owner-only.
    @Sendable
    func exposureDiff(req: Request) async throws -> ExposureDiffResponse {
        guard let user = try await req.currentUser(), let userID = user.id else {
            throw Abort(.unauthorized, reason: "Authentication required.")
        }
        guard let idStr = req.parameters.get("scanID"), let id = UUID(uuidString: idStr) else {
            throw Abort(.badRequest, reason: "Invalid scan ID.")
        }
        guard let scan = try await Scan.query(on: req.db)
            .filter(\.$id == id).filter(\.$user.$id == userID)
            .with(\.$results).first() else {
            throw Abort(.notFound, reason: "Scan not found or not owned by you.")
        }

        var query = Scan.query(on: req.db)
            .filterInput(try scan.input)
            .filter(\.$user.$id == userID)
            .filter(\.$statusRaw == "completed")
            .filter(\.$id != id)
        if let created = scan.createdAt { query = query.filter(\.$createdAt < created) }
        let previous = try await query.sort(\.$createdAt, .descending).with(\.$results).first()

        let curInputs = try Self.inputs(from: scan.results)
        let delta: ExposureDiff.Delta
        let previousInfo: ScanDiffInfo?
        if let previous {
            delta = ExposureDiff.between(
                previous: try Self.inputs(from: previous.results),
                current: curInputs
            )
            previousInfo = try Self.info(previous)
        } else {
            delta = .empty
            previousInfo = nil
        }

        return ExposureDiffResponse(
            current: try Self.info(scan),
            previous: previousInfo,
            delta: delta
        )
    }

    private static func inputs(from results: [Result]) throws -> [IdentitySynthesizer.Input] {
        try results.map {
            IdentitySynthesizer.Input(
                source: $0.source,
                type: $0.type,
                confidence: $0.confidenceScore,
                metadata: try $0.metadataObject ?? [:],
                rawData: try $0.rawData
            )
        }
    }

    private static func info(_ scan: Scan) throws -> ScanDiffInfo {
        guard let scanID = scan.id else { throw Abort(.internalServerError) }
        let risk = try RiskScorer.compute(results: scan.results)
        return ScanDiffInfo(
            scanID: scanID,
            input: try scan.input,
            status: scan.status.rawValue,
            scannedAt: scan.createdAt.map(\.timeIntervalSince1970),
            resultCount: scan.results.count,
            riskScore: risk.value,
            riskLevel: risk.level.rawValue
        )
    }

    private static func surfaceSummary(from inputs: [IdentitySynthesizer.Input]) -> AttackSurfaceSummary {
        let snap = ExposureDiff.snapshot(from: inputs)
        let hosts: [ExposureDiff.HostPorts] = snap.portsByIP.keys.sorted().map { ip in
            let ports = (snap.portsByIP[ip] ?? []).sorted { (Int($0) ?? 0, $0) < (Int($1) ?? 0, $1) }
            return ExposureDiff.HostPorts(ip: ip, ports: ports)
        }
        let openPortCount = hosts.reduce(0) { $0 + $1.ports.count }
        var allCVEs = Set<String>()
        for ip in snap.cvesByIP.keys.sorted() {
            for cve in snap.cvesByIP[ip] ?? [] {
                allCVEs.insert("\(cve) (\(ip))")
            }
        }
        let sortedCVEs = allCVEs.sorted()
        let sortedSubdomains = snap.subdomains.sorted()
        return AttackSurfaceSummary(
            openPortCount: openPortCount,
            cveCount: sortedCVEs.count,
            subdomainCount: sortedSubdomains.count,
            hosts: hosts,
            cves: sortedCVEs,
            subdomains: sortedSubdomains,
            grades: snap.gradeByDomain
        )
    }

    @Sendable
    func diff(req: Request) async throws -> DiffResponse {
        guard let user = try await req.currentUser(), let userID = user.id else {
            throw Abort(.unauthorized, reason: "Authentication required.")
        }
        guard let scanIdStr = req.parameters.get("scanID"),
              let scanId = UUID(uuidString: scanIdStr),
              let otherIdStr = req.parameters.get("otherId"),
              let otherId = UUID(uuidString: otherIdStr) else {
            throw Abort(.badRequest, reason: "Invalid scan IDs.")
        }

        guard let scanA = try await Scan.query(on: req.db)
            .filter(\.$id == scanId)
            .filter(\.$user.$id == userID)
            .with(\.$results)
            .first() else {
            throw Abort(.notFound, reason: "Scan A not found or not owned by you.")
        }

        guard let scanB = try await Scan.query(on: req.db)
            .filter(\.$id == otherId)
            .filter(\.$user.$id == userID)
            .with(\.$results)
            .first() else {
            throw Abort(.notFound, reason: "Scan B not found or not owned by you.")
        }

        func key(for result: Result) throws -> String {
            "\(result.source):\(result.type):\(try result.rawData.prefix(100))"
        }
        func riskLabel(score: Double) -> String {
            score >= 0.8 ? "High" : score >= 0.5 ? "Medium" : "Low"
        }
        func toDiffResult(_ row: Result) throws -> DiffResultItem {
            DiffResultItem(
                source: row.source,
                type: row.type,
                rawData: try row.rawData,
                risk: riskLabel(score: row.confidenceScore)
            )
        }

        var aMap: [String: Result] = [:]
        for result in scanA.results {
            let resultKey = try key(for: result)
            if aMap[resultKey] == nil { aMap[resultKey] = result }
        }
        var bMap: [String: Result] = [:]
        for result in scanB.results {
            let resultKey = try key(for: result)
            if bMap[resultKey] == nil { bMap[resultKey] = result }
        }

        let newResults = try bMap.filter { aMap[$0.key] == nil }.values.map(toDiffResult)
        let removedResults = try aMap.filter { bMap[$0.key] == nil }.values.map(toDiffResult)
        let unchanged = try aMap.filter { bMap[$0.key] != nil }.values.map(toDiffResult)

        let inputsA = try Self.inputs(from: scanA.results)
        let inputsB = try Self.inputs(from: scanB.results)

        return DiffResponse(
            scanA: try Self.info(scanA),
            scanB: try Self.info(scanB),
            new: Array(newResults),
            removed: Array(removedResults),
            unchanged: Array(unchanged),
            surfaceA: Self.surfaceSummary(from: inputsA),
            surfaceB: Self.surfaceSummary(from: inputsB),
            exposureDelta: ExposureDiff.between(previous: inputsA, current: inputsB)
        )
    }
}

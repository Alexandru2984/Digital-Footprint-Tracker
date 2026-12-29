import Vapor
import Fluent

struct ScheduledScanDTO: Content {
    let id: String
    let input: String
    let interval: String
    let isActive: Bool
    let lastRunAt: Double?
    let nextRunAt: Double
    let alertPolicy: ScheduledScan.AlertPolicy
    init(_ s: ScheduledScan) throws {
        self.id = s.id?.uuidString ?? ""
        self.input = try s.input
        self.interval = s.interval.rawValue
        self.isActive = s.isActive
        self.lastRunAt = s.lastRunAt.map { $0.timeIntervalSince1970 }
        self.nextRunAt = s.nextRunAt.timeIntervalSince1970
        self.alertPolicy = s.alertPolicy
    }
}

struct ScheduledScanController: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        let ss = routes.grouped("scheduled-scans")
        ss.get(use: list)
        ss.post(use: create)
        ss.group(":id") { r in
            r.patch(use: update)
            r.delete(use: delete)
            r.patch("toggle", use: toggle)
        }
    }

    struct PolicyPatch: Content {
        let minRiskScore: Int?
        let clearMinRiskScore: Bool?
        let alertOnNewPort: Bool?
        let alertOnNewCVE: Bool?
        let alertOnNewBreach: Bool?
        let alertOnAnyNew: Bool?
    }

    @Sendable
    func list(req: Request) async throws -> [ScheduledScanDTO] {
        guard let user = try await req.currentUser() else { throw Abort(.unauthorized) }
        let scans = try await ScheduledScan.query(on: req.db).filter(\.$user.$id == user.id!).all()
        return try scans.map(ScheduledScanDTO.init)
    }

    @Sendable
    func create(req: Request) async throws -> ScheduledScanDTO {
        guard let user = try await req.currentUser() else { throw Abort(.unauthorized) }
        guard user.emailVerified else {
            throw Abort(.forbidden, reason: "Verify your email before creating scheduled scans.")
        }
        // Per-user cap — without this, a single account can schedule
        // thousands of recurring scans and burn the runner / outbound HTTP
        // quota for every plugin.
        let existingCount = try await ScheduledScan.query(on: req.db)
            .filter(\.$user.$id == user.id!)
            .count()
        guard existingCount < 20 else {
            throw Abort(.tooManyRequests, reason: "Maximum 20 scheduled scans per account.")
        }
        struct Body: Content {
            var input: String
            var interval: String
            var alertPolicy: PolicyPatch?
        }
        let body = try req.content.decode(Body.self)
        // Apply the same SSRF + charset + length checks as `/scan` — without
        // this, a user could schedule recurring scans against private/internal
        // targets that the runner would later execute from the server.
        let input = try InputValidator.validateScanInput(body.input)
        guard let interval = ScheduledScan.Interval(rawValue: body.interval) else {
            throw Abort(.badRequest, reason: "Interval must be 'daily' or 'weekly'.")
        }
        let policy = try Self.mergedPolicy(base: .default, patch: body.alertPolicy)
        // Recurring monitoring is for one's own footprint: your account address,
        // or an address or domain proven under Settings → Verified targets.
        // Watching someone else on a timer is the pattern this rules out.
        guard try await TargetOwnership.isOwned(input: input, by: user, on: req.db) else {
            throw Abort(.forbidden, reason: "Monitoring is only available for targets you have proven are yours: "
                        + "your account email, or an address or domain added under Settings → Verified targets.")
        }
        let nextRun = Date().addingTimeInterval(interval.duration)
        let ss = ScheduledScan(userID: user.id!, input: input, interval: interval, nextRunAt: nextRun, policy: policy)
        try await ss.save(on: req.db)
        return try ScheduledScanDTO(ss)
    }

    @Sendable
    func update(req: Request) async throws -> ScheduledScanDTO {
        guard let user = try await req.currentUser() else { throw Abort(.unauthorized) }
        guard let idStr = req.parameters.get("id"), let id = UUID(uuidString: idStr) else { throw Abort(.badRequest) }
        guard let ss = try await ScheduledScan.find(id, on: req.db), ss.$user.id == user.id else { throw Abort(.notFound) }
        struct Body: Content {
            var interval: String?
            var alertPolicy: PolicyPatch?
        }
        let body = try req.content.decode(Body.self)
        if let rawInterval = body.interval {
            guard let parsed = ScheduledScan.Interval(rawValue: rawInterval) else {
                throw Abort(.badRequest, reason: "Interval must be 'daily' or 'weekly'.")
            }
            if ss.interval != parsed {
                ss.interval = parsed
                // The stored next run belongs to the old interval: without this
                // a weekly monitor made daily would still wait out its week.
                ss.nextRunAt = max(Date(), (ss.lastRunAt ?? Date()).addingTimeInterval(parsed.duration))
            }
        }
        if let patch = body.alertPolicy {
            let updated = try Self.mergedPolicy(base: ss.alertPolicy, patch: patch)
            ss.applyPolicy(updated)
        }
        try await ss.save(on: req.db)
        return try ScheduledScanDTO(ss)
    }

    @Sendable
    func delete(req: Request) async throws -> HTTPStatus {
        guard let user = try await req.currentUser() else { throw Abort(.unauthorized) }
        guard let idStr = req.parameters.get("id"), let id = UUID(uuidString: idStr) else { throw Abort(.badRequest) }
        guard let ss = try await ScheduledScan.find(id, on: req.db), ss.$user.id == user.id else { throw Abort(.notFound) }
        try await ss.delete(on: req.db)
        return .noContent
    }

    @Sendable
    func toggle(req: Request) async throws -> ScheduledScanDTO {
        guard let user = try await req.currentUser() else { throw Abort(.unauthorized) }
        guard let idStr = req.parameters.get("id"), let id = UUID(uuidString: idStr) else { throw Abort(.badRequest) }
        guard let ss = try await ScheduledScan.find(id, on: req.db), ss.$user.id == user.id else { throw Abort(.notFound) }
        if !ss.isActive, !user.emailVerified {
            throw Abort(.forbidden, reason: "Verify your email before enabling scheduled scans.")
        }
        ss.isActive.toggle()
        try await ss.save(on: req.db)
        return try ScheduledScanDTO(ss)
    }

    static func mergedPolicy(
        base: ScheduledScan.AlertPolicy,
        patch: PolicyPatch?
    ) throws -> ScheduledScan.AlertPolicy {
        guard let patch else { return base }
        let minRisk: Int?
        if patch.clearMinRiskScore == true {
            minRisk = nil
        } else if let score = patch.minRiskScore {
            guard (0...100).contains(score) else {
                throw Abort(.badRequest, reason: "minRiskScore must be between 0 and 100.")
            }
            minRisk = score
        } else {
            minRisk = base.minRiskScore
        }
        return ScheduledScan.AlertPolicy(
            minRiskScore: minRisk,
            alertOnNewPort: patch.alertOnNewPort ?? base.alertOnNewPort,
            alertOnNewCVE: patch.alertOnNewCVE ?? base.alertOnNewCVE,
            alertOnNewBreach: patch.alertOnNewBreach ?? base.alertOnNewBreach,
            alertOnAnyNew: patch.alertOnAnyNew ?? base.alertOnAnyNew
        )
    }
}

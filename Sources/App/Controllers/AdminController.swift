import Vapor
import Fluent
import SQLKit

struct DashboardResponse: Content {
    struct DayCount: Content {
        let date: String
        let count: Int
    }
    struct PluginStat: Content {
        let source: String
        let hitCount: Int
    }
    let totalScans: Int
    let totalUsers: Int
    let totalResults: Int
    let scansPerDay: [DayCount]
    let topPlugins: [PluginStat]
    /// Accounts by scans of targets they had not proven were theirs in the
    /// last 24 hours: the first place to look for someone being tracked.
    struct ThirdPartyActivity: Content {
        let username: String
        let thirdPartyScans: Int
        let totalScans: Int
        let verifiedTargets: Int
    }
    var thirdPartyLeaders: [ThirdPartyActivity] = []
    var thirdPartyScans24h = 0
}

struct AuditLogDTO: Content {
    let id: UUID?
    let userID: UUID?
    let action: String
    let target: String
    let ip: String
    let createdAt: Date?

    init(_ entry: AuditLog) throws {
        id = entry.id
        userID = entry.userID
        action = entry.action
        target = try entry.target
        ip = try entry.ip
        createdAt = entry.createdAt
    }
}

struct NotificationDeliveryJobDTO: Content {
    let id: UUID?
    let eventID: UUID
    let channel: String
    let status: String
    let attemptCount: Int
    let maxAttempts: Int
    let nextAttemptAt: Date
    let lastFailureCode: String?
    let createdAt: Date?
    let updatedAt: Date?
    let completedAt: Date?

    init(_ job: NotificationDeliveryJob) {
        id = job.id
        eventID = job.$event.id
        channel = job.channelRaw
        status = job.statusRaw
        attemptCount = job.attemptCount
        maxAttempts = job.maxAttempts
        nextAttemptAt = job.nextAttemptAt
        lastFailureCode = job.lastFailureCode
        createdAt = job.createdAt
        updatedAt = job.updatedAt
        completedAt = job.completedAt
    }
}

struct AdminController: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        // AdminMiddleware is the structural guarantee; the per-handler checks
        // below remain as an independent one. See AdminMiddleware.
        let noCache = routes.grouped(NoCacheMiddleware()).grouped(AdminMiddleware())
        noCache.get("admin", "dashboard", use: dashboard)
        noCache.get("admin", "audit", use: auditLog)
        noCache.get("admin", "audit", "integrity", use: auditIntegrity)
        noCache.get("admin", "plugin-health", use: pluginHealth)
        noCache.get("admin", "notification-deliveries", use: notificationDeliveries)
        noCache.post("admin", "notification-deliveries", ":id", "retry", use: retryNotificationDelivery)
    }

    @Sendable
    func dashboard(req: Request) async throws -> DashboardResponse {
        let user = try await req.requireRecentSessionUser()
        guard user.isAdmin else {
            throw Abort(.forbidden, reason: "Admin access required.")
        }

        let db = req.db

        let totalScans   = try await Scan.query(on: db).count()
        let totalUsers   = try await User.query(on: db).count()
        let totalResults = try await Result.query(on: db).count()

        // Scans per day for last 14 days (Swift-side grouping, works with SQLite + Postgres)
        let since14d = Date().addingTimeInterval(-14 * 86_400)
        let recentScans = try await Scan.query(on: db)
            .filter(\.$createdAt >= since14d)
            .all()

        let calendar = Calendar(identifier: .gregorian)
        var countsByDay: [String: Int] = [:]
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withFullDate]
        for scan in recentScans {
            if let ca = scan.createdAt {
                let dayStart = calendar.startOfDay(for: ca)
                let key = formatter.string(from: dayStart)
                countsByDay[key, default: 0] += 1
            }
        }
        // Fill in missing days with 0 so the chart has a complete 14-day window
        var scansPerDay: [DashboardResponse.DayCount] = []
        for dayOffset in (0..<14).reversed() {
            let day = calendar.date(byAdding: .day, value: -dayOffset, to: calendar.startOfDay(for: Date()))!
            let key = formatter.string(from: day)
            scansPerDay.append(.init(date: key, count: countsByDay[key] ?? 0))
        }

        // Top plugins — push the aggregation into the database (GROUP BY +
        // ORDER BY + LIMIT). The previous version loaded every Result row
        // into memory just to count occurrences per source — OOM-prone on
        // any non-trivial dataset. Matches StatsController.getStats pattern.
        var topPlugins: [DashboardResponse.PluginStat] = []
        if let sqlDB = db as? SQLDatabase {
            struct Row: Decodable { let source: String; let hit_count: Int }
            let rows = try await sqlDB.raw("""
                SELECT source, COUNT(*) AS hit_count
                FROM results
                GROUP BY source
                ORDER BY hit_count DESC
                LIMIT 10
                """).all(decoding: Row.self)
            topPlugins = rows.map { DashboardResponse.PluginStat(source: $0.source, hitCount: $0.hit_count) }
        }

        var response = DashboardResponse(
            totalScans: totalScans,
            totalUsers: totalUsers,
            totalResults: totalResults,
            scansPerDay: scansPerDay,
            topPlugins: topPlugins
        )
        (response.thirdPartyLeaders, response.thirdPartyScans24h) = try await Self.thirdPartyActivity(recentScans, on: db)
        return response
    }

    /// The ten accounts with the most scans of targets they had not proven
    /// were theirs in the last 24 hours, from the scans already loaded.
    static func thirdPartyActivity(
        _ recentScans: [Scan], on db: Database
    ) async throws -> ([DashboardResponse.ThirdPartyActivity], Int) {
        let since = Date().addingTimeInterval(-24 * 3600)
        let lastDay = recentScans.filter { ($0.createdAt ?? .distantPast) >= since }
        var thirdParty: [UUID: Int] = [:]
        var total: [UUID: Int] = [:]
        for scan in lastDay {
            guard let owner = scan.$user.id else { continue }
            total[owner, default: 0] += 1
            if scan.thirdParty == true { thirdParty[owner, default: 0] += 1 }
        }
        let anonymous = lastDay.filter { $0.$user.id == nil && $0.thirdParty == true }.count
        let top = thirdParty.sorted { $0.value > $1.value }.prefix(10)
        guard !top.isEmpty else { return ([], anonymous) }
        let ids = top.map(\.key)
        let users = try await User.query(on: db).filter(\.$id ~~ ids).all()
        let names = Dictionary(uniqueKeysWithValues: users.compactMap { user in user.id.map { ($0, user.username) } })
        let proven = try await VerifiedTarget.query(on: db)
            .filter(\.$user.$id ~~ ids)
            .filter(\.$verifiedAt != nil)
            .all()
        var provenCount: [UUID: Int] = [:]
        for row in proven { provenCount[row.$user.id, default: 0] += 1 }
        let leaders = top.map { id, count in
            DashboardResponse.ThirdPartyActivity(
                username: names[id] ?? "(deleted)",
                thirdPartyScans: count,
                totalScans: total[id] ?? count,
                verifiedTargets: provenCount[id] ?? 0
            )
        }
        return (leaders, thirdParty.values.reduce(0, +) + anonymous)
    }

    /// Live-run health of every registered plugin since the process started;
    /// see `PluginHealth`. Unhealthy plugins first so a broken source is the
    /// first thing on the page.
    /// One plugin's live-run health with its last canary, flattened into a
    /// single object so the health fields stay where clients read them.
    struct PluginHealthEntry: Content, Equatable {
        let health: PluginHealth.Report
        let canary: PluginCanary.Report?
        /// False when the plugin needs a secret this server lacks; it never runs.
        var configured = true
        /// What else is known about it (the sweep's site audit).
        var note: String?

        private enum CodingKeys: String, CodingKey { case canary, configured, note }

        init(health: PluginHealth.Report, canary: PluginCanary.Report?, configured: Bool = true, note: String? = nil) {
            self.health = health
            self.canary = canary
            self.configured = configured
            self.note = note
        }

        init(from decoder: Decoder) throws {
            health = try PluginHealth.Report(from: decoder)
            let container = try decoder.container(keyedBy: CodingKeys.self)
            canary = try container.decodeIfPresent(PluginCanary.Report.self, forKey: .canary)
            configured = try container.decodeIfPresent(Bool.self, forKey: .configured) ?? true
            note = try container.decodeIfPresent(String.self, forKey: .note)
        }

        func encode(to encoder: Encoder) throws {
            try health.encode(to: encoder)
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(canary, forKey: .canary)
            try container.encode(configured, forKey: .configured)
            try container.encodeIfPresent(note, forKey: .note)
        }
    }

    @Sendable
    func pluginHealth(req: Request) async throws -> [PluginHealthEntry] {
        let user = try await req.requireRecentSessionUser()
        guard user.isAdmin else {
            throw Abort(.forbidden, reason: "Admin access required.")
        }
        let names = ScanController.defaultPlugins.map(\.name)
        let rank: [PluginHealth.Status: Int] = [.failing: 0, .degraded: 1, .healthy: 2, .idle: 3]
        let configured = Dictionary(ScanController.defaultPlugins.map { ($0.name, $0.isConfigured) },
                                    uniquingKeysWith: { first, _ in first })
        var entries: [PluginHealthEntry] = []
        let audit = SherlockAudit.note(await SherlockAudit.shared.latest)
        for report in await PluginHealth.shared.reports(for: names) {
            entries.append(PluginHealthEntry(health: report, canary: await PluginCanaryStore.shared.report(for: report.plugin),
                                             configured: configured[report.plugin] ?? true,
                                             note: report.plugin == "BulkOSINT" ? audit : nil))
        }
        // A failed canary is as broken as a failing status, whatever the live
        // runs say: that is the case live runs cannot see.
        func order(_ entry: PluginHealthEntry) -> Int {
            entry.canary?.passed == false ? 0 : rank[entry.health.status]!
        }
        return entries.enumerated()
            .sorted { (order($0.element), $0.offset) < (order($1.element), $1.offset) }
            .map(\.element)
    }

    @Sendable
    func auditLog(req: Request) async throws -> Page<AuditLogDTO> {
        let user = try await req.requireRecentSessionUser()
        guard user.isAdmin else {
            throw Abort(.forbidden)
        }
        let page = try await AuditLog.query(on: req.db)
            .sort(\.$createdAt, .descending)
            .paginate(for: req)
        return Page(items: try page.items.map(AuditLogDTO.init), metadata: page.metadata)
    }

    @Sendable
    func auditIntegrity(req: Request) async throws -> AuditIntegrityVerification {
        let user = try await req.requireRecentSessionUser()
        guard user.isAdmin else {
            throw Abort(.forbidden, reason: "Admin access required.")
        }
        guard let configuration = req.application.auditIntegrityConfiguration else {
            throw Abort(.serviceUnavailable, reason: "Signed audit integrity is not configured.")
        }
        let result = try await AuditIntegrityLedger.verify(
            on: req.db,
            configuration: configuration
        )
        await MetricsRegistry.shared.recordAuditIntegrityVerification(result)
        if !result.isValid {
            req.logger.critical(
                "Audit integrity verification failed (code=\(result.failureCode ?? "unknown"))."
            )
        }
        return result
    }

    @Sendable
    func notificationDeliveries(req: Request) async throws -> [NotificationDeliveryJobDTO] {
        let user = try await req.requireRecentSessionUser()
        guard user.isAdmin else { throw Abort(.forbidden, reason: "Admin access required.") }

        let rawStatus = (try? req.query.get(String.self, at: "status"))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let requestedLimit = (try? req.query.get(Int.self, at: "limit")) ?? 50
        guard (1...100).contains(requestedLimit) else {
            throw Abort(.badRequest, reason: "limit must be between 1 and 100.")
        }

        var query = NotificationDeliveryJob.query(on: req.db)
        if let rawStatus, !rawStatus.isEmpty {
            if rawStatus != "all" {
                guard let status = NotificationDeliveryJobStatus(rawValue: rawStatus) else {
                    throw Abort(.badRequest, reason: "Unknown notification delivery status.")
                }
                query = query.filter(\.$statusRaw == status.rawValue)
            }
        } else {
            query = query.filter(\.$statusRaw == NotificationDeliveryJobStatus.deadLetter.rawValue)
        }

        let jobs = try await query
            .sort(\.$updatedAt, .descending)
            .limit(requestedLimit)
            .all()
        return jobs.map(NotificationDeliveryJobDTO.init)
    }

    @Sendable
    func retryNotificationDelivery(req: Request) async throws -> HTTPStatus {
        let user = try await req.requireRecentSessionUser()
        guard user.isAdmin else { throw Abort(.forbidden, reason: "Admin access required.") }
        guard let id = req.parameters.get("id", as: UUID.self),
              let job = try await NotificationDeliveryJob.find(id, on: req.db) else {
            throw Abort(.notFound)
        }
        guard job.status == .deadLetter else {
            throw Abort(.conflict, reason: "Only dead-letter deliveries can be retried.")
        }

        guard let sql = req.db as? SQLDatabase else {
            throw Abort(.internalServerError, reason: "Notification delivery database is unavailable.")
        }
        let now = Date()
        let replayedRows = try await sql.raw("""
            UPDATE notification_delivery_jobs
            SET status = \(bind: NotificationDeliveryJobStatus.pending.rawValue),
                attempt_count = 0,
                next_attempt_at = \(bind: now),
                lease_owner = NULL,
                lease_expires_at = NULL,
                last_failure_code = NULL,
                completed_at = NULL,
                updated_at = \(bind: now)
            WHERE id = \(bind: id)
              AND status = \(bind: NotificationDeliveryJobStatus.deadLetter.rawValue)
            RETURNING id
            """).all()
        guard !replayedRows.isEmpty else {
            // Another administrator may have replayed this row after our read.
            // Never overwrite a lease acquired in that interval.
            throw Abort(.conflict, reason: "Delivery was already replayed.")
        }
        await AuditLogger.log(
            req: req,
            action: "retry_notification_delivery",
            target: id.uuidString.lowercased()
        )
        return .accepted
    }
}

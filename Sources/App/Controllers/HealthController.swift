import Vapor
import Fluent
import Foundation
import SQLKit
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

struct HealthController: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        // Public liveness is deliberately independent of PostgreSQL. A monitor
        // can distinguish a running event loop from dependency readiness without
        // letting an unauthenticated request flood consume the DB pool.
        routes.grouped(ScanRateLimiter(anonMax: 60, authedMax: 120, windowSeconds: 60))
            .get("health", use: health)
        routes.grouped(NoCacheMiddleware())
            .grouped(ScanRateLimiter(anonMax: 30, authedMax: 60, windowSeconds: 60))
            .get("status", use: publicStatus)
        // Readiness is reached directly over the loopback-only application
        // listener by deploy/container gates. nginx explicitly does not publish
        // this path, and the handler independently rejects non-loopback peers.
        routes.get("ready", use: readiness)
        // Authenticated (bearer token or admin session), but a call runs more
        // than a dozen COUNT(*) queries, and the loopback listener is reachable
        // directly by anything on the host — where nginx's limit does not apply.
        // Generous next to a 15-second scrape, bounded next to a loop.
        routes.grouped(ScanRateLimiter(anonMax: 30, authedMax: 60, windowSeconds: 60))
            .get("metrics", use: metrics)
        // Registered at /geolocate (not /api/geolocate) — nginx strips the /api/
        // prefix when forwarding, so the public URL remains /api/geolocate.
        // Rate-limited even though it's now fully offline (bounded CPU per call).
        routes.grouped(ScanRateLimiter(anonMax: 5, authedMax: 30, windowSeconds: 60))
            .post("geolocate", use: geolocate)
    }

    /// Resolve a batch of IPs against the **local** GeoLite2 database.
    ///
    /// Privacy-first: this used to proxy the caller's list of IPs to
    /// `http://ip-api.com` over cleartext HTTP — a third party (and any on-path
    /// observer) learned exactly which hosts were being investigated. It now
    /// answers from a memory-mapped file on disk; nothing leaves the box.
    ///
    ///   • Authentication required — geolocation is an account feature.
    ///   • 4 KB body cap; JSON-array structural check; ≤ 100 entries.
    ///   • Accepts `["1.2.3.4", …]` or `[{"query":"1.2.3.4"}, …]`.
    ///   • Response shape matches the previous ip-api batch (status/query/lat/
    ///     lon/city/regionName/country/countryCode) so the map UI is unchanged.
    @Sendable func geolocate(req: Request) async throws -> [GeoIP.Location] {
        guard try await req.currentUser() != nil else {
            throw Abort(.unauthorized, reason: "Authentication required.")
        }
        guard let bodyData = req.body.data else {
            throw Abort(.badRequest, reason: "Request body required.")
        }
        guard bodyData.readableBytes <= 4096 else {
            throw Abort(.payloadTooLarge, reason: "Body must be ≤ 4 KB.")
        }
        let bodyBytes = Data(bodyData.readableBytesView)
        guard let top = try? JSONSerialization.jsonObject(with: bodyBytes), let arr = top as? [Any] else {
            throw Abort(.badRequest, reason: "Body must be a JSON array.")
        }
        // Normalise both accepted shapes to a flat list of IP strings.
        let queries: [String] = arr.prefix(100).compactMap { item in
            if let s = item as? String { return s }
            if let d = item as? [String: Any], let q = d["query"] as? String { return q }
            return nil
        }

        guard let geo = req.application.geoIP else {
            // No DB loaded — return all-fail rather than 500 so the UI degrades
            // to "no map data" instead of erroring.
            return queries.map { GeoIP.Location(query: $0, status: "fail") }
        }
        return queries.map { geo.lookup($0) }
    }

    @Sendable func health(req: Request) async throws -> Response {
        let payload: [String: Any] = [
            "status": "ok",
            "timestamp": ISO8601DateFormatter().string(from: Date())
        ]
        let data = try JSONSerialization.data(withJSONObject: payload, options: .prettyPrinted)
        return Response(
            status: .ok,
            headers: HTTPHeaders([("Content-Type", "application/json")]),
            body: .init(data: data)
        )
    }

    struct PublicPluginStatus: Content, Equatable, Sendable {
        let name: String
        let description: String
        let category: String
        let requiresAPIKey: Bool
        let requiresOwnership: Bool
        let status: String
        let averageLatencyMs: Int?
        let canaryHealthy: Bool?
        let lastRunAt: Date?
    }

    struct PublicStatusResponse: Content, Equatable, Sendable {
        let overallStatus: String
        let checkedAt: Date
        let totalSources: Int
        let configuredSources: Int
        let operationalCount: Int
        let idleCount: Int
        let degradedCount: Int
        let unavailableCount: Int
        let unconfiguredCount: Int
        let averageLatencyMs: Int?
        let sources: [PublicPluginStatus]
    }

    /// Public, sanitized live status of all registered OSINT modules.
    ///
    /// Deliberately strips raw upstream error strings (`lastFailure`), canary
    /// probe inputs/details, and internal operator notes so the page is safe to
    /// expose publicly without leaking deployment internals.
    @Sendable func publicStatus(req: Request) async throws -> PublicStatusResponse {
        let plugins = ScanController.defaultPlugins
        let reports = await PluginHealth.shared.reports(for: plugins.map(\.name))
        let reportMap = Dictionary(uniqueKeysWithValues: reports.map { ($0.plugin, $0) })

        var items: [PublicPluginStatus] = []
        items.reserveCapacity(plugins.count)

        for plugin in plugins {
            let report = reportMap[plugin.name]
            let canary = await PluginCanaryStore.shared.report(for: plugin.name)
            let configured = plugin.isConfigured
            let status: String
            if !configured {
                status = "unconfigured"
            } else if canary?.passed == false || report?.status == .failing {
                status = "unavailable"
            } else if report?.status == .degraded {
                status = "degraded"
            } else if report?.status == .healthy || canary?.passed == true {
                status = "operational"
            } else {
                status = "idle"
            }
            items.append(PublicPluginStatus(
                name: plugin.name,
                description: plugin.description,
                category: Self.publicCategory(for: plugin.accepts),
                requiresAPIKey: plugin.requiredSecret != nil,
                requiresOwnership: plugin.requiresOwnership,
                status: status,
                averageLatencyMs: configured ? report?.averageMilliseconds : nil,
                canaryHealthy: configured ? canary?.passed : nil,
                lastRunAt: configured ? report?.lastRunAt : nil
            ))
        }

        let rank: [String: Int] = [
            "unavailable": 0,
            "degraded": 1,
            "operational": 2,
            "idle": 3,
            "unconfigured": 4,
        ]
        let sorted = items.sorted { lhs, rhs in
            let lr = rank[lhs.status, default: 5]
            let rr = rank[rhs.status, default: 5]
            if lr != rr { return lr < rr }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }

        let operationalCount = sorted.filter { $0.status == "operational" }.count
        let idleCount = sorted.filter { $0.status == "idle" }.count
        let degradedCount = sorted.filter { $0.status == "degraded" }.count
        let unavailableCount = sorted.filter { $0.status == "unavailable" }.count
        let unconfiguredCount = sorted.filter { $0.status == "unconfigured" }.count
        let configuredSources = sorted.count - unconfiguredCount

        let latencies = sorted.compactMap(\.averageLatencyMs)
        let avgLatency: Int? = latencies.isEmpty
            ? nil
            : Int((Double(latencies.reduce(0, +)) / Double(latencies.count)).rounded())

        let overall: String
        if unavailableCount == 0 && degradedCount == 0 {
            overall = "operational"
        } else if configuredSources > 0 && unavailableCount * 4 > configuredSources {
            overall = "partial_outage"
        } else {
            overall = "degraded"
        }

        return PublicStatusResponse(
            overallStatus: overall,
            checkedAt: Date(),
            totalSources: sorted.count,
            configuredSources: configuredSources,
            operationalCount: operationalCount,
            idleCount: idleCount,
            degradedCount: degradedCount,
            unavailableCount: unavailableCount,
            unconfiguredCount: unconfiguredCount,
            averageLatencyMs: avgLatency,
            sources: sorted
        )
    }

    private static func publicCategory(for accepts: Set<TargetShape>) -> String {
        if accepts == [.email] { return "email" }
        if accepts == [.username] { return "username" }
        if accepts == [.domain] { return "domain" }
        if accepts == [.ipv4] { return "ip" }
        if accepts == [.phone] { return "phone" }
        if accepts.isSubset(of: [.email, .domain]), accepts.contains(.email) { return "email" }
        if accepts.isSubset(of: [.domain, .ipv4]) { return "domain" }
        return "multi"
    }

    @Sendable func readiness(req: Request) async throws -> Response {
        let peerIP = req.remoteAddress?.ipAddress
        let isLocal = peerIP.map(ClientIPResolver.isLoopback)
            ?? (req.application.environment == .testing)
        guard isLocal else {
            // Do not disclose an internal dependency probe if the application is
            // ever accidentally rebound beyond loopback.
            throw Abort(.notFound)
        }

        let dbOk: Bool
        do {
            guard let sql = req.db as? SQLDatabase else {
                throw Abort(.serviceUnavailable, reason: "SQL database unavailable.")
            }
            try await sql.raw("SELECT 1").run()
            dbOk = true
        } catch {
            dbOk = false
        }

        // Sources whose daily canary no longer finds its known account. Kept
        // out of `status`: deploy gates read that as "can serve traffic", and a
        // broken third-party source does not stop the app serving. The host
        // healthcheck reads this field and alerts on it separately.
        let canaryFailing = await PluginCanaryStore.shared.failing()
        let canaryLastRun = await PluginCanaryStore.shared.lastRun()
        let payload: [String: Any] = [
            "status": dbOk ? "ready" : "not_ready",
            "db": dbOk ? "ok" : "error",
            "pluginCanaryFailing": canaryFailing,
            "pluginCanaryLastRun": canaryLastRun.map { ISO8601DateFormatter().string(from: $0) } ?? NSNull(),
            "timestamp": ISO8601DateFormatter().string(from: Date())
        ]
        let data = try JSONSerialization.data(withJSONObject: payload, options: .prettyPrinted)
        return Response(
            status: dbOk ? .ok : .serviceUnavailable,
            headers: HTTPHeaders([("Content-Type", "application/json")]),
            body: .init(data: data)
        )
    }

    /// Prometheus-format metrics scrape endpoint.
    ///
    /// Auth modes (checked in order):
    ///   1. METRICS_TOKEN env var set + matching `Authorization: Bearer <token>`
    ///      → allowed. Constant-time compare. Intended for Prometheus scrapers.
    ///   2. Caller is an authenticated admin session → allowed (legacy / manual).
    ///   3. Otherwise 401 (no METRICS_TOKEN set + not admin) or 403.
    ///
    /// Output format: Prometheus text 0.0.4 with HELP + TYPE comments. Counters
    /// are suffixed `_total` per the Prometheus naming convention; gauges
    /// (scan-status snapshot from the DB) are unsuffixed.
    @Sendable func metrics(req: Request) async throws -> Response {
        // ─── Auth ──────────────────────────────────────────────────────────
        if let expected = try RuntimeSecret.value("METRICS_TOKEN")?
            .trimmingCharacters(in: .whitespaces),
           !expected.isEmpty {
            let provided = req.headers.bearerAuthorization?.token ?? ""
            guard MetricsAuth.constantTimeEqual(provided, expected) else {
                throw Abort(.unauthorized, reason: "Invalid or missing bearer token.")
            }
        } else {
            // Token auth not configured → fall back to admin session.
            let user = try await req.requireRecentSessionUser()
            guard user.isAdmin else {
                throw Abort(.forbidden, reason: "Admin or METRICS_TOKEN required.")
            }
        }

        // ─── Gather ────────────────────────────────────────────────────────
        let totalScans     = (try? await Scan.query(on: req.db).count()) ?? 0
        let totalUsers     = (try? await User.query(on: req.db).count()) ?? 0
        let totalResults   = (try? await App.Result.query(on: req.db).count()) ?? 0
        let completedScans = (try? await Scan.query(on: req.db).filter(\.$statusRaw == "completed").count()) ?? 0
        let failedScans    = (try? await Scan.query(on: req.db).filter(\.$statusRaw == "failed").count()) ?? 0
        let pendingScans   = (try? await Scan.query(on: req.db).filter(\.$statusRaw == "pending").count()) ?? 0
        let runningScans   = (try? await Scan.query(on: req.db).filter(\.$statusRaw == "running").count()) ?? 0
        let activeScheduled = (try? await ScheduledScan.query(on: req.db).filter(\.$isActive == true).count()) ?? 0
        let pluginCacheRows = (try? await PluginCacheEntry.query(on: req.db).count()) ?? 0
        let darkWebPending = (try? await DarkWebInvestigation.query(on: req.db)
            .filter(\.$statusRaw == DarkWebInvestigationStatus.pending.rawValue).count()) ?? 0
        let darkWebRunning = (try? await DarkWebInvestigation.query(on: req.db)
            .filter(\.$statusRaw == DarkWebInvestigationStatus.running.rawValue).count()) ?? 0
        let notificationPending = (try? await NotificationDeliveryJob.query(on: req.db)
            .filter(\.$statusRaw == NotificationDeliveryJobStatus.pending.rawValue).count()) ?? 0
        let notificationProcessing = (try? await NotificationDeliveryJob.query(on: req.db)
            .filter(\.$statusRaw == NotificationDeliveryJobStatus.processing.rawValue).count()) ?? 0
        let notificationDeadLetter = (try? await NotificationDeliveryJob.query(on: req.db)
            .filter(\.$statusRaw == NotificationDeliveryJobStatus.deadLetter.rawValue).count()) ?? 0
        let metricsNow = Date()
        let notificationExpiredLeases = (try? await NotificationDeliveryJob.query(on: req.db)
            .filter(\.$statusRaw == NotificationDeliveryJobStatus.processing.rawValue)
            .filter(\.$leaseExpiresAt <= metricsNow)
            .count()) ?? 0
        let oldestPending = try? await NotificationDeliveryJob.query(on: req.db)
            .filter(\.$statusRaw == NotificationDeliveryJobStatus.pending.rawValue)
            .sort(\.$createdAt, .ascending)
            .first()
        let notificationOldestPendingAge: Int
        if let createdAt = oldestPending?.createdAt {
            notificationOldestPendingAge = max(0, Int(metricsNow.timeIntervalSince(createdAt)))
        } else {
            notificationOldestPendingAge = 0
        }
        let exportPending = (try? await ExportJob.query(on: req.db)
            .filter(\.$statusRaw == ExportJobStatus.pending.rawValue).count()) ?? 0
        let exportProcessing = (try? await ExportJob.query(on: req.db)
            .filter(\.$statusRaw == ExportJobStatus.processing.rawValue).count()) ?? 0
        let exportFailed = (try? await ExportJob.query(on: req.db)
            .filter(\.$statusRaw == ExportJobStatus.failed.rawValue).count()) ?? 0
        let exportExpiredLeases = (try? await ExportJob.query(on: req.db)
            .filter(\.$statusRaw == ExportJobStatus.processing.rawValue)
            .filter(\.$leaseExpiresAt <= metricsNow)
            .count()) ?? 0
        let oldestExport = try? await ExportJob.query(on: req.db)
            .filter(\.$statusRaw == ExportJobStatus.pending.rawValue)
            .sort(\.$createdAt, .ascending)
            .first()
        let exportOldestPendingAge: Int
        if let createdAt = oldestExport?.createdAt {
            exportOldestPendingAge = max(0, Int(metricsNow.timeIntervalSince(createdAt)))
        } else {
            exportOldestPendingAge = 0
        }

        let yesterday    = Date().addingTimeInterval(-86400)
        let scansLast24h = (try? await Scan.query(on: req.db).filter(\.$createdAt >= yesterday).count()) ?? 0

        let snap = await MetricsRegistry.shared.snapshot(
            hostCircuitTripsTotal: await HostCircuitBreaker.shared.tripsTotal,
            hostCircuitsOpen: await HostCircuitBreaker.shared.openCircuitCount(),
            pluginRuns: await PluginHealth.shared.runTotals(),
            pluginsFailing: await PluginHealth.shared
                .reports(for: ScanController.defaultPlugins.map(\.name))
                .filter { $0.status == .failing }.count,
            pluginSkips: await PluginHealth.shared.skipTotals()
        )
        let backup = BackupStatus.current()

        let out = prometheusText(
            totalScans: totalScans,
            totalUsers: totalUsers,
            totalResults: totalResults,
            completedScans: completedScans,
            failedScans: failedScans,
            pendingScans: pendingScans,
            runningScans: runningScans,
            scansLast24h: scansLast24h,
            activeScheduled: activeScheduled,
            pluginCacheRows: pluginCacheRows,
            darkWebPending: darkWebPending,
            darkWebRunning: darkWebRunning,
            notificationPending: notificationPending,
            notificationProcessing: notificationProcessing,
            notificationDeadLetter: notificationDeadLetter,
            notificationExpiredLeases: notificationExpiredLeases,
            notificationOldestPendingAge: notificationOldestPendingAge,
            exportPending: exportPending,
            exportProcessing: exportProcessing,
            exportFailed: exportFailed,
            exportExpiredLeases: exportExpiredLeases,
            exportOldestPendingAge: exportOldestPendingAge,
            snapshot: snap,
            backup: backup
        )

        return Response(
            status: .ok,
            headers: HTTPHeaders([("Content-Type", "text/plain; version=0.0.4; charset=utf-8")]),
            body: .init(string: out)
        )
    }
}

private extension HealthController {
    func prometheusText(
        totalScans: Int,
        totalUsers: Int,
        totalResults: Int,
        completedScans: Int,
        failedScans: Int,
        pendingScans: Int,
        runningScans: Int,
        scansLast24h: Int,
        activeScheduled: Int,
        pluginCacheRows: Int,
        darkWebPending: Int,
        darkWebRunning: Int,
        notificationPending: Int,
        notificationProcessing: Int,
        notificationDeadLetter: Int,
        notificationExpiredLeases: Int,
        notificationOldestPendingAge: Int,
        exportPending: Int,
        exportProcessing: Int,
        exportFailed: Int,
        exportExpiredLeases: Int,
        exportOldestPendingAge: Int,
        snapshot: MetricsRegistry.Snapshot,
        backup: BackupStatus.Snapshot?
    ) -> String {
        var output = ""
        func writeCounter(name: String, help: String, value: UInt64) {
            output += "# HELP \(name) \(help)\n"
            output += "# TYPE \(name) counter\n"
            output += "\(name) \(value)\n"
        }
        func writeGauge(name: String, help: String, value: Int) {
            output += "# HELP \(name) \(help)\n"
            output += "# TYPE \(name) gauge\n"
            output += "\(name) \(value)\n"
        }

        writeGauge(name: "swift_vapor_scans",
                   help: "Total scans currently in the database.", value: totalScans)
        output += "# HELP swift_vapor_scans_by_status Number of scans by lifecycle status.\n"
        output += "# TYPE swift_vapor_scans_by_status gauge\n"
        output += "swift_vapor_scans_by_status{status=\"completed\"} \(completedScans)\n"
        output += "swift_vapor_scans_by_status{status=\"failed\"} \(failedScans)\n"
        output += "swift_vapor_scans_by_status{status=\"pending\"} \(pendingScans)\n"
        output += "swift_vapor_scans_by_status{status=\"running\"} \(runningScans)\n"
        writeGauge(name: "swift_vapor_scans_last_24h",
                   help: "Number of scans created in the last 24 hours.", value: scansLast24h)
        writeGauge(name: "swift_vapor_users",
                   help: "Total registered users.", value: totalUsers)
        writeGauge(name: "swift_vapor_results",
                   help: "Total scan-result rows across the database.", value: totalResults)
        writeGauge(name: "swift_vapor_scheduled_scans_active",
                   help: "Scheduled scans currently active.", value: activeScheduled)
        writeGauge(name: "swift_vapor_plugin_cache_rows",
                   help: "Live (non-expired plus expired-but-unswept) rows in plugin_cache.",
                   value: pluginCacheRows)
        writeGauge(name: "swift_vapor_dark_web_queue_depth",
                   help: "Pending dark-web investigations in the durable queue.",
                   value: darkWebPending)
        writeGauge(name: "swift_vapor_dark_web_jobs_running",
                   help: "Dark-web investigations currently leased to a worker.",
                   value: darkWebRunning)
        writeGauge(name: "swift_vapor_notification_jobs_pending",
                   help: "Durable notification delivery jobs waiting for an attempt.",
                   value: notificationPending)
        writeGauge(name: "swift_vapor_notification_jobs_processing",
                   help: "Durable notification delivery jobs currently leased.",
                   value: notificationProcessing)
        writeGauge(name: "swift_vapor_notification_jobs_dead_letter",
                   help: "Notification delivery jobs requiring operator review.",
                   value: notificationDeadLetter)
        writeGauge(name: "swift_vapor_notification_expired_leases",
                   help: "Notification processing leases past their recovery deadline.",
                   value: notificationExpiredLeases)
        writeGauge(name: "swift_vapor_notification_oldest_pending_age_seconds",
                   help: "Age of the oldest pending notification job, or zero for an empty queue.",
                   value: notificationOldestPendingAge)
        writeGauge(name: "swift_vapor_export_jobs_pending",
                   help: "Asynchronous export jobs waiting for a worker lease.", value: exportPending)
        writeGauge(name: "swift_vapor_export_jobs_processing",
                   help: "Asynchronous export jobs currently leased.", value: exportProcessing)
        writeGauge(name: "swift_vapor_export_jobs_failed",
                   help: "Failed asynchronous export jobs retained for owner inspection.",
                   value: exportFailed)
        writeGauge(name: "swift_vapor_export_expired_leases",
                   help: "Export processing leases past their recovery deadline.",
                   value: exportExpiredLeases)
        writeGauge(name: "swift_vapor_export_oldest_pending_age_seconds",
                   help: "Age of the oldest pending export job, or zero for an empty queue.",
                   value: exportOldestPendingAge)
        writeGauge(name: "swift_vapor_backup_last_success_unixtime",
                   help: "Unix timestamp of the last locally verified encrypted database backup, or zero when unknown.",
                   value: backup?.lastSuccessUnix ?? 0)
        writeGauge(name: "swift_vapor_backup_age_seconds",
                   help: "Age in seconds of the last locally verified encrypted database backup, or minus one when unknown.",
                   value: backup?.ageSeconds ?? -1)
        writeGauge(name: "swift_vapor_backup_fresh",
                   help: "Whether the last locally verified encrypted database backup is within the configured freshness window.",
                   value: backup?.isFresh == true ? 1 : 0)
        writeGauge(name: "swift_vapor_audit_integrity_status",
                   help: "Last full audit-ledger verification: one valid, zero invalid, minus one not yet verified.",
                   value: snapshot.auditIntegrityStatus)
        writeGauge(name: "swift_vapor_audit_integrity_last_verified_unixtime",
                   help: "Unix timestamp of the last full audit-ledger verification, or zero when not yet verified.",
                   value: snapshot.auditIntegrityLastVerifiedUnix)
        writeGauge(name: "swift_vapor_audit_integrity_last_sequence",
                   help: "Audit-ledger sequence covered by the last full verification.",
                   value: snapshot.auditIntegrityLastSequence)
        writeCounter(name: "swift_vapor_plugin_cache_hits_total",
                     help: "Plugin cache lookups that returned a fresh hit since process start.",
                     value: snapshot.pluginCacheHits)
        writeCounter(name: "swift_vapor_plugin_host_circuit_trips_total",
                     help: "Times an upstream host's circuit opened after repeated failures since process start.",
                     value: snapshot.hostCircuitTripsTotal)
        writeGauge(name: "swift_vapor_plugin_host_circuits_open",
                   help: "Upstream hosts currently being skipped because their circuit is open.",
                   value: snapshot.hostCircuitsOpen)
        writeGauge(name: "swift_vapor_plugins_failing",
                   help: "Plugins whose last three live runs all failed (see /api/admin/plugin-health).",
                   value: snapshot.pluginsFailing)
        writeCounter(name: "swift_vapor_plugin_cache_misses_total",
                     help: "Plugin cache lookups that fell through to a live plugin run since process start.",
                     value: snapshot.pluginCacheMisses)
        writeCounter(name: "swift_vapor_audit_log_write_failures_total",
                     help: "Audit writes rolled back because the display log or signed ledger could not be persisted.",
                     value: snapshot.auditLogWriteFailures)
        writeCounter(name: "swift_vapor_audit_integrity_verification_failures_total",
                     help: "Full audit-ledger verifications that detected an integrity failure.",
                     value: snapshot.auditIntegrityVerificationFailures)

        output += "# HELP swift_vapor_notification_deliveries_total Notification delivery attempts and terminal outcomes by channel.\n"
        output += "# TYPE swift_vapor_notification_deliveries_total counter\n"
        for channel in NotificationChannel.allCases.sorted(by: { $0.rawValue < $1.rawValue }) {
            guard let outcomes = snapshot.notificationDeliveries[channel] else { continue }
            for outcome in ["attempted", "succeeded", "failed", "skipped"] {
                guard let count = outcomes[outcome] else { continue }
                output += "swift_vapor_notification_deliveries_total{channel=\"\(channel.rawValue)\",outcome=\"\(outcome)\"} \(count)\n"
            }
        }
        output += "# HELP swift_vapor_plugin_runs_total Live (uncached) plugin runs by outcome since process start.\n"
        output += "# TYPE swift_vapor_plugin_runs_total counter\n"
        for plugin in snapshot.pluginRuns.keys.sorted() {
            for outcome in PluginHealth.Outcome.allCases {
                let count = snapshot.pluginRuns[plugin]?[outcome] ?? 0
                output += "swift_vapor_plugin_runs_total{plugin=\"\(plugin)\",outcome=\"\(outcome.rawValue)\"} \(count)\n"
            }
        }
        output += "# HELP swift_vapor_plugin_skipped_runs_total Live plugin runs skipped because the plugin was failing.\n"
        output += "# TYPE swift_vapor_plugin_skipped_runs_total counter\n"
        for plugin in snapshot.pluginSkips.keys.sorted() {
            output += "swift_vapor_plugin_skipped_runs_total{plugin=\"\(plugin)\"} \(snapshot.pluginSkips[plugin] ?? 0)\n"
        }
        output += "# HELP swift_vapor_notification_job_transitions_total Durable notification job state transitions since process start.\n"
        output += "# TYPE swift_vapor_notification_job_transitions_total counter\n"
        for status in ["succeeded", "skipped", "retry_scheduled", "dead_letter"] {
            output += "swift_vapor_notification_job_transitions_total{status=\"\(status)\"} \(snapshot.notificationJobTransitions[status] ?? 0)\n"
        }
        output += "# HELP swift_vapor_export_jobs_total Export jobs reaching a terminal state since process start.\n"
        output += "# TYPE swift_vapor_export_jobs_total counter\n"
        for status in ["completed", "failed", "cancelled"] {
            output += "swift_vapor_export_jobs_total{status=\"\(status)\"} \(snapshot.exportJobs[status] ?? 0)\n"
        }
        output += "# HELP swift_vapor_dark_web_jobs_total Dark-web jobs finished by terminal status since process start.\n"
        output += "# TYPE swift_vapor_dark_web_jobs_total counter\n"
        for status in snapshot.darkWebJobs.keys.sorted() {
            output += "swift_vapor_dark_web_jobs_total{status=\"\(status)\"} \(snapshot.darkWebJobs[status] ?? 0)\n"
        }
        output += "# HELP swift_vapor_sensitive_field_failures_total Encrypted fields rejected because authenticated decryption failed.\n"
        output += "# TYPE swift_vapor_sensitive_field_failures_total counter\n"
        for field in FieldCrypto.StoredField.allCases.sorted(by: { $0.rawValue < $1.rawValue }) {
            for reason in FieldCrypto.DecryptionReason.allCases {
                let count = snapshot.sensitiveFieldFailures[field]?[reason] ?? 0
                output += "swift_vapor_sensitive_field_failures_total{field=\"\(field.rawValue)\",reason=\"\(reason.rawValue)\"} \(count)\n"
            }
        }
        return output
    }
}

/// Constant-time string compare for the metrics bearer token. A length-leak
/// is acceptable for a non-secret-length token; what we guard against is the
/// content-comparison early-exit that lets an attacker derive the token byte
/// by byte from response timing.
enum MetricsAuth {
    static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let aBytes = Array(a.utf8)
        let bBytes = Array(b.utf8)
        guard aBytes.count == bBytes.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<aBytes.count {
            diff |= aBytes[i] ^ bBytes[i]
        }
        return diff == 0
    }
}

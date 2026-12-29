import Vapor
import Fluent
import SQLKit

/// Applies the retention policy: scans (and their results via cascade), audit
/// entries, cached plugin answers and sessions past their time are deleted.
///
/// Runs shortly after boot and then once a day. The first run cannot wait a full
/// day: a process that is redeployed daily would never reach it, and the promised
/// retention would silently not happen.
struct ScanCleanupLifecycle: LifecycleHandler {
    private let initialDelay: Duration
    private let interval: Duration

    init(initialDelay: Duration = .seconds(300), interval: Duration = .seconds(86400)) {
        self.initialDelay = initialDelay
        self.interval = interval
    }

    func didBoot(_ app: Application) throws {
        let cleanupInterval = interval
        var delay = initialDelay
        Task.detached(priority: .background) {
            while !Task.isCancelled {
                try? await Task.sleep(for: delay)
                delay = cleanupInterval
                guard !Task.isCancelled else { break }
                guard let db = app.databases.database(
                    nil, logger: app.logger, on: app.eventLoopGroup.any()
                ) else { continue }
                // Retention sweep — must run per-user with each user's effective
                // policy. The previous version ran a hard 30-day global delete
                // FIRST, which would silently destroy scans of users who had
                // configured 90- or 365-day retention before their per-user
                // loop got a chance to apply.
                //
                // New flow:
                //   1. Anonymous scans (no owner) — default 30 days.
                //   2. Each user with an explicit policy — nil means the user
                //      selected "Never" and must not be silently treated as 30.
                let now = Date()
                let defaultCutoff = now.addingTimeInterval(-30 * 86400)

                do {
                    try await Scan.query(on: db)
                        .filter(\.$user.$id == nil)
                        .filter(\.$createdAt < defaultCutoff)
                        .delete()
                } catch {
                    app.logger.error("CleanupJob: anonymous scan cleanup failed: \(error)")
                }

                let allUsers = (try? await User.query(on: db).all()) ?? []
                for user in allUsers {
                    guard let userID = user.id else { continue }
                    guard let days = user.retentionDays else { continue }
                    let userCutoff = now.addingTimeInterval(-Double(days) * 86400)
                    do {
                        try await Scan.query(on: db)
                            .filter(\.$user.$id == userID)
                            .filter(\.$createdAt < userCutoff)
                            .delete()
                    } catch {
                        app.logger.error("CleanupJob: cleanup for user_id=\(userID) failed: \(error)")
                    }
                }
                app.logger.info("CleanupJob: completed retention sweep across \(allUsers.count) user(s)")

                // Audit-log retention — keep ≤ 90 days. Without this the
                // audit_logs table grows forever; admins eventually face an
                // unusable log list and an oversized backup.
                let auditCutoff = now.addingTimeInterval(-90 * 86400)
                do {
                    while true {
                        let removed = try await db.transaction { transaction in
                            let expired = try await AuditLog.query(on: transaction)
                                .filter(\.$createdAt < auditCutoff)
                                .sort(\.$createdAt, .ascending)
                                .limit(200)
                                .all()
                            guard !expired.isEmpty else { return 0 }
                            if let configuration = app.auditIntegrityConfiguration {
                                for entry in expired {
                                    try await AuditIntegrityLedger.recordRetention(
                                        auditLogID: try entry.requireID(),
                                        on: transaction,
                                        configuration: configuration
                                    )
                                }
                            }
                            let ids = try expired.map { try $0.requireID() }
                            try await AuditLog.query(on: transaction)
                                .filter(\.$id ~~ ids)
                                .delete()
                            return ids.count
                        }
                        if removed == 0 { break }
                    }
                } catch {
                    app.logger.error("CleanupJob: audit log cleanup failed: \(error)")
                }

                // Plugin cache — drop entries past their TTL. The indexed
                // expires_at column makes this an O(log n) range delete.
                do {
                    try await PluginCacheEntry.query(on: db)
                        .filter(\.$expiresAt < now)
                        .delete()
                } catch {
                    app.logger.error("CleanupJob: plugin cache cleanup failed: \(error)")
                }

                // Session rows — the .fluent driver never expires them
                // server-side. No session is valid past the absolute lifetime,
                // so a row older than that (and a day's margin) is only a
                // stored identifier waiting to leak. The
                // startup migration is fail-closed on PostgreSQL, so a missing
                // created_at column cannot silently accumulate rows forever.
                if let sql = db as? SQLDatabase {
                    let sessionCutoff = now.addingTimeInterval(-SessionSecurity.absoluteTTL - 86400)
                    do {
                        try await sql.raw("DELETE FROM _fluent_sessions WHERE created_at < \(bind: sessionCutoff)").run()
                    } catch {
                        app.logger.error("CleanupJob: session cleanup failed: \(error)")
                    }
                }
            }
        }
    }
}

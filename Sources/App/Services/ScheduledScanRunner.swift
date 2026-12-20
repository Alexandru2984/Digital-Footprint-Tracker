import Vapor
import Fluent
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

struct ScheduledScanRunner: LifecycleHandler {
    func didBoot(_ application: Application) throws {
        application.logger.info("[ScheduledScanRunner] Starting background scheduler.")
        let app = application
        Task {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 60 * 1_000_000_000) // 1-minute tick
                await runDueScheduledScansOnce(app: app)
            }
        }
    }
}

/// One bounded scheduler tick. Internal visibility keeps the quarantine path
/// directly regression-testable without booting an endless lifecycle loop.
func runDueScheduledScansOnce(app: Application) async {
    let db = app.db
    let now = Date()
    let due: [ScheduledScan]
    do {
        due = try await ScheduledScan.query(on: db)
            .filter(\.$isActive == true)
            .filter(\.$nextRunAt <= now)
            .limit(20)
            .all()
    } catch {
        app.logger.error("[ScheduledScanRunner] Failed to query scheduled scans: \(error)")
        return
    }

    for ss in due {
        let rawInput: String
        do {
            rawInput = try ss.input
        } catch let failure as FieldCrypto.DecryptionFailure {
            await SensitiveFieldFailureReporter.report(
                failure,
                app: app,
                context: "scheduled_scan"
            )
            // Quarantine this recurring source. Leaving it active would retry the
            // same unreadable ciphertext every minute and create an alert storm.
            ss.isActive = false
            ss.lastRunAt = now
            do {
                try await ss.save(on: db)
            } catch {
                app.logger.error("[ScheduledScanRunner] Failed to quarantine unreadable schedule \(ss.id?.uuidString ?? "unknown").")
            }
            continue
        } catch {
            app.logger.error("[ScheduledScanRunner] Failed to read encrypted schedule input.")
            continue
        }
        let userID = ss.$user.id
        guard let owner = try? await User.find(userID, on: db), owner.emailVerified else {
            app.logger.warning("[ScheduledScanRunner] Disabling schedule \(ss.id?.uuidString ?? "?") for an unverified or missing owner.")
            ss.isActive = false
            try? await ss.save(on: db)
            continue
        }
        // Defense in depth: re-validate the stored input every cycle. Rows
        // inserted before validation was added (or via direct DB writes) are
        // skipped here instead of being dispatched to plugins.
        let input: String
        do {
            input = try InputValidator.validateScanInput(rawInput)
        } catch {
            app.logger.warning("[ScheduledScanRunner] Skipping scan \(ss.id?.uuidString ?? "?") — input failed validation: \(error)")
            // Advance the schedule so we don't busy-loop on this row.
            ss.lastRunAt = now
            ss.nextRunAt = ss.interval == .daily
                ? now.addingTimeInterval(86400)
                : now.addingTimeInterval(604800)
            try? await ss.save(on: db)
            continue
        }
        let scheduleID = ss.id?.uuidString ?? "unknown"
        app.logger.info("[ScheduledScanRunner] Running schedule \(scheduleID).")

        let plan = await TargetOwnership.backgroundPlan(input: input, owner: owner, on: db)
        let newScan = Scan(input: input)
        newScan.$user.id = userID
        newScan.skippedChecks = plan.skipped
        do {
            try await newScan.save(on: db)
        } catch {
            app.logger.error("[ScheduledScanRunner] Failed to save scan: \(error)")
            continue
        }
        let scanID = newScan.id!

        // Update timing before running so we don't requeue on crash.
        ss.lastRunAt = now
        ss.nextRunAt = ss.interval == .daily
            ? now.addingTimeInterval(86400)
            : now.addingTimeInterval(604800)
        try? await ss.save(on: db)

        // Detach so we can keep dispatching other due scans without waiting
        // for plugin execution to finish.
        let policy = ss.alertPolicy
        Task {
            await finishScheduledScan(
                scanID: scanID,
                input: input,
                plugins: plan.plugins,
                userID: userID,
                scheduleID: scheduleID,
                policy: policy,
                app: app
            )
        }
    }
}

private func finishScheduledScan(
    scanID: UUID,
    input: String,
    plugins: [any FootprintPlugin],
    userID: UUID,
    scheduleID: String,
    policy: ScheduledScan.AlertPolicy = .default,
    app: Application
) async {
    let db = app.db
    // Hand plugin execution off to the shared runner: same deadline, registry,
    // persistence and terminal status behavior as interactive scans.
    let runnableCount = ScanPluginRunner.applicablePlugins(plugins, for: input).count
    await ScanProgressTracker.shared.start(scanID: scanID, total: runnableCount)
    // Monitor mode deliberately bypasses cache so upstream changes remain visible.
    await ScanPluginRunner.run(
        scanID: scanID,
        input: input,
        plugins: plugins,
        app: app,
        useCache: false,
        pivotDepth: 0
    )

    let allResults = (try? await App.Result.query(on: db)
        .filter(\.$scan.$id == scanID).all()) ?? []
    // The last few completed runs, not just the last: a source that missed one
    // run (skipped while failing, or timed out) still has its findings in an
    // earlier one, so they do not come back as "new" when it recovers.
    let recentScans = (try? await Scan.query(on: db)
        .filterInput(input)
        .filter(\.$user.$id == userID)
        .filter(\.$statusRaw == "completed")
        .filter(\.$id != scanID)
        .sort(\.$createdAt, .descending)
        .limit(MonitorFingerprint.baselineRuns)
        .all()) ?? []
    let previousScan = recentScans.first
    var firedDiffAlert = false

    do {
        if let prev = previousScan, let prevID = prev.id {
            let prevResults = (try? await App.Result.query(on: db)
                .filter(\.$scan.$id == prevID).all()) ?? []
            let baselineIDs = recentScans.compactMap(\.id)
            let baselineResults = (try? await App.Result.query(on: db)
                .filter(\.$scan.$id ~~ baselineIDs).all()) ?? prevResults
            let seenBefore = Set(try baselineResults.map(MonitorFingerprint.of))
            let suppressed = (try? await FindingDecisionController.suppressedFingerprints(
                for: userID, target: input, on: db
            )) ?? []
            let newResults = try allResults.filter {
                let fp = try MonitorFingerprint.of($0)
                return !seenBefore.contains(fp) && !suppressed.contains(fp)
            }
            let toInput: (App.Result) throws -> IdentitySynthesizer.Input = {
                IdentitySynthesizer.Input(
                    source: $0.source,
                    type: $0.type,
                    confidence: $0.confidenceScore,
                    metadata: try $0.metadataObject ?? [:],
                    rawData: try $0.rawData
                )
            }
            let exposureDelta = ExposureDiff.between(
                previous: try prevResults.map(toInput),
                current: try allResults.map(toInput)
            )
            let exposureLine = exposureDelta.hasExposureChange ? exposureDelta.headline : ""
            let newFixes = try MonitorFingerprint.newUrgentFixes(current: allResults, baseline: baselineResults)
                .filter { !suppressed.contains($0.id) }
            let risk = try RiskScorer.compute(results: allResults)
            let newBreachesCount = newResults.filter { RiskScorer.category(for: $0.type) == .breach }.count
            let newPortsCount = exposureDelta.newPorts.reduce(0) { $0 + $1.ports.count }
            let shouldAlert = policy.shouldAlert(
                riskScore: risk.value,
                newResultsCount: newResults.count,
                newPortsCount: newPortsCount,
                newCVEsCount: exposureDelta.newCVEs.count,
                newBreachesCount: newBreachesCount,
                newUrgentFixesCount: newFixes.count
            )
            if shouldAlert {
                var seen = Set<String>()
                let distinctSources = newResults
                    .map { $0.source }
                    .filter { seen.insert($0).inserted }
                let preview = distinctSources.prefix(5).joined(separator: ", ")
                let remainder = max(0, distinctSources.count - 5)
                let sourceLine = remainder > 0 ? "\(preview), +\(remainder) more" : preview
                let message: String
                if let first = newFixes.first {
                    message = "🔧 New fix needed for \u{201C}\(String(input.prefix(30)))\u{201D}: \(first.title)"
                        + (newFixes.count > 1 ? " (+\(newFixes.count - 1) more)" : "")
                } else if exposureLine.isEmpty {
                    message = "🆕 \(newResults.count) new finding\(newResults.count == 1 ? "" : "s") "
                        + "for \u{201C}\(String(input.prefix(30)))\u{201D}: \(sourceLine)"
                } else {
                    message = "🚨 New exposure for \u{201C}\(String(input.prefix(30)))\u{201D}: \(exposureLine)"
                }
                let notification = ScanNotification(
                    userID: userID,
                    scanID: scanID,
                    message: message,
                    newResultsCount: newResults.count
                )
                try? await notification.save(on: db)

                if (try? await User.find(userID, on: db)) != nil {
                    var body = "Your monitored target '\(input)' has \(newResults.count) new result(s).\n"
                    if !exposureLine.isEmpty { body += "New exposure: \(exposureLine)\n" }
                    body += MonitorFingerprint.fixLines(newFixes)
                    body += "Sources: \(sourceLine)\nRisk: \(risk.level.rawValue) (\(risk.value)/100)."
                    let title: String
                    if let first = newFixes.first {
                        title = "🔧 Fix needed [\(first.priority.rawValue.capitalized)]: \(String(input.prefix(30)))"
                    } else if exposureLine.isEmpty {
                        title = "Monitor Alert [\(risk.level.rawValue)]: \(newResults.count) new for \(String(input.prefix(30)))"
                    } else {
                        title = "🚨 Exposure Alert [\(risk.level.rawValue)]: \(String(input.prefix(30)))"
                    }
                    _ = try await NotificationOutbox.enqueue(
                        userID: userID,
                        title: title,
                        message: body,
                        scanID: scanID,
                        idempotencyKey: "scheduled-diff:\(scanID.uuidString.lowercased())",
                        app: app
                    )
                    firedDiffAlert = true
                }
                let logMessage = "[ScheduledScanRunner] Schedule \(scheduleID): "
                    + "\(newResults.count) new finding(s); \(newFixes.count) new urgent fix(es); "
                    + "exposure_changed=\(!exposureLine.isEmpty)"
                app.logger.info("\(logMessage)")
            }
        }

        if !firedDiffAlert,
           let user = try? await User.find(userID, on: db),
           user.verboseAlerts {
            let risk = try RiskScorer.compute(results: allResults)
            _ = try await NotificationOutbox.enqueue(
                userID: userID,
                title: "Scheduled Scan Complete: \(String(input.prefix(30)))",
                message: "Scheduled scan for '\(input)' completed with \(allResults.count) result(s). Risk: \(risk.level.rawValue) (\(risk.value)/100).",
                scanID: scanID,
                idempotencyKey: "scheduled-complete:\(scanID.uuidString.lowercased())",
                app: app
            )
        }
    } catch let failure as FieldCrypto.DecryptionFailure {
        await SensitiveFieldFailureReporter.report(
            failure,
            app: app,
            context: "scheduled_scan_diff"
        )
    } catch {
        app.logger.error("[ScheduledScanRunner] Schedule \(scheduleID): diff processing failed.")
    }
}

/// What makes a monitored finding "the same" from one scheduled run to the
/// next. The raw text is the wrong key for an account: plugins write live
/// counters into it ("Followers: 594636 | Posts: 4172"), so the same account
/// read as new on every run. Accounts are keyed by their profile, subdomains
/// by name, and everything else, where a changed text is a real change (a new
/// breach in the list, a new open port), by its text as before.
enum MonitorFingerprint {
    /// How many earlier completed runs a finding is compared against.
    static let baselineRuns = 3

    static let accountTypes: Set<String> = [
        "account_presence", "social_media", "identity_proof", "avatar_presence", "developer_identity"
    ]

    static func of(_ result: App.Result) throws -> String {
        try of(source: result.source, type: result.type, metadata: result.metadataObject ?? [:],
               rawData: result.rawData)
    }

    static func of(source: String, type: String, metadata: [String: String], rawData: String) -> String {
        let identity: String?
        if accountTypes.contains(type) {
            identity = (metadata["profileURL"] ?? metadata["username"]).map { $0.lowercased() }
        } else if type == "subdomain" {
            identity = metadata["subdomain"]?.lowercased()
        } else if type == "certificate_expiring" {
            // The text counts the days down; the certificate is the same one.
            identity = metadata["domain"].map { "\($0.lowercased())|\(metadata["expires"] ?? "")" }
        } else {
            identity = nil
        }
        return "\(source):\(type):" + (identity.map { "id=\($0)" } ?? String(rawData.prefix(200)))
    }

    /// Critical and high fixes the current run calls for that none of the
    /// baseline runs did: what the alert leads with. Keyed by `Fix.id`, so a
    /// fix whose wording moves (days left, a count) is not new.
    static func newUrgentFixes(current: [App.Result], baseline: [App.Result]) throws -> [Remediation.Fix] {
        let before = Set(try Remediation.fixes(for: baseline).map(\.id))
        return try Remediation.fixes(for: current).filter {
            ($0.priority == .critical || $0.priority == .high) && !before.contains($0.id)
        }
    }

    /// The alert body's list: at most three fixes, then how many more.
    static func fixLines(_ fixes: [Remediation.Fix]) -> String {
        guard !fixes.isEmpty else { return "" }
        var out = "What to fix now:\n"
        for fix in fixes.prefix(3) {
            out += "- [\(fix.priority.rawValue.uppercased())] \(fix.title)\n"
        }
        if fixes.count > 3 { out += "- and \(fixes.count - 3) more in the scan's Surface tab\n" }
        return out
    }
}

import Fluent
import Foundation
import Vapor

/// GET /scans/:scanID/remediation — the scan's security findings as a
/// prioritised fix list (see `Remediation`). Same owner/capability
/// authorization as the timeline and identity views; when the caller is the
/// scan's owner, active triage / risk-acceptance decisions are attached.
struct RemediationController: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        routes.grouped(NoCacheMiddleware())
            .grouped(ScanRateLimiter(anonMax: 20, authedMax: 120, windowSeconds: 60))
            .get("scans", ":scanID", "remediation", use: getFixes)
    }

    @Sendable
    func getFixes(req: Request) async throws -> [Remediation.Fix] {
        let scan = try await Scan.readableWithResults(req, parameter: "scanID")
        var fixes = try Remediation.fixes(for: scan.results)
        if let user = try await req.currentUser(),
           let userID = user.id,
           scan.$user.id == userID {
            let input = try scan.input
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
        return fixes
    }
}

import Fluent
import Foundation
import Vapor

struct FindingDecisionDTO: Content, Equatable, Sendable {
    let id: String
    let fingerprint: String
    let status: String
    let note: String?
    let expiresAt: Double?
    let active: Bool
    let updatedAt: Double?

    init(_ decision: FindingDecision, now: Date = Date()) throws {
        self.id = decision.id?.uuidString ?? ""
        self.fingerprint = decision.fingerprint
        self.status = decision.status.rawValue
        self.note = try decision.note
        self.expiresAt = decision.expiresAt.map { $0.timeIntervalSince1970 }
        self.active = decision.isActive(at: now)
        self.updatedAt = decision.updatedAt.map { $0.timeIntervalSince1970 }
    }
}

struct FindingDecisionController: RouteCollection {
    static let maxDecisionsPerTarget = 200
    static let maxFingerprintLength = 256
    static let maxNoteLength = 1000

    func boot(routes: RoutesBuilder) throws {
        let limited = routes.grouped(NoCacheMiddleware())
            .grouped(ScanRateLimiter(anonMax: 0, authedMax: 120, windowSeconds: 60))
        limited.get("scans", ":scanID", "decisions", use: listForScan)
        limited.put("scans", ":scanID", "decisions", use: upsertForScan)
        limited.delete("findings", "decisions", ":id", use: deleteDecision)
    }

    @Sendable
    func listForScan(req: Request) async throws -> [FindingDecisionDTO] {
        guard let user = try await req.currentUser(), let userID = user.id else {
            throw Abort(.unauthorized)
        }
        let scan = try await ownedScan(req, userID: userID)
        let target = try scan.input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let decisions = try await Self.decisions(for: userID, target: target, on: req.db)
        let now = Date()
        return try decisions.map { try FindingDecisionDTO($0, now: now) }
    }

    struct UpsertBody: Content {
        let fingerprint: String
        let status: String
        let note: String?
        let expiresInDays: Int?
    }

    @Sendable
    func upsertForScan(req: Request) async throws -> FindingDecisionDTO {
        guard let user = try await req.currentUser(), let userID = user.id else {
            throw Abort(.unauthorized)
        }
        let scan = try await ownedScan(req, userID: userID)
        let body = try req.content.decode(UpsertBody.self)
        let fingerprint = body.fingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !fingerprint.isEmpty, fingerprint.count <= Self.maxFingerprintLength else {
            throw Abort(.badRequest, reason: "Fingerprint must be 1–\(Self.maxFingerprintLength) characters.")
        }
        guard let status = FindingDecision.Status(rawValue: body.status) else {
            throw Abort(.badRequest, reason: "Status must be 'open', 'investigating', 'mitigated', or 'accepted_risk'.")
        }
        if let note = body.note, note.count > Self.maxNoteLength {
            throw Abort(.badRequest, reason: "Note must be at most \(Self.maxNoteLength) characters.")
        }
        let expiresAt: Date?
        if let days = body.expiresInDays {
            guard (1...365).contains(days) else {
                throw Abort(.badRequest, reason: "expiresInDays must be between 1 and 365.")
            }
            expiresAt = Date().addingTimeInterval(Double(days) * 86_400)
        } else {
            expiresAt = nil
        }

        let target = try scan.input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let candidates = FieldCrypto.blindIndexCandidates(target)
        // swiftlint:disable:next first_where
        let existing = try await FindingDecision.query(on: req.db)
            .filter(\.$user.$id == userID)
            .filter(\.$targetHash ~~ candidates)
            .filter(\.$fingerprint == fingerprint)
            .first()

        let decision: FindingDecision
        if let existing {
            existing.setTarget(target)
            existing.status = status
            existing.setNote(body.note)
            existing.expiresAt = expiresAt
            try await existing.save(on: req.db)
            decision = existing
        } else {
            let count = try await FindingDecision.query(on: req.db)
                .filter(\.$user.$id == userID)
                .filter(\.$targetHash ~~ candidates)
                .count()
            guard count < Self.maxDecisionsPerTarget else {
                throw Abort(.tooManyRequests, reason: "Maximum \(Self.maxDecisionsPerTarget) decisions per target.")
            }
            let created = FindingDecision(
                userID: userID,
                target: target,
                fingerprint: fingerprint,
                status: status,
                note: body.note,
                expiresAt: expiresAt
            )
            try await created.save(on: req.db)
            decision = created
        }

        await AuditLogger.log(req: req, action: "finding_decision", target: "\(target):\(fingerprint):\(status.rawValue)")
        return try FindingDecisionDTO(decision)
    }

    @Sendable
    func deleteDecision(req: Request) async throws -> HTTPStatus {
        guard let user = try await req.currentUser(), let userID = user.id else {
            throw Abort(.unauthorized)
        }
        guard let idStr = req.parameters.get("id"), let id = UUID(uuidString: idStr) else {
            throw Abort(.badRequest)
        }
        guard let decision = try await FindingDecision.find(id, on: req.db),
              decision.$user.id == userID else {
            throw Abort(.notFound)
        }
        try await decision.delete(on: req.db)
        await AuditLogger.log(req: req, action: "finding_decision_deleted", target: id.uuidString.lowercased())
        return .noContent
    }

    /// Loads all decisions for a user and target across current/legacy blind-index keys.
    static func decisions(
        for userID: UUID,
        target: String,
        on db: Database
    ) async throws -> [FindingDecision] {
        let normalized = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let hashes = FieldCrypto.blindIndexCandidates(normalized)
        return try await FindingDecision.query(on: db)
            .filter(\.$user.$id == userID)
            .filter(\.$targetHash ~~ hashes)
            .sort(\.$updatedAt, .descending)
            .all()
    }

    /// Active fingerprints marked `accepted_risk` or `mitigated` for alert suppression.
    static func suppressedFingerprints(
        for userID: UUID,
        target: String,
        at now: Date = Date(),
        on db: Database
    ) async throws -> Set<String> {
        let all = try await decisions(for: userID, target: target, on: db)
        return Set(all.filter { $0.isSuppressed(at: now) }.map(\.fingerprint))
    }

    private func ownedScan(_ req: Request, userID: UUID) async throws -> Scan {
        guard let idStr = req.parameters.get("scanID"), let scanID = UUID(uuidString: idStr) else {
            throw Abort(.badRequest, reason: "Invalid scanID")
        }
        guard let scan = try await Scan.find(scanID, on: req.db), scan.$user.id == userID else {
            throw Abort(.notFound)
        }
        return scan
    }
}

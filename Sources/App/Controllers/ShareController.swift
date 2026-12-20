import Vapor
import Fluent
import Crypto
import SQLKit

struct ShareController: RouteCollection {
    static let maxActiveSharesPerScan = 20
    static let maxActiveSharesPerBoard = 20
    static let minExpirySeconds = 300
    static let maxExpirySeconds = 30 * 24 * 60 * 60
    static let defaultExpirySeconds = 7 * 24 * 60 * 60
    static let maxViewCap = 1_000

    func boot(routes: RoutesBuilder) throws {
        let noCache = routes.grouped(NoCacheMiddleware())
        noCache.grouped(ScanRateLimiter(anonMax: 5, authedMax: 10, windowSeconds: 60))
            .post("scans", ":scanID", "share", use: createShare)
        noCache.get("scans", ":scanID", "shares", use: listShares)
        noCache.delete("shares", ":shareID", use: deleteShare)

        noCache.grouped(ScanRateLimiter(anonMax: 5, authedMax: 10, windowSeconds: 60))
            .post("investigations", ":id", "share", use: createBoardShare)
        noCache.get("investigations", ":id", "shares", use: listBoardShares)
        noCache.delete("investigation-shares", ":shareID", use: deleteBoardShare)

        // Public endpoints increment view_count atomically under lock so
        // burn-after-reading / maxViews links cannot be bypassed concurrently.
        noCache.grouped(ScanRateLimiter(anonMax: 30, authedMax: 60, windowSeconds: 60))
            .get("share", ":token", use: viewShare)
        noCache.grouped(ScanRateLimiter(anonMax: 5, authedMax: 10, windowSeconds: 60))
            .post("share", use: viewShareFromBody)
        noCache.grouped(ScanRateLimiter(anonMax: 5, authedMax: 10, windowSeconds: 60))
            .post("share", ":token", use: viewShare)

        noCache.grouped(ScanRateLimiter(anonMax: 30, authedMax: 60, windowSeconds: 60))
            .get("share", "board", ":token", use: viewBoardShare)
        noCache.grouped(ScanRateLimiter(anonMax: 5, authedMax: 10, windowSeconds: 60))
            .post("share", "board", use: viewBoardShareFromBody)
        noCache.grouped(ScanRateLimiter(anonMax: 5, authedMax: 10, windowSeconds: 60))
            .post("share", "board", ":token", use: viewBoardShare)
    }

    struct CreateShareRequest: Content {
        let expiresIn: Int?   // seconds from now
        let password: String?
        let maxViews: Int?    // 1 = burn after reading

        init(expiresIn: Int? = nil, password: String? = nil, maxViews: Int? = nil) {
            self.expiresIn = expiresIn
            self.password = password
            self.maxViews = maxViews
        }
    }

    struct ShareResponse: Content {
        let id: String
        let token: String
        let url: String
        let expiresAt: Double?
        let maxViews: Int?
        let createdAt: Double?
    }

    struct ShareDetail: Content {
        let id: String
        let expiresAt: Double?
        let viewCount: Int
        let maxViews: Int?
        let remainingViews: Int?
        let createdAt: Double?
        let hasPassword: Bool
    }

    struct SharedReportResponse: Content {
        struct ScanDTO: Content {
            let id: String
            let input: String
            let status: String
            let riskScore: Int
            let riskLevel: String
            let completedAt: Double?
            let scannedAt: Double?
            let unavailableSources: [String]
            let skippedChecks: [String]
            let skipReason: String?
        }
        struct ResultDTO: Content {
            let id: String?
            let source: String
            let type: String
            let confidenceScore: Double
            let rawData: String
            let metadata: [String: String]?
        }
        let scan: ScanDTO
        let results: [ResultDTO]
        let riskFactors: [RiskScorer.Factor]
        let dossier: Dossier.Summary
        let fixes: [Remediation.Fix]
        let sharedAt: Double?
        let viewCount: Int
        let maxViews: Int?
        let remainingViews: Int?
    }

    struct SharedBoardResponse: Content {
        let name: String
        let data: String
        let sharedAt: Double?
        let viewCount: Int
        let maxViews: Int?
        let remainingViews: Int?
    }

    // MARK: - Scan Shares

    @Sendable
    func createShare(req: Request) async throws -> ShareResponse {
        let user = try await mutationUser(req)
        guard let scanIDStr = req.parameters.get("scanID"),
              let scanID = UUID(uuidString: scanIDStr) else {
            throw Abort(.badRequest, reason: "Invalid scanID")
        }
        guard let scan = try await Scan.find(scanID, on: req.db),
              scan.$user.id == user.id else {
            throw Abort(.notFound)
        }

        let body = try req.content.decode(CreateShareRequest.self)
        let (expiresAt, passwordHash, maxViews) = try await validateShareOptions(body, on: req)

        let token = [UInt8].random(count: 24).base64URLEncoded()
        let tokenHash = sha256Hex(token)
        let share = SharedReport(
            scanID: scanID,
            tokenHash: tokenHash,
            expiresAt: expiresAt,
            passwordHash: passwordHash,
            maxViews: maxViews
        )
        try await req.db.transaction { database in
            if let sql = database as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw("SELECT id FROM scans WHERE id = \(bind: scanID) FOR UPDATE").run()
            }
            try await SharedReport.query(on: database)
                .filter(\.$scanID == scanID)
                .filter(\.$expiresAt < Date())
                .delete()
            let activeShareCount = try await SharedReport.query(on: database)
                .filter(\.$scanID == scanID)
                .count()
            guard activeShareCount < Self.maxActiveSharesPerScan else {
                throw Abort(.tooManyRequests, reason: "Maximum \(Self.maxActiveSharesPerScan) active links per scan.")
            }
            try await share.save(on: database)
        }
        await AuditLogger.log(req: req, action: "share_created", target: scanID.uuidString)

        let baseURL = (Environment.get("BASE_URL") ?? "https://swift.micutu.com")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return ShareResponse(
            id: try share.requireID().uuidString,
            token: token,
            url: "\(baseURL)/share#\(token)",
            expiresAt: expiresAt.timeIntervalSince1970,
            maxViews: maxViews,
            createdAt: share.createdAt.map { $0.timeIntervalSince1970 }
        )
    }

    @Sendable
    func listShares(req: Request) async throws -> [ShareDetail] {
        guard let user = try await req.currentUser() else {
            throw Abort(.unauthorized)
        }
        guard let scanIDStr = req.parameters.get("scanID"),
              let scanID = UUID(uuidString: scanIDStr) else {
            throw Abort(.badRequest, reason: "Invalid scanID")
        }
        guard let scan = try await Scan.find(scanID, on: req.db),
              scan.$user.id == user.id else {
            throw Abort(.notFound)
        }

        let shares = try await SharedReport.query(on: req.db)
            .filter(\.$scanID == scanID)
            .sort(\.$createdAt, .descending)
            .all()

        return try shares.map { s in
            ShareDetail(
                id: try s.requireID().uuidString,
                expiresAt: s.expiresAt.map { $0.timeIntervalSince1970 },
                viewCount: s.viewCount,
                maxViews: s.maxViews,
                remainingViews: s.maxViews.map { max(0, $0 - s.viewCount) },
                createdAt: s.createdAt.map { $0.timeIntervalSince1970 },
                hasPassword: s.passwordHash != nil
            )
        }
    }

    @Sendable
    func deleteShare(req: Request) async throws -> HTTPStatus {
        let user = try await mutationUser(req)
        guard let rawShareID = req.parameters.get("shareID"),
              let shareID = UUID(uuidString: rawShareID),
              let share = try await SharedReport.find(shareID, on: req.db),
              let scan = try await Scan.find(share.scanID, on: req.db),
              scan.$user.id == user.id else {
            throw Abort(.notFound)
        }
        try await share.delete(on: req.db)
        await AuditLogger.log(req: req, action: "share_deleted", target: share.scanID.uuidString)
        return .noContent
    }
}

// MARK: - Investigation Board Shares & Public Viewers

extension ShareController {
    @Sendable
    func createBoardShare(req: Request) async throws -> ShareResponse {
        let user = try await mutationUser(req)
        guard let idStr = req.parameters.get("id"),
              let boardID = UUID(uuidString: idStr) else {
            throw Abort(.badRequest, reason: "Invalid investigation ID")
        }
        guard let board = try await Investigation.find(boardID, on: req.db),
              board.$user.id == user.id else {
            throw Abort(.notFound)
        }

        let body = try req.content.decode(CreateShareRequest.self)
        let (expiresAt, passwordHash, maxViews) = try await validateShareOptions(body, on: req)

        let token = [UInt8].random(count: 24).base64URLEncoded()
        let tokenHash = sha256Hex(token)
        let share = SharedInvestigation(
            investigationID: boardID,
            tokenHash: tokenHash,
            expiresAt: expiresAt,
            passwordHash: passwordHash,
            maxViews: maxViews
        )
        try await req.db.transaction { database in
            if let sql = database as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw("SELECT id FROM investigations WHERE id = \(bind: boardID) FOR UPDATE").run()
            }
            try await SharedInvestigation.query(on: database)
                .filter(\.$investigationID == boardID)
                .filter(\.$expiresAt < Date())
                .delete()
            let activeCount = try await SharedInvestigation.query(on: database)
                .filter(\.$investigationID == boardID)
                .count()
            guard activeCount < Self.maxActiveSharesPerBoard else {
                throw Abort(.tooManyRequests, reason: "Maximum \(Self.maxActiveSharesPerBoard) active links per board.")
            }
            try await share.save(on: database)
        }
        await AuditLogger.log(req: req, action: "board_share_created", target: boardID.uuidString)

        let baseURL = (Environment.get("BASE_URL") ?? "https://swift.micutu.com")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return ShareResponse(
            id: try share.requireID().uuidString,
            token: token,
            url: "\(baseURL)/share#board:\(token)",
            expiresAt: expiresAt.timeIntervalSince1970,
            maxViews: maxViews,
            createdAt: share.createdAt.map { $0.timeIntervalSince1970 }
        )
    }

    @Sendable
    func listBoardShares(req: Request) async throws -> [ShareDetail] {
        guard let user = try await req.currentUser() else {
            throw Abort(.unauthorized)
        }
        guard let idStr = req.parameters.get("id"),
              let boardID = UUID(uuidString: idStr) else {
            throw Abort(.badRequest, reason: "Invalid investigation ID")
        }
        guard let board = try await Investigation.find(boardID, on: req.db),
              board.$user.id == user.id else {
            throw Abort(.notFound)
        }

        let shares = try await SharedInvestigation.query(on: req.db)
            .filter(\.$investigationID == boardID)
            .sort(\.$createdAt, .descending)
            .all()

        return try shares.map { s in
            ShareDetail(
                id: try s.requireID().uuidString,
                expiresAt: s.expiresAt.map { $0.timeIntervalSince1970 },
                viewCount: s.viewCount,
                maxViews: s.maxViews,
                remainingViews: s.maxViews.map { max(0, $0 - s.viewCount) },
                createdAt: s.createdAt.map { $0.timeIntervalSince1970 },
                hasPassword: s.passwordHash != nil
            )
        }
    }

    @Sendable
    func deleteBoardShare(req: Request) async throws -> HTTPStatus {
        let user = try await mutationUser(req)
        guard let rawShareID = req.parameters.get("shareID"),
              let shareID = UUID(uuidString: rawShareID),
              let share = try await SharedInvestigation.find(shareID, on: req.db),
              let board = try await Investigation.find(share.investigationID, on: req.db),
              board.$user.id == user.id else {
            throw Abort(.notFound)
        }
        try await share.delete(on: req.db)
        await AuditLogger.log(req: req, action: "board_share_deleted", target: share.investigationID.uuidString)
        return .noContent
    }

    // MARK: - Public Viewers

    struct PasswordBody: Content { let password: String? }
    struct ShareAccessRequest: Content {
        let token: String
        let password: String?
    }

    @Sendable
    func viewShare(req: Request) async throws -> SharedReportResponse {
        guard let rawToken = req.parameters.get("token"), Self.isValidToken(rawToken) else {
            throw Abort(.notFound)
        }
        let body = (try? req.content.decode(PasswordBody.self)) ?? PasswordBody(password: nil)
        return try await sharedReport(req: req, rawToken: rawToken, password: body.password)
    }

    @Sendable
    func viewShareFromBody(req: Request) async throws -> SharedReportResponse {
        let body = try req.content.decode(ShareAccessRequest.self)
        guard Self.isValidToken(body.token) else {
            throw Abort(.notFound)
        }
        return try await sharedReport(req: req, rawToken: body.token, password: body.password)
    }

    @Sendable
    func viewBoardShare(req: Request) async throws -> SharedBoardResponse {
        guard let rawToken = req.parameters.get("token"), Self.isValidToken(rawToken) else {
            throw Abort(.notFound)
        }
        let body = (try? req.content.decode(PasswordBody.self)) ?? PasswordBody(password: nil)
        return try await sharedBoard(req: req, rawToken: rawToken, password: body.password)
    }

    @Sendable
    func viewBoardShareFromBody(req: Request) async throws -> SharedBoardResponse {
        let body = try req.content.decode(ShareAccessRequest.self)
        guard Self.isValidToken(body.token) else {
            throw Abort(.notFound)
        }
        return try await sharedBoard(req: req, rawToken: body.token, password: body.password)
    }

    private func sharedReport(req: Request, rawToken: String, password: String?) async throws -> SharedReportResponse {
        let hash = sha256Hex(rawToken)
        // swiftlint:disable:next first_where
        guard let share = try await SharedReport.query(on: req.db).filter(\.$tokenHash == hash).first() else {
            throw Abort(.notFound)
        }
        if let exp = share.expiresAt, exp < Date() {
            throw Abort(.gone, reason: "This shared link has expired")
        }
        if let maxViews = share.maxViews, share.viewCount >= maxViews {
            throw Abort(.gone, reason: "This shared link has reached its view limit")
        }
        if let hash = share.passwordHash {
            guard let password, (1...72).contains(password.utf8.count),
                  (try? await req.password.async.verify(password, created: hash)) == true else {
                throw Abort(.unauthorized, reason: "Password required")
            }
        }

        guard let scan = try await Scan.find(share.scanID, on: req.db) else {
            throw Abort(.notFound)
        }

        let (viewCount, maxViews) = try await incrementScanViewCount(
            shareID: try share.requireID(),
            on: req.db
        )

        let results = try await App.Result.query(on: req.db).filter(\.$scan.$id == scan.id!).all()
        let risk = try RiskScorer.compute(results: results)
        let input = try scan.input
        let synthInputs = try results.map {
            IdentitySynthesizer.Input(
                source: $0.source,
                type: $0.type,
                confidence: $0.confidenceScore,
                metadata: try $0.metadataObject ?? [:],
                rawData: try $0.rawData
            )
        }
        let profile = IdentitySynthesizer.synthesize(
            from: synthInputs,
            riskScore: risk.value,
            riskLevel: risk.level.rawValue,
            riskFactors: risk.factors,
            target: input
        )
        let fixes = try Remediation.fixes(for: results)

        return SharedReportResponse(
            scan: SharedReportResponse.ScanDTO(
                id: scan.id!.uuidString,
                input: input,
                status: scan.status.rawValue,
                riskScore: risk.value,
                riskLevel: risk.level.rawValue,
                completedAt: scan.completedAt.map { $0.timeIntervalSince1970 },
                scannedAt: scan.createdAt.map { $0.timeIntervalSince1970 },
                unavailableSources: scan.unavailableSources,
                skippedChecks: scan.skippedChecks,
                skipReason: TargetOwnership.skipReason(for: scan.skippedChecks)
            ),
            results: try results.map { r in
                SharedReportResponse.ResultDTO(
                    id: r.id?.uuidString,
                    source: r.source,
                    type: r.type,
                    confidenceScore: r.confidenceScore,
                    rawData: try r.rawData,
                    metadata: try r.metadataObject
                )
            },
            riskFactors: risk.factors,
            dossier: profile.dossier,
            fixes: fixes,
            sharedAt: share.createdAt.map { $0.timeIntervalSince1970 },
            viewCount: viewCount,
            maxViews: maxViews,
            remainingViews: maxViews.map { max(0, $0 - viewCount) }
        )
    }

    private func sharedBoard(req: Request, rawToken: String, password: String?) async throws -> SharedBoardResponse {
        let hash = sha256Hex(rawToken)
        // swiftlint:disable:next first_where
        guard let share = try await SharedInvestigation.query(on: req.db).filter(\.$tokenHash == hash).first() else {
            throw Abort(.notFound)
        }
        if let exp = share.expiresAt, exp < Date() {
            throw Abort(.gone, reason: "This shared board link has expired")
        }
        if let maxViews = share.maxViews, share.viewCount >= maxViews {
            throw Abort(.gone, reason: "This shared board link has reached its view limit")
        }
        if let pwHash = share.passwordHash {
            guard let password, (1...72).contains(password.utf8.count),
                  (try? await req.password.async.verify(password, created: pwHash)) == true else {
                throw Abort(.unauthorized, reason: "Password required")
            }
        }

        guard let board = try await Investigation.find(share.investigationID, on: req.db) else {
            throw Abort(.notFound)
        }

        let (viewCount, maxViews) = try await incrementBoardViewCount(
            shareID: try share.requireID(),
            on: req.db
        )

        return SharedBoardResponse(
            name: try board.name,
            data: try board.data,
            sharedAt: share.createdAt.map { $0.timeIntervalSince1970 },
            viewCount: viewCount,
            maxViews: maxViews,
            remainingViews: maxViews.map { max(0, $0 - viewCount) }
        )
    }

    private func validateShareOptions(
        _ body: CreateShareRequest,
        on req: Request
    ) async throws -> (expiresAt: Date, passwordHash: String?, maxViews: Int?) {
        let expirySeconds = body.expiresIn ?? Self.defaultExpirySeconds
        guard (Self.minExpirySeconds...Self.maxExpirySeconds).contains(expirySeconds) else {
            throw Abort(.badRequest, reason: "Expiry must be between 5 minutes and 30 days.")
        }
        if let maxViews = body.maxViews {
            guard (1...Self.maxViewCap).contains(maxViews) else {
                throw Abort(.badRequest, reason: "maxViews must be between 1 and \(Self.maxViewCap).")
            }
        }
        let password = body.password?.trimmingCharacters(in: .whitespacesAndNewlines)
        let passwordHash: String?
        if let password, !password.isEmpty {
            guard (8...72).contains(password.utf8.count) else {
                throw Abort(.badRequest, reason: "Share password must be 8–72 UTF-8 bytes.")
            }
            passwordHash = try await req.password.async.hash(password)
        } else {
            passwordHash = nil
        }
        return (Date().addingTimeInterval(Double(expirySeconds)), passwordHash, body.maxViews)
    }

    private func incrementScanViewCount(shareID: UUID, on database: Database) async throws -> (Int, Int?) {
        try await database.transaction { transaction in
            if let sql = transaction as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw(
                    "SELECT id FROM shared_reports WHERE id = \(bind: shareID) FOR UPDATE"
                ).run()
            }
            guard let lockedShare = try await SharedReport.find(shareID, on: transaction) else {
                throw Abort(.notFound)
            }
            if let expiresAt = lockedShare.expiresAt, expiresAt < Date() {
                throw Abort(.gone, reason: "This shared link has expired")
            }
            if let maxViews = lockedShare.maxViews, lockedShare.viewCount >= maxViews {
                throw Abort(.gone, reason: "This shared link has reached its view limit")
            }
            lockedShare.viewCount += 1
            try await lockedShare.save(on: transaction)
            return (lockedShare.viewCount, lockedShare.maxViews)
        }
    }

    private func incrementBoardViewCount(shareID: UUID, on database: Database) async throws -> (Int, Int?) {
        try await database.transaction { transaction in
            if let sql = transaction as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw(
                    "SELECT id FROM shared_investigations WHERE id = \(bind: shareID) FOR UPDATE"
                ).run()
            }
            guard let lockedShare = try await SharedInvestigation.find(shareID, on: transaction) else {
                throw Abort(.notFound)
            }
            if let expiresAt = lockedShare.expiresAt, expiresAt < Date() {
                throw Abort(.gone, reason: "This shared board link has expired")
            }
            if let maxViews = lockedShare.maxViews, lockedShare.viewCount >= maxViews {
                throw Abort(.gone, reason: "This shared board link has reached its view limit")
            }
            lockedShare.viewCount += 1
            try await lockedShare.save(on: transaction)
            return (lockedShare.viewCount, lockedShare.maxViews)
        }
    }

    private static func isValidToken(_ token: String) -> Bool {
        token.utf8.count == 32
            && token.range(of: "^[A-Za-z0-9_-]{32}$", options: .regularExpression) != nil
    }

    private func mutationUser(_ req: Request) async throws -> User {
        if req.apiKeyAuthorization == nil {
            return try await req.requireRecentSessionUser()
        }
        guard let user = try await req.currentUser() else {
            throw Abort(.unauthorized)
        }
        return user
    }
}

// MARK: - Helpers

private extension Array where Element == UInt8 {
    static func random(count: Int) -> [UInt8] {
        var rng = SystemRandomNumberGenerator()
        return (0..<count).map { _ in rng.next() }
    }
    func base64URLEncoded() -> String {
        Data(self).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

import Vapor
import Fluent
import SQLKit

/// Two-factor authentication (TOTP) endpoints.
///
/// Enrolment (all require an authenticated session):
///   POST /auth/2fa/setup   → issue a secret + otpauth URI (not yet active)
///   POST /auth/2fa/enable  → prove possession with a code, receive recovery codes
///   POST /auth/2fa/disable → turn 2FA off (prove password + current second factor)
///
/// Login second step (no session yet — gated by a short-lived pending marker
/// that `AuthController.login` sets after the password checks out):
///   POST /auth/2fa/verify  → submit a TOTP or recovery code to finish logging in
struct TwoFactorController: RouteCollection {
    /// Pending-login marker must be redeemed within this window.
    private static let pendingTTL: TimeInterval = 300
    /// Wrong codes one pending login may submit before it is discarded.
    static let maxCodesPerPendingLogin = 5

    func boot(routes: RoutesBuilder) throws {
        let twofa = routes.grouped("auth", "2fa")
        let sensitive = twofa.grouped(AuthRateLimiter(maxAttempts: 5, windowSeconds: 600))
        sensitive.post("setup", use: setup)
        sensitive.post("enable", use: enable)
        sensitive.post("disable", use: disable)
        sensitive.post("recovery-codes", use: regenerateRecoveryCodes)
        // The verify step is pre-session; rate-limit it like login to slow code
        // guessing (10^6 space, ±1 step ⇒ brute-forceable without a cap).
        twofa.grouped(AuthRateLimiter(maxAttempts: 10, windowSeconds: 300))
             .post("verify", use: verify)
    }

    // MARK: - Enrolment

    struct SetupResponse: Content { let secret: String; let otpauthURI: String }

    @Sendable
    func setup(req: Request) async throws -> SetupResponse {
        let user = try await req.requireRecentSessionUser()
        guard !user.totpEnabled else {
            throw Abort(.conflict, reason: "Two-factor authentication is already enabled.")
        }
        let secret = TOTP.generateSecret()
        user.setTOTPSecret(Self.storeSecret(secret))
        try await user.save(on: req.db)

        let issuer = URL(string: Environment.get("ALLOWED_ORIGIN") ?? "https://swift.micutu.com")?.host ?? "swift.micutu.com"
        let uri = TOTP.provisioningURI(secret: secret, account: user.username, issuer: issuer)
        return SetupResponse(secret: secret, otpauthURI: uri)
    }

    struct CodeBody: Content { let code: String }
    struct EnableResponse: Content { let recoveryCodes: [String] }

    @Sendable
    func enable(req: Request) async throws -> EnableResponse {
        let user = try await req.requireRecentSessionUser()
        guard !user.totpEnabled else { throw Abort(.conflict, reason: "Already enabled.") }
        guard let stored = try user.totpSecret, let secret = Self.readSecret(stored) else {
            throw Abort(.badRequest, reason: "Run setup first.")
        }
        let body = try req.content.decode(CodeBody.self)
        guard let step = TOTP.matchedStep(code: body.code, secret: secret),
              let userID = user.id,
              try await Self.consumeTotpStep(step, userID: userID, db: req.db) else {
            throw Abort(.badRequest, reason: "Incorrect code — check your authenticator's clock and try again.")
        }
        let codes = RecoveryCodes.generate()
        let hashes = codes.map { RecoveryCodes.hash($0) }
        if let data = try? JSONEncoder().encode(hashes) {
            user.totpRecoveryCodes = String(data: data, encoding: .utf8)
        }
        user.totpEnabled = true
        // Keep the in-memory model in sync with the row updated by
        // consumeTotpStep so this save cannot overwrite replay protection.
        user.lastTotpStep = step
        try await user.save(on: req.db)
        await AuditLogger.log(req: req, action: "2fa_enabled", target: user.username)
        return EnableResponse(recoveryCodes: codes)
    }

    struct DisableBody: Content {
        let password: String
        let code: String
    }

    @Sendable
    func disable(req: Request) async throws -> User.Public {
        let user = try await req.requireSessionUser()
        guard user.totpEnabled else {
            throw Abort(.conflict, reason: "Two-factor authentication is not enabled.")
        }
        let passwordKey = AccountThrottle.usernameKey(user.username)
        if let retry = await AccountThrottle.passwords.retryAfter(passwordKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let secondFactorKey = user.id?.uuidString ?? passwordKey
        if let retry = await AccountThrottle.secondFactor.retryAfter(secondFactorKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let body = try req.content.decode(DisableBody.self)
        guard try await req.password.async.verify(body.password, created: user.passwordHash) else {
            await AccountThrottle.passwords.recordFailure(passwordKey)
            throw Abort(.unauthorized, reason: "Invalid credentials.")
        }
        await AccountThrottle.passwords.recordSuccess(passwordKey)
        guard try await Self.verifySecondFactor(body.code, user: user, db: req.db) else {
            await AccountThrottle.secondFactor.recordFailure(secondFactorKey)
            throw Abort(.unauthorized, reason: "Invalid credentials.")
        }
        await AccountThrottle.secondFactor.recordSuccess(secondFactorKey)
        user.totpEnabled = false
        user.setTOTPSecret(nil)
        user.totpRecoveryCodes = nil
        user.lastTotpStep = nil
        try await user.save(on: req.db)
        guard let userID = user.id else { throw Abort(.internalServerError) }
        // Rotate after the security downgrade so copies of the old session ID
        // do not remain valid after this high-impact operation.
        try await SessionSecurity.establishAuthenticated(userID: userID, on: req)
        await AuditLogger.log(req: req, action: "2fa_disabled", target: user.username)
        await AccountMail.notify(.twoFactorDisabled, user: user, req: req)
        return try user.toPublic()
    }

    @Sendable
    func regenerateRecoveryCodes(req: Request) async throws -> EnableResponse {
        let user = try await req.requireRecentSessionUser()
        guard user.totpEnabled, let userID = user.id else {
            throw Abort(.conflict, reason: "Two-factor authentication is not enabled.")
        }
        guard let stored = try user.totpSecret, let secret = Self.readSecret(stored) else {
            throw Abort(.badRequest, reason: "Two-factor secret is unavailable.")
        }
        let passwordKey = AccountThrottle.usernameKey(user.username)
        if let retry = await AccountThrottle.passwords.retryAfter(passwordKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let secondFactorKey = userID.uuidString
        if let retry = await AccountThrottle.secondFactor.retryAfter(secondFactorKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let body = try req.content.decode(DisableBody.self)
        guard try await req.password.async.verify(body.password, created: user.passwordHash) else {
            await AccountThrottle.passwords.recordFailure(passwordKey)
            throw Abort(.unauthorized, reason: "Invalid credentials.")
        }
        await AccountThrottle.passwords.recordSuccess(passwordKey)

        // Require a live authenticator TOTP step (not an old recovery code) to
        // replace the recovery code set.
        let trimmedCode = body.code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let step = TOTP.matchedStep(code: trimmedCode, secret: secret),
              try await Self.consumeTotpStep(step, userID: userID, db: req.db) else {
            await AccountThrottle.secondFactor.recordFailure(secondFactorKey)
            throw Abort(.unauthorized, reason: "A valid authenticator code is required.")
        }
        await AccountThrottle.secondFactor.recordSuccess(secondFactorKey)

        let codes = RecoveryCodes.generate()
        let hashes = codes.map { RecoveryCodes.hash($0) }
        let encodedHashes = try JSONEncoder().encode(hashes)
        let hashesJSON = String(decoding: encodedHashes, as: UTF8.self)

        try await req.db.transaction { transaction in
            if let sql = transaction as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw("SELECT id FROM users WHERE id = \(bind: userID) FOR UPDATE").run()
            }
            guard let lockedUser = try await User.find(userID, on: transaction) else {
                throw Abort(.notFound)
            }
            lockedUser.totpRecoveryCodes = hashesJSON
            try await lockedUser.save(on: transaction)
        }
        await AuditLogger.log(req: req, action: "2fa_recovery_regenerated", target: user.username)
        await AccountMail.notify(.recoveryCodesReplaced, user: user, req: req)
        return EnableResponse(recoveryCodes: codes)
    }

    // MARK: - Login second step

    @Sendable
    func verify(req: Request) async throws -> User.Public {
        guard let idString = req.session.data["pending2FAUserID"], let userID = UUID(idString) else {
            throw Abort(.unauthorized, reason: "No pending login. Start at /login.")
        }
        // Reject missing, malformed, future-dated, and stale pending markers.
        let now = Date().timeIntervalSince1970
        guard let atStr = req.session.data["pending2FAAt"], let at = Double(atStr),
              now >= at, now - at <= Self.pendingTTL else {
            try await SessionSecurity.invalidate(on: req)
            throw Abort(.unauthorized, reason: "Login timed out. Please sign in again.")
        }
        guard let user = try await User.find(userID, on: req.db), user.totpEnabled else {
            try await SessionSecurity.invalidate(on: req)
            throw Abort(.unauthorized)
        }
        // Two budgets. Per account, across every pending login and address, so
        // guessing cannot be spread out; and per pending login, which ends after
        // a handful of wrong codes, so each run of guesses costs the attacker the
        // password step again — itself throttled per account.
        let throttleKey = userID.uuidString
        if let retry = await AccountThrottle.secondFactor.retryAfter(throttleKey) {
            try await SessionSecurity.invalidate(on: req)
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let body = try req.content.decode(CodeBody.self)
        let submitted = body.code.trimmingCharacters(in: .whitespaces)

        let ok = try await Self.verifySecondFactor(submitted, user: user, db: req.db)
        guard ok else {
            await AccountThrottle.secondFactor.recordFailure(throttleKey)
            // Counted in memory, keyed on this pending login: a session write
            // would not survive the error this branch throws.
            let pendingKey = "\(throttleKey)|\(atStr)"
            await AccountThrottle.pendingSecondFactor.recordFailure(pendingKey)
            if await AccountThrottle.pendingSecondFactor.retryAfter(pendingKey) != nil {
                try await SessionSecurity.invalidate(on: req)
                throw Abort(.unauthorized, reason: "Too many invalid codes. Please sign in again.")
            }
            throw Abort(.unauthorized, reason: "Invalid code.")
        }
        await AccountThrottle.secondFactor.recordSuccess(throttleKey)

        guard let userID = user.id else { throw Abort(.internalServerError) }
        try await SessionSecurity.establishAuthenticated(userID: userID, on: req)
        await AuditLogger.log(req: req, action: "login_2fa", target: user.username)
        return try user.toPublic()
    }

    static func verifySecondFactor(_ submitted: String, user: User, db: Database) async throws -> Bool {
        guard let stored = try user.totpSecret, let secret = readSecret(stored) else { return false }
        let normalized = submitted.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty, normalized.utf8.count <= 64 else { return false }
        if let step = TOTP.matchedStep(code: normalized, secret: secret) {
            guard let userID = user.id else { return false }
            return try await consumeTotpStep(step, userID: userID, db: db)
        }
        guard let userID = user.id else { return false }
        return try await consumeRecoveryCode(normalized, userID: userID, db: db)
    }

    /// Atomically accept a TOTP time-step exactly once. Rejects a step at or
    /// below the last accepted one (replay), and records the new step under the
    /// same row lock the recovery-code path uses so two concurrent submissions of
    /// the same code cannot both pass.
    private static func consumeTotpStep(_ step: Int, userID: UUID, db: Database) async throws -> Bool {
        try await db.transaction { transaction in
            if let sql = transaction as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw("SELECT id FROM users WHERE id = \(bind: userID) FOR UPDATE").run()
            }
            guard let lockedUser = try await User.find(userID, on: transaction) else { return false }
            if let last = lockedUser.lastTotpStep, step <= last { return false } // replay
            lockedUser.lastTotpStep = step
            try await lockedUser.save(on: transaction)
            return true
        }
    }

    /// If `submitted` matches an unused recovery-code hash, consume it and return true.
    private static func consumeRecoveryCode(_ submitted: String, userID: UUID, db: Database) async throws -> Bool {
        try await db.transaction { transaction in
            // PostgreSQL row locking makes read-remove-save atomic across app
            // processes. SQLite's transaction is serialized in the test path.
            if let sql = transaction as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw("SELECT id FROM users WHERE id = \(bind: userID) FOR UPDATE").run()
            }
            guard let lockedUser = try await User.find(userID, on: transaction),
                  let raw = lockedUser.totpRecoveryCodes,
                  let data = raw.data(using: .utf8),
                  var hashes = try? JSONDecoder().decode([String].self, from: data) else { return false }
            let candidate = RecoveryCodes.hash(submitted)
            guard let idx = hashes.firstIndex(of: candidate) else { return false }
            hashes.remove(at: idx)
            let encoded = try JSONEncoder().encode(hashes)
            lockedUser.totpRecoveryCodes = String(decoding: encoded, as: UTF8.self)
            try await lockedUser.save(on: transaction)
            return true
        }
    }

    // MARK: - Secret at-rest helpers

    /// The model also encrypts this field; these helpers keep the enrolment code
    /// explicit and retain compatibility with legacy plaintext rows.
    static func storeSecret(_ secret: String) -> String {
        return secret
    }

    static func readSecret(_ stored: String) -> String? {
        return stored
    }
}

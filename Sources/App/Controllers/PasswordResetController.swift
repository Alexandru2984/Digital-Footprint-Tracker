import Fluent
import Foundation
import SQLKit
import Vapor

/// Getting back into an account whose password is lost, with a link sent to its
/// email address. Replaces only the password: a second factor is still asked for
/// at the next sign-in.
struct PasswordResetController: RouteCollection {
    static let tokenLifetime: TimeInterval = 3600
    /// One email per account in this time, whoever asks.
    static let cooldown: TimeInterval = 120
    /// Both outcomes of a request take this long, so the response time does not
    /// say whether the address has an account.
    private static let responseTime: Duration = .milliseconds(500)

    func boot(routes: RoutesBuilder) throws {
        let password = routes.grouped("auth", "password")
            .grouped(NoCacheMiddleware())
            .grouped(AuthRateLimiter(maxAttempts: 10, windowSeconds: 600))
        password.post("forgot", use: forgot)
        password.post("reset", use: reset)
    }

    struct ForgotRequest: Content { let email: String }

    struct ForgotResponse: Content { let message: String }

    @Sendable
    func forgot(req: Request) async throws -> Response {
        let body = try req.content.decode(ForgotRequest.self)
        guard let email = EmailAddress.normalize(body.email) else {
            throw Abort(.badRequest, reason: "Invalid email address.")
        }
        let deadline = ContinuousClock.now + Self.responseTime
        do {
            try await sendLink(to: email, req: req)
        } catch {
            // The caller gets the same answer either way.
            req.logger.error("Password reset could not be prepared.")
        }
        try await Task.sleep(until: deadline, clock: .continuous)
        return try await ForgotResponse(
            message: "If an account uses that address, a link to reset its password is on its way."
        ).encodeResponse(status: .accepted, for: req)
    }

    private func sendLink(to email: String, req: Request) async throws {
        guard let user = try await User.query(on: req.db).filter(\.$email == email).first() else { return }
        let now = Date()
        if let expires = user.passwordResetExpires,
           now < expires.addingTimeInterval(Self.cooldown - Self.tokenLifetime) { return }

        let token = AccountMail.makeToken()
        user.passwordResetToken = token.hash
        user.passwordResetExpires = now.addingTimeInterval(Self.tokenLifetime)
        try await user.save(on: req.db)
        await AuditLogger.log(req: req, userID: user.id, action: "password_reset_requested", target: user.username)
        // The token sits in the fragment, which browsers never send: it stays
        // out of access logs and Referer headers.
        await AccountMail.queue(
            title: "Reset your password",
            body: """
            Hi \(user.username),

            Choose a new password for the OSINT Footprint Tracker by opening:

            \(AccountMail.origin)/reset-password.html#token=\(token.raw)

            The link works once and expires in one hour. If you did not ask for it, \
            ignore this email: your password stays as it is.
            """,
            key: "password-reset:\(token.hash)",
            to: user,
            app: req.application
        )
    }

    struct ResetRequest: Content {
        let token: String
        let newPassword: String
    }

    @Sendable
    func reset(req: Request) async throws -> HTTPStatus {
        let body = try req.content.decode(ResetRequest.self)
        let invalidLink = Abort(.badRequest, reason: "This link is invalid or has expired. Ask for a new one.")
        guard AccountMail.isWellFormedToken(body.token) else { throw invalidLink }
        let hash = sha256Hex(body.token)
        guard let user = try await User.query(on: req.db).filter(\.$passwordResetToken == hash).first(),
              let userID = user.id,
              let expires = user.passwordResetExpires, expires > Date() else { throw invalidLink }
        // A rejected password leaves the link usable for another try.
        _ = try CredentialPolicy.validateNewCredential(
            username: user.username, email: user.email, password: body.newPassword
        )
        let passwordHash = try await req.password.async.hash(body.newPassword)

        let firstProof = try await req.db.transaction { transaction -> Bool in
            if let sql = transaction as? SQLDatabase,
               sql.dialect.name.lowercased().contains("postgres") {
                try await sql.raw("SELECT id FROM users WHERE id = \(bind: userID) FOR UPDATE").run()
            }
            guard let locked = try await User.find(userID, on: transaction),
                  locked.passwordResetToken == hash else { throw invalidLink }
            let firstProof = !locked.emailVerified
            locked.passwordHash = passwordHash
            locked.passwordResetToken = nil
            locked.passwordResetExpires = nil
            // The link reached this address, which is what verification proves.
            locked.emailVerified = true
            locked.emailVerificationToken = nil
            locked.emailVerificationExpires = nil
            if firstProof { try await Self.removeEarlierAccess(to: locked, userID: userID, on: transaction) }
            try await locked.save(on: transaction)
            _ = try await SessionSecurity.revokeOtherSessions(for: userID, keeping: nil, on: transaction)
            return firstProof
        }

        await AccountThrottle.passwords.recordSuccess(AccountThrottle.usernameKey(user.username))
        await AuditLogger.log(req: req, userID: userID, action: "password_reset", target: user.username)
        user.emailVerified = true
        await AccountMail.notify(.passwordReset(removedEarlierAccess: firstProof), user: user, req: req)
        return .noContent
    }

    /// Anyone can register with somebody else's address. When its owner then
    /// takes the account over, whatever else could sign in or receive its
    /// alerts was set up by a person who never proved the address. The second
    /// factor stays: it can only keep people out, never let one in.
    private static func removeEarlierAccess(to user: User, userID: UUID, on db: Database) async throws {
        try await WebAuthnCredential.query(on: db).filter(\.$user.$id == userID).delete()
        try await APIKey.query(on: db).filter(\.$user.$id == userID).delete()
        user.setWebhookURL(nil)
        user.setDiscordWebhookURL(nil)
        user.setSlackWebhookURL(nil)
        user.setTelegramBotToken(nil)
        user.setTelegramChatID(nil)
    }
}

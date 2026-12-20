import Vapor
import Fluent

struct RegisterRequest: Content {
    let username: String
    let email: String
    let password: String
}

struct LoginRequest: Content {
    let username: String
    let password: String
}

/// Login result: either the authenticated user, or a signal that a second
/// factor is required. When `twoFactorRequired` is true the session holds a
/// short-lived pending marker and the client must call `/auth/2fa/verify`.
struct LoginResponse: Content {
    let twoFactorRequired: Bool
    let user: User.Public?
}

struct NotificationTestResponse: Content {
    let deliveries: [NotificationDelivery]
    let succeeded: [NotificationChannel]
    let failed: [NotificationChannel]
    let skipped: [NotificationChannel]
}

struct AuthController: RouteCollection {

    /// Precomputed BCrypt hash used to keep login response time independent of
    /// whether the queried username exists.
    ///
    /// Without this, a missing user short-circuits before BCrypt and the
    /// response returns in ~1 ms, while a real user with a wrong password
    /// takes ~100 ms (cost 12). The measurable difference lets an attacker
    /// enumerate valid usernames by timing alone.
    ///
    /// Cost MUST match `req.password` (default 12) so verify times align.
    /// `static let` is thread-safe and computed lazily on first access; first
    /// login after process start absorbs the ~100 ms hash cost once.
    private static let dummyPasswordHash: String = {
        (try? Bcrypt.hash("never-a-real-password-\(UUID().uuidString)", cost: 12)) ?? ""
    }()

    func boot(routes: RoutesBuilder) throws {
        let auth = routes.grouped("auth")
        let limited = auth.grouped(AuthRateLimiter(maxAttempts: 10, windowSeconds: 300))
        limited.post("register", use: register)
        limited.post("login", use: login)
        limited.post("reauth", use: reauthenticate)
        limited.post("password", use: changePassword)
        auth.post("logout", use: logout)
        auth.get("me", use: me)
        auth.get("sessions", use: listSessions)
        auth.post("sessions", "revoke-others", use: revokeOtherSessions)
        auth.delete("sessions", ":id", use: revokeSession)
        auth.get("verify-email", use: verifyEmail)
        limited.post("verify-email", use: confirmVerifyEmail)
        limited.post("resend-verification", use: resendVerification)
        auth.post("webhook", use: setWebhook)
        auth.post("webhook", "secret", "rotate", use: rotateWebhookSecret)
        auth.delete("webhook", "secret", use: revokeWebhookSecret)
        auth.post("retention", use: setRetention)
        auth.patch("settings", use: updateSettings)
        // Each call sends a real request to whatever URL the account configured,
        // so without a budget this is an unlimited relay to any public HTTPS host.
        auth.grouped(ScanRateLimiter(anonMax: 0, authedMax: 5, windowSeconds: 3600))
            .post("notifications", "test", use: testNotifications)
        // Asks Telegram, with the account's own bot token, who wrote to the bot.
        auth.grouped(ScanRateLimiter(anonMax: 0, authedMax: 10, windowSeconds: 3600))
            .post("notifications", "telegram", "detect", use: detectTelegramChat)
    }

    @Sendable
    func register(req: Request) async throws -> User.Public {
        let body = try req.content.decode(RegisterRequest.self)

        let normalizedEmail = try CredentialPolicy.validateNewCredential(
            username: body.username,
            email: body.email,
            password: body.password
        )

        // Uniqueness check. Both queries run concurrently and the response
        // returns a single generic reason regardless of which constraint
        // failed — distinct messages would let an attacker enumerate
        // registered usernames AND email addresses by trial registration.
        // (A stronger mitigation — accept registration silently and send an
        // email verification link — is out of scope here; this is the
        // single-message hardening.)
        async let usernameTask = User.query(on: req.db).filter(\.$username == body.username).first()
        async let emailTask    = User.query(on: req.db).filter(\.$email == normalizedEmail).first()
        let (existingUsername, existingEmail) = try await (usernameTask, emailTask)
        if existingUsername != nil || existingEmail != nil {
            // Log internally for ops, generic response externally.
            req.logger.debug("Registration rejected (username conflict: \(existingUsername != nil), email conflict: \(existingEmail != nil))")
            throw Abort(.conflict, reason: "Registration failed: that username or email is already in use.")
        }

        let hash = try await req.password.async.hash(body.password)
        let user = User(username: body.username, email: normalizedEmail, passwordHash: hash)
        try await user.save(on: req.db)
        guard let userID = user.id else { throw Abort(.internalServerError) }

        await AuditLogger.log(req: req, userID: userID, action: "register", target: body.username)

        // Issue an email-verification token (raw in the email, hash at rest) and
        // send the link. Best-effort: a mail failure must not fail registration.
        await sendVerificationEmail(for: user, req: req)

        try await SessionSecurity.establishAuthenticated(userID: userID, on: req)

        return try user.toPublic()
    }

    // MARK: - Email verification

    /// Generate + persist a fresh verification token and email the link.
    private func sendVerificationEmail(for user: User, req: Request) async {
        // 32 random bytes as hex (URL-safe, no encoding pitfalls). Only the hash
        // is stored; the raw token lives only in the email link.
        let rawToken = (0..<32).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
        user.emailVerificationToken = sha256Hex(rawToken)
        user.emailVerificationExpires = Date().addingTimeInterval(24 * 3600)
        try? await user.save(on: req.db)

        let base = Environment.get("ALLOWED_ORIGIN") ?? "https://swift.micutu.com"
        let link = "\(base)/api/auth/verify-email?token=\(rawToken)"
        let body = """
        Hi \(user.username),

        Confirm your email address for the OSINT Footprint Tracker by opening:

        \(link)

        This link expires in 24 hours. If you didn't create an account, ignore this email.
        """
        guard let userID = user.id else {
            req.logger.error("Email verification could not be queued for a user without an ID.")
            return
        }
        do {
            _ = try await NotificationOutbox.enqueue(
                userID: userID,
                title: "Verify your email",
                message: body,
                scanID: nil,
                idempotencyKey: "email-verification:\(sha256Hex(rawToken))",
                channels: [.email],
                app: req.application
            )
        } catch {
            // Registration remains recoverable through resend-verification, but
            // unlike the old fire-and-forget SMTP call the durable enqueue gap
            // is now explicit in operations logs.
            req.logger.error("Email verification could not be queued.")
        }
    }

    /// GET /auth/verify-email?token=… — clicked from the email, so it returns a
    /// small HTML page rather than JSON. Automated link-scanner/prefetch requests
    /// receive a confirmation button instead of burning the single-use token.
    @Sendable
    func verifyEmail(req: Request) async throws -> Response {
        let token = try req.query.get(String.self, at: "token")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if Self.isAutomatedLinkPrefetch(req) {
            return Self.renderVerifyConfirmationHTML(token: token)
        }
        return try await redeemVerificationToken(token, req: req)
    }

    /// POST /auth/verify-email — explicit form confirmation for clients whose
    /// mail gateway prefetched the GET URL.
    @Sendable
    func confirmVerifyEmail(req: Request) async throws -> Response {
        struct VerifyBody: Content { let token: String }
        let body = try req.content.decode(VerifyBody.self)
        let token = body.token.trimmingCharacters(in: .whitespacesAndNewlines)
        return try await redeemVerificationToken(token, req: req)
    }

    static func isAutomatedLinkPrefetch(_ req: Request) -> Bool {
        for header in ["Purpose", "Sec-Purpose", "X-Purpose", "X-Moz"] {
            if let value = req.headers.first(name: header)?.lowercased(),
               value.contains("prefetch") || value.contains("preview") || value.contains("prerender") {
                return true
            }
        }
        if let ua = req.headers.first(name: .userAgent)?.lowercased() {
            let scanners = [
                "safelinks", "proofpoint", "mimecast", "barracuda",
                "slackbot-linkexpanding", "whatsapp", "discordbot",
                "telegrambot", "facebookexternalhit", "twitterbot"
            ]
            if scanners.contains(where: { ua.contains($0) }) {
                return true
            }
        }
        return false
    }

    private static func renderVerifyConfirmationHTML(token: String) -> Response {
        let safeToken = token.range(of: "^[0-9a-fA-F]{16,128}$", options: .regularExpression) != nil ? token : ""
        let html = """
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Confirm email verification</title></head>
        <body style="font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0">
        <div style="max-width:28rem;padding:2rem;text-align:center">
        <h1 style="color:#10b981">Confirm your email</h1>
        <p style="color:#cbd5e1">Click the button below to complete verification for your OSINT Footprint Tracker account.</p>
        <form method="post" action="/api/auth/verify-email" style="margin:1.5rem 0">
        <input type="hidden" name="token" value="\(safeToken)">
        <button type="submit" style="background:#10b981;color:#0f172a;font-weight:700;border:0;border-radius:0.5rem;padding:0.75rem 1.5rem;cursor:pointer">Confirm Email Address</button>
        </form>
        <a href="/" style="color:#94a3b8">← Back to the app</a>
        </div></body></html>
        """
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "text/html; charset=utf-8")
        return Response(status: .ok, headers: headers, body: .init(string: html))
    }

    private func redeemVerificationToken(_ token: String, req: Request) async throws -> Response {
        let ok: Bool
        if token.range(of: "^[0-9a-fA-F]{16,128}$", options: .regularExpression) != nil {
            let hash = sha256Hex(token)
            let user = try await User.query(on: req.db)
                .filter(\.$emailVerificationToken == hash)
                .first()
            if let user, let exp = user.emailVerificationExpires, exp > Date() {
                user.emailVerified = true
                user.emailVerificationToken = nil
                user.emailVerificationExpires = nil
                try await user.save(on: req.db)
                await AuditLogger.log(req: req, action: "email_verified", target: user.username)
                ok = true
            } else {
                ok = false
            }
        } else {
            ok = false
        }
        let title = ok ? "Email verified ✓" : "Verification failed"
        let msg = ok
            ? "Your email address is confirmed. You can close this tab and return to the app."
            : "This verification link is invalid or has expired. Sign in and request a new one."
        let html = """
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>\(title)</title></head>
        <body style="font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0">
        <div style="max-width:28rem;padding:2rem;text-align:center">
        <h1 style="color:\(ok ? "#10b981" : "#f87171")">\(title)</h1>
        <p style="color:#cbd5e1">\(msg)</p>
        <a href="/" style="color:#10b981">← Back to the app</a>
        </div></body></html>
        """
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "text/html; charset=utf-8")
        return Response(status: ok ? .ok : .badRequest, headers: headers, body: .init(string: html))
    }

    /// POST /auth/resend-verification — authenticated; re-sends the link.
    @Sendable
    func resendVerification(req: Request) async throws -> HTTPStatus {
        let user = try await req.requireSessionUser()
        guard !user.emailVerified else { throw Abort(.badRequest, reason: "Email is already verified.") }
        await sendVerificationEmail(for: user, req: req)
        return .accepted
    }

    @Sendable
    func login(req: Request) async throws -> LoginResponse {
        let body = try req.content.decode(LoginRequest.self)
        let throttleKey = AccountThrottle.usernameKey(body.username)
        if let retry = await AccountThrottle.passwords.retryAfter(throttleKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }

        let existingUser = try await User.query(on: req.db)
            .filter(\.$username == body.username)
            .first()

        // Always run BCrypt verify — fall back to a dummy hash if no user
        // matched the username. Equalises response time so an attacker
        // cannot enumerate valid usernames by measuring how long
        // /auth/login takes (see `dummyPasswordHash` comment).
        let hashToVerify = existingUser?.passwordHash ?? AuthController.dummyPasswordHash
        let passwordValid = try await req.password.async.verify(body.password, created: hashToVerify)

        guard let user = existingUser, passwordValid else {
            await AccountThrottle.passwords.recordFailure(throttleKey)
            throw Abort(.unauthorized, reason: "Invalid username or password.")
        }
        await AccountThrottle.passwords.recordSuccess(throttleKey)

        // If the account has 2FA, do NOT authenticate yet. Stash a short-lived
        // pending marker (cleared on success/timeout in TwoFactorController) and
        // ask the client for the second factor.
        if user.totpEnabled {
            guard let userID = user.id else { throw Abort(.internalServerError) }
            try await SessionSecurity.establishPendingTwoFactor(userID: userID, on: req)
            return LoginResponse(twoFactorRequired: true, user: nil)
        }

        guard let userID = user.id else { throw Abort(.internalServerError) }
        try await SessionSecurity.establishAuthenticated(userID: userID, on: req)
        await AuditLogger.log(req: req, action: "login", target: body.username)
        return LoginResponse(twoFactorRequired: false, user: try user.toPublic())
    }

    struct ReauthenticateRequest: Content {
        let password: String
        let code: String?
    }

    /// Refresh the short recent-authentication window required by sensitive
    /// account operations. Accounts with 2FA must prove both factors again.
    @Sendable
    func reauthenticate(req: Request) async throws -> HTTPStatus {
        let user = try await req.requireSessionUser()
        let passwordKey = AccountThrottle.usernameKey(user.username)
        if let retry = await AccountThrottle.passwords.retryAfter(passwordKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let secondFactorKey = user.id?.uuidString ?? passwordKey
        if user.totpEnabled, let retry = await AccountThrottle.secondFactor.retryAfter(secondFactorKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let body = try req.content.decode(ReauthenticateRequest.self)
        guard try await req.password.async.verify(body.password, created: user.passwordHash) else {
            await AccountThrottle.passwords.recordFailure(passwordKey)
            throw Abort(.unauthorized, reason: "Invalid credentials.")
        }
        await AccountThrottle.passwords.recordSuccess(passwordKey)
        if user.totpEnabled {
            guard let code = body.code,
                  try await TwoFactorController.verifySecondFactor(code, user: user, db: req.db) else {
                await AccountThrottle.secondFactor.recordFailure(secondFactorKey)
                throw Abort(.unauthorized, reason: "A valid two-factor code is required.")
            }
            await AccountThrottle.secondFactor.recordSuccess(secondFactorKey)
        }
        SessionSecurity.markReauthenticated(on: req)
        await AuditLogger.log(req: req, action: "reauthenticate", target: user.username)
        return .noContent
    }

    @Sendable
    func logout(req: Request) async throws -> HTTPStatus {
        try await SessionSecurity.invalidate(on: req)
        return .noContent
    }

    struct ChangePasswordRequest: Content {
        let currentPassword: String
        let newPassword: String
        let code: String?
    }

    @Sendable
    func changePassword(req: Request) async throws -> User.Public {
        let user = try await req.requireRecentSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }

        let passwordKey = AccountThrottle.usernameKey(user.username)
        if let retry = await AccountThrottle.passwords.retryAfter(passwordKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }
        let secondFactorKey = userID.uuidString
        if user.totpEnabled, let retry = await AccountThrottle.secondFactor.retryAfter(secondFactorKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }

        let body = try req.content.decode(ChangePasswordRequest.self)
        guard try await req.password.async.verify(body.currentPassword, created: user.passwordHash) else {
            await AccountThrottle.passwords.recordFailure(passwordKey)
            throw Abort(.unauthorized, reason: "Current password is incorrect.")
        }
        await AccountThrottle.passwords.recordSuccess(passwordKey)

        guard body.newPassword != body.currentPassword else {
            throw Abort(.badRequest, reason: "New password must differ from the current password.")
        }
        _ = try CredentialPolicy.validateNewCredential(
            username: user.username,
            email: user.email,
            password: body.newPassword
        )

        if user.totpEnabled {
            guard let code = body.code,
                  try await TwoFactorController.verifySecondFactor(code, user: user, db: req.db) else {
                await AccountThrottle.secondFactor.recordFailure(secondFactorKey)
                throw Abort(.unauthorized, reason: "A valid two-factor code is required.")
            }
            await AccountThrottle.secondFactor.recordSuccess(secondFactorKey)
        }

        user.passwordHash = try await req.password.async.hash(body.newPassword)
        try await user.save(on: req.db)

        // Rotate the caller's session ID and terminate every other active session.
        _ = try await SessionSecurity.revokeOtherSessions(
            for: userID,
            keeping: req.hasSession ? req.session.id : nil,
            on: req.db
        )
        try await SessionSecurity.establishAuthenticated(userID: userID, on: req)
        await AuditLogger.log(req: req, action: "password_changed", target: user.username)
        return try user.toPublic()
    }

    struct RevokeSessionsResponse: Content {
        let revokedCount: Int
    }

    @Sendable
    func listSessions(req: Request) async throws -> [SessionSecurity.ActiveSessionSummary] {
        let user = try await req.requireSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }
        return try await SessionSecurity.activeSessions(
            for: userID,
            currentSessionKey: req.hasSession ? req.session.id : nil,
            on: req.db
        )
    }

    @Sendable
    func revokeOtherSessions(req: Request) async throws -> RevokeSessionsResponse {
        let user = try await req.requireRecentSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }
        let count = try await SessionSecurity.revokeOtherSessions(
            for: userID,
            keeping: req.hasSession ? req.session.id : nil,
            on: req.db
        )
        await AuditLogger.log(req: req, action: "revoke_other_sessions", target: "\(user.username) (\(count))")
        return RevokeSessionsResponse(revokedCount: count)
    }

    @Sendable
    func revokeSession(req: Request) async throws -> HTTPStatus {
        let user = try await req.requireRecentSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }
        guard let recordID = req.parameters.get("id", as: UUID.self) else {
            throw Abort(.notFound)
        }
        let outcome = try await SessionSecurity.revokeSingleSession(
            recordID: recordID,
            for: userID,
            currentSessionKey: req.hasSession ? req.session.id : nil,
            on: req.db
        )
        switch outcome {
        case .notFound:
            throw Abort(.notFound)
        case .cannotRevokeCurrent:
            throw Abort(.badRequest, reason: "Use /auth/logout to end the current session.")
        case .revoked:
            await AuditLogger.log(req: req, action: "revoke_session", target: recordID.uuidString.lowercased())
            return .noContent
        }
    }

    @Sendable
    func me(req: Request) async throws -> User.Public {
        guard let user = try await req.currentUser() else {
            throw Abort(.unauthorized, reason: "Not authenticated.")
        }
        return try user.toPublic()
    }

    @Sendable
    func setWebhook(req: Request) async throws -> User.Public {
        struct Body: Content { var webhookURL: String? }
        let user = try await req.requireRecentSessionUser()
        let body = try req.content.decode(Body.self)
        let url = body.webhookURL?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let url, !url.isEmpty {
            try validateWebhookURL(url)
        }
        user.setWebhookURL((url?.isEmpty == false) ? url : nil)
        try await user.save(on: req.db)
        await AuditLogger.log(req: req, action: "update_webhook", target: user.username)
        return try user.toPublic()
    }

    struct WebhookSecretResponse: Content {
        let secret: String
        let graceUntil: Double?
        let headerName: String
        let timestampHeader: String
    }

    /// Generates a new 256-bit HMAC-SHA256 signing secret for outbound webhooks.
    /// When a secret already exists, it stays active as a secondary verification key
    /// for 24 hours so receivers can rotate without dropping alerts.
    @Sendable
    func rotateWebhookSecret(req: Request) async throws -> WebhookSecretResponse {
        let user = try await req.requireRecentSessionUser()
        let previous = try user.webhookSigningSecret
        let newSecret = "whsec_" + [UInt8].random(count: 32).map { String(format: "%02x", $0) }.joined()
        let graceUntil: Date?
        if let previous, !previous.isEmpty {
            let expiry = Date().addingTimeInterval(24 * 60 * 60)
            user.setWebhookPreviousSecret(previous)
            user.webhookPreviousSecretExpiresAt = expiry
            graceUntil = expiry
        } else {
            user.setWebhookPreviousSecret(nil)
            user.webhookPreviousSecretExpiresAt = nil
            graceUntil = nil
        }
        user.setWebhookSigningSecret(newSecret)
        try await user.save(on: req.db)
        await AuditLogger.log(req: req, action: "rotate_webhook_secret", target: user.username)
        return WebhookSecretResponse(
            secret: newSecret,
            graceUntil: graceUntil.map { $0.timeIntervalSince1970 },
            headerName: "X-DFT-Signature-256",
            timestampHeader: "X-DFT-Timestamp"
        )
    }

    @Sendable
    func revokeWebhookSecret(req: Request) async throws -> HTTPStatus {
        let user = try await req.requireRecentSessionUser()
        user.setWebhookSigningSecret(nil)
        user.setWebhookPreviousSecret(nil)
        user.webhookPreviousSecretExpiresAt = nil
        try await user.save(on: req.db)
        await AuditLogger.log(req: req, action: "revoke_webhook_secret", target: user.username)
        return .noContent
    }
    @Sendable
    func setRetention(req: Request) async throws -> User.Public {
        let user = try await req.requireRecentSessionUser()
        struct Body: Content { let retentionDays: Int? }
        let body = try req.content.decode(Body.self)
        if let days = body.retentionDays {
            guard days == 30 || days == 90 || days == 365 else {
                throw Abort(.badRequest, reason: "Retention must be 30, 90, or 365 days (or null to disable).")
            }
        }
        user.retentionDays = body.retentionDays
        try await user.save(on: req.db)
        await AuditLogger.log(req: req, action: "update_retention", target: user.username)
        return try user.toPublic()
    }

    @Sendable
    func updateSettings(req: Request) async throws -> User.Public {
        let user = try await req.requireRecentSessionUser()
        struct Body: Content {
            let discordWebhookURL: String?
            let telegramBotToken: String?
            let telegramChatID: String?
            let slackWebhookURL: String?
            let verboseAlerts: Bool?
        }
        let body = try req.content.decode(Body.self)
        if let url = body.discordWebhookURL, !url.isEmpty { try validateWebhookURL(url) }
        if let url = body.slackWebhookURL, !url.isEmpty { try validateWebhookURL(url) }
        if let discord = body.discordWebhookURL {
            user.setDiscordWebhookURL(discord.isEmpty ? nil : discord)
        }
        if let rawToken = body.telegramBotToken {
            if rawToken.isEmpty {
                user.setTelegramBotToken(nil)
            } else {
                // Telegram bot tokens follow `<bot_id>:<secret>` — digits, a
                // colon, then 30+ chars of [A-Za-z0-9_-]. Rejecting arbitrary
                // strings up front prevents accidental misconfiguration (e.g.
                // a user pasting their password) and stops anything weird
                // from ending up substituted into the Telegram API URL.
                guard rawToken.range(of: "^[0-9]+:[A-Za-z0-9_-]{30,}$", options: .regularExpression) != nil,
                      rawToken.count <= 100 else {
                    throw Abort(.badRequest, reason: "Telegram bot token format is invalid (expected `<id>:<secret>`).")
                }
                // The model mutation methods encrypt every notification credential,
                // including Telegram, Discord, Slack, and generic webhooks.
                user.setTelegramBotToken(rawToken)
            }
        }
        if let chatID = body.telegramChatID {
            // A numeric chat (negative for groups and channels) or a public
            // @channel: anything else can only fail at delivery time.
            guard chatID.isEmpty || Self.isTelegramChatID(chatID) else {
                throw Abort(.badRequest, reason: "Telegram chat ID must be a number (e.g. 123456789 or -1001234567890) or an @channel name.")
            }
            user.setTelegramChatID(chatID.isEmpty ? nil : chatID)
        }
        if let slack = body.slackWebhookURL {
            user.setSlackWebhookURL(slack.isEmpty ? nil : slack)
        }
        if let verbose = body.verboseAlerts { user.verboseAlerts = verbose }
        try await user.save(on: req.db)
        await AuditLogger.log(req: req, action: "update_settings", target: user.username)
        return try user.toPublic()
    }

    static func isTelegramChatID(_ value: String) -> Bool {
        value.range(of: #"^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$"#, options: .regularExpression) != nil
    }

    struct TelegramDetectResponse: Content {
        let chats: [NotificationDispatcher.TelegramChat]
        /// The chat saved as the destination: set when exactly one was found.
        let saved: String?
    }

    /// Finds the chat ID for the account's saved bot token: the person sends
    /// /start to their bot, then this asks Telegram who wrote to it. With one
    /// chat it is saved; with several the person picks.
    @Sendable
    func detectTelegramChat(req: Request) async throws -> TelegramDetectResponse {
        let user = try await req.requireRecentSessionUser()
        guard let token = try user.telegramBotToken, !token.isEmpty else {
            throw Abort(.unprocessableEntity, reason: "Save your Telegram bot token first.")
        }
        switch await NotificationDispatcher.detectTelegramChats(token: token, app: req.application) {
        case .success(let chats):
            var saved: String?
            if chats.count == 1 {
                user.setTelegramChatID(chats[0].id)
                try await user.save(on: req.db)
                await AuditLogger.log(req: req, action: "update_settings", target: user.username)
                saved = chats[0].id
            }
            return TelegramDetectResponse(chats: chats, saved: saved)
        case .failure(.nothingYet):
            throw Abort(.notFound, reason: "No messages yet: open your bot in Telegram, send it /start, then try again.")
        case .failure(.invalidToken):
            throw Abort(.badRequest, reason: "Telegram rejected the bot token.")
        case .failure(.webhookInUse):
            throw Abort(.conflict, reason: "This bot has a webhook set, so its messages cannot be read here. Enter the chat ID by hand.")
        case .failure(.unreachable):
            throw Abort(.badGateway, reason: "Telegram could not be reached. Try again shortly.")
        }
    }

    @Sendable
    func testNotifications(req: Request) async throws -> Response {
        let user = try await req.requireSessionUser()
        let deliveries = await NotificationDispatcher.notify(
            user: user,
            title: "Test Notification",
            message: "Your notification channels are configured correctly.",
            scanID: nil,
            app: req.application
        )
        let succeeded = deliveries.filter { $0.outcome == .succeeded }.map(\.channel)
        let failed = deliveries.filter { $0.outcome == .failed }.map(\.channel)
        let skipped = deliveries.filter { $0.outcome == .skipped }.map(\.channel)
        let attemptedCount = succeeded.count + failed.count
        let status: HTTPResponseStatus
        if attemptedCount == 0 {
            status = .unprocessableEntity
        } else if failed.isEmpty {
            status = .ok
        } else if succeeded.isEmpty {
            status = .serviceUnavailable
        } else {
            status = .multiStatus
        }

        let payload = NotificationTestResponse(
            deliveries: deliveries, succeeded: succeeded, failed: failed, skipped: skipped
        )
        let response = Response(status: status)
        try response.content.encode(payload)
        return response
    }
}

// MARK: - Helper: extract current user from session (used in other controllers)
extension Request {
    func currentUser() async throws -> User? {
        guard let userID = authenticatedUserID else { return nil }
        return try await User.find(userID, on: db)
    }
}

// MARK: - Webhook URL validation (SSRF prevention)

/// Validates that a webhook URL is an HTTPS URL pointing to a public host.
/// Throws `.badRequest` if the URL is invalid or targets a private/internal range.
private func validateWebhookURL(_ rawURL: String) throws {
    guard let url = URL(string: rawURL),
          let scheme = url.scheme?.lowercased(),
          scheme == "https",
          let host = url.host, !host.isEmpty, host.utf8.count <= 253,
          url.user == nil, url.password == nil,
          rawURL.utf8.count <= 2048
    else {
        throw Abort(.badRequest, reason: "Webhook URL must be a valid HTTPS URL.")
    }
    guard !SSRFGuard.isInternalURL(url) else {
        throw Abort(.badRequest, reason: "Webhook URL must not target an internal or private host.")
    }
    // Resolve the host now and reject names that point at internal space. This
    // is best-effort (DNS can change after save — the outbound SafeHTTP path
    // re-checks at delivery time), but it catches the obvious cases up front.
    guard !SSRFGuard.resolvesToInternal(host) else {
        throw Abort(.badRequest, reason: "Webhook URL must not resolve to an internal or private host.")
    }
}

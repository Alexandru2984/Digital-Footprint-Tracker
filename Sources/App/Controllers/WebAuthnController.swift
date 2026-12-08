import Crypto
import Fluent
import Foundation
import SQLKit
import Vapor

/// WebAuthn / FIDO2 Passkey enrollment, passwordless sign-in, 2FA, and step-up re-authentication.
struct WebAuthnController: RouteCollection {
    private static let challengeTTL: TimeInterval = 300
    private static let pendingLoginTTL: TimeInterval = 300
    private static let maxPasskeysPerUser = 10

    func boot(routes: RoutesBuilder) throws {
        let passkeys = routes.grouped("auth", "passkeys").grouped(NoCacheMiddleware())
        passkeys.get(use: listPasskeys)

        let enroll = passkeys.grouped(AuthRateLimiter(maxAttempts: 10, windowSeconds: 600))
        enroll.post("register", "options", use: registerOptions)
        enroll.post("register", "verify", use: registerVerify)
        enroll.delete(":id", use: deletePasskey)

        let auth = passkeys.grouped(AuthRateLimiter(maxAttempts: 15, windowSeconds: 300))
        auth.post("login", "options", use: loginOptions)
        auth.post("login", "verify", use: loginVerify)
        auth.post("reauth", "options", use: reauthOptions)
        auth.post("reauth", "verify", use: reauthVerify)
    }

    // MARK: - Wire DTOs

    struct RelyingPartyDTO: Content {
        let id: String
        let name: String
    }

    struct UserEntityDTO: Content {
        let id: String
        let name: String
        let displayName: String
    }

    struct PubKeyCredParamDTO: Content {
        let type: String
        let alg: Int
    }

    struct CredentialDescriptorDTO: Content {
        let type: String
        let id: String
        let transports: [String]?
    }

    struct AuthenticatorSelectionDTO: Content {
        let residentKey: String
        let userVerification: String
    }

    struct RegistrationOptionsResponse: Content {
        let rp: RelyingPartyDTO
        let user: UserEntityDTO
        let challenge: String
        let pubKeyCredParams: [PubKeyCredParamDTO]
        let timeout: Int
        let attestation: String
        let authenticatorSelection: AuthenticatorSelectionDTO
        let excludeCredentials: [CredentialDescriptorDTO]
    }

    struct RegisterVerifyRequest: Content {
        let label: String?
        let attestationObject: String
        let clientDataJSON: String
        let transports: [String]?
    }

    struct LoginOptionsRequest: Content {
        let username: String?
    }

    struct AssertionOptionsResponse: Content {
        let rpId: String
        let challenge: String
        let timeout: Int
        let userVerification: String
        let allowCredentials: [CredentialDescriptorDTO]
    }

    struct AssertionVerifyRequest: Content {
        let credentialID: String
        let authenticatorData: String
        let clientDataJSON: String
        let signature: String
    }

    // MARK: - Management & Registration

    @Sendable
    func listPasskeys(req: Request) async throws -> [WebAuthnCredential.Public] {
        let user = try await req.requireSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }
        let rows = try await WebAuthnCredential.query(on: req.db)
            .filter(\.$user.$id == userID)
            .sort(\.$createdAt, .descending)
            .all()
        return rows.map { $0.toPublic() }
    }

    @Sendable
    func registerOptions(req: Request) async throws -> RegistrationOptionsResponse {
        let user = try await req.requireRecentSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }

        let existing = try await WebAuthnCredential.query(on: req.db)
            .filter(\.$user.$id == userID)
            .all()
        guard existing.count < Self.maxPasskeysPerUser else {
            throw Abort(.badRequest, reason: "Maximum of \(Self.maxPasskeysPerUser) passkeys reached.")
        }

        let rpID = try Self.resolveRPID(for: req)
        let challenge = Self.randomChallenge()
        let challengeB64 = WebAuthnVerifier.base64URLEncode(challenge)
        Self.storeChallenge(on: req, challengeB64: challengeB64, rpID: rpID, purpose: "register")

        let userIDBytes = withUnsafeBytes(of: userID.uuid) { Data($0) }
        let excluded = existing.map { cred in
            CredentialDescriptorDTO(
                type: "public-key",
                id: cred.credentialID,
                transports: cred.transports.isEmpty ? nil : cred.transports
            )
        }
        return RegistrationOptionsResponse(
            rp: RelyingPartyDTO(id: rpID, name: "Digital Footprint Tracker"),
            user: UserEntityDTO(
                id: WebAuthnVerifier.base64URLEncode(userIDBytes),
                name: user.username,
                displayName: user.username
            ),
            challenge: challengeB64,
            pubKeyCredParams: [PubKeyCredParamDTO(type: "public-key", alg: -7)],
            timeout: 60_000,
            attestation: "none",
            authenticatorSelection: AuthenticatorSelectionDTO(
                residentKey: "preferred",
                userVerification: "preferred"
            ),
            excludeCredentials: excluded
        )
    }

    @Sendable
    func registerVerify(req: Request) async throws -> WebAuthnCredential.Public {
        let user = try await req.requireRecentSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }
        let (challenge, rpID) = try Self.consumeChallenge(on: req, expectedPurpose: "register")
        let body = try req.content.decode(RegisterVerifyRequest.self)

        let existingCount = try await WebAuthnCredential.query(on: req.db)
            .filter(\.$user.$id == userID)
            .count()
        guard existingCount < Self.maxPasskeysPerUser else {
            throw Abort(.badRequest, reason: "Maximum of \(Self.maxPasskeysPerUser) passkeys reached.")
        }

        let verified: WebAuthnVerifier.RegisteredCredential
        do {
            verified = try WebAuthnVerifier.verifyRegistration(
                attestationObjectB64: body.attestationObject,
                clientDataJSONB64: body.clientDataJSON,
                expectedChallenge: challenge,
                expectedRPID: rpID,
                allowedOrigins: CSRFMiddleware.configuredOrigins(),
                environment: req.application.environment
            )
        } catch let err as WebAuthnVerifier.VerificationError {
            throw Abort(.badRequest, reason: err.reason)
        }

        let duplicate = try await WebAuthnCredential.query(on: req.db)
            .filter(\.$credentialID == verified.credentialID)
            .first()
        guard duplicate == nil else {
            throw Abort(.conflict, reason: "This passkey is already registered.")
        }

        let cleanLabel = Self.sanitizeLabel(body.label)
        let model = WebAuthnCredential(
            userID: userID,
            credentialID: verified.credentialID,
            publicKeyX963: verified.publicKeyX963Base64,
            signCount: verified.initialSignCount,
            label: cleanLabel,
            transports: body.transports ?? []
        )
        try await model.save(on: req.db)
        await AuditLogger.log(req: req, action: "passkey_registered", target: "\(user.username) (\(cleanLabel))")
        return model.toPublic()
    }

    @Sendable
    func deletePasskey(req: Request) async throws -> HTTPStatus {
        let user = try await req.requireRecentSessionUser()
        guard let userID = user.id,
              let passkeyID = req.parameters.get("id", as: UUID.self) else {
            throw Abort(.badRequest, reason: "Invalid passkey ID.")
        }
        guard let row = try await WebAuthnCredential.query(on: req.db)
            .filter(\.$id == passkeyID)
            .filter(\.$user.$id == userID)
            .first() else {
            throw Abort(.notFound, reason: "Passkey not found.")
        }
        let label = row.label
        try await row.delete(on: req.db)
        await AuditLogger.log(req: req, action: "passkey_deleted", target: "\(user.username) (\(label))")
        return .noContent
    }

    // MARK: - Passwordless Login & Second-Factor Login

    @Sendable
    func loginOptions(req: Request) async throws -> AssertionOptionsResponse {
        let rpID = try Self.resolveRPID(for: req)
        let body = try? req.content.decode(LoginOptionsRequest.self)
        var descriptors: [CredentialDescriptorDTO] = []

        if let pendingID = Self.validPending2FAUserID(on: req) {
            descriptors = try await Self.descriptors(forUserID: pendingID, on: req.db)
        } else if let rawName = body?.username?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !rawName.isEmpty, rawName.utf8.count <= 64 {
            if let user = try await User.query(on: req.db).filter(\.$username == rawName).first(),
               let uid = user.id {
                descriptors = try await Self.descriptors(forUserID: uid, on: req.db)
            }
        }

        let challenge = Self.randomChallenge()
        let challengeB64 = WebAuthnVerifier.base64URLEncode(challenge)
        Self.storeChallenge(on: req, challengeB64: challengeB64, rpID: rpID, purpose: "login")

        return AssertionOptionsResponse(
            rpId: rpID,
            challenge: challengeB64,
            timeout: 60_000,
            userVerification: "preferred",
            allowCredentials: descriptors
        )
    }

    @Sendable
    func loginVerify(req: Request) async throws -> User.Public {
        let (challenge, rpID) = try Self.consumeChallenge(on: req, expectedPurpose: "login")
        let body = try req.content.decode(AssertionVerifyRequest.self)
        let normalizedID = body.credentialID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedID.isEmpty, normalizedID.utf8.count <= 1024 else {
            throw Abort(.badRequest, reason: "Invalid passkey credential identifier.")
        }

        guard let credential = try await WebAuthnCredential.query(on: req.db)
            .filter(\.$credentialID == normalizedID)
            .with(\.$user)
            .first(),
              let userID = credential.user.id else {
            throw Abort(.unauthorized, reason: "Passkey was not recognised.")
        }
        let user = credential.user

        let throttleKey = userID.uuidString
        if let retry = await AccountThrottle.secondFactor.retryAfter(throttleKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }

        let pending2FAUser = Self.validPending2FAUserID(on: req)
        if let pending2FAUser, pending2FAUser != userID {
            await AccountThrottle.secondFactor.recordFailure(throttleKey)
            throw Abort(.unauthorized, reason: "Passkey does not belong to the pending account.")
        }
        // Direct passwordless login on a 2FA-enabled account requires UV (biometric/PIN).
        let requireUV = (pending2FAUser == nil) && user.totpEnabled

        try await Self.verifyAndAdvanceCounter(
            credential: credential,
            user: user,
            body: body,
            challenge: challenge,
            rpID: rpID,
            requireUV: requireUV,
            throttleKey: throttleKey,
            req: req
        )

        try await SessionSecurity.establishAuthenticated(userID: userID, on: req)
        await AuditLogger.log(req: req, action: "login_passkey", target: user.username)
        return try user.toPublic()
    }

    // MARK: - Step-up Re-authentication

    @Sendable
    func reauthOptions(req: Request) async throws -> AssertionOptionsResponse {
        let user = try await req.requireSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }
        let descriptors = try await Self.descriptors(forUserID: userID, on: req.db)
        guard !descriptors.isEmpty else {
            throw Abort(.notFound, reason: "No passkeys are registered on this account.")
        }
        let rpID = try Self.resolveRPID(for: req)
        let challenge = Self.randomChallenge()
        let challengeB64 = WebAuthnVerifier.base64URLEncode(challenge)
        Self.storeChallenge(on: req, challengeB64: challengeB64, rpID: rpID, purpose: "reauth")

        return AssertionOptionsResponse(
            rpId: rpID,
            challenge: challengeB64,
            timeout: 60_000,
            userVerification: user.totpEnabled ? "required" : "preferred",
            allowCredentials: descriptors
        )
    }

    @Sendable
    func reauthVerify(req: Request) async throws -> HTTPStatus {
        let user = try await req.requireSessionUser()
        guard let userID = user.id else { throw Abort(.internalServerError) }
        let (challenge, rpID) = try Self.consumeChallenge(on: req, expectedPurpose: "reauth")
        let body = try req.content.decode(AssertionVerifyRequest.self)

        let throttleKey = userID.uuidString
        if let retry = await AccountThrottle.secondFactor.retryAfter(throttleKey) {
            throw AccountThrottle.tooManyAttempts(retryAfter: retry)
        }

        let normalizedID = body.credentialID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let credential = try await WebAuthnCredential.query(on: req.db)
            .filter(\.$credentialID == normalizedID)
            .filter(\.$user.$id == userID)
            .first() else {
            await AccountThrottle.secondFactor.recordFailure(throttleKey)
            throw Abort(.unauthorized, reason: "Passkey does not belong to this account.")
        }

        try await Self.verifyAndAdvanceCounter(
            credential: credential,
            user: user,
            body: body,
            challenge: challenge,
            rpID: rpID,
            requireUV: user.totpEnabled,
            throttleKey: throttleKey,
            req: req
        )

        SessionSecurity.markReauthenticated(on: req)
        await AuditLogger.log(req: req, action: "reauthenticate_passkey", target: user.username)
        return .noContent
    }

    // MARK: - Shared internal helpers

    private static func verifyAndAdvanceCounter(
        credential: WebAuthnCredential,
        user: User,
        body: AssertionVerifyRequest,
        challenge: Data,
        rpID: String,
        requireUV: Bool,
        throttleKey: String,
        req: Request
    ) async throws {
        guard let credRowID = credential.id else { throw Abort(.internalServerError) }
        let allowedOrigins = CSRFMiddleware.configuredOrigins()
        let env = req.application.environment

        do {
            try await req.db.transaction { transaction in
                if let sql = transaction as? SQLDatabase,
                   sql.dialect.name.lowercased().contains("postgres") {
                    try await sql.raw(
                        "SELECT id FROM webauthn_credentials WHERE id = \(bind: credRowID) FOR UPDATE"
                    ).run()
                }
                guard let locked = try await WebAuthnCredential.find(credRowID, on: transaction) else {
                    throw Abort(.unauthorized, reason: "Passkey no longer exists.")
                }
                let assertion = try WebAuthnVerifier.verifyAssertion(
                    authenticatorDataB64: body.authenticatorData,
                    clientDataJSONB64: body.clientDataJSON,
                    signatureB64: body.signature,
                    storedPublicKeyX963Base64: locked.publicKeyX963,
                    storedSignCount: locked.signCount,
                    expectedChallenge: challenge,
                    expectedRPID: rpID,
                    requireUserVerification: requireUV,
                    allowedOrigins: allowedOrigins,
                    environment: env
                )
                locked.signCount = assertion.newSignCount
                locked.lastUsedAt = Date()
                try await locked.save(on: transaction)
            }
            await AccountThrottle.secondFactor.recordSuccess(throttleKey)
        } catch let err as WebAuthnVerifier.VerificationError {
            await AccountThrottle.secondFactor.recordFailure(throttleKey)
            if err == .clonedAuthenticatorSuspected {
                await AuditLogger.log(req: req, action: "passkey_clone_suspected", target: user.username)
            }
            throw Abort(.unauthorized, reason: err.reason)
        }
    }

    private static func descriptors(forUserID userID: UUID, on db: Database) async throws -> [CredentialDescriptorDTO] {
        let rows = try await WebAuthnCredential.query(on: db)
            .filter(\.$user.$id == userID)
            .all()
        return rows.map { cred in
            CredentialDescriptorDTO(
                type: "public-key",
                id: cred.credentialID,
                transports: cred.transports.isEmpty ? nil : cred.transports
            )
        }
    }

    private static func validPending2FAUserID(on req: Request) -> UUID? {
        guard req.hasSession,
              let idRaw = req.session.data["pending2FAUserID"],
              let uid = UUID(uuidString: idRaw),
              let atRaw = req.session.data["pending2FAAt"],
              let at = Double(atRaw) else {
            return nil
        }
        let now = Date().timeIntervalSince1970
        guard now >= at, now - at <= pendingLoginTTL else { return nil }
        return uid
    }

    private static func randomChallenge() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        var rng = SystemRandomNumberGenerator()
        for idx in bytes.indices {
            bytes[idx] = UInt8.random(in: 0...255, using: &rng)
        }
        return Data(bytes)
    }

    private static func storeChallenge(on req: Request, challengeB64: String, rpID: String, purpose: String) {
        req.session.data["webauthnChallenge"] = challengeB64
        req.session.data["webauthnRPID"] = rpID
        req.session.data["webauthnPurpose"] = purpose
        req.session.data["webauthnAt"] = String(Date().timeIntervalSince1970)
    }

    private static func consumeChallenge(on req: Request, expectedPurpose: String) throws -> (Data, String) {
        let rawChallenge = req.session.data["webauthnChallenge"]
        let rawRPID = req.session.data["webauthnRPID"]
        let rawPurpose = req.session.data["webauthnPurpose"]
        let rawAt = req.session.data["webauthnAt"]
        // Always consume immediately so a challenge can never be replayed.
        req.session.data["webauthnChallenge"] = nil
        req.session.data["webauthnRPID"] = nil
        req.session.data["webauthnPurpose"] = nil
        req.session.data["webauthnAt"] = nil

        let now = Date().timeIntervalSince1970
        guard let challengeB64 = rawChallenge,
              let rpID = rawRPID,
              rawPurpose == expectedPurpose,
              let atStr = rawAt,
              let issuedAt = Double(atStr),
              now >= issuedAt,
              now - issuedAt <= challengeTTL,
              let decoded = try? WebAuthnVerifier.base64URLDecode(challengeB64),
              decoded.count == 32 else {
            throw Abort(.unauthorized, reason: "Passkey challenge expired or missing. Please try again.")
        }
        return (decoded, rpID)
    }

    private static func resolveRPID(for req: Request) throws -> String {
        let allowed = CSRFMiddleware.configuredOrigins()
        if let provenance = req.headers.first(name: "Origin") ?? req.headers.first(name: "Referer"),
           CSRFMiddleware.isAllowed(provenance, allowedOrigins: allowed, environment: req.application.environment),
           let host = URL(string: provenance)?.host?.lowercased(), !host.isEmpty {
            return host
        }
        if let firstOrigin = allowed.first,
           let host = URL(string: firstOrigin)?.host?.lowercased(), !host.isEmpty {
            return host
        }
        throw Abort(.badRequest, reason: "Could not determine WebAuthn relying-party identifier.")
    }

    private static func sanitizeLabel(_ raw: String?) -> String {
        let trimmed = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            .filter { !$0.isNewline && (!$0.isASCII || ($0.asciiValue ?? 0) >= 32) }
        guard !trimmed.isEmpty else { return "Passkey" }
        return String(trimmed.prefix(64))
    }
}

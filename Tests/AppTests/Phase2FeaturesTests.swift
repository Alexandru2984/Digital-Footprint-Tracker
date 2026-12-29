import Crypto
import Fluent
import FluentSQLiteDriver
import Foundation
import XCTest
import XCTVapor
@testable import App

final class Phase2FeaturesTests: XCTestCase {
    private static let testOrigin = "https://swift.micutu.com"
    private static let testRPID = "swift.micutu.com"

    private func makeTestApp() async throws -> Application {
        let app = try await Application.make(.testing)
        var httpClientConfiguration = app.http.client.configuration
        httpClientConfiguration.redirectConfiguration = .disallow
        app.http.client.configuration = httpClientConfiguration

        app.databases.use(.sqlite(.memory), as: .psql, isDefault: true)
        app.middleware.use(NoCacheMiddleware(), at: .beginning)
        app.middleware.use(SensitiveFieldFailureMiddleware())
        app.sessions.use(.fluent)
        app.middleware.use(app.sessions.middleware)
        app.middleware.use(SessionSecurityMiddleware())
        app.middleware.use(APIKeyMiddleware())
        app.middleware.use(APIKeyScopeMiddleware())
        app.middleware.use(CSRFMiddleware())

        app.auditIntegrityConfiguration = try AuditIntegrityConfiguration(
            keyID: "test-key",
            privateKeyHex: String(repeating: "42", count: 32),
            commitmentKeyHex: String(repeating: "44", count: 32)
        )
        AppMigrations.register(on: app.migrations)
        try await app.autoMigrate()
        try routes(app)
        return app
    }

    private func registerSession(
        _ app: Application,
        username: String,
        password: String = "Xk9mQ2vLp7wZ"
    ) async throws -> String {
        var cookie = ""
        try await app.test(.POST, "/auth/register", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode([
                "username": username,
                "email": "\(username)@example.test",
                "password": password,
            ], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                cookie = String(pair)
            }
        })
        return cookie
    }

    private func metaJSON(_ dict: [String: String]) throws -> String {
        let data = try JSONEncoder().encode(dict)
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: - Minimal CTAP2 / COSE CBOR Encoder for Real P-256 WebAuthn Fixtures

    private func cborUInt(major: UInt8, value: Int) -> Data {
        let base = major << 5
        if value < 24 {
            return Data([base | UInt8(value)])
        } else if value <= 0xff {
            return Data([base | 24, UInt8(value)])
        } else {
            return Data([base | 25, UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
        }
    }

    private func cborNegInt(_ value: Int) -> Data {
        // CBOR major 1 encodes -1 - n where n = -1 - value.
        let arg = -1 - value
        return cborUInt(major: 1, value: arg)
    }

    private func cborBytes(_ data: Data) -> Data {
        var out = cborUInt(major: 2, value: data.count)
        out.append(data)
        return out
    }

    private func cborText(_ str: String) -> Data {
        let utf8 = Data(str.utf8)
        var out = cborUInt(major: 3, value: utf8.count)
        out.append(utf8)
        return out
    }

    private func makeAttestationPayload(
        privateKey: P256.Signing.PrivateKey,
        credentialIDBytes: Data,
        challengeB64: String,
        origin: String = testOrigin,
        rpID: String = testRPID,
        signCount: UInt32 = 1,
        userVerified: Bool = true
    ) -> (attestationObjectB64: String, clientDataJSONB64: String, credentialIDB64: String) {
        let x963 = privateKey.publicKey.x963Representation // 0x04 || X(32) || Y(32)
        let xCoord = x963.subdata(in: 1..<33)
        let yCoord = x963.subdata(in: 33..<65)

        // COSE_Key map (5 entries): { 1: 2, 3: -7, -1: 1, -2: x, -3: y }
        var coseKey = cborUInt(major: 5, value: 5)
        coseKey.append(cborUInt(major: 0, value: 1))
        coseKey.append(cborUInt(major: 0, value: 2))
        coseKey.append(cborUInt(major: 0, value: 3))
        coseKey.append(cborNegInt(-7))
        coseKey.append(cborNegInt(-1))
        coseKey.append(cborUInt(major: 0, value: 1))
        coseKey.append(cborNegInt(-2))
        coseKey.append(cborBytes(xCoord))
        coseKey.append(cborNegInt(-3))
        coseKey.append(cborBytes(yCoord))

        var authData = Data(SHA256.hash(data: Data(rpID.lowercased().utf8)))
        let flags: UInt8 = 0x01 | 0x40 | (userVerified ? 0x04 : 0x00)
        authData.append(flags)
        authData.append(contentsOf: [
            UInt8((signCount >> 24) & 0xff),
            UInt8((signCount >> 16) & 0xff),
            UInt8((signCount >> 8) & 0xff),
            UInt8(signCount & 0xff),
        ])
        authData.append(Data(repeating: 0, count: 16)) // AAGUID
        let len = UInt16(credentialIDBytes.count)
        authData.append(contentsOf: [UInt8(len >> 8), UInt8(len & 0xff)])
        authData.append(credentialIDBytes)
        authData.append(coseKey)

        // Attestation object map (2 entries): { "fmt": "none", "authData": <bytes> }
        var attObj = cborUInt(major: 5, value: 2)
        attObj.append(cborText("fmt"))
        attObj.append(cborText("none"))
        attObj.append(cborText("authData"))
        attObj.append(cborBytes(authData))

        let clientJSON = """
        {"type":"webauthn.create","challenge":"\(challengeB64)","origin":"\(origin)"}
        """
        return (
            WebAuthnVerifier.base64URLEncode(attObj),
            WebAuthnVerifier.base64URLEncode(Data(clientJSON.utf8)),
            WebAuthnVerifier.base64URLEncode(credentialIDBytes)
        )
    }

    private func makeAssertionPayload(
        privateKey: P256.Signing.PrivateKey,
        credentialIDB64: String,
        challengeB64: String,
        origin: String = testOrigin,
        rpID: String = testRPID,
        signCount: UInt32,
        userVerified: Bool = true
    ) throws -> WebAuthnController.AssertionVerifyRequest {
        var authData = Data(SHA256.hash(data: Data(rpID.lowercased().utf8)))
        let flags: UInt8 = 0x01 | (userVerified ? 0x04 : 0x00)
        authData.append(flags)
        authData.append(contentsOf: [
            UInt8((signCount >> 24) & 0xff),
            UInt8((signCount >> 16) & 0xff),
            UInt8((signCount >> 8) & 0xff),
            UInt8(signCount & 0xff),
        ])

        let clientJSON = Data("""
        {"type":"webauthn.get","challenge":"\(challengeB64)","origin":"\(origin)"}
        """.utf8)
        let clientHash = Data(SHA256.hash(data: clientJSON))
        var signed = Data()
        signed.append(authData)
        signed.append(clientHash)
        let signature = try privateKey.signature(for: signed)

        return WebAuthnController.AssertionVerifyRequest(
            credentialID: credentialIDB64,
            authenticatorData: WebAuthnVerifier.base64URLEncode(authData),
            clientDataJSON: WebAuthnVerifier.base64URLEncode(clientJSON),
            signature: WebAuthnVerifier.base64URLEncode(signature.derRepresentation)
        )
    }

    // MARK: - Stage 1: WebAuthn Passkeys Tests

    func testWebAuthnRegistrationPasswordlessLoginAndReplayCloneOriginDefenses() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let cookie = try await registerSession(app, username: "passkeyhero")
        let key = P256.Signing.PrivateKey()
        let credBytes = Data((0..<32).map { UInt8($0 + 1) })

        var regChallenge = ""
        try await app.test(.POST, "/auth/passkeys/register/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let opts = try res.content.decode(WebAuthnController.RegistrationOptionsResponse.self)
            XCTAssertEqual(opts.rp.id, Self.testRPID)
            regChallenge = opts.challenge
        })

        let att = makeAttestationPayload(
            privateKey: key,
            credentialIDBytes: credBytes,
            challengeB64: regChallenge,
            signCount: 1
        )

        try await app.test(.POST, "/auth/passkeys/register/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(WebAuthnController.RegisterVerifyRequest(
                label: "YubiKey 5C\nNano",
                attestationObject: att.attestationObjectB64,
                clientDataJSON: att.clientDataJSONB64,
                transports: ["usb", "nfc", "invalid-transport"]
            ))
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let pub = try res.content.decode(WebAuthnCredential.Public.self)
            XCTAssertEqual(pub.label, "YubiKey 5CNano")
            XCTAssertEqual(pub.transports, ["nfc", "usb"])
            XCTAssertEqual(pub.signCount, 1)
        })

        // Replaying the consumed registration challenge must fail immediately.
        try await app.test(.POST, "/auth/passkeys/register/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(WebAuthnController.RegisterVerifyRequest(
                label: "Replay",
                attestationObject: att.attestationObjectB64,
                clientDataJSON: att.clientDataJSONB64,
                transports: nil
            ))
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .unauthorized)
        })

        // GDPR export includes public passkey metadata without leaking publicKeyX963.
        try await app.test(.GET, "/account/export", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let root = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(res.body.readableBytesView)) as? [String: Any]
            )
            let exportedPasskeys = try XCTUnwrap(root["passkeys"] as? [[String: Any]])
            XCTAssertEqual(exportedPasskeys.count, 1)
            XCTAssertEqual(exportedPasskeys[0]["label"] as? String, "YubiKey 5CNano")
            XCTAssertNil(exportedPasskeys[0]["publicKeyX963"])
        })

        // Usernameless passwordless login from a brand-new anonymous browser (no cookie yet).
        var anonSessionCookie = ""
        var badOriginChallenge = ""
        try await app.test(.POST, "/auth/passkeys/login/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                anonSessionCookie = String(pair)
            }
            let opts = try res.content.decode(WebAuthnController.AssertionOptionsResponse.self)
            XCTAssertTrue(opts.allowCredentials.isEmpty, "Usernameless login should allow discoverable resident keys")
            XCTAssertEqual(opts.userVerification, "required")
            badOriginChallenge = opts.challenge
        })
        XCTAssertFalse(anonSessionCookie.isEmpty)

        // Phishing origin in clientDataJSON must be rejected.
        let evilAssertion = try makeAssertionPayload(
            privateKey: key,
            credentialIDB64: att.credentialIDB64,
            challengeB64: badOriginChallenge,
            origin: "https://evil-phish.example",
            signCount: 2
        )
        try await app.test(.POST, "/auth/passkeys/login/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: anonSessionCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(evilAssertion)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .unauthorized)
        })

        // The failed attempt used the challenge up: a correct answer to it is late.
        let lateAssertion = try makeAssertionPayload(
            privateKey: key,
            credentialIDB64: att.credentialIDB64,
            challengeB64: badOriginChallenge,
            signCount: 2
        )
        try await app.test(.POST, "/auth/passkeys/login/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: anonSessionCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(lateAssertion)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .unauthorized)
            XCTAssertTrue(res.body.string.contains("challenge expired"), res.body.string)
        })

        // Valid passwordless login rotates session and authenticates the user.
        var loginChallenge = ""
        try await app.test(.POST, "/auth/passkeys/login/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: anonSessionCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(["username": "passkeyhero"], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let opts = try res.content.decode(WebAuthnController.AssertionOptionsResponse.self)
            XCTAssertTrue(opts.allowCredentials.isEmpty, "a username must not reveal whose passkeys exist")
            loginChallenge = opts.challenge
        })

        let validAssertion = try makeAssertionPayload(
            privateKey: key,
            credentialIDB64: att.credentialIDB64,
            challengeB64: loginChallenge,
            signCount: 2
        )
        var authenticatedCookie = ""
        try await app.test(.POST, "/auth/passkeys/login/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: anonSessionCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(validAssertion)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let user = try res.content.decode(User.Public.self)
            XCTAssertEqual(user.username, "passkeyhero")
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                authenticatedCookie = String(pair)
            }
        })
        XCTAssertFalse(authenticatedCookie.isEmpty)
        XCTAssertNotEqual(authenticatedCookie, anonSessionCookie)

        // Cloned authenticator detection: non-increasing signCount (2 <= 2) must fail!
        var cloneChallenge = ""
        try await app.test(.POST, "/auth/passkeys/login/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: anonSessionCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                anonSessionCookie = String(pair)
            }
            cloneChallenge = try res.content.decode(WebAuthnController.AssertionOptionsResponse.self).challenge
        })
        let clonedAssertion = try makeAssertionPayload(
            privateKey: key,
            credentialIDB64: att.credentialIDB64,
            challengeB64: cloneChallenge,
            signCount: 2
        )
        try await app.test(.POST, "/auth/passkeys/login/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: anonSessionCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(clonedAssertion)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .unauthorized)
            XCTAssertTrue(res.body.string.contains("counter regressed"))
        })
    }

    func testWebAuthnEnforcesUVFor2FAAccountsSupports2FASecondFactorAndStepUpReauth() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let password = "TwoFA!Passkey88"
        let cookie = try await registerSession(app, username: "passkey2fa", password: password)
        let key = P256.Signing.PrivateKey()
        let credBytes = Data((0..<32).map { UInt8($0 + 65) })

        var regChallenge = ""
        try await app.test(.POST, "/auth/passkeys/register/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            regChallenge = try res.content.decode(WebAuthnController.RegistrationOptionsResponse.self).challenge
        })
        let att = makeAttestationPayload(
            privateKey: key,
            credentialIDBytes: credBytes,
            challengeB64: regChallenge,
            signCount: 10
        )
        var passkeyRowID: UUID?
        try await app.test(.POST, "/auth/passkeys/register/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(WebAuthnController.RegisterVerifyRequest(
                label: "Touch ID",
                attestationObject: att.attestationObjectB64,
                clientDataJSON: att.clientDataJSONB64,
                transports: ["internal"]
            ))
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            passkeyRowID = try res.content.decode(WebAuthnCredential.Public.self).id
        })
        let rowID = try XCTUnwrap(passkeyRowID)

        // Enable TOTP 2FA on this account.
        var secret = ""
        try await app.test(.POST, "/auth/2fa/setup", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            secret = try res.content.decode(TwoFactorController.SetupResponse.self).secret
        })
        let totpCode = try XCTUnwrap(TOTP.current(secret: secret, at: Date()))
        try await app.test(.POST, "/auth/2fa/enable", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: cookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(["code": totpCode], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
        })

        // 1) Direct passwordless login WITHOUT UV flag must be rejected on a 2FA-enabled account.
        var freshCookie = ""
        var noUVChallenge = ""
        try await app.test(.POST, "/auth/passkeys/login/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                freshCookie = String(pair)
            }
            noUVChallenge = try res.content.decode(WebAuthnController.AssertionOptionsResponse.self).challenge
        })
        let noUVAssertion = try makeAssertionPayload(
            privateKey: key,
            credentialIDB64: att.credentialIDB64,
            challengeB64: noUVChallenge,
            signCount: 11,
            userVerified: false
        )
        try await app.test(.POST, "/auth/passkeys/login/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: freshCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(noUVAssertion)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .unauthorized)
            XCTAssertTrue(res.body.string.contains("Biometric or PIN"))
        })

        // 2) Password login followed by Passkey as Second Factor (UV optional because password was verified).
        var pending2FACookie = ""
        try await app.test(.POST, "/auth/login", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(["username": "passkey2fa", "password": password], as: .json)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue(res.body.string.contains("twoFactorRequired"))
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                pending2FACookie = String(pair)
            }
        })

        var secondFactorChallenge = ""
        try await app.test(.POST, "/auth/passkeys/login/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: pending2FACookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            let opts = try res.content.decode(WebAuthnController.AssertionOptionsResponse.self)
            XCTAssertEqual(opts.allowCredentials.count, 1)
            secondFactorChallenge = opts.challenge
        })
        let secondFactorAssertion = try makeAssertionPayload(
            privateKey: key,
            credentialIDB64: att.credentialIDB64,
            challengeB64: secondFactorChallenge,
            signCount: 11,
            userVerified: false
        )
        var fullCookie = ""
        try await app.test(.POST, "/auth/passkeys/login/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: pending2FACookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(secondFactorAssertion)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            if let raw = res.headers.first(name: "set-cookie"),
               let pair = raw.split(separator: ";").first {
                fullCookie = String(pair)
            }
        })
        XCTAssertFalse(fullCookie.isEmpty)

        // 3) Step-up re-authentication via Passkey + revocation.
        var reauthChallenge = ""
        try await app.test(.POST, "/auth/passkeys/reauth/options", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: fullCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let opts = try res.content.decode(WebAuthnController.AssertionOptionsResponse.self)
            XCTAssertEqual(opts.userVerification, "required")
            reauthChallenge = opts.challenge
        })
        let reauthAssertion = try makeAssertionPayload(
            privateKey: key,
            credentialIDB64: att.credentialIDB64,
            challengeB64: reauthChallenge,
            signCount: 12,
            userVerified: true
        )
        try await app.test(.POST, "/auth/passkeys/reauth/verify", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: fullCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(reauthAssertion)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .noContent)
        })

        try await app.test(.DELETE, "/auth/passkeys/\(rowID.uuidString)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: fullCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .noContent)
        })
    }

    // MARK: - Stage 2: Public Sanitized Status API Test

    func testPublicLiveStatusEndpointExposesSanitizedHealthWithoutLeakingFailureDetails() async throws {
        let app = try await makeTestApp()
        addTeardownBlock {
            await PluginHealth.shared.reset()
            try await app.asyncShutdown()
        }
        await PluginHealth.shared.reset()

        let healthyName = GravatarPlugin().name
        let failingName = URLScanPlugin().name
        let now = Date()
        await PluginHealth.shared.record(
            plugin: healthyName,
            run: PluginHealth.Run(at: now, outcome: .ok, duration: 0.180, results: 2, detail: nil)
        )
        for idx in 0..<PluginHealth.failingStreak {
            await PluginHealth.shared.record(
                plugin: failingName,
                run: PluginHealth.Run(
                    at: now.addingTimeInterval(Double(idx)),
                    outcome: .unreachable,
                    duration: 1.4,
                    results: 0,
                    detail: "HTTP 403 internal-secret-token-leak"
                )
            )
        }

        try await app.test(.GET, "/status", afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertFalse(res.body.string.contains("internal-secret-token-leak"))
            XCTAssertFalse(res.body.string.contains("lastFailure"))

            let payload = try res.content.decode(HealthController.PublicStatusResponse.self)
            XCTAssertEqual(payload.totalSources, ScanController.defaultPlugins.count)
            XCTAssertEqual(payload.overallStatus, "degraded")

            let healthy = try XCTUnwrap(payload.sources.first(where: { $0.name == healthyName }))
            XCTAssertEqual(healthy.status, "operational")
            XCTAssertEqual(healthy.averageLatencyMs, 180)

            let failing = try XCTUnwrap(payload.sources.first(where: { $0.name == failingName }))
            XCTAssertEqual(failing.status, "unavailable")
            XCTAssertEqual(payload.sources.first?.name, failingName, "Unavailable sources should sort first")
        })
    }

    // MARK: - Stage 3: OASIS STIX 2.1 Threat-Intel Export Tests

    func testSTIX21ThreatIntelExportForScanAsyncJobAndInvestigationBoard() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let ownerCookie = try await registerSession(app, username: "stixanalyst")
        let attackerCookie = try await registerSession(app, username: "stixintruder")
        let fetchedOwner = try await User.query(on: app.db).filter(\.$username == "stixanalyst").first()
        let owner = try XCTUnwrap(fetchedOwner)
        let ownerID = try XCTUnwrap(owner.id)

        let scan = Scan(input: "alice@example.com", status: .completed, userID: ownerID)
        scan.completedAt = Date()
        try await scan.save(on: app.db)
        let scanID = try XCTUnwrap(scan.id)

        let r1 = Result(
            scanID: scanID,
            source: "GitHub",
            type: "developer_identity",
            confidenceScore: 0.95,
            rawData: "GitHub profile alice",
            metadata: try metaJSON([
                "username": "alice",
                "platform": "github",
                "email": "alice@example.com",
                "name": "Alice Mercer",
            ])
        )
        let r2 = Result(
            scanID: scanID,
            source: "InternetDB",
            type: "open_ports",
            confidenceScore: 0.9,
            rawData: "203.0.113.9 open ports 443, 3389",
            metadata: try metaJSON(["ip": "203.0.113.9", "ports": "443,3389", "cves": "CVE-2024-9999"])
        )
        try await r1.save(on: app.db)
        try await r2.save(on: app.db)

        // 1) Synchronous GET /export/:id/stix
        try await app.test(.GET, "/export/\(scanID.uuidString)/stix", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            XCTAssertTrue((res.headers.first(name: .contentType) ?? "").contains("application/stix+json"))
            let bundle = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(res.body.readableBytesView)) as? [String: Any]
            )
            XCTAssertEqual(bundle["type"] as? String, "bundle")
            XCTAssertTrue((bundle["id"] as? String ?? "").hasPrefix("bundle--"))
            let objects = try XCTUnwrap(bundle["objects"] as? [[String: Any]])
            XCTAssertGreaterThanOrEqual(objects.count, 5)
            for obj in objects {
                XCTAssertEqual(obj["spec_version"] as? String, "2.1")
            }
            let types = Set(objects.compactMap { $0["type"] as? String })
            XCTAssertTrue(types.contains("email-addr"))
            XCTAssertTrue(types.contains("ipv4-addr"))
            XCTAssertTrue(types.contains("vulnerability"))
            XCTAssertTrue(types.contains("relationship"))
            XCTAssertTrue(types.contains("report"))
        })

        // Cross-tenant access to an owned scan's STIX export must be denied.
        try await app.test(.GET, "/export/\(scanID.uuidString)/stix", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: attackerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .forbidden)
        })

        // 2) Asynchronous encrypted ExportArtifactBuilder (.stix)
        let built = try await ExportArtifactBuilder.build(
            jobID: UUID(),
            scanID: scanID,
            format: .stix,
            app: app,
            configuration: app.exportJobConfiguration,
            progress: { _, _ in }
        )
        XCTAssertEqual(built.manifest.format, .stix)
        XCTAssertEqual(built.manifest.contentType, STIXExporter.contentType)
        XCTAssertTrue(built.manifest.filename.hasSuffix(".stix.json"))
        let asyncBundle = try XCTUnwrap(JSONSerialization.jsonObject(with: built.data) as? [String: Any])
        XCTAssertEqual(asyncBundle["type"] as? String, "bundle")

        // 3) Saved Investigation Board STIX export (GET /investigations/:id/stix)
        var boardID = ""
        let boardGraph = #"""
        {"nodes":[{"id":"n1","label":"alice@example.com","etype":"email","note":"Primary lead"},{"id":"n2","label":"example.com","etype":"domain"},{"id":"n3","label":"CVE-2025-1000","etype":"vuln"}],"edges":[{"source":"n1","target":"n2","rel":"domain-of"},{"source":"n2","target":"n3","rel":"exposes"}]}
        """#
        try await app.test(.POST, "/investigations", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: ownerCookie)
            req.headers.replaceOrAdd(name: "Origin", value: Self.testOrigin)
            try req.content.encode(InvestigationController.CreateBody(name: "Case Falcon", data: boardGraph))
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            boardID = try res.content.decode(InvestigationController.Full.self).id
        })

        try await app.test(.GET, "/investigations/\(boardID)/stix", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let bundle = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(res.body.readableBytesView)) as? [String: Any]
            )
            XCTAssertEqual(bundle["type"] as? String, "bundle")
            let objects = try XCTUnwrap(bundle["objects"] as? [[String: Any]])
            let types = Set(objects.compactMap { $0["type"] as? String })
            XCTAssertTrue(types.contains("email-addr"))
            XCTAssertTrue(types.contains("domain-name"))
            XCTAssertTrue(types.contains("vulnerability"))
            XCTAssertTrue(types.contains("note"))
            XCTAssertTrue(types.contains("relationship"))
            XCTAssertTrue(types.contains("report"))
        })

        try await app.test(.GET, "/investigations/\(boardID)/stix", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: attackerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .notFound)
        })
    }

    // MARK: - Stage 4: Historical Risk Series & Side-by-Side Attack-Surface Diff Tests

    func testHistoricalRiskSeriesAndEnrichedAttackSurfaceDiff() async throws {
        let app = try await makeTestApp()
        addTeardownBlock { try await app.asyncShutdown() }

        let ownerCookie = try await registerSession(app, username: "trendowner")
        let otherCookie = try await registerSession(app, username: "trendother")
        let fetchedOwner = try await User.query(on: app.db).filter(\.$username == "trendowner").first()
        let owner = try XCTUnwrap(fetchedOwner)
        let ownerID = try XCTUnwrap(owner.id)

        let baseline = Scan(input: "example.com", status: .completed, userID: ownerID)
        baseline.createdAt = Date(timeIntervalSince1970: 1_780_000_000)
        baseline.completedAt = Date(timeIntervalSince1970: 1_780_000_010)
        try await baseline.save(on: app.db)
        let baseID = try XCTUnwrap(baseline.id)

        try await Result(
            scanID: baseID,
            source: "InternetDB",
            type: "open_ports",
            confidenceScore: 0.8,
            rawData: "93.184.216.34 port 443",
            metadata: metaJSON(["ip": "93.184.216.34", "ports": "443"])
        ).save(on: app.db)
        try await Result(
            scanID: baseID,
            source: "SecurityHeaders",
            type: "security_headers",
            confidenceScore: 0.9,
            rawData: "Grade A",
            metadata: metaJSON(["domain": "example.com", "grade": "A"])
        ).save(on: app.db)

        let latest = Scan(input: "example.com", status: .completed, userID: ownerID)
        latest.createdAt = Date(timeIntervalSince1970: 1_780_086_400)
        latest.completedAt = Date(timeIntervalSince1970: 1_780_086_415)
        try await latest.save(on: app.db)
        let latestID = try XCTUnwrap(latest.id)

        try await Result(
            scanID: latestID,
            source: "InternetDB",
            type: "open_ports",
            confidenceScore: 0.95,
            rawData: "93.184.216.34 ports 443, 3389 + CVE",
            metadata: metaJSON(["ip": "93.184.216.34", "ports": "443,3389", "cves": "CVE-2025-2222"])
        ).save(on: app.db)
        try await Result(
            scanID: latestID,
            source: "crt.sh",
            type: "subdomain",
            confidenceScore: 0.85,
            rawData: "staging.example.com",
            metadata: metaJSON(["subdomain": "staging.example.com", "domain": "example.com"])
        ).save(on: app.db)
        try await Result(
            scanID: latestID,
            source: "SecurityHeaders",
            type: "security_headers",
            confidenceScore: 0.9,
            rawData: "Grade D",
            metadata: metaJSON(["domain": "example.com", "grade": "D"])
        ).save(on: app.db)

        // 1) Chronological history series
        try await app.test(.GET, "/scans/\(latestID.uuidString)/history", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let history = try res.content.decode(ScanHistoryResponse.self)
            XCTAssertEqual(history.target, "example.com")
            XCTAssertEqual(history.points.count, 2)
            XCTAssertEqual(history.points[0].scanID, baseID)
            XCTAssertEqual(history.points[1].scanID, latestID)
            XCTAssertEqual(history.points[0].openPortCount, 1)
            XCTAssertEqual(history.points[1].openPortCount, 2)
            XCTAssertEqual(history.points[1].cveCount, 1)
            XCTAssertEqual(history.points[1].subdomainCount, 1)
            XCTAssertGreaterThanOrEqual(history.points[1].riskScore, history.points[0].riskScore)
        })

        // Cross-tenant isolation on /scans/:scanID/history
        try await app.test(.GET, "/scans/\(latestID.uuidString)/history", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: otherCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .notFound)
        })

        // 2) Enriched side-by-side attack-surface diff
        try await app.test(.GET, "/scans/\(baseID.uuidString)/diff/\(latestID.uuidString)", beforeRequest: { req async throws in
            req.headers.replaceOrAdd(name: .cookie, value: ownerCookie)
        }, afterResponse: { res async throws in
            XCTAssertEqual(res.status, .ok)
            let diff = try res.content.decode(DiffResponse.self)
            XCTAssertEqual(diff.surfaceA.openPortCount, 1)
            XCTAssertEqual(diff.surfaceB.openPortCount, 2)
            XCTAssertEqual(diff.surfaceB.cveCount, 1)
            XCTAssertEqual(diff.surfaceB.subdomainCount, 1)
            XCTAssertEqual(diff.exposureDelta.newPorts.first?.ports, ["3389"])
            XCTAssertEqual(diff.exposureDelta.newCVEs, ["CVE-2025-2222 (93.184.216.34)"])
            XCTAssertEqual(diff.exposureDelta.newSubdomains, ["staging.example.com"])
            XCTAssertEqual(diff.exposureDelta.gradeChanges.first?.from, "A")
            XCTAssertEqual(diff.exposureDelta.gradeChanges.first?.to, "D")
        })
    }
}

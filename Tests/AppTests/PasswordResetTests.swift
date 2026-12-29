import Fluent
import XCTest
import XCTVapor
@testable import App

final class PasswordResetTests: XCTestCase {
    private let newPassword = "Vt4!plumRiver88"

    private func forgot(_ app: Application, _ email: String) async throws -> (HTTPStatus, String) {
        var answer = (HTTPStatus.imATeapot, "")
        try await app.test(.POST, "/auth/password/forgot", beforeRequest: { req async throws in
            try req.content.encode(["email": email], as: .json)
        }, afterResponse: { res async in answer = (res.status, res.body.string) })
        return answer
    }

    private func reset(_ app: Application, token: String, password: String) async throws -> HTTPStatus {
        var status = HTTPStatus.imATeapot
        try await app.test(.POST, "/auth/password/reset", beforeRequest: { req async throws in
            try req.content.encode(["token": token, "newPassword": password], as: .json)
        }, afterResponse: { res async in status = res.status })
        return status
    }

    private func login(_ app: Application, _ username: String, _ password: String) async throws -> (HTTPStatus, String) {
        var answer = (HTTPStatus.imATeapot, "")
        try await app.test(.POST, "/auth/login", beforeRequest: { req async throws in
            try req.content.encode(["username": username, "password": password], as: .json)
        }, afterResponse: { res async in answer = (res.status, res.body.string) })
        return answer
    }

    private func emailedToken(_ app: Application, _ userID: UUID) async throws -> String {
        let message = try await queuedEmails(app, for: userID).last { $0.title == "Reset your password" }?.message
        let text = try XCTUnwrap(message)
        let range = try XCTUnwrap(text.range(of: "#token=[0-9a-f]{64}", options: .regularExpression))
        return String(text[range].dropFirst("#token=".count))
    }

    func testTheEmailedLinkReplacesThePasswordOnceAndSignsEverySessionOut() async throws {
        let app = try await bootTestApp()
        let account = try await signUp(app, "forgetful")

        let (status, _) = try await forgot(app, " Forgetful@Example.test ")
        XCTAssertEqual(status, .accepted)
        let token = try await emailedToken(app, account.userID)
        let stored = try await User.find(account.userID, on: app.db)
        XCTAssertEqual(stored?.passwordResetToken, sha256Hex(token), "only the hash is kept")

        let weak = try await reset(app, token: token, password: "password")
        XCTAssertEqual(weak, .badRequest)
        let done = try await reset(app, token: token, password: newPassword)
        XCTAssertEqual(done, .noContent, "a rejected password leaves the link usable")
        let again = try await reset(app, token: token, password: "Another9!Password")
        XCTAssertEqual(again, .badRequest, "the link works once")

        try await app.test(.GET, "/auth/me", beforeRequest: { req in
            req.headers.replaceOrAdd(name: .cookie, value: account.cookie)
        }, afterResponse: { res in XCTAssertEqual(res.status, .unauthorized) })
        let old = try await login(app, "forgetful", testPassword)
        XCTAssertEqual(old.0, .unauthorized)
        let new = try await login(app, "forgetful", newPassword)
        XCTAssertEqual(new.0, .ok)

        let after = try await User.find(account.userID, on: app.db)
        XCTAssertEqual(after?.emailVerified, true, "the link proved the address")
        let titles = try await queuedEmails(app, for: account.userID).map(\.title)
        XCTAssertEqual(titles.last, "Your password was reset")
    }

    func testTheAnswerDoesNotRevealWhetherAnAccountExists() async throws {
        let app = try await bootTestApp()
        _ = try await signUp(app, "known")
        let clock = ContinuousClock()
        var known = (HTTPStatus.imATeapot, ""), unknown = known
        let knownTime = try await clock.measure { known = try await forgot(app, "known@example.test") }
        let unknownTime = try await clock.measure { unknown = try await forgot(app, "nobody@example.test") }
        XCTAssertEqual(known.0, unknown.0)
        XCTAssertEqual(known.1, unknown.1)
        XCTAssertGreaterThanOrEqual(knownTime, .milliseconds(500))
        XCTAssertGreaterThanOrEqual(unknownTime, .milliseconds(500))
        let invalid = try await forgot(app, "not an address")
        XCTAssertEqual(invalid.0, .badRequest)
    }

    func testOneEmailPerCooldownAndExpiredLinksAreRefused() async throws {
        let app = try await bootTestApp()
        let account = try await signUp(app, "impatient")
        _ = try await forgot(app, "impatient@example.test")
        let token = try await emailedToken(app, account.userID)
        _ = try await forgot(app, "impatient@example.test")
        let resets = try await queuedEmails(app, for: account.userID).filter { $0.title == "Reset your password" }
        XCTAssertEqual(resets.count, 1, "a second request within the cooldown sends nothing")

        let found = try await User.find(account.userID, on: app.db)
        let user = try XCTUnwrap(found)
        user.passwordResetExpires = Date().addingTimeInterval(-1)
        try await user.save(on: app.db)
        let expired = try await reset(app, token: token, password: newPassword)
        XCTAssertEqual(expired, .badRequest)
        for malformed in ["", "x", String(repeating: "z", count: 64)] {
            let status = try await reset(app, token: malformed, password: newPassword)
            XCTAssertEqual(status, .badRequest)
        }
    }

    func testAResetKeepsTheSecondFactor() async throws {
        let app = try await bootTestApp()
        let account = try await signUp(app, "guarded")
        let found = try await User.find(account.userID, on: app.db)
        let user = try XCTUnwrap(found)
        user.setTOTPSecret("JBSWY3DPEHPK3PXP")
        user.totpEnabled = true
        try await user.save(on: app.db)

        _ = try await forgot(app, "guarded@example.test")
        let done = try await reset(app, token: try await emailedToken(app, account.userID), password: newPassword)
        XCTAssertEqual(done, .noContent)
        let answer = try await login(app, "guarded", newPassword)
        XCTAssertEqual(answer.0, .ok)
        XCTAssertTrue(answer.1.contains("\"twoFactorRequired\":true"), answer.1)
    }

    func testTheAddressOwnerInheritsNoAccessFromWhoeverRegisteredIt() async throws {
        let app = try await bootTestApp()
        // Same account state twice; only whether the address was confirmed differs.
        for (name, confirmed) in [("squatted", false), ("settled", true)] {
            let account = try await signUp(app, name)
            let found = try await User.find(account.userID, on: app.db)
            let user = try XCTUnwrap(found)
            user.emailVerified = confirmed
            user.setWebhookURL("https://hooks.example.test/\(name)")
            try await user.save(on: app.db)
            try await WebAuthnCredential(
                userID: account.userID, credentialID: "credential-\(name)", publicKeyX963: "key", signCount: 0, label: "Phone"
            ).save(on: app.db)
            try await APIKey(
                userID: account.userID, keyHash: sha256Hex(name), label: "script",
                expiresAt: Date().addingTimeInterval(3600)
            ).save(on: app.db)

            _ = try await forgot(app, "\(name)@example.test")
            let done = try await reset(app, token: try await emailedToken(app, account.userID), password: newPassword)
            XCTAssertEqual(done, .noContent)

            let kept = confirmed ? 1 : 0
            let passkeys = try await WebAuthnCredential.query(on: app.db)
                .filter(\.$user.$id == account.userID).count()
            let keys = try await APIKey.query(on: app.db).filter(\.$user.$id == account.userID).count()
            let after = try await User.find(account.userID, on: app.db)
            XCTAssertEqual(passkeys, kept, name)
            XCTAssertEqual(keys, kept, name)
            XCTAssertEqual(try after?.webhookURL != nil, confirmed, name)
            let notice = try await queuedEmails(app, for: account.userID).last?.message ?? ""
            XCTAssertEqual(notice.contains("never been confirmed"), !confirmed, name)
        }
    }

    func testNoticesGoOnlyToAConfirmedAddressAndOnlyByEmail() async throws {
        let app = try await bootTestApp()
        let account = try await signUp(app, "noticed")
        func changePassword(from old: String, to new: String) async throws {
            var cookie = account.cookie
            let signedIn = try await self.login(app, "noticed", old)
            XCTAssertEqual(signedIn.0, .ok)
            try await app.test(.POST, "/auth/login", beforeRequest: { req async throws in
                try req.content.encode(["username": "noticed", "password": old], as: .json)
            }, afterResponse: { res async in
                cookie = res.headers.first(name: "set-cookie")?.split(separator: ";").first.map(String.init) ?? ""
            })
            try await app.test(.POST, "/auth/password", beforeRequest: { req async throws in
                req.headers.replaceOrAdd(name: .cookie, value: cookie)
                try req.content.encode(["currentPassword": old, "newPassword": new], as: .json)
            }, afterResponse: { res in XCTAssertEqual(res.status, .ok) })
        }

        try await changePassword(from: testPassword, to: newPassword)
        var titles = try await queuedEmails(app, for: account.userID).map(\.title)
        XCTAssertFalse(titles.contains("Your password was changed"), "the address is not confirmed yet")

        let found = try await User.find(account.userID, on: app.db)
        let user = try XCTUnwrap(found)
        user.emailVerified = true
        try await user.save(on: app.db)
        try await changePassword(from: newPassword, to: "Other7?Lantern42")
        titles = try await queuedEmails(app, for: account.userID).map(\.title)
        XCTAssertTrue(titles.contains("Your password was changed"))
        let channels = try await NotificationDeliveryJob.query(on: app.db).all().map(\.channel)
        XCTAssertEqual(Set(channels), [.email])
    }
}

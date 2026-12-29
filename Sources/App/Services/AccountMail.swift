import Foundation
import Vapor

/// Emails about the account itself: links that prove an address, and notices
/// that a sign-in method changed. They go to the account's address only, never
/// to the alert channels (webhook, chat), which other people may read.
enum AccountMail {
    /// Where links in emails point.
    static var origin: String { CSRFMiddleware.configuredOrigins()[0] }

    /// A single-use secret for a link. Only the hash is stored.
    static func makeToken() -> (raw: String, hash: String) {
        let raw = (0..<32).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
        return (raw, sha256Hex(raw))
    }

    static func isWellFormedToken(_ token: String) -> Bool {
        token.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
    }

    /// Queues one email. `key` makes a repeated call for the same event a no-op.
    static func queue(title: String, body: String, key: String, to user: User, app: Application) async {
        guard let userID = user.id else { return }
        do {
            _ = try await NotificationOutbox.enqueue(
                userID: userID, title: title, message: body, scanID: nil,
                idempotencyKey: key, channels: [.email], app: app
            )
        } catch {
            app.logger.error("AccountMail: an account email could not be queued.")
        }
    }

    enum Notice {
        case passwordChanged
        case passwordReset(removedEarlierAccess: Bool)
        case passkeyAdded(String)
        case passkeyRemoved(String)
        case twoFactorDisabled
        case recoveryCodesReplaced

        var title: String {
            switch self {
            case .passwordChanged: return "Your password was changed"
            case .passwordReset: return "Your password was reset"
            case .passkeyAdded: return "A passkey was added to your account"
            case .passkeyRemoved: return "A passkey was removed from your account"
            case .twoFactorDisabled: return "Two-factor authentication was turned off"
            case .recoveryCodesReplaced: return "Your recovery codes were replaced"
            }
        }

        var detail: String {
            switch self {
            case .passwordChanged:
                return "The password was changed and every other session was signed out."
            case .passwordReset(let removedEarlierAccess):
                let reset = "The password was reset through a link sent to this address, and every session was signed out."
                guard removedEarlierAccess else { return reset }
                return reset + " The address had never been confirmed before, so passkeys, API keys and alert "
                    + "channels that were already on the account were removed."
            case .passkeyAdded(let label): return "The passkey \"\(label)\" can now sign in to the account."
            case .passkeyRemoved(let label): return "The passkey \"\(label)\" can no longer sign in to the account."
            case .twoFactorDisabled: return "Signing in no longer asks for an authenticator code."
            case .recoveryCodesReplaced: return "The previous recovery codes no longer work."
            }
        }
    }

    /// Tells the owner that a way into the account changed. An address nobody has
    /// confirmed gets no notices: it may not be the account holder's.
    static func notify(_ notice: Notice, user: User, req: Request) async {
        guard user.emailVerified else { return }
        let time = ISO8601DateFormatter().string(from: Date())
        await queue(
            title: notice.title,
            body: """
            Hi \(user.username),

            \(notice.detail)

            When: \(time)
            Network: \(IPPrivacy.anonymize(req.clientIP))

            If this was you, there is nothing to do.

            If it was not, reset your password now, then review your passkeys, API keys \
            and sessions in Settings:

            \(origin)/reset-password.html
            """,
            key: "account-notice:\(UUID().uuidString)",
            to: user,
            app: req.application
        )
    }
}

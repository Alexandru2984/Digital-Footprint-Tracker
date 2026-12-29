import Vapor

/// Caps how many requests one client may make to a route group per window.
/// Signed-in users are counted per account with a higher quota, everyone else
/// per network. Prevents one client from fanning out thousands of outbound
/// requests through the bulk plugins.
final class ScanRateLimiter: AsyncMiddleware {
    private let anonMax: Int
    private let authedMax: Int
    /// Kept apart so that a flood of anonymous addresses filling its table can
    /// never lock signed-in users out.
    private let anonymous: WindowCounter
    private let accounts: WindowCounter

    /// `anonMax: 0` marks a route group that needs an account.
    init(anonMax: Int = 3, authedMax: Int = 10,
         windowSeconds: TimeInterval = 60, maxTrackedKeys: Int = 10_000) {
        self.anonMax = anonMax
        self.authedMax = authedMax
        self.anonymous = WindowCounter(window: windowSeconds, maxTrackedKeys: maxTrackedKeys)
        self.accounts = WindowCounter(window: windowSeconds, maxTrackedKeys: maxTrackedKeys)
    }

    func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        let retryAfter: Int?
        if let userID = request.authenticatedUserID {
            retryAfter = accounts.hit(userID.uuidString, limit: authedMax)
        } else if anonMax == 0 {
            // Not a matter of rate: "try again later" would never come true for
            // a signed-out visitor or an expired session.
            throw Abort(.unauthorized, reason: "Sign in to continue.")
        } else {
            retryAfter = anonymous.hit(request.rateLimitAddress, limit: anonMax)
        }

        if let retryAfter {
            throw Abort(.tooManyRequests, headers: ["Retry-After": String(retryAfter)],
                        reason: "Rate limit exceeded; try again later.")
        }
        return try await next.respond(to: request)
    }
}

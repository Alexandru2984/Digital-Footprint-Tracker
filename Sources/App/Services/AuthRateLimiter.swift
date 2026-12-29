import Vapor

/// Strict per-network rate limiter for authentication endpoints.
/// On violation returns 429 with a Retry-After header.
final class AuthRateLimiter: AsyncMiddleware {
    private let maxAttempts: Int
    private let attempts: WindowCounter

    /// - Parameters:
    ///   - maxAttempts: Maximum number of requests per window (default: 10).
    ///   - windowSeconds: Window length in seconds (default: 300 = 5 min).
    init(maxAttempts: Int = 10, windowSeconds: TimeInterval = 300,
         maxTrackedKeys: Int = 10_000) {
        self.maxAttempts = maxAttempts
        self.attempts = WindowCounter(window: windowSeconds, maxTrackedKeys: maxTrackedKeys)
    }

    func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        if let retryAfter = attempts.hit(request.rateLimitAddress, limit: maxAttempts) {
            throw Abort(.tooManyRequests, headers: ["Retry-After": String(retryAfter)],
                        reason: "Too many attempts. Please wait before trying again.")
        }
        return try await next.respond(to: request)
    }
}

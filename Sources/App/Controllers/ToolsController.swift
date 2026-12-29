import Vapor

/// Free checks behind the pages under `/tools/`. They need no account and store
/// nothing about who asked.
struct ToolsController: RouteCollection {
    typealias RangeSource = @Sendable (_ prefix: String, _ app: Application) async -> Data?

    private let rangeSource: RangeSource

    init(rangeSource: RangeSource? = nil) {
        self.rangeSource = rangeSource ?? { await Self.pwnedPasswordRange(prefix: $0, app: $1) }
    }

    func boot(routes: RoutesBuilder) throws {
        routes.grouped(ScanRateLimiter(anonMax: 20, authedMax: 60, windowSeconds: 60))
            .get("posture", ":domain", use: posture)
        routes.grouped(NoCacheMiddleware())
            .grouped(ScanRateLimiter(anonMax: 20, authedMax: 60, windowSeconds: 60))
            .post("tools", "password-range", use: passwordRange)
    }

    @Sendable
    func posture(req: Request) async throws -> Response {
        guard let raw = req.parameters.get("domain"),
              let domain = DomainPostureBadge.normalizeDomain(raw) else {
            throw Abort(.badRequest, reason: "Enter a public domain name, such as example.com.")
        }
        switch await DomainPostureBadge.fetchSignals(for: domain, on: req.application) {
        case .assessed(let signals):
            let response = try await DomainPostureReport(domain: domain, signals: signals).encodeResponse(for: req)
            response.headers.replaceOrAdd(name: .cacheControl, value: "public, max-age=300")
            return response
        case .noSuchDomain:
            throw Abort(.notFound, reason: "That domain does not exist in DNS.")
        case .unavailable:
            throw Abort(.serviceUnavailable, headers: ["Retry-After": "30"],
                        reason: "The DNS resolver did not answer. Try again shortly.")
        }
    }

    struct PasswordRangeRequest: Content { let prefix: String }

    /// Passes a k-anonymity query on to Have I Been Pwned's password list.
    ///
    /// The browser hashes the password and sends the first five hex digits of
    /// the hash; the answer lists every leaked hash that starts with them (some
    /// thousand) and the browser looks for its own. Neither this server nor the
    /// list ever sees the password or its hash. A POST body, so that the prefix
    /// stays out of access logs too.
    @Sendable
    func passwordRange(req: Request) async throws -> Response {
        let prefix = try req.content.decode(PasswordRangeRequest.self).prefix.uppercased()
        guard prefix.range(of: "^[0-9A-F]{5}$", options: .regularExpression) != nil else {
            throw Abort(.badRequest, reason: "Send the first five hexadecimal digits of a SHA-1 hash.")
        }
        guard let list = await rangeSource(prefix, req.application) else {
            throw Abort(.serviceUnavailable, headers: ["Retry-After": "30"],
                        reason: "The leaked-password list did not answer. Try again shortly.")
        }
        return Response(status: .ok, headers: ["Content-Type": "text/plain; charset=utf-8"], body: .init(data: list))
    }

    static func pwnedPasswordRange(prefix: String, app: Application) async -> Data? {
        guard let url = URL(string: "https://api.pwnedpasswords.com/range/\(prefix)"),
              let response = await PluginHTTP.request(
                url, headers: ["Add-Padding": "true"], timeout: 8, maxRetries: 1,
                bodyMode: .complete(maxBytes: 1_024 * 1_024), on: app
              ),
              response.status == 200 else { return nil }
        return response.data
    }
}

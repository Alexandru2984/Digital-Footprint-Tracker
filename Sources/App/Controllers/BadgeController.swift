import Vapor

/// Serves embeddable SVG domain security posture badges (`GET /badge/:domain`,
/// exposed publicly via nginx as `/api/badge/<domain>.svg`).
struct BadgeController: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        routes
            .grouped(ScanRateLimiter(anonMax: 30, authedMax: 120, windowSeconds: 60))
            .get("badge", ":domain", use: domainBadge)
    }

    @Sendable
    func domainBadge(req: Request) async throws -> Response {
        guard let rawDomain = req.parameters.get("domain"),
              let domain = DomainPostureBadge.normalizeDomain(rawDomain) else {
            throw Abort(.badRequest, reason: "Invalid public domain name.")
        }

        let svg: String
        let maxAge: Int
        switch await DomainPostureBadge.fetchSignals(for: domain, on: req.application) {
        case .assessed(let signals):
            svg = DomainPostureBadge.renderSVG(DomainPostureBadge.evaluate(signals))
            maxAge = 3600
        case .noSuchDomain:
            svg = DomainPostureBadge.renderUngradedSVG("no such domain")
            maxAge = 300
        case .unavailable:
            svg = DomainPostureBadge.renderUngradedSVG("unavailable")
            maxAge = 60
        }

        var headers = HTTPHeaders()
        headers.replaceOrAdd(name: .contentType, value: "image/svg+xml; charset=utf-8")
        headers.replaceOrAdd(
            name: .contentSecurityPolicy,
            value: "default-src 'none'; style-src 'unsafe-inline'; sandbox"
        )
        headers.replaceOrAdd(name: "X-Content-Type-Options", value: "nosniff")
        headers.replaceOrAdd(name: .cacheControl, value: "public, max-age=\(maxAge), s-maxage=\(maxAge)")
        headers.replaceOrAdd(name: "X-Robots-Tag", value: "noindex, nofollow")
        return Response(status: .ok, headers: headers, body: .init(string: svg))
    }
}

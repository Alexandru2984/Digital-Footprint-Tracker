import Vapor

/// Adds `Cache-Control: no-store` to every response so OSINT data is never
/// cached by browsers, proxies, or CDN edge nodes. Only successful public SVG
/// posture badges (`GET /badge/:domain`) are allowed to opt into public CDN
/// caching because they read strictly public DNS records with no user context.
struct NoCacheMiddleware: AsyncMiddleware {
    func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        let response = try await next.respond(to: request)
        let isPublicBadge = request.method == .GET
            && request.url.path.hasPrefix("/badge/")
            && response.status == .ok
            && response.headers.first(name: .cacheControl)?.hasPrefix("public,") == true
        if !isPublicBadge {
            response.headers.replaceOrAdd(name: .cacheControl, value: "no-store")
        }
        return response
    }
}

import AsyncHTTPClient
import Foundation
import Vapor

/// Streaming, size-bounded egress used whenever a destination can be influenced
/// by user or bundled data. AsyncHTTPClient backpressure prevents a peer that
/// ignores `Range` from forcing the full response into process memory.
enum OutboundHTTP {
    enum BodyMode: Sendable {
        /// The complete body is required and must fit within the limit.
        case complete(maxBytes: Int)
        /// Keep only the prefix and stop requesting body chunks at the limit.
        case prefix(maxBytes: Int)
    }

    enum RequestError: Error {
        case invalidURL
        case blockedInternalHost
        case insecureRedirect
        case redirectLimit
        case responseBodyRejected
    }

    struct Response: Sendable {
        let status: Int
        let headers: [String: String]
        let data: Data
        let finalURL: URL
    }

    static func request(
        _ initialURL: URL,
        method: HTTPMethod = .GET,
        headers: [String: String] = [:],
        body: Data? = nil,
        timeout: TimeInterval = 10,
        bodyMode: BodyMode,
        maxRedirects: Int = 0,
        hostPreChecked: Bool = false,
        on app: Application
    ) async throws -> Response {
        guard timeout > 0, maxRedirects >= 0 else { throw RequestError.invalidURL }

        let deadline = Date().addingTimeInterval(timeout)
        var currentURL = try normalized(initialURL)
        var currentHeaders = headers
        var currentMethod = method
        var currentBody = body
        var visited = Set<String>()
        var redirects = 0

        while true {
            guard visited.insert(currentURL.absoluteString).inserted else {
                throw RequestError.redirectLimit
            }
            let dnsOverride = try await pinnedDestination(currentURL)

            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else { throw HTTPClientError.deadlineExceeded }

            var request = HTTPClientRequest(url: currentURL.absoluteString)
            request.method = currentMethod
            request.headers.add(name: "User-Agent", value: "Digital-Footprint-Tracker/1.0 (+https://swift.micutu.com)")
            for (name, value) in currentHeaders { request.headers.replaceOrAdd(name: name, value: value) }
            if let currentBody {
                request.body = .bytes(currentBody)
            }

            // Pin the connection to the exact validated IP (defeats DNS rebinding):
            // a per-request client whose dnsOverride maps this host to the address
            // the guard just approved, while SNI/certificate validation stay bound
            // to the real hostname. Redirects are handled here, not by the client.
            var clientConfig = HTTPClient.Configuration()
            clientConfig.redirectConfiguration = .disallow
            clientConfig.timeout.connect = .seconds(5)
            clientConfig.dnsOverride = dnsOverride
            let client = HTTPClient(eventLoopGroupProvider: .shared(app.eventLoopGroup), configuration: clientConfig)

            let response: HTTPClientResponse
            do {
                response = try await client.execute(
                    request,
                    timeout: .milliseconds(Int64(max(1, remaining * 1_000)))
                )
            } catch {
                try? await client.shutdown()
                throw error
            }

            if let redirect = redirectTarget(from: response, relativeTo: currentURL) {
                try? await client.shutdown()
                guard redirects < maxRedirects else { throw RequestError.redirectLimit }
                let nextURL = try normalized(redirect)
                if currentURL.scheme?.lowercased() == "https", nextURL.scheme?.lowercased() != "https" {
                    throw RequestError.insecureRedirect
                }

                // Never forward a POST body or caller-provided credentials to a
                // redirected host. Current webhook calls deliberately set zero
                // redirects; this also makes the invariant explicit here.
                guard currentMethod == .GET || currentMethod == .HEAD else {
                    throw RequestError.insecureRedirect
                }
                // A GET may follow, but a caller's credentials stay with the
                // host they were meant for: an Authorization header, an API key
                // or a cookie is dropped once a redirect leaves that host.
                if nextURL.host?.lowercased() != currentURL.host?.lowercased() {
                    currentHeaders = currentHeaders.filter { !Self.carriesCredentials($0.key) }
                }
                currentURL = nextURL
                currentBody = nil
                redirects += 1
                continue
            }

            let data: Data
            switch bodyMode {
            case .complete(let maxBytes):
                guard maxBytes >= 0 else { try? await client.shutdown(); throw RequestError.invalidURL }
                do {
                    let buffer = try await response.body.collect(upTo: maxBytes)
                    data = Data(buffer.readableBytesView)
                } catch {
                    // Do not let a retry loop download an oversized body again.
                    try? await client.shutdown()
                    throw RequestError.responseBodyRejected
                }
            case .prefix(let maxBytes):
                guard maxBytes >= 0 else { try? await client.shutdown(); throw RequestError.invalidURL }
                do {
                    data = try await collectPrefix(response.body, maxBytes: maxBytes)
                } catch {
                    try? await client.shutdown()
                    throw error
                }
            }
            try? await client.shutdown()

            var flattenedHeaders: [String: String] = [:]
            for header in response.headers {
                let name = header.name.lowercased()
                if let existing = flattenedHeaders[name] {
                    flattenedHeaders[name] = existing + ", " + header.value
                } else {
                    flattenedHeaders[name] = header.value
                }
            }
            return Response(
                status: Int(response.status.code),
                headers: flattenedHeaders,
                data: data,
                finalURL: currentURL
            )
        }
    }

    /// Header names that can carry a credential: dropped on a cross-host redirect.
    static func carriesCredentials(_ name: String) -> Bool {
        let lower = name.lowercased()
        return lower == "authorization" || lower == "cookie" || lower == "proxy-authorization"
            || lower.contains("key") || lower.contains("token") || lower.contains("secret")
    }

    private static func normalized(_ url: URL) throws -> URL {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty, host.utf8.count <= 253,
              url.user == nil, url.password == nil,
              url.absoluteString.utf8.count <= 4096 else {
            throw RequestError.invalidURL
        }
        var components = URLComponents(url: url.absoluteURL, resolvingAgainstBaseURL: true)
        components?.fragment = nil
        guard let normalized = components?.url else { throw RequestError.invalidURL }
        return normalized
    }

    /// Validate `url`'s destination and return the DNS override that pins the
    /// connection to a guard-approved IP. Empty only for canonical IP-literal
    /// hosts; greedy numeric IPv4 spellings and hostnames map both raw and
    /// lowercased host keys to the validated IP. Throws for internal/unresolvable hosts.
    static func pinnedDestination(_ url: URL) async throws -> [String: String] {
        guard let host = url.host, !host.isEmpty, !SSRFGuard.isInternalURL(url) else {
            throw RequestError.blockedInternalHost
        }
        if SSRFGuard.isIPLiteral(host) {
            guard let literal = SSRFGuard.canonicalPublicIPLiteral(host) else {
                throw RequestError.blockedInternalHost
            }
            return literal.needsDNSOverride ? dnsOverrideMap(for: host, ip: literal.canonical) : [:]
        }
        let pinned = await Task.detached { SSRFGuard.resolveValidatedIP(host) }.value
        guard let ip = pinned else { throw RequestError.blockedInternalHost }
        return dnsOverrideMap(for: host, ip: ip)
    }

    private static func dnsOverrideMap(for host: String, ip: String) -> [String: String] {
        let lower = host.lowercased()
        if lower == host { return [host: ip] }
        return [host: ip, lower: ip]
    }

    private static func redirectTarget(from response: HTTPClientResponse, relativeTo current: URL) -> URL? {
        guard [301, 302, 303, 307, 308].contains(Int(response.status.code)),
              let location = response.headers.first(name: "Location") else { return nil }
        return URL(string: location, relativeTo: current)?.absoluteURL
    }

    private static func collectPrefix(_ body: HTTPClientResponse.Body, maxBytes: Int) async throws -> Data {
        guard maxBytes > 0 else { return Data() }
        var result = Data()
        result.reserveCapacity(maxBytes)
        for try await var chunk in body {
            let remaining = maxBytes - result.count
            guard remaining > 0 else { break }
            if chunk.readableBytes <= remaining {
                result.append(contentsOf: chunk.readableBytesView)
            } else if let slice = chunk.readSlice(length: remaining) {
                result.append(contentsOf: slice.readableBytesView)
                break
            }
        }
        return result
    }
}

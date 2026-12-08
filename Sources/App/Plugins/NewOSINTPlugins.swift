import Foundation
import Vapor

/// Passive domain reconnaissance via urlscan.io's public search API (no key
/// required): finds historical archived scans of a domain, server IPs, ASNs,
/// TLS certificate issuers and page titles without contacting the target host.
///
/// API: GET https://urlscan.io/api/v1/search/?q=domain:{domain}&size=10
struct URLScanPlugin: FootprintPlugin {
    let name = "URLScan"
    let description = "Archived urlscan.io snapshots, observed IPs, ASNs and TLS issuers"
    let accepts: Set<TargetShape> = [.domain]
    let cacheTTL: TimeInterval = 21_600 // 6 h

    func scan(input: String, on app: Application) async throws -> [PluginResult] {
        let domain = CrtShPlugin.normalizeDomain(input)
        guard domain.contains("."), !domain.contains("@"),
              domain.range(of: #"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"#, options: .regularExpression) != nil else {
            return []
        }
        var components = URLComponents(string: "https://urlscan.io/api/v1/search/")
        components?.queryItems = [
            URLQueryItem(name: "q", value: "domain:\(domain)"),
            URLQueryItem(name: "size", value: "10")
        ]
        guard let url = components?.url,
              let response = await PluginHTTP.request(
                url,
                headers: ["Accept": "application/json"],
                timeout: 12,
                bodyMode: .complete(maxBytes: 512 * 1_024),
                on: app
              ),
              response.status == 200 else {
            return []
        }
        return Self.evaluate(domain: domain, body: response.data)
    }

    static func evaluate(domain: String, body: Data) -> [PluginResult] {
        guard let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let rows = json["results"] as? [[String: Any]], !rows.isEmpty else {
            return []
        }
        var ips: [String] = []
        var asns: [String] = []
        var issuers: [String] = []
        var hosts: [String] = []
        var earliestDate: String?
        var latestDate: String?

        for row in rows.prefix(15) {
            let page = row["page"] as? [String: Any] ?? [:]
            let task = row["task"] as? [String: Any] ?? [:]
            let pageDomain = (page["domain"] as? String)?.lowercased() ?? ""
            guard pageDomain == domain || pageDomain.hasSuffix("." + domain) else { continue }

            if !pageDomain.isEmpty, !hosts.contains(pageDomain) {
                hosts.append(pageDomain)
            }
            if let ip = CommunityHandle.text(page["ip"]), !SSRFGuard.isInternalHostname(ip), !ips.contains(ip) {
                ips.append(ip)
            }
            if let asn = CommunityHandle.text(page["asn"]), !asns.contains(asn) {
                asns.append(asn)
            }
            if let issuer = CommunityHandle.text(page["tlsIssuer"]), !issuers.contains(issuer) {
                issuers.append(issuer)
            }
            if let rawTime = CommunityHandle.text(task["time"]),
               let normalized = TimelineIntelligence.normalizedDate(rawTime)?.value {
                if let currentEarliest = earliestDate {
                    if normalized < currentEarliest { earliestDate = normalized }
                } else {
                    earliestDate = normalized
                }
                if let currentLatest = latestDate {
                    if normalized > currentLatest { latestDate = normalized }
                } else {
                    latestDate = normalized
                }
            }
        }

        guard !hosts.isEmpty else { return [] }
        var parts = ["urlscan.io archived observations for \(domain): \(hosts.count) host(s)"]
        var meta: [String: String] = ["domain": domain]
        if !ips.isEmpty {
            let topIPs = Array(ips.prefix(5))
            parts.append("IPs: \(topIPs.joined(separator: ", "))")
            meta["ip"] = topIPs[0]
            meta["addresses"] = topIPs.joined(separator: ",")
        }
        if !asns.isEmpty {
            parts.append("ASN: \(asns.prefix(3).joined(separator: ", "))")
            meta["asn"] = asns[0]
        }
        if !issuers.isEmpty {
            parts.append("TLS issuer: \(issuers.prefix(2).joined(separator: ", "))")
        }
        if let earliestDate {
            parts.append("First archived: \(earliestDate)")
            meta["since"] = earliestDate
        }
        if let latestDate, latestDate != earliestDate {
            parts.append("Latest: \(latestDate)")
        }
        return [
            PluginResult(
                source: "URLScan",
                type: "web_archive_intel",
                confidenceScore: 0.85,
                rawData: parts.joined(separator: " | "),
                metadata: meta
            )
        ]
    }
}

/// RubyGems.org package maintainer lookup (no key required): published gems,
/// total download volume and maintainer profile URL.
///
/// API: GET https://rubygems.org/api/v1/owners/{username}/gems.json
struct RubyGemsPlugin: FootprintPlugin {
    let name = "RubyGems"
    let description = "RubyGems maintainer profile and published Ruby packages"
    let accepts: Set<TargetShape> = [.username]
    let cacheTTL: TimeInterval = 14_400 // 4 h

    func scan(input: String, on app: Application) async throws -> [PluginResult] {
        guard let username = CommunityHandle.validated(input),
              username.range(of: #"^[A-Za-z0-9][A-Za-z0-9_-]{1,39}$"#, options: .regularExpression) != nil,
              let encoded = username.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let url = URL(string: "https://rubygems.org/api/v1/owners/\(encoded)/gems.json"),
              let response = await PluginHTTP.request(
                url,
                headers: ["Accept": "application/json"],
                timeout: 10,
                bodyMode: .complete(maxBytes: 512 * 1_024),
                on: app
              ) else {
            return []
        }
        return Self.evaluate(username: username, status: response.status, body: response.data).map { [$0] } ?? []
    }

    static func evaluate(username: String, status: Int, body: Data) -> PluginResult? {
        guard status == 200,
              let gems = try? JSONSerialization.jsonObject(with: body) as? [[String: Any]],
              !gems.isEmpty else {
            return nil
        }
        let sorted = gems.sorted {
            (($0["downloads"] as? Int) ?? 0) > (($1["downloads"] as? Int) ?? 0)
        }
        let names = sorted.compactMap { CommunityHandle.text($0["name"]) }
        guard !names.isEmpty else { return nil }

        let totalDownloads = gems.reduce(0) { $0 + (($1["downloads"] as? Int) ?? 0) }
        let profileURL = "https://rubygems.org/profiles/\(username)"
        var parts = [
            "RubyGems maintainer found: \(profileURL)",
            "Published \(names.count) gem(s): \(names.prefix(5).joined(separator: ", "))"
        ]
        if totalDownloads > 0 {
            parts.append("Downloads: \(totalDownloads)")
        }
        var meta: [String: String] = [
            "platform": "rubygems",
            "username": username,
            "profileURL": profileURL
        ]
        if let homepage = sorted.lazy.compactMap({ CommunityHandle.text($0["homepage_uri"]) }).first,
           homepage.hasPrefix("https://") {
            meta["blog"] = homepage
        }
        return PluginResult(
            source: "RubyGems",
            type: "account_presence",
            confidenceScore: 1.0,
            rawData: parts.joined(separator: " | "),
            metadata: meta
        )
    }
}

/// Stack Overflow developer profile lookup via the official Stack Exchange API
/// (no key required): matches exact display names and extracts reputation,
/// location, join date and linked GitHub/personal websites.
///
/// API: GET https://api.stackexchange.com/2.3/users?inname={username}&site=stackoverflow&pagesize=10&order=desc&sort=reputation
struct StackExchangePlugin: FootprintPlugin {
    let name = "StackExchange"
    let description = "Stack Overflow developer profile, reputation, location and linked sites"
    let accepts: Set<TargetShape> = [.username]
    let cacheTTL: TimeInterval = 14_400 // 4 h

    func scan(input: String, on app: Application) async throws -> [PluginResult] {
        guard let username = CommunityHandle.validated(input) else { return [] }
        var components = URLComponents(string: "https://api.stackexchange.com/2.3/users")
        components?.queryItems = [
            URLQueryItem(name: "inname", value: username),
            URLQueryItem(name: "site", value: "stackoverflow"),
            URLQueryItem(name: "pagesize", value: "10"),
            URLQueryItem(name: "order", value: "desc"),
            URLQueryItem(name: "sort", value: "reputation")
        ]
        guard let url = components?.url,
              let response = await PluginHTTP.request(
                url,
                headers: ["Accept": "application/json"],
                timeout: 10,
                bodyMode: .complete(maxBytes: 256 * 1_024),
                on: app
              ),
              response.status == 200 else {
            return []
        }
        return Self.evaluate(username: username, body: response.data).map { [$0] } ?? []
    }

    static func evaluate(username: String, body: Data) -> PluginResult? {
        guard let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let items = json["items"] as? [[String: Any]] else {
            return nil
        }
        // Display names on Stack Overflow are not unique, so require an exact
        // case-insensitive match and pick the highest-reputation profile.
        guard let match = items.first(where: {
            CommunityHandle.text($0["display_name"])?.lowercased() == username.lowercased()
        }),
        let displayName = CommunityHandle.text(match["display_name"]) else {
            return nil
        }

        let profileURL = CommunityHandle.text(match["link"]) ?? "https://stackoverflow.com"
        var parts = ["Stack Overflow profile match: \(profileURL)"]
        var meta: [String: String] = [
            "platform": "stackoverflow",
            "username": displayName,
            "profileURL": profileURL
        ]
        if let reputation = match["reputation"] as? Int {
            parts.append("Reputation: \(reputation)")
        }
        if let location = CommunityHandle.text(match["location"]) {
            parts.append("Location: \(location)")
            meta["location"] = location
        }
        if let createdEpoch = match["creation_date"] as? Double, createdEpoch > 0 {
            let since = ISO8601DateFormatter.string(
                from: Date(timeIntervalSince1970: createdEpoch),
                timeZone: .gmt,
                formatOptions: [.withFullDate]
            )
            parts.append("Joined: \(since)")
            meta["since"] = since
        }
        if let avatar = CommunityHandle.text(match["profile_image"]), avatar.hasPrefix("https://") {
            meta["avatar"] = avatar
        }
        var confidence = 0.72
        if let website = CommunityHandle.text(match["website_url"]), website.hasPrefix("http") {
            parts.append("Website: \(website)")
            meta["blog"] = website
            let accounts = CommunityHandle.accounts(in: [website])
            if let declared = CommunityHandle.declare(accounts, on: "Stack Overflow", into: &meta) {
                parts.append("Lists: \(declared)")
                confidence = 0.9
            }
        }
        return PluginResult(
            source: "StackExchange",
            type: "account_presence",
            confidenceScore: confidence,
            rawData: parts.joined(separator: " | "),
            metadata: meta
        )
    }
}

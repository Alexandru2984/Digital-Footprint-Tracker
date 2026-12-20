import Foundation
import Vapor

// MARK: - 1. Cloud, CDN, DNS & Identity Edge Stack (Passive DNS)

enum CloudInfraAnalyzer {
    struct Detection: Equatable, Sendable {
        let provider: String
        let category: String
        let evidence: String
    }

    private static let nsProviders: [(fragment: String, provider: String, category: String)] = [
        (".ns.cloudflare.com", "Cloudflare", "DNS / Edge"),
        (".awsdns-", "AWS Route 53", "Cloud DNS"),
        (".googledomains.com", "Google Cloud DNS", "Cloud DNS"),
        (".google.com", "Google Cloud DNS", "Cloud DNS"),
        (".azure-dns.", "Microsoft Azure DNS", "Cloud DNS"),
        (".nsone.net", "NS1 (IBM)", "DNS / Edge"),
        (".digitalocean.com", "DigitalOcean", "Cloud DNS"),
        (".hetzner.", "Hetzner", "Cloud / Hosting"),
        (".ovh.", "OVHcloud", "Cloud / Hosting"),
        (".vercel-dns.com", "Vercel", "Edge / PaaS"),
        (".netlify.com", "Netlify", "Edge / PaaS"),
        (".dnsimple.com", "DNSimple", "Cloud DNS"),
        (".fastly.net", "Fastly", "CDN / Edge"),
        (".akam.net", "Akamai Edge DNS", "CDN / Edge"),
        (".linode.com", "Akamai / Linode", "Cloud DNS"),
        (".domaincontrol.com", "GoDaddy", "Registrar DNS"),
        (".registrar-servers.com", "Namecheap", "Registrar DNS"),
        (".porkbun.com", "Porkbun", "Registrar DNS"),
        (".he.net", "Hurricane Electric", "DNS / Network")
    ]

    private static let cnameProviders: [(fragment: String, provider: String, category: String)] = [
        (".cloudfront.net", "AWS CloudFront", "CDN / Edge"),
        (".elb.amazonaws.com", "AWS ELB/ALB", "Cloud Hosting"),
        (".s3.amazonaws.com", "AWS S3", "Cloud Storage"),
        (".azurefd.net", "Azure Front Door", "CDN / Edge"),
        (".azurewebsites.net", "Azure App Service", "Cloud Hosting"),
        (".trafficmanager.net", "Azure Traffic Manager", "Cloud Routing"),
        (".ghs.googlehosted.com", "Google Cloud / Workspace", "Cloud Hosting"),
        (".web.app", "Firebase Hosting", "Edge / PaaS"),
        (".fastly.net", "Fastly", "CDN / Edge"),
        (".edgekey.net", "Akamai", "CDN / Edge"),
        (".edgesuite.net", "Akamai", "CDN / Edge"),
        (".cdn.cloudflare.net", "Cloudflare", "CDN / Edge"),
        (".vercel-dns.com", "Vercel", "Edge / PaaS"),
        (".netlify.app", "Netlify", "Edge / PaaS"),
        (".github.io", "GitHub Pages", "Edge / PaaS"),
        (".gitlab.io", "GitLab Pages", "Edge / PaaS"),
        (".fly.dev", "Fly.io", "Edge / PaaS"),
        (".onrender.com", "Render", "Edge / PaaS"),
        (".herokudns.com", "Heroku", "Cloud PaaS"),
        (".myshopify.com", "Shopify", "E-Commerce SaaS"),
        (".shops.myshopify.com", "Shopify", "E-Commerce SaaS"),
        (".webflow.io", "Webflow", "Web SaaS"),
        (".zendesk.com", "Zendesk", "Support SaaS"),
        (".statuspage.io", "Atlassian Statuspage", "Status SaaS")
    ]

    private static let txtProviders: [(prefix: String, provider: String, category: String)] = [
        ("okta-verification=", "Okta", "Identity / SSO"),
        ("auth0-domain-verification=", "Auth0", "Identity / SSO"),
        ("1password-site-verification=", "1Password", "Identity / Vault"),
        ("tailscale-domain-verification=", "Tailscale", "Zero-Trust Network"),
        ("datadog-domain-verification=", "Datadog", "Observability SaaS"),
        ("sentry-domain-verification=", "Sentry", "Observability SaaS"),
        ("snyk-domain-verification=", "Snyk", "Security SaaS"),
        ("crowdstrike-domain-verification=", "CrowdStrike", "Security SaaS"),
        ("cloudflare-verify=", "Cloudflare", "CDN / Edge"),
        ("vc-domain-verify=", "Vercel", "Edge / PaaS"),
        ("netlify-domain-verification=", "Netlify", "Edge / PaaS"),
        ("resend-domain-verification=", "Resend", "Transactional Email"),
        ("shopify-verification-code=", "Shopify", "E-Commerce SaaS"),
        ("notion-domain-verification=", "Notion", "Workspace SaaS"),
        ("linear-domain-verification=", "Linear", "Engineering SaaS"),
        ("mongodb-site-verification=", "MongoDB Atlas", "Cloud Database"),
        ("fastly-domain-delegation-", "Fastly", "CDN / Edge"),
        ("amazonses:", "Amazon SES", "Transactional Email")
    ]

    static func detect(ns: [String], cnames: [String], txt: [String]) -> [Detection] {
        var found: [Detection] = []
        var seen = Set<String>()

        func add(_ provider: String, _ category: String, _ evidence: String) {
            let key = "\(provider.lowercased())|\(category.lowercased())"
            guard seen.insert(key).inserted else { return }
            found.append(Detection(provider: provider, category: category, evidence: evidence))
        }

        for record in ns.prefix(20) {
            let host = normalizeHost(record)
            if let hit = nsProviders.first(where: { host.contains($0.fragment) }) {
                add(hit.provider, hit.category, "NS \(host)")
            }
        }

        for record in cnames.prefix(20) {
            let host = normalizeHost(record)
            if let hit = cnameProviders.first(where: { host.contains($0.fragment) }) {
                add(hit.provider, hit.category, "CNAME \(host)")
            }
        }

        for record in txt.prefix(100) {
            let clean = record.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
            if let hit = txtProviders.first(where: { clean.hasPrefix($0.prefix) }) {
                add(hit.provider, hit.category, "TXT verification")
            }
        }

        return found
    }

    private static func normalizeHost(_ raw: String) -> String {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower.hasSuffix(".") ? String(lower.dropLast()) : lower
    }
}

struct CloudInfraPlugin: FootprintPlugin {
    let name = "Cloud & Edge Stack"
    let description = "Passive DNS/NS/CNAME/TXT cloud, CDN, PaaS and SSO provider fingerprinting"
    let accepts: Set<TargetShape> = [.domain]
    let cacheTTL: TimeInterval = 21_600

    func scan(input: String, on app: Application) async throws -> [PluginResult] {
        let domain = CrtShPlugin.normalizeDomain(input)
        guard domain.contains("."), !domain.contains("@"),
              domain.range(of: #"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"#, options: .regularExpression) != nil else {
            return []
        }

        async let nsTask = DoHResolver.resolve(domain, type: "NS", on: app)
        async let cnameApexTask = DoHResolver.resolve(domain, type: "CNAME", on: app)
        async let cnameWwwTask = DoHResolver.resolve("www.\(domain)", type: "CNAME", on: app)
        async let txtTask = DoHResolver.resolve(domain, type: "TXT", on: app)

        let ns = await nsTask
        let cnames = await cnameApexTask + (await cnameWwwTask)
        let txt = await txtTask

        let detections = CloudInfraAnalyzer.detect(ns: ns, cnames: cnames, txt: txt)
        return detections.map { det in
            PluginResult(
                source: name,
                type: "cloud_infrastructure",
                confidenceScore: 0.9,
                rawData: "\(domain) uses \(det.provider) (\(det.category)) — detected via \(det.evidence)",
                metadata: [
                    "domain": domain,
                    "provider": det.provider,
                    "category": det.category,
                    "evidence": det.evidence
                ]
            )
        }
    }
}

// MARK: - 2. BIMI & DANE TLSA Mail Trust (Passive DoH)

enum BIMIDaneAnalyzer {
    struct Output: Equatable, Sendable {
        let bimiLogoURL: String?
        let bimiAuthorityURL: String?
        let bimiRecord: String?
        let daneHosts: [String]
    }

    static func parse(bimiRecords: [String], mxTLSAMap: [String: [String]]) -> Output {
        var logoURL: String?
        var authorityURL: String?
        var matchedRecord: String?

        for record in bimiRecords {
            let trimmed = record.trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
            guard trimmed.lowercased().contains("v=bimi1") else { continue }
            matchedRecord = String(trimmed.prefix(300))
            for part in trimmed.split(separator: ";") {
                let kv = part.split(separator: "=", maxSplits: 1)
                guard kv.count == 2 else { continue }
                let k = kv[0].trimmingCharacters(in: .whitespaces).lowercased()
                let v = kv[1].trimmingCharacters(in: .whitespaces)
                if k == "l", !v.isEmpty { logoURL = v }
                if k == "a", !v.isEmpty { authorityURL = v }
            }
            break
        }

        let daneHosts = mxTLSAMap
            .filter { !$0.value.isEmpty }
            .map(\.key)
            .sorted()

        return Output(
            bimiLogoURL: logoURL,
            bimiAuthorityURL: authorityURL,
            bimiRecord: matchedRecord,
            daneHosts: daneHosts
        )
    }

    static func results(domain: String, source: String, parsed: Output) -> [PluginResult] {
        var out: [PluginResult] = []
        if let rec = parsed.bimiRecord {
            var meta: [String: String] = ["domain": domain, "record": rec]
            var desc = "\(domain) publishes BIMI (Brand Indicators for Message Identification)"
            if let logo = parsed.bimiLogoURL {
                meta["logoURL"] = logo
                desc += " | SVG logo configured"
            }
            if let auth = parsed.bimiAuthorityURL {
                meta["authorityURL"] = auth
                desc += " | VMC authority certificate configured"
            }
            out.append(PluginResult(
                source: source,
                type: "email_auth_bimi",
                confidenceScore: 0.85,
                rawData: desc,
                metadata: meta
            ))
        }
        if !parsed.daneHosts.isEmpty {
            let hosts = parsed.daneHosts.joined(separator: ", ")
            out.append(PluginResult(
                source: source,
                type: "email_auth_dane",
                confidenceScore: 0.9,
                rawData: "\(domain) publishes DANE TLSA records for SMTP mail host(s): \(hosts)",
                metadata: [
                    "domain": domain,
                    "mxHosts": parsed.daneHosts.joined(separator: ",")
                ]
            ))
        }
        return out
    }
}

struct BIMIDanePlugin: FootprintPlugin {
    let name = "BIMI & DANE TLSA"
    let description = "Checks BIMI brand-authentication records and SMTP DANE TLSA mail-transport pinning"
    let accepts: Set<TargetShape> = [.domain]
    let cacheTTL: TimeInterval = 21_600

    func scan(input: String, on app: Application) async throws -> [PluginResult] {
        let domain = CrtShPlugin.normalizeDomain(input)
        guard domain.contains("."), !domain.contains("@"),
              domain.range(of: #"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"#, options: .regularExpression) != nil else {
            return []
        }

        async let bimiTask = DoHResolver.resolve("default._bimi.\(domain)", type: "TXT", on: app)
        async let mxTask = DoHResolver.resolve(domain, type: "MX", on: app)

        let bimiRecords = await bimiTask
        let mxRecords = await mxTask
        let mxHosts = Array(Set(mxRecords.map(DoHResolver.mxHost).filter { !$0.isEmpty })).sorted().prefix(3)

        var tlsaMap: [String: [String]] = [:]
        for host in mxHosts {
            let records = await DoHResolver.resolve("_25._tcp.\(host)", type: "TLSA", on: app)
            if !records.isEmpty {
                tlsaMap[host] = records
            }
        }

        let parsed = BIMIDaneAnalyzer.parse(bimiRecords: bimiRecords, mxTLSAMap: tlsaMap)
        return BIMIDaneAnalyzer.results(domain: domain, source: name, parsed: parsed)
    }
}

// MARK: - 3. BGP & RPKI ROA Validation (RIPEstat Public API)

struct BGPRPKIPlugin: FootprintPlugin {
    let name = "BGP & RPKI Validation"
    let description = "Validates BGP route origin authorization (RPKI ROA) for an IP prefix via RIPEstat"
    let accepts: Set<TargetShape> = [.ipv4]
    let cacheTTL: TimeInterval = 21_600

    func scan(input: String, on app: Application) async throws -> [PluginResult] {
        guard let ip = IPv4Text.normalized(input),
              let netURL = URL(string: "https://stat.ripe.net/data/network-info/data.json?resource=\(ip)&sourceapp=digital-footprint-tracker"),
              let netResp = await PluginHTTP.request(
                netURL, headers: ["Accept": "application/json"], timeout: 12,
                bodyMode: .complete(maxBytes: 128 * 1_024), on: app
              ),
              netResp.status == 200,
              let (prefix, asn) = Self.parseNetworkInfo(netResp.data) else {
            return []
        }

        var comps = URLComponents(string: "https://stat.ripe.net/data/rpki-validation/data.json")
        comps?.queryItems = [
            URLQueryItem(name: "resource", value: asn),
            URLQueryItem(name: "prefix", value: prefix),
            URLQueryItem(name: "sourceapp", value: "digital-footprint-tracker")
        ]
        guard let rpkiURL = comps?.url,
              let rpkiResp = await PluginHTTP.request(
                rpkiURL, headers: ["Accept": "application/json"], timeout: 12,
                bodyMode: .complete(maxBytes: 128 * 1_024), on: app
              ),
              rpkiResp.status == 200 else {
            return []
        }

        return Self.evaluate(ip: ip, prefix: prefix, asn: asn, rpkiBody: rpkiResp.data).map { [$0] } ?? []
    }

    static func parseNetworkInfo(_ body: Data) -> (prefix: String, asn: String)? {
        guard let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let data = json["data"] as? [String: Any],
              let prefix = data["prefix"] as? String, !prefix.isEmpty,
              let asns = data["asns"] as? [String], let firstASN = asns.first, !firstASN.isEmpty else {
            return nil
        }
        return (prefix, firstASN)
    }

    static func evaluate(ip: String, prefix: String, asn: String, rpkiBody: Data) -> PluginResult? {
        guard let json = try? JSONSerialization.jsonObject(with: rpkiBody) as? [String: Any],
              let data = json["data"] as? [String: Any],
              let rawStatus = data["status"] as? String else {
            return nil
        }
        let status = rawStatus.lowercased()
        let roas = data["validating_roas"] as? [[String: Any]] ?? []
        let asnLabel = asn.uppercased().hasPrefix("AS") ? asn.uppercased() : "AS\(asn)"

        var meta: [String: String] = [
            "ip": ip,
            "prefix": prefix,
            "asn": asnLabel,
            "rpkiStatus": status,
            "roaCount": String(roas.count)
        ]
        if let maxLen = roas.first?["max_length"] as? Int {
            meta["maxLength"] = String(maxLen)
        }

        switch status {
        case "valid":
            return PluginResult(
                source: "BGP & RPKI Validation",
                type: "rpki_valid",
                confidenceScore: 0.95,
                rawData: "RPKI VALID for \(ip) (\(prefix) originated by \(asnLabel), \(roas.count) matching ROA)",
                metadata: meta
            )
        case "invalid", "invalid_asn", "invalid_length":
            return PluginResult(
                source: "BGP & RPKI Validation",
                type: "rpki_invalid",
                confidenceScore: 0.95,
                rawData: "RPKI INVALID (\(status)) for \(ip) — prefix \(prefix) originated by \(asnLabel) "
                    + "violates published ROA; validating networks drop this route",
                metadata: meta
            )
        default:
            return PluginResult(
                source: "BGP & RPKI Validation",
                type: "rpki_unknown",
                confidenceScore: 0.8,
                rawData: "RPKI NOT FOUND for \(ip) (\(prefix) originated by \(asnLabel) — "
                    + "no ROA published to protect against BGP hijacking)",
                metadata: meta
            )
        }
    }
}

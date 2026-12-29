import Foundation
import Vapor

/// DNS resolution over HTTPS (Cloudflare's JSON API). Replaces shelling out to
/// `dig`: no binary dependency, works inside minimal containers and behind
/// restrictive egress, and rides `PluginHTTP`'s retry + per-host throttle.
enum DoHResolver {

    /// DNS record type → its numeric RR type, used to filter mixed answers
    /// (a query often returns CNAMEs alongside the requested type).
    private static let typeNumbers: [String: Int] = [
        "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
        "AAAA": 28, "SRV": 33, "DS": 43, "DNSKEY": 48, "TLSA": 52, "CAA": 257
    ]

    /// What the resolver said about one name: its DNS status code, and the
    /// records of the requested type.
    struct Answer: Sendable {
        static let noError = 0
        static let nxDomain = 3

        let status: Int
        let records: [String]

        /// Whether the name exists at all; nil for anything but a clear answer
        /// (SERVFAIL, refused).
        var nameExists: Bool? {
            switch status {
            case Self.noError: return true
            case Self.nxDomain: return false
            default: return nil
            }
        }
    }

    /// Asks for `name` records of `type` (e.g. "A", "MX", "TXT", "PTR"). Nil when
    /// the resolver could not be reached, which is not the same as "no records".
    static func lookup(_ name: String, type: String, on app: Application) async -> Answer? {
        let encoded = name.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? name
        guard let url = URL(string: "https://cloudflare-dns.com/dns-query?name=\(encoded)&type=\(type)"),
              let resp = await PluginHTTP.request(
                url,
                headers: ["Accept": "application/dns-json"],
                bodyMode: .complete(maxBytes: 512 * 1_024),
                on: app
              ),
              resp.status == 200 else { return nil }
        return answer(from: resp.data, type: type)
    }

    static func answer(from data: Data, type: String) -> Answer? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let status = json["Status"] as? Int else { return nil }
        return Answer(status: status, records: parse(data, type: type))
    }

    /// The record `data` strings, or [] when there are none or the lookup failed.
    static func resolve(_ name: String, type: String, on app: Application) async -> [String] {
        await lookup(name, type: type, on: app)?.records ?? []
    }

    /// Whether `name` exists at all, nil when the resolver gave no usable answer.
    static func exists(_ name: String, on app: Application) async -> Bool? {
        await lookup(name, type: "A", on: app)?.nameExists
    }

    /// Parses a Cloudflare DoH JSON body into the `data` strings for `type`.
    /// Pure + internal so it's unit-testable offline.
    static func parse(_ data: Data, type: String) -> [String] {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let answers = json["Answer"] as? [[String: Any]] else { return [] }
        let want = typeNumbers[type]
        return answers.compactMap { answer -> String? in
            if let want, let t = answer["type"] as? Int, t != want { return nil }
            guard let value = answer["data"] as? String else { return nil }
            return value.trimmingCharacters(in: CharacterSet(charactersIn: "\"")).trimmingCharacters(in: .whitespaces)
        }
    }

    /// Builds the reverse-DNS name for an IPv4 address (1.2.3.4 → 4.3.2.1.in-addr.arpa).
    static func reverseIPv4Name(_ ip: String) -> String? {
        let parts = ip.split(separator: ".")
        guard parts.count == 4, parts.allSatisfy({ Int($0) != nil }) else { return nil }
        return parts.reversed().joined(separator: ".") + ".in-addr.arpa"
    }

    /// Extracts the mail host from an MX record `data` string ("10 mail.x.com.").
    static func mxHost(_ record: String) -> String {
        let host = record.split(separator: " ").last.map(String.init) ?? record
        return host.hasSuffix(".") ? String(host.dropLast()) : host
    }
}

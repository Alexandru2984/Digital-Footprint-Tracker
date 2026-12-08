import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

/// SSRF guard utilities — used to reject targets and outbound URLs that resolve
/// to non-global hosts (including private networks and cloud metadata endpoints).
///
/// Used by the scan endpoint (`ScanController.scan`, `BulkScanController.bulkScan`)
/// and by outbound webhook / notification dispatchers to prevent the server from
/// being weaponised to probe internal infrastructure.
///
/// Three layers, from cheap to thorough:
///   1. `isInternalHostname` — structural, no DNS. Strict dotted-quad IPv4 and
///      IPv6 literals (incl. IPv4-mapped) plus well-known internal hostnames.
///      Safe to run on arbitrary scan input: a bare numeric *username* like
///      "12345" is NOT misread as an IP (inet_pton requires full dotted-quad).
///   2. `isInternalURL` — adds the greedy numeric IPv4 forms (decimal
///      `2130706433`, hex `0x7f000001`, short `127.1`). A numeric URL *host* is
///      unambiguously an address, so greedy parsing here can't false-positive.
///   3. `resolvesToInternal` — resolves the host via DNS and rejects if ANY
///      answer is internal (fail-closed on resolution failure). This is the
///      DNS-rebinding mitigation and MUST gate every user-controlled outbound
///      request (see `SafeHTTP`). Blocking call — keep it off hot paths.
enum SSRFGuard {

    /// Returns true if the raw input looks like a private/loopback/link-local host.
    /// Strips the email local-part if present before checking. Structural only.
    static func isInternalTarget(_ input: String) -> Bool {
        let host: String
        if let atIdx = input.firstIndex(of: "@") {
            host = String(input[input.index(after: atIdx)...])
        } else {
            host = input
        }
        return isInternalHostname(host)
    }

    /// Returns true if a URL points to a private/loopback/link-local host.
    /// Includes greedy numeric-IPv4 detection (decimal/hex/octal/short forms).
    static func isInternalURL(_ url: URL) -> Bool {
        guard let host = url.host, !host.isEmpty else { return true }
        if isInternalHostname(host) { return true }
        if let greedy = parseGreedyIPv4(host) { return isNonGlobalIPv4(greedy) }
        return false
    }

    /// Structural, DNS-free check. Recognises:
    ///   • localhost / *.localhost / ip6-localhost
    ///   • strict dotted-quad IPv4 literals (RFC1918, loopback, link-local,
    ///     0.0.0.0/8, CGNAT 100.64/10, multicast/reserved)
    ///   • IPv6 literals: ::1, ::, fc00::/7, fe80::/10, and IPv4-mapped
    static func isInternalHostname(_ host: String) -> Bool {
        var lower = host.lowercased()
        // Strip brackets around IPv6 literals, e.g. "[::1]".
        if lower.hasPrefix("[") && lower.hasSuffix("]") {
            lower = String(lower.dropFirst().dropLast())
        }
        // Strip a zone identifier, e.g. "fe80::1%eth0".
        if let pct = lower.firstIndex(of: "%") { lower = String(lower[..<pct]) }

        guard !lower.isEmpty else { return true }

        // Hostname forms.
        if lower == "localhost" || lower.hasSuffix(".localhost") { return true }
        if lower == "ip6-localhost" || lower == "ip6-loopback" { return true }

        // Strict dotted-quad IPv4 (inet_pton rejects "12345" and "2130706433",
        // so a numeric username is left for the scan layer to treat as text).
        if let v4 = parseStrictIPv4(lower) { return isNonGlobalIPv4(v4) }

        // IPv6 literal.
        if let v6 = parseIPv6(lower) { return isNonGlobalIPv6(v6) }

        // Unknown / public hostname. DNS resolution is handled separately.
        return false
    }

    /// Resolves `host` via DNS and returns true if it (or any of its A/AAAA
    /// answers) is internal. Fail-closed: a resolution failure returns true so
    /// an unresolvable / poisoned name is never dialled. Blocking — call off the
    /// request hot path (used by `SafeHTTP` for outbound webhooks/notifications).
    static func resolvesToInternal(_ host: String) -> Bool {
        guard !host.isEmpty else { return true }
        if isInternalHostname(host) { return true }
        // Greedy numeric forms resolve locally without touching DNS.
        if let greedy = parseGreedyIPv4(host) { return isNonGlobalIPv4(greedy) }

        // Fail closed: a name that does not resolve is never dialled.
        guard let addresses = resolveAll(host) else { return true }
        return addresses.contains(where: \.isNonGlobal)
    }

    /// Resolve `host` and return the concrete public IP the caller must dial to
    /// defeat DNS rebinding: the connection is pinned to *this* address instead
    /// of re-resolving the hostname (which an attacker's low-TTL DNS could rebind
    /// to an internal address between the check and the connect). Returns nil if
    /// the host is internal, unresolvable, or resolves to *any* internal address
    /// (fail-closed). Blocking — call off the request hot path.
    static func resolveValidatedIP(_ host: String) -> String? {
        guard !host.isEmpty, !isInternalHostname(host) else { return nil }
        // Numeric literal forms are deterministic (no DNS) — return as-is once public.
        if let greedy = parseGreedyIPv4(host) { return isNonGlobalIPv4(greedy) ? nil : host }

        // Any non-global answer blocks the whole name, not just that address.
        guard let addresses = resolveAll(host),
              !addresses.contains(where: \.isNonGlobal),
              let first = addresses.first else { return nil }
        return first.literal
    }

    /// One answer from `getaddrinfo`.
    private enum ResolvedAddress {
        case v4(UInt32)
        case v6([UInt8])

        var isNonGlobal: Bool {
            switch self {
            case .v4(let address): return SSRFGuard.isNonGlobalIPv4(address)
            case .v6(let bytes): return SSRFGuard.isNonGlobalIPv6(bytes)
            }
        }

        var literal: String {
            switch self {
            case .v4(let a):
                return "\((a >> 24) & 0xff).\((a >> 16) & 0xff).\((a >> 8) & 0xff).\(a & 0xff)"
            case .v6(let bytes):
                return SSRFGuard.ipv6String(bytes)
            }
        }
    }

    /// Every A and AAAA answer for `host`, in resolver order, or nil when the
    /// name does not resolve. The single place the DNS answer is read: the two
    /// verdicts above each used to walk `getaddrinfo` themselves, and in code
    /// this sensitive a fix applied to one copy and not the other is the
    /// realistic way to open a hole.
    private static func resolveAll(_ host: String) -> [ResolvedAddress]? {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        var res: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { getaddrinfo($0, nil, &hints, &res) }
        guard status == 0, let head = res else { return nil }
        defer { freeaddrinfo(head) }

        var addresses: [ResolvedAddress] = []
        var node: UnsafeMutablePointer<addrinfo>? = head
        while let cur = node {
            if let sa = cur.pointee.ai_addr {
                switch cur.pointee.ai_family {
                case AF_INET:
                    addresses.append(.v4(sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                        UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                    }))
                case AF_INET6:
                    addresses.append(.v6(sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { p -> [UInt8] in
                        var a6 = p.pointee.sin6_addr
                        return withUnsafeBytes(of: &a6) { Array($0) }
                    }))
                default:
                    break
                }
            }
            node = cur.pointee.ai_next
        }
        return addresses
    }

    /// True if `host` is an IP literal (dotted-quad, greedy-numeric, or IPv6),
    /// meaning no DNS lookup is involved and rebinding cannot apply.
    static func isIPLiteral(_ host: String) -> Bool {
        var h = host.lowercased()
        if h.hasPrefix("[") && h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        if let pct = h.firstIndex(of: "%") { h = String(h[..<pct]) }
        return parseGreedyIPv4(h) != nil || parseIPv6(h) != nil
    }

    /// Normalizes a public IP literal to its canonical textual form (`a.b.c.d` or
    /// compressed IPv6). Returns `needsDNSOverride = true` when `host` used a
    /// non-canonical IPv4 spelling (decimal `134744072`, hex, octal, short `8.8.2056`)
    /// so HTTP clients that only treat strict dotted-quads as IP literals still
    /// connect to the exact validated address without falling back to DNS.
    static func canonicalPublicIPLiteral(_ host: String) -> (canonical: String, needsDNSOverride: Bool)? {
        var h = host.lowercased()
        if h.hasPrefix("[") && h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        if let pct = h.firstIndex(of: "%") { h = String(h[..<pct]) }
        guard !h.isEmpty else { return nil }
        if let strictV4 = parseStrictIPv4(h) {
            guard !isNonGlobalIPv4(strictV4) else { return nil }
            let formatted = "\((strictV4 >> 24) & 0xff).\((strictV4 >> 16) & 0xff).\((strictV4 >> 8) & 0xff).\(strictV4 & 0xff)"
            return (formatted, formatted != h)
        }
        if let v6 = parseIPv6(h) {
            guard !isNonGlobalIPv6(v6) else { return nil }
            return (ipv6String(v6), false)
        }
        if let greedyV4 = parseGreedyIPv4(h) {
            guard !isNonGlobalIPv4(greedyV4) else { return nil }
            let formatted = "\((greedyV4 >> 24) & 0xff).\((greedyV4 >> 16) & 0xff).\((greedyV4 >> 8) & 0xff).\(greedyV4 & 0xff)"
            return (formatted, true)
        }
        return nil
    }

    private static func ipv6String(_ b: [UInt8]) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { raw in
            for i in 0..<min(16, b.count) { raw[i] = b[i] }
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
        return String(cString: buf)
    }

    // MARK: - IPv4

    private static func parseStrictIPv4(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    /// Lenient parse via inet_aton: accepts decimal (`2130706433`), hex
    /// (`0x7f000001`), octal, and short forms (`127.1`).
    private static func parseGreedyIPv4(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_aton($0, &addr) }) != 0 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    /// IANA special-purpose ranges that are not globally reachable. Two
    /// globally-reachable anycast exceptions inside 192.0.0.0/24 are retained.
    private static func isNonGlobalIPv4(_ a: UInt32) -> Bool {
        let b0 = (a >> 24) & 0xff
        let b1 = (a >> 16) & 0xff
        let b2 = (a >> 8) & 0xff
        let b3 = a & 0xff
        if b0 == 0 { return true }                              // 0.0.0.0/8 ("this host")
        if b0 == 127 { return true }                            // loopback
        if b0 == 10 { return true }                             // RFC1918 class A
        if b0 == 172 && (16...31).contains(b1) { return true }  // RFC1918 class B
        if b0 == 192 && b1 == 168 { return true }               // RFC1918 class C
        if b0 == 169 && b1 == 254 { return true }               // link-local + cloud metadata
        if b0 == 100 && (64...127).contains(b1) { return true } // CGNAT 100.64.0.0/10
        if b0 == 192 && b1 == 0 && b2 == 0 {
            return b3 != 9 && b3 != 10                          // IETF assignments; two global anycasts
        }
        if b0 == 192 && b1 == 0 && b2 == 2 { return true }      // TEST-NET-1
        if b0 == 192 && b1 == 88 && b2 == 99 { return true }    // deprecated 6to4 relay anycast
        if b0 == 198 && (b1 == 18 || b1 == 19) { return true }  // benchmarking 198.18.0.0/15
        if b0 == 198 && b1 == 51 && b2 == 100 { return true }   // TEST-NET-2
        if b0 == 203 && b1 == 0 && b2 == 113 { return true }    // TEST-NET-3
        if b0 >= 224 { return true }                            // multicast / reserved
        return false
    }

    // MARK: - IPv6

    private static func parseIPv6(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        guard s.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    /// Allow the currently assignable global-unicast space (2000::/3), minus
    /// its non-global special-purpose sub-ranges. The globally reachable NAT64
    /// well-known prefix is also allowed when its embedded IPv4 is global.
    /// Everything else fails closed so newly allocated address classes require
    /// an explicit registry review before the application can dial them.
    private static func isNonGlobalIPv6(_ b: [UInt8]) -> Bool {
        guard b.count == 16 else { return true }

        // IPv4-mapped addresses are a special local representation, not an
        // Internet destination. Reject all of them to avoid parser ambiguity.
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xff && b[11] == 0xff {
            return true
        }

        // 64:ff9b::/96 is IANA's globally reachable NAT64 prefix. Re-check its
        // embedded IPv4 so it cannot be used to encode a private destination.
        if hasPrefix(b, [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0], bits: 96) {
            let v4 = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16)
                | (UInt32(b[14]) << 8) | UInt32(b[15])
            return isNonGlobalIPv4(v4)
        }

        // Current globally assignable unicast space is 2000::/3.
        guard (b[0] & 0xe0) == 0x20 else { return true }

        // 2001::/23 is non-global by default, with these IANA-listed, globally
        // reachable more-specific allocations.
        if hasPrefix(b, [0x20, 0x01, 0x00], bits: 23) {
            let globalException = b == ipv6Bytes("2001:1::1")
                || b == ipv6Bytes("2001:1::2")
                || b == ipv6Bytes("2001:1::3")
                || hasPrefix(b, [0x20, 0x01, 0x00, 0x03], bits: 32)
                || hasPrefix(b, [0x20, 0x01, 0x00, 0x04, 0x01, 0x12], bits: 48)
                || hasPrefix(b, [0x20, 0x01, 0x00, 0x20], bits: 28)
                || hasPrefix(b, [0x20, 0x01, 0x00, 0x30], bits: 28)
            if !globalException { return true }
        }

        if hasPrefix(b, [0x20, 0x01, 0x0d, 0xb8], bits: 32) { return true } // documentation
        if hasPrefix(b, [0x20, 0x02], bits: 16) { return true }              // 6to4
        if hasPrefix(b, [0x3f, 0xff, 0x00], bits: 20) { return true }        // documentation
        return false
    }

    private static func hasPrefix(_ address: [UInt8], _ prefix: [UInt8], bits: Int) -> Bool {
        guard bits >= 0, bits <= address.count * 8, prefix.count * 8 >= bits else { return false }
        let bytes = bits / 8
        if bytes > 0 && !address[0..<bytes].elementsEqual(prefix[0..<bytes]) { return false }
        let remaining = bits % 8
        guard remaining > 0 else { return true }
        let mask = UInt8.max << UInt8(8 - remaining)
        return (address[bytes] & mask) == (prefix[bytes] & mask)
    }

    private static func ipv6Bytes(_ value: String) -> [UInt8] {
        // All callers use fixed, compile-time literals.
        parseIPv6(value) ?? []
    }
}

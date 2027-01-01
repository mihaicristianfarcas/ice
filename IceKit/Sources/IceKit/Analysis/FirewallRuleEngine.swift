import Darwin
import Foundation

/// Pure-Swift firewall rule evaluation engine shared by `IceFilterDataProvider` (for real-time kernel drops)
/// and `Ice.app` (for previewing & auditing rule matches).
public enum FirewallRuleEngine {
    public static func evaluate(
        policy: FirewallPolicy,
        direction: FlowDirection,
        bundleID: String?,
        executablePath: String?,
        codeSigning: CodeSigningInfo? = nil,
        runtimeCodeSigningValid: Bool? = nil,
        domain: String?,
        remoteIP: String,
        remotePort: UInt16,
        isSystemLookup: Bool = false,
        now: Date = Date()
    ) -> FirewallDecision {
        // Never block local loopback
        if NetworkAddress(remoteIP)?.isLoopback == true {
            return .allowDefault
        }

        // 1. Evaluate user rules in order (first matching enabled non-expired rule wins)
        for rule in policy.rules {
            guard rule.isEnabled, !rule.isExpired(at: now) else { continue }
            if isSystemLookup, keepsOneProgramFromOneSite(rule) { continue }
            guard matches(
                rule: rule,
                direction: direction,
                bundleID: bundleID,
                executablePath: executablePath,
                codeSigning: codeSigning,
                runtimeCodeSigningValid: runtimeCodeSigningValid,
                domain: domain,
                remoteIP: remoteIP,
                remotePort: remotePort
            ) else {
                continue
            }

            let shouldDrop = (rule.action == .block) && (policy.mode != .observeOnly)
            return FirewallDecision(
                action: rule.action,
                shouldDrop: shouldDrop,
                matchedRuleID: rule.id,
                matchedRuleName: rule.name
            )
        }

        // 2. Evaluate Threat / Tracker blocklists
        if let threatMatch = ThreatIntelCatalog.match(domain: domain, customDomains: policy.customThreatDomains) {
            let configuredAction = policy.threatCategoryActions[threatMatch.category] ?? .off
            switch configuredAction {
            case .off:
                break
            case .alertOnly:
                return FirewallDecision(
                    action: .alertOnly,
                    shouldDrop: false,
                    matchedRuleName: "\(threatMatch.category.displayName) (\(threatMatch.matchedDomain))",
                    matchedThreatCategory: threatMatch.category
                )
            case .block:
                let shouldDrop = policy.mode != .observeOnly
                return FirewallDecision(
                    action: .block,
                    shouldDrop: shouldDrop,
                    matchedRuleName: "\(threatMatch.category.displayName) (\(threatMatch.matchedDomain))",
                    matchedThreatCategory: threatMatch.category
                )
            }
        }

        // 3. Strict Lockdown mode: block external connections unless explicitly allowed above
        if policy.mode == .strictLockdown && !AnomalyDetector.isPrivateOrLocalIP(remoteIP) {
            return FirewallDecision(
                action: .block,
                shouldDrop: true,
                matchedRuleName: "Lockdown Mode (Default Deny)"
            )
        }

        return .allowDefault
    }

    /// macOS looks names up for all programs in one place, and waits for the same name only once. With the question of one
    /// program stopped, nobody else got an answer for about a minute. So a Block that is about one program and one site lets
    /// macOS ask, and stops the connection that follows. Where the site is blocked for everybody, the question is stopped too.
    private static func keepsOneProgramFromOneSite(_ rule: FirewallRule) -> Bool {
        rule.action == .block && rule.domainPattern?.isEmpty == false
            && (rule.bundleIdentifier?.isEmpty == false || rule.executablePath?.isEmpty == false || rule.codeSigning != nil)
    }

    /// Whether a Block keeps this program from a site, while its lookups go through. Then the name in the first packet of
    /// HTTP/3 has to be read: an address alone may belong to several sites.
    static func isKeptFromASite(policy: FirewallPolicy, process: ProcessSnapshot, now: Date = Date()) -> Bool {
        policy.mode != .observeOnly && policy.rules.contains { rule in
            rule.isEnabled && !rule.isExpired(at: now) && keepsOneProgramFromOneSite(rule) && isAbout(
                rule, bundleID: process.bundleIdentifier, executablePath: process.executablePath, codeSigning: process.codeSigning,
                runtimeValid: process.runtimeCodeSigningValid
            )
        }
    }

    /// Whether an Allow is about this program, and what the kernel says about its signature isn't proof enough. Anybody can
    /// write a team into a signature, and Apple's apps that aren't part of the system look self-signed at first.
    public static func needsCheckedSignature(policy: FirewallPolicy, process: ProcessSnapshot, now: Date = Date()) -> Bool {
        let signing = process.codeSigning
        guard signing.status == .developerID || signing.status == .adHoc else { return false }
        return policy.rules.contains { rule in
            guard rule.action == .allow, rule.isEnabled, !rule.isExpired(at: now), let signer = rule.codeSigning,
                  hasName(of: rule, bundleID: process.bundleIdentifier, executablePath: process.executablePath) else { return false }
            return switch signer.authority {
            case .team(let team): signing.status == .developerID && signing.teamID == team
            case .apple: signing.status == .adHoc && signing.teamID == nil
            }
        }
    }

    /// Whether a program is the one a rule names, by its bundle ID or its file. True for a rule that names none.
    private static func hasName(of rule: FirewallRule, bundleID: String?, executablePath: String?) -> Bool {
        if let wanted = rule.bundleIdentifier, !wanted.isEmpty {
            guard let bundleID, bundleID.caseInsensitiveCompare(wanted) == .orderedSame else { return false }
        }
        if let wanted = rule.executablePath, !wanted.isEmpty {
            guard executablePath == wanted else { return false }
        }
        return true
    }

    /// Whether a rule is about this program. The two kinds of rule fail in opposite ways, so they look differently:
    ///
    /// - An Allow has to be sure. The name has to fit, and the signature as well, or anybody could claim the name.
    /// - A Block has to hold. The name is enough, whoever signed it: an app that was signed again, updated by a new owner or
    ///   changed while it runs is still the one that was blocked, and so are the helpers inside it. The signature is a second
    ///   way to find it, under another name.
    private static func isAbout(
        _ rule: FirewallRule, bundleID: String?, executablePath: String?, codeSigning: CodeSigningInfo?, runtimeValid: Bool?
    ) -> Bool {
        let isNamed = hasName(of: rule, bundleID: bundleID, executablePath: executablePath)
        guard let signer = rule.codeSigning else { return isNamed }
        let isSigner = signer.matches(codeSigning, runtimeValid: runtimeValid)
        let namesNobody = (rule.bundleIdentifier ?? "").isEmpty && (rule.executablePath ?? "").isEmpty
        guard rule.action != .allow, !namesNobody else { return isNamed && isSigner }
        return isNamed || (isSigner && signer.signingIdentifier?.isEmpty == false)
    }

    public static func matches(
        rule: FirewallRule,
        direction: FlowDirection,
        bundleID: String?,
        executablePath: String?,
        codeSigning: CodeSigningInfo? = nil,
        runtimeCodeSigningValid: Bool? = nil,
        domain: String?,
        remoteIP: String,
        remotePort: UInt16
    ) -> Bool {
        guard rule.direction.matches(direction) else { return false }

        if let rulePort = rule.remotePort {
            guard remotePort == rulePort else { return false }
        }

        guard isAbout(rule, bundleID: bundleID, executablePath: executablePath, codeSigning: codeSigning, runtimeValid: runtimeCodeSigningValid) else {
            return false
        }

        if let pattern = rule.domainPattern, !pattern.isEmpty {
            guard let domain, !domain.isEmpty, domainMatches(domain: domain, pattern: pattern) else {
                return false
            }
        }

        if let ipRule = rule.ipOrCIDR, !ipRule.isEmpty {
            guard ipMatches(ip: remoteIP, rule: ipRule) else { return false }
        }

        return true
    }

    public static func domainMatches(domain: String, pattern: String) -> Bool {
        var d = domain.utf8[...]
        while d.last == 0x2E { d = d.dropLast() }
        var p = pattern.utf8[...]
        while p.first == 0x20 || p.first == 0x09 || p.first == 0x0A || p.first == 0x0D { p = p.dropFirst() }
        while p.last == 0x20 || p.last == 0x09 || p.last == 0x0A || p.last == 0x0D { p = p.dropLast() }
        if p.count >= 2, p.first == 0x2A, p[p.index(after: p.startIndex)] == 0x2E { // "*."
            p = p.dropFirst(2)
        }
        while p.first == 0x2E { p = p.dropFirst() }
        while p.last == 0x2E { p = p.dropLast() }

        let pLen = p.count
        let dLen = d.count
        guard pLen > 0, dLen >= pLen else { return false }

        // Check boundary if domain is longer than pattern (must be preceded by '.')
        if dLen > pLen {
            let dotIdx = d.index(d.endIndex, offsetBy: -(pLen + 1))
            guard d[dotIdx] == 0x2E else { return false }
        }

        // Zero-allocation ASCII case-insensitive suffix comparison
        var di = d.index(d.endIndex, offsetBy: -pLen)
        var pi = p.startIndex
        while pi < p.endIndex {
            let db = asciiLower(d[di])
            let pb = asciiLower(p[pi])
            if db != pb { return false }
            di = d.index(after: di)
            pi = p.index(after: pi)
        }
        return true
    }

    /// Whether `ip` is the address in the rule, or inside its network when the rule has a prefix such as `/24`.
    public static func ipMatches(ip: String, rule: String) -> Bool {
        guard let address = NetworkAddress(ip) else {
            // Some connections carry a name where the address belongs.
            return ip.caseInsensitiveCompare(rule.trimmingCharacters(in: .whitespacesAndNewlines)) == .orderedSame
        }
        let parts = rule.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard let network = NetworkAddress(parts[0].trimmingCharacters(in: .whitespacesAndNewlines)) else { return false }
        guard parts.count == 2 else { return address == network }
        guard var prefix = Int(parts[1].trimmingCharacters(in: .whitespacesAndNewlines)) else { return false }
        // A network such as ::ffff:10.0.0.0/104 is an IPv4 one, with a prefix counted from the start of the IPv6 address.
        if case .v4 = network, parts[0].contains(":") { prefix -= 96 }
        return address.isInside(network, prefix: prefix)
    }

    /// Zero-allocation strict dotted-quad IPv4 parser returning host-order `UInt32`.
    @inline(__always)
    static func parseIPv4Fast(_ str: String) -> UInt32? {
        let utf8 = str.utf8
        guard utf8.count >= 7 && utf8.count <= 15 else { return nil }
        var result: UInt32 = 0
        var octet: UInt32 = 0
        var digits = 0
        var dots = 0

        for byte in utf8 {
            if byte >= 0x30 && byte <= 0x39 {
                let d = UInt32(byte - 0x30)
                if digits > 0 && octet == 0 { return nil } // reject leading zeros
                octet = octet * 10 + d
                if octet > 255 { return nil }
                digits += 1
            } else if byte == 0x2E { // '.'
                if digits == 0 || dots >= 3 { return nil }
                result = (result << 8) | octet
                octet = 0
                digits = 0
                dots += 1
            } else {
                return nil
            }
        }
        guard dots == 3 && digits > 0 else { return nil }
        return (result << 8) | octet
    }

    /// Parses IPv6 literal into big-endian `(high: UInt64, low: UInt64)` with zero heap allocations.
    @inline(__always)
    static func parseIPv6Fast(_ str: String) -> (UInt64, UInt64)? {
        guard str.utf8.contains(0x3A) else { return nil } // fast reject non-IPv6
        var addr = in6_addr()
        guard inet_pton(AF_INET6, str, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { raw in
            let hi = raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self).bigEndian
            let lo = raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self).bigEndian
            return (hi, lo)
        }
    }

    @inline(__always)
    static func ipv6PrefixMask(_ prefixLen: Int) -> (UInt64, UInt64) {
        if prefixLen <= 0 { return (0, 0) }
        if prefixLen >= 128 { return (.max, .max) }
        if prefixLen < 64 {
            return (~UInt64(0) << (64 - prefixLen), 0)
        }
        if prefixLen == 64 {
            return (.max, 0)
        }
        return (.max, ~UInt64(0) << (128 - prefixLen))
    }

    @inline(__always)
    private static func asciiLower(_ b: UInt8) -> UInt8 {
        (b >= 0x41 && b <= 0x5A) ? (b | 0x20) : b
    }
}

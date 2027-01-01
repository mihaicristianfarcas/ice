import Foundation

/// What cutting a line of the list means: its app no longer reaches the place it leads to. Nobody else is kept from there.
public struct Cut: Hashable, Sendable {
    public let app: String
    public let place: String
    /// One for each program of the app that went there. Helpers can have names of their own.
    public let rules: [FirewallRule]
    /// Rules are asked when a connection opens. One that is open already goes on, and the reader has to know.
    public let isStillOpen: Bool

    /// With more programs than this behind one line, rules for a few of them would only look like a cut that holds.
    static let mostPrograms = 8

    /// `flows` are the connections of the line. Nil where a rule wouldn't do what the line shows: it stands for several
    /// places, for this Mac itself, for a device nearby that goes by a name, or for a program nobody could name.
    public init?(_ line: LineBoard.Line, flows: [NetworkFlow], at now: Date = Date()) {
        guard line.id != AppParty.macOS.id, !line.isRest, line.others == 0 else { return nil }
        let real = flows.filter { !$0.isLookup }
        var domain: String?, address: String?
        if line.site.id.hasPrefix("site:") {
            // The row names one host, or the site when there were several of it.
            domain = line.host.lowercased()
        } else if line.site.id.hasPrefix("ip:") || line.site.id.hasPrefix("org:") || NetworkAddress(line.host) != nil && line.site.id != SiteParty.hereID {
            // Something nearby with a name gets another address now and then, and a rule about the old one wouldn't hold.
            let addresses = Set(real.map(\.remoteHost))
            guard addresses.count == 1, let only = addresses.first, NetworkAddress(only) != nil else { return nil }
            address = only
        }
        // A rule without a place would keep the app from everywhere.
        guard domain?.isEmpty == false || address != nil else { return nil }

        var rules: [FirewallRule] = []
        for flow in real {
            var rule = FirewallRule(
                name: "Block \(line.app.name) to \(line.host)", action: .block, direction: .any, domainPattern: domain, ipOrCIDR: address, createdAt: now
            )
            rule.concern(flow.process)
            // A rule about nobody would be one about everybody.
            guard rule.bundleIdentifier != nil || rule.executablePath != nil else { return nil }
            if rules.contains(where: { $0.bundleIdentifier == rule.bundleIdentifier && $0.executablePath == rule.executablePath }) { continue }
            rules.append(rule)
            guard rules.count <= Self.mostPrograms else { return nil }
        }
        guard !rules.isEmpty else { return nil }
        app = line.app.name
        place = line.host
        self.rules = rules
        isStillOpen = real.contains { $0.state == .active }
    }

    /// What is said once lines were cut.
    public static func words(_ cuts: [Cut]) -> String {
        guard let first = cuts.first else { return "" }
        let isOneApp = cuts.allSatisfy { $0.app == first.app }
        let who = isOneApp ? "\(first.app) can’t reach" : "\(Set(cuts.map(\.app)).count) apps can’t reach"
        let places = Set(cuts.map(\.place)), what = places.count == 1 ? first.place : PlainWords.count(places.count, "site")
        return "\(who) \(what) any more." + (cuts.contains(where: \.isStillOpen) ? " What is open already goes on." : "")
    }
}

extension FirewallPolicy {
    /// Whether a rule of the reader's would stop this connection if it were opened now. The first one that fits decides.
    public func cuts(_ flow: NetworkFlow, at now: Date) -> Bool {
        guard mode != .observeOnly else { return false }
        return rules.first { rule in
            rule.isEnabled && !rule.isExpired(at: now) && FirewallRuleEngine.matches(
                rule: rule, direction: flow.direction, bundleID: flow.process.bundleIdentifier, executablePath: flow.process.executablePath,
                codeSigning: flow.process.codeSigning, runtimeCodeSigningValid: flow.process.runtimeCodeSigningValid,
                domain: flow.resolvedDomain, remoteIP: flow.remoteHost, remotePort: flow.remotePort
            )
        }?.action == .block
    }
}

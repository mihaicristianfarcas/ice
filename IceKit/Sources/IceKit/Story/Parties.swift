import Foundation

/// Who opened a connection, the way a person would name it.
///
/// Helpers belong to their app, macOS services are marked as such, and the identity is always the place on
/// disk, never the name: something calling itself "Safari" in /tmp must not merge with the real one.
public struct AppParty: Hashable, Codable, Sendable, Identifiable {
    public let id: String
    public let name: String
    public let path: String
    public let isSystem: Bool

    public init(id: String, name: String, path: String, isSystem: Bool) {
        self.id = id
        self.name = name
        self.path = path
        self.isSystem = isSystem
    }

    public static let macOS = AppParty(id: "macos", name: "macOS", path: "", isSystem: true)

    public static func of(_ process: ProcessSnapshot) -> AppParty {
        let path = process.executablePath
        let own = tidy(process.displayName)

        // A Windows program runs inside Wine's binary, so the path names Wine, not the program.
        if own.lowercased().hasSuffix(".exe") {
            return AppParty(id: "\(path)#\(own)", name: String(own.dropLast(4)), path: path, isSystem: false)
        }
        if path.contains("com.apple.WebKit.Networking") {
            return AppParty(id: "webkit", name: "Safari and web views", path: "/Applications/Safari.app", isSystem: false)
        }
        if isSystemPath(path, status: process.codeSigning.status) {
            return AppParty(id: path, name: own, path: path, isSystem: true)
        }
        if let range = path.range(of: ".app/") {
            let bundle = String(path[..<range.lowerBound]) + ".app"
            let runsDirectly = path[range.upperBound...].hasPrefix("Contents/MacOS/") && !path[range.upperBound...].contains(".app/")
            let fileName = URL(fileURLWithPath: bundle).deletingPathExtension().lastPathComponent
            let name = runsDirectly ? tidy(process.bundleName ?? fileName) : fileName
            return AppParty(id: bundle, name: name, path: bundle, isSystem: false)
        }
        if path.contains(".systemextension") {
            return AppParty(id: path, name: "\(own) extension", path: path, isSystem: false)
        }
        return AppParty(id: path.isEmpty ? process.appKey : path, name: own, path: path, isSystem: false)
    }

    /// For when only the key and the name are left. A key is a path or a bundle id, and the folders macOS keeps
    /// for itself can't hold anyone else's programs.
    static func of(key: String, name: String) -> AppParty {
        let isPath = key.hasPrefix("/")
        return of(ProcessSnapshot(
            pid: 0, name: name, executablePath: isPath ? key : "", bundleIdentifier: isPath ? nil : key,
            codeSigning: CodeSigningInfo(status: isPath && isSystemPath(key, status: .apple) ? .apple : .unknown)
        ))
    }

    private static func isSystemPath(_ path: String, status: CodeSigningStatus) -> Bool {
        guard status == .apple else { return false }
        var place = Substring(path)
        if place.hasPrefix("/System/Volumes/Preboot/Cryptexes/"), let system = place.range(of: "/System/Library/") {
            place = place[system.lowerBound...]
        }
        if place.contains("/Web App.app/") { return false }
        return ["/System/Library/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/Library/Apple/"].contains { place.hasPrefix($0) }
    }

    /// "io.tailscale.ipn.macsys.network" is Tailscale, "com.apple.geod" is geod. Invisible marks are dropped.
    static func tidy(_ raw: String) -> String {
        let name = String(raw.unicodeScalars.filter { !$0.properties.isDefaultIgnorableCodePoint })
            .trimmingCharacters(in: .whitespaces)
        let parts = name.split(separator: ".")
        guard parts.count >= 3, let first = parts.first, ["com", "io", "org", "net", "dev", "app"].contains(String(first)) else {
            return name.isEmpty ? "Unknown app" : name
        }
        if parts[1] == "apple" { return parts.dropFirst(2).joined(separator: " ") }
        return parts[1].prefix(1).uppercased() + parts[1].dropFirst()
    }
}

/// Where a connection went, the way a person would name it: a site, a network, or something nearby.
public struct SiteParty: Hashable, Codable, Sendable, Identifiable {
    public let id: String
    public let name: String

    public init(id: String, name: String) {
        self.id = id
        self.name = name
    }

    /// Where a lookup goes: not a place of its own, but the first step to one.
    public static let lookups = SiteParty(id: "lookups", name: "Name lookups")

    /// For when only the name or the address of a place is left.
    static func of(destination: String) -> SiteParty {
        let isAddress = AnomalyDetector.isIPLiteral(destination)
        return of(
            host: destination, ip: isAddress ? destination : "",
            organization: isAddress ? IPIntelligenceClassifier.classifyFull(ip: destination).organization : nil
        )
    }

    public static func of(_ flow: NetworkFlow) -> SiteParty {
        of(host: flow.displayDestination, ip: flow.remoteHost, organization: flow.ipIntelligence?.organization)
    }

    static let hereID = "here"

    public static func of(host: String, ip: String, organization: String?) -> SiteParty {
        if ip == "127.0.0.1" || ip == "::1" || host == "localhost" {
            return SiteParty(id: hereID, name: "This Mac")
        }
        if organization?.contains("Tailscale") == true || host.contains(".ts.net") {
            return SiteParty(id: "tailnet", name: "Your Tailscale network")
        }
        if !ip.isEmpty, AnomalyDetector.isPrivateOrLocalIP(ip) {
            return SiteParty(id: "lan", name: "Your local network")
        }
        let name = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if name.hasSuffix(".local") {
            return SiteParty(id: "lan", name: "Your local network")
        }
        if !name.isEmpty, name != ip.lowercased(), !AnomalyDetector.isIPLiteral(name) {
            let site = registrableDomain(name)
            return SiteParty(id: "site:\(site)", name: site)
        }
        if let organization, organization != "External Network" {
            let words = PlainWords.organization(organization)
            return SiteParty(id: "org:\(words)", name: words)
        }
        return SiteParty(id: "ip:\(ip)", name: ip.isEmpty ? "Unknown address" : ip)
    }

    private static let secondLevel: Set<String> = ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "in"]

    /// "r3---sn-abc.googlevideo.com" is googlevideo.com, "news.bbc.co.uk" is bbc.co.uk.
    static func registrableDomain(_ host: String) -> String {
        let parts = host.split(separator: ".")
        guard parts.count > 2 else { return host }
        let takesThree = parts[parts.count - 1].count == 2 && secondLevel.contains(String(parts[parts.count - 2]))
        return parts.suffix(takesThree ? 3 : 2).joined(separator: ".")
    }
}

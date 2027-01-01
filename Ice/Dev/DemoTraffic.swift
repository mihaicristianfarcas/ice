#if ICE_DEV
import Foundation
import IceKit

/// Made-up traffic for the dev copy, so the interface can be worked on without anyone's real connections.
/// Every site and address is reserved for documentation.
enum DemoTraffic {
    static var isOn: Bool {
        get { UserDefaults.standard.object(forKey: "demo") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "demo") }
    }

    /// `-demo-scenario worst` shows the longest names, `empty` nothing at all, `ask` a question, and `burst` a night
    /// with Ice closed, handed over at once.
    private static var scenario: String { UserDefaults.standard.string(forKey: "demo-scenario") ?? "" }

    /// Made-up connections from the last run would only pile up, or mix with real ones after a switch.
    static func startClean() {
        let left = UserDefaults.standard.bool(forKey: "demo-left-data")
        UserDefaults.standard.set(isOn, forKey: "demo-left-data")
        guard IceSharedContainer.isDevCopy, isOn || left else { return }
        for ending in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: IceSharedContainer.databaseURL.path + ending) }
    }

    private struct Place {
        let host: String?
        let ip: String
        var port: UInt16 = 443
        let network: String
        var country = "DE"
        var out: ClosedRange<UInt64> = 400...9_000
        var received: ClosedRange<UInt64> = 2_000...400_000
        var lasts: ClosedRange<Double> = 0.3...14
    }

    private struct Source {
        let process: ProcessSnapshot
        let places: [Place]
        /// Connections per minute.
        let pace: Double
    }

    private static func app(
        _ name: String, _ path: String, bundle: String? = nil, signing: CodeSigningStatus = .developerID, arguments: [String] = [],
        parents: [String] = [], changed: Date? = nil, quarantine: String? = nil
    ) -> ProcessSnapshot {
        ProcessSnapshot(
            pid: Int32(400 + abs(path.hashValue % 9_000)), name: name, executablePath: path, bundleIdentifier: bundle, arguments: arguments,
            codeSigning: CodeSigningInfo(status: signing, teamID: signing == .developerID ? "EXAMPLE123" : nil),
            ancestry: parents.enumerated().map { ProcessAncestor(pid: Int32(200 + $0.offset), name: $0.element, executablePath: "/usr/bin/\($0.element)") },
            binarySHA256: String(repeating: "3f9a", count: 16), binaryModifiedAt: changed, quarantineInfo: quarantine
        )
    }

    private static let sources: [Source] = {
        let north = "Northwind Networks", harbour = "Harbour Hosting", mail = "Paper Mail", photo = "Lakeside Cloud"
        var list = [
            Source(process: app("Safari", "/Applications/Safari.app/Contents/MacOS/Safari", bundle: "com.apple.Safari", signing: .apple), places: [
                Place(host: "news.example.com", ip: "203.0.113.10", network: north), Place(host: "images.news.example.com", ip: "203.0.113.11", network: north, received: 90_000...4_000_000),
                Place(host: "maps.example.org", ip: "203.0.113.40", network: harbour, country: "NL"), Place(host: "video.example.net", ip: "203.0.113.90", network: north, received: 2_000_000...30_000_000, lasts: 20...160),
                Place(host: "count.adwatch.example", ip: "198.51.100.77", network: "Adwatch", country: "US", received: 100...900)
            ], pace: 7),
            Source(process: app("Mail", "/System/Applications/Mail.app/Contents/MacOS/Mail", bundle: "com.apple.mail", signing: .apple), places: [
                Place(host: "imap.papermail.example", ip: "192.0.2.25", port: 993, network: mail, country: "CH", lasts: 60...280)
            ], pace: 0.6),
            Source(process: app("Music", "/System/Applications/Music.app/Contents/MacOS/Music", bundle: "com.apple.Music", signing: .apple), places: [
                Place(host: "stream.tunes.example", ip: "203.0.113.120", network: north, received: 600_000...9_000_000, lasts: 10...90), Place(host: "covers.tunes.example", ip: "203.0.113.121", network: north)
            ], pace: 1.4),
            Source(process: app("Photos", "/System/Applications/Photos.app/Contents/MacOS/Photos", bundle: "com.apple.Photos", signing: .apple), places: [
                Place(host: "upload.lakeside.example", ip: "192.0.2.80", network: photo, country: "FI", out: 9_000_000...60_000_000, received: 20_000...60_000, lasts: 40...200)
            ], pace: 0.4),
            Source(process: app("fetchit", "/opt/homebrew/bin/fetchit", signing: .adHoc, arguments: ["fetchit", "list", "--limit", "20"], parents: ["Terminal", "zsh"]), places: [
                Place(host: "api.example.dev", ip: "203.0.113.60", network: harbour, country: "NL", received: 8_000...90_000, lasts: 0.4...2)
            ], pace: 1.2),
            Source(process: app("Maps", "/System/Applications/Maps.app/Contents/MacOS/Maps", bundle: "com.apple.Maps", signing: .apple), places: [
                Place(host: "tiles.atlas.example", ip: "198.51.100.12", network: harbour, country: "FR")
            ], pace: 0.7),
            Source(process: app("updater", "/private/tmp/.cache/updater", signing: .unsigned, arguments: ["/private/tmp/.cache/updater", "--quiet"], parents: ["sh"], changed: Date().addingTimeInterval(-240)), places: [
                Place(host: nil, ip: "198.51.100.200", port: 8_443, network: "Unlisted Hosting", country: "SC", out: 40_000...300_000, received: 200...900, lasts: 1...3)
            ], pace: 0.9),
            Source(process: app("trustd", "/usr/libexec/trustd", signing: .apple), places: [Place(host: "certs.example.org", ip: "203.0.113.200", network: north, received: 900...4_000)], pace: 1),
            Source(process: app("apsd", "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd", signing: .apple), places: [Place(host: "push.example.org", ip: "203.0.113.201", port: 5_223, network: north, received: 200...2_000, lasts: 100...280)], pace: 0.3),
            Source(process: app("timed", "/usr/libexec/timed", signing: .apple), places: [Place(host: "time.example.org", ip: "203.0.113.202", port: 123, network: north, out: 48...48, received: 48...48, lasts: 0.02...0.05)], pace: 0.4)
        ]
        if scenario == "worst" {
            let long = "a-very-long-subdomain-that-nobody-would-type.region-eu-central-1.internal-load-balancer.example.com"
            list.append(Source(process: app("Überraschend langer Programmname für Tests", "/Applications/Überraschend langer Programmname für Tests.app/Contents/MacOS/Lang"), places: [Place(host: long, ip: "2001:db8:85a3::8a2e:370:7334", network: "An Exceptionally Verbose Network Operator of Nowhere GmbH")], pace: 3))
            list.append(Source(process: app("微信开发者工具", "/Applications/微信开发者工具.app/Contents/MacOS/Kit"), places: [Place(host: "例え.example", ip: "203.0.113.5", network: north)], pace: 1))
            list.append(Source(process: app("x", "/usr/local/bin/x"), places: [Place(host: "t.example", ip: "203.0.113.6", network: north, out: 0...0, received: 0...0)], pace: 1))
            list.append(Source(process: app("Everywhere", "/Applications/Everywhere.app/Contents/MacOS/Everywhere"), places: (0..<14).map { index in
                Place(host: "place-\(index).example", ip: "198.51.100.\(index + 101)", network: harbour)
            }, pace: 12))
            for index in 0..<60 {
                list.append(Source(process: app("tool-\(index)", "/usr/local/bin/tool-\(index)"), places: [Place(host: "service-\(index).example.com", ip: "198.51.100.\(index + 1)", network: harbour)], pace: 0.5))
            }
        }
        return list
    }()

    static func stream() -> AsyncStream<[FlowEvent]> {
        AsyncStream { continuation in
            guard scenario != "empty" else { return }
            var open: [(flow: NetworkFlow, ends: Date, out: UInt64, received: UInt64)] = []
            continuation.yield(past(&open))
            if scenario == "burst" { for events in night() { continuation.yield(events) } }
            // Standing in for the network, which has no schedule of its own.
            let task = Task {
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(1))
                    continuation.yield(next(&open))
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    /// The week before now, written through the same door as real traffic. All but the last day is then forgotten
    /// again, so only its totals are left.
    static func fillWeek(_ database: FlowDatabase) async {
        guard !["empty", "burst"].contains(scenario) else { return }
        let now = Date(), north = "Northwind Networks"
        let once = [
            Source(process: app("Courier", "/Applications/Courier.app/Contents/MacOS/Courier", bundle: "com.example.Courier"), places: [
                Place(host: "tracking.parcels.example", ip: "203.0.113.71", network: north), Place(host: "photos.parcels.example", ip: "203.0.113.72", network: north, out: 400_000...3_000_000)
            ], pace: 1),
            Source(process: sources[0].process, places: [Place(host: "seats.tickets.example", ip: "203.0.113.73", network: north, received: 200_000...5_000_000)], pace: 2)
        ]
        var flows: [NetworkFlow] = []
        for hour in 1..<168 {
            let start = now.addingTimeInterval(-Double(hour) * 3_600), clock = Calendar.current.component(.hour, from: start)
            let busy = clock < 7 ? 0.04 : clock < 9 ? 0.4 : clock < 19 ? 1 : 0.6
            for source in sources + ((70..<78).contains(hour) ? once : []) {
                let expected = source.pace * 3 * busy
                let count = Int(expected) + (Double.random(in: 0...1) < expected.truncatingRemainder(dividingBy: 1) ? 1 : 0)
                for _ in 0..<count {
                    let made = make(source, at: start.addingTimeInterval(.random(in: 0...3_500)))
                    if let lookup = made.lookup { flows.append(lookup) }
                    flows.append(finished(made))
                }
            }
        }
        if let index = flows.lastIndex(where: { $0.process.name == "Courier" }) {
            flows[index].anomalies = [AnomalyFlag(kind: .beaconing, severity: .warning, title: "Regular check-ins", detail: "Every 5 minutes, made up")]
        }
        let kept = flows.count { !$0.isLookup && $0.startedAt > now.addingTimeInterval(-22 * 3_600) }
        try? await database.upsertFlows(flows)
        await database.keepLookups(of: flows, in: flows)
        try? await database.pruneFlows(keepLatest: kept)
    }

    /// 4,000 connections in the parts the extension hands them over in.
    private static func night() -> [[FlowEvent]] {
        let morning = Date().addingTimeInterval(-3_600)
        return (0..<16).map { part in
            (0..<250).map { index in
                .flowStarted(finished(make(sources[index % sources.count], at: morning.addingTimeInterval(-Double(part * 250 + index) * 5))))
            }
        }
    }

    private static func finished(_ made: (lookup: NetworkFlow?, flow: NetworkFlow, ends: Date, out: UInt64, received: UInt64)) -> NetworkFlow {
        var flow = made.flow
        let length = made.ends.timeIntervalSince(flow.startedAt), steps = min(20, max(1, Int(length)))
        var activity = FlowActivity()
        activity.securedAt = flow.tlsInfo == nil ? nil : 0.021
        let out = burst(made.out, of: steps), received = burst(made.received, of: steps)
        for step in 0..<steps { activity.record(at: 0.03 + length * Double(step) / Double(steps), bytesOut: out[step], bytesIn: received[step]) }
        flow.activity = activity
        flow.bytesOut = out.reduce(0, +)
        flow.bytesIn = received.reduce(0, +)
        flow.lastActivityAt = made.ends
        flow.endedAt = made.ends
        flow.state = .closed
        return flow
    }

    static func askLater(_ ask: @escaping (PendingConnectionPrompt) -> Void) {
        guard scenario == "ask" else { return }
        Task {
            try? await Task.sleep(for: .seconds(4))
            let process = app("fetchit", "/opt/homebrew/bin/fetchit", signing: .adHoc)
            ask(PendingConnectionPrompt(
                flowID: UUID(), process: process, remoteHost: "203.0.113.61", remotePort: 443, resolvedDomain: "downloads.example.dev",
                ipIntelligence: IPIntelligence(organization: "Harbour Hosting", asn: "AS64501", countryCode: "NL", category: "Hosting"), expiresAt: Date().addingTimeInterval(20)
            ))
        }
    }

    private static let resolver = app("mDNSResponder", "/usr/sbin/mDNSResponder", signing: .apple)

    /// The lookup, then the connection it led to.
    private static func make(_ source: Source, at start: Date) -> (lookup: NetworkFlow?, flow: NetworkFlow, ends: Date, out: UInt64, received: UInt64) {
        let place = source.places.randomElement() ?? source.places[0]
        let wait = Double.random(in: 0.009...0.045)
        let lookup = place.host.map { host in
            NetworkFlow(
                startedAt: start, lastActivityAt: start.addingTimeInterval(wait), endedAt: start.addingTimeInterval(wait), direction: .outbound,
                transportProtocol: .udp, localHost: "192.168.1.4", localPort: .random(in: 49_152...65_000), remoteHost: "192.0.2.53", remotePort: 53,
                resolvedDomain: host, process: resolver, bytesOut: 48, bytesIn: 96, state: .closed,
                dnsInfo: DNSInfo(transactionID: 7, isResponse: true, queryName: host, queryType: "A", answers: [DNSAnswer(name: host, type: "A", value: place.ip, ttl: 60)]),
                ipIntelligence: IPIntelligence(organization: "Home Resolver", asn: "AS64499", countryCode: "DE", category: "DNS")
            )
        }
        let begins = start.addingTimeInterval(lookup == nil ? 0 : wait + 0.002)
        let isSecure = ![123, 80].contains(place.port)
        let flow = NetworkFlow(
            startedAt: begins, direction: .outbound, transportProtocol: place.port == 123 ? .udp : .tcp, localHost: "192.168.1.4",
            localPort: .random(in: 49_152...65_000), remoteHost: place.ip, remotePort: place.port, resolvedDomain: place.host, process: source.process,
            tlsInfo: isSecure ? TLSInfo(sni: place.host, alpnProtocols: ["h2", "http/1.1"], tlsVersion: "TLS 1.3", cipherSuiteCount: 16) : nil,
            ipIntelligence: IPIntelligence(organization: place.network, asn: "AS64500", countryCode: place.country, category: "Hosting"),
            interfaceName: "en0"
        )
        return (lookup, flow, begins.addingTimeInterval(.random(in: place.lasts)), .random(in: place.out), .random(in: place.received))
    }

    /// Spreads bytes over a connection's life in bursts, the way pages load and uploads stall.
    private static func burst(_ total: UInt64, of steps: Int) -> [UInt64] {
        let weights = (0..<max(1, steps)).map { _ in Double.random(in: 0...1) < 0.45 ? Double.random(in: 0.1...1) : 0 }
        let sum = max(0.001, weights.reduce(0, +))
        var parts = weights.map { UInt64(Double(total) * $0 / sum) }
        parts[0] += total - min(total, parts.reduce(0, +))
        return parts
    }

    private static func past(_ open: inout [(flow: NetworkFlow, ends: Date, out: UInt64, received: UInt64)]) -> [FlowEvent] {
        let now = Date()
        var events: [NetworkFlow] = []
        for source in sources {
            for _ in 0..<max(1, Int(source.pace * 5)) {
                let made = make(source, at: now.addingTimeInterval(-.random(in: 4...295)))
                var flow = made.flow
                let ends = min(made.ends, now), length = ends.timeIntervalSince(flow.startedAt), steps = min(60, max(1, Int(length)))
                var activity = FlowActivity()
                activity.securedAt = flow.tlsInfo == nil ? nil : 0.021
                let share = made.ends > now ? length / made.ends.timeIntervalSince(flow.startedAt) : 1
                let out = burst(UInt64(Double(made.out) * share), of: steps), received = burst(UInt64(Double(made.received) * share), of: steps)
                for step in 0..<steps { activity.record(at: 0.03 + length * Double(step) / Double(steps), bytesOut: out[step], bytesIn: received[step]) }
                flow.activity = activity
                flow.bytesOut = out.reduce(0, +)
                flow.bytesIn = received.reduce(0, +)
                flow.lastActivityAt = ends
                if made.ends <= now {
                    flow.state = .closed
                    flow.endedAt = ends
                } else {
                    open.append((flow, made.ends, made.out - min(made.out, flow.bytesOut), made.received - min(made.received, flow.bytesIn)))
                }
                if let lookup = made.lookup { events.append(lookup) }
                events.append(flow)
            }
        }
        events += special(now)
        return events.sorted { $0.startedAt < $1.startedAt }.map(FlowEvent.flowStarted)
    }

    private static func next(_ open: inout [(flow: NetworkFlow, ends: Date, out: UInt64, received: UInt64)]) -> [FlowEvent] {
        let now = Date()
        var events: [FlowEvent] = []
        for index in open.indices.reversed() {
            let left = open[index].ends.timeIntervalSince(now)
            let isLast = left <= 0
            if isLast || Double.random(in: 0...1) < 0.5 {
                let share = isLast ? 1 : min(1, Double.random(in: 0.5...2.5) / max(1, left))
                let out = UInt64(Double(open[index].out) * share), received = UInt64(Double(open[index].received) * share)
                open[index].out -= out
                open[index].received -= received
                events.append(.flowUpdated(FlowUpdate(flowID: open[index].flow.id, timestamp: now, bytesOutDelta: out, bytesInDelta: received)))
            }
            if isLast {
                events.append(.flowClosed(FlowClose(flowID: open[index].flow.id, endedAt: now)))
                open.remove(at: index)
            }
        }
        for source in sources where Double.random(in: 0...1) < source.pace / 60 {
            var made = make(source, at: now.addingTimeInterval(-0.05))
            made.flow.activity = nil
            if let lookup = made.lookup { events.append(.flowStarted(lookup)) }
            events.append(.flowStarted(made.flow))
            open.append((made.flow, made.ends, made.out, made.received))
        }
        return events
    }

    /// The ones that don't happen by chance: read, blocked, incoming, silent.
    private static func special(_ now: Date) -> [NetworkFlow] {
        let start = now.addingTimeInterval(-70)
        let safari = sources[0].process
        let here = "192.168.1.4"
        var read = NetworkFlow(
            startedAt: start, lastActivityAt: start.addingTimeInterval(1.9), endedAt: start.addingTimeInterval(1.9), direction: .outbound, transportProtocol: .tcp,
            localHost: here, localPort: 51_020, remoteHost: "203.0.113.61", remotePort: 443, resolvedDomain: "weather.example.dev",
            process: app("fetchit", "/opt/homebrew/bin/fetchit", signing: .adHoc, arguments: ["fetchit", "weather"], parents: ["Terminal", "zsh"]),
            bytesOut: 1_340, bytesIn: 5_210, state: .closed, tlsInfo: TLSInfo(sni: "weather.example.dev", alpnProtocols: ["http/1.1"], tlsVersion: "TLS 1.3", cipherSuiteCount: 16),
            httpExchanges: DemoBodies.exchanges(from: start),
            isDeepInspected: true, ipIntelligence: IPIntelligence(organization: "Harbour Hosting", asn: "AS64501", countryCode: "NL", category: "Hosting"), interfaceName: "en0"
        )
        var activity = FlowActivity()
        activity.securedAt = 0.06
        activity.record(at: 0.1, bytesOut: 620, bytesIn: 0)
        activity.record(at: 0.4, bytesOut: 0, bytesIn: 4_100)
        activity.record(at: 0.9, bytesOut: 720, bytesIn: 1_110)
        read.activity = activity
        return [
            read,
            NetworkFlow(
                startedAt: now.addingTimeInterval(-40), endedAt: now.addingTimeInterval(-40), direction: .outbound, transportProtocol: .tcp, localHost: here, localPort: 51_044,
                remoteHost: "198.51.100.78", remotePort: 443, resolvedDomain: "track.adwatch.example", process: safari, state: .blocked, blockedByRuleName: "Block adwatch.example",
                ipIntelligence: IPIntelligence(organization: "Adwatch", asn: "AS64510", countryCode: "US", category: "Advertising"), interfaceName: "en0"
            ),
            NetworkFlow(
                startedAt: now.addingTimeInterval(-120), lastActivityAt: now.addingTimeInterval(-20), direction: .inbound, transportProtocol: .tcp, localHost: here, localPort: 7_000,
                remoteHost: "192.168.1.23", remotePort: 52_310, process: app("ControlCenter", "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter", signing: .apple),
                bytesOut: 900, bytesIn: 2_300, ipIntelligence: IPIntelligence(organization: "Private LAN (RFC 1918)", asn: "Local", countryCode: nil, category: "Local"), interfaceName: "en0"
            )
        ]
    }
}
#endif

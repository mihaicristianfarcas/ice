import Foundation
import Testing
@testable import IceKit

private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

private func program(
    _ name: String, _ path: String, bundle: String? = nil, signing: CodeSigningStatus = .developerID, ancestry: [String] = []
) -> ProcessSnapshot {
    ProcessSnapshot(
        pid: 400, name: name, executablePath: path, bundleIdentifier: bundle,
        codeSigning: CodeSigningInfo(status: signing),
        ancestry: ancestry.enumerated().map { ProcessAncestor(pid: Int32($0.offset + 2), name: $0.element, executablePath: "/x/\($0.element)") }
    )
}

private let browser = program("Birch", "/Applications/Birch.app/Contents/MacOS/Birch", bundle: "org.example.birch")
private let tool = program("fetchit", "/opt/homebrew/bin/fetchit", signing: .adHoc, ancestry: ["Terminal"])
private let resolver = program("mDNSResponder", "/usr/sbin/mDNSResponder", signing: .apple)

private func flow(
    _ process: ProcessSnapshot = browser, to host: String? = "api.example.com", ip: String = "203.0.113.9", port: UInt16 = 443,
    at offset: Double = 0, lasting: Double = 2, out: UInt64 = 1_200, in received: UInt64 = 48_000,
    state: FlowState = .closed, direction: FlowDirection = .outbound, tls: Bool = true, flags: [AnomalyFlag] = [],
    dns: DNSInfo? = nil, organization: String? = "Example Inc.", rule: String? = nil, activity: FlowActivity? = nil
) -> NetworkFlow {
    let start = t0.addingTimeInterval(offset)
    return NetworkFlow(
        startedAt: start, lastActivityAt: start.addingTimeInterval(lasting), endedAt: state == .active ? nil : start.addingTimeInterval(lasting),
        direction: direction, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 50_000,
        remoteHost: ip, remotePort: port, resolvedDomain: host, process: process, bytesOut: out, bytesIn: received, state: state,
        tlsInfo: tls && dns == nil ? TLSInfo(sni: host, alpnProtocols: ["h2"], tlsVersion: "TLS 1.3") : nil, dnsInfo: dns,
        anomalies: flags, blockedByRuleName: rule,
        ipIntelligence: organization.map { IPIntelligence(organization: $0, asn: "AS64500", countryCode: "US", category: "Hosting") },
        activity: activity
    )
}

private func lookup(_ name: String, answer: String?, at offset: Double, by process: ProcessSnapshot = resolver) -> NetworkFlow {
    flow(
        process, to: name, ip: "192.0.2.53", port: 53, at: offset, lasting: 0.012, out: 40, in: 90, tls: false,
        dns: DNSInfo(transactionID: 1, isResponse: answer != nil, queryName: name, queryType: "A",
                     answers: answer.map { [DNSAnswer(name: name, type: "A", value: $0, ttl: 60)] } ?? []),
        organization: "Resolver"
    )
}

private func warning(_ kind: AnomalyKind, _ severity: AnomalySeverity = .warning) -> AnomalyFlag {
    AnomalyFlag(kind: kind, severity: severity, title: "", detail: "")
}

@Suite("Activity")
struct ActivityTests {
    @Test("Totals survive merging, and a long connection stays small")
    func boundedAndLossless() {
        var activity = FlowActivity()
        for second in 0..<5_000 { activity.record(at: Double(second), bytesOut: 3, bytesIn: 7) }
        #expect(activity.samples.count <= FlowActivity.maxSamples)
        #expect(activity.samples.reduce(0) { $0 + $1.bytesOut } == 15_000)
        #expect(activity.samples.reduce(0) { $0 + $1.bytesIn } == 35_000)
        #expect(activity.samples.map(\.offset) == activity.samples.map(\.offset).sorted())
    }

    @Test("Late and empty reports do no harm")
    func outOfOrder() {
        var activity = FlowActivity()
        activity.record(at: 10, bytesOut: 5, bytesIn: 0)
        activity.record(at: 2, bytesOut: 5, bytesIn: 0)
        activity.record(at: 11, bytesOut: 0, bytesIn: 0)
        activity.record(at: -3, bytesOut: 1, bytesIn: 0)
        #expect(activity.samples.count == 1)
        #expect(activity.samples[0].bytesOut == 11)
    }

    @Test("A flow stored before activity existed still loads")
    func oldRecordsDecode() throws {
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(flow())) as? [String: Any])
        json.removeValue(forKey: "activity")
        let old = try JSONDecoder().decode(NetworkFlow.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(old.activity == nil)
        #expect(old.totalBytes == 49_200)
    }

    @Test("Heights are ordered and stay within the line")
    func heights() {
        let sizes: [UInt64] = [0, 1, 100, 10_000, 1_000_000, 10_000_000, .max]
        let heights = sizes.map(LineBar.height)
        #expect(heights == heights.sorted())
        #expect(heights.first == 0 && heights.last == 1)
    }
}

@Suite("Parties")
struct PartyTests {
    @Test("Helpers belong to their app, but only when they live inside it")
    func helpers() {
        let helper = program("Birch Helper (Renderer)", "/Applications/Birch.app/Contents/Frameworks/Birch Helper.app/Contents/MacOS/Birch Helper")
        #expect(AppParty.of(helper) == AppParty.of(browser))
        let fake = program("Birch", "/tmp/Birch", signing: .unsigned)
        #expect(AppParty.of(fake).id != AppParty.of(browser).id)
        let fakeSystem = program("mDNSResponder", "/usr/sbin/mDNSResponder", signing: .adHoc)
        #expect(!AppParty.of(fakeSystem).isSystem)
    }

    @Test("A connection that was switched to HTTP/2 wasn’t blocked, and no rule of the reader’s decided it")
    func switched() {
        let one = flow(tool, out: 0, in: 0, state: .blocked, tls: false, rule: FlowFilter.http3FallbackReason)
        let story = FlowStory(flow: one, now: t0)
        #expect(story.plainSentence == "Terminal started fetchit, which tried to reach api.example.com. Ice switched it to HTTP/2, which it can read.")
        #expect(story.stops.last?.label == "Switched" && story.stops.last?.tone != .danger && one.stateWord == "switched")
        #expect(LineBoard(flows: [one, flow(tool)], from: t0.addingTimeInterval(-60), to: t0.addingTimeInterval(60)).lines.allSatisfy { !$0.isBlocked })
        #expect(!AnomalyDetector.analyze(flow: one, knownDomainsForApp: nil, hasPriorDNS: true).contains { $0.kind == .firewallRuleMatch })
        #expect(AnomalyDetector.analyze(flow: flow(tool, out: 0, in: 0, state: .blocked, tls: false, rule: "No trackers"), knownDomainsForApp: nil, hasPriorDNS: true).contains { $0.kind == .firewallRuleMatch })
    }

    @Test("Windows programs under Wine keep their own names")
    func wine() {
        let path = "/Applications/Wine Devel.app/Contents/Resources/wine/bin/wine64-preloader"
        let game = AppParty.of(program("game.exe", path)), store = AppParty.of(program("store.exe", path))
        #expect(game.name == "game" && store.name == "store" && game.id != store.id)
    }

    @Test("macOS services, bundle-style names and web views read as people would say them")
    func names() {
        #expect(AppParty.of(resolver).isSystem)
        #expect(AppParty.tidy("com.apple.geod") == "geod")
        #expect(AppParty.tidy("io.example.ipn.macsys.network") == "Example")
        #expect(AppParty.tidy("\u{200E}Chat") == "Chat")
        #expect(AppParty.tidy("") == "Unknown app")
        let web = program("com.apple.WebKit.Networking", "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking", signing: .apple)
        #expect(AppParty.of(web).name == "Safari and web views")
        #expect(!AppParty.of(web).isSystem)
    }

    @Test("Hosts fold into sites", arguments: [
        ("r3---sn-abc.cdnvideo.example.com", "example.com"), ("news.example.co.uk", "example.co.uk"), ("example.org.", "example.org"), ("localhostish", "localhostish")
    ])
    func sites(host: String, site: String) {
        #expect(SiteParty.of(host: host, ip: "203.0.113.1", organization: nil).name == site)
    }

    @Test("Addresses without a name go by network, nearby devices by where they are")
    func places() {
        #expect(SiteParty.of(host: "203.0.113.1", ip: "203.0.113.1", organization: "Example Inc.").name == "Example")
        #expect(SiteParty.of(host: "203.0.113.1", ip: "203.0.113.1", organization: "External Network").name == "203.0.113.1")
        #expect(SiteParty.of(host: "phone.local.", ip: "fe80::1", organization: nil).id == "lan")
        #expect(SiteParty.of(host: "127.0.0.1", ip: "127.0.0.1", organization: nil).id == "here")
        #expect(SiteParty.of(host: "mac.tail0000.ts.net", ip: "100.64.0.1", organization: nil).id == "tailnet")
    }
}

@Suite("Stories")
struct StoryTests {
    @Test("A plain visit, told from start to finish")
    func ordinary() {
        let visit = flow(at: 1)
        let asked = lookup("api.example.com", answer: "203.0.113.9", at: 0.9)
        let story = FlowStory(flow: visit, lookup: asked, now: t0.addingTimeInterval(60))
        #expect(story.stops.map(\.label) == ["Started", "Looked up", "Connected", "Secured", "Talked", "Closed"])
        #expect(story.plainSentence == "Birch looked up api.example.com and reached it at Example. Over an encrypted connection it sent 1.2 KB and got 48 KB back, then it closed after 2.1 seconds.")
        // The clock starts with the lookup everywhere, on the line and in words.
        #expect(story.stop(.ended)?.time == "+2.1 s" && story.stop(.ended)?.headline == "Closed after 2.1 seconds")
        #expect(story.stop(.lookedUp)?.facts.first?.value == "mDNSResponder, for Birch")
        // Nothing recorded when encryption began, so no time is claimed.
        #expect(story.stop(.secured)?.time == nil)
    }

    @Test("Every phrase that can be clicked leads to a stop that exists")
    func phrasesLead() {
        let blocked = flow(out: 0, in: 0, state: .blocked, tls: false, rule: "No trackers")
        let incoming = flow(port: 7_000, state: .active, direction: .inbound, tls: false)
        let silent = flow(out: 0, in: 0, tls: false)
        let bare = flow(to: nil, tls: false, organization: nil)
        let question = lookup("api.example.com", answer: nil, at: 0)
        let nameless = flow(to: nil, port: 53, tls: false)
        for one in [flow(), blocked, incoming, silent, bare, question, nameless] {
            let story = FlowStory(flow: one, now: t0.addingTimeInterval(9))
            let kinds = Set(story.stops.map(\.kind))
            #expect(kinds.count == story.stops.count)
            for phrase in story.sentence { if let stop = phrase.stop { #expect(kinds.contains(stop), "\(story.plainSentence)") } }
            #expect(!story.plainSentence.contains("  ") && story.plainSentence.hasSuffix("."))
        }
    }

    @Test("Nothing is claimed about lookups or handshakes Ice couldn't see")
    func onlyWhatWasSeen() {
        let bare = flow(to: nil, tls: false, flags: [warning(.rawIPWithoutDNS)])
        #expect(FlowStory(flow: bare).plainSentence.contains("went straight to 203.0.113.9"))
        let story = FlowStory(flow: bare, seesLookups: false)
        #expect(story.plainSentence.contains("reached 203.0.113.9"))
        #expect(story.flags.isEmpty && story.stop(.connected)?.flags.isEmpty == true)
        #expect(story.stop(.secured)?.facts.first?.label == "Known from")
    }

    @Test("An amount that macOS didn't count isn't claimed to be nothing")
    func uncounted() throws {
        for (out, received, says) in [(UInt64(1_500), UInt64(0), "sent at least 1.5 KB, and macOS didn’t say how much came back"), (0, 0, "macOS didn’t say how much was sent or received"), (1_500, 9_000, "sent at least 1.5 KB and got at least 9 KB back")] {
            var one = flow(out: out, in: received)
            one.isUncounted = true
            // It has to survive the way into the record and back.
            one = try JSONDecoder().decode(NetworkFlow.self, from: JSONEncoder().encode(one))
            let story = FlowStory(flow: one)
            #expect(story.plainSentence.contains(says), "\(story.plainSentence)")
            #expect(!story.plainSentence.contains("othing"))
        }
        #expect(FlowStory(flow: flow(out: 1_500, in: 0)).plainSentence.contains("got nothing back"))
    }

    @Test("A warning is told plainly, with the exact finding behind More")
    func warnings() {
        let found = "Oversized high-entropy DNS query (99 chars, H=4.06 bits/char)."
        let flag = AnomalyFlag(kind: .dnsTunneling, severity: .critical, title: "DNS tunneling", detail: found)
        let story = FlowStory(flow: flow(flags: [flag]), lookup: lookup("api.example.com", answer: "203.0.113.9", at: 0), now: t0.addingTimeInterval(60))
        let stop = story.stop(.lookedUp)
        #expect(stop?.flags == [flag] && stop?.tone == .danger)
        #expect(stop?.details.last?.value == found)
        #expect(!PlainWords.explanation(flag, app: "Birch").contains("H="))
    }

    @Test("Blocked, silent, incoming and local connections say so")
    func otherEndings() {
        let blocked = FlowStory(flow: flow(tool, out: 0, in: 0, state: .blocked, tls: false, rule: "No trackers"), now: t0)
        #expect(blocked.plainSentence == "Terminal started fetchit, which tried to reach api.example.com. Ice blocked it before anything was sent.")
        #expect(blocked.stops.last?.tone == .danger)
        #expect(blocked.stop(.talked) == nil)

        let incoming = FlowStory(flow: flow(to: nil, ip: "192.168.1.9", port: 7_000, state: .active, direction: .inbound, tls: false, organization: "Private LAN (RFC 1918)"), now: t0.addingTimeInterval(120))
        #expect(incoming.stops.first?.label == "Arrived")
        #expect(incoming.plainSentence.hasPrefix("192.168.1.9, on your local network, reached Birch on this Mac."))
        #expect(incoming.plainSentence.hasSuffix("and it’s still open."))

        let here = FlowStory(flow: flow(to: nil, ip: "127.0.0.1", port: 3_000, out: 0, in: 0, tls: false, organization: "Loopback (This Mac)"), now: t0)
        #expect(here.plainSentence == "Birch tried to reach port 3000 on this Mac. Nothing was sent or received, and it closed after 2 seconds.")
        let nearby = FlowStory(flow: flow(to: "phone.local.", ip: "192.168.1.9", tls: false, organization: "Private LAN (RFC 1918)"), now: t0)
        #expect(nearby.plainSentence.hasPrefix("Birch reached phone on your local network."))
    }

    @Test("A connection on which nothing moved isn’t said to have reached anything")
    func attempts() {
        let story = FlowStory(flow: flow(out: 0, in: 0, tls: false), lookup: lookup("api.example.com", answer: "203.0.113.9", at: 0), now: t0)
        #expect(story.plainSentence.hasPrefix("Birch looked up api.example.com and tried to reach it at Example. Nothing was sent or received"))
        #expect(story.stop(.connected)?.label == "Tried" && story.stop(.connected)?.headline == "Tried to reach api.example.com")
        #expect(FlowStory(flow: flow(to: nil, out: 0, in: 0, tls: false)).plainSentence.contains("tried to reach 203.0.113.9"))
        #expect(FlowStory(flow: flow(out: 0, in: 0, state: .blocked, tls: false, rule: "No trackers")).stop(.connected)?.label == "Tried")
        // One byte is enough to know, and where macOS didn’t count, Ice doesn’t either.
        #expect(FlowStory(flow: flow(out: 1, in: 0, tls: false)).stop(.connected)?.label == "Connected")
        var uncounted = flow(out: 0, in: 0, tls: false)
        uncounted.isUncounted = true
        #expect(FlowStory(flow: uncounted).stop(.connected)?.label == "Connected")
    }

    @Test("Times are only told when they were seen")
    func honestTimes() {
        // No lookup: when the connection started is all that is known.
        #expect(FlowStory(flow: flow(), now: t0).stop(.connected)?.time == nil)
        // An answer reused from a minute ago didn't make this connection slow.
        let reused = FlowStory(flow: flow(at: 50), lookup: lookup("api.example.com", answer: "203.0.113.9", at: 0), now: t0)
        #expect(reused.stop(.lookedUp)?.time == "50 s earlier")
        #expect(reused.stop(.connected)?.time == nil)
        #expect(reused.stop(.ended)?.time == "+2 s")
        // Days later the clock alone would say too little.
        let clock = PlainWords.clock(t0), day = t0.formatted(.dateTime.weekday(.abbreviated))
        #expect(FlowStory(flow: flow(), now: t0.addingTimeInterval(1)).stop(.started)?.time == clock)
        #expect(FlowStory(flow: flow(), now: t0.addingTimeInterval(3 * 86_400)).stop(.started)?.time == "\(day) \(clock)")
    }

    @Test("A lookup on its own is a question and an answer")
    func questions() {
        let story = FlowStory(flow: lookup("api.example.com", answer: "203.0.113.9", at: 0), now: t0)
        #expect(story.stops.map(\.label) == ["Started", "Asked", "Answered", "Closed"])
        #expect(story.plainSentence == "mDNSResponder asked 192.0.2.53 where api.example.com is. The answer was 203.0.113.9, after 12 milliseconds.")
        #expect(FlowStory(flow: lookup("gone.example.com", answer: nil, at: 0), now: t0).plainSentence.hasSuffix("No address came back."))
    }

    @Test("Network names read like names")
    func networks() {
        #expect(PlainWords.organization("EXAMPLE-AS Example Hosting GmbH") == "Example Hosting")
        #expect(PlainWords.organization("Example, Inc.") == "Example")
        #expect(PlainWords.organization("AT&T Services") == "AT&T Services")
    }

    @Test("Only what deserves it calls for attention, but every warning is told")
    func attention() throws {
        let story = FlowStory(flow: flow(flags: [warning(.knownTracker), warning(.quarantinedBinary), warning(.beaconing)]), now: t0)
        #expect(story.stop(.connected)?.tone == .plain)
        #expect(story.stop(.connected)?.flags.map(\.kind) == [.knownTracker])
        #expect(story.stop(.started)?.flags.map(\.kind) == [.quarantinedBinary])
        #expect(story.stop(.talked)?.tone == .attention)
        // A warning about a lookup that was never seen still has a home.
        let cloaked = FlowStory(flow: flow(flags: [warning(.cnameCloaking)]), now: t0)
        #expect(cloaked.stop(.lookedUp) == nil)
        #expect(cloaked.stop(for: try #require(cloaked.flags.first)) == .connected)
        #expect(cloaked.stop(.connected)?.flags.count == 1)
    }

    @Test("The right lookup is found, whoever asked")
    func lookups() {
        let visit = flow(at: 30)
        let stale = lookup("api.example.com", answer: "203.0.113.9", at: -100)
        let wrongAnswer = lookup("api.example.com", answer: "203.0.113.77", at: 29.9)
        let right = lookup("API.example.com.", answer: "203.0.113.9", at: 25)
        let other = lookup("example.com", answer: "203.0.113.9", at: 29)
        #expect(LookupIndex([stale, wrongAnswer, right, other]).lookup(for: visit)?.id == right.id)
        #expect(LookupIndex([stale, other]).lookup(for: visit) == nil)
        #expect(LookupIndex([right]).lookup(for: right) == nil)
    }
}

@Suite("Packets in words")
struct PacketWordsTests {
    /// Ethernet, IPv4 and TCP around a payload.
    private func words(_ flags: UInt8, _ payload: [UInt8] = []) -> String {
        let length = UInt16(40 + payload.count)
        let ip: [UInt8] = [0x45, 0, UInt8(length >> 8), UInt8(length & 0xFF), 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 168, 1, 4, 203, 0, 113, 9]
        let tcp: [UInt8] = [0xC3, 0x50, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]
        let data = Data([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0] + ip + tcp + payload)
        return PlainWords.packet(PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: data), data: data)
    }

    @Test("Each packet says what it does, not its flags")
    func deeds() {
        #expect(words(0x02) == "Asks to connect")
        #expect(words(0x12) == "Agrees to connect")
        #expect(words(0x10) == "Confirms what arrived")
        #expect(words(0x18, [0x17, 3, 3, 0, 2, 9, 9]) == "Encrypted data")
        #expect(words(0x18, [0x16, 3, 3, 0, 4, 2, 0, 0, 0]) == "Answers the hello")
        #expect(words(0x18, Array("GET /a HTTP/1.1\r\n\r\n".utf8)) == "GET /a HTTP/1.1")
        #expect(words(0x18, [1, 2, 3]) == "Data")
        #expect(words(0x11) == "Is done sending")
        #expect(words(0x14) == "Cuts the connection off")
    }

    private func words(etherType: UInt16, _ rest: [UInt8]) -> String {
        let data = Data([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, UInt8(etherType >> 8), UInt8(etherType & 0xFF)] + rest)
        return PlainWords.packet(PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: data), data: data)
    }

    @Test("Devices that look for each other are said in words too", arguments: [
        (UInt8(1), UInt8(1), "Asks who has 192.168.1.1"), (1, 4, "Says it has 192.168.1.4"), (2, 1, "192.168.1.4 is at 02:00:00:00:00:02")
    ])
    func finding(operation: UInt8, target: UInt8, expected: String) {
        let arp: [UInt8] = [0, 1, 8, 0, 6, 4, 0, operation, 2, 0, 0, 0, 0, 2, 192, 168, 1, 4, 0, 0, 0, 0, 0, 0, 192, 168, 1, operation == 1 && target == 4 ? 4 : 1]
        #expect(words(etherType: 0x0806, arp) == expected)
    }

    @Test("Messages about the network", arguments: [(UInt8(8), "Asks whether it’s there"), (0, "Says it’s there"), (3, "Says it couldn’t be delivered"), (42, "ICMP message 42")])
    func messages(type: UInt8, expected: String) {
        let ip: [UInt8] = [0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 192, 168, 1, 4, 203, 0, 113, 9]
        #expect(words(etherType: 0x0800, ip + [type, 0, 0, 0, 0, 0, 0, 1]) == expected)
    }

    @Test("What isn’t internet traffic says so")
    func other() {
        #expect(words(etherType: 0x88CC, [2, 7, 4, 2, 0, 0, 0, 0, 1]) == "Not internet traffic")
    }
}

@Suite("Lines")
struct LineBoardTests {
    private let end = t0.addingTimeInterval(300)
    private func board(_ flows: [NetworkFlow], scope: LineBoard.Scope = .everything, filter: LineBoard.Filter = .all, search: String = "", known: Set<String>? = nil) -> LineBoard {
        LineBoard(flows: flows, scope: scope, filter: filter, search: search, from: t0, to: end, known: known)
    }

    @Test("Thousands of connections fold into a few lines, and none is lost")
    func folding() {
        let service = program("timed", "/usr/libexec/timed", signing: .apple)
        let flows = [flow(), flow(to: "cdn.example.com", at: 5), flow(to: "other.example.net", at: 6), flow(tool, at: 7), flow(service, at: 8), lookup("api.example.com", answer: nil, at: 1)]
        let home = board(flows)
        #expect(home.lines.map(\.app.name) == ["Birch", "fetchit", "macOS"])
        #expect(home.lines.reduce(0) { $0 + $1.flowIDs.count } == flows.count)
        #expect(home.total == 2)
        #expect(home.lines[0].others == 1)
        #expect(home.lines[0].opens == .scope(.app("/Applications/Birch.app")))
        #expect(home.lines[1].opens == .flow(flows[3].id))
        #expect(home.lines[2].opens == .scope(.system))

        let inside = board(flows, scope: .app("/Applications/Birch.app"))
        #expect(inside.lines.map(\.site.name) == ["example.com", "example.net"])
        #expect(inside.lines.allSatisfy { if case .flow = $0.opens { true } else { false } })
        #expect(board(flows, scope: .site("site:example.com")).lines.map(\.app.name) == ["Birch", "fetchit", "timed"])
        #expect(board(flows, scope: .system).lines.map(\.app.name) == ["timed", "mDNSResponder"])
    }

    @Test("A flagged line opens the connection that was flagged")
    func flagged() {
        let odd = flow(at: 3, flags: [warning(.beaconing)])
        let noisy = flow(tool, at: 4, flags: [warning(.knownTracker), warning(.adHocSigned)])
        let flows = [flow(at: 9), odd, noisy]
        #expect(board(flows).flagged == 1)
        let looks = board(flows, filter: .flagged)
        #expect(looks.lines.map(\.opens) == [.flow(odd.id)])
        #expect(looks.total == 2)
    }

    @Test("A finding is told once, on the app that caused it, and the count of apps doesn’t depend on the filter")
    func toldOnce() {
        var asked = lookup("api.example.com", answer: "203.0.113.9", at: 0)
        asked.anomalies = [warning(.dnsTunneling)]
        let service = program("timed", "/usr/libexec/timed", signing: .apple)
        let flows = [asked, flow(at: 1, flags: [warning(.dnsTunneling)]), flow(service, at: 2)]
        #expect(board(flows).flagged == 1)
        #expect(board(flows, filter: .flagged).lines.map(\.app.name) == ["Birch"])
        #expect(board(flows).total == 1 && board(flows, filter: .flagged).total == 1)
        // Nobody else to tell it on.
        #expect(board([asked]).flagged == 1)
    }

    @Test("What the menu bar’s mark stands for is counted however old it is, and a list that goes back far enough has all of it")
    func findings() throws {
        let hour = 3_600.0
        let flows = [
            flow(at: 10), flow(tool, at: 20),
            // This one comes back all the time, so its last connection is enough. Another reason needs its own.
            flow(at: -9 * hour, flags: [warning(.beaconing)]), flow(at: 100, flags: [warning(.beaconing)]),
            flow(at: -3 * hour, flags: [warning(.dnsTunneling, .critical)]),
            flow(program("updater", "/private/tmp/updater"), at: -2 * hour, flags: [warning(.beaconing)]),
            // Not worth a look, however old.
            flow(tool, at: -20 * hour, flags: [warning(.knownTracker)])
        ]
        let findings = Findings(in: flows)
        #expect(findings.apps.count == 2)
        let since = try #require(findings.since)
        #expect(since == t0.addingTimeInterval(-3 * hour + 2))

        let now = LineBoard(flows: flows, from: t0, to: end, findings: findings)
        #expect(now.lines.map(\.app.name) == ["Birch", "fetchit"], "Only what was online then has a line")
        #expect(now.flagged == 2 && now.total == 2)
        let list = LineBoard(flows: flows, filter: .flagged, from: since, to: end, findings: findings)
        #expect(list.lines.map(\.app.name) == ["Birch", "updater"])
        #expect(list.lines[0].opens == .flow(flows[4].id), "The worst comes first, and opens")
        #expect(list.flagged == list.lines.count)
        #expect(list.total == 3 && list.counting(like: now).total == 2 && list.counting(like: now).lines == list.lines)

        #expect(Findings(in: []).since == nil && Findings(in: Array(flows.prefix(2))).apps.isEmpty)
    }

    @Test("A part of macOS that calls Apple like clockwork is no reason to look, and nothing else gets away with it")
    func clockwork() {
        let service = program("networkserviceproxy", "/usr/libexec/networkserviceproxy", signing: .apple)
        func isMarked(_ who: ProcessSnapshot, _ host: String?, _ ip: String, _ kind: AnomalyKind = .beaconing) -> Bool {
            !Findings(in: [flow(who, to: host, ip: ip, flags: [warning(kind)])]).apps.isEmpty
        }
        for ip in ["17.248.213.66", "2620:149:208:430a::4", "2a01:b740:a41:632::2:2"] { #expect(!isMarked(service, "mask-api.icloud.com", ip)) }
        // The name is only what the program says.
        #expect(isMarked(service, "mask-api.icloud.com", "203.0.113.9"))
        #expect(isMarked(program("networkserviceproxy", "/tmp/networkserviceproxy", signing: .unsigned), "mask-api.icloud.com", "17.248.213.66"))
        #expect(isMarked(program("networkserviceproxy", "/usr/libexec/networkserviceproxy", signing: .adHoc), "mask-api.icloud.com", "17.248.213.66"))
        #expect(isMarked(browser, "api.apple.com", "17.248.213.66"))
        #expect(isMarked(service, "mask-api.icloud.com", "17.248.213.66", .dnsTunneling), "Only the schedule is ordinary")
    }

    @Test("The mark, the count and the list agree, whatever the warnings and whoever they are on")
    func agreement() {
        var random = Dice(7)
        let kinds: [AnomalyKind] = [.beaconing, .dnsTunneling, .knownMalicious, .knownTracker, .adHocSigned, .highUploadRatio]
        let programs = [browser, tool, resolver, program("timed", "/usr/libexec/timed", signing: .apple), program("updater", "/private/tmp/updater")]
        for _ in 0..<300 {
            let flows = (0..<Int.random(in: 0...12, using: &random)).map { _ in
                let host = "h\(Int.random(in: 0..<3, using: &random)).example.com", at = Double.random(in: -80_000...290, using: &random)
                let flags = Bool.random(using: &random) ? [] : [warning(kinds.randomElement(using: &random)!, [.info, .warning, .critical].randomElement(using: &random)!)]
                guard Int.random(in: 0..<4, using: &random) == 0 else { return flow(programs.randomElement(using: &random)!, to: host, at: at, flags: flags) }
                var asked = lookup(host, answer: nil, at: at)
                asked.anomalies = flags
                return asked
            }
            let isMarked = flows.contains { flow in flow.anomalies.contains { PlainWords.isWorthALook($0, in: flow) } }
            let findings = Findings(in: flows)
            #expect(isMarked == (findings.since != nil) && isMarked == !findings.apps.isEmpty)
            let home = LineBoard(flows: flows, from: t0, to: end, findings: findings)
            #expect(home.flagged == findings.apps.count)
            let list = LineBoard(flows: flows, filter: .flagged, from: min(t0, findings.since ?? t0), to: end, findings: findings)
            #expect(Set(list.lines.map(\.id)) == findings.apps && list.flagged == home.flagged)
        }
    }

    private func branched(
        _ flows: [NetworkFlow], filter: LineBoard.Filter = .all, search: String = "", known: Set<String>? = nil, by branching: LineBoard.Branching = .init()
    ) -> LineBoard {
        LineBoard(flows: flows, filter: filter, search: search, from: t0, to: end, known: known, branching: branching)
    }

    @Test("An app has a line for each of its sites, and together they are all of it")
    func branches() throws {
        let service = program("timed", "/usr/libexec/timed", signing: .apple)
        let flows = [
            flow(at: 1, in: 90_000), flow(to: "cdn.example.com", at: 2, in: 10), flow(to: "other.example.net", at: 3, in: 500_000, state: .blocked),
            lookup("idle.example", answer: nil, at: 4, by: browser), flow(tool, at: 5), flow(service, at: 6), flow(service, to: "time.example.org", at: 7)
        ]
        let home = branched(flows), app = try #require(home.lines.first)
        #expect(app.branches.map(\.place) == ["other.example.net", "example.com"], "Most first, and no lookup beside real sites")
        #expect(app.branches.map(\.isBlocked) == [true, false] && app.branches.allSatisfy { $0.others == 0 && !$0.isRest })
        #expect(app.branches[0].opens == .flow(flows[2].id) && app.branches[1].opens == .flow(flows[1].id), "A click opens the connection itself")
        #expect(app.branches.reduce(0) { $0 + $1.connections } == 3)
        #expect(home.lines[1].branches.count == 1 && home.lines[2].branches.isEmpty, "macOS stays one line")
        #expect(home.rows.count == 4 && Set(home.rows.map(\.id)).count == 4)

        // The page of the app has the same lines under the same IDs, and the rest of the board is what it was.
        let page = board(flows, scope: .app(app.app.id))
        #expect(Set(app.branches.map(\.id)).isSubset(of: page.lines.map(\.id)))
        let plain = board(flows)
        #expect(plain.lines.map(\.id) == home.lines.map(\.id) && plain.whole == home.whole && plain.total == home.total && plain.rows == plain.lines)
        #expect(branched([lookup("idle.example", answer: nil, at: 4, by: browser)]).rows.map(\.site) == [.lookups])

        let found = branched(flows, search: "birch"), pairs = board(flows, search: "birch")
        #expect(found.lines.count == 1 && Set(found.rows.map(\.id)) == Set(pairs.lines.map(\.id)), "A search finds the same, lookups too")
        #expect(found.matches == 3 && pairs.matches == 3 && branched(flows, search: "other").rows.map(\.place) == ["other.example.net"])
    }

    @Test("An app with many sites gets a few lines, and the last one stands for all the others")
    func manyBranches() throws {
        let odd = [warning(.unsignedBinary, .critical)]
        let flows = (0..<30).map { flow(to: "site\($0).example", ip: "203.0.113.\($0 + 1)", at: Double($0), in: UInt64(30 - $0) * 10_000, flags: $0 == 29 ? odd : []) }
        let app = try #require(branched(flows).lines.first), rest = try #require(app.branches.last)
        #expect(app.branches.count == LineBoard.Branching.most && app.branches.dropLast().allSatisfy { !$0.isRest })
        #expect(rest.isRest && rest.place == "23 more sites" && rest.opens == .scope(.app(app.app.id)))
        #expect(app.branches.reduce(0) { $0 + $1.bytes } == app.bytes && Set(app.branches.flatMap(\.flowIDs)) == Set(flows.map(\.id)))
        #expect(app.branches.first?.flag != nil && rest.flag == nil, "What is worth a look isn’t folded away")
        #expect(branched(Array(flows.prefix(8))).rows.count == 8 && branched(Array(flows.prefix(9))).rows.last?.place == "2 more sites")
    }

    @Test("A site keeps its place when another one overtakes it")
    func branchesStay() throws {
        let first = [flow(at: 1, in: 9_000), flow(to: "other.example.net", at: 2, in: 5_000)]
        let before = try #require(branched(first).lines.first)
        let shown = [before.id: before.branches.map(\.id)]
        let later = first + [flow(to: "other.example.net", at: 3, in: 900_000), flow(to: "third.example.org", at: 4, in: 9_000_000)]
        let after = try #require(branched(later, by: .init(shown: shown)).lines.first)
        #expect(after.branches.map(\.id).prefix(2) == before.branches.map(\.id).prefix(2) && after.branches.last?.place == "third.example.org")
        #expect(branched(later).lines[0].branches.map(\.place).first == "third.example.org", "A new question has a new order")
        let full = try #require(branched(later, by: .init(limit: 3, shown: shown)).lines.first)
        #expect(full.branches.count == 3 && Array(full.branches.map(\.id).prefix(2)) == shown[before.id])
    }

    @Test("What needs the reader comes first, the worst before the rest, and then whoever moved the most")
    func urgentFirst() throws {
        let odd = [warning(.beaconing)], worst = [warning(.unsignedBinary, .critical)]
        let service = program("timed", "/usr/libexec/timed", signing: .apple)
        let flows = [
            flow(at: 1, in: 9_000_000), flow(to: "small.example.net", at: 2, in: 10, flags: odd), flow(to: "worst.example.org", at: 3, in: 5, flags: worst),
            flow(to: "big.invalid", at: 4, in: 50_000_000), flow(tool, at: 5, in: 90_000_000), flow(service, at: 6)
        ]
        let home = branched(flows), app = try #require(home.lines.first)
        #expect(home.lines.map(\.app.id) == [AppParty.of(browser).id, AppParty.of(tool).id, AppParty.macOS.id])
        #expect(app.branches.map(\.place) == ["worst.example.org", "small.example.net", "big.invalid", "api.example.com"])
        #expect(board(flows, scope: .app(app.app.id)).lines.map(\.id) == app.branches.map(\.id), "The page of the app has the same order")
        // macOS is the last line only while nothing is wrong with it.
        #expect(branched([flow(at: 1), flow(service, at: 2, flags: worst)]).lines.first?.id == AppParty.macOS.id)
    }

    @Test("A line that turns out to be worth a look goes to the top, but not from under the pointer")
    func urgentRises() throws {
        let before = [flow(at: 1, in: 9_000), flow(to: "other.example.net", at: 2, in: 5_000), flow(tool, at: 3, in: 900_000)]
        let first = branched(before), order = first.lines.map(\.id), browserID = AppParty.of(browser).id
        #expect(order.last == browserID)
        let shown = Dictionary(uniqueKeysWithValues: first.lines.map { ($0.id, $0.branches.map(\.id)) })
        let later = before + [flow(to: "other.example.net", at: 4, flags: [warning(.unsignedBinary, .critical)])]

        let held = branched(later, by: .init(shown: shown, raises: false)).arranged(like: order, raises: false)
        #expect(held.lines.map(\.id) == order && held.lines.last?.branches.map(\.id) == shown[browserID])
        let raised = branched(later, by: .init(shown: shown)).arranged(like: order, raises: true)
        #expect(raised.lines.first?.id == browserID && raised.lines.first?.branches.first?.place == "other.example.net")
    }

    @Test("Cutting a line keeps this app from that place, and nobody else, and from nowhere else")
    func cutting() throws {
        let helper = program("Birch Helper", "/Applications/Birch.app/Contents/Frameworks/Birch Helper.app/Contents/MacOS/Birch Helper")
        let flows = [flow(at: 1), flow(helper, at: 2), flow(to: "cdn.example.net", at: 3), flow(tool, at: 4), flow(to: nil, ip: "198.51.100.7", at: 5, organization: nil)]
        func lines(_ policy: FirewallPolicy? = nil) -> [LineBoard.Line] {
            LineBoard(flows: flows, from: t0, to: t0.addingTimeInterval(300), branching: .init(), policy: policy).rows
        }
        func own(_ line: LineBoard.Line) -> [NetworkFlow] { flows.filter { line.flowIDs.contains($0.id) } }
        let line = try #require(lines().first { $0.place == "api.example.com" && $0.app.name == "Birch" }), cut = try #require(Cut(line, flows: own(line)))
        #expect(cut.rules.count == 2 && cut.rules.allSatisfy { $0.action == .block && $0.domainPattern == "api.example.com" })
        #expect(Cut.words([cut]) == "Birch can’t reach api.example.com any more.")

        let policy = FirewallPolicy(mode: .enforceRules, rules: cut.rules)
        let kept = flows.map { policy.cuts($0, at: t0) }
        #expect(kept == [true, true, false, false, false])
        let after = lines(policy).filter(\.isCut).map(\.id), before = lines().filter(\.isCut)
        #expect(after == [line.id] && before.isEmpty)
        let watching = lines(FirewallPolicy(mode: .observeOnly, rules: cut.rules))
        #expect(watching.filter(\.isCut).isEmpty, "While Ice only watches, nothing is kept from anybody")
        let allow = FirewallRule(name: "Allow", action: .allow, domainPattern: "example.com")
        let allowed = lines(FirewallPolicy(mode: .enforceRules, rules: [allow] + cut.rules))
        #expect(allowed.filter(\.isCut).isEmpty, "The first rule that fits decides")

        let address = try #require(lines().first { $0.place == "198.51.100.7" })
        let byAddress = Cut(address, flows: own(address))
        #expect(byAddress?.rules.map(\.ipOrCIDR) == ["198.51.100.7"])
    }

    @Test("A site with several hosts is cut as a whole, and one host alone by its own name")
    func cuttingSites() throws {
        let flows = [flow(at: 1), flow(to: "cdn.example.com", at: 2, state: .active)], line = try #require(branched(flows).rows.first)
        let cut = try #require(Cut(line, flows: flows))
        #expect(cut.rules.map(\.domainPattern) == ["example.com"] && cut.place == line.place)
        #expect(Cut.words([cut]).hasSuffix("What is open already goes on."))
        let one = FirewallPolicy(mode: .enforceRules, rules: [FirewallRule(name: "One", action: .block, domainPattern: "cdn.example.com")])
        #expect(LineBoard(flows: flows, from: t0, to: t0.addingTimeInterval(300), branching: .init(), policy: one).rows.map(\.isCut) == [false], "One host is still open")
    }

    @Test("A line to one address nearby can be cut, for that address only")
    func cuttingNearby() throws {
        let flows = [flow(to: nil, ip: "192.168.1.20", at: 1), flow(to: nil, ip: "192.168.1.20", at: 2)]
        let cut = try #require(Cut(branched(flows).rows[0], flows: flows))
        #expect(cut.rules.map(\.ipOrCIDR) == ["192.168.1.20"] && cut.place == "192.168.1.20" && cut.rules[0].domainPattern == nil)
        let policy = FirewallPolicy(mode: .enforceRules, rules: cut.rules)
        #expect(policy.cuts(flows[0], at: t0) && !policy.cuts(flow(to: nil, ip: "192.168.1.21"), at: t0))
    }

    @Test("Nothing is cut where a rule wouldn’t do what the line shows")
    func cuttingNothing() throws {
        let service = program("timed", "/usr/libexec/timed", signing: .apple), nobody = program("Unknown Process", "")
        func cut(_ flows: [NetworkFlow], limit: Int = LineBoard.Branching.most) -> [Cut?] {
            branched(flows, by: .init(limit: limit)).rows.map { line in Cut(line, flows: flows.filter { line.flowIDs.contains($0.id) }) }
        }
        #expect(cut([flow(service, at: 1)]) == [nil], "macOS as a whole")
        #expect(cut([flow(nobody, at: 1)]) == [nil], "Nobody knows who it was")
        #expect(cut([lookup("idle.example", answer: nil, at: 1, by: browser)]) == [nil])
        #expect(cut([flow(to: "phone.local.", ip: "192.168.1.20", at: 1)]) == [nil], "Something nearby with a name, and its address changes")
        #expect(cut([flow(to: nil, ip: "192.168.1.20", at: 1), flow(to: nil, ip: "192.168.1.21", at: 2)]) == [nil], "Two things nearby")
        #expect(cut([flow(to: nil, ip: "127.0.0.1", at: 1)]) == [nil], "This Mac")
        #expect(cut([flow(to: nil, ip: "198.51.100.7", at: 1), flow(to: nil, ip: "198.51.100.8", at: 2)]) == [nil], "A company with several addresses has more")
        let many = (0..<4).map { flow(to: "site\($0).example", at: Double($0)) }
        #expect(cut(many, limit: 2).last == .some(nil), "The line that stands for the rest")
    }

    @Test("The list of what there is to look at shows only the sites that are")
    func flaggedBranches() {
        let odd = [warning(.unsignedBinary, .critical)]
        let flows = [flow(at: 1), flow(to: "other.example.net", at: 2, flags: odd), flow(to: "third.example.org", at: 3)]
        let list = branched(flows, filter: .flagged)
        #expect(list.rows.map(\.place) == ["other.example.net"] && list.rows[0].opens == .flow(flows[1].id))
        let known: Set<String> = [LineBoard.knownKey(app: browser.appKey, site: SiteParty.of(flows[0]).id)]
        #expect(Set(branched(flows, filter: .new, known: known).rows.map(\.place)) == ["other.example.net", "third.example.org"])
    }

    @Test("New means not seen before, and nothing is called new without a day of history")
    func newness() {
        let flows = [flow(), flow(to: "a.fresh.example", at: 4)]
        #expect(board(flows).new == 0)
        func row(_ daysAgo: Double, _ destination: String) -> HourlyRollup {
            HourlyRollup(hourBucket: Int64(t0.timeIntervalSince1970 - daysAgo * 86_400) / 3_600 * 3_600, appKey: "org.example.birch", app: AppParty(id: "/Applications/Birch.app", name: "Birch", path: "/Applications/Birch.app", isSystem: false), destination: destination, site: SiteParty.of(destination: destination), countryCode: "US", bytesIn: 1, bytesOut: 1, flowCount: 1, blockedCount: 0)
        }
        #expect(LineBoard.known(from: [row(0.5, "api.example.com")], before: t0) == nil)
        let known = LineBoard.known(from: [row(3, "www.example.com")], before: t0)
        #expect(board([flows[0]], known: known).new == 0)
        #expect(board(flows, known: known).new == 1)
    }

    @Test("New can also mean since a moment that was marked")
    func marks() {
        let mark = SessionDiffEngine.captureSnapshot(name: "Before", from: [flow(), flow(to: nil, ip: "192.168.1.9")])
        let known = LineBoard.known(from: mark)
        #expect(board([flow(at: 9), flow(to: "cdn.example.com", at: 9)], known: known).new == 0)
        #expect(board([flow(to: "a.fresh.example", at: 9)], known: known).new == 1)
        #expect(board([flow(tool, at: 9)], known: known).new == 1)
        // The same bare address, whoever its owner is said to be.
        let address = LineBoard.known(from: SessionDiffEngine.captureSnapshot(name: "Then", from: [flow(to: nil, organization: "Old Name")]))
        #expect(board([flow(to: nil, at: 9, organization: "New Name")], known: address).new == 0)
    }

    @Test("Search matches either end, and every word counts")
    func search() {
        let flows = [flow(), flow(tool, to: "cdn.example.net", at: 5)]
        #expect(board(flows, search: "example").lines.count == 2)
        #expect(board(flows, search: "fetch example").lines.map(\.host) == ["cdn.example.net"])
        #expect(board(flows, search: "birch 443").lines.count == 1)
        #expect(board(flows, search: "nothing like it").lines.isEmpty)
        // The lookup is a stop on the connection it led to, not a second answer. One that led nowhere stands alone.
        let asked = [lookup("api.example.com", answer: "203.0.113.9", at: 0), lookup("gone.example.org", answer: nil, at: 1)]
        #expect(board(flows + asked, search: "api").lines.map(\.app.name) == ["Birch"])
        #expect(board(flows + asked, search: "gone").lines.map(\.app.name) == ["mDNSResponder"])
    }

    @Test("Bytes land on the line where they moved")
    func waveform() {
        var activity = FlowActivity()
        activity.record(at: 0, bytesOut: 5_000, bytesIn: 0)
        activity.record(at: 150, bytesOut: 0, bytesIn: 900_000)
        let bars = board([flow(lasting: 200, activity: activity)]).lines[0].bars
        #expect(bars.count == LineBoard.barCount)
        #expect(bars[0].out > 0 && bars[0].in == 0)
        #expect(bars[45].in > bars[0].out)
        #expect(bars.filter { $0 != .empty }.count == 2)
    }

    @Test("The line for a whole page adds up")
    func whole() {
        let flows = [flow(), flow(to: "cdn.example.net", at: 5), flow(tool, at: 7), lookup("api.example.com", answer: nil, at: 1)]
        let whole = board(flows).whole
        #expect(whole.apps == 3 && whole.sites == 2 && whole.connections == 4)
        #expect(whole.bytes == flows.reduce(0) { $0 + $1.totalBytes })
        #expect(LineBoard.empty.whole.connections == 0)
    }

    @Test("Time moving on isn’t mistaken for another question")
    func barsKeepTheirPlaceInTime() {
        let now = BarAxis(start: t0, width: 10.0 / 3)
        func after(_ seconds: Double, width: Double = 10.0 / 3) -> BarAxis.Move? { BarAxis(start: t0.addingTimeInterval(seconds), width: width).move(since: now) }
        #expect(after(0)?.isStill(over: 90) == true)
        #expect(after(10.0 / 3)?.isStill(over: 90) == false)
        #expect(abs((after(10)?.before(4) ?? 0) - 7) < 0.001)
        // An hour instead of five minutes, an earlier time, or so much later that nothing is left of what was there.
        #expect(after(0, width: 40) == nil)
        #expect(after(-10) == nil)
        #expect(after(300) == nil)
        // The same start and more time for each bar: what stands at 40 now stood at 60, where its moment was.
        #expect(abs((after(0, width: 5)?.before(40) ?? 0) - 60) < 0.001)
        #expect(BarAxis(start: .distantPast, width: 1 / 90).move(since: now) == nil)
        #expect(now.move(since: BarAxis(start: .distantFuture, width: 10.0 / 3)) == nil)
        #expect(now.move(since: BarAxis(start: t0, width: 0)) == nil)
    }

    @Test("The bars of a connection move with their moments as it goes on")
    func barsOfAConnectionAreSqueezed() throws {
        var activity = FlowActivity()
        activity.record(at: 8, bytesOut: 5_000, bytesIn: 0)
        var open = flow(lasting: 0, activity: activity)
        open.state = .active
        func bar(at seconds: Double) throws -> (place: Int, axis: BarAxis) {
            let now = t0.addingTimeInterval(seconds)
            return (try #require(LineBar.bars(of: open, count: 64, now: now).firstIndex { $0 != .empty }), LineBar.axis(of: open, count: 64, now: now))
        }
        let earlier = try bar(at: 10), later = try bar(at: 16)
        #expect(earlier.place == 51 && later.place == 32)
        let move = try #require(later.axis.move(since: earlier.axis))
        #expect(Int(move.before(Double(later.place) + 0.1)) == earlier.place)
    }

    @Test("Each step of the clock moves the lines of a board by one bar, and nothing else")
    func boardsMoveByWholeBars() throws {
        var activity = FlowActivity()
        // Never on the edge between two bars, where rounding decides.
        for second in stride(from: 1.77, to: 200, by: 13) { activity.record(at: second, bytesOut: UInt64(second * 900), bytesIn: 40) }
        let flows = [flow(lasting: 200, activity: activity)], step = 10.0 / 3
        func board(_ steps: Int) -> LineBoard {
            let start = Date(timeIntervalSinceReferenceDate: ((t0.timeIntervalSinceReferenceDate / step).rounded(.down) + Double(steps)) * step)
            return LineBoard(flows: flows, from: start, to: start.addingTimeInterval(300))
        }
        let before = board(0), after = board(1)
        #expect(after.axis.move(since: before.axis)?.before(0).rounded() == 1)
        #expect(Array(before.lines[0].bars.dropFirst()) == Array(after.lines[0].bars.dropLast()))

        // The same for the menu, where three are drawn as one: whole groups move, and only when a group is over.
        for steps in 0..<12 {
            let a = board(steps), b = board(steps + 1)
            let one = LineBar.joined(a.lines[0].bars, on: a.axis, by: 3), two = LineBar.joined(b.lines[0].bars, on: b.axis, by: 3)
            #expect(one.bars.count == 30 && two.bars.count == 30)
            let moved = try #require(two.axis.move(since: one.axis)).before(0)
            #expect(abs(moved) < 0.001 || abs(moved - 1) < 0.001)
            // The newest one may still have grown.
            #expect(Array(one.bars.dropFirst(Int(moved.rounded())).dropLast()) == Array(two.bars.prefix(29 - Int(moved.rounded()))))
        }
    }

    @Test("Bars glide on with the clock, and the next one begins without a jump")
    func barsDrift() {
        let step = 10.0 / 3, count = 90
        let now = Date(timeIntervalSinceReferenceDate: 790_000_001.3), end = BarAxis.end(of: now, step: step)
        #expect(end >= now && end.timeIntervalSince(now) < step)
        let axis = BarAxis(start: end.addingTimeInterval(-step * Double(count)), width: step, isClock: true)
        let next = BarAxis(start: axis.start.addingTimeInterval(step), width: step, isClock: true)
        #expect(abs(axis.drift(at: end.addingTimeInterval(-step), over: count)) < 0.001)
        #expect(abs(axis.drift(at: end.addingTimeInterval(-step / 2), over: count) - 0.5) < 0.001)
        // One bar further with the next axis is the same place, also when that one comes a little late.
        for late in [0.0, 0.4, 1.1] {
            let date = end.addingTimeInterval(late)
            #expect(abs(axis.drift(at: date, over: count) - 1 - next.drift(at: date, over: count)) < 0.001)
        }
        #expect(axis.drift(at: .distantFuture, over: count) == 2 && axis.drift(at: .distantPast, over: count) == 0)
        // Those that end now, or a while ago, stay where they are.
        #expect(BarAxis(start: axis.start, width: step).drift(at: end, over: count) == 0)
        #expect(BarAxis(start: .distantPast, width: 0, isClock: true).drift(at: now, over: 0).isFinite)
        #expect(LineBar.joined(Array(repeating: .empty, count: count), on: axis, by: 3).axis.isClock)
    }

    @Test("Bars are joined however few there are")
    func joinsFewBars() {
        let axis = BarAxis(start: t0, width: 1), bar = LineBar(out: 1, in: 0)
        #expect(LineBar.joined([], on: axis, by: 3).bars.isEmpty)
        #expect(LineBar.joined([bar, bar], on: axis, by: 3).bars.count == 2)
        #expect(LineBar.joined(Array(repeating: bar, count: 3), on: axis, by: 3).bars == [bar])
        #expect(LineBar.joined([bar], on: BarAxis(start: .distantPast, width: 0), by: 1).bars == [bar])
        #expect(LineBar.joined([bar, bar], on: BarAxis(start: .distantPast, width: 0), by: 2).bars.count == 1)
    }

    @Test("One connection’s own waveform runs from its start to its end")
    func ownWaveform() {
        var activity = FlowActivity()
        activity.record(at: 0, bytesOut: 5_000, bytesIn: 0)
        activity.record(at: 10, bytesOut: 0, bytesIn: 5_000)
        let bars = LineBar.bars(of: flow(lasting: 10, activity: activity), count: 20, now: t0)
        #expect(bars[0].out > 0 && bars[19].in > 0)
        let old = LineBar.bars(of: flow(), count: 21, now: t0)
        #expect(old.filter { $0 != .empty }.count == 1 && old[10] != .empty)
        #expect(LineBar.bars(of: flow(out: 0, in: 0), count: 0, now: t0) == [.empty])
    }

    @Test("Nothing to show is an empty board, not a crash")
    func empty() {
        #expect(board([]).lines.isEmpty)
        #expect(board([flow(at: -900, lasting: 1)]).lines.isEmpty)
    }

    @Test("Stepping goes through the same two ends in order")
    func siblings() {
        let first = flow(at: 1), second = flow(to: "cdn.example.com", at: 2), third = flow(at: 3)
        let flows = [third, flow(tool, at: 2), first, second, flow(to: "x.example.net")]
        #expect(LineBoard.siblings(of: second, in: flows).map(\.id) == [first.id, second.id, third.id])
    }
}

@Suite("What becomes a notification")
struct NoticeTests {
    private let updater = program("updater", "/private/tmp/updater", signing: .unsigned)

    /// Goes through the whole way, as the app does when the time has come.
    private func tell(_ queue: inout NoticeQueue) -> NoticeQueue.Message? { queue.due.flatMap { queue.take(now: $0) } }

    @Test("A finding is told once, however many connections it comes back with")
    func once() throws {
        var queue = NoticeQueue(level: .everything)
        for second in 0..<600 { queue.add([warning(.beaconing)], of: flow(at: Double(second)), now: t0.addingTimeInterval(Double(second) / 1_000)) }
        let message = try #require(tell(&queue))
        #expect(message.title == "Calls on a fixed schedule")
        #expect(message.subtitle == "Birch, to api.example.com")
        #expect(message.kind == .beaconing && message.flowID != nil && !message.isSerious)
        #expect(queue.due == nil)

        for day in 0..<7 { queue.add([warning(.beaconing)], of: flow(), now: t0.addingTimeInterval(Double(day) * 86_400)) }
        #expect(queue.due == nil, "Not news for a week")
        queue.add([warning(.beaconing)], of: flow(), now: t0.addingTimeInterval(7 * 86_400 + 10))
        #expect(queue.due != nil)
    }

    @Test("Something serious is news again after a day, and at once when a warning turned serious")
    func serious() {
        var queue = NoticeQueue(level: .everything)
        queue.add([warning(.rawIPWithoutDNS)], of: flow(), now: t0)
        #expect(tell(&queue)?.isSerious == false)
        queue.add([warning(.rawIPWithoutDNS, .critical)], of: flow(), now: t0.addingTimeInterval(60))
        #expect(tell(&queue)?.isSerious == true)
        queue.add([warning(.rawIPWithoutDNS, .critical)], of: flow(), now: t0.addingTimeInterval(80_000))
        #expect(queue.due == nil)
        queue.add([warning(.rawIPWithoutDNS, .critical)], of: flow(), now: t0.addingTimeInterval(86_600))
        #expect(queue.due != nil)
    }

    @Test("Another harmful site is news, but the same program somewhere else isn’t")
    func places() {
        var queue = NoticeQueue(level: .everything)
        queue.add([warning(.knownMalicious, .critical)], of: flow(to: "bad.example.com"), now: t0)
        #expect(tell(&queue) != nil)
        queue.add([warning(.knownMalicious, .critical)], of: flow(to: "worse.example.org"), now: t0)
        #expect(tell(&queue)?.subtitle == "Birch, to worse.example.org")

        queue.add([warning(.suspiciousExecutionPath, .critical)], of: flow(updater, to: "one.example.com"), now: t0)
        #expect(tell(&queue)?.subtitle == "updater")
        queue.add([warning(.suspiciousExecutionPath, .critical)], of: flow(updater, to: "two.example.org"), now: t0)
        #expect(queue.due == nil)
    }

    @Test("What comes together is told together, the worst first and each app once")
    func together() throws {
        var queue = NoticeQueue(level: .everything)
        for index in 0..<5 {
            queue.add([warning(.beaconing)], of: flow(program("tool-\(index)", "/opt/tool-\(index)"), at: Double(index)), now: t0.addingTimeInterval(Double(index) / 10))
        }
        queue.add([warning(.unsignedBinary, .critical), warning(.beaconing)], of: flow(updater, at: -50), now: t0.addingTimeInterval(1))
        let message = try #require(tell(&queue))
        #expect(message.title == "6 apps to look at")
        #expect(message.body == """
            updater: Not signed by anyone
            tool-0: Calls on a fixed schedule
            tool-1: Calls on a fixed schedule
            And 3 more
            """)
        #expect(message.isSerious && message.flowID == nil && message.kind == nil)
        #expect(message.since == t0.addingTimeInterval(-50), "The list has to reach back to the first of them")
        #expect(queue.told.count == 7, "What wasn’t the worst is told as well, or it would come up a minute later")
    }

    @Test("A lookup isn’t told next to the connection it led to, only when there is none")
    func lookups() throws {
        var queue = NoticeQueue(level: .everything), asked = lookup("api.example.com", answer: "203.0.113.9", at: 0)
        asked.anomalies = [warning(.dnsTunneling)]
        queue.add(asked.anomalies, of: asked, now: t0)
        queue.add([warning(.dnsTunneling)], of: flow(at: 1), now: t0.addingTimeInterval(1))
        #expect(try #require(tell(&queue)).subtitle.hasPrefix("Birch"))
        #expect(queue.due == nil)

        queue = NoticeQueue(level: .everything)
        queue.add(asked.anomalies, of: asked, now: t0)
        #expect(tell(&queue) != nil)
    }

    @Test("Two seconds to gather, then at most one notification a minute")
    func pause() throws {
        var queue = NoticeQueue(level: .everything)
        #expect(queue.due == nil)
        queue.add([warning(.beaconing)], of: flow(), now: t0)
        #expect(queue.due == t0.addingTimeInterval(2))
        _ = queue.take(now: t0.addingTimeInterval(2))
        queue.add([warning(.dnsTunneling)], of: flow(), now: t0.addingTimeInterval(5))
        queue.add([warning(.vpnBypassLeak)], of: flow(), now: t0.addingTimeInterval(30))
        #expect(queue.due == t0.addingTimeInterval(62))
        _ = queue.take(now: t0.addingTimeInterval(62))
        queue.add([warning(.suspiciousDGA)], of: flow(), now: t0.addingTimeInterval(500))
        #expect(queue.due == t0.addingTimeInterval(502))
    }

    @Test("Nobody hears about what they didn’t ask for, or said is fine")
    func wishes() {
        var queue = NoticeQueue(level: .nothing)
        queue.add([warning(.knownMalicious, .critical)], of: flow(), now: t0)
        #expect(queue.due == nil)
        queue.level = .serious
        queue.add([warning(.beaconing)], of: flow(), now: t0)
        #expect(queue.due == nil)
        queue.level = .everything
        queue.add([warning(.beaconing)], of: flow(), now: t0)
        queue.level = .serious
        #expect(queue.due == nil, "It was waiting, and isn’t wanted any more")

        queue.level = .everything
        queue.add([warning(.beaconing)], of: flow(), now: t0)
        #expect(queue.drop(app: "org.example.birch", kind: .beaconing).isEmpty)
        #expect(queue.due == nil)
        queue.add([warning(.dnsTunneling)], of: flow(), now: t0)
        let id = tell(&queue)?.id
        #expect(queue.drop(app: "org.example.birch", kind: .dnsTunneling) == [id])
    }

    @Test("What was told is still known after a launch, and gone with the record")
    func memory() throws {
        var first = NoticeQueue(level: .everything)
        first.add([warning(.beaconing)], of: flow(), now: t0)
        _ = tell(&first)
        let saved = try JSONDecoder().decode([NoticeQueue.Finding: Date].self, from: JSONEncoder().encode(first.told))

        var second = NoticeQueue(level: .everything)
        second.remember(saved, now: t0.addingTimeInterval(60))
        second.add([warning(.beaconing)], of: flow(), now: t0.addingTimeInterval(60))
        #expect(second.due == nil)
        second.forget()
        second.add([warning(.beaconing)], of: flow(), now: t0.addingTimeInterval(60))
        #expect(second.due != nil)
    }

    @Test("However many findings there are, it keeps few of them")
    func limits() {
        var queue = NoticeQueue(level: .everything)
        for index in 0..<20_000 {
            queue.add([warning(.freshlyDroppedBinary)], of: flow(program("p\(index)", "/tmp/p\(index)")), now: t0.addingTimeInterval(Double(index)))
            if index % 50 == 0 { _ = queue.take(now: t0.addingTimeInterval(Double(index))) }
        }
        #expect(queue.told.count <= NoticeQueue.mostTold)
        #expect(queue.take(now: t0.addingTimeInterval(20_001)) != nil)
        // Nothing takes them for as long as macOS isn’t asked, or doesn’t allow it.
        for index in 0..<1_000 { queue.add([warning(.freshlyDroppedBinary)], of: flow(program("q\(index)", "/tmp/q\(index)")), now: t0.addingTimeInterval(20_100)) }
        #expect(queue.take(now: t0.addingTimeInterval(20_200))?.title == "\(NoticeQueue.mostWaiting) apps to look at")
    }

    @Test("A clock that was set back silences nothing")
    func clock() {
        var queue = NoticeQueue(level: .everything)
        queue.add([warning(.beaconing)], of: flow(), now: t0)
        _ = tell(&queue)
        queue.add([warning(.beaconing)], of: flow(), now: t0.addingTimeInterval(-86_400 * 30))
        #expect(queue.due != nil)
    }
}

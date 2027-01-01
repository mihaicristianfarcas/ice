import Foundation
import Synchronization

/// Decides about every connection on this Mac, and says what happened to it.
///
/// It knows nothing about the system's filter API: the extension asks it, and passes the answers on. So all of it can be
/// tested without installing anything. What it promises:
///
/// - While only watching, no connection is ever dropped, paused or held back.
/// - While rules are enforced, a connection is checked when it opens, and again as soon as it says which name it wants.
///   Its first bytes stay here until that name is known, however small the pieces they come in.
/// - A question to the reader ends by itself. Without an answer the connection goes on, but the rules still count.
/// - Nothing is remembered for longer than the connection lasts.
public final class FlowFilter: Sendable {
    public typealias Instant = ContinuousClock.Instant

    // MARK: What it is asked, and what it answers

    /// A connection that is about to open.
    public struct Opening: Sendable {
        public var id: UUID
        public var direction: FlowDirection
        public var transport: TransportProtocol
        public var localHost: String
        public var localPort: UInt16
        public var remoteHost: String
        public var remotePort: UInt16
        /// The name the app gave the system, when it gave one.
        public var hostname: String?
        public var process: ProcessSnapshot

        public init(
            id: UUID,
            direction: FlowDirection,
            transport: TransportProtocol,
            localHost: String = "",
            localPort: UInt16 = 0,
            remoteHost: String,
            remotePort: UInt16,
            hostname: String? = nil,
            process: ProcessSnapshot
        ) {
            self.id = id
            self.direction = direction
            self.transport = transport
            self.localHost = localHost
            self.localPort = localPort
            self.remoteHost = remoteHost
            self.remotePort = remotePort
            self.hostname = hostname
            self.process = process
        }
    }

    /// An address and a port on this Mac.
    public typealias Place = (host: String, port: UInt16)

    public enum OpenVerdict: Equatable, Sendable {
        case allow
        case drop
        /// Nothing moves until `resume` is called for it.
        case pause
        /// Shows the first bytes in this direction. Everything in the other one passes.
        case look(FlowDirection, upTo: Int)
        /// Shows the first bytes in both directions (used on TCP port 53: inbound DNS answers pass immediately while
        /// outbound bytes are checked for tunneled TLS SNI or HTTP Host).
        case lookBoth(inbound: Int, outbound: Int)
    }

    public enum DataVerdict: Equatable, Sendable {
        /// Passes everything from here on. `often` is how often the system should report the bytes that moved.
        case allow(often: Bool)
        case drop
        /// Lets `pass` of the shown bytes go, and asks to see up to `peek` more after them.
        case more(pass: Int, peek: Int)
    }

    /// Where the answers that nobody asked for go. None of these is called while the filter holds its lock.
    public struct Outlet: Sendable {
        public var event: @Sendable (FlowEvent) -> Void
        public var ask: @Sendable (PendingConnectionPrompt) -> Void
        public var resume: @Sendable (UUID, OpenVerdict) -> Void
        /// Lets go of first bytes that were held back.
        public var letGo: @Sendable (UUID, DataVerdict) -> Void
        /// Asks for a call of ``wake(at:)`` at this time. It replaces an earlier request.
        public var wakeAt: @Sendable (Instant) -> Void

        public init(
            event: @escaping @Sendable (FlowEvent) -> Void,
            ask: @escaping @Sendable (PendingConnectionPrompt) -> Void = { _ in },
            resume: @escaping @Sendable (UUID, OpenVerdict) -> Void = { _, _ in },
            letGo: @escaping @Sendable (UUID, DataVerdict) -> Void = { _, _ in },
            wakeAt: @escaping @Sendable (Instant) -> Void = { _ in }
        ) {
            self.event = event
            self.ask = ask
            self.resume = resume
            self.letGo = letGo
            self.wakeAt = wakeAt
        }
    }

    public struct Rules: Sendable {
        public var firewall: FirewallPolicy
        public var capturesPlainHTTP: Bool
        public var looksIntoQUIC: Bool
        /// What Ice reads along with, while it can.
        public var reads: DeepInspectPolicy?

        public init(
            firewall: FirewallPolicy = FirewallPolicy(), capturesPlainHTTP: Bool = true, looksIntoQUIC: Bool = false, reads: DeepInspectPolicy? = nil
        ) {
            self.firewall = firewall
            self.capturesPlainHTTP = capturesPlainHTTP
            self.looksIntoQUIC = looksIntoQUIC
            self.reads = reads
        }

        var isEnforcing: Bool { firewall.mode != .observeOnly }
    }

    // MARK: Limits

    /// How long the reader has to answer.
    static let answerTime = Duration.seconds(8)
    /// How long an answer holds for the same app, place and port.
    static let answerHolds = Duration.seconds(300)
    /// The system has to take note of the pause first. Resuming earlier than this would leave the connection paused for good.
    static let shortestPause = Duration.milliseconds(250)
    /// A connection that hasn't sent anything by now most likely never opened, and the system doesn't say so.
    static let silence = Duration.seconds(15)
    /// How long first bytes are held back. Held bytes fill the app's send buffer, and every write takes a whole buffer of
    /// the kernel, however small it is: after about 250 of them the app can't send the rest, and both sides would wait forever.
    ///
    /// No server gets a complete greeting for a blocked name however short this is, because the rules are asked before the
    /// last piece leaves. So it's no longer than what nobody notices.
    static let longestHold = Duration.milliseconds(250)
    static let firstLook = 4_096
    /// How long to wait for the part that reads along to take a connection over. macOS shows it to both at the same time.
    static let takeoverTime = Duration.seconds(3)
    static let largestDatagram = 1_500
    static let mostDatagrams = 4

    // MARK: State

    private enum Stage {
        /// Its first bytes are awaited, since then.
        case waiting(Instant)
        /// `heldSince` is nil when the bytes read so far were let go.
        case reading(OpeningReader, heldSince: Instant?)
        case readingQUIC(QUICHelloReader, datagrams: Int)
        /// It passes, and the system reports how much.
        case settled
    }

    /// Who tells the app about a connection. One that Ice reads along with passes here, too, but the part that reads it
    /// reports it. If both did, everything on it would count twice.
    private enum Voice {
        case speaks
        /// The other one may be about to. Until that is clear, what there is to say is kept. Without a time, the other one
        /// has it, and says so when it has reached the server or given up.
        case waits([FlowEvent], until: Instant?)
        case silent
    }

    private struct Tracked {
        var opening: Opening
        var stage: Stage
        /// Inbound TCP DNS answer bytes assembled independently of outbound SNI/Host peeking on TCP port 53.
        var dnsAnswer = Data()
        /// True once either direction returned `.allow(shouldReport: true)`, meaning macOS will send `flowClosed`.
        var hasSettled = false
        /// Its first bytes are, or were, shown to Ice.
        var isLookedAt = true
        var voice = Voice.speaks
        var bytesOut: UInt64 = 0
        var bytesIn: UInt64 = 0

        /// Bytes that nobody has been told about.
        mutating func note(out: UInt64, in incoming: UInt64) -> (out: UInt64, in: UInt64) {
            let new = (out: out > bytesOut ? out - bytesOut : 0, in: incoming > bytesIn ? incoming - bytesIn : 0)
            bytesOut += new.out
            bytesIn += new.in
            return new
        }
    }

    private struct Paused {
        let opening: Opening
        let answerKey: String
        let since: Instant
        var until: Instant
    }

    private struct State {
        var rules = Rules()
        var isAnybodyThere = false
        /// The limit is only there in case the system ever forgets to say that a connection closed.
        var tracked = RecentTable<UUID, Tracked>(limit: 32_768)
        /// Those for which something is due: the first bytes don't come, or were held back.
        var waiting: Set<UUID> = []
        /// Those that the part that reads along is about to report.
        var expected: Set<UUID> = []
        /// While what was kept about a connection is being told, whatever comes in on another thread waits here for its turn.
        var telling: [UUID: [FlowEvent]] = [:]
        var paused: [UUID: Paused] = [:]
        var answered = RecentTable<String, Instant>(limit: 1_024)
        var nextWake: Instant?
        var blocked = 0
        var isStopped = false

        /// Nothing is due for it any more.
        mutating func forget(_ id: UUID) {
            waiting.remove(id)
            expected.remove(id)
        }

        /// Returns false when these have to wait for others about the same connection.
        mutating func canTell(_ id: UUID, _ events: [FlowEvent]) -> Bool {
            guard telling[id] != nil else { return true }
            telling[id]? += events
            return false
        }
    }

    private let state = Mutex(State())
    private let outlet: Outlet
    private let checkSigning: @Sendable (ProcessSnapshot) -> CodeSigningInfo
    public let names: DNSCache

    public init(
        names: DNSCache = DNSCache(),
        checkSigning: @escaping @Sendable (ProcessSnapshot) -> CodeSigningInfo = { ProcessProvenance.shared.checkedSigning(of: $0) },
        outlet: Outlet
    ) {
        self.names = names
        self.checkSigning = checkSigning
        self.outlet = outlet
    }

    public var openConnections: Int { state.withLock { $0.tracked.count } }
    public var blockedConnections: Int { state.withLock { $0.blocked } }

    // MARK: Opening

    public func open(_ opening: Opening, at now: Instant = .now) -> OpenVerdict {
        let (rules, isAnybodyThere) = state.withLock { ($0.rules, $0.isAnybodyThere) }
        let lookup = names.lookup(forIP: opening.remoteHost, appKey: opening.process.appKey)
        let domain = opening.hostname ?? lookup?.domain
        let flow = Self.flow(for: opening, domain: domain, aliases: lookup?.cnameChain)

        if rules.isEnforcing {
            let decision = decide(rules.firewall, opening, domain: domain)
            if decision.shouldDrop {
                block(flow, by: decision.matchedRuleName)
                return .drop
            }
            // Only an outgoing connection to somewhere outside is worth a question, and only while someone can answer it.
            // Everything else may depend on being quick: calls, games, the local network.
            let hasRule = decision.matchedRuleID != nil || decision.matchedThreatCategory != nil
            if rules.firewall.mode == .askOnUnknown, !hasRule, isAnybodyThere,
               opening.direction == .outbound, opening.transport == .tcp,
               !AnomalyDetector.isPrivateOrLocalIP(opening.remoteHost),
               ask(about: opening, domain: domain, flow: flow, at: now) {
                return .pause
            }
        }

        // Opt-in HTTP/3 fallback: when Deep Inspect is actively targeting this app/domain with HTTP/3 fallback enabled
        // and the destination domain is already known (and not bypassed), drop UDP/443 so the client switches to TCP HTTP/2.
        if opening.direction == .outbound, opening.transport == .udp, opening.remotePort == 443,
           let domain, !domain.isEmpty,
           !AnomalyDetector.isPrivateOrLocalIP(opening.remoteHost),
           rules.reads?.shouldFallbackHTTP3(
               bundleID: opening.process.bundleIdentifier,
               executablePath: opening.process.executablePath,
               domain: domain
           ) == true {
            block(flow, by: Self.http3FallbackReason, countsAsFirewallBlock: false)
            return .drop
        }

        let verdict = firstVerdict(for: opening, domain: domain, rules: rules)
        track(opening, as: verdict, flow, rules: rules, at: now)
        return verdict
    }

    /// Label recorded when opt-in HTTP/3 fallback switches a targeted app/domain from QUIC to TCP HTTP/2 for reading.
    public static let http3FallbackReason = "Switched from HTTP/3 for reading"

    /// What to look at first. Incoming connections, calls, games and everything else that isn't a web request or a lookup pass at once.
    private func firstVerdict(for opening: Opening, domain: String?, rules: Rules) -> OpenVerdict {
        guard opening.direction == .outbound else { return .allow }
        switch opening.transport {
        case .udp where opening.remotePort == 53:
            return .look(.inbound, upTo: Self.firstLook)
        case .tcp where opening.remotePort == 53:
            return .lookBoth(inbound: Self.firstLook, outbound: Self.firstLook)
        case .tcp:
            return .look(.outbound, upTo: Self.firstLook)
        case .udp where opening.remotePort == 443 && (
            rules.looksIntoQUIC || FirewallRuleEngine.isKeptFromASite(policy: rules.firewall, process: opening.process) || (
                !AnomalyDetector.isPrivateOrLocalIP(opening.remoteHost)
                && rules.reads?.isDomainBypassed(domain) != true
                && rules.reads?.mayFallbackHTTP3(
                    bundleID: opening.process.bundleIdentifier,
                    executablePath: opening.process.executablePath
                ) == true
            )
        ):
            return .look(.outbound, upTo: Self.largestDatagram)
        case .udp, .other:
            return .allow
        }
    }

    private func track(_ opening: Opening, as verdict: OpenVerdict, _ flow: NetworkFlow, rules: Rules, at now: Instant) {
        // What stays on this Mac is never read along with.
        let isExpected = opening.direction == .outbound && opening.transport == .tcp && rules.reads?.shouldInspect(
            bundleID: opening.process.bundleIdentifier, executablePath: opening.process.executablePath,
            domain: flow.resolvedDomain, remotePort: opening.remotePort
        ) == true && !opening.remoteHost.hasPrefix("127.") && opening.remoteHost != "::1"
        let looksAtBytes: Bool = switch verdict {
        case .look, .lookBoth: true
        case .allow, .drop, .pause: false
        }
        let (isKept, wake): (Bool, Instant?) = state.withLock { s in
            guard !s.isStopped else { return (false, nil) }
            guard looksAtBytes else {
                s.tracked[opening.id] = Tracked(opening: opening, stage: .settled, hasSettled: true, isLookedAt: false)
                return (false, nil)
            }
            var new = Tracked(opening: opening, stage: .waiting(now))
            if isExpected {
                new.voice = .waits([.flowStarted(flow)], until: now + Self.takeoverTime)
                s.expected.insert(opening.id)
            }
            s.tracked[opening.id] = new
            s.waiting.insert(opening.id)
            return (isExpected, Self.wakeNeeded(&s, at: now + (isExpected ? Self.takeoverTime : Self.silence)))
        }
        if let wake { outlet.wakeAt(wake) }
        if !isKept { outlet.event(.flowStarted(flow)) }
    }

    /// Tells the app something about a connection, if that is up to the filter.
    private func say(_ id: UUID, _ event: FlowEvent) {
        let isUpToUs = state.withLock { s in
            switch s.tracked[id]?.voice {
            case .speaks, nil: return s.canTell(id, [event])
            case .silent: return false
            case .waits(let events, let until):
                s.tracked[id]?.voice = .waits(events + [event], until: until)
                return false
            }
        }
        if isUpToUs { outlet.event(event) }
    }

    /// The last words about a connection that isn't tracked any more.
    private func sayAtLast(_ id: UUID, _ voice: Voice, _ last: [FlowEvent]) {
        let events: [FlowEvent] = switch voice {
        case .speaks: last
        case .waits(let kept, _): kept + last
        case .silent: []
        }
        if state.withLock({ $0.canTell(id, events) }) { events.forEach(outlet.event) }
    }

    /// Tells what was kept, and then what came in about the same connections meanwhile.
    private func tell(_ kept: [(UUID, [FlowEvent])]) {
        for (id, first) in kept {
            var events = first
            while !events.isEmpty {
                events.forEach(outlet.event)
                events = state.withLock { s in
                    let more = s.telling[id] ?? []
                    s.telling[id] = more.isEmpty ? nil : []
                    return more
                }
            }
        }
    }

    // MARK: Reading along

    /// The program behind an open connection.
    public func process(of id: UUID) -> ProcessSnapshot? { state.withLock { $0.tracked[id]?.opening.process } }

    /// The part that reads along has this connection, and is on its way to the server. However long that takes, it either
    /// reports it (`isReported`) or says that nothing came of it (`endedEarly`).
    public func isTakenOver(_ id: UUID) {
        state.withLock { s in
            guard s.expected.contains(id), case .waits(let events, _)? = s.tracked[id]?.voice else { return }
            s.tracked[id]?.voice = .waits(events, until: nil)
        }
    }

    /// The part that reads along with this connection has reported it. From here on the filter only watches over it.
    public func isReported(_ id: UUID) {
        state.withLock { s in
            if s.expected.remove(id) != nil { s.tracked[id]?.voice = .silent }
        }
    }

    // MARK: Data

    /// When a connection opens, macOS often doesn't know yet from where on this Mac, and so through which network. Guessing
    /// would be wrong on a Mac with several of them. Once something moves, it knows.
    private func learn(_ id: UUID, _ place: () -> Place?) {
        func isMissing(_ host: String) -> Bool { host.isEmpty || host == "0.0.0.0" || host == "::" }
        func isUnknown(_ s: inout State) -> Bool { s.tracked[id].map { isMissing($0.opening.localHost) } ?? false }
        guard state.withLock({ isUnknown(&$0) }), let place = place(), !isMissing(place.host) else { return }
        let isNew = state.withLock { s in
            guard isUnknown(&s) else { return false }
            s.tracked[id]?.opening.localHost = place.host
            s.tracked[id]?.opening.localPort = place.port
            return true
        }
        guard isNew else { return }
        let interface = InterfaceResolver.shared.resolve(localIP: place.host)
        say(id, .flowUpdated(FlowUpdate(
            flowID: id, localHost: place.host, localPort: place.port, interfaceName: interface?.name, isVPNInterface: interface?.isVPN
        )))
    }

    /// `offset` counts from the start of the connection. `again` describes the connection when it isn't known any more:
    /// it was silent for so long that it was given up.
    public func sent(
        _ id: UUID, _ data: Data, at offset: Int, again: () -> Opening? = { nil }, from place: () -> Place? = { nil }, now: Instant = .now
    ) -> DataVerdict {
        guard let (opening, stage, rules) = known(id, again: again, at: now) else { return .allow(often: true) }
        learn(id, place)
        let end = UInt64(offset + data.count)

        switch opening.transport {
        case .tcp:
            var reader = if case .reading(let reader, _) = stage { reader } else { OpeningReader() }
            switch reader.feed(data, at: offset) {
            case .done(let finding):
                return finish(opening, finding, rules: rules, sent: end)
            case .more(let missing):
                // Nobody reads a request that isn't recorded and has no rule to pass.
                guard rules.isEnforcing || rules.capturesPlainHTTP || data.first == 0x16 || reader.count > data.count else {
                    return finish(opening, OpeningReader.Finding(), rules: rules, sent: end)
                }
                let (isHeld, wake): (Bool, Instant?) = state.withLock { s in
                    // Bytes that were let go once aren't held again. The rules are still asked before the last ones leave.
                    let since: Instant? = switch s.tracked[id]?.stage {
                    case .reading(_, let since): since
                    default: rules.isEnforcing ? now : nil
                    }
                    s.tracked[id]?.stage = .reading(reader, heldSince: since)
                    guard let since else { s.waiting.remove(id); return (false, nil) }
                    s.waiting.insert(id)
                    return (true, Self.wakeNeeded(&s, at: since + Self.longestHold))
                }
                if let wake { outlet.wakeAt(wake) }
                // Whether held bytes are shown again or not, the reader has all of them, and `peek` counts from the first one.
                return isHeld ? .more(pass: 0, peek: reader.count + missing) : .more(pass: data.count, peek: missing)
            }

        case .udp where opening.remotePort == 443:
            var (reader, datagrams) = if case .readingQUIC(let reader, let count) = stage { (reader, count) } else { (QUICHelloReader(), 0) }
            datagrams += 1
            if reader.feed(data), datagrams < Self.mostDatagrams {
                state.withLock { s in
                    s.waiting.remove(id)
                    s.tracked[id]?.stage = .readingQUIC(reader, datagrams: datagrams)
                }
                // Half a ClientHello opens nothing, so it can go. The rules are checked before the other half does.
                return .more(pass: data.count, peek: Self.largestDatagram)
            }
            return finish(opening, OpeningReader.Finding(tls: reader.hello), rules: rules, sent: end)

        case .udp, .other:
            return finish(opening, OpeningReader.Finding(), rules: rules, sent: end)
        }
    }

    public func received(
        _ id: UUID, _ data: Data, at offset: Int, again: () -> Opening? = { nil }, from place: () -> Place? = { nil }, now: Instant = .now
    ) -> DataVerdict {
        guard let (opening, _, _) = known(id, again: again, at: now) else { return .allow(often: false) }
        learn(id, place)
        let isTCP = opening.transport == .tcp
        var answer = data
        if isTCP, opening.remotePort == 53 {
            // Over TCP an answer comes with its length in front, and that is often all that comes at first. Every piece goes
            // on at once: something else may be answering on this port, and its first two bytes aren't a length.
            let seen = state.withLock { $0.tracked[id]?.dnsAnswer ?? Data() }
            answer = seen + data.dropFirst(max(0, seen.count - offset))
            let length = answer.count < 2 ? 2 : 2 + (Int(answer[answer.startIndex]) << 8 | Int(answer[answer.startIndex + 1]))
            if offset <= seen.count, answer.count < length {
                state.withLock { s in
                    s.waiting.remove(id)
                    s.tracked[id]?.dnsAnswer = answer
                }
                return .more(pass: data.count, peek: length - answer.count)
            }
            state.withLock { $0.tracked[id]?.dnsAnswer = Data() }
        }

        var info: DNSInfo?
        if opening.remotePort == 53, let answer = DNSWireParser.parse(answer, isTCP: isTCP) {
            info = answer
            if answer.isResponse { names.record(dnsInfo: answer, appKey: opening.process.appKey) }
        }
        let new = settleInbound(id, in: UInt64(offset + data.count))
        say(id, .flowUpdated(FlowUpdate(
            flowID: id,
            bytesOutDelta: new.out,
            bytesInDelta: new.in,
            resolvedDomain: info.flatMap { $0.queryName.isEmpty ? nil : $0.queryName },
            dnsInfo: info
        )))
        return .allow(often: false)
    }

    /// The first bytes are read. This is the last moment to stop the connection.
    private func finish(_ opening: Opening, _ finding: OpeningReader.Finding, rules: Rules, sent end: UInt64) -> DataVerdict {
        let host = finding.host
        let dropResult: (reason: String, isFirewallBlock: Bool)? = {
            if rules.isEnforcing, let host {
                let decision = decide(rules.firewall, opening, domain: host)
                if decision.shouldDrop { return (decision.matchedRuleName ?? "Blocked", true) }
            }
            if opening.direction == .outbound, opening.transport == .udp, opening.remotePort == 443,
               !AnomalyDetector.isPrivateOrLocalIP(opening.remoteHost),
               rules.reads?.shouldFallbackHTTP3(
                   bundleID: opening.process.bundleIdentifier,
                   executablePath: opening.process.executablePath,
                   domain: host ?? opening.hostname
               ) == true {
                return (Self.http3FallbackReason, false)
            }
            return nil
        }()

        if let dropResult {
            let voice = state.withLock { s in
                let voice = s.tracked[opening.id]?.voice ?? .speaks
                s.tracked[opening.id] = nil
                s.forget(opening.id)
                if dropResult.isFirewallBlock { s.blocked += 1 }
                return voice
            }
            let events: [FlowEvent] = [
                .flowUpdated(FlowUpdate(
                    flowID: opening.id,
                    resolvedDomain: host,
                    tlsInfo: finding.tls,
                    blockedByRuleName: dropResult.reason
                )),
                .flowClosed(FlowClose(flowID: opening.id, wasBlocked: true, blockedByRuleName: dropResult.reason))
            ]
            if case .silent = voice {
                // The other one only sees that the app went away. That it was blocked is for the filter to say.
                sayAtLast(opening.id, .speaks, [.flowStarted(Self.flow(for: opening, names: names))] + events)
            } else {
                sayAtLast(opening.id, voice, events)
            }
            return .drop
        }

        let new = settle(opening.id, out: end, in: 0)
        // For a plain request, a name that is already known is the better one: a Host header can say anything.
        let isKnown = finding.tls == nil && (opening.hostname ?? names.domain(forIP: opening.remoteHost, appKey: opening.process.appKey)) != nil
        say(opening.id, .flowUpdated(FlowUpdate(
            flowID: opening.id,
            bytesOutDelta: new.out,
            bytesInDelta: new.in,
            resolvedDomain: isKnown ? nil : host,
            tlsInfo: finding.tls
        )))
        if rules.capturesPlainHTTP, let request = finding.request {
            record(request, start: finding.start, of: opening)
        }
        return .allow(often: true)
    }

    private func record(_ request: HTTPStreamParser.Head, start: Data, of opening: Opening) {
        let body = start.dropFirst(request.length)
        let total = request.value("content-length").flatMap { Int($0) } ?? body.count
        let shown = body.prefix(max(total, 0))
        say(opening.id, .httpExchangeCaptured(flowID: opening.id, exchange: HTTPExchange(
            method: request.first.0,
            path: request.first.1,
            host: request.value("host") ?? opening.hostname ?? opening.remoteHost,
            httpVersion: request.first.2,
            requestHeaders: request.headers,
            requestBody: HTTPStreamParser.decompressIfNeeded(Data(shown), encoding: request.value("content-encoding")?.lowercased()),
            requestBodyTotalBytes: max(total, 0),
            isDecrypted: false
        )))
        say(opening.id, .payloadAppended(flowID: opening.id, chunk: PayloadChunk(isOutbound: true, data: start)))
    }

    /// Finds a connection, or takes it back in when it was given up.
    private func known(_ id: UUID, again: () -> Opening?, at now: Instant) -> (Opening, Stage, Rules)? {
        if let found = state.withLock({ s in s.tracked[id].map { ($0.opening, $0.stage, s.rules) } }) { return found }
        guard let opening = again() else { return nil }
        let lookup = names.lookup(forIP: opening.remoteHost, appKey: opening.process.appKey)
        let rules: Rules? = state.withLock { s in
            guard !s.isStopped, s.paused[id] == nil else { return nil }
            s.tracked[id] = Tracked(opening: opening, stage: .waiting(now))
            return s.rules
        }
        guard let rules else { return nil }
        outlet.event(.flowStarted(Self.flow(for: opening, domain: opening.hostname ?? lookup?.domain, aliases: lookup?.cnameChain)))
        return (opening, .waiting(now), rules)
    }

    private func settle(_ id: UUID, out: UInt64, in incoming: UInt64) -> (out: UInt64, in: UInt64) {
        state.withLock { s in
            s.waiting.remove(id)
            s.tracked[id]?.stage = .settled
            s.tracked[id]?.hasSettled = true
            return s.tracked[id]?.note(out: out, in: incoming) ?? (out, incoming)
        }
    }

    /// Marks inbound DNS peeking complete without disturbing an outbound `OpeningReader` that may still be running on TCP port 53.
    private func settleInbound(_ id: UUID, in incoming: UInt64) -> (out: UInt64, in: UInt64) {
        state.withLock { s in
            s.tracked[id]?.hasSettled = true
            if case .waiting = s.tracked[id]?.stage {
                s.waiting.remove(id)
                if s.tracked[id]?.opening.transport == .udp {
                    s.tracked[id]?.stage = .settled
                }
            }
            return s.tracked[id]?.note(out: 0, in: incoming) ?? (0, incoming)
        }
    }

    // MARK: What the system reports

    /// How many bytes have moved in all.
    public func moved(_ id: UUID, out: UInt64, in incoming: UInt64, from place: () -> Place? = { nil }) {
        learn(id, place)
        let new = state.withLock { $0.tracked[id]?.note(out: out, in: incoming) }
        guard let new, new.out > 0 || new.in > 0 else { return }
        say(id, .flowUpdated(FlowUpdate(flowID: id, bytesOutDelta: new.out, bytesInDelta: new.in)))
    }

    public func closed(_ id: UUID, out: UInt64, in incoming: UInt64, from place: () -> Place? = { nil }) {
        learn(id, place)
        let last = state.withLock { s -> (Tracked, isUncounted: Bool)? in
            s.forget(id)
            guard var last = s.tracked[id] else { return nil }
            s.tracked[id] = nil
            // When a program ends together with its connection, macOS says 0, however much it was. That shows when Ice saw
            // some of it pass, and where nothing was looked at, 0 says nothing either.
            let isUncounted = out < last.bytesOut || incoming < last.bytesIn || (out == 0 && incoming == 0 && !last.isLookedAt)
            _ = last.note(out: out, in: incoming)
            return (last, isUncounted)
        }
        guard let (last, isUncounted) = last else { return }
        sayAtLast(id, last.voice, [.flowClosed(FlowClose(
            flowID: id, totalBytesOut: last.bytesOut, totalBytesIn: last.bytesIn, isUncounted: isUncounted ? true : nil
        ))])
    }

    /// One direction ended before its first bytes were read, or the connection didn't come about, so there will be no report.
    public func endedEarly(_ id: UUID) {
        let last = state.withLock { s -> Tracked? in
            guard let last = s.tracked[id], !last.hasSettled else { return nil }
            s.forget(id)
            s.tracked[id] = nil
            return last
        }
        guard let last else { return }
        sayAtLast(id, last.voice, [.flowClosed(FlowClose(flowID: id, totalBytesOut: last.bytesOut, totalBytesIn: last.bytesIn))])
    }

    // MARK: Questions

    /// Returns false when the reader has allowed the same thing a moment ago.
    private func ask(about opening: Opening, domain: String?, flow: NetworkFlow, at now: Instant) -> Bool {
        let key = "\(opening.process.appKey)|\(domain ?? opening.remoteHost)|\(opening.remotePort)"
        let result: (isPaused: Bool, wake: Instant?) = state.withLock { s in
            if let until = s.answered[key], until > now { return (false, nil) }
            guard !s.isStopped else { return (false, nil) }
            s.paused[opening.id] = Paused(opening: opening, answerKey: key, since: now, until: now + Self.answerTime)
            return (true, Self.wakeNeeded(&s, at: now + Self.answerTime))
        }
        guard result.isPaused else { return false }
        if let wake = result.wake { outlet.wakeAt(wake) }
        outlet.ask(PendingConnectionPrompt(
            flowID: opening.id,
            process: opening.process,
            remoteHost: opening.remoteHost,
            remotePort: opening.remotePort,
            resolvedDomain: domain,
            ipIntelligence: flow.ipIntelligence,
            expiresAt: Date().addingTimeInterval(8)
        ))
        return true
    }

    public func answer(_ id: UUID, allow: Bool, at now: Instant = .now) {
        let paused = state.withLock { s -> Paused? in
            guard let paused = s.paused.removeValue(forKey: id) else { return nil }
            if allow { s.answered[paused.answerKey] = now + Self.answerHolds }
            return paused
        }
        guard let paused else { return }
        if allow {
            goOn(paused, at: now)
            // An app often opens several connections to the same place at once. One answer is enough for all of them.
            endQuestions(at: now) { $0.answerKey == paused.answerKey }
        } else {
            block(Self.flow(for: paused.opening, names: names), by: "Ask Mode (User Denied)")
            outlet.resume(id, .drop)
        }
    }

    /// Ends these questions. The connections go on if the rules let them, as they are now.
    private func endQuestions(at now: Instant, where isMeant: (Paused) -> Bool = { _ in true }) {
        let (due, wake): ([Paused], Instant?) = state.withLock { s in
            var due: [Paused] = [], next: Instant?
            for (id, paused) in s.paused where isMeant(paused) {
                let earliest = paused.since + Self.shortestPause
                if s.isStopped || earliest <= now {
                    due.append(paused)
                    s.paused[id] = nil
                } else {
                    s.paused[id]?.until = earliest
                    next = min(next ?? earliest, earliest)
                }
            }
            return (due, next.flatMap { Self.wakeNeeded(&s, at: $0) })
        }
        if let wake { outlet.wakeAt(wake) }
        for paused in due { goOn(paused, at: now) }
    }

    private func goOn(_ paused: Paused, at now: Instant) {
        let rules = state.withLock { $0.rules }
        let opening = paused.opening
        let flow = Self.flow(for: opening, names: names)
        if rules.isEnforcing {
            let decision = decide(rules.firewall, opening, domain: flow.resolvedDomain)
            if decision.shouldDrop {
                block(flow, by: decision.matchedRuleName)
                outlet.resume(opening.id, .drop)
                return
            }
        }
        let verdict = firstVerdict(for: opening, domain: flow.resolvedDomain, rules: rules)
        track(opening, as: verdict, flow, rules: rules, at: now)
        outlet.resume(opening.id, verdict)
    }

    // MARK: Changes from outside

    public func use(_ rules: Rules, at now: Instant = .now) {
        let endsQuestions = state.withLock { s in
            s.rules = rules
            return rules.firewall.mode != .askOnUnknown && !s.paused.isEmpty
        }
        if endsQuestions { endQuestions(at: now) }
    }

    /// Whether the app is there to put a question to the reader.
    public func setAnybodyThere(_ isAnybodyThere: Bool, at now: Instant = .now) {
        let endsQuestions = state.withLock { s in
            s.isAnybodyThere = isAnybodyThere
            return !isAnybodyThere && !s.paused.isEmpty
        }
        if endsQuestions { endQuestions(at: now) }
    }

    /// Ends questions that nobody answered, gives up connections that never sent anything, and lets go of bytes that were held for too long.
    public func wake(at now: Instant = .now) {
        let (expired, silent, held, kept, wake): ([Paused], [UUID], [(UUID, Int)], [(UUID, [FlowEvent])], Instant?) = state.withLock { s in
            s.nextWake = nil
            var expired: [Paused] = [], silent: [UUID] = [], held: [(UUID, Int)] = [], kept: [(UUID, [FlowEvent])] = [], next: Instant?
            for (id, paused) in s.paused {
                if paused.until <= now {
                    expired.append(paused)
                    s.paused[id] = nil
                    // A question that ran out holds as long as an answer. Otherwise a program that keeps trying would wait 8 seconds each time.
                    if paused.until - paused.since >= Self.answerTime { s.answered[paused.answerKey] = now + Self.answerHolds }
                } else {
                    next = min(next ?? paused.until, paused.until)
                }
            }
            for id in s.expected {
                guard case .waits(let events, let until)? = s.tracked[id]?.voice else { s.expected.remove(id); continue }
                guard let due = until else { continue }
                if due <= now {
                    // Nobody took it over, so it is the filter's to report after all.
                    kept.append((id, events))
                    s.telling[id] = []
                    s.tracked[id]?.voice = .speaks
                    s.expected.remove(id)
                } else {
                    next = min(next ?? due, due)
                }
            }
            for id in s.waiting {
                let due: Instant
                switch s.tracked[id]?.stage {
                case .waiting(let since):
                    due = since + Self.silence
                    // One that is read along with did open. It only has nothing to say yet.
                    if due <= now, case .speaks? = s.tracked[id]?.voice {
                        silent.append(id)
                        s.tracked[id] = nil
                    }
                case .reading(let reader, let since?):
                    due = since + Self.longestHold
                    if due <= now {
                        held.append((id, reader.count))
                        s.tracked[id]?.stage = .reading(reader, heldSince: nil)
                    }
                default:
                    due = now
                }
                if due <= now { s.waiting.remove(id) } else { next = min(next ?? due, due) }
            }
            return (expired, silent, held, kept, next.flatMap { Self.wakeNeeded(&s, at: $0) })
        }
        if let wake { outlet.wakeAt(wake) }
        for paused in expired { goOn(paused, at: now) }
        tell(kept)
        for id in silent { sayAtLast(id, .speaks, [.flowClosed(FlowClose(flowID: id))]) }
        for (id, count) in held { outlet.letGo(id, .more(pass: count, peek: Self.firstLook)) }
    }

    /// The filter was switched off. Everything goes on without it.
    public func stop() {
        let (paused, kept) = state.withLock { s in
            let paused = Array(s.paused.values)
            let kept: [(UUID, [FlowEvent])] = s.expected.compactMap { id in
                guard case .waits(let events, _)? = s.tracked[id]?.voice else { return nil }
                return (id, events)
            }
            s.paused = [:]
            s.isStopped = true
            s.tracked.removeAll()
            s.waiting = []
            s.expected = []
            s.answered.removeAll()
            s.nextWake = nil
            return (paused, kept)
        }
        tell(kept)
        for paused in paused {
            outlet.event(.flowStarted(Self.flow(for: paused.opening, names: names)))
            outlet.resume(paused.opening.id, .allow)
        }
    }

    public func start() { state.withLock { $0.isStopped = false } }

    // MARK: Helpers

    /// Only the earliest time counts. A later one is found again when that one has come.
    private static func wakeNeeded(_ s: inout State, at time: Instant) -> Instant? {
        if let next = s.nextWake, next <= time { return nil }
        s.nextWake = time
        return time
    }

    private func decide(_ policy: FirewallPolicy, _ opening: Opening, domain: String?) -> FirewallDecision {
        let signing = FirewallRuleEngine.needsCheckedSignature(policy: policy, process: opening.process)
            ? checkSigning(opening.process)
            : opening.process.codeSigning
        return FirewallRuleEngine.evaluate(
            policy: policy,
            direction: opening.direction,
            bundleID: opening.process.bundleIdentifier,
            executablePath: opening.process.executablePath,
            codeSigning: signing,
            runtimeCodeSigningValid: opening.process.runtimeCodeSigningValid,
            domain: domain,
            remoteIP: opening.remoteHost,
            remotePort: opening.remotePort,
            // Only the system's own resolver. A program that asks by itself keeps nobody else waiting.
            isSystemLookup: opening.remotePort == 53 && opening.process.actingExecutablePath == "/usr/sbin/mDNSResponder"
        )
    }

    private func block(_ flow: NetworkFlow, by rule: String?, countsAsFirewallBlock: Bool = true) {
        if countsAsFirewallBlock { state.withLock { $0.blocked += 1 } }
        var flow = flow
        flow.state = .blocked
        flow.endedAt = Date()
        flow.blockedByRuleName = rule
        outlet.event(.flowStarted(flow))
    }

    private static func flow(for opening: Opening, names: DNSCache) -> NetworkFlow {
        let lookup = names.lookup(forIP: opening.remoteHost, appKey: opening.process.appKey)
        return flow(for: opening, domain: opening.hostname ?? lookup?.domain, aliases: lookup?.cnameChain)
    }

    private static func flow(for opening: Opening, domain: String?, aliases: [String]?) -> NetworkFlow {
        let interface = InterfaceResolver.shared.resolve(localIP: opening.localHost)
        return NetworkFlow(
            id: opening.id,
            direction: opening.direction,
            transportProtocol: opening.transport,
            localHost: opening.localHost,
            localPort: opening.localPort,
            remoteHost: opening.remoteHost,
            remotePort: opening.remotePort,
            resolvedDomain: domain,
            process: opening.process,
            ipIntelligence: IPIntelligenceClassifier.classify(ip: opening.remoteHost, domain: domain),
            dnsCnameChain: aliases?.isEmpty == false ? aliases : nil,
            interfaceName: interface?.name,
            isVPNInterface: interface?.isVPN
        )
    }
}

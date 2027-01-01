import Foundation
import Network
import OSLog
import Security

/// The app's end of a connection that macOS handed over.
public protocol AppSide: Sendable {
    /// Tells the app that it is connected. Until then it waits, as it would for any server.
    func open(_ done: @escaping @Sendable ((any Error)?) -> Void)
    /// Tells an app that still waits why it can't be connected.
    func refuse(_ reason: NWError)
    /// Calls back once with what the app sent next. Empty means it has nothing more to say.
    func read(_ done: @escaping @Sendable (Data?, (any Error)?) -> Void)
    func write(_ data: Data, _ done: @escaping @Sendable ((any Error)?) -> Void)
    /// Tells the app that nothing more will come.
    func finishWriting()
    func close()
}

/// One connection of an app the reader chose to read along with.
///
/// Ice opens the connection to the server itself, checks the server's certificate as macOS would, and gives the app a
/// certificate of its own. What it promises:
///
/// - The app hears that it is connected when Ice has reached the server, and not before. Many try two addresses at once and
///   take the one that answers, so an early yes would keep them on one that leads nowhere.
/// - The server is the one at the address the app chose, and has to prove its name. If it can't, nothing is sent to it.
/// - Names on the exception list, and connections without a certificate to show the app, pass through unread.
/// - Each side only gets what the other one sent. A side that is slow slows the other down, and nothing piles up here.
/// - When one side has finished talking, the other can still say what it has to.
public final class InspectedConnection: @unchecked Sendable {
    /// What is known about it before the first byte.
    public struct Subject: Sendable {
        public var process: ProcessSnapshot
        /// Where the app wants to go, exactly as it said it. Ice connects there and nowhere else.
        public var endpoint: NWEndpoint
        /// The same as text.
        public var host: String
        public var port: UInt16
        public var domain: String?
        public var aliases: [String]?
        public var interface: String?

        public init(process: ProcessSnapshot, endpoint: NWEndpoint, host: String, port: UInt16, domain: String? = nil, aliases: [String]? = nil, interface: String? = nil) {
            self.process = process
            self.endpoint = endpoint
            self.host = host
            self.port = port
            self.domain = domain
            self.aliases = aliases
            self.interface = interface
        }
    }

    public struct Outlet: Sendable {
        public var event: @Sendable (FlowEvent) -> Void
        /// Its encryption is about to be opened.
        public var willDecrypt: @Sendable () -> Void
        /// It has ended, one way or another. One that didn't come about was never reported.
        public var ended: @Sendable (_ id: UUID, _ wasReported: Bool) -> Void

        public init(
            event: @escaping @Sendable (FlowEvent) -> Void,
            willDecrypt: @escaping @Sendable () -> Void = {},
            ended: @escaping @Sendable (_ id: UUID, _ wasReported: Bool) -> Void = { _, _ in }
        ) {
            self.event = event
            self.willDecrypt = willDecrypt
            self.ended = ended
        }
    }

    struct Limits: Sendable {
        /// An app that says nothing for this long waits for the server to speak first.
        var opening = DispatchTimeInterval.seconds(1)
        /// Until the server is reached, and then again until both ends have agreed on their encryption.
        var handshake = DispatchTimeInterval.seconds(15)
        /// Once one side has finished, how long the other may be silent.
        var lastWords = Duration.seconds(60)
        /// Called with the port of the socket that ends the app's encryption, before anything connects to it.
        var listening: (@Sendable (NWEndpoint.Port) -> Void)?
        /// Where that socket is tried first. Only the tests name one, to have it taken.
        var port = NWEndpoint.Port.any
        /// Where the connection to that socket comes from at first. The same goes for this one.
        var ownPort = NWEndpoint.Port.any
    }

    private static let logger = Logger(subsystem: IceIdentifiers.extensionBundleID, category: "InspectedConnection")
    private static let largestPiece = 64 * 1024

    public let id = UUID()
    private let app: any AppSide
    private let subject: Subject
    private let policy: DeepInspectPolicy
    private let identity: @Sendable (String) -> sec_identity_t?
    private let outlet: Outlet
    private let limits: Limits
    /// Only the tests change this, to trust their own server.
    private let adjustTLS: @Sendable (sec_protocol_options_t) -> Void

    // Everything below is used on `queue` alone.
    private let queue: DispatchQueue
    private var hasEnded = false
    private var hasStarted = false
    /// The app knows that it is connected.
    private var isOpen = false
    private var opening: OpeningReader? = OpeningReader()
    private var held = Data()
    private var isDecrypting = false
    private var reader: TrafficReader?
    private var kept = 0
    private var bytesOut: UInt64 = 0
    private var bytesIn: UInt64 = 0
    private var deadline: DispatchSourceTimer?

    /// To the server.
    private var server: NWConnection?
    /// Where the connection to it waits, reached and silent, until Ice knows how to speak to it.
    private var threshold: NWProtocolFramer.Instance?
    private var whenReady: ((NWConnection) -> Void)?
    /// Where the app's bytes go: straight to the server, or into the socket that ends its encryption.
    private var appTarget: NWConnection?
    /// The other end of that socket, with the app's words in plain.
    private var plain: NWConnection?
    private var listener: NWListener?
    private var arrivals: [NWConnection] = []
    /// When many connections open at once, macOS now and then gives out a port that is taken, about once in 4,000 times.
    /// The next one is another, so the app never has to know.
    private var triesLeft = 3
    /// The same for the connection to Ice's own socket, see `callItself`.
    private var callsLeft = 8

    private var isReading = false
    private var appHasFinished = false
    private var serverHasFinished = false
    private var lastMove = ContinuousClock.now

    public convenience init(
        app: any AppSide,
        subject: Subject,
        policy: DeepInspectPolicy,
        identity: @escaping @Sendable (String) -> sec_identity_t?,
        outlet: Outlet
    ) {
        self.init(app: app, subject: subject, policy: policy, identity: identity, outlet: outlet, limits: Limits(), adjustTLS: { _ in })
    }

    init(
        app: any AppSide,
        subject: Subject,
        policy: DeepInspectPolicy,
        identity: @escaping @Sendable (String) -> sec_identity_t?,
        outlet: Outlet,
        limits: Limits,
        adjustTLS: @escaping @Sendable (sec_protocol_options_t) -> Void
    ) {
        self.app = app
        self.subject = subject
        self.policy = policy
        self.identity = identity
        self.outlet = outlet
        self.limits = limits
        self.adjustTLS = adjustTLS
        queue = DispatchQueue(label: "com.mihaicristian.ice.inspected", qos: .userInitiated)
    }

    public func start() {
        queue.async { [self] in
            guard !hasEnded else { return }
            setDeadline(limits.handshake) { [self] in end(.posix(.ETIMEDOUT)) }
            reach()
        }
    }

    public func stop() { queue.async { self.end() } }

    // MARK: The beginning

    private func reach() {
        let parameters = NWParameters(tls: nil, tcp: Self.tcp())
        parameters.defaultProtocolStack.applicationProtocols = [Threshold.options { [self] threshold in
            queue.async { self.isReached(threshold) }
        }]
        // Looking the name up again could lead somewhere else.
        let connection = NWConnection(to: subject.endpoint, using: parameters)
        server = connection
        follow(connection) { [self] in
            tellPlace(of: connection)
            let ready = whenReady
            whenReady = nil
            ready?(connection)
        }
    }

    private func isReached(_ threshold: NWProtocolFramer.Instance) {
        guard !hasEnded, self.threshold == nil else { return }
        self.threshold = threshold
        app.open { [self] error in
            queue.async { [self] in
                guard !hasEnded else { return }
                guard error == nil else { return end() }
                isOpen = true
                setDeadline(limits.opening) { [self] in decide(OpeningReader.Finding()) }
                readFromApp()
            }
        }
    }

    /// One read at a time. The one that was waiting while the app was silent goes on waiting.
    private func readFromApp() {
        guard !isReading, !appHasFinished else { return }
        isReading = true
        app.read { [self] data, error in
            queue.async { [self] in
                isReading = false
                guard !hasEnded else { return }
                guard error == nil else { return end() }
                receiveFromApp(data ?? Data())
            }
        }
    }

    private func receiveFromApp(_ data: Data) {
        guard opening != nil else { return passFromApp(data) }
        guard !data.isEmpty else {
            // It has already finished. Whatever it said goes to the server all the same.
            guard !held.isEmpty else { return end() }
            decide(OpeningReader.Finding())
            return passFromApp(data)
        }
        let offset = held.count
        held += data
        switch opening?.feed(data, at: offset) {
        case .more: readFromApp()
        case .done(let finding): decide(finding)
        case nil: break
        }
    }

    private func decide(_ finding: OpeningReader.Finding) {
        guard opening != nil, !hasEnded else { return }
        opening = nil
        setDeadline(limits.handshake) { [self] in
            Self.logger.debug("Gave up on a connection that didn't come about")
            end()
        }
        guard let hello = finding.tls else { return passAlong(tls: nil) }
        let name = hello.sni ?? subject.domain ?? subject.host
        guard !policy.isDomainBypassed(name), let identity = identity(name) else { return passAlong(tls: hello, name: name) }
        decrypt(as: name, hello: hello, identity: identity)
    }

    /// `isDecrypting` says that Ice opened the encryption, which it can't when there is none.
    private func announce(domain: String?, tls: TLSInfo?) {
        hasStarted = true
        outlet.event(.flowStarted(NetworkFlow(
            id: id,
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "local",
            localPort: 0,
            remoteHost: subject.host,
            remotePort: subject.port,
            resolvedDomain: domain,
            process: subject.process,
            tlsInfo: tls,
            isDeepInspected: isDecrypting,
            ipIntelligence: IPIntelligenceClassifier.classify(ip: subject.host, domain: domain),
            dnsCnameChain: subject.aliases?.isEmpty == false ? subject.aliases : nil,
            interfaceName: subject.interface,
            isVPNInterface: subject.interface.map { InterfaceResolver.isVPNInterfaceName($0) }
        )))
    }

    private static func tcp() -> NWProtocolTCP.Options {
        let options = NWProtocolTCP.Options()
        options.noDelay = true
        return options
    }

    /// Goes on with the connection to the server, encrypted or as it is.
    private func speak(_ tls: NWProtocolTLS.Options?, _ ready: @escaping (NWConnection) -> Void) {
        whenReady = ready
        threshold.map { Threshold.cross($0, with: tls) }
        threshold = nil
    }

    /// The bytes leave this Mac through Ice's own socket, so that is the one to name.
    private func tellPlace(of connection: NWConnection) {
        guard case .hostPort(let host, let port)? = connection.currentPath?.localEndpoint else { return }
        let address = "\(host)".split(separator: "%").first.map(String.init) ?? ""
        let interface = InterfaceResolver.shared.resolve(localIP: address)
        outlet.event(.flowUpdated(FlowUpdate(
            flowID: id, localHost: address, localPort: port.rawValue, interfaceName: interface?.name, isVPNInterface: interface?.isVPN
        )))
    }

    /// Starts it. If it can't be made, everything ends. Once it's there, only reading and writing tell whether it still works:
    /// a socket that both sides have closed is reported as a failure, while its last bytes are still on their way to the app.
    ///
    /// `taken` is told when the port it would come from can't be used, and has to make another one.
    private func follow(_ connection: NWConnection, taken: (() -> Void)? = nil, ready: @escaping () -> Void) {
        nonisolated(unsafe) let ready = ready, taken = taken
        connection.stateUpdateHandler = { [self] state in
            guard !hasEnded, connection.stateUpdateHandler != nil else { return }
            switch state {
            case .ready:
                connection.stateUpdateHandler = nil
                ready()
            case .waiting(.posix(.EADDRINUSE)) where taken != nil && callsLeft > 0, .failed(.posix(.EADDRINUSE)) where taken != nil && callsLeft > 0:
                callsLeft -= 1
                connection.stateUpdateHandler = nil
                connection.cancel()
                taken?()
            case .waiting(.posix(.EADDRINUSE)) where triesLeft > 0:
                triesLeft -= 1
                connection.restart()
            // Waiting means that it was refused, or that there is no way there. The app is better off knowing now.
            case .failed(let reason), .waiting(let reason): end(reason)
            case .cancelled: end()
            default: break
            }
        }
        connection.start(queue: queue)
    }

    // MARK: Without looking inside

    /// The bytes go on as they came. A connection without encryption can be read all the same.
    private func passAlong(tls: TLSInfo?, name: String? = nil) {
        let domain = name ?? subject.domain
        announce(domain: domain, tls: tls)
        if tls == nil { reader = TrafficReader(host: domain ?? subject.host, isDecrypted: false) }
        speak(nil) { [self] connection in
            clearDeadline()
            appTarget = connection
            readFromServer(connection)
            if !held.isEmpty { note(held, sent: true) }
            passHeld(to: connection)
        }
    }

    // MARK: With a certificate of Ice's own

    private func decrypt(as name: String, hello: TLSInfo, identity: sec_identity_t) {
        isDecrypting = true
        outlet.willDecrypt()
        announce(domain: name, tls: hello)

        let tls = NWProtocolTLS.Options(), options = tls.securityProtocolOptions
        // The server has to prove this name, whatever address it has. An address in its place is no name to ask for.
        if NetworkAddress(name) == nil { sec_protocol_options_set_tls_server_name(options, name) }
        // The app and the server have to agree on a protocol. So the server is asked for what the app offered, before the app gets an answer.
        let offered = hello.alpnProtocols.filter { $0 == "h2" || $0 == "http/1.1" }
        for proposal in offered.isEmpty ? ["http/1.1"] : offered { sec_protocol_options_add_tls_application_protocol(options, proposal) }
        adjustTLS(options)

        nonisolated(unsafe) let identity = identity
        speak(tls) { [self] connection in
            let agreed = describe(connection, hello: hello, name: name)
            let reader = TrafficReader(host: name, isDecrypted: true)
            if agreed == "h2" { reader.expectHTTP2() }
            self.reader = reader
            answerApp(identity: identity, protocol: agreed ?? "http/1.1", at: limits.port)
        }
    }

    /// Tells what the server showed, and returns the protocol it chose.
    private func describe(_ connection: NWConnection, hello: TLSInfo, name: String) -> String? {
        guard let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else { return nil }
        let metadata = tls.securityProtocolMetadata
        let agreed = sec_protocol_metadata_copy_negotiated_protocol(metadata).map { text in
            defer { free(UnsafeMutableRawPointer(mutating: text)) }
            return String(cString: text)
        }
        var leaf: Data?
        sec_protocol_metadata_access_peer_certificate_chain(metadata) { certificate in
            if leaf == nil { leaf = SecCertificateCopyData(sec_certificate_copy_ref(certificate).takeRetainedValue()) as Data }
        }
        if let certificate = leaf.flatMap({ X509CertificateInspector.inspect(derData: $0) }) {
            outlet.event(.flowUpdated(FlowUpdate(flowID: id, tlsInfo: TLSInfo(
                sni: hello.sni ?? name,
                alpnProtocols: agreed.map { [$0] } ?? hello.alpnProtocols,
                tlsVersion: hello.tlsVersion,
                cipherSuiteCount: hello.cipherSuiteCount,
                ja4Fingerprint: hello.ja4Fingerprint,
                upstreamCert: certificate
            ))))
        }
        return agreed
    }

    /// Network.framework only speaks TLS over a socket. So the app's encryption ends in one that goes from here to here.
    private func answerApp(identity: sec_identity_t, protocol agreed: String, at port: NWEndpoint.Port) {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, identity)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, agreed)
        let parameters = NWParameters(tls: tls, tcp: Self.tcp())
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: port)
        guard let listener = try? NWListener(using: parameters) else { return end() }
        self.listener = listener
        nonisolated(unsafe) let identity = identity
        listener.newConnectionHandler = { [self] arrival in
            arrivals.append(arrival)
            admit()
        }
        listener.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                guard let port = listener.port, appTarget == nil, !hasEnded else { return }
                limits.listening?(port)
                callItself(at: port, from: limits.ownPort)
            case .failed(.posix(.EADDRINUSE)) where triesLeft > 0 && !hasEnded:
                triesLeft -= 1
                closeListener()
                answerApp(identity: identity, protocol: agreed, at: .any)
            case .failed: end()
            default: break
            }
        }
        listener.start(queue: queue)
    }

    /// The connection to Ice's own socket, from a port that macOS chooses.
    ///
    /// A pair of ports stays taken for 30 seconds after its connection has closed. When a Mac has just had thousands of short
    /// connections to itself, macOS gives out the same pair again, and it goes on doing so however often it is asked: with
    /// that, the app's connection ended. So after the first time Ice chooses, among the ports that macOS chooses from.
    private func callItself(at port: NWEndpoint.Port, from own: NWEndpoint.Port) {
        let parameters = NWParameters(tls: nil, tcp: Self.tcp())
        if own != .any {
            parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: own)
            // What counts is the pair. Otherwise every port that was just used would be out of the question.
            parameters.allowLocalEndpointReuse = own != limits.ownPort
        }
        let cipher = NWConnection(host: .ipv4(.loopback), port: port, using: parameters)
        appTarget = cipher
        follow(cipher, taken: { [self] in
            callItself(at: port, from: NWEndpoint.Port(rawValue: .random(in: 49_152...65_535)) ?? .any)
        }, ready: { [self] in
            admit()
            passHeld(to: cipher)
            readCipher(cipher)
        })
    }

    /// Any program on this Mac can connect to an open port. Only the connection that began here gets in.
    private func admit() {
        guard plain == nil, !arrivals.isEmpty, case .hostPort(_, let own)? = appTarget?.currentPath?.localEndpoint else { return }
        for arrival in arrivals {
            guard plain == nil, case .hostPort(_, let port) = arrival.endpoint, port == own else {
                arrival.cancel()
                continue
            }
            plain = arrival
            closeListener()
            follow(arrival) { [self] in
                guard let server else { return }
                clearDeadline()
                readPlain(arrival)
                readFromServer(server)
            }
        }
        arrivals = []
    }

    private func closeListener() {
        listener?.newConnectionHandler = nil
        listener?.stateUpdateHandler = nil
        listener?.cancel()
        listener = nil
    }

    // MARK: Moving bytes

    /// What the app said before there was anyone to pass it to.
    private func passHeld(to target: NWConnection) {
        let first = held
        held = Data()
        guard appHasFinished else { return send(first, to: target) { [self] in readFromApp() } }
        finish(target, with: first)
        endWhenDone()
    }

    /// From the app, as it came: to the server, or into the socket that opens it.
    private func passFromApp(_ data: Data) {
        guard let target = appTarget else {
            held += data
            if data.isEmpty { appHasFinished = true } else if held.count < Self.largestPiece { readFromApp() }
            return
        }
        guard !data.isEmpty else {
            finishApp()
            return finish(target)
        }
        if !isDecrypting { note(data, sent: true) }
        send(data, to: target) { [self] in readFromApp() }
    }

    /// What the app said, in plain, on its way to the server.
    private func readPlain(_ connection: NWConnection) {
        receive(from: connection) { [self] data, isLast in
            guard let server else { return }
            if !data.isEmpty { note(data, sent: true) }
            guard isLast else { return send(data, to: server) { [self] in readPlain(connection) } }
            finish(server, with: data)
            finishApp()
        }
    }

    private func readFromServer(_ connection: NWConnection) {
        receive(from: connection) { [self] data, isLast in
            if !data.isEmpty { note(data, sent: false) }
            if isDecrypting {
                guard let plain else { return }
                send(data, to: plain) { [self] in isLast || isOver ? closePlain() : readFromServer(connection) }
            } else {
                write(data) { [self] in isLast || isOver ? finishServer() : readFromServer(connection) }
            }
        }
    }

    /// The server's words, encrypted again for the app.
    private func readCipher(_ connection: NWConnection) {
        receive(from: connection) { [self] data, isLast in
            write(data) { [self] in isLast ? finishServer() : readCipher(connection) }
        }
    }

    /// The server has finished. Closing this end is the only way to have the last of its words encrypted, and an end put after
    /// them. The app gets both from the other end of the socket.
    private func closePlain() {
        let connection = plain
        plain = nil
        connection?.cancel()
    }

    private func receive(from connection: NWConnection, _ done: @escaping (Data, Bool) -> Void) {
        nonisolated(unsafe) let done = done
        connection.receive(minimumIncompleteLength: 1, maximumLength: Self.largestPiece) { [self] data, _, isComplete, error in
            guard connection === server || connection === appTarget || connection === plain else { return }
            guard error == nil || data?.isEmpty == false else {
                // Without encryption, the end of a connection that the app has finished can look like a failure.
                return appHasFinished && !isDecrypting ? done(Data(), true) : end()
            }
            lastMove = .now
            done(data ?? Data(), isComplete)
        }
    }

    private func send(_ data: Data, to connection: NWConnection, _ done: @escaping () -> Void) {
        nonisolated(unsafe) let done = done
        guard !data.isEmpty else { return done() }
        connection.send(content: data, completion: .contentProcessed { [self] error in
            guard !hasEnded else { return }
            error == nil ? done() : end()
        })
    }

    private func write(_ data: Data, _ done: @escaping () -> Void) {
        nonisolated(unsafe) let done = done
        guard !data.isEmpty else { return done() }
        app.write(data) { [self] error in
            queue.async { [self] in
                guard !hasEnded else { return }
                error == nil ? done() : end()
            }
        }
    }

    private func finish(_ connection: NWConnection, with last: Data = Data()) {
        connection.send(content: last.isEmpty ? nil : last, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [self] error in
            if error != nil { end() }
        })
    }

    // MARK: The end

    /// The app has nothing more to ask, and has everything it asked for. A server would often keep the connection open.
    private var isOver: Bool { appHasFinished && reader?.isAwaitingAnswer == false }

    private func finishApp() {
        guard !appHasFinished else { return }
        appHasFinished = true
        endWhenDone()
    }

    private func finishServer() {
        guard !serverHasFinished else { return }
        serverHasFinished = true
        app.finishWriting()
        endWhenDone()
    }

    private func endWhenDone() {
        // An app that has closed the connection looks the same as one that only has nothing more to say. The difference
        // matters while an answer is on its way.
        if isOver || appHasFinished && serverHasFinished { return end() }
        lastMove = .now
        waitForLastWords(limits.lastWords)
    }

    /// The side that goes on may take its time, but one that never says anything again would stay here for good.
    private func waitForLastWords(_ time: Duration) {
        setDeadline(.milliseconds(Int(time / .milliseconds(1)))) { [self] in
            let left = limits.lastWords - (.now - lastMove)
            left > .zero ? waitForLastWords(left) : end()
        }
    }

    private func setDeadline(_ time: DispatchTimeInterval, _ reached: @escaping () -> Void) {
        clearDeadline()
        nonisolated(unsafe) let reached = reached
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + time, leeway: .milliseconds(100))
        timer.setEventHandler { reached() }
        timer.activate()
        deadline = timer
    }

    private func clearDeadline() {
        deadline?.cancel()
        deadline = nil
    }

    /// An app that isn't connected yet hears the reason, as it would from macOS.
    private func end(_ reason: NWError? = nil) {
        guard !hasEnded else { return }
        hasEnded = true
        clearDeadline()
        closeListener()
        for connection in arrivals + [server, appTarget, plain].compactMap(\.self) {
            connection.stateUpdateHandler = nil
            connection.cancel()
        }
        arrivals = []
        (server, appTarget, plain) = (nil, nil, nil)
        (threshold, whenReady) = (nil, nil)
        if let reason, !isOpen { app.refuse(reason) } else { app.close() }
        if hasStarted {
            for exchange in reader?.finish() ?? [] { outlet.event(.httpExchangeCaptured(flowID: id, exchange: exchange)) }
            outlet.event(.flowClosed(FlowClose(flowID: id, totalBytesOut: bytesOut, totalBytesIn: bytesIn)))
        }
        reader = nil
        held = Data()
        outlet.ended(id, hasStarted)
    }

    // MARK: What is seen

    private func note(_ data: Data, sent: Bool) {
        lastMove = .now
        if sent { bytesOut += UInt64(data.count) } else { bytesIn += UInt64(data.count) }
        outlet.event(.flowUpdated(FlowUpdate(flowID: id, bytesOutDelta: sent ? UInt64(data.count) : 0, bytesInDelta: sent ? 0 : UInt64(data.count))))
        guard let reader else { return }
        let fitting = min(data.count, policy.maxPayloadBytesPerFlow - kept)
        if fitting > 0 {
            kept += fitting
            outlet.event(.payloadAppended(flowID: id, chunk: PayloadChunk(isOutbound: sent, data: Data(data.prefix(fitting)), isDecrypted: isDecrypting)))
        }
        for exchange in reader.feed(data, sent: sent) { outlet.event(.httpExchangeCaptured(flowID: id, exchange: exchange)) }
    }
}

/// Keeps a connection open without a word on it.
///
/// What to say to a server depends on the app's first words, and those only come once the app is connected. So TCP comes
/// first, and the encryption is put on top of it later, or not at all. The server sees one connection.
private final class Threshold: NWProtocolFramerImplementation {
    private struct Reached: Sendable { let tell: @Sendable (NWProtocolFramer.Instance) -> Void }

    static let label = "Ice"
    private static let definition = NWProtocolFramer.Definition(implementation: Threshold.self)
    private static let reached = "reached"

    static func options(_ tell: @escaping @Sendable (NWProtocolFramer.Instance) -> Void) -> NWProtocolFramer.Options {
        let options = NWProtocolFramer.Options(definition: definition)
        options[reached] = Reached(tell: tell)
        return options
    }

    static func cross(_ threshold: NWProtocolFramer.Instance, with tls: NWProtocolTLS.Options?) {
        threshold.async {
            do {
                if let tls { try threshold.prependApplicationProtocol(options: tls) }
                handOver(threshold)
                threshold.passThroughInput()
                threshold.passThroughOutput()
                threshold.markReady()
            } catch {
                threshold.markFailed(error: .posix(.EPROTO))
            }
        }
    }

    /// What the server said meanwhile. Letting everything through from here on doesn't bring it along.
    private static func handOver(_ threshold: NWProtocolFramer.Instance) {
        var isMore = true
        while isMore {
            var data = Data(), isLast = false
            let isParsed = threshold.parseInput(minimumIncompleteLength: 0, maximumLength: 65_536) { bytes, isComplete in
                isLast = isComplete
                guard let bytes else { return 0 }
                data = Data(bytes)
                return bytes.count
            }
            guard isParsed, !data.isEmpty || isLast else { return }
            threshold.deliverInput(data: data, message: NWProtocolFramer.Message(instance: threshold), isComplete: isLast)
            isMore = !isLast
        }
    }

    init(framer: NWProtocolFramer.Instance) {}

    func start(framer: NWProtocolFramer.Instance) -> NWProtocolFramer.StartResult {
        (framer.options[Self.reached] as? Reached)?.tell(framer)
        return .willMarkReady
    }

    /// A server may speak first. Its words stay where they are until somebody is there to hear them.
    func handleInput(framer: NWProtocolFramer.Instance) -> Int { 0 }
    func handleOutput(framer: NWProtocolFramer.Instance, message: NWProtocolFramer.Message, messageLength: Int, isComplete: Bool) {}
    func wakeup(framer: NWProtocolFramer.Instance) {}
    func stop(framer: NWProtocolFramer.Instance) -> Bool { true }
    func cleanup(framer: NWProtocolFramer.Instance) {}
}

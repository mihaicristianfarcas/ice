import Foundation
import Network
import Security
import Synchronization
import Testing
@testable import IceKit

/// The whole way of a connection that is read along with, over real sockets on this Mac:
/// a TLS client, the app's side as macOS would hand it over, Ice, and a TLS server.
/// Nothing here takes longer than a few seconds. When a connection goes missing, the test fails and doesn't wait for good.
@Suite("Reading along with a connection", .serialized, .timeLimit(.minutes(3)))
struct InspectedConnectionTests {
    // MARK: Support

    private static let ice = try! CertificateAuthority.generateNew()
    private static let internet = try! CertificateAuthority.generateNew()
    private static let iceIdentities = EphemeralIdentityProvider(ca: ice)
    private static let internetIdentities = EphemeralIdentityProvider(ca: internet)

    /// Accepts certificates for `name` from `authority`, and nothing else.
    private static func trust(_ authority: CertificateAuthority, for name: String, seen: @escaping @Sendable ([Data]) -> Void = { _ in }) -> @Sendable (sec_protocol_options_t) -> Void {
        let root = authority.bundle.rootCertificateDER
        return { options in
            sec_protocol_options_set_verify_block(options, { metadata, trust, complete in
                var sent: [Data] = []
                sec_protocol_metadata_access_peer_certificate_chain(metadata) { sent.append(SecCertificateCopyData(sec_certificate_copy_ref($0).takeRetainedValue()) as Data) }
                seen(sent)
                let trust = sec_trust_copy_ref(trust).takeRetainedValue()
                SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, name as CFString))
                SecTrustSetAnchorCertificates(trust, [SecCertificateCreateWithData(nil, root as CFData)!] as CFArray)
                complete(SecTrustEvaluateWithError(trust, nil))
            }, .global())
        }
    }

    private final class Box<Value: Sendable>: Sendable {
        private let value: Mutex<Value>
        init(_ value: Value) { self.value = Mutex(value) }
        func change(_ body: @Sendable (inout Value) -> Void) { value.withLock { body(&$0) } }
        var now: Value { value.withLock { $0 } }
    }

    /// One end of a socket, with calls that wait. When the time of a test is up they end, because the connection does.
    private final class Line: Sendable {
        let connection: NWConnection
        init(_ connection: NWConnection) { self.connection = connection }

        /// True once it's ready, false if it can't be. Then it is over: whatever a test sends or reads after that would wait for good.
        func open() async -> Bool {
            await waiting { continuation in
                let isDone = Mutex(false)
                func finish(_ result: Bool) { if !isDone.withLock({ let was = $0; $0 = true; return was }) { continuation.resume(returning: result) } }
                nonisolated(unsafe) let finishOnce = finish
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready: finishOnce(true)
                    case .failed, .cancelled, .waiting:
                        finishOnce(false)
                        self.connection.cancel()
                    default: break
                    }
                }
                connection.start(queue: .global())
            }
        }

        private func waiting<Result: Sendable>(_ start: (CheckedContinuation<Result, Never>) -> Void) async -> Result {
            await withTaskCancellationHandler { await withCheckedContinuation(start) } onCancel: { connection.cancel() }
        }

        func send(_ data: Data, isLast: Bool = false) async {
            await waiting { (continuation: CheckedContinuation<Void, Never>) in
                connection.send(content: data.isEmpty ? nil : data, contentContext: isLast ? .finalMessage : .defaultMessage, isComplete: true, completion: .contentProcessed { _ in continuation.resume() })
            }
        }

        func read() async -> (data: Data, isLast: Bool) {
            await waiting { continuation in
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, isComplete, error in
                    continuation.resume(returning: (data ?? Data(), isComplete || error != nil))
                }
            }
        }

        /// Until it has this many bytes, or the end.
        func read(_ count: Int) async -> Data {
            var all = Data()
            while all.count < count {
                let (data, isLast) = await read()
                all += data
                if isLast { break }
            }
            return all
        }
    }

    /// The app's side, played by the accepted end of a socket.
    private struct Accepted: AppSide {
        let connection: NWConnection
        /// What it was told about being connected.
        let answer: Box<[NWError?]>
        func open(_ done: @escaping @Sendable ((any Error)?) -> Void) {
            answer.change { $0.append(nil) }
            done(nil)
        }
        func refuse(_ reason: NWError) {
            answer.change { $0.append(reason) }
            connection.cancel()
        }
        func read(_ done: @escaping @Sendable (Data?, (any Error)?) -> Void) {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, isComplete, error in
                // When the last bytes and the end came together, the next read has nothing (ENODATA). macOS says that as an empty one.
                done(data, isComplete && data?.isEmpty != false || error == .posix(.ENODATA) ? nil : error)
            }
        }
        func write(_ data: Data, _ done: @escaping @Sendable ((any Error)?) -> Void) { connection.send(content: data, completion: .contentProcessed { done($0) }) }
        func finishWriting() { connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in }) }
        func close() { connection.cancel() }
    }

    private static func listen(_ parameters: NWParameters, _ accept: @escaping @Sendable (NWConnection) -> Void) async throws -> NWListener {
        var tries = 0
        while true {
            parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: try freePort())
            let listener = try NWListener(using: parameters)
            listener.newConnectionHandler = accept
            let error: NWError? = await withCheckedContinuation { continuation in
                listener.stateUpdateHandler = { state in
                    switch state {
                    case .ready: continuation.resume(returning: nil)
                    case .failed(let error): continuation.resume(returning: error)
                    default: return
                    }
                    listener.stateUpdateHandler = nil
                }
                listener.start(queue: .global())
            }
            guard let error else { return listener }
            tries += 1
            // Somebody was quicker.
            guard error == .posix(.EADDRINUSE), tries < 4 else { throw error }
        }
    }

    /// A port that nobody has. For the client as well, so that the test knows it from everybody else: some programs call at
    /// every new port of this Mac to see who is there, and their words would end up between those of the test.
    ///
    /// It is one that macOS never gives out by itself, those begin at 49152. Between looking and using it, another test, or
    /// the tests in another process, would get the same one now and then, and nobody ever came to this one.
    private static func freePort() throws -> NWEndpoint.Port {
        for _ in 0..<100 {
            let port = UInt16.random(in: 20_000..<45_000), descriptor = socket(AF_INET, SOCK_STREAM, 0)
            defer { close(descriptor) }
            var address = sockaddr_in()
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = port.bigEndian
            address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
            let isFree = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
            }
            if isFree, let port = NWEndpoint.Port(rawValue: port) { return port }
        }
        throw NWError.posix(.EADDRNOTAVAIL)
    }

    private struct World {
        let client: Line
        let clientPort: NWEndpoint.Port
        let events: Box<[FlowEvent]>
        let ended: AsyncStream<Bool>
        let answer: Box<[NWError?]>
        let listeners: [NWListener]

        func exchanges() -> [HTTPExchange] { events.now.compactMap { if case .httpExchangeCaptured(_, let exchange) = $0 { exchange } else { nil } } }
        var flow: NetworkFlow? { EventBatch.folded(events.now).compactMap { if case .flowStarted(let flow) = $0 { flow } else { nil } }.first }
        /// Whether it was reported.
        @discardableResult
        func end() async -> Bool? {
            defer { listeners.forEach { $0.cancel() } }
            for await wasReported in ended { return wasReported }
            return nil
        }
    }

    /// `serverName` is who the server proves to be. Nil means that it speaks without TLS.
    private func world(
        asking name: String = "shop.example",
        serverName: String? = "shop.example",
        serverProtocols: [String] = ["http/1.1"],
        clientProtocols: [String] = ["http/1.1"],
        clientTrusts: CertificateAuthority? = ice,
        iceTrustsServer: Bool = true,
        policy: DeepInspectPolicy = DeepInspectPolicy(isEnabled: true, inspectedDomains: ["shop.example"]),
        hasIdentity: Bool = true,
        limits: InspectedConnection.Limits = .init(),
        seen: @escaping @Sendable ([Data]) -> Void = { _ in },
        host: NWEndpoint.Host = .ipv4(.loopback),
        port wanted: NWEndpoint.Port? = nil,
        serve: @escaping @Sendable (Line) async -> Void
    ) async throws -> World {
        var tls: NWProtocolTLS.Options?
        if let serverName {
            let options = NWProtocolTLS.Options(), identity = try Self.internetIdentities.identity(for: serverName)
            sec_protocol_options_set_local_identity(options.securityProtocolOptions, sec_identity_create(identity)!)
            for proposal in serverProtocols { sec_protocol_options_add_tls_application_protocol(options.securityProtocolOptions, proposal) }
            tls = options
        }
        let server = try await Self.listen(NWParameters(tls: tls, tcp: NWProtocolTCP.Options())) { connection in
            let line = Line(connection)
            _ = Task { () async -> Void in
                guard await line.open() else { return }
                await serve(line)
                connection.cancel()
            }
        }

        let events = Box<[FlowEvent]>([]), answer = Box<[NWError?]>([]), (ended, end) = AsyncStream<Bool>.makeStream()
        let port = wanted ?? server.port!
        let subject = InspectedConnection.Subject(
            process: FilterBench.app(), endpoint: .hostPort(host: host, port: port), host: "127.0.0.1", port: port.rawValue, domain: name
        )
        let outlet = InspectedConnection.Outlet(event: { event in events.change { $0.append(event) } }, ended: { _, wasReported in
            end.yield(wasReported)
            end.finish()
        })
        let identity: @Sendable (String) -> sec_identity_t? = { host in hasIdentity ? try? Self.iceIdentities.serverIdentity(for: host) : nil }
        var adjustTLS: @Sendable (sec_protocol_options_t) -> Void = { _ in }
        if iceTrustsServer { adjustTLS = Self.trust(Self.internet, for: name) }
        let adjust = adjustTLS
        let own = try Self.freePort()
        let front = try await Self.listen(NWParameters(tls: nil, tcp: NWProtocolTCP.Options())) { connection in
            guard case .hostPort(_, own) = connection.endpoint else { return connection.cancel() }
            connection.start(queue: .global())
            let inspected = InspectedConnection(
                app: Accepted(connection: connection, answer: answer), subject: subject, policy: policy, identity: identity, outlet: outlet, limits: limits, adjustTLS: adjust
            )
            inspected.start()
        }

        var parameters = NWParameters(tls: nil, tcp: NWProtocolTCP.Options())
        if serverName != nil {
            let options = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, name)
            for proposal in clientProtocols { sec_protocol_options_add_tls_application_protocol(options.securityProtocolOptions, proposal) }
            if let clientTrusts { Self.trust(clientTrusts, for: name, seen: seen)(options.securityProtocolOptions) }
            parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        }
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: own)
        return World(client: Line(NWConnection(host: .ipv4(.loopback), port: front.port!, using: parameters)), clientPort: own, events: events, ended: ended, answer: answer, listeners: [server, front])
    }

    private static let request = Data("GET /cart HTTP/1.1\r\nHost: shop.example\r\n\r\n".utf8)
    private static func answer(_ body: Data) -> Data { Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\n\r\n".utf8) + body }

    private static func answering(_ body: Data) -> @Sendable (Line) async -> Void {
        { line in
            _ = await line.read(request.count)
            await line.send(answer(body), isLast: true)
        }
    }

    // MARK: Opening the encryption

    @Test func `An app gets the answer it asked for, and Ice reads both`() async throws {
        let shown = Box<[Data]>([])
        let world = try await world(seen: { sent in shown.change { $0 = sent } }, serve: Self.answering(Data("two apples".utf8)))
        #expect(await world.client.open())
        await world.client.send(Self.request)
        let whole = Self.answer(Data("two apples".utf8))
        #expect(await world.client.read(whole.count) == whole)
        world.client.connection.cancel()
        await world.end()

        // The app was shown a certificate from Ice's own authority, for the name it asked for.
        let leaf = try #require(shown.now.first.flatMap { X509CertificateInspector.inspect(derData: $0) })
        #expect(leaf.issuerCommonName == IceIdentifiers.rootCACommonName)
        // And the authority's own: a program that runs as root doesn't look into the reader's keychain.
        #expect(shown.now.dropFirst() == [Self.ice.bundle.rootCertificateDER])
        let exchange = try #require(world.exchanges().first)
        #expect(exchange.path == "/cart" && exchange.statusCode == 200 && exchange.isDecrypted)
        #expect(exchange.responseBody == Data("two apples".utf8))
        let flow = try #require(world.flow)
        #expect(flow.isDeepInspected && flow.state == .closed && flow.resolvedDomain == "shop.example")
        #expect(flow.bytesOut == UInt64(Self.request.count) && flow.bytesIn == UInt64(whole.count))
        #expect(flow.tlsInfo?.upstreamCert != nil)
    }

    @Test(arguments: [("a server nobody trusts", "shop.example", false), ("a server with another name", "evil.example", true)])
    func `Nothing is sent to a server that can’t prove who it is`(what: String, serverName: String, isTrusted: Bool) async throws {
        let heard = Box(0)
        let world = try await world(serverName: serverName, iceTrustsServer: isTrusted) { line in
            let data = await line.read().data
            heard.change { $0 += data.count }
        }
        #expect(await !world.client.open(), "\(what)")
        await world.end()
        #expect(heard.now == 0)
        #expect(world.flow?.state == .closed)
        #expect(world.exchanges().isEmpty)
    }

    @Test func `The app speaks the protocol that the server chose`() async throws {
        for (server, expected) in [(["h2", "http/1.1"], "h2"), (["http/1.1"], "http/1.1")] {
            let world = try await world(serverProtocols: server, clientProtocols: ["h2", "http/1.1"]) { line in _ = await line.read() }
            #expect(await world.client.open())
            let metadata = world.client.connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata
            let agreed = metadata.flatMap { sec_protocol_metadata_copy_negotiated_protocol($0.securityProtocolMetadata) }.map { String(cString: $0) }
            #expect(agreed == expected)
            world.client.connection.cancel()
            await world.end()
        }
    }

    @Test func `A program that connects to Ice’s own port gets nothing`() async throws {
        let strangers = Box<[NWConnection]>([]), told = Box(false)
        var limits = InspectedConnection.Limits()
        limits.listening = { port in
            // It's there before the real one.
            let stranger = NWConnection(host: .ipv4(.loopback), port: port, using: NWParameters(tls: nil, tcp: NWProtocolTCP.Options())), connected = DispatchSemaphore(value: 0)
            stranger.stateUpdateHandler = { state in if case .ready = state { connected.signal() } }
            stranger.start(queue: .global())
            connected.wait()
            stranger.receive(minimumIncompleteLength: 1, maximumLength: 1_000) { data, _, _, _ in if data?.isEmpty == false { told.change { $0 = true } } }
            strangers.change { $0.append(stranger) }
        }
        let world = try await world(limits: limits, serve: Self.answering(Data("for the app".utf8)))
        #expect(await world.client.open())
        await world.client.send(Self.request)
        let whole = Self.answer(Data("for the app".utf8))
        #expect(await world.client.read(whole.count) == whole)
        world.client.connection.cancel()
        await world.end()
        #expect(strangers.now.count == 1 && !told.now)
        strangers.now.forEach { $0.cancel() }
    }

    // MARK: Leaving it closed

    @Test func `A name on the exception list passes unread, with the server’s own certificate`() async throws {
        let policy = DeepInspectPolicy(isEnabled: true, inspectedDomains: ["shop.example"], bypassedDomains: ["shop.example"])
        for (policy, hasIdentity) in [(policy, true), (DeepInspectPolicy(isEnabled: true), false)] {
            let world = try await world(clientTrusts: Self.internet, policy: policy, hasIdentity: hasIdentity, serve: Self.answering(Data("secret".utf8)))
            #expect(await world.client.open())
            await world.client.send(Self.request)
            let whole = Self.answer(Data("secret".utf8))
            #expect(await world.client.read(whole.count) == whole)
            world.client.connection.cancel()
            await world.end()
            #expect(world.exchanges().isEmpty)
            #expect(world.flow?.isDeepInspected == false && world.flow?.tlsInfo?.sni == "shop.example")
            #expect(!world.events.now.contains { if case .payloadAppended = $0 { true } else { false } })
            #expect(world.flow.map { $0.bytesIn > UInt64(whole.count) } == true)
        }
    }

    // MARK: Moving bytes

    @Test(arguments: ["shop.example", nil])
    func `Large bodies arrive whole in both directions`(serverName: String?) async throws {
        let up = Data((0..<3_000_000).map { UInt8(truncatingIfNeeded: $0 &* 31) }), down = Data((0..<8_000_000).map { UInt8(truncatingIfNeeded: $0 &* 17) })
        let head = Data("PUT /film HTTP/1.1\r\nHost: shop.example\r\nContent-Length: \(up.count)\r\n\r\n".utf8), got = Box(Data())
        let world = try await world(serverName: serverName) { line in
            let sent = await line.read(head.count + up.count)
            got.change { $0 = sent }
            await line.send(Self.answer(down), isLast: true)
        }
        #expect(await world.client.open())
        await world.client.send(head + up)
        let whole = Self.answer(down)
        #expect(await world.client.read(whole.count) == whole)
        #expect(got.now == head + up)
        world.client.connection.cancel()
        await world.end()
        let exchange = try #require(world.exchanges().first)
        #expect(exchange.requestBodyTotalBytes == up.count && exchange.responseBodyTotalBytes == down.count)
        #expect(exchange.isDecrypted == (serverName != nil) && world.flow?.isDeepInspected == (serverName != nil))
        // Only the beginning is kept.
        #expect(exchange.responseBody == down.prefix(262_144))
        #expect(world.flow?.bytesIn == UInt64(whole.count))
    }

    @Test func `A port that is taken is Ice’s problem, and not the app’s`() async throws {
        let taken = try await Self.listen(NWParameters(tls: nil, tcp: NWProtocolTCP.Options())) { $0.cancel() }
        defer { taken.cancel() }
        let asked = Box<[NWEndpoint.Port]>([])
        let world = try await world(limits: .init(listening: { port in asked.change { $0.append(port) } }, port: taken.port!), serve: Self.answering(Data("two apples".utf8)))
        #expect(await world.client.open())
        await world.client.send(Self.request)
        let whole = Self.answer(Data("two apples".utf8))
        #expect(await world.client.read(whole.count) == whole)
        world.client.connection.cancel()
        await world.end()
        #expect(asked.now.count == 1 && asked.now.first != taken.port)
        #expect(world.exchanges().first?.isDecrypted == true)
    }

    @Test func `The port Ice would call its own socket from is taken, and the app never knows`() async throws {
        let taken = try await Self.listen(NWParameters(tls: nil, tcp: NWProtocolTCP.Options())) { $0.cancel() }
        defer { taken.cancel() }
        let world = try await world(limits: .init(ownPort: taken.port!), serve: Self.answering(Data("two apples".utf8)))
        #expect(await world.client.open())
        await world.client.send(Self.request)
        let whole = Self.answer(Data("two apples".utf8))
        #expect(await world.client.read(whole.count) == whole)
        world.client.connection.cancel()
        await world.end()
        #expect(world.exchanges().first?.isDecrypted == true)
    }

    @Test(arguments: ["shop.example", nil])
    func `An app that finished talking still gets the answer, however long it takes`(serverName: String?) async throws {
        let world = try await world(serverName: serverName) { line in
            _ = await line.read(Self.request.count)
            try? await Task.sleep(for: .milliseconds(1_600))
            await line.send(Self.answer(Data("late".utf8)), isLast: true)
        }
        #expect(await world.client.open())
        await world.client.send(Self.request, isLast: true)
        let whole = Self.answer(Data("late".utf8))
        #expect(await world.client.read(whole.count) == whole)
        world.client.connection.cancel()
        await world.end()
        #expect(world.exchanges().first?.statusCode == 200)
    }

    @Test func `Somebody else at the same port isn’t taken for the app`() async throws {
        let world = try await world { line in
            _ = await line.read(Self.request.count)
            try? await Task.sleep(for: .milliseconds(300))
            await line.send(Self.answer(Data("mine".utf8)), isLast: true)
        }
        // Keep the guest off the client's reserved ephemeral port so the kernel doesn't hand it the same one.
        var guestPort = try Self.freePort()
        while guestPort == world.clientPort { guestPort = try Self.freePort() }
        let guestParams = NWParameters.tcp
        guestParams.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: guestPort)
        let guest = Line(NWConnection(host: .ipv4(.loopback), port: world.listeners[1].port!, using: guestParams))
        // It is turned away, so nobody waits for what becomes of its words.
        if await guest.open() { guest.connection.send(content: Data("GET / HTTP/1.0\r\n\r\n".utf8), contentContext: .finalMessage, completion: .idempotent) }
        #expect(await world.client.open())
        await world.client.send(Self.request)
        let whole = Self.answer(Data("mine".utf8))
        #expect(await world.client.read(whole.count) == whole)
        world.client.connection.cancel()
        guest.connection.cancel()
        await world.end()
        #expect(world.exchanges().map(\.statusCode) == [200])
    }

    @Test func `A server that keeps the connection open doesn’t keep an app waiting that has left`() async throws {
        let world = try await world { line in
            _ = await line.read(Self.request.count)
            await line.send(Self.answer(Data("done".utf8)))
            _ = await line.read()
        }
        #expect(await world.client.open())
        await world.client.send(Self.request)
        let whole = Self.answer(Data("done".utf8))
        #expect(await world.client.read(whole.count) == whole)
        let clock = ContinuousClock(), took = await clock.measure {
            world.client.connection.cancel()
            await world.end()
        }
        #expect(took < .seconds(2))
    }

    @Test func `A server that speaks first is heard`() async throws {
        var limits = InspectedConnection.Limits()
        limits.opening = .milliseconds(80)
        let world = try await world(serverName: nil, limits: limits) { line in
            await line.send(Data("220 ready\r\n".utf8))
            let hello = await line.read(6)
            await line.send(Data("250 ".utf8) + hello, isLast: true)
        }
        #expect(await world.client.open())
        #expect(await world.client.read(11) == Data("220 ready\r\n".utf8))
        await world.client.send(Data("EHLO\r\n".utf8))
        #expect(await world.client.read(10) == Data("250 EHLO\r\n".utf8))
        world.client.connection.cancel()
        await world.end()
        #expect(world.flow?.bytesOut == 6 && world.flow?.bytesIn == 21)
    }

    @Test func `An app never hears that it is connected to a server that isn’t there`() async throws {
        let world = try await world(serverName: nil, port: 1) { _ in }
        let clock = ContinuousClock(), took = await clock.measure {
            _ = await world.client.open()
            #expect(await world.end() == false)
        }
        #expect(took < .seconds(3))
        #expect(world.answer.now == [.posix(.ECONNREFUSED)])
        // The filter reports it, as it does every other one that didn't come about.
        #expect(world.events.now.isEmpty)
    }

    @Test func `An app waits only so long for a server that never answers`() async throws {
        var limits = InspectedConnection.Limits()
        limits.handshake = .milliseconds(200)
        // An address that is set aside for documents, so nobody has it.
        let world = try await world(serverName: nil, limits: limits, host: "192.0.2.1") { _ in }
        _ = await world.client.open()
        #expect(await world.end() == false)
        #expect(world.answer.now.count == 1 && world.answer.now.first != .some(nil))
    }

    @Test(arguments: ["shop.example", nil])
    func `A server sees one connection, and no word before the app’s own`(serverName: String?) async throws {
        let heard = Box<[Data]>([]), arrivals = Box(0)
        let server = try await Self.listen(NWParameters(tls: nil, tcp: NWProtocolTCP.Options())) { connection in
            arrivals.change { $0 += 1 }
            let line = Line(connection)
            _ = Task { () async -> Void in
                guard await line.open() else { return }
                let first = await line.read().data
                heard.change { $0.append(first) }
                connection.cancel()
            }
        }
        defer { server.cancel() }
        let world = try await world(serverName: serverName, port: server.port!) { _ in }
        let spoke = Task { [client = world.client] in
            guard await client.open() else { return }
            await client.send(Self.request)
            _ = await client.read()
            client.connection.cancel()
        }
        await world.end()
        await spoke.value
        #expect(arrivals.now == 1 && world.answer.now.count == 1)
        // With encryption that is Ice's own greeting, for the name the app asked for.
        let first = try #require(heard.now.first)
        if serverName == nil { #expect(first == Self.request) } else { #expect(first.first == 0x16 && first.range(of: Data("shop.example".utf8)) != nil) }
    }

    @Test func `A side that never says goodbye doesn’t keep it open for good`() async throws {
        var limits = InspectedConnection.Limits()
        limits.lastWords = .milliseconds(200)
        let world = try await world(serverName: nil, limits: limits) { line in
            _ = await line.read(Self.request.count)
            try? await Task.sleep(for: .seconds(30))
        }
        #expect(await world.client.open())
        await world.client.send(Self.request, isLast: true)
        await world.end()
        #expect(world.exchanges().map(\.path) == ["/cart"])
        #expect(world.exchanges().first?.statusCode == nil)
    }
}

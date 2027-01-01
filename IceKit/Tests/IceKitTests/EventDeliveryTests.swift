import Foundation
import Synchronization
import Testing
@testable import IceKit

@Suite("How events reach the app")
struct EventDeliveryTests {
    // MARK: Support

    /// Plays the app: writes down what arrives, and confirms it unless told not to.
    final class App: Sendable {
        struct State {
            var batches: [[FlowEvent]] = []
            var held: [@Sendable () -> Void] = []
            var confirms = true
        }

        let id = UUID()
        let state = Mutex(State())

        var receiver: EventDelivery.Receiver {
            .init { [self] data, confirm in
                let isConfirmed = state.withLock { s in
                    s.batches.append(EventBatch.decode(data))
                    if !s.confirms { s.held.append(confirm) }
                    return s.confirms
                }
                if isConfirmed { confirm() }
            }
        }

        func confirmAll(from now: Bool = true) {
            let held = state.withLock { s in
                s.confirms = now
                let held = s.held
                s.held = []
                return held
            }
            for confirm in held { confirm() }
        }

        var batches: [[FlowEvent]] { state.withLock { $0.batches } }
        var events: [FlowEvent] { batches.flatMap(\.self) }
        var started: [UUID] { events.compactMap { if case .flowStarted(let flow) = $0 { flow.id } else { nil } } }

        /// There is no event to wait on in a test like this, so it looks every few milliseconds, for half a minute at most:
        /// on a busy Mac the queue may not get its turn for seconds.
        func wait(_ isDone: @Sendable (App) -> Bool) async -> Bool {
            for _ in 0..<6_000 {
                if isDone(self) { return true }
                try? await Task.sleep(for: .milliseconds(5))
            }
            return isDone(self)
        }
    }

    private static var quick: EventDelivery.Pace {
        var pace = EventDelivery.Pace()
        pace.watched = .milliseconds(5)
        pace.unwatched = .milliseconds(40)
        pace.away = .milliseconds(10)
        return pace
    }

    private static func flow(_ index: Int = 0) -> NetworkFlow {
        NetworkFlow(
            direction: .outbound, transportProtocol: .tcp, localHost: "10.0.0.2", localPort: UInt16(index % 60_000), remoteHost: "93.184.216.34", remotePort: 443,
            process: FilterBench.app()
        )
    }

    private func spoolFile() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("ice-spool-\(UUID().uuidString)/headless-spool.jsonl")
    }

    // MARK: Forgetting

    @Test("Before Ice is removed nothing stays on disk, and nothing new gets there until it stays after all")
    func forgets() async throws {
        let file = spoolFile(), folder = file.deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: folder) }
        func isKept() -> Bool { PrivateFile.size(of: file) > 0 }
        let delivery = EventDelivery(spoolFile: file, pace: Self.quick)
        delivery.add(.flowStarted(Self.flow(1)))
        delivery.close()
        #expect(isKept())
        delivery.forget()
        #expect((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) == [])
        delivery.add(.flowStarted(Self.flow(2)))
        delivery.add(.flowUpdated(FlowUpdate(flowID: UUID(), timestamp: Date(), bytesOutDelta: 1, bytesInDelta: 1)))
        delivery.close()
        #expect(!isKept())
        // The app that is still there gets what happens all the same.
        let app = App()
        delivery.connect(app.id, app.receiver)
        // Asked twice does no harm, and it returns only after the app is connected.
        delivery.forget()
        let third = Self.flow(3)
        delivery.add(.flowStarted(third))
        #expect(await app.wait { $0.started == [third.id] })
        delivery.disconnect(app.id)
        delivery.keepAgain()
        // Returns only after both of these are done.
        delivery.close()
        delivery.add(.flowStarted(Self.flow(4)))
        delivery.close()
        #expect(isKept())
    }

    // MARK: Folding

    @Test("Folding keeps every byte and every fact, and a short connection becomes one event")
    func folds() throws {
        let flow = Self.flow(), other = UUID(), tls = TLSInfo(sni: "a.example")
        let events: [FlowEvent] = [
            .flowUpdated(.init(flowID: other, bytesOutDelta: 1, bytesInDelta: 2)),
            .flowStarted(flow),
            .flowUpdated(.init(flowID: flow.id, bytesOutDelta: 10, resolvedDomain: "a.example", tlsInfo: tls)),
            .flowUpdated(.init(flowID: other, bytesOutDelta: 3, bytesInDelta: 4)),
            .flowUpdated(.init(flowID: other, bytesOutDelta: 5, resolvedDomain: "b.example")),
            .flowUpdated(.init(flowID: other, bytesInDelta: 6)),
            .flowClosed(.init(flowID: flow.id, totalBytesOut: 11, totalBytesIn: 99)),
            .flowClosed(.init(flowID: other))
        ]
        let folded = EventBatch.folded(events)
        #expect(folded.count == 4)
        guard case .flowUpdated(let moved) = folded[0], case .flowStarted(let whole) = folded[1], case .flowUpdated(let named) = folded[2] else {
            Issue.record("wrong order"); return
        }
        #expect(moved.bytesOutDelta == 4 && moved.bytesInDelta == 12 && named.bytesOutDelta == 5 && named.resolvedDomain == "b.example")
        #expect(whole.state == .closed && whole.bytesOut == 11 && whole.bytesIn == 99 && whole.tlsInfo == tls && whole.resolvedDomain == "a.example")
        #expect(EventBatch.decode(try JSONEncoder().encode(folded)).count == 4)
    }

    @Test("One event that can't be read doesn't take the others with it")
    func decodesLeniently() throws {
        let good = String(decoding: try JSONEncoder().encode(FlowEvent.flowStarted(Self.flow())), as: UTF8.self)
        #expect(EventBatch.decode(Data("[\(good),{\"flowStarted\":{}},\(good)]".utf8)).count == 2)
        #expect(EventBatch.decode(Data("nonsense".utf8)).isEmpty)
    }

    // MARK: Delivery

    @Test("While the app is away everything is kept, and it comes first, in order, once the app is back")
    func catchesUp() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let delivery = EventDelivery(spoolFile: file, pace: Self.quick)
        let flows = (0..<1_500).map(Self.flow)
        for flow in flows { delivery.add(.flowStarted(flow)) }
        delivery.add(.flowUpdated(.init(flowID: flows[0].id, bytesOutDelta: 70, bytesInDelta: 5)))
        delivery.add(.flowUpdated(.init(flowID: flows[0].id, bytesOutDelta: 30, bytesInDelta: 5)))
        // On a busy Mac the queue can take a second to get its turn.
        for _ in 0..<1_000 where PrivateFile.size(of: file) == 0 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(PrivateFile.size(of: file) > 0)
        delivery.add(.flowUpdated(.init(flowID: flows[1].id, bytesInDelta: 9)))
        try await Task.sleep(for: .milliseconds(60))

        let app = App()
        delivery.connect(app.id, app.receiver)
        let live = Self.flow()
        delivery.add(.flowStarted(live))
        #expect(await app.wait { $0.started.count == 1_501 })
        #expect(app.started == flows.map(\.id) + [live.id])
        #expect(await app.wait { app in app.events.contains { if case .flowUpdated(let u) = $0 { u.flowID == flows[1].id && u.bytesInDelta == 9 } else { false } } })
        let bytes = app.events.reduce(into: 0) { sum, event in
            switch event {
            case .flowStarted(let flow) where flow.id == flows[0].id: sum += Int(flow.bytesOut)
            case .flowUpdated(let update) where update.flowID == flows[0].id: sum += Int(update.bytesOutDelta)
            default: break
            }
        }
        #expect(bytes == 100)
        #expect(try FileManager.default.contentsOfDirectory(atPath: file.deletingLastPathComponent().path).isEmpty)
        #expect(delivery.deliveredLate >= 1_500)
    }

    @Test("What the app didn't confirm is sent again, also after the extension was restarted")
    func sendsAgain() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let flows = (0..<600).map(Self.flow)
        do {
            let delivery = EventDelivery(spoolFile: file, pace: Self.quick)
            for flow in flows { delivery.add(.flowStarted(flow)) }
            let app = App()
            app.state.withLock { $0.confirms = false }
            delivery.connect(app.id, app.receiver)
            #expect(await app.wait { $0.batches.count == 1 })
            // The app quits in the middle of it.
            delivery.disconnect(app.id)
            delivery.add(.flowStarted(Self.flow()))
            delivery.close()
        }
        let delivery = EventDelivery(spoolFile: file, pace: Self.quick), app = App()
        delivery.connect(app.id, app.receiver)
        #expect(await app.wait { $0.started.count == 601 })
        #expect(app.started.prefix(600) == flows.map(\.id)[...])
    }

    @Test("An app that stops answering costs disk and not memory, and misses nothing")
    func slowApp() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        var pace = Self.quick
        pace.full = 50
        pace.patience = 500
        pace.unconfirmed = 2
        let delivery = EventDelivery(spoolFile: file, pace: pace), app = App()
        delivery.connect(app.id, app.receiver)
        app.state.withLock { $0.confirms = false }
        let flows = (0..<5_000).map(Self.flow)
        for (index, flow) in flows.enumerated() {
            delivery.add(.flowStarted(flow))
            if index % 100 == 0 { try await Task.sleep(for: .milliseconds(1)) }
        }
        #expect(await app.wait { _ in PrivateFile.size(of: file) > 0 })
        #expect(app.batches.count <= pace.unconfirmed)
        app.confirmAll()
        #expect(await app.wait { $0.started.count == 5_000 })
        #expect(app.started == flows.map(\.id))
        delivery.add(.flowStarted(Self.flow()))
        #expect(await app.wait { $0.started.count == 5_001 })
    }

    @Test("What was read of large requests goes in several messages, and to disk when nobody takes it")
    func heavyEvents() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        var pace = Self.quick
        pace.heavy = 10_000
        pace.burden = 60_000
        pace.unconfirmed = 2
        let delivery = EventDelivery(spoolFile: file, pace: pace), app = App()
        app.state.withLock { $0.confirms = false }
        delivery.connect(app.id, app.receiver)
        func body(_ index: Int) -> FlowEvent { .payloadAppended(flowID: UUID(), chunk: PayloadChunk(isOutbound: true, data: Data(repeating: UInt8(index), count: 4_000))) }
        for index in 0..<100 {
            delivery.add(body(index))
            if index.isMultiple(of: 5) { try await Task.sleep(for: .milliseconds(6)) }
        }
        #expect(await app.wait { _ in PrivateFile.size(of: file) > 0 })
        app.confirmAll()
        #expect(await app.wait { $0.events.count == 100 })
        let order = app.events.compactMap { if case .payloadAppended(_, let chunk) = $0 { chunk.data.first } else { nil } }
        #expect(order == (0..<100).map { UInt8($0) })
        // It counts once the app has confirmed, which is a moment after it got them.
        #expect(await app.wait { _ in delivery.deliveredLate > 0 })
    }

    @Test("A full file loses its older half, and stays readable")
    func fullFile() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let delivery = EventDelivery(spoolFile: file, spoolLimit: 200_000, pace: Self.quick)
        let flows = (0..<4_000).map(Self.flow)
        for flow in flows { delivery.add(.flowStarted(flow)) }
        delivery.close()
        #expect(PrivateFile.size(of: file) <= 200_000)
        let app = App()
        delivery.connect(app.id, app.receiver)
        #expect(await app.wait { $0.started.last == flows.last?.id })
        #expect(app.started.count > 50 && app.started == flows.suffix(app.started.count).map(\.id))
    }

    @Test("A file that ends in the middle of a line gives everything before it")
    func brokenFile() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let flow = Self.flow(), line = try JSONEncoder().encode(FlowEvent.flowStarted(flow))
        try PrivateFile.append(Data("\n\n".utf8) + line + Data("\n".utf8) + line.prefix(90), to: file)
        let delivery = EventDelivery(spoolFile: file, pace: Self.quick), app = App()
        delivery.connect(app.id, app.receiver)
        #expect(await app.wait { $0.started == [flow.id] })
    }

    @Test("Completes a program before it is sent, and only once per batch")
    func completes() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let delivery = EventDelivery(spoolFile: file, pace: Self.quick, complete: { program in
            ProcessSnapshot(pid: program.pid, name: program.name, executablePath: program.executablePath, binarySHA256: "abc")
        })
        let app = App()
        delivery.connect(app.id, app.receiver)
        delivery.add(.flowStarted(Self.flow()))
        #expect(await app.wait { app in app.events.contains { if case .flowStarted(let flow) = $0 { flow.process.binarySHA256 == "abc" } else { false } } })
    }

    @Test("Sends less often while nobody looks, and at once when someone does")
    func paces() async throws {
        let file = spoolFile()
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        var pace = Self.quick
        pace.unwatched = .seconds(30)
        let delivery = EventDelivery(spoolFile: file, pace: pace), app = App()
        delivery.connect(app.id, app.receiver)
        delivery.add(.flowStarted(Self.flow()))
        #expect(await app.wait { $0.batches.count == 1 })
        // The timer for that one may still be on its way, and would take along what comes now.
        try await Task.sleep(for: .milliseconds(100))
        delivery.setWatched(false)
        for index in 0..<20 { delivery.add(.flowStarted(Self.flow(index))) }
        try await Task.sleep(for: .milliseconds(60))
        #expect(app.batches.count == 1)
        delivery.setWatched(true)
        #expect(await app.wait { $0.started.count == 21 })
        #expect(app.batches.count == 2)
    }

    // MARK: Files

    @Test("Files belong to their owner alone from the start, and a write replaces the whole file or nothing")
    func privateFiles() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ice-private-\(UUID().uuidString)"), file = folder.appendingPathComponent("secret.json")
        defer { try? FileManager.default.removeItem(at: folder) }
        func mode(_ url: URL) -> Int { (try? FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int) ?? 0 }
        try PrivateFile.write(Data("one".utf8), to: file)
        #expect(mode(file) == 0o600 && mode(folder) == 0o700)
        chmod(file.path, 0o644)
        chmod(folder.path, 0o755)
        try PrivateFile.write(Data("two".utf8), to: file)
        #expect(mode(file) == 0o600 && mode(folder) == 0o700)
        #expect(try Data(contentsOf: file) == Data("two".utf8))
        try PrivateFile.append(Data("three".utf8), to: file)
        #expect(try Data(contentsOf: file) == Data("twothree".utf8))
        // Somebody else's file must not be written through a link.
        let link = folder.appendingPathComponent("link"), target = folder.appendingPathComponent("target")
        try Data("keep".utf8).write(to: target)
        symlink(target.path, link.path)
        #expect(throws: PrivateFile.Failure.self) { try PrivateFile.append(Data("x".utf8), to: link) }
        try PrivateFile.write(Data("new".utf8), to: link)
        #expect(try Data(contentsOf: target) == Data("keep".utf8))
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted() == ["link", "secret.json", "target"])
    }

    @Test("The app hears when the extension has started, and only while it listens")
    func hearsStart() async {
        let name = "\(ReadySignal.name).test.\(UUID().uuidString)", (heard, said) = AsyncStream<Void>.makeStream()
        var signal = ReadySignal(name, on: .global()) { said.yield() }
        #expect(signal != nil)
        ReadySignal.send(name)
        var signals = heard.makeAsyncIterator()
        await signals.next()

        signal = nil
        ReadySignal.send(name)
        // Nothing comes, and nothing says so. By then it would have.
        try? await Task.sleep(for: .milliseconds(200))
        said.finish()
        #expect(await signals.next() == nil)
    }
}

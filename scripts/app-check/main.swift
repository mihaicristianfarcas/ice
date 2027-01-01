import AppKit
import CryptoKit
import IceKit
import SwiftUI
import Synchronization

// See run.sh. What the library promises is tested in IceKit. This is about what the app does with it: how much memory
// it takes, how long the window would stand still, and whether everything arrives.

precondition(IceSharedContainer.isDevCopy && IceSharedContainer.containerDirectory.lastPathComponent == "Ice Dev", "This must never touch the installed app’s data.")
UserDefaults.standard.set("empty", forKey: "demo-scenario")

// MARK: - Measuring

nonisolated func megabytes() -> Int {
    var info = task_vm_info_data_t(), count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / 4)
    _ = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
    }
    return Int(info.phys_footprint >> 20)
}

/// The longest the main thread was busy with one thing, which is what somebody sees as a stutter.
final class Stillness {
    private var longest = 0.0, last = CACurrentMediaTime()

    init() {
        Timer.scheduledTimer(withTimeInterval: 0.002, repeats: true) { [self] _ in
            MainActor.assumeIsolated {
                let now = CACurrentMediaTime()
                longest = max(longest, now - last)
                last = now
            }
        }
    }

    /// In milliseconds, since the last time this was asked.
    func take() -> Int {
        defer { (longest, last) = (0, CACurrentMediaTime()) }
        return Int(longest * 1_000)
    }
}

var failures = 0
let stillness = Stillness()

func check(_ what: String, _ isSo: Bool) {
    if !isSo { failures += 1 }
    print(isSo ? "  ok   " : "  FAIL ", what)
}

/// Returns how many seconds it took.
@discardableResult
func until(_ limit: Double = 30, _ isDone: () -> Bool) async -> Double {
    let start = CACurrentMediaTime()
    while !isDone(), CACurrentMediaTime() - start < limit { try? await Task.sleep(for: .milliseconds(5)) }
    return CACurrentMediaTime() - start
}

// MARK: - Packets

/// Conversations of eight packets each. The two halves of every answer come in the wrong order.
nonisolated func conversations(_ count: Int) -> [CapturedPacket] {
    let answerBody = #"{"city": "Example Town", "days": [{"high": 20}, {"high": 17}], "units": "metric"}"#
    let request = Data("GET /v1/forecast?city=Example HTTP/1.1\r\nHost: weather.example.dev\r\n\r\n".utf8)
    let answer = Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(answerBody.utf8.count)\r\n\r\n\(answerBody)".utf8)
    var packets: [CapturedPacket] = [], time = 1_790_000_000.0

    func add(_ isClient: Bool, _ port: UInt16, _ server: UInt8, _ sequence: UInt32, _ acknowledged: UInt32, _ flags: UInt8, _ data: Data = Data()) {
        func big<T: FixedWidthInteger>(_ value: T) -> [UInt8] { withUnsafeBytes(of: value.bigEndian, Array.init) }
        let client: [UInt8] = [192, 168, 1, 4], remote: [UInt8] = [203, 0, 113, server]
        var frame = Data([UInt8](repeating: 2, count: 6) + [UInt8](repeating: 4, count: 6) + [0x08, 0x00])
        frame += [0x45, 0] + big(UInt16(40 + data.count)) + [0, 1, 0x40, 0, 64, 6, 0, 0] + (isClient ? client + remote : remote + client)
        frame += (isClient ? big(port) + big(UInt16(80)) : big(UInt16(80)) + big(port)) + big(sequence) + big(acknowledged)
        frame += [0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0] + data
        time += 0.002
        packets.append(CapturedPacket(timestamp: time, wireLength: UInt32(frame.count), linkType: PacketLinkType.ethernet, data: frame))
    }

    for number in 0..<count {
        let port = UInt16(50_000 + number % 15_000), server = UInt8(1 + number % 200), a = UInt32(1_000 + number), b = UInt32(9_000 + number)
        let half = answer.count / 2, asked = a + 1 + UInt32(request.count)
        add(true, port, server, a, 0, 0x02)
        add(false, port, server, b, a + 1, 0x12)
        add(true, port, server, a + 1, b + 1, 0x10)
        add(true, port, server, a + 1, b + 1, 0x18, request)
        add(false, port, server, b + 1 + UInt32(half), asked, 0x18, answer.dropFirst(half))
        add(false, port, server, b + 1, asked, 0x18, answer.prefix(half))
        add(true, port, server, asked, b + 1 + UInt32(answer.count), 0x11)
        add(false, port, server, b + 1 + UInt32(answer.count), asked + 1, 0x11)
    }
    return packets
}

func checkPackets() async {
    print("\nPackets")
    let folder = FileManager.default.temporaryDirectory, file = folder.appending(path: "app-check.pcap"), copy = folder.appending(path: "app-check-copy.pcap")
    defer { for url in [file, copy] { try? FileManager.default.removeItem(at: url) } }
    try! await Task.detached { try PCAPFileCodec.encode(packets: conversations(50_000)).write(to: file) }.value

    let store = PacketSnifferStore(), before = megabytes()
    _ = stillness.take()
    store.importPCAP(from: file)
    let opening = await until { !store.rows.isEmpty && store.filteredRows.count == store.rows.count }
    var pause = stillness.take()
    print("  Opened 400,000 packets in \(Int(opening * 1_000)) ms, longest pause \(pause) ms, \(megabytes() - before) MB")
    check("The last 20,000 are listed, with the numbers they have in the file", store.rows.count == 20_000 && store.rows.last?.number == 400_000)
    check("Without holding up the window", pause < 100)

    store.displayFilter = "tcp.port == 80 and http"
    await until { !store.filteredRows.isEmpty && store.filteredRows.count < store.rows.count }
    check("A filter leaves only what fits", store.filteredRows.count == 7_500 && store.filteredRows.allSatisfy { $0.decoded.isHTTP })
    for text in ["tcp.port =", "tcp.port ==", "tcp.port == 8", "tcp.port == 80"] { store.displayFilter = text }
    await until { store.displayFilterError == nil && store.filteredRows.count == store.rows.count }
    check("Typed step by step, the last one counts", store.filteredRows.count == store.rows.count)

    let request = store.rows.last { $0.decoded.httpFirstLine?.hasPrefix("GET") == true }
    let talk = if let request { await store.conversation(of: request) } else { ReassembledStream?.none }
    let answer = (talk?.segments ?? []).filter { !$0.isClient }.reduce(into: Data()) { $0 += $1.data }
    check("A conversation is put in order", String(decoding: answer, as: UTF8.self).hasSuffix(#""units": "metric"}"#) && answer.starts(with: Data("HTTP/1.1 200".utf8)))
    check("And laid out", ReadableText(conversation: answer).text.contains("\n  \"city\": \"Example Town\""))

    store.exportPCAP(filteredOnly: false, to: copy)
    await until { FileManager.default.fileExists(atPath: copy.path) }
    let again = (try? PCAPFileCodec.decode(Data(contentsOf: copy))) ?? []
    check("A saved recording has the same packets", again.map(\.data) == store.rows.map(\.data))
    store.displayFilter = ""
    store.clear()

    // More than most networks ever carry.
    let live = await Task.detached { conversations(5_000) }.value
    _ = stillness.take()
    for start in stride(from: 0, to: live.count, by: 1_000) {
        store.ingest(packets: Array(live[start..<start + 1_000]))
        try? await Task.sleep(for: .milliseconds(100))
    }
    await until { store.rows.last?.number == UInt64(live.count) }
    pause = stillness.take()
    print("  10,000 packets a second for 4 seconds: longest pause \(pause) ms, \(megabytes()) MB")
    check("Live packets are all counted", store.rows.last?.number == UInt64(live.count) && store.rows.count <= 21_000)
    check("Without holding up the window", pause < 100)
    store.clear()
}

// MARK: - Connections

nonisolated struct Burst: Sendable {
    var events: [FlowEvent] = [], ids: [UUID] = [], answers: [UUID: SHA256.Digest] = [:]

    /// 200 connections that open, talk and close. Every fifth is read along with, and has two answers of 60 KB.
    init(_ number: Int) {
        for place in 0..<200 {
            let app = "app\(place % 40)"
            let flow = NetworkFlow(
                direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: UInt16(1_024 + (number * 200 + place) % 60_000),
                remoteHost: "203.0.113.\(place % 250 + 1)", remotePort: 443, resolvedDomain: "host\(place).example",
                process: ProcessSnapshot(pid: 700, name: app, executablePath: "/opt/check/\(app)", codeSigning: CodeSigningInfo(status: .developerID, teamID: "EXAMPLE123"))
            )
            ids.append(flow.id)
            events += [.flowStarted(flow), .flowUpdated(FlowUpdate(flowID: flow.id, bytesOutDelta: 500, bytesInDelta: 4_000))]
            if place.isMultiple(of: 5) {
                for part in 0..<2 {
                    let body = SymmetricKey(size: .init(bitCount: 480_000)).withUnsafeBytes { Data($0) }
                    if part == 0 { answers[flow.id] = SHA256.hash(data: body) }
                    events.append(.httpExchangeCaptured(flowID: flow.id, exchange: HTTPExchange(method: "GET", path: "/\(part)", statusCode: 200, responseBody: body, isDecrypted: true)))
                }
            }
            events.append(.flowClosed(FlowClose(flowID: flow.id)))
        }
    }
}

/// The menu bar's mark, the count above the list, the one in the menu and the list itself.
func checkToLookAt(in store: IceStore, send: ([FlowEvent]) -> Void) async {
    let explorer = store.explorer
    store.clearFlows()
    explorer.goHome(filter: .all)
    explorer.show(span: .now)
    func ready() async { await until(5) { !explorer.isLoading } }
    func upload(_ name: String, at time: Date) -> NetworkFlow {
        NetworkFlow(startedAt: time, lastActivityAt: time, endedAt: time, direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 5_002, remoteHost: "203.0.113.8", remotePort: 443, process: ProcessSnapshot(pid: 703, name: name, executablePath: "/opt/check/\(name)"), bytesOut: 400_000_000, state: .closed)
    }
    let old = Date().addingTimeInterval(-3 * 3_600)
    let calm = NetworkFlow(direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 5_003, remoteHost: "203.0.113.9", remotePort: 443, process: ProcessSnapshot(pid: 704, name: "calm", executablePath: "/opt/check/calm"))
    send([.flowStarted(upload("old", at: old)), .flowStarted(calm)])
    await ready()
    explorer.show(filter: .new)
    explorer.show(filter: .all)
    explorer.refreshRecent()
    let home = explorer.boards[0]
    check("Something three hours old is counted wherever the mark is seen", store.hasSomethingToLookAt && home.flagged == 1 && explorer.recent.flagged == 1)
    check("But isn’t online any more", home.total == 1 && home.lines.map(\.app.name) == ["calm"] && explorer.since == nil)

    explorer.show(filter: .flagged)
    await ready()
    let list = explorer.boards[0]
    check("Its list goes back to it, and says so", list.lines.map(\.app.name) == ["old"] && explorer.spanLabel == "Since \(PlainWords.start(old.addingTimeInterval(-60)))")
    check("The other counts stay as they were", list.total == 1 && list.flagged == 1 && explorer.span == .now)
    var loads = 0
    for _ in 0..<20 {
        explorer.refresh()
        loads += explorer.isLoading ? 1 : 0
        try? await Task.sleep(for: .milliseconds(20))
    }
    check("It isn’t read again for nothing", loads == 0)
    let older = Date().addingTimeInterval(-26 * 3_600)
    send([.flowStarted(upload("older", at: older))])
    explorer.refresh()
    await ready()
    check("Something older than that gets in as well", Set(explorer.boards[0].lines.map(\.app.name)) == ["old", "older"] && explorer.boards[0].total == 1)

    explorer.show(span: .now)
    await ready()
    check("A span the reader chooses holds", explorer.boards[0].lines.isEmpty && explorer.boards[0].flagged == 2 && explorer.spanLabel == "Last 5 minutes")
    explorer.show(filter: .flagged)
    await ready()
    check("Until the list is asked for again", explorer.boards[0].lines.count == 2)
    explorer.show(filter: .all)
    check("And the first list is as it was", explorer.since == nil && explorer.reach == 300 && explorer.boards[0].lines.map(\.app.name) == ["calm"] && explorer.boards[0].flagged == 2)

    // A notification for something that has left memory.
    explorer.look(at: nil, kind: nil, since: older.addingTimeInterval(-3_600))
    await ready()
    check("A notification’s list goes back to what it was about", explorer.filter == .flagged && explorer.boards[0].lines.count == 2 && explorer.reach > 27 * 3_600)
    for name in ["old", "older"] { store.muteAlert(appKey: "/opt/check/\(name)", appDisplayName: name, kind: .highUploadRatio) }
    // Without a window nothing beats, so this does.
    await until(3) {
        explorer.refresh()
        return explorer.boards[0].lines.isEmpty
    }
    check("Once all of it is fine, nothing is left", !store.hasSomethingToLookAt && explorer.boards[0].flagged == 0 && explorer.boards[0].lines.isEmpty)
    for name in ["old", "older"] { store.removeMuteRule(id: AlertMuteRule.key(appKey: "/opt/check/\(name)", kind: .highUploadRatio)) }
    explorer.goHome(filter: .all)
}

func checkConnections() async {
    print("\nConnections")
    let store = IceStore()
    store.start()
    try? await Task.sleep(for: .seconds(2))
    guard let send = store.extensionCoordinator.onFlowEvents, let ask = store.extensionCoordinator.onPendingConnectionPrompt else { return check("The app starts", false) }

    var ids: [UUID] = [], answers: [UUID: SHA256.Digest] = [:], most = 0
    let before = megabytes()
    _ = stillness.take()
    for number in 0..<100 {
        let burst = await Task.detached { Burst(number) }.value
        ids += burst.ids
        answers.merge(burst.answers) { $1 }
        send(burst.events)
        most = max(most, megabytes())
        try? await Task.sleep(for: .milliseconds(80))
    }
    let pause = stillness.take()
    print("  20,000 connections with 480 MB of answers: longest pause \(pause) ms, memory from \(before) to at most \(most) MB")
    check("Without holding up the window", pause < 100)
    check("Without filling the memory", most < 350)

    // While nobody looks, changes may wait 20 seconds before they are written.
    try? await Task.sleep(for: .seconds(23))
    // As ice-cli does, next to the running app.
    let record = try? FlowDatabase(path: IceSharedContainer.databaseURL.path)
    let written = Set((try? await record?.queryFlows(from: .distantPast, to: .distantFuture, limit: 100_000, contents: false).map(\.id)) ?? [])
    check("All of them are in the record", ids.allSatisfy(written.contains))

    let read = store.liveFlows.filter { answers[$0.id] != nil }, inMemory = read.reduce(0) { $0 + $1.contentWeight }
    check("What was said takes at most 32 MB of memory (\(inMemory >> 20) MB)", inMemory <= 33 << 20)
    check("The rest of it is only on disk", read.contains(where: \.isAbridged))
    let whole = await store.withContents(read)
    check("And every answer is still there", !whole.isEmpty && whole.allSatisfy { flow in
        flow.httpExchanges.count == 2 && answers[flow.id] == SHA256.hash(data: flow.httpExchanges[0].responseBody)
    })
    let known = Set(ids)
    check("Bytes and ends are right", store.liveFlows.filter { known.contains($0.id) }.allSatisfy { ($0.bytesIn, $0.bytesOut, $0.state) == (4_000, 500, .closed) })

    let steady = NetworkFlow(direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 5_000, remoteHost: "203.0.113.7", remotePort: 443, process: ProcessSnapshot(pid: 701, name: "steady", executablePath: "/opt/check/steady"))
    send([.flowStarted(steady)])
    for _ in 0..<200 { send(Array(repeating: .flowUpdated(FlowUpdate(flowID: steady.id, bytesInDelta: 2)), count: 50)) }
    check("10,000 small updates add up", store.liveFlow(steady.id)?.bytesIn == 20_000)

    ask(PendingConnectionPrompt(flowID: steady.id, process: steady.process, remoteHost: "203.0.113.7", remotePort: 443, expiresAt: Date().addingTimeInterval(3)))
    check("A question shows", store.pendingPrompts.count == 1)
    let gone = await until(8) { store.pendingPrompts.isEmpty }
    check("And goes when its time is over", store.pendingPrompts.isEmpty && (2...5).contains(gone))

    // Nothing of this reaches macOS.
    var isAllowed = false, sent: [NoticeQueue.Message] = [], takenBack: [String]?
    store.notificationManager.outlet = .init(
        ask: { isAllowed }, isAllowed: { isAllowed }, tell: { sent.append($0); return true }, takeBack: { takenBack = $0 }
    )
    store.notificationManager.level = .everything
    defer { store.notificationManager.level = .nothing }

    check("Without a warning, the menu bar shows none", !store.hasSomethingToLookAt)
    let upload = NetworkFlow(direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 5_001, remoteHost: "203.0.113.8", remotePort: 443, process: ProcessSnapshot(pid: 702, name: "upload", executablePath: "/opt/check/upload"))
    send([.flowStarted(upload)])
    check("Not before something is wrong", !store.hasSomethingToLookAt)
    send([.flowUpdated(FlowUpdate(flowID: upload.id, bytesOutDelta: 400_000_000))])
    check("400 MB going out are worth a look, at once", store.hasSomethingToLookAt)
    try? await Task.sleep(for: .seconds(3))
    check("No notification while macOS doesn’t allow any, and Ice knows it", sent.isEmpty && store.notificationManager.isDenied)
    isAllowed = true
    await store.notificationManager.checkPermission()
    let told = await until(4) { !sent.isEmpty }
    check("Once it does, what waited is told at once", sent.count == 1 && sent.first?.title == "Sent far more than it got" && sent.first?.flowID == upload.id && told < 1)
    send([.flowUpdated(FlowUpdate(flowID: upload.id, bytesOutDelta: 400_000_000))])
    // Newer connections push it out of memory.
    send([.flowClosed(FlowClose(flowID: upload.id))])
    for _ in 0..<8 {
        send((0..<250).map { _ in
            .flowStarted(NetworkFlow(direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 6_000, remoteHost: "203.0.113.9", remotePort: 443, process: ProcessSnapshot(pid: 703, name: "later", executablePath: "/opt/check/later"), state: .closed))
        })
    }
    check("And not any more once they are out of sight", store.liveFlow(upload.id) == nil && !store.hasSomethingToLookAt)
    // Written within seconds, and read again for whoever clicks the notification after that.
    try? await Task.sleep(for: .seconds(21))
    check("It isn’t told twice", sent.count == 1)
    if let message = sent.first { store.explorer.look(at: message.flowID, kind: message.kind, since: message.since) }
    await until(5) { store.explorer.trace != nil }
    check("A click on its notification still opens it, where it says why", store.explorer.trace?.flow.id == upload.id && store.explorer.stop == .talked)
    store.muteAlert(appKey: upload.process.appKey, appDisplayName: "upload", kind: .highUploadRatio)
    check("Saying that it’s fine takes the notification back", takenBack?.count == 1 && takenBack == sent.map(\.id))
    store.removeMuteRule(id: AlertMuteRule.key(appKey: upload.process.appKey, kind: .highUploadRatio))

    await checkToLookAt(in: store, send: send)
    await checkMetrics(of: store)
}

/// What Ice sees without the extension. Only counts leave this function: these are the connections of this Mac.
/// The system turns one path into the other. If their corners don't match, the bars become wedges on the way.
func checkGraph() {
    print("\nThe graph of a line")
    let start = Date(timeIntervalSinceReferenceDate: 800_000_000), step = 10.0 / 3
    var bars = (0..<90).map { $0 % 4 == 0 ? LineBar(out: 0.5, in: 0.2) : .empty }
    let view = MovingBars.BarsView(frame: NSRect(x: 0, y: 0, width: 540, height: 52))
    // Both halves are in a strip, which goes on with the clock.
    let strip = { view.layer?.sublayers?.first }
    let parts = { (strip()?.sublayers ?? []).compactMap { $0 as? CAShapeLayer } }
    let glide = { strip()?.animation(forKey: "drift") as? CABasicAnimation }
    func motion() -> [(from: [CGPathElementType], to: [CGPathElementType])] {
        parts().compactMap { part in
            guard let motion = part.animation(forKey: "path") as? CABasicAnimation, let from = motion.fromValue, let to = motion.toValue else { return nil }
            return (corners(from as! CGPath), corners(to as! CGPath))
        }
    }
    func corners(_ path: CGPath) -> [CGPathElementType] {
        var all: [CGPathElementType] = []
        path.applyWithBlock { all.append($0.pointee.type) }
        return all
    }
    func show(at moment: Date, width: Double, isShown: Bool = true) {
        view.show(bars, axis: BarAxis(start: moment, width: width), reach: 17, color: Theme.text, isShown: isShown)
    }

    show(at: start, width: step)
    view.layoutSubtreeIfNeeded()
    check("Stands still when it appears", parts().count == 2 && motion().isEmpty)
    show(at: start, width: step)
    check("And while nothing changes", motion().isEmpty)
    bars.removeFirst()
    bars.append(LineBar(out: 0.9, in: 0))
    show(at: start.addingTimeInterval(step), width: step)
    check("Glides when time moves on, corner by corner", motion().count == 2 && motion().allSatisfy { $0.from == $0.to && $0.from.count == 91 * 5 })
    show(at: start.addingTimeInterval(step), width: step * 1.5)
    check("Glides when there is more time to show", motion().count == 2 && motion().allSatisfy { $0.from == $0.to && $0.from.count == 90 * 5 })
    show(at: start.addingTimeInterval(-86_400), width: 960)
    check("Doesn’t when the bars stand for something else", motion().isEmpty)

    let before = parts().map(\.path)
    bars[40] = LineBar(out: 1, in: 1)
    show(at: start.addingTimeInterval(-86_400), width: 960, isShown: false)
    check("Does nothing for a list under an open page", motion().isEmpty && parts().map(\.path) == before)
    show(at: start.addingTimeInterval(-86_400), width: 960)
    check("And is up to date when it comes back, without moving", motion().isEmpty && parts().map(\.path) != before)
    check("Bars that stand for a fixed time don’t glide", glide() == nil)

    let now = Date(), clock = BarAxis(start: BarAxis.end(of: now, step: step).addingTimeInterval(-90 * step), width: step, isClock: true)
    view.show(bars, axis: clock, reach: 17, color: Theme.text, isShown: true)
    let first = glide()
    check("Those that go on with the clock do, for no longer than two of them last", first.map { $0.duration > 0 && $0.duration <= 2 * step } ?? false)
    bars[89] = LineBar(out: 1, in: 0.4)
    view.show(bars, axis: clock, reach: 17, color: Theme.text, isShown: true)
    check("More in the newest one leaves the glide alone", glide()?.fromValue as? CGFloat == first?.fromValue as? CGFloat && motion().count == 2)
    view.show(bars, axis: clock, reach: 17, color: Theme.text, isShown: false)
    check("And under an open page it rests", glide() == nil)
}

func checkScan() async {
    let monitor = LocalFallbackMonitor()
    var started: Set<UUID> = [], isGuessing = false
    for await report in monitor.reports() {
        for case .flowStarted(let flow) in report.events {
            started.insert(flow.id)
            let sentence = FlowStory(flow: flow).plainSentence
            if sentence.contains("tried to reach") || sentence.contains("Nothing was sent") { isGuessing = true }
        }
        break
    }
    var closed: Set<UUID> = []
    for case .flowClosed(let close) in await monitor.finish() { closed.insert(close.flowID) }
    check("Without the extension, an open connection isn’t said to be silent", !started.isEmpty && !isGuessing)
    check("When the extension takes over, nothing the scan found stays open", !started.isEmpty && closed.isSuperset(of: started))
    check("And it is said once", await monitor.finish().isEmpty)
}

func checkMetrics(of store: IceStore) async {
    func fetch(_ path: String) async -> String? {
        try? await String(decoding: URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(store.telemetryExporterPort)/\(path)")!).0, as: UTF8.self)
    }
    // The last switch counts. One that hadn't begun yet used to start the server after it was switched off.
    for isOn in [true, false, true, false, true] { store.setTelemetryExporterEnabled(isOn) }
    var numbers: String?
    for _ in 0..<40 where numbers == nil { try? await Task.sleep(for: .milliseconds(50)); numbers = await fetch("metrics") }
    check("Switched quickly, the metrics end up on", numbers?.contains("ice_flows_total \(store.liveFlows.count)") == true && store.telemetryExporterError == nil)
    for isOn in [false, true, false] { store.setTelemetryExporterEnabled(isOn) }
    try? await Task.sleep(for: .milliseconds(500))
    check("Or off", await fetch("health") == nil)
}

/// “Block this app”, for one that is known and one that isn't.
func checkRules() async {
    print("Rules")
    let store = IceStore(), before = store.firewallPolicy
    store.block(app: ProcessSnapshot(pid: 0, name: "Unknown Process", executablePath: ""))
    check("An app nobody knows doesn’t become a rule about every app", store.firewallPolicy == before)
    store.block(app: ProcessSnapshot(pid: 1, name: "Foo", executablePath: "/Applications/Foo.app/Contents/MacOS/Foo", bundleIdentifier: "com.foo", codeSigning: .init(status: .adHoc)))
    let rule = store.firewallPolicy.rules.first
    check("Blocking goes by the app, also without a developer’s signature", rule?.bundleIdentifier == "com.foo" && rule?.executablePath == nil && store.firewallPolicy.mode != .observeOnly)
    if let rule { store.deleteFirewallRule(id: rule.id) }
    store.setFirewallMode(before.mode)
    check("And is taken back", store.firewallPolicy == before)

    let process = ProcessSnapshot(pid: 2, name: "Foo", executablePath: "/Applications/Foo.app/Contents/MacOS/Foo", bundleIdentifier: "com.foo", codeSigning: .init(status: .adHoc))
    let now = Date()
    store.ingest(["one.example", "two.example"].map {
        .flowStarted(NetworkFlow(startedAt: now, endedAt: now, direction: .outbound, transportProtocol: .tcp, localHost: "192.0.2.2", localPort: 50_000, remoteHost: "192.0.2.7", remotePort: 443, resolvedDomain: $0, process: process, bytesOut: 10, bytesIn: 10, state: .closed))
    })
    func line(_ host: String) -> LineBoard.Line? { store.explorer.boards.first?.rows.first { $0.app.name == "Foo" && $0.host == host } }
    store.explorer.goHome(filter: .all)
    store.explorer.loadHistory()
    await until(5) { line("one.example") != nil && line("two.example") != nil }
    guard let one = line("one.example"), let cut = Cut(one, flows: store.explorer.flows(of: one)) else { return check("A line can be cut", false) }
    /// The cuts of a hand that goes through these heights. The line is at 20.
    func stroke(_ heights: [CGFloat]) -> Int {
        let cutter = Cutter()
        cutter.place(one, axis: store.explorer.boards[0].axis, at: Cutter.Place(trail: CGRect(x: 0, y: 10, width: 200, height: 20), lift: nil))
        for y in heights { cutter.move(from: CGPoint(x: 100, y: heights[0]), to: CGPoint(x: 100, y: y)) { Cut($0, flows: store.explorer.flows(of: $0)) } }
        return cutter.end().cuts.count
    }
    check("A hand cuts a line however slow it is, in both directions", stroke((0...40).map { CGFloat($0) }) == 1 && stroke((0...40).reversed().map { CGFloat($0) }) == 1 && stroke([0, 20, 40]) == 1 && stroke([0, 40]) == 1)
    check("Going up to a line and back doesn’t cut it", stroke([0, 20, 0]) == 0 && stroke([0, 19, 5]) == 0)
    store.cut([cut]) {}
    await until(5) { line("one.example")?.isCut == true }
    check("Cutting a line makes a rule that holds, for this site only", store.firewallPolicy.mode != .observeOnly && line("one.example")?.isCut == true && line("two.example")?.isCut == false)
    store.explorer.undoReceipt()
    await until(5) { line("one.example")?.isCut == false }
    check("And undo takes back the rule and the mode", store.firewallPolicy == before && line("one.example")?.isCut == false)
    store.cut([cut]) {}
    await until(5) { line("one.example")?.isCut == true }
    if let one = line("one.example") { store.allow(one) }
    await until(5) { line("one.example")?.isCut == false }
    check("A line that was cut can be allowed again", store.firewallPolicy.rules == before.rules && line("one.example")?.isCut == false)
    store.setFirewallMode(before.mode)
}

/// Looking for a newer Ice by itself: once, whatever comes of it.
func checkUpdates() async {
    print("Updates")
    let defaults = UserDefaults.standard, asked = Mutex(0), answer = Mutex<AppRelease?>(nil)
    func start(lastTry: Date?) -> UpdateManager {
        for key in ["demo-update", "ice_updates_check_automatically", "ice_updates_last_try", "ice_updates_last_checked_at"] { defaults.removeObject(forKey: key) }
        defaults.set(lastTry, forKey: "ice_updates_last_try")
        asked.withLock { $0 = 0 }
        let updates = UpdateManager()
        updates.fetchFeed = { _ in
            asked.withLock { $0 += 1 }
            guard let release = answer.withLock({ $0 }) else { throw URLError(.notConnectedToInternet) }
            return release
        }
        return updates
    }
    var updates = start(lastTry: nil)
    updates.begin()
    try? await Task.sleep(for: .milliseconds(300))
    check("It looks by itself, but not on the first day", updates.checksAutomatically && asked.withLock { $0 } == 0)
    updates.end()

    updates = start(lastTry: Date(timeIntervalSinceNow: -2 * 86_400))
    updates.begin()
    await until(5) { asked.withLock { $0 } == 1 }
    check("A day later it looks without anybody having turned it on", asked.withLock { $0 } == 1)
    updates.checksAutomatically = false
    defaults.set(Date(timeIntervalSinceNow: -2 * 86_400), forKey: "ice_updates_last_try")
    updates = UpdateManager()
    updates.fetchFeed = { _ in asked.withLock { $0 += 1 }; throw URLError(.notConnectedToInternet) }
    updates.begin()
    try? await Task.sleep(for: .milliseconds(300))
    check("Whoever turned it off isn’t asked for again", !updates.checksAutomatically && asked.withLock { $0 } == 1)
    updates.end()

    updates = start(lastTry: Date(timeIntervalSinceNow: -3 * 86_400))
    updates.schedule()
    try? await Task.sleep(for: .seconds(2))
    check("Offline and days late, it asks once and not without a pause", asked.withLock { $0 } == 1 && updates.state == .idle)
    updates.end()

    updates = start(lastTry: Date(timeIntervalSinceNow: -3_600))
    updates.schedule()
    try? await Task.sleep(for: .milliseconds(300))
    check("It waits until a day has passed", asked.withLock { $0 } == 0)
    updates.end()

    let newer = AppRelease(
        version: "9.9.9", build: 999_999, minimumOS: "27.0", url: URL(string: "https://download.ice.mihaicristian.dev/Ice.dmg")!,
        sha256: String(repeating: "a", count: 64), size: 1_000
    )
    answer.withLock { $0 = newer }
    updates = start(lastTry: nil)
    updates.schedule()
    await until(5) { updates.newer != nil }
    check("A newer one is there to be seen", updates.state == .available(newer))
    updates.download(newer)
    await until(5) { if case .readyToInstall = updates.state { true } else { false } }
    let ready = updates.state
    defaults.removeObject(forKey: "ice_updates_last_try")
    updates.schedule()
    await until(5) { asked.withLock { $0 } == 2 }
    try? await Task.sleep(for: .milliseconds(200))
    check("Looking again doesn’t take away one that is ready", updates.state == ready && updates.newer == newer)
    updates.end()
    for key in ["ice_updates_check_automatically", "ice_updates_last_try", "ice_updates_last_checked_at"] { defaults.removeObject(forKey: key) }
}

/// The way through the setup page. The dev copy plays what macOS would answer.
func checkSetup() async {
    print("\nSetup")
    let defaults = UserDefaults.standard
    defer { for key in ["ice_setup", "demo-setup"] { defaults.removeObject(forKey: key) } }
    var asked = 0
    func launch() async -> (Setup, AlertNotificationManager) {
        let notices = AlertNotificationManager()
        notices.outlet = .init(ask: { asked += 1; return true }, isAllowed: { true }, tell: { _ in true }, takeBack: { _ in })
        // Turning them on asks once by itself, and that isn't what this is about.
        notices.level = .everything
        await until(2) { asked > 0 }
        asked = 0
        return (Setup(coordinator: ExtensionCoordinator(), integration: SystemIntegrationManager(), notifications: notices), notices)
    }

    defaults.removeObject(forKey: "ice_setup")
    var (setup, notices) = await launch()
    check("The first launch shows nothing before macOS has said whether the filter is on", !setup.isDecided && !setup.isShown && notices.waits)
    setup.decide(isFilterOn: true)
    check("Whoever had Ice before the setup page never sees it", setup.isDecided && !setup.isShown && !notices.waits && defaults.string(forKey: "ice_setup") == "done")

    defaults.removeObject(forKey: "ice_setup")
    (setup, notices) = await launch()
    setup.decide(isFilterOn: false)
    check("Anybody else begins with it", setup.isShown && setup.stage == .start)
    let flow = NetworkFlow(direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 5_002, remoteHost: "203.0.113.8", remotePort: 443, process: ProcessSnapshot(pid: 704, name: "early", executablePath: "/opt/check/early"))
    notices.notice([AnomalyFlag(kind: .highUploadRatio, severity: .warning, title: "", detail: "")], of: flow)
    try? await Task.sleep(for: .seconds(3))
    check("Meanwhile nobody is asked about notifications", asked == 0)
    setup.leave()
    await until(4) { asked > 0 }
    check("After it, what waited is told", asked == 1 && !setup.isShown)
    (setup, notices) = await launch()
    setup.decide(isFilterOn: false)
    check("Not now means not at the next launch either", setup.isDecided && !setup.isShown && !notices.waits)

    defaults.set("done", forKey: "demo-setup")
    setup.show()
    setup.turnOn()
    setup.leave()
    setup.connected { _ in }
    check("Turned on after a not now, the last page comes all the same", setup.isShown)
    setup.show()
    setup.turnOn()
    var stages = [setup.stage]
    await until(12) { if stages.last != setup.stage { stages.append(setup.stage) }; return setup.stage == .done }
    check("Each answer leads on, up to the last page", stages == [.turningOn, .approve, .allow, .connecting, .done] && setup.isShown)
    defaults.set("notFiltering", forKey: "demo-setup")
    (setup, notices) = await launch()
    setup.show()
    setup.turnOn()
    stages = [setup.stage]
    await until(12) { if stages.last != setup.stage { stages.append(setup.stage) }; return setup.stage == .notFiltering }
    check("An extension whose filter macOS doesn’t start isn’t called watching", !stages.contains(.done) && setup.stage == .notFiltering && setup.isUnfinished)
    defaults.removeObject(forKey: "demo-setup")
    (setup, notices) = await launch()
    setup.decide(isFilterOn: true)
    check("Quit before the last page, it is there again", setup.isShown)
    setup.finish { _ in }
    (setup, notices) = await launch()
    setup.decide(isFilterOn: true)
    check("Done is done", !setup.isShown && !notices.waits)
    var said: String?
    setup.show()
    setup.connected { said = $0 }
    check("And turning it on again later ends with a word, not with the same questions", !setup.isShown && said != nil)
}

NSApplication.shared.setActivationPolicy(.prohibited)
Task {
    let parts: [(String, () async -> Void)] = [
        ("graph", { checkGraph() }), ("setup", checkSetup), ("rules", checkRules), ("updates", checkUpdates), ("packets", checkPackets), ("connections", checkConnections), ("scan", checkScan)
    ]
    let wanted = CommandLine.arguments.dropFirst()
    for (name, check) in parts where wanted.isEmpty || wanted.contains(name) { await check() }
    print(failures == 0 ? "\nEverything is as it should be." : "\n\(failures) failed.")
    exit(failures == 0 ? 0 : 1)
}
NSApplication.shared.run()

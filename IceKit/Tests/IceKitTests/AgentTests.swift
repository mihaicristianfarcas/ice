import Foundation
import SQLite3
import Testing
@testable import IceKit

private let now = Date(timeIntervalSince1970: 1_800_000_000)

private func file() -> String { FileManager.default.temporaryDirectory.appending(path: "agent-\(UUID().uuidString).sqlite").path }

private func program(_ name: String, _ path: String, bundle: String? = nil, signing: CodeSigningStatus = .developerID, arguments: [String] = []) -> ProcessSnapshot {
    ProcessSnapshot(pid: 400, name: name, executablePath: path, bundleIdentifier: bundle, arguments: arguments, codeSigning: CodeSigningInfo(status: signing))
}

private let browser = program("Birch", "/Applications/Birch.app/Contents/MacOS/Birch", bundle: "org.example.birch")
private let tool = program("fetchit", "/opt/homebrew/bin/fetchit", signing: .adHoc)
private let service = program("trustd", "/usr/libexec/trustd", signing: .apple)

private func flow(
    _ process: ProcessSnapshot = browser, to host: String = "api.example.com", minutesAgo: Double, lasting minutes: Double = 0, out: UInt64 = 100, in received: UInt64 = 900,
    state: FlowState = .closed, flags: [AnomalyFlag] = [], dns: DNSInfo? = nil, requests: [HTTPExchange] = []
) -> NetworkFlow {
    let start = now.addingTimeInterval(-minutesAgo * 60), last = start.addingTimeInterval(minutes * 60)
    return NetworkFlow(
        startedAt: start, lastActivityAt: last, endedAt: state == .active ? nil : last, direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4",
        localPort: 50_000, remoteHost: "203.0.113.9", remotePort: dns == nil ? 443 : 53, resolvedDomain: host, process: process, bytesOut: out, bytesIn: received,
        state: state, dnsInfo: dns, httpExchanges: requests, anomalies: flags
    )
}

private func lookup(_ name: String, minutesAgo: Double, flags: [AnomalyFlag] = []) -> NetworkFlow {
    flow(service, to: name, minutesAgo: minutesAgo, out: 40, in: 60, flags: flags, dns: DNSInfo(
        transactionID: 1, isResponse: true, queryName: name, queryType: "A", answers: [DNSAnswer(name: name, type: "A", value: "203.0.113.9", ttl: 60)]
    ))
}

private func warning(_ kind: AnomalyKind, _ severity: AnomalySeverity = .critical, _ detail: String = "") -> AnomalyFlag {
    AnomalyFlag(kind: kind, severity: severity, title: kind.displayName, detail: detail)
}

/// A record with these in it, and a reader that believes it is `now`.
private func reader(of flows: [NetworkFlow], contents: Bool = false, recorder: Recorder = .running(since: now.addingTimeInterval(-7_200)), _ prepare: (FlowDatabase) async throws -> Void = { _ in }) async throws -> RecordReader {
    let path = file(), db = try FlowDatabase(path: path)
    try await db.upsertFlows(flows)
    try await prepare(db)
    return RecordReader(path: path, showsContents: contents, version: "1", recorder: recorder, clock: { now })
}

private func question(hoursAgo: Double = 1, _ change: (inout Question) -> Void = { _ in }) -> Question {
    var question = Question(since: now.addingTimeInterval(-hoursAgo * 3_600))
    change(&question)
    return question
}

@Suite("Opening a record only to read it")
struct ReadOnlyTests {
    @Test func `nothing is made where there is nothing`() {
        let path = file()
        #expect { try FlowDatabase(reading: path) } throws: { if case FlowDatabaseError.missing = $0 { true } else { false } }
        #expect(!FileManager.default.fileExists(atPath: path))
    }

    @Test func `nothing can be changed, whatever is asked for`() async throws {
        let path = file(), db = try FlowDatabase(path: path)
        try await db.upsertFlows([flow(minutesAgo: 5)])
        try await db.saveCodable(FirewallPolicy(mode: .enforceRules), forKey: "firewall_policy")
        let reading = try FlowDatabase(reading: path)
        await #expect(throws: FlowDatabaseError.self) { try await reading.saveCodable(FirewallPolicy(), forKey: "firewall_policy") }
        await #expect(throws: (any Error).self) { try await reading.upsertFlows([flow(minutesAgo: 1)]) }
        try? await reading.clearAllFlows()
        #expect(try await db.queryFlows().count == 1)
        #expect(try await db.loadCodable(FirewallPolicy.self, forKey: "firewall_policy")?.mode == .enforceRules)
    }

    @Test func `it sees what the app just wrote, while the app has it open`() async throws {
        let path = file(), db = try FlowDatabase(path: path), reading = try FlowDatabase(reading: path)
        try await db.upsertFlows([flow(minutesAgo: 5)])
        #expect(try await reading.queryFlows().count == 1)
    }

    @Test func `a record of another version is left to the app`() throws {
        for (version, isNewer) in [(1, false), (3, true)] {
            let path = file()
            _ = try FlowDatabase(path: path)
            var handle: OpaquePointer?
            sqlite3_open(path, &handle)
            sqlite3_exec(handle, "PRAGMA user_version = \(version);", nil, nil, nil)
            sqlite3_close(handle)
            #expect { try FlowDatabase(reading: path) } throws: { if case FlowDatabaseError.otherVersion(isNewer) = $0 { true } else { false } }
        }
    }

    @Test(arguments: [true, false]) func `it can be read where no file may be made, as in a sandbox`(_ areLeft: Bool) async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "locked ? \(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let path = folder.appending(path: "ice.sqlite").path
        func write() async throws { try await FlowDatabase(path: path).upsertFlows([flow(minutesAgo: 5)]) }
        try await write()
        // macOS leaves the two files next to it behind, but nobody has to.
        if !areLeft { for end in ["-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + end) } }
        chmod(folder.path, 0o500)
        defer { chmod(folder.path, 0o700) }
        #expect(try await FlowDatabase(reading: path).queryFlows().count == 1)
    }
}

@Suite("Questions to the record")
struct RecordReaderTests {
    @Test(arguments: [
        ("15m", 900.0), ("24h", 86_400), ("1.5h", 5_400), ("7d", 604_800), ("2w", 1_209_600), ("90s", 90), ("2027-01-15T07:00:00Z", 3_600), ("2027-01-15T09:00+02:00", 3_600)
    ]) func `a time is what it says`(_ text: String, _ secondsAgo: Double) throws {
        #expect(try Question.moment(text, now: now).timeIntervalSince1970 == 1_800_000_000 - secondsAgo)
    }

    @Test(arguments: ["", "5x", "yesterday", "-5m", "24", "2027-02-30", "2027-01-15T25:00", "h", "1e9h", "٣h"]) func `what isn't a time is a mistake, not a day`(_ text: String) {
        #expect(throws: QuestionError.self) { try Question.moment(text, now: now) }
    }

    @Test func `a moment without a time zone is this Mac's`() throws {
        let date = try Question.moment("2026-12-30T14:05", now: now)
        #expect(Calendar.current.dateComponents([.year, .day, .hour, .minute], from: date) == DateComponents(year: 2026, day: 30, hour: 14, minute: 5))
        #expect(try Question.moment("2026-12-30", now: now) == Calendar.current.startOfDay(for: date))
    }

    @Test func `questions that can't be answered are said to be`() async throws {
        let reader = try await reader(of: [])
        for wrong in [question(hoursAgo: -1), question(hoursAgo: 24 * 100), question { $0.until = now.addingTimeInterval(-86_400) }, question { $0.limit = 0 }, question { $0.limit = 5_000 }] {
            await #expect(throws: QuestionError.self) { try await reader.overview(wrong) }
            await #expect(throws: QuestionError.self) { try await reader.connections(wrong) }
        }
    }

    @Test func `a connection that began earlier and still talks is part of the last minutes`() async throws {
        let long = flow(minutesAgo: 90, lasting: 89, state: .active), old = flow(tool, minutesAgo: 80, lasting: 1)
        let reader = try await reader(of: [long, old])
        let list = try await reader.connections(question(hoursAgo: 0.25))
        #expect(list.flows.map(\.id) == [long.id] && list.total == 1)
        #expect(try await reader.overview(question(hoursAgo: 0.25)).lines.map(\.app.name) == ["Birch"])
    }

    @Test func `the summary says what the window says`() async throws {
        let flows = [
            flow(minutesAgo: 5, out: 10, in: 5_000), flow(to: "cdn.example.net", minutesAgo: 9, out: 700, in: 100), flow(tool, minutesAgo: 20, out: 9_000, in: 50),
            flow(service, minutesAgo: 8), lookup("api.example.com", minutesAgo: 5.01)
        ]
        let overview = try await reader(of: flows).overview(question())
        let window = LineBoard(flows: flows, from: now.addingTimeInterval(-3_600), to: now)
        #expect(overview.lines.map(\.id) == window.lines.map(\.id) && overview.lines.map(\.bytes) == window.lines.map(\.bytes))
        #expect(overview.board.whole.sent == 9_850 && overview.lines.first { $0.app.name == "fetchit" }?.sent == 9_000)
        #expect(overview.json["lines"]?.items?.last?["app"] == "macOS")

        let sent = try await reader(of: flows).overview(question { $0.order = .sent; $0.limit = 1 })
        #expect(sent.lines.map(\.app.name) == ["fetchit"] && sent.total == 3)
    }

    @Test func `the window puts what needs its reader first, and who asks for the most traffic gets that`() async throws {
        let flows = [flow(minutesAgo: 5, in: 9_000), flow(tool, minutesAgo: 6, out: 1, in: 1, flags: [warning(.unsignedBinary)]), flow(service, minutesAgo: 8)]
        #expect(LineBoard(flows: flows, from: now.addingTimeInterval(-3_600), to: now).lines.first?.app.name == "fetchit")
        for order in [Question.Order.newest, .total] {
            #expect(try await reader(of: flows).overview(question { $0.order = order }).lines.map(\.app.name) == ["Birch", "fetchit", "macOS"])
        }
    }

    @Test func `beyond a day the hourly totals answer, and count nothing twice`() async throws {
        let reader = try await reader(of: [flow(minutesAgo: 5, out: 10, in: 20), flow(minutesAgo: 3 * 1_440, out: 1_000, in: 2_000), flow(tool, minutesAgo: 2 * 1_440, out: 7, in: 8)])
        let week = try await reader.overview(question(hoursAgo: 168))
        #expect(week.isByHour && week.board.whole.bytes == 3_045 && week.board.whole.sent == 1_017)
        let line = try #require(week.lines.first { $0.app.name == "Birch" })
        #expect(line.connections == 2 && line.lastAt.timeIntervalSince(line.firstAt) > 2.9 * 86_400)
        let middle = try await reader.overview(question(hoursAgo: 60) { $0.until = now.addingTimeInterval(-36 * 3_600) })
        #expect(!middle.isByHour && middle.lines.map(\.app.name) == ["fetchit"])
        let site = try await reader.overview(question(hoursAgo: 168) { $0.site = "api.example.com"; $0.app = "fetchit" })
        #expect(site.board.whole.bytes == 15)
    }

    @Test func `amounts are complete also when the oldest connections had to go`() async throws {
        let reader = try await reader(of: (1...10).map { flow(minutesAgo: Double($0) * 60, out: 1, in: 0) }) { try await $0.pruneFlows(keepLatest: 3, now: now) }
        let day = try await reader.overview(question(hoursAgo: 20))
        #expect(day.isByHour && day.board.whole.sent == 10)
        let list = try await reader.connections(question(hoursAgo: 20))
        #expect(list.total == 3 && list.notes.count == 1)
    }

    @Test func `an app is found by name, bundle ID, path or a part of its name`() async throws {
        let reader = try await reader(of: [flow(minutesAgo: 5), flow(to: "cdn.example.net", minutesAgo: 6), flow(tool, minutesAgo: 7), flow(service, minutesAgo: 8)])
        for name in ["Birch", "birch", "org.example.birch", "/Applications/Birch.app", "bir"] {
            #expect(try await reader.connections(question { $0.app = name }).total == 2, "\(name)")
            #expect(try await reader.overview(question { $0.app = name }).lines.count == 2, "\(name)")
        }
        #expect(try await reader.overview(question { $0.app = "macOS" }).lines.map(\.app.name) == ["trustd"])
        #expect(try await reader.connections(question { $0.app = "macos" }).total == 1)
        await #expect(throws: QuestionError.unknownApp("Oak", similar: [])) { try await reader.overview(question { $0.app = "Oak" }) }
    }

    @Test func `two programs of one name aren't mixed up`() async throws {
        let other = program("fetchit", "/private/tmp/fetchit", signing: .unsigned)
        let reader = try await reader(of: [flow(tool, minutesAgo: 5), flow(other, minutesAgo: 6)])
        await #expect(throws: QuestionError.severalApps("fetchit", ["/opt/homebrew/bin/fetchit", "/private/tmp/fetchit"])) {
            try await reader.connections(question { $0.app = "fetchit" })
        }
        #expect(try await reader.connections(question { $0.app = "/private/tmp/fetchit" }).total == 1)
        #expect(try await reader.overview(question()).json["lines"]?.items?.allSatisfy { $0["path"] != nil } == true)
    }

    @Test func `a site is found by its name or by a host in it`() async throws {
        let reader = try await reader(of: [flow(minutesAgo: 5), flow(tool, to: "cdn.example.com", minutesAgo: 6), flow(to: "cdn.example.net", minutesAgo: 7)])
        #expect(try await reader.connections(question { $0.site = "example.com" }).total == 2)
        #expect(try await reader.overview(question { $0.site = "api.example.com" }).lines.count == 2)
        #expect(try await reader.connections(question { $0.site = "example.com"; $0.search = "cdn" }).flows.map(\.displayDestination) == ["cdn.example.com"])
        await #expect(throws: QuestionError.unknownSite("example", similar: ["example.com", "example.net"])) { try await reader.connections(question { $0.site = "example" }) }
    }

    @Test func `lookups are only listed when somebody wants them`() async throws {
        let reader = try await reader(of: [flow(minutesAgo: 5), lookup("api.example.com", minutesAgo: 5.01)])
        #expect(try await reader.connections(question()).total == 1)
        #expect(try await reader.connections(question { $0.showsLookups = true }).total == 2)
    }

    @Test func `what is worth a look is what the window has a mark for`() async throws {
        let bad = flow(tool, minutesAgo: 5, flags: [warning(.knownMalicious), warning(.adHocSigned, .warning)])
        let reader = try await reader(of: [bad, flow(minutesAgo: 6, flags: [warning(.knownTracker, .warning)]), lookup("api.example.com", minutesAgo: 5.01, flags: [warning(.knownMalicious)])])
        // Whoever asked for the name isn't to blame, only who went there.
        let list = try await reader.connections(question { $0.show = .toLookAt })
        #expect(list.flows.map(\.id) == [bad.id])
        #expect(list.json["connections"]?.items?.first?["toLookAt"] == ["Known to be harmful"] && list.json["connections"]?.items?.first?["alsoNoted"] == ["No verified developer"])
        #expect(try await reader.overview(question { $0.show = .toLookAt }).lines.map(\.app.name) == ["fetchit"])
        #expect(try await reader.overview(question { $0.show = .toLookAt; $0.app = "macOS" }).lines.isEmpty)
        #expect(try await reader.status().toLookAt.map(\.app) == ["fetchit"])
    }

    @Test func `what was called fine is fine here as well`() async throws {
        let reader = try await reader(of: [flow(tool, minutesAgo: 5, flags: [warning(.knownMalicious)])]) {
            try await $0.saveCodable([AlertMuteRule(appKey: tool.appKey, appDisplayName: "fetchit", anomalyKind: .knownMalicious)], forKey: "alert_mute_rules")
        }
        #expect(try await reader.connections(question { $0.show = .toLookAt }).total == 0)
        #expect(try await reader.status().toLookAt.isEmpty)
    }

    @Test func `new is only said with something to compare to`() async throws {
        let first = try await reader(of: [flow(minutesAgo: 5)]).overview(question { $0.show = .new })
        #expect(first.lines.isEmpty && !first.notes.isEmpty)
        let reader = try await reader(of: [flow(minutesAgo: 3 * 1_440), flow(minutesAgo: 5), flow(to: "cdn.example.net", minutesAgo: 5), flow(tool, minutesAgo: 6)])
        #expect(try await reader.overview(question { $0.show = .new }).lines.map(\.app.name).sorted() == ["Birch", "fetchit"])
        #expect(try await reader.overview(question { $0.show = .new; $0.app = "Birch" }).lines.map(\.site.name) == ["example.net"])
    }

    @Test func `silence isn't called silence when nobody listened`() async throws {
        let stopped = try await reader(of: [flow(minutesAgo: 90, state: .active)], recorder: .stopped)
        #expect(try await stopped.overview(question()).notes.count == 1)
        #expect(try await stopped.connections(question()).notes.count == 1)
        #expect(try await stopped.status().json["isRecording"] == false)
        // Up to when Ice listened, the answer is complete.
        #expect(try await stopped.connections(question(hoursAgo: 3) { $0.until = now.addingTimeInterval(-100 * 60) }).notes.isEmpty)
        #expect(try await reader(of: []).overview(question()).notes.isEmpty)
    }

    @Test func `an Ice without its filter says that it misses connections`() async throws {
        func asked(_ isMissing: Bool, _ recorder: Recorder = .running(since: now.addingTimeInterval(-7_200))) async throws -> RecordReader {
            try await reader(of: [flow(minutesAgo: 5)], recorder: recorder) { try await $0.saveCodable(isMissing, forKey: RecordReader.filterMissingKey) }
        }
        let blind = try await asked(true)
        #expect(try await blind.status().text.contains("misses connections"))
        #expect(try await blind.overview(question()).notes.count == 1)
        #expect(try await blind.connections(question()).notes.count == 1)
        #expect(try await !asked(false).status().text.contains("misses connections"))
        #expect(try await asked(false).connections(question()).notes.isEmpty)
        // One that isn't running has more to say than that.
        #expect(try await !asked(true, .stopped).status().text.contains("misses connections"))
    }

    @Test func `reading is only on while there is something to read`() async throws {
        func reads(_ policy: DeepInspectPolicy) async throws -> JSON? { try await reader(of: []) { try await $0.saveCodable(policy, forKey: "deep_inspect_policy") }.status().json["readsContents"] }
        #expect(try await reads(DeepInspectPolicy(isEnabled: true, inspectedDomains: ["example.com"])) == true)
        // The switch stays on when the last app or site is taken off the list.
        #expect(try await reads(DeepInspectPolicy(isEnabled: true)) == false)
        #expect(try await reads(DeepInspectPolicy(isEnabled: false, inspectedDomains: ["example.com"])) == false)
        // Somebody stopped it in System Settings, and Ice's own switch still says what the reader wanted.
        let stopped = try await reader(of: []) {
            try await $0.saveCodable(DeepInspectPolicy(isEnabled: true, inspectedDomains: ["example.com"]), forKey: "deep_inspect_policy")
            try await $0.saveCodable(true, forKey: RecordReader.readingStoppedKey)
        }
        #expect(try await stopped.status().json["readsContents"] == false)
    }

    @Test func `a record that had to start over doesn't make a blocking Ice look like one that only watches`() async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "agent-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let path = folder.appending(path: "ice.sqlite").path, db = try FlowDatabase(path: path)
        func said() async throws -> [JSON?] {
            let json = try await RecordReader(path: path, recorder: .running(since: now), clock: { now }).status().json
            return [json["mode"], json["rules"], json["readsContents"]]
        }
        let blocking = FirewallPolicy(mode: .enforceRules, rules: [FirewallRule(name: "Block Birch", action: .block, bundleIdentifier: "org.example.birch")])
        #expect(try await said() == [.text(FirewallMode.observeOnly.words), 0, false])
        try JSONEncoder().encode(blocking).write(to: folder.appending(path: IceSharedContainer.firewallPolicyURL.lastPathComponent))
        try JSONEncoder().encode(DeepInspectPolicy(isEnabled: true, inspectedDomains: ["example.com"])).write(to: folder.appending(path: IceSharedContainer.policyURL.lastPathComponent))
        #expect(try await said() == [.text(FirewallMode.enforceRules.words), 1, true])
        // What the record says comes first, as in the app.
        try await db.saveCodable(FirewallPolicy(), forKey: "firewall_policy")
        #expect(try await said() == [.text(FirewallMode.observeOnly.words), 0, true])
    }

    @Test func `open means that it was open while this Ice was running`() async throws {
        let flows = [flow(minutesAgo: 5, state: .active), flow(tool, minutesAgo: 600, lasting: 1, state: .active)]
        func states(_ recorder: Recorder) async throws -> [FlowState] { try await reader(of: flows, recorder: recorder).connections(question(hoursAgo: 20)).flows.map(\.state) }
        #expect(try await states(.running(since: now.addingTimeInterval(-7_200))) == [.active, .closed])
        #expect(try await states(.stopped) == [.closed, .closed])
        #expect(try await states(.unknown) == [.active, .active])
    }

    @Test func `whoever has the record open is found`() async throws {
        let path = file(), db = try FlowDatabase(path: path)
        // This program has it open, and isn't Ice.
        #expect(Recorder.of(path) == .stopped)
        #expect(Recorder.of("/nowhere/ice.sqlite") == .unknown)
        withExtendedLifetime(db) {}
    }
}

@Suite("One connection, for an agent")
struct OpenedConnectionTests {
    private static let key = "ghp_" + String(repeating: "aB3", count: 12)
    private let talk = flow(
        program("fetchit", "/opt/homebrew/bin/fetchit", arguments: ["fetchit", "--token", "hunter2hunter2", "upload"]), minutesAgo: 5,
        flags: [warning(.sensitiveDataLeak, .critical, "Detected GitHub Token in POST /private/diary body.")],
        requests: [HTTPExchange(
            method: "POST", path: "/private/diary?session_id=abc123&page=2", host: "api.example.com",
            requestHeaders: [HTTPHeader(name: "Authorization", value: "Bearer abcdefghijk"), HTTPHeader(name: "Content-Type", value: "application/json"), HTTPHeader(name: "Accept", value: "*/*")],
            requestBody: Data(#"{"note":"dear diary","password":"open \"sesame\" now","key":"\#(OpenedConnectionTests.key)"}"#.utf8),
            statusCode: 200, responseHeaders: [HTTPHeader(name: "Set-Cookie", value: "id=42")], responseBody: Data("fine".utf8), isDecrypted: true
        )]
    )

    @Test func `it is found by the short ID, however it is written`() async throws {
        let reader = try await reader(of: [talk, flow(minutesAgo: 6)]), id = talk.id
        for text in [String(id.uuidString.prefix(13)), id.uuidString, String(id.uuidString.prefix(13)).lowercased(), " \(id.uuidString.prefix(13)) "] { #expect(try await reader.connection(text).flow.id == id) }
        await #expect(throws: QuestionError.unknownConnection("00000000-0000")) { try await reader.connection("00000000-0000") }
        for text in ["", "%", "'; DROP TABLE flows", "3F2504E", "ZZZZZZZZ-ZZZZ"] { await #expect(throws: QuestionError.unclearID(text.uppercased())) { try await reader.connection(text) } }
    }

    @Test func `IDs that begin alike are given whole, and each opens its own connection`() async throws {
        // As macOS has given them out: thousands of connections with one beginning, and only the end counts on.
        let alike = ["8A3900", "693900", "683900"].enumerated().map { index, end in
            var one = NetworkFlow(id: UUID(uuidString: "3F2504E0-4F89-4940-6451-646464\(end)")!, startedAt: now.addingTimeInterval(-300 - Double(index)), direction: .outbound,
                transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 50_000, remoteHost: "203.0.113.9", remotePort: 443, resolvedDomain: "\(index).example.com", process: browser)
            one.state = .closed
            return one
        }
        let other = flow(minutesAgo: 3), reader = try await reader(of: alike + [other])
        let ids = try #require(try await reader.connections(question()).json["connections"]?.items?.compactMap { $0["id"]?.string })
        #expect(Set(ids) == Set(alike.map(\.id.uuidString) + [String(other.id.uuidString.prefix(13))]))
        for one in alike { #expect(try await reader.connection(one.id.uuidString).flow.id == one.id) }
        await #expect(throws: QuestionError.severalConnections("3F2504E0-4F89")) { try await reader.connection("3F2504E0-4F89") }
    }

    @Test func `an amount macOS didn't count isn't called nothing`() async throws {
        var silent = flow(to: "silent.example.com", minutesAgo: 5, out: 0, in: 0), half = flow(to: "half.example.com", minutesAgo: 4, out: 2_000, in: 0)
        (silent.isUncounted, half.isUncounted) = (true, true)
        let list = try await reader(of: [silent, half, flow(to: "empty.example.com", minutesAgo: 3, out: 0, in: 0)]).connections(question()).text.split(separator: "\n")
        func line(_ host: String) throws -> Substring { try #require(list.first { $0.contains(host) }) }
        #expect(try line("silent").contains("not counted") && !line("silent").contains("0 bytes"))
        #expect(try line("half").contains("at least 2 KB"))
        #expect(try line("empty").contains("0 bytes"))
    }

    @Test func `a lookup and the connection after it are told apart`() async throws {
        let asked = flow(tool, to: "example.com", minutesAgo: 5, dns: DNSInfo(transactionID: 1, isResponse: true, queryName: "example.com", queryType: "A", answers: []))
        let text = try await reader(of: [asked, flow(tool, to: "example.com", minutesAgo: 5)]).overview(question { $0.app = "fetchit" }).text
        #expect(text.contains("fetchit  Lookup of example.com") && text.contains("fetchit  example.com"))
    }

    @Test func `what was said stays out, down to the page that was asked for`() async throws {
        let answer = try await reader(of: [talk]).connection(talk.id.uuidString)
        for text in [answer.json.line, answer.text] {
            for word in ["diary", "sesame", "hunter2", "Bearer", Self.key, "Set-Cookie"] { #expect(!text.contains(word), "\(word)") }
            #expect(text.contains("--contents") && text.contains("Sent a secret") && text.contains("--token … upload"))
        }
    }

    @Test func `with contents it can be read, without the secrets`() async throws {
        let reader = try await reader(of: [talk], contents: true)
        let list = try await reader.connection(talk.id.uuidString).json
        #expect(list["said"]?["requests"]?.items?.first?["asked"] == "POST https://api.example.com/private/diary?session_id=••••••&page=2")
        let answer = try await reader.connection(talk.id.uuidString, request: 1), said = try #require(answer.json["said"])
        #expect(said["sentHeaders"] == ["Authorization: ••••••", "Content-Type: application/json", "Accept: */*"] && said["receivedHeaders"] == ["Set-Cookie: ••••••"])
        #expect(said["sentBody"]?.string?.contains("dear diary") == true && said["receivedBody"] == "fine")
        for text in [answer.json.line, answer.text] { for word in ["sesame", "hunter2", "abcdefghijk", Self.key] { #expect(!text.contains(word), "\(word)") } }
        await #expect(throws: QuestionError.noSuchRequest(2, of: 1)) { try await reader.connection(talk.id.uuidString, request: 2) }
    }

    @Test func `the lookup before it is part of the story`() async throws {
        let one = flow(minutesAgo: 5), reader = try await reader(of: [one, lookup("api.example.com", minutesAgo: 5.01)])
        #expect(try await reader.connection(one.id.uuidString).story.stop(.lookedUp) != nil)
    }

    @Test(arguments: [
        (["mysql", "-pS3cret", "-u", "root", "shop"], ["mysql", "-p…", "-u", "…", "shop"]),
        (["curl", "-H", "X-Key: 1", "https://a:b@example.com/x"], ["curl", "-H", "…", "…"]),
        (["node", "--api-key=abc", "/Users/me/server.js", "0123456789abcdef0123"], ["node", "--api-key=…", "/Users/me/server.js", "…"]),
        (["python3", "-m", "http.server"], ["python3", "-m", "…"]), ([], [])
    ]) func `a command line gives no password away`(_ typed: [String], _ shown: [String]) {
        #expect(SensitiveDataScanner.hidingSecrets(in: typed) == shown)
    }

    @Test func `hiding secrets stays quick, whatever it is given`() {
        for text in [String(repeating: "a-", count: 12_000), String(repeating: "token", count: 5_000), String(repeating: "\"password\": \"\\", count: 2_000), String(repeating: "://", count: 8_000)] {
            // The time this thread worked, not the time on the clock: on a busy Mac it waits as well.
            let start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
            _ = SensitiveDataScanner.hidingSecrets(in: text)
            let took = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start
            #expect(took < 2_000_000_000)
        }
    }
}

@Suite("JSON for agents")
struct JSONTests {
    @Test func `it is JSON, in the order it was written`() throws {
        let json: JSON = .fields(["b": 1, "a": "line\none\t\"\\ é 🧊", "none": nil, "list": [true, .null, .number(1.5), .number(3)], "empty": [:]])
        #expect(json.line == #"{"b":1,"a":"line\none\t\"\\ é 🧊","list":[true,null,1.5,3],"empty":{}}"#)
        for text in [json.line, json.page] {
            let read = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
            #expect(read["a"] as? String == "line\none\t\"\\ é 🧊" && read.count == 4)
        }
        #expect(!json.line.contains("\n"))
    }

    @Test func `what can't be seen isn't passed on`() {
        // Colours for a terminal, a turned direction, letters without width, and a message in tag characters.
        let hidden = "a\u{1B}[31mb\u{202E}c\u{200B}d\u{E0049}\u{E0067}\u{FE0F}e\u{0}\r"
        #expect(JSON.text(hidden).line == #""a[31mbcde""#)
        #expect(JSON.fields(["x": .text("one\u{2028}two")]).line == #"{"x":"one\ntwo"}"#)
    }
}

@Suite("Talking to an agent")
struct AgentServerTests {
    private static let meta: JSON = ["io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": [:]]

    private func server(_ flows: [NetworkFlow] = [], contents: Bool = false) async throws -> AgentServer {
        AgentServer(reader: try await reader(of: flows, contents: contents), version: "1")
    }

    private func ask(_ server: inout AgentServer, _ method: String, _ params: [JSON.Field] = [], id: JSON = 1, meta: JSON? = meta) async throws -> JSON {
        let params: JSON = .object(params + (meta.map { [JSON.Field(name: "_meta", value: $0)] } ?? []))
        let line = try #require(await server.answer(to: Data(JSON.fields(["jsonrpc": "2.0", "id": id, "method": .text(method), "params": params]).line.utf8)))
        #expect(!line.contains(UInt8(ascii: "\n")))
        let answer = try JSON(parsing: line)
        #expect(answer["jsonrpc"] == "2.0" && answer["id"] == id)
        return answer
    }

    /// What is read has its fields in any order.
    private func sorted(_ json: JSON) -> JSON {
        switch json {
        case .object(let fields): .object(fields.map { .init(name: $0.name, value: sorted($0.value)) }.sorted { $0.name < $1.name })
        case .list(let items): .list(items.map(sorted))
        default: json
        }
    }

    private func call(_ server: inout AgentServer, _ tool: String, _ arguments: JSON = [:]) async throws -> JSON {
        try #require(try await ask(&server, "tools/call", [.init(name: "name", value: .text(tool)), .init(name: "arguments", value: arguments)])["result"])
    }

    @Test func `today's clients ask without introducing themselves`() async throws {
        var server = try await server()
        let found = try #require(try await ask(&server, "server/discover")["result"])
        #expect(found["resultType"] == "complete" && found["supportedVersions"]?.items?.first == "2026-07-28" && found["capabilities"]?["tools"] != nil)
        #expect(found["ttlMs"] != nil && found["cacheScope"] == "private" && found["_meta"]?["io.modelcontextprotocol/serverInfo"]?["name"] == "ice")
        let tools = try #require(try await ask(&server, "tools/list", id: "a")["result"])
        #expect(tools["resultType"] == "complete" && tools["ttlMs"] != nil && tools["cacheScope"] == "private")
        #expect(tools["tools"]?.items?.compactMap { $0["name"]?.string } == ["status", "summarize_traffic", "list_connections", "read_connection", "who_runs_address"])
        // No tool says that it changes anything, and none can.
        #expect(tools["tools"]?.items?.allSatisfy { $0["annotations"]?["readOnlyHint"] == true && $0["inputSchema"]?["additionalProperties"] == false } == true)
    }

    @Test func `requests that don't say which version they mean are turned away`() async throws {
        var server = try await server()
        #expect(try await ask(&server, "tools/list", meta: nil)["error"]?["code"] == -32602)
        #expect(try await ask(&server, "tools/list", meta: ["io.modelcontextprotocol/protocolVersion": "2026-07-28"])["error"]?["code"] == -32602)
        let old = try #require(try await ask(&server, "server/discover", meta: ["io.modelcontextprotocol/protocolVersion": "1900-01-01"])["error"])
        #expect(old["code"] == -32022 && old["data"]?["requested"] == "1900-01-01" && old["data"]?["supported"]?.items?.contains("2026-07-28") == true)
    }

    @Test(arguments: [("2025-11-25", "2025-11-25"), ("2024-11-05", "2024-11-05"), ("2023-01-01", "2025-11-25")])
    func `older clients introduce themselves first`(_ asked: String, _ agreed: String) async throws {
        var server = try await server()
        #expect(try await ask(&server, "ping", meta: nil)["result"] == [:])
        let hello = try await ask(&server, "initialize", [.init(name: "protocolVersion", value: .text(asked))], meta: nil)
        #expect(hello["result"]?["protocolVersion"]?.string == agreed && hello["result"]?["serverInfo"]?["name"] == "ice")
        #expect(await server.answer(to: Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8)) == nil)
        let tools = try #require(try await ask(&server, "tools/list", meta: nil)["result"])
        #expect(tools["tools"]?.items?.count == 5 && tools["resultType"] == nil && tools["_meta"] == nil)
    }

    @Test func `several messages at once are for the one version that had them`() async throws {
        var server = try await server()
        let batch = Data(#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/x"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#.utf8)
        #expect(try JSON(parsing: try #require(await server.answer(to: batch)))["error"]?["code"] == -32600)
        _ = try await ask(&server, "initialize", [.init(name: "protocolVersion", value: "2025-03-26")], meta: nil)
        #expect(try JSON(parsing: try #require(await server.answer(to: batch))).items?.count == 2)
    }

    @Test(arguments: [
        ("nonsense", -32700), ("", -32700), ("3", -32600), (#"{"id":1,"method":"ping"}"#, -32600), (#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#, -32600),
        (#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, -32600), (#"{"jsonrpc":"2.0","id":1}"#, -32600), (String(repeating: "[", count: 100_000), -32700)
    ] as [(String, Int64)]) func `nonsense gets an error, and the next question an answer`(_ line: String, _ code: Int64) async throws {
        var server = try await server()
        #expect(try JSON(parsing: try #require(await server.answer(to: Data(line.utf8))))["error"]?["code"] == .whole(code))
        #expect(try await ask(&server, "ping")["result"] != nil)
    }

    @Test func `notifications and answers get none`() async throws {
        var server = try await server()
        for line in [#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#, #"{"jsonrpc":"2.0","id":4,"result":{}}"#] {
            #expect(await server.answer(to: Data(line.utf8)) == nil)
        }
        #expect(try await ask(&server, "resources/list")["error"]?["code"] == -32601)
        #expect(try await ask(&server, "tools/call", [.init(name: "name", value: "block_app")])["error"]?["code"] == -32602)
    }

    @Test func `an answer is there as text and as data`() async throws {
        var server = try await server([flow(minutesAgo: 5)])
        // The reader's clock stands still, the server's doesn't.
        let result = try await call(&server, "list_connections", ["since": "2027-01-15T07:30:00Z", "app": "Birch", "limit": 5, "search": .null, "site": ""])
        let data = try #require(result["structuredContent"]), text = try #require(result["content"]?.items?.first?["text"]?.string)
        #expect(result["isError"] == false && data["connections"]?.items?.count == 1)
        #expect(sorted(try JSON(parsing: Data(text.utf8))).line == sorted(data).line)
        let id = try #require(data["connections"]?.items?.first?["id"])
        #expect(try await call(&server, "read_connection", ["connection": id])["structuredContent"]?["id"] == id)
        #expect(try await call(&server, "who_runs_address", ["address": "1.1.1.1"])["structuredContent"]?["number"] == "AS13335")
        #expect(try await call(&server, "status")["structuredContent"]?["version"] == "1")
    }

    @Test(arguments: [
        ("summarize_traffic", ["sinse": "1h"], "since"), ("summarize_traffic", ["since": "soon"], "15m"), ("summarize_traffic", ["limit": "5"], "whole number"),
        ("list_connections", ["show": "new"], "to_look_at"), ("list_connections", ["lookups": "yes"], "true or false"), ("read_connection", [:], "missing"),
        ("read_connection", ["connection": "3F2504E0-4F89", "request": 1], "no argument"), ("who_runs_address", ["address": "example.com"], "IP address"), ("status", ["x": 1], "none"), ("status", 5, "object")
    ] as [(String, JSON, String)]) func `a wrong question comes back with what would be right`(_ tool: String, _ arguments: JSON, _ hint: String) async throws {
        var server = try await server()
        let result = try await call(&server, tool, arguments)
        #expect(result["isError"] == true && result["content"]?.items?.first?["text"]?.string?.contains(hint) == true, "\(result.line)")
    }

    @Test func `requests can only be asked for where contents are shown`() async throws {
        func parameters(_ contents: Bool) async throws -> [String]? {
            var server = try await server(contents: contents)
            return try await ask(&server, "tools/list")["result"]?["tools"]?.items?[3]["inputSchema"]?["properties"]?.fields?.map(\.name).sorted()
        }
        #expect(try await parameters(false) == ["connection"])
        #expect(try await parameters(true) == ["connection", "request"])
    }
}

@Suite("Setting an agent up")
struct AgentSetupTests {
    @Test func `the command works wherever Ice is`() throws {
        #expect(AgentSetup.claudeCode.text(for: "/Applications/Ice.app/Contents/MacOS/ice-cli") == "claude mcp add --scope user ice -- /Applications/Ice.app/Contents/MacOS/ice-cli mcp")
        #expect(AgentSetup.codex.text(for: "/My Mac's/ice-cli") == #"codex mcp add ice -- '/My Mac'\''s/ice-cli' mcp"#)
        let json = try JSON(parsing: Data(AgentSetup.others.text(for: #"/a "b"/ice-cli"#).utf8))
        #expect(json["mcpServers"]?["ice"]?["command"] == #"/a "b"/ice-cli"# && json["mcpServers"]?["ice"]?["args"] == ["mcp"])
    }
}

@Suite("What is typed after ice-cli")
struct CommandLineOptionsTests {
    private func read(_ typed: String..., words: ClosedRange<Int> = 0...1) throws -> CommandLineOptions {
        try CommandLineOptions(typed, values: ["since", "limit", "show"], switches: ["json"], words: words, called: "ID")
    }

    @Test func `options and words can come in any order`() throws {
        let options = try read("--since", "2h", "name", "--json", "--limit=5")
        #expect(options["since"] == "2h" && options.words == ["name"] && options.has("json"))
        #expect(try options.whole("limit", or: 9) == 5)
        // The value of an option was once taken for the name.
        #expect(try read("--since", "24h").words.isEmpty)
        #expect(try read("--", "--json").words == ["--json"])
        #expect(try read("--show", "to-look-at").choice("show", of: Question.Show.allCases, or: .all) == .toLookAt)
    }

    @Test(arguments: [["--sinse", "2h"], ["--since"], ["--since", "--json"], ["--json=1"], ["-j"], ["a", "b"], ["--json", "--json"], ["--limit", "abc"], ["--limit", "0"], ["--show", "some"]])
    func `whatever isn't understood is a mistake`(_ typed: [String]) {
        #expect(throws: CommandLineOptions.Mistake.self) {
            let options = try CommandLineOptions(typed, values: ["since", "limit", "show"], switches: ["json"], words: 0...1)
            _ = try options.whole("limit", or: 1)
            _ = try options.choice("show", of: Question.Show.allCases, or: .all)
        }
    }

    @Test func `a word that is needed is asked for`() { #expect(throws: CommandLineOptions.Mistake("ID is missing.")) { try read("--json", words: 1...1) } }
}

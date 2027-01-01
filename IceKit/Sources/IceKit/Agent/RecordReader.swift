import Foundation

/// Answers questions about what Ice recorded, for whoever isn't the app: ice-cli, and an agent that uses it.
///
/// It can only read. The database is opened that way, so no question changes a rule, a setting or the record, whoever talked
/// the agent into asking. It opens the record for one question and lets go of it, so an agent that is idle for days holds nothing.
/// Its lines come from the same code as the window's, so both say the same.
public struct RecordReader: Sendable {
    private let path: String
    /// What was said on connections. Off unless the person who starts the program turns it on: an answer to an agent goes to
    /// whoever runs its model.
    public let showsContents: Bool
    private let version: String
    /// The app saves here whether it knows that it misses connections.
    public static let filterMissingKey = "filter_missing"
    /// The app saves here whether nothing is read although its switch is on.
    public static let readingStoppedKey = "reading_stopped"

    private let recorder: Recorder?
    private let clock: @Sendable () -> Date

    public init(path: String, showsContents: Bool = false, version: String = "") {
        self.init(path: path, showsContents: showsContents, version: version, recorder: nil, clock: { Date() })
    }

    /// With a clock of its own, for tests. `recorder` nil means looking for it.
    init(path: String, showsContents: Bool = false, version: String = "", recorder: Recorder?, clock: @escaping @Sendable () -> Date) {
        self.path = path
        self.showsContents = showsContents
        self.version = version
        self.recorder = recorder
        self.clock = clock
    }

    /// The record while it is open, and what has to be known to read it rightly.
    private struct Opened {
        let db: FlowDatabase
        let recorder: Recorder
        /// Ice runs, but macOS doesn't start its filter.
        let isFilterMissing: Bool
        /// What the reader of the window called fine.
        let fine: Set<String>

        /// As the window has it. A connection that was open when Ice was last quit isn't any more, whatever became of it.
        func tidy(_ flow: NetworkFlow) -> NetworkFlow {
            var flow = flow
            if !fine.isEmpty { flow.anomalies.removeAll { fine.contains(AlertMuteRule.key(appKey: flow.process.appKey, kind: $0.kind)) } }
            guard flow.state == .active else { return flow }
            switch recorder {
            case .running(let since) where flow.lastActivityAt >= since: break
            case .unknown: break
            default: flow.state = .closed
            }
            return flow
        }

        /// What there may be to look at, whoever it belongs to. Who is to blame for a warning can be somebody who wasn't asked about.
        func flagged(from: Date, to: Date) async throws -> [NetworkFlow] {
            try await db.flows(.init(from: from, to: to, isFlagged: true), take: tidy)
        }
    }

    private func open() async throws -> Opened {
        let db = try FlowDatabase(reading: path)
        let fine = try await db.loadCodable([AlertMuteRule].self, forKey: "alert_mute_rules") ?? []
        let isFilterMissing = try await db.loadCodable(Bool.self, forKey: Self.filterMissingKey) ?? false
        return Opened(db: db, recorder: recorder ?? .of(path), isFilterMissing: isFilterMissing, fine: Set(fine.map(\.id)))
    }

    /// Ice keeps its settings in the record, and in files beside it. After a damaged record it started a new one, which doesn't
    /// have them until something is changed. Ice goes by the file then, so the answer has to as well.
    private func setting<T: Decodable & Sendable>(_ key: String, or file: URL, in db: FlowDatabase, as type: T.Type = T.self) async -> T? {
        if let value = try? await db.loadCodable(type, forKey: key) { return value }
        let beside = URL(filePath: path).deletingLastPathComponent().appending(path: file.lastPathComponent)
        return (try? Data(contentsOf: beside)).flatMap { try? JSONDecoder().decode(type, from: $0) }
    }

    // MARK: Questions

    public func status() async throws -> Status {
        let now = clock(), opened = try await open(), db = opened.db
        let flagged = try await opened.flagged(from: now.addingTimeInterval(-86_400), to: now)
        let blame = Blame(flagged)
        var reasons: [String: (app: String, why: [String])] = [:], order: [String] = []
        for flow in flagged {
            let app = AppParty.of(flow.process)
            for flag in blame.flags(of: flow) {
                if reasons[app.id] == nil { order.append(app.id) }
                let why = PlainWords.reason(flag.kind)
                if reasons[app.id]?.why.contains(why) != true { reasons[app.id, default: (app.name, [])].why.append(why) }
            }
        }
        let isReadingStopped = try await db.loadCodable(Bool.self, forKey: Self.readingStoppedKey) ?? false
        let reading = await setting("deep_inspect_policy", or: IceSharedContainer.policyURL, in: db, as: DeepInspectPolicy.self)
        return Status(
            version: version, recorder: opened.recorder, isFilterMissing: opened.isFilterMissing, extent: try await db.extent(), keptSince: await db.keptSince,
            firewall: await setting("firewall_policy", or: IceSharedContainer.firewallPolicyURL, in: db) ?? FirewallPolicy(),
            readsAlong: reading?.hasActiveTargets == true && !isReadingStopped,
            toLookAt: order.compactMap { reasons[$0] }, showsContents: showsContents
        )
    }

    public func overview(_ question: Question) async throws -> Overview {
        let now = clock()
        try question.check(now: now)
        let opened = try await open(), db = opened.db
        let end = min(question.until ?? now, now), keptSince = await db.keptSince
        // The connections go back about a day. The hourly totals know the rest, by the hour.
        let isByHour = end.timeIntervalSince(question.since) > 86_400 + 60 || keptSince.map { $0 > question.since } ?? false
        let start = isByHour ? Date(timeIntervalSince1970: Double(HourlyRollup.hour(of: question.since))) : question.since

        var choice = FlowDatabase.Choice(from: start, to: end)
        let scope = try await scope(of: question, in: db, choice: &choice)
        let flagged = try await opened.flagged(from: start, to: end)
        let known = LineBoard.known(from: try await db.fetchTotals(before: question.since), before: question.since)

        let filter: LineBoard.Filter = switch question.show {
        case .all, .blocked: .all
        case .toLookAt: .flagged
        case .new: .new
        }
        // Amounts come from the totals, so the connections are only there for what there is to look at.
        let totals = isByHour ? try await db.fetchTotals(from: start, to: end).filter { row in
            choice.apps?.contains(row.app.id) ?? true && choice.sites?.contains(row.site.id) ?? true
        } : try await db.totals(of: choice)
        // A connection that began earlier counts as a whole, and first of all it counts.
        let first = totals.lazy.map(\.hourDate).min().map { min($0, start) } ?? start
        let board = LineBoard(
            flows: flagged, totals: [totals], scope: scope, filter: filter, search: question.search,
            from: first, to: end.addingTimeInterval(1), bars: 1, known: known, findings: Findings(in: flagged)
        )
        var lines = board.lines
        if question.show == .blocked { lines.removeAll { !$0.isBlocked } }
        switch question.order {
        // The window puts what needs its reader first. Whoever asks for the most traffic gets that, with macOS as a whole at the end.
        case .newest, .total:
            if question.show == .toLookAt { break }
            lines.sort { a, b in
                let isLast = a.id == AppParty.macOS.id
                return isLast != (b.id == AppParty.macOS.id) ? !isLast : (a.bytes, b.id) > (b.bytes, a.id)
            }
        case .sent: lines.sort { $0.sent > $1.sent }
        case .received: lines.sort { $0.bytes &- $0.sent > $1.bytes &- $1.sent }
        }

        var notes = await notes(opened, asked: end, now: now)
        if isByHour, start < question.since { notes.append("Amounts are kept by the hour here, so the first hour counts as a whole.") }
        if question.show == .new, known == nil { notes.append("Ice has less than a day from before that time, so it can’t say what is new.") }
        let shown = Array(lines.prefix(question.limit))
        return Overview(
            board: board, lines: shown, names: try await db.names(of: shown.compactMap(\.flaggedFlowID)), total: lines.count, from: start, to: end,
            knowsNew: known != nil, isByHour: isByHour, notes: notes
        )
    }

    public func connections(_ question: Question) async throws -> ConnectionList {
        let now = clock()
        try question.check(now: now)
        let opened = try await open(), db = opened.db
        let end = min(question.until ?? now, now)
        var choice = FlowDatabase.Choice(from: question.since, to: end)
        _ = try await scope(of: question, in: db, choice: &choice)
        choice.isBlocked = question.show == .blocked
        choice.isFlagged = question.show == .toLookAt
        choice.hasLookups = question.showsLookups || choice.isFlagged || choice.sites?.contains(SiteParty.lookups.id) == true
        choice.order = question.order

        let words = LineBoard.words(in: question.search)
        let blame = Blame(try await opened.flagged(from: question.since, to: end))
        let flows: [NetworkFlow], total: Int
        if words.isEmpty, question.show != .toLookAt {
            total = try await db.count(choice)
            choice.limit = question.limit
            flows = try await db.flows(choice, take: opened.tidy)
        } else {
            let showsAll = question.show != .toLookAt
            (flows, total) = try await db.some(of: choice, most: question.limit) { flow in
                let flow = opened.tidy(flow)
                guard showsAll || !blame.flags(of: flow).isEmpty else { return nil }
                guard words.isEmpty || LineBoard.matches(words, flow, app: AppParty.of(flow.process), site: flow.isLookup ? .lookups : SiteParty.of(flow)) else { return nil }
                return flow
            }
        }

        var notes = await notes(opened, asked: end, now: now)
        if let keptSince = await db.keptSince, keptSince > question.since {
            notes.append("Ice keeps the latest 25,000 connections. The list is only complete since \(PlainWords.moment(keptSince)). The summary knows how much moved before that.")
        }
        if question.show == .new { notes.append("Only the summary can tell what is new, so this shows everything.") }
        return ConnectionList(
            flows: flows, names: try await db.names(of: flows.map(\.id)), flags: Dictionary(flows.map { ($0.id, blame.flags(of: $0)) }) { first, _ in first }, total: total,
            from: question.since, to: end, notes: notes
        )
    }

    /// `request` opens one of the requests on it, counted from 1.
    public func connection(_ id: String, request: Int? = nil) async throws -> OpenedConnection {
        let id = id.trimmingCharacters(in: .whitespaces).uppercased()
        guard (8...36).contains(id.count), id.allSatisfy({ $0.isASCII && ($0.isHexDigit || $0 == "-") }) else { throw QuestionError.unclearID(id) }
        let now = clock(), opened = try await open(), db = opened.db
        let found = try await db.flows(withID: id).map(opened.tidy)
        guard found.count < 2 else { throw QuestionError.severalConnections(id) }
        guard var flow = found.first else { throw QuestionError.unknownConnection(id) }

        let before = try await db.flows(.init(from: flow.startedAt.addingTimeInterval(-LookupIndex.reach), to: flow.startedAt.addingTimeInterval(1)))
        let seesLookups = try await db.hasLookups(around: flow.startedAt)
        let said: OpenedConnection.Said
        if showsContents {
            let whole = await db.withContents(flow), requests = whole.httpExchanges
            if let request {
                guard requests.indices.contains(request - 1) else { throw QuestionError.noSuchRequest(request, of: requests.count) }
                said = .request(requests[request - 1], number: request)
            } else if !requests.isEmpty {
                said = .requests(Array(requests.prefix(50)), total: requests.count)
            } else if !whole.payloadChunks.isEmpty {
                func side(_ isOutbound: Bool) -> Data { whole.payloadChunks.filter { $0.isOutbound == isOutbound }.reduce(into: Data()) { $0.append($1.data) } }
                said = .conversation(sent: side(true), received: side(false))
            } else {
                said = .nothing
            }
        } else {
            let count = try await db.countContents(of: flow.id)
            said = count == 0 ? .nothing : .kept(count)
        }
        // Passwords get handed over this way, and that has nothing to do with what was said on the connection.
        flow.process = flow.process.with(arguments: SensitiveDataScanner.hidingSecrets(in: flow.process.arguments))
        return OpenedConnection(
            flow: flow, name: try await db.names(of: [flow.id])[flow.id] ?? flow.id.uuidString, story: FlowStory(flow: flow, lookup: LookupIndex(before).lookup(for: flow), seesLookups: seesLookups, now: now), said: said,
            notes: flow.state == .active || opened.recorder != .stopped ? [] : opened.recorder.notes(last: nil)
        )
    }

    // MARK: -

    /// Silence only means something when somebody listened.
    private func notes(_ opened: Opened, asked end: Date, now: Date) async -> [String] {
        if opened.recorder != .stopped { return opened.recorder.notes(last: nil, isFilterMissing: opened.isFilterMissing) }
        guard let last = try? await opened.db.extent().last, last < end else { return [] }
        return opened.recorder.notes(last: last)
    }

    /// Finds whom the question names, and lets the database pick theirs.
    private func scope(of question: Question, in db: FlowDatabase, choice: inout FlowDatabase.Choice) async throws -> LineBoard.Scope {
        var app: AppParty?, site: SiteParty?
        if let name = question.app {
            let found = try await self.app(name, in: db, from: choice.from, to: choice.to)
            app = found
            choice.apps = found == .macOS ? Set(try await db.programs().map(\.app).filter(\.isSystem).map(\.id)) : [found.id]
        }
        if let name = question.site {
            let found = try await self.site(name, in: db)
            site = found
            choice.sites = [found.id]
        }
        return switch (app, site) {
        case (nil, nil): .everything
        case (.macOS?, _): .system
        case (let app?, nil): .app(app.id)
        case (nil, let site?): .site(site.id)
        case (let app?, let site?): .pair(app: app.id, site: site.id)
        }
    }

    private func app(_ name: String, in db: FlowDatabase, from: Date, to: Date) async throws -> AppParty {
        let wanted = name.trimmingCharacters(in: .whitespaces).lowercased()
        if wanted == "macos" { return .macOS }
        // Who was online in that time comes first. An older copy of the same program doesn't get in the way.
        for programs in [try await db.programs(from: from, to: to), try await db.programs()] {
            if let exact = programs.first(where: { $0.app.id == name }) { return exact.app }
            let same = Self.apps(programs.filter { [$0.app.name, $0.app.path, $0.key].contains { $0.lowercased() == wanted } })
            if same.count == 1 { return same[0] }
            if same.count > 1 { throw QuestionError.severalApps(name, same.prefix(10).map(\.id)) }
            let similar = Self.apps(programs.filter { !wanted.isEmpty && $0.app.name.lowercased().contains(wanted) })
            if similar.count == 1 { return similar[0] }
            if similar.count > 1 { throw QuestionError.severalApps(name, Self.names(similar.map(\.name))) }
        }
        throw QuestionError.unknownApp(name, similar: Self.names(try await db.programs().map(\.app.name).filter { wanted.contains($0.lowercased()) }))
    }

    private static func apps(_ programs: [(app: AppParty, key: String)]) -> [AppParty] {
        var seen: Set<String> = []
        return programs.map(\.app).filter { seen.insert($0.id).inserted }
    }

    private static func names(_ names: [String]) -> [String] { Array(Set(names).sorted().prefix(10)) }

    private func site(_ name: String, in db: FlowDatabase) async throws -> SiteParty {
        let wanted = name.trimmingCharacters(in: .whitespaces).lowercased(), sites = try await db.sites()
        let own = SiteParty.of(destination: wanted).id
        if let site = sites.first(where: { $0.id == name || $0.name.lowercased() == wanted || $0.id == own }) { return site }
        let similar = sites.filter { !wanted.isEmpty && $0.name.lowercased().contains(wanted) }
        if similar.count == 1 { return similar[0] }
        throw QuestionError.unknownSite(name, similar: Self.names(similar.map(\.name)))
    }
}

extension ProcessSnapshot {
    func with(arguments: [String]) -> ProcessSnapshot {
        ProcessSnapshot(
            pid: pid, name: name, executablePath: executablePath, bundleIdentifier: bundleIdentifier, bundleName: bundleName, arguments: arguments, userID: userID,
            codeSigning: codeSigning, ancestry: ancestry, binarySHA256: binarySHA256, launchPersistence: launchPersistence, actingProcessPID: actingProcessPID,
            actingProcessName: actingProcessName, actingExecutablePath: actingExecutablePath, binaryModifiedAt: binaryModifiedAt, quarantineInfo: quarantineInfo,
            runtimeCodeSigningValid: runtimeCodeSigningValid, isDebugged: isDebugged, injectedLibraries: injectedLibraries
        )
    }
}

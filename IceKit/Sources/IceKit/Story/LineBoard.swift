import Foundation

/// The handful of lines on screen, folded from thousands of connections.
///
/// Lookups belong to the connection they led to, helpers to their app, macOS services to one row, and hosts to
/// their site. Nothing is dropped: every connection stays reachable through the line it was folded into.
///
/// Over more than a day the connections themselves aren't all there any more. Then the hourly totals say how much
/// went where and when, and the connections that are left say what can still be opened.
public struct LineBoard: Hashable, Sendable {
    public enum Scope: Hashable, Sendable {
        case everything
        case system
        case app(String)
        case site(String)
        /// One app and one site, when only their totals are left.
        case pair(app: String, site: String)
    }

    public enum Filter: Hashable, Sendable { case all, flagged, new }

    public struct Line: Identifiable, Hashable, Sendable {
        public let id: String
        public let app: AppParty
        public let site: SiteParty
        /// How many other sites (or, for macOS, services) the line stands for.
        public let others: Int
        /// The full host when the line leads to only one, so nothing is hidden behind the site name.
        public let host: String
        public let bars: [LineBar]
        public let flowIDs: [UUID]
        public let bytes: UInt64
        /// How much of it went out.
        public let sent: UInt64
        public let connections: Int
        public let blocked: Int
        public let firstAt: Date
        public let lastAt: Date
        public let isTalking: Bool
        public let flag: AnomalyFlag?
        public let flaggedFlowID: UUID?
        public let isNew: Bool
        /// Where a click leads.
        public let opens: Destination
        /// What the line is made of: one line for each site, as many as were asked for with ``Branching``.
        public internal(set) var branches: [Line] = []
        /// The reader's rules keep the app from everywhere this line goes. What is drawn on it was before that.
        public let isCut: Bool
        /// Stands for the sites that got no line of their own, so that none is missing.
        public internal(set) var isRest = false

        /// What there is to see and to open of it.
        public var rows: [Line] { branches.isEmpty ? [self] : branches }
        public var isBlocked: Bool { blocked > 0 }
        /// What needs the reader comes first, the worst before the rest. Within the same urgency, whoever moved the most.
        public var urgency: Int { LineBoard.urgency(of: flag) }
        /// Where it goes, in words. Asking for a name isn't going there, and the connection that did may be the next line.
        public var place: String { site == .lookups && host != site.name ? "Lookup of \(host)" : host }
    }

    /// Every app with the sites it goes to, each on a line of its own.
    public struct Branching: Sendable {
        /// The most lines an app gets. With more sites than that, the last one stands for the rest.
        public static let most = 8
        /// The same for a search, where what is folded away would be as good as not found.
        public static let mostFound = 40
        let limit: Int
        /// The lines each app had before, by the ID of its line. They keep their place, so nothing slides from under the pointer.
        let shown: [String: [String]]
        /// Whether one that turned out to be worth a look still goes to the top. Not while the pointer is on one of them.
        let raises: Bool

        public init(limit: Int = Branching.most, shown: [String: [String]] = [:], raises: Bool = true) {
            self.limit = max(2, limit)
            self.shown = shown
            self.raises = raises
        }
    }

    public enum Destination: Hashable, Sendable {
        case scope(Scope)
        case flow(UUID)
    }

    /// Everything on the board drawn as one line, for the top of a page about one app or one site.
    public struct Whole: Hashable, Sendable {
        public let bars: [LineBar]
        public let bytes: UInt64
        public let sent: UInt64
        public let apps: Int
        public let sites: Int
        public let connections: Int
        public let isTalking: Bool
    }

    public private(set) var lines: [Line]
    /// The lines as they stand under each other.
    public var rows: [Line] { lines.flatMap(\.rows) }
    public let whole: Whole
    public private(set) var total: Int
    /// How many pairs of an app and a site a search found.
    public let matches: Int
    /// Apps with something to look at.
    public let flagged: Int
    public private(set) var new: Int
    public let span: ClosedRange<Date>
    /// Which time each bar stands for, the same for every line.
    public let axis: BarAxis

    public static let empty = LineBoard(flows: [], from: .distantPast, to: .distantPast)
    public static let barCount = 90

    /// `known` is everything seen before this span, from ``known(from:before:)``. Without it nothing is called new.
    /// With `totals`, every amount comes from them and none from the connections, so nothing counts twice. They can
    /// come in parts, so that a long list doesn't have to be copied to add a few rows.
    /// What is in `findings` counts as something to look at even if it was before `start`.
    /// With `branching`, the line of an app also has one for each of its sites. Not for macOS, which stays one line. A
    /// search then answers with the apps, and under each the sites it found.
    public init(
        flows: [NetworkFlow],
        totals: [[HourlyRollup]]? = nil,
        scope: Scope = .everything,
        filter: Filter = .all,
        search: String = "",
        from start: Date,
        to end: Date,
        bars barCount: Int = LineBoard.barCount, isClock: Bool = false,
        known: Set<String>? = nil,
        findings: Findings? = nil,
        branching: Branching? = nil,
        policy: FirewallPolicy? = nil
    ) {
        struct Group {
            var app: AppParty
            var buckets: [(out: UInt64, in: UInt64)]
            var sites: [String: (party: SiteParty, bytes: UInt64, host: String, hostCount: Set<String>)] = [:]
            var services: Set<String> = []
            var ids: [UUID] = []
            var bytes: UInt64 = 0
            var sent: UInt64 = 0
            var connections = 0
            var blocked = 0
            var firstAt = Date.distantFuture
            var lastAt = Date.distantPast
            var talking = false
            var flag: AnomalyFlag?
            var flaggedID: UUID?
            var new = false
            /// Nil while there is only a lookup. One place that is still open is enough, and the line isn't cut.
            var cut: Bool?
            /// The newest connection, and the newest that carried something. Lookups only count among lookups.
            var newest: [String: UUID] = [:]
            var newestWithBytes: [String: UUID] = [:]
        }
        /// By the line they belong to, then by their own ID.
        var parts: [String: [String: Group]] = [:]
        struct Place: Hashable { let host: String, ip: String, organization: String? }
        struct Way: Hashable { let program: String, host: String, ip: String, port: UInt16, direction: FlowDirection }
        // The same answer for every connection from one program to one place, and most have been there before.
        var cutWays: [Way: Bool] = [:]
        let rules = policy.flatMap { $0.mode == .observeOnly || !$0.rules.contains { $0.action == .block } ? nil : $0 }
        func isCut(_ flow: NetworkFlow, program: String) -> Bool {
            guard let rules else { return false }
            let way = Way(program: program, host: flow.resolvedDomain ?? "", ip: flow.remoteHost, port: flow.remotePort, direction: flow.direction)
            if let known = cutWays[way] { return known }
            let answer = rules.cuts(flow, at: end)
            cutWays[way] = answer
            return answer
        }

        var groups: [String: Group] = [:]
        let noBytes = [(out: UInt64, in: UInt64)](repeating: (0, 0), count: barCount)
        var allBuckets = noBytes
        var allApps: Set<String> = [], allSites: Set<String> = []
        var allBytes: UInt64 = 0, allSent: UInt64 = 0, allCount = 0, allTalking = false
        var appByPath: [String: AppParty] = [:], siteByPlace: [Place: SiteParty] = [:]
        let words = Self.words(in: search)
        // A search finds the connection. Its lookup is a stop on it, so it only answers when nothing followed.
        let reached = words.isEmpty ? [] : Set(flows.lazy.filter { !$0.isLookup }.map(\.displayDestination))
            .union((totals ?? []).lazy.joined().filter { $0.site != .lookups }.map(\.destination))
        let length = max(1, end.timeIntervalSince(start))
        let width = length / Double(barCount)
        axis = BarAxis(start: start, width: width, isClock: isClock)
        let blame = findings?.blame ?? Blame(flows)
        var toLookAt = findings?.apps ?? []

        let branching = scope == .everything ? branching : nil
        /// The line something belongs to, if it is on this page at all.
        func key(_ app: AppParty, _ site: SiteParty) -> String? {
            switch scope {
            case .everything:
                // A search answers with pairs, since either end may be what matched.
                if !words.isEmpty { return branching == nil ? "\(app.id)|\(site.id)" : app.id }
                return filter == .all && app.isSystem ? AppParty.macOS.id : app.id
            case .system: return app.isSystem ? app.id : nil
            case .app(let id): return app.id == id ? "\(app.id)|\(site.id)" : nil
            case .site(let id): return site.id == id ? "\(app.id)|\(site.id)" : nil
            case .pair(let one, let other): return app.id == one && site.id == other ? "\(app.id)|\(site.id)" : nil
            }
        }
        func isNew(_ app: AppParty, key: String, site: SiteParty, destination: String) -> Bool {
            guard let known, site != .lookups, !app.isSystem, site.id != "lan", site.id != "here" else { return false }
            return !known.contains(Self.knownKey(app: key, site: site.id)) && !known.contains(Self.knownKey(app: key, site: "ip:\(destination)"))
        }
        func part(_ app: AppParty, _ site: SiteParty, of key: String) -> String? {
            branching == nil || key == AppParty.macOS.id ? nil : "\(app.id)|\(site.id)"
        }
        func empty(_ key: String, _ app: AppParty) -> Group { Group(app: key == AppParty.macOS.id ? .macOS : app, buckets: noBytes) }

        // Newest first, so the first id in a group is the one worth opening. Places are sorted, not the
        // connections: those are large, and this runs over all of them once a second.
        let order = flows.indices.filter { flows[$0].lastActivityAt >= start && flows[$0].startedAt <= end }
            .sorted { flows[$0].startedAt > flows[$1].startedAt }
        for index in order {
            let flow = flows[index]
            let pathKey = flow.process.executablePath + "#" + flow.process.displayName
            let app = appByPath[pathKey] ?? AppParty.of(flow.process)
            appByPath[pathKey] = app
            let destination = flow.displayDestination
            let site: SiteParty
            if flow.isLookup {
                site = .lookups
            } else {
                let place = Place(host: destination, ip: flow.remoteHost, organization: flow.ipIntelligence?.organization)
                site = siteByPlace[place] ?? SiteParty.of(flow)
                siteByPlace[place] = site
            }

            guard let key = key(app, site) else { continue }
            if !words.isEmpty {
                if flow.isLookup, let name = flow.dnsInfo?.queryName, reached.contains(name) { continue }
                guard Self.matches(words, flow, app: app, site: site) else { continue }
            }

            let worst = blame.flags(of: flow).max { PlainWords.weight($0) < PlainWords.weight($1) }
            if worst != nil { toLookAt.insert(app.id) }
            let isNew = isNew(app, key: flow.process.appKey, site: site, destination: destination)
            let isCut = flow.isLookup ? nil : isCut(flow, program: pathKey)

            // Changed where it is. Taking a group out and putting it back would copy its bars every time.
            func add(to group: inout Group) {
                group.ids.append(flow.id)
                group.services.insert(app.id)
                group.talking = group.talking || flow.isTalking(at: end)
                group.new = group.new || isNew
                if let isCut { group.cut = isCut && group.cut ?? true }
                let kind = flow.isLookup ? "lookups" : ""
                if group.newest[kind] == nil { group.newest[kind] = flow.id }
                if flow.totalBytes > 0, group.newestWithBytes[kind] == nil { group.newestWithBytes[kind] = flow.id }

                if group.sites[site.id] == nil { group.sites[site.id] = (site, 0, PlainWords.host(destination), []) }
                group.sites[site.id]?.hostCount.insert(destination)
                if let worst, PlainWords.weight(worst) > (group.flag.map(PlainWords.weight) ?? -1) {
                    group.flag = worst
                    group.flaggedID = flow.id
                }
                guard totals == nil else { return }

                group.sites[site.id]?.bytes &+= flow.totalBytes
                group.bytes &+= flow.totalBytes
                group.sent &+= flow.bytesOut
                group.connections += 1
                group.blocked += flow.isBlocked ? 1 : 0
                group.firstAt = min(group.firstAt, flow.startedAt)
                group.lastAt = max(group.lastAt, flow.lastActivityAt)
                if let samples = flow.activity?.samples, !samples.isEmpty {
                    let offset = flow.startedAt.timeIntervalSince(start)
                    for sample in samples {
                        let position = (offset + sample.offset) / width
                        guard position >= 0, position < Double(barCount) else { continue }
                        group.buckets[Int(position)].out &+= sample.bytesOut
                        group.buckets[Int(position)].in &+= sample.bytesIn
                    }
                } else if flow.totalBytes > 0 {
                    let position = flow.startedAt.timeIntervalSince(start) / width
                    if position >= 0, position < Double(barCount) {
                        group.buckets[Int(position)].out &+= flow.bytesOut
                        group.buckets[Int(position)].in &+= flow.bytesIn
                    }
                }
            }
            add(to: &groups[key, default: empty(key, app)])
            if let part = part(app, site, of: key) { add(to: &parts[key, default: [:]][part, default: empty(part, app)]) }
            allApps.insert(app.id)
            if !flow.isLookup { allSites.insert(site.id) }
            allTalking = allTalking || flow.isTalking(at: end)
        }

        // One app and one place first, and only then into its line. There are many more hours than there are those.
        struct Pair {
            let row: HourlyRollup
            let line: String
            var bytes: UInt64 = 0
            var sent: UInt64 = 0
            var connections = 0
            var blocked = 0
            var first = Date.distantFuture
            var last = Date.distantPast
            var buckets: [Int: (out: UInt64, in: UInt64)] = [:]
        }
        var pairs: [Pair] = [], pairByID: [Int64: Int] = [:]
        for part in totals ?? [] { for row in part where row.hourDate >= start && row.hourDate < end {
            let id = row.pair != 0 ? row.pair : Int64([row.app.id, row.appKey, row.site.id, row.destination].hashValue)
            let index: Int
            if let known = pairByID[id] {
                index = known
            } else if let line = key(row.app, row.site) {
                index = pairs.count
                pairs.append(Pair(row: row, line: line))
                pairByID[id] = index
            } else {
                index = -1
                pairByID[id] = index
            }
            // Not on this page.
            guard index >= 0 else { continue }
            pairs[index].bytes &+= row.totalBytes
            pairs[index].sent &+= row.bytesOut
            pairs[index].connections += row.flowCount
            pairs[index].blocked += row.blockedCount
            pairs[index].first = min(pairs[index].first, row.hourDate)
            pairs[index].last = max(pairs[index].last, row.hourDate)
            let bar = min(barCount - 1, Int(row.hourDate.timeIntervalSince(start) / width))
            pairs[index].buckets[bar, default: (0, 0)].out &+= row.bytesOut
            pairs[index].buckets[bar, default: (0, 0)].in &+= row.bytesIn
        } }
        for pair in pairs {
            let row = pair.row
            if !words.isEmpty {
                if row.site == .lookups, reached.contains(row.destination) { continue }
                let haystack = "\(row.app.name) \(row.site.name) \(row.destination)".lowercased()
                guard words.allSatisfy(haystack.contains) else { continue }
            }
            let isNew = isNew(row.app, key: row.appKey, site: row.site, destination: row.destination)

            func add(to group: inout Group) {
                group.services.insert(row.app.id)
                group.sites[row.site.id, default: (row.site, 0, PlainWords.host(row.destination), [])].bytes &+= pair.bytes
                group.sites[row.site.id]?.hostCount.insert(row.destination)
                group.bytes &+= pair.bytes
                group.sent &+= pair.sent
                group.connections += pair.connections
                group.blocked += pair.blocked
                group.firstAt = min(group.firstAt, pair.first)
                group.lastAt = max(group.lastAt, pair.last)
                for (bar, bytes) in pair.buckets {
                    group.buckets[bar].out &+= bytes.out
                    group.buckets[bar].in &+= bytes.in
                }
                group.new = group.new || isNew
            }
            add(to: &groups[pair.line, default: empty(pair.line, row.app)])
            if let part = part(row.app, row.site, of: pair.line) {
                add(to: &parts[pair.line, default: [:]][part, default: empty(part, row.app)])
            }
            allApps.insert(row.app.id)
            if row.site != .lookups { allSites.insert(row.site.id) }
        }

        for group in groups.values {
            allBytes &+= group.bytes
            allSent &+= group.sent
            allCount += group.connections
            for index in 0..<barCount {
                allBuckets[index].out &+= group.buckets[index].out
                allBuckets[index].in &+= group.buckets[index].in
            }
        }
        whole = Whole(
            bars: LineBar.bars(from: allBuckets), bytes: allBytes, sent: allSent, apps: allApps.count, sites: allSites.count,
            connections: allCount, isTalking: allTalking
        )

        func line(_ key: String, _ group: Group) -> Line {
            // Lookups never name a line while there is anything else to name it by.
            let places = group.sites.values.sorted {
                let a = $0.party.id == "lookups", b = $1.party.id == "lookups"
                if a != b { return b }
                return ($0.bytes, $1.party.id) > ($1.bytes, $0.party.id)
            }
            let real = places.filter { $0.party.id != "lookups" }
            let main = places[0]
            let isFold = key == AppParty.macOS.id
            let others = isFold ? group.services.count : max(0, max(real.count, 1) - 1)
            let opens: Destination = if isFold {
                .scope(.system)
            } else if filter == .flagged, let id = group.flaggedID {
                .flow(id)
            } else if key.contains("|") || others == 0 {
                (Self.mostTelling(group.newestWithBytes, group.newest, site: main.party.id) ?? group.ids.first).map(Destination.flow)
                    ?? .scope(.pair(app: group.app.id, site: main.party.id))
            } else {
                .scope(.app(group.app.id))
            }
            return Line(
                id: key, app: group.app, site: main.party, others: others,
                host: main.hostCount.count == 1 ? main.host : main.party.name,
                bars: LineBar.bars(from: group.buckets), flowIDs: group.ids, bytes: group.bytes, sent: group.sent,
                connections: group.connections, blocked: group.blocked, firstAt: group.firstAt, lastAt: group.lastAt,
                isTalking: group.talking, flag: group.flag, flaggedFlowID: group.flaggedID, isNew: group.new, opens: opens,
                // Totals can hold places of which no connection is left to ask about.
                isCut: group.cut == true && (totals == nil || others == 0)
            )
        }

        var matches = 0
        /// The sites of one app. A flag is never folded away, and a lookup is only there when nothing followed.
        func branches(of key: String, _ branching: Branching) -> [Line] {
            guard let all = parts.removeValue(forKey: key) else { return [] }
            let isLookup = { (group: Group) in group.sites[SiteParty.lookups.id] != nil }
            let hasSites = all.values.contains { !isLookup($0) }
            let wanted = all.filter { _, group in
                switch filter {
                case .all: !hasSites || !words.isEmpty || group.flag != nil || !isLookup(group)
                case .flagged: group.flag != nil
                case .new: group.new
                }
            }
            matches += wanted.count
            let places = Dictionary((branching.shown[key] ?? []).enumerated().map { ($1, $0) }, uniquingKeysWith: min)
            let order = wanted.sorted { a, b in
                let first = places[a.key] ?? .max, second = places[b.key] ?? .max
                let more = Self.urgency(of: a.value.flag), less = Self.urgency(of: b.value.flag)
                if more != less, branching.raises || first == second { return more > less }
                return first != second ? first < second : (a.value.bytes, b.key) > (b.value.bytes, a.key)
            }
            guard order.count > branching.limit else { return order.map { line($0.key, $0.value) } }

            let flagged = order.filter { $0.value.flag != nil }, others = order.filter { $0.value.flag == nil }
            let kept = Set((flagged + others).prefix(branching.limit - 1).map(\.key))
            let left = order.filter { !kept.contains($0.key) }
            var rest = left[0].value
            for (_, group) in left.dropFirst() {
                rest.ids += group.ids
                rest.bytes &+= group.bytes
                rest.sent &+= group.sent
                rest.connections += group.connections
                rest.blocked += group.blocked
                rest.firstAt = min(rest.firstAt, group.firstAt)
                rest.lastAt = max(rest.lastAt, group.lastAt)
                rest.talking = rest.talking || group.talking
                rest.new = rest.new || group.new
                if let flag = group.flag, PlainWords.weight(flag) > (rest.flag.map(PlainWords.weight) ?? -1) {
                    (rest.flag, rest.flaggedID) = (flag, group.flaggedID)
                }
                for index in 0..<barCount {
                    rest.buckets[index].out &+= group.buckets[index].out
                    rest.buckets[index].in &+= group.buckets[index].in
                }
            }
            return order.filter { kept.contains($0.key) }.map { line($0.key, $0.value) } + [Line(
                id: "\(key)|rest", app: rest.app, site: line(left[0].key, left[0].value).site, others: 0,
                host: "\(left.count) more sites", bars: LineBar.bars(from: rest.buckets), flowIDs: rest.ids, bytes: rest.bytes,
                sent: rest.sent, connections: rest.connections, blocked: rest.blocked, firstAt: rest.firstAt, lastAt: rest.lastAt,
                isTalking: rest.talking, flag: rest.flag, flaggedFlowID: rest.flaggedID, isNew: rest.new,
                opens: .scope(.app(rest.app.id)), isCut: false, isRest: true
            )]
        }
        var lines = groups.map { key, group in
            var line = line(key, group)
            if let branching { line.branches = branches(of: key, branching) }
            return line
        }

        total = lines.reduce(0) { $0 + ($1.app.isSystem ? 0 : 1) }
        flagged = toLookAt.count
        new = lines.count { $0.isNew }
        switch filter {
        case .all: break
        case .flagged: lines.removeAll { $0.flag == nil }
        case .new: lines.removeAll { !$0.isNew }
        }
        self.lines = lines.sorted {
            if $0.urgency != $1.urgency { return $0.urgency > $1.urgency }
            // All of macOS is one line, and the last one while nothing is wrong with it.
            if ($0.id == AppParty.macOS.id) != ($1.id == AppParty.macOS.id) { return $1.id == AppParty.macOS.id }
            return ($0.bytes, $1.id) > ($1.bytes, $0.id)
        }
        self.matches = branching == nil ? self.lines.count : matches
        let oldest = totals.map { $0.lazy.joined().map(\.hourDate).min() } ?? flows.lazy.map(\.startedAt).min()
        span = max(start, min(oldest ?? end, end))...end
    }

    private static func urgency(of flag: AnomalyFlag?) -> Int { flag?.severity.rawValue ?? 0 }

    static func words(in search: String) -> [String] { search.lowercased().split(separator: " ").map(String.init) }

    /// Whether every word is somewhere in what a connection is known by.
    static func matches(_ words: [String], _ flow: NetworkFlow, app: AppParty, site: SiteParty) -> Bool {
        let haystack = "\(app.name) \(flow.process.name) \(site.name) \(flow.displayDestination) \(flow.remoteHost) \(flow.remotePort) \(flow.ipIntelligence?.organization ?? "")".lowercased()
        return words.allSatisfy(haystack.contains)
    }

    /// The same board in the order its lines had before, so nothing slides from under the pointer. New ones join below them,
    /// above macOS. With `raises`, what needs the reader goes to the top all the same.
    public func arranged(like order: [String], raises: Bool) -> LineBoard {
        let places = Dictionary(order.enumerated().map { ($1, $0) }, uniquingKeysWith: min)
        func place(_ line: Line) -> Int { line.id == AppParty.macOS.id ? .max : places[line.id] ?? order.count }
        var board = self
        board.lines = lines.enumerated()
            .map { (raises ? -$1.urgency : 0, place($1), $0, $1) }
            .sorted { ($0.0, $0.1, $0.2) < ($1.0, $1.1, $1.2) }
            .map(\.3)
        return board
    }

    /// The same lines, under the counts of another board.
    public func counting(like other: LineBoard) -> LineBoard {
        var board = self
        (board.total, board.new) = (other.total, other.new)
        return board
    }

    /// The newest connection that carried something, else simply the newest. A lookup only if it's all there is.
    private static func mostTelling(_ withBytes: [String: UUID], _ any: [String: UUID], site: String) -> UUID? {
        let real = withBytes[""] ?? any[""]
        guard site == "lookups" else { return real }
        return real ?? withBytes["lookups"] ?? any["lookups"]
    }

    static func knownKey(app: String, site: String) -> String { "\(app)|\(site)" }

    /// Which apps had gone where when a moment was marked.
    public static func known(from mark: ForensicSnapshot) -> Set<String> {
        var known: Set<String> = []
        for (app, destinations) in mark.knownDestinationsByApp {
            for destination in destinations { known.formUnion(keys(app: app, destination: destination)) }
        }
        return known
    }

    /// An address counts by itself too, in case its owner was named differently at the time.
    private static func keys(app: String, destination: String) -> [String] {
        [knownKey(app: app, site: SiteParty.of(destination: destination).id)]
            + (AnomalyDetector.isIPLiteral(destination) ? [knownKey(app: app, site: "ip:\(destination)")] : [])
    }

    /// Which apps went where before `start`, from the hourly history. Nil until that history covers a full day:
    /// on the first morning everything would be new, which says nothing.
    public static func known(from history: [HourlyRollup], before start: Date) -> Set<String>? {
        let cutoff = Int64(start.timeIntervalSince1970) / 3_600 * 3_600
        guard let oldest = history.map(\.hourBucket).min(), cutoff - oldest >= 86_400 else { return nil }
        var known: Set<String> = []
        for row in history where row.hourBucket < cutoff && row.site != .lookups {
            known.insert(knownKey(app: row.appKey, site: row.site.id))
            // An address counts by itself too, in case its owner was named differently at the time.
            if AnomalyDetector.isIPLiteral(row.destination) { known.insert(knownKey(app: row.appKey, site: "ip:\(row.destination)")) }
        }
        return known
    }

    /// Every connection between the same two ends, oldest first. Used to step to the one before or after.
    public static func siblings(of flow: NetworkFlow, in flows: [NetworkFlow]) -> [NetworkFlow] {
        let app = AppParty.of(flow.process).id
        let site = SiteParty.of(flow).id
        var isSameApp: [String: Bool] = [:], isSameSite: [String: Bool] = [:]
        return flows
            .filter { other in
                guard other.isLookup == flow.isLookup else { return false }
                let program = other.process.executablePath + "#" + other.process.displayName
                let matches = isSameApp[program] ?? (AppParty.of(other.process).id == app)
                isSameApp[program] = matches
                guard matches else { return false }
                if other.isLookup { return true }
                let place = "\(other.displayDestination)|\(other.remoteHost)|\(other.ipIntelligence?.organization ?? "")"
                let goesThere = isSameSite[place] ?? (SiteParty.of(other).id == site)
                isSameSite[place] = goesThere
                return goesThere
            }
            .sorted { $0.startedAt < $1.startedAt }
    }
}
